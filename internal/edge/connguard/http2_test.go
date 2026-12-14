package connguard

import (
	"bytes"
	"crypto/tls"
	"go/build"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestHTTP2Config(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{0, DefaultHTTP2MaxStreams}, {-1, DefaultHTTP2MaxStreams}, {1, 1},
		{250, 250}, {MaxHTTP2MaxStreams, MaxHTTP2MaxStreams}, {5000, MaxHTTP2MaxStreams},
	} {
		c := HTTP2Config(tc.in, nil)
		if c.MaxConcurrentStreams != tc.want {
			t.Errorf("HTTP2Config(%d).MaxConcurrentStreams = %d, want %d", tc.in, c.MaxConcurrentStreams, tc.want)
		}
		if c.SendPingTimeout != 60*time.Second || c.PingTimeout != 15*time.Second || c.WriteByteTimeout != 30*time.Second {
			t.Errorf("HTTP2Config(%d) timeouts %v/%v/%v", tc.in, c.SendPingTimeout, c.PingTimeout, c.WriteByteTimeout)
		}
		if c.CountError != nil {
			t.Error("CountError set without onError")
		}
	}
}

func TestHTTP2ErrorType(t *testing.T) {
	for in, want := range map[string]string{
		"conn_PROTOCOL_ERROR_headers_even":               "headers_even",
		"stream_ENHANCE_YOUR_CALM_too_many_early_resets": "too_many_early_resets",
		"stream_PROTOCOL_ERROR_stream_idle":              "stream_idle",
		"conn_FLOW_CONTROL_ERROR_bad_flow":               "bad_flow",
		"stream_13_closed":                               "closed",
		"conn_HTTP_1_1_REQUIRED_bad_path":                "bad_path",
		"frame_ping_length":                              "frame",
		"frame_settings_mod_6":                           "frame",
		"conn_PROTOCOL_ERROR_something_new":              "other",
		"something_new":                                  "other",
		"conn_PROTOCOL_ERROR":                            "other",
		"":                                               "other",
		"conn_":                                          "other",
		"stream_PROTOCOL_ERROR_frame_whatever":           "frame",
	} {
		if got := HTTP2ErrorType(in); got != want {
			t.Errorf("HTTP2ErrorType(%q) = %q, want %q", in, got, want)
		}
	}
	if n := len(http2ErrorTypes) + 2; n > MaxHTTP2ErrorTypes {
		t.Fatalf("%d label values, more than %d", n, MaxHTTP2ErrorTypes)
	}
}

// TestHTTP2ErrorTypesMatchNetHTTP checks the names against net/http's
// source when it is installed: every kept name is still one net/http
// counts (a renamed one would silently become "other").
func TestHTTP2ErrorTypesMatchNetHTTP(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(build.Default.GOROOT, "src", "net", "http", "h2_bundle.go"))
	if err != nil {
		t.Skipf("net/http source not available: %v", err)
	}
	names := map[string]bool{}
	for _, m := range regexp.MustCompile(`countError\("([a-z0-9_]+)"`).FindAllSubmatch(src, -1) {
		names[string(m[1])] = true
	}
	if len(names) == 0 {
		t.Skip("no countError names found in net/http's source")
	}
	labels := map[string]bool{}
	for n := range names {
		for _, in := range []string{n, "conn_PROTOCOL_ERROR_" + n, "stream_REFUSED_STREAM_" + n} {
			if bytes.HasPrefix([]byte(n), []byte("frame_")) && in != n {
				continue // frame errors are counted bare
			}
			l := HTTP2ErrorType(in)
			if l == http2ErrorOther {
				t.Errorf("net/http's %q maps to %q", in, l)
			}
			labels[l] = true
		}
	}
	for n := range http2ErrorTypes {
		if !names[n] {
			t.Errorf("%q is not a name net/http counts", n)
		}
	}
	if len(labels) > MaxHTTP2ErrorTypes {
		t.Fatalf("%d labels", len(labels))
	}
}

// TestHTTP2CountErrorReal: a client opening an even-numbered stream is
// counted as "headers_even" (a connection error).
func TestHTTP2CountErrorReal(t *testing.T) {
	var mu sync.Mutex
	var got []string
	addr := serveH2(t, http.NotFoundHandler(), 0, func(typ string) {
		mu.Lock()
		got = append(got, typ)
		mu.Unlock()
	})
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs: cert(t).pool, ServerName: "localhost", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for _, f := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: "/"},
	} {
		_ = enc.WriteField(f)
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 2, BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	// The server answers with GOAWAY and closes.
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			break
		}
		if ga, ok := f.(*http2.GoAwayFrame); ok && ga.ErrCode == http2.ErrCodeProtocol {
			break
		}
	}
	waitFor(t, "the error to be counted", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) > 0
	})
	mu.Lock()
	defer mu.Unlock()
	if got[0] != "headers_even" {
		t.Fatalf("counted %q, want headers_even", got)
	}
}

// TestHTTP2MaxStreamsEnforced: the server advertises the cap, and a
// client that ignores it has the extra stream refused.
func TestHTTP2MaxStreamsEnforced(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	addr := serveH2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), 2, nil)
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs: cert(t).pool, ServerName: "localhost", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	// Read the server's SETTINGS and acknowledge them.
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if sf, ok := f.(*http2.SettingsFrame); ok && !sf.IsAck() {
			if v, ok := sf.Value(http2.SettingMaxConcurrentStreams); !ok || v != 2 {
				t.Fatalf("SETTINGS_MAX_CONCURRENT_STREAMS %d (%v), want 2", v, ok)
			}
			if err := fr.WriteSettingsAck(); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for i := range 3 {
		hb.Reset()
		for _, f := range []hpack.HeaderField{
			{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "localhost"}, {Name: ":path", Value: "/"},
		} {
			_ = enc.WriteField(f)
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("no reset of the third stream: %v", err)
		}
		if rs, ok := f.(*http2.RSTStreamFrame); ok {
			if rs.StreamID != 5 {
				t.Fatalf("stream %d reset, want 5", rs.StreamID)
			}
			return
		}
		if ga, ok := f.(*http2.GoAwayFrame); ok {
			t.Fatalf("GOAWAY %v instead of a stream reset", ga.ErrCode)
		}
	}
}
