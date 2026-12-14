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
	"slices"
	"strings"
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

// netHTTPErrorNames returns the HTTP/2 error names net/http counts, read
// from the toolchain's source: the literal countError names of
// h2_bundle.go (up to Go 1.26) or of net/http/internal/http2 (Go 1.27 on),
// and, where the server counts a request's InvalidReason as it is (Go
// 1.26 on), the reasons net/http/internal/httpcommon gives. It skips the
// test only when the toolchain has no net/http source at all, and fails
// it when the source is there in a layout it does not know (the test used
// to skip then, and went blind when Go 1.27 moved the code).
func netHTTPErrorNames(t *testing.T) map[string]bool {
	t.Helper()
	dir := filepath.Join(build.Default.GOROOT, "src", "net", "http")
	if _, err := os.Stat(filepath.Join(dir, "server.go")); err != nil {
		t.Skipf("net/http source not available: %v", err)
	}
	goFiles := func(d string) []string {
		var out []string
		m, _ := filepath.Glob(filepath.Join(d, "*.go"))
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				out = append(out, f)
			}
		}
		return out
	}
	files := goFiles(filepath.Join(dir, "internal", "http2"))
	if b := filepath.Join(dir, "h2_bundle.go"); len(files) == 0 {
		if _, err := os.Stat(b); err == nil {
			files = []string{b}
		}
	}
	if len(files) == 0 {
		t.Fatalf("net/http in %s has neither h2_bundle.go nor internal/http2: where is its HTTP/2 server now?", dir)
	}
	names := map[string]bool{}
	dynamic := false
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`countError\("([a-z0-9_]+)"`).FindAllSubmatch(src, -1) {
			names[string(m[1])] = true
		}
		dynamic = dynamic || bytes.Contains(src, []byte("countError(res.InvalidReason"))
	}
	if dynamic {
		common := goFiles(filepath.Join(dir, "internal", "httpcommon"))
		n := len(names)
		for _, f := range common {
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range regexp.MustCompile(`InvalidReason:\s*"([a-z0-9_]+)"`).FindAllSubmatch(src, -1) {
				names[string(m[1])] = true
			}
		}
		if len(names) == n {
			t.Fatal("net/http counts a request's InvalidReason, but no reason was found in net/http/internal/httpcommon")
		}
	}
	if len(names) == 0 {
		t.Fatalf("no countError names found in %v", files)
	}
	return names
}

// TestHTTP2ErrorTypesMatchNetHTTP checks the names against net/http's
// source: every kept name is still one net/http counts (a renamed one
// would silently become "other"), and every name net/http counts is kept
// (or is a frame error).
func TestHTTP2ErrorTypesMatchNetHTTP(t *testing.T) {
	names := netHTTPErrorNames(t)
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

// TestHTTP2CountErrorNames is the wire check of review finding
// tc-completeness-1: under Go 1.27 net/http counts new stream errors
// (bodyless_content_length, duplicate_content_length) and the request's
// InvalidReason (userinfo_in_authority, bad_path), which were "other".
func TestHTTP2CountErrorNames(t *testing.T) {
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
	streams := []struct {
		want      string
		endStream bool
		fields    []hpack.HeaderField
	}{
		{"bodyless_content_length", true, []hpack.HeaderField{{Name: "content-length", Value: "5"}}},
		{"duplicate_content_length", false, []hpack.HeaderField{{Name: "content-length", Value: "5"}, {Name: "content-length", Value: "6"}}},
		{"userinfo_in_authority", true, []hpack.HeaderField{{Name: ":authority", Value: "user@localhost"}}},
		{"bad_path", true, []hpack.HeaderField{{Name: ":path", Value: "x"}}},
	}
	var want []string
	for i, s := range streams {
		hb.Reset()
		fields := map[string]string{":method": "POST", ":scheme": "https", ":authority": "localhost", ":path": "/"}
		for _, f := range s.fields {
			if f.Name[0] == ':' {
				fields[f.Name] = f.Value
			}
		}
		for _, n := range []string{":method", ":scheme", ":authority", ":path"} {
			_ = enc.WriteField(hpack.HeaderField{Name: n, Value: fields[n]})
		}
		for _, f := range s.fields {
			if f.Name[0] != ':' {
				_ = enc.WriteField(f)
			}
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: s.endStream, EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
		want = append(want, s.want)
	}
	// Each stream is reset (a stream error; the connection stays).
	for resets := 0; resets < len(streams); {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("after %d stream resets: %v", resets, err)
		}
		switch f := f.(type) {
		case *http2.RSTStreamFrame:
			resets++
		case *http2.GoAwayFrame:
			t.Fatalf("GOAWAY %v instead of stream resets", f.ErrCode)
		}
	}
	waitFor(t, "the errors to be counted", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) >= len(want)
	})
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(got, want) {
		t.Fatalf("counted %q, want %q", got, want)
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
