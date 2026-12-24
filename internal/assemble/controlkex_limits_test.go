package assemble

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// answer is what a hostile control plane sends to every request. A header
// value is never escaped or checked, unlike with an http.Server.
type answer struct {
	status, reason string // HTTP/2 has no reason
	headers        [][2]string
	body           string
	goAway         string // HTTP/2: no answer, only a GOAWAY frame with this debug data
}

// http1 returns a as an HTTP/1.1 response.
func (a answer) http1() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %s %s\r\nConnection: close\r\nContent-Length: %d\r\n", a.status, a.reason, len(a.body))
	for _, h := range a.headers {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n" + a.body)
	return b.Bytes()
}

// http2 returns the header block of a.
func (a answer) http2() []byte {
	var b bytes.Buffer
	enc := hpack.NewEncoder(&b)
	// Sensitive fields are not indexed: the block is the same on every stream.
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: a.status, Sensitive: true})
	for _, h := range a.headers {
		_ = enc.WriteField(hpack.HeaderField{Name: strings.ToLower(h[0]), Value: h[1], Sensitive: true})
	}
	return b.Bytes()
}

// startHostile serves a on 127.0.0.1 over plain HTTP/1.1, or over HTTP/2
// with TLS, and returns its URL and the CA pool of its certificate. The
// answer is encoded beforehand: serving it allocates next to nothing, so
// that the test can measure what the client allocates.
func startHostile(t *testing.T, h2 bool, a answer) (string, *x509.CertPool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, pool := "http://"+ln.Addr().String(), (*x509.CertPool)(nil)
	serve := serveHTTP1
	raw := a.http1()
	if h2 {
		cert := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
		cert.Close()
		pool = x509.NewCertPool()
		pool.AddCert(cert.Certificate())
		ln = tls.NewListener(ln, &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
		u = "https://" + ln.Addr().String()
		raw = a.http2()
		serve = func(c net.Conn, raw []byte) { serveHTTP2(c, raw, a) }
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns []net.Conn
	)
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Go(func() {
				defer c.Close()
				serve(c, raw)
			})
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return u, pool
}

func serveHTTP1(c net.Conn, raw []byte) {
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, r.Body)
	if _, err := c.Write(raw); err == nil {
		_, _ = io.Copy(io.Discard, c) // until the client closes
	}
}

func serveHTTP2(c net.Conn, block []byte, a answer) {
	if _, err := io.CopyN(io.Discard, c, int64(len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(c, c)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if f.Header().Type != http2.FrameData && f.Header().Type != http2.FrameHeaders || !f.Header().Flags.Has(http2.FlagDataEndStream) {
			continue
		}
		if a.goAway != "" {
			if fr.WriteGoAway(f.Header().StreamID, http2.ErrCodeNo, []byte(a.goAway)) == nil && c.(*tls.Conn).CloseWrite() == nil {
				_, _ = io.Copy(io.Discard, c) // until the client closes: a reset could overtake the frame
			}
			return
		}
		const chunk = 16 << 10
		id, rest := f.Header().StreamID, block
		n := min(len(rest), chunk)
		err = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: rest[:n], EndHeaders: n == len(rest), EndStream: a.body == ""})
		for rest = rest[n:]; err == nil && len(rest) > 0; rest = rest[n:] {
			n = min(len(rest), chunk)
			err = fr.WriteContinuation(id, n == len(rest), rest[:n])
		}
		for body := a.body; err == nil && body != ""; body = body[n:] {
			n = min(len(body), chunk)
			err = fr.WriteData(id, n == len(body), []byte(body[:n]))
		}
		if err != nil {
			return
		}
	}
}

// linkEdge builds an edge (not run) with the control URL u: with no client
// for http://, with a client that trusts pool for https://, as cmd/platform
// does.
func linkEdge(t *testing.T, u string, pool *x509.CertPool) *Edge {
	t.Helper()
	cfg := EdgeConfig{EdgeID: "e", ControlURL: u, Token: "t", Logger: quiet(), KexSelfTest: func(context.Context) error { return nil }}
	if pool != nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		cfg.HTTPClient = &http.Client{Transport: tr}
	}
	e, err := NewEdge(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// linkRequests are the requests an edge sends to its control plane, each
// through the client NewEdge built (Edge.given: the one that enrolls,
// rotates and polls).
var linkRequests = []struct {
	name string
	send func(context.Context, *Edge, string) error
}{
	{"poll", func(ctx context.Context, e *Edge, _ string) error {
		_, err := e.HTTPSource.Next(ctx, configsync.Version{})
		return err
	}},
	{"feed", func(ctx context.Context, e *Edge, _ string) error {
		_, err := e.HTTPSource.NextFeed(ctx, configsync.FeedVersion{})
		return err
	}},
	{"report", func(ctx context.Context, e *Edge, _ string) error {
		if err := e.HTTPSource.Report(ctx, configsync.Status{EdgeID: e.ID}); err != nil {
			return err
		}
		return e.HTTPSource.Flush(ctx)
	}},
	{"enroll", func(ctx context.Context, e *Edge, u string) error {
		_, err := configsync.Enroll(ctx, e.given, u, configsync.EnrollRequest{JoinToken: "jt_x.secret", Name: "e"})
		return err
	}},
	{"rotate", func(ctx context.Context, e *Edge, u string) error {
		_, err := configsync.Rotate(ctx, e.given, u, configsync.Identity{NodeID: "nd_e", Token: "t", ExpiresAt: time.Now().Add(time.Hour)})
		return err
	}},
}

// send runs one of linkRequests and returns the bytes allocated meanwhile
// and its error.
func send(e *Edge, u string, f func(context.Context, *Edge, string) error) (uint64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := f(ctx, e, u)
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, err
}

// manyHeaders returns distinct headers that take size bytes of an HTTP/2
// header list (32 bytes for each beside its name).
func manyHeaders(size int) [][2]string {
	h := make([][2]string, size/(32+8))
	for i := range h {
		h[i][0] = fmt.Sprintf("x%07x", i)
	}
	return h
}

// TestControlLinkHugeAnswers: whoever answers in place of the control plane
// with 10 MB of headers (just under net/http's own limit), or over HTTP/2
// with a 1 MiB GOAWAY frame, gets an error of a few hundred bytes and less
// than 2 MB of allocations, for every request of the control link.
func TestControlLinkHugeAnswers(t *testing.T) {
	const size = 10<<20 - 8<<10
	long := strings.Repeat(`"`, size) // every quote is escaped again each time it is quoted
	for _, tc := range []struct {
		name         string
		http1, http2 bool
		a            answer
	}{
		{"location", true, true, answer{status: "302", reason: "Found", headers: [][2]string{{"Location", "http://a/%zz" + long}}}},
		{"many headers", true, true, answer{status: "500", reason: "No", headers: manyHeaders(size)}},
		{"reason", true, false, answer{status: "500", reason: long}},
		{"content type", true, true, answer{status: "200", reason: "OK", headers: [][2]string{{"Content-Type", long}}}},
		{"goaway", false, true, answer{goAway: strings.Repeat("\x00", 1<<20-8)}},
	} {
		for _, h2 := range []bool{false, true} {
			if h2 && !tc.http2 || !h2 && !tc.http1 {
				continue
			}
			u, pool := startHostile(t, h2, tc.a)
			e := linkEdge(t, u, pool)
			for _, r := range linkRequests {
				n, err := send(e, u, r.send)
				if err == nil {
					t.Errorf("%s, HTTP/2 %v, %s: accepted", tc.name, h2, r.name)
				} else if s := err.Error(); len(s) > 512 {
					t.Errorf("%s, HTTP/2 %v, %s: an error of %d bytes: %.200s", tc.name, h2, r.name, len(s), s)
				}
				if n > 2<<20 {
					t.Errorf("%s, HTTP/2 %v, %s: %d bytes allocated (%.200v)", tc.name, h2, r.name, n, err)
				}
			}
		}
	}
}

// TestControlLinkErrorText: an answer within the limits cannot make an
// error, and so a log line, much longer than 2 KiB, wherever the text it
// brings is quoted: net/http's errors, the status, the content type, the
// decoding of a feed or an identity.
func TestControlLinkErrorText(t *testing.T) {
	const size = 60 << 10
	long := strings.Repeat(`"`, size)
	all := []string{"poll", "feed", "report", "enroll", "rotate"}
	jsonType := [][2]string{{"Content-Type", "application/json"}}
	for _, tc := range []struct {
		name string
		h2   bool
		a    answer
		only []string // the requests it fails
		want string   // in the error
	}{
		{"location", false, answer{status: "302", reason: "Found", headers: [][2]string{{"Location", "http://a/%zz" + long}}}, all, "failed to parse Location header"},
		{"location", true, answer{status: "302", headers: [][2]string{{"Location", "http://a/%zz" + long}}}, all, "failed to parse Location header"},
		{"reason", false, answer{status: "500", reason: long, body: "why"}, all, "why"},
		{"status code", false, answer{status: long}, all, "malformed HTTP status code"},
		{"content type", false, answer{status: "200", reason: "OK", headers: [][2]string{{"Content-Type", long}}}, []string{"poll", "feed", "enroll", "rotate"}, "unexpected content type"},
		{"goaway", true, answer{goAway: strings.Repeat("\x00", 16<<10-8)}, all, "server sent GOAWAY"},
		{"feed number", false, answer{status: "200", reason: "OK", headers: jsonType, body: `{"seq":-` + strings.Repeat("1", size) + `}`}, []string{"feed"}, "decode"},
		{"feed time", false, answer{status: "200", reason: "OK", headers: jsonType, body: `{"generated":"` + strings.Repeat("é", size) + `"}`}, []string{"feed"}, "decode"},
		{"identity time", false, answer{status: "200", reason: "OK", headers: jsonType, body: `{"expires_at":"` + strings.Repeat("é", size/2) + `"}`}, []string{"enroll", "rotate"}, "decode"},
	} {
		u, pool := startHostile(t, tc.h2, tc.a)
		e := linkEdge(t, u, pool)
		for _, r := range linkRequests {
			if !slices.Contains(tc.only, r.name) {
				continue
			}
			_, err := send(e, u, r.send)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s, HTTP/2 %v, %s: %.300v, want an error with %q", tc.name, tc.h2, r.name, err, tc.want)
			} else if s := err.Error(); len(s) > 2<<10+256 {
				t.Errorf("%s, HTTP/2 %v, %s: an error of %d bytes: %.200s", tc.name, tc.h2, r.name, len(s), s)
			}
		}
	}
}

// TestControlLinkProxyRefusalLimits: the same for a proxy's answer to the
// CONNECT of an https:// control URL.
func TestControlLinkProxyRefusalLimits(t *testing.T) {
	for _, size := range []int{60 << 10, 10<<20 - 8<<10} {
		long := strings.Repeat(`"`, size)
		for _, a := range []answer{
			{status: "407", reason: long},
			{status: "407", reason: "No", headers: manyHeaders(size)},
		} {
			p, _ := startHostile(t, false, a)
			pu, err := url.Parse(p)
			if err != nil {
				t.Fatal(err)
			}
			tr := &http.Transport{Proxy: http.ProxyURL(pu)}
			e := &Edge{log: quiet()}
			cfg := EdgeConfig{ControlURL: "https://127.0.0.1:1", HTTPClient: &http.Client{Transport: tr}}
			if _, err := e.observeControl(&cfg, tlskex.NewMonitor(nil), nil); err != nil {
				t.Fatal(err)
			}
			e.given = cfg.HTTPClient
			for _, r := range linkRequests {
				if r.name != "enroll" && r.name != "rotate" { // the others need a source
					continue
				}
				n, err := send(e, cfg.ControlURL, r.send)
				if err == nil || len(err.Error()) > 512 || n > 2<<20 {
					t.Errorf("%d bytes, %s: %d bytes allocated, error %.300v", size, r.name, n, err)
				}
			}
		}
	}
}

// TestControlLinkCallersHeaderLimit: a limit the caller's transport has is
// kept, and the default transport of the process gets none.
func TestControlLinkCallersHeaderLimit(t *testing.T) {
	u, pool := startHostile(t, true, answer{status: "204", headers: [][2]string{{"X-Pad", strings.Repeat("a", 100<<10)}}})
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{RootCAs: pool}, MaxResponseHeaderBytes: 200 << 10}
	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "e", ControlURL: u, Token: "t", HTTPClient: &http.Client{Transport: tr}, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := report(t, e); err != nil || tr.MaxResponseHeaderBytes != 200<<10 {
		t.Errorf("100 KiB of headers with a limit of 200 KiB: %v (limit now %d)", err, tr.MaxResponseHeaderBytes)
	}
	if err := report(t, linkEdge(t, u, pool)); err == nil {
		t.Error("100 KiB of headers accepted without a limit of the caller's")
	}
	if dt := http.DefaultTransport.(*http.Transport); dt.MaxResponseHeaderBytes != 0 {
		t.Errorf("http.DefaultTransport got a limit of %d", dt.MaxResponseHeaderBytes)
	}
}

// TestEnrollLogsShortErrors: NewEdge logs a failed enrollment in a line of
// bounded length whatever the answer was, and enrolls with the next one.
func TestEnrollLogsShortErrors(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Location", "http://a/%zz"+strings.Repeat(`"`, 60<<10))
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(configsync.Identity{NodeID: "nd_e", Token: "node-token", ExpiresAt: time.Now().Add(time.Hour)})
	}))
	defer srv.Close()
	var logs syncBuffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	e, err := NewEdge(ctx, EdgeConfig{EdgeID: "e", ControlURL: srv.URL, JoinToken: "jt_x.secret", StateDir: t.TempDir(), Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	line := ""
	for l := range strings.Lines(logs.String()) {
		if strings.Contains(l, "enrollment failed; retrying") {
			line = l
		}
	}
	if !strings.Contains(line, "failed to parse Location header") || len(line) > 8<<10 {
		t.Errorf("the failed attempt is logged in %d bytes: %.300s", len(line), line)
	}
}

// TestControlLinkBehindProxy: a control plane behind a reverse proxy that
// adds 8 KiB of headers to every answer works as before over HTTP/1.1 and
// over HTTP/2 with TLS: enrollment, polls, reports, feed and rotation.
func TestControlLinkBehindProxy(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP/2 %v", h2), func(t *testing.T) {
			s := startControl(t, ControlConfig{Options: control.Options{DevMode: true}})
			join, _, _, err := s.ctl.Service.CreateJoinToken(t.Context(), "test", time.Hour, 1, model.NodeDefaults{})
			if err != nil {
				t.Fatal(err)
			}
			backend, err := url.Parse(s.url)
			if err != nil {
				t.Fatal(err)
			}
			rp := httputil.NewSingleHostReverseProxy(backend)
			rp.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError)
			var answered sync.Map // path and protocol of the requests answered
			rp.ModifyResponse = func(r *http.Response) error {
				for i := range 32 {
					r.Header.Set(fmt.Sprintf("X-Proxy-%d", i), strings.Repeat("a", 256))
				}
				answered.Store(r.Request.URL.Path+" "+r.Request.Proto, true)
				return nil
			}
			srv, proto := httptest.NewUnstartedServer(rp), "HTTP/1.1"
			cfg := EdgeConfig{EdgeID: "e", JoinToken: join, StateDir: t.TempDir(), PollWait: time.Second, Logger: quiet()}
			if h2 {
				proto = "HTTP/2.0"
				srv.EnableHTTP2 = true
				srv.StartTLS()
				pool := x509.NewCertPool()
				pool.AddCert(srv.Certificate())
				tr := http.DefaultTransport.(*http.Transport).Clone()
				tr.TLSClientConfig = &tls.Config{RootCAs: pool}
				cfg.HTTPClient = &http.Client{Transport: tr}
			} else {
				srv.Start()
			}
			t.Cleanup(srv.Close)
			cfg.ControlURL = srv.URL
			e, err := NewEdge(t.Context(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			runEdge(t, e)
			_, rev := s.createZone(t, "proxied.test")
			waitEdgeApplied(t, e, rev)
			if err := e.HTTPSource.Flush(t.Context()); err != nil {
				t.Errorf("report: %v", err)
			}
			waitFor(t, "a feed answer", func() bool { return !e.HTTPSource.LastFeedContact().IsZero() })
			if _, err := configsync.Rotate(t.Context(), e.given, srv.URL, *e.Identity()); err != nil {
				t.Errorf("rotation: %v", err)
			}
			for _, p := range []string{configsync.EnrollPath, configsync.PollPath, configsync.FeedPath, configsync.ReportPath, configsync.RotatePath} {
				if _, ok := answered.Load(p + " " + proto); !ok {
					t.Errorf("no %s request to %s", proto, p)
				}
			}
		})
	}
}

// TestControlLinkErrorTextInABody: a connection that ends in the middle of a
// body with a GOAWAY frame fails the reading of the body with the text of that
// frame, escaped. The error, and so the log line, stays short all the same.
func TestControlLinkErrorTextInABody(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
	cert.Close()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	for _, r := range linkRequests {
		if r.name == "report" { // its answer's body is not read for an error
			continue
		}
		t.Run(r.name, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert.TLS.Certificates, NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			ct := "application/json"
			if r.name == "poll" {
				ct = edgeconfig.ContentType
			}
			block := answer{status: "200", headers: [][2]string{{"Content-Type", ct}}}.http2()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					cutWithGoAway(c, block, strings.Repeat("\x00", 16<<10-8))
					_ = c.Close()
				}
			}()
			t.Cleanup(func() { _ = ln.Close(); <-done })
			u := "https://" + ln.Addr().String()
			_, err = send(linkEdge(t, u, pool), u, r.send)
			if err == nil || !strings.Contains(err.Error(), "server sent GOAWAY") {
				t.Fatalf("%.300v, want an error with the GOAWAY frame", err)
			}
			if s := err.Error(); len(s) > 2<<10+256 {
				t.Fatalf("an error of %d bytes: %.200s", len(s), s)
			}
		})
	}
}

// cutWithGoAway answers the first request on c with the headers in block and
// the start of a body, then with a GOAWAY frame that has the debug data.
func cutWithGoAway(c net.Conn, block []byte, debug string) {
	if _, err := io.CopyN(io.Discard, c, int64(len(http2.ClientPreface))); err != nil {
		return
	}
	fr := http2.NewFramer(c, c)
	if fr.WriteSettings() != nil {
		return
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		if t := f.Header().Type; t != http2.FrameData && t != http2.FrameHeaders || !f.Header().Flags.Has(http2.FlagDataEndStream) {
			continue
		}
		id := f.Header().StreamID
		_ = fr.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: block, EndHeaders: true})
		_ = fr.WriteData(id, false, []byte(`{"schema":1,`))
		if fr.WriteGoAway(id, http2.ErrCodeNo, []byte(debug)) == nil && c.(*tls.Conn).CloseWrite() == nil {
			_, _ = io.Copy(io.Discard, c) // until the client closes
		}
		return
	}
}
