package connector

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

func TestValidateOptions(t *testing.T) {
	ok := testOptions("127.0.0.1:1", "edge.test:443")
	cases := []struct {
		name   string
		mutate func(*Options)
		err    string
	}{
		{"ok", func(*Options) {}, ""},
		{"no edges", func(o *Options) { o.Edges = nil }, "no edges"},
		{"edge without port", func(o *Options) { o.Edges = []string{"edge.test"} }, "invalid edge address"},
		{"edge empty host", func(o *Options) { o.Edges = []string{":443"} }, "invalid edge address"},
		{"too many edges", func(o *Options) {
			o.Edges = nil
			for i := range maxEdges + 1 {
				o.Edges = append(o.Edges, net.JoinHostPort("10.0.0.1", strconv.Itoa(1000+i)))
			}
		}, "too many edges"},
		{"duplicates collapse", func(o *Options) {
			o.Edges = nil
			for range maxEdges + 5 {
				o.Edges = append(o.Edges, "10.0.0.1:443")
			}
		}, ""},
		{"no tunnel id", func(o *Options) { o.TunnelID = "" }, "tunnel ID"},
		{"tunnel id with space", func(o *Options) { o.TunnelID = "tn 1" }, "tunnel ID"},
		{"connector id too long", func(o *Options) { o.ConnectorID = strings.Repeat("c", maxIDLen+1) }, "connector ID"},
		{"no secret", func(o *Options) { o.Secret = "" }, "secret"},
		{"secret too long", func(o *Options) { o.Secret = strings.Repeat("s", maxSecretLen+1) }, "secret"},
		{"service not a url", func(o *Options) { o.Service = "127.0.0.1:8080" }, "service URL"},
		{"service bad scheme", func(o *Options) { o.Service = "ftp://127.0.0.1" }, "service URL"},
		{"service no host", func(o *Options) { o.Service = "http://" }, "service URL"},
		{"service with path", func(o *Options) { o.Service = "https://localhost:8443/base" }, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := ok
			o.Edges = append([]string(nil), ok.Edges...)
			tc.mutate(&o)
			_, err := newRunner(o)
			if tc.err == "" {
				if err != nil {
					t.Fatalf("unexpected error %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want %q", err, tc.err)
			}
		})
	}
}

func TestNewRunnerDefaults(t *testing.T) {
	o := testOptions("127.0.0.1:1", "127.0.0.1:1", "127.0.0.2:1")
	o.ConnectorID, o.MinBackoff, o.MaxBackoff, o.Logger = "", 0, 0, nil
	r, err := newRunner(o)
	if err != nil {
		t.Fatal(err)
	}
	if r.o.MinBackoff != time.Second || r.o.MaxBackoff != 30*time.Second {
		t.Errorf("backoff defaults %v/%v", r.o.MinBackoff, r.o.MaxBackoff)
	}
	if !strings.HasPrefix(r.o.ConnectorID, "c-") || !printable(r.o.ConnectorID, maxIDLen) {
		t.Errorf("generated connector ID %q", r.o.ConnectorID)
	}
	if len(r.edges) != 2 {
		t.Errorf("edges not deduplicated: %v", r.edges)
	}
	o.MinBackoff, o.MaxBackoff = time.Minute, time.Second
	if r, _ = newRunner(o); r.o.MaxBackoff != time.Minute {
		t.Errorf("MaxBackoff below MinBackoff not raised: %v", r.o.MaxBackoff)
	}
}

func TestRunRejectsInvalidOptions(t *testing.T) {
	if err := Run(context.Background(), Options{}); err == nil {
		t.Fatal("Run with no options returned nil")
	}
}

func TestBackoff(t *testing.T) {
	lo, hi := time.Second, 30*time.Second
	top := func(n int64) int64 { return n - 1 }
	bottom := func(int64) int64 { return 0 }
	cases := []struct {
		attempt int
		base    time.Duration // un-jittered delay
	}{
		{0, time.Second}, {1, 2 * time.Second}, {2, 4 * time.Second}, {3, 8 * time.Second},
		{4, 16 * time.Second}, {5, 30 * time.Second}, {6, 30 * time.Second}, {62, 30 * time.Second},
	}
	for _, tc := range cases {
		if got := backoff(tc.attempt, lo, hi, bottom); got != tc.base/2 {
			t.Errorf("attempt %d low = %v, want %v", tc.attempt, got, tc.base/2)
		}
		if got := backoff(tc.attempt, lo, hi, top); got != tc.base-1 {
			t.Errorf("attempt %d high = %v, want %v", tc.attempt, got, tc.base-1)
		}
	}
	// Degenerate bounds do not call randN with n <= 0.
	if got := backoff(3, 1, 1, func(int64) int64 { panic("randN called") }); got != 1 {
		t.Errorf("1ns backoff = %v", got)
	}
	// Real jitter stays in [d/2, d).
	r, _ := newRunner(testOptions("127.0.0.1:1"))
	for range 1000 {
		if d := backoff(2, lo, hi, r.randN); d < 2*time.Second || d >= 4*time.Second {
			t.Fatalf("jittered delay %v outside [2s, 4s)", d)
		}
	}
}

func TestEncodeHello(t *testing.T) {
	b, err := encodeHello(hello{V: 1, TunnelID: "tn_1", Secret: "s", ConnectorID: "c", Version: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"v":1,"tunnel_id":"tn_1","secret":"s","connector_id":"c","version":"dev"}` + "\n"; string(b) != want {
		t.Fatalf("hello = %q, want %q", b, want)
	}
	// The line, newline included, is at most 4 KiB.
	if _, err := encodeHello(hello{V: 1, TunnelID: "t", Secret: strings.Repeat("\x01", 700)}); err == nil {
		t.Fatal("oversized hello (escaped secret) accepted")
	}
}

func TestHelloVersion(t *testing.T) {
	cases := map[string]string{
		"1.2.3":                  "1.2.3",
		"":                       "",
		"1.0 beta\n":             "1.0_beta_",
		"vé":                     "v__",
		strings.Repeat("x", 100): strings.Repeat("x", maxVersionLen),
	}
	for in, want := range cases {
		if got := helloVersion(in); got != want {
			t.Errorf("helloVersion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeReply(t *testing.T) {
	cases := []struct {
		line   string
		ok     bool
		reason string
		err    bool
	}{
		{`{"ok":true}`, true, "", false},
		{`{"ok":false,"error":"authentication failed"}`, false, "authentication failed", false},
		{`{"ok":false}`, false, "no reason given", false},
		{`{"ok":false,"error":"a\u0000b\nc"}`, false, "a?b?c", false},
		{`{"ok":false,"error":"` + strings.Repeat("e", 300) + `"}`, false, strings.Repeat("e", 256), false},
		{`not json`, false, "", true},
	}
	for _, tc := range cases {
		rep, err := decodeReply([]byte(tc.line))
		if (err != nil) != tc.err || rep.OK != tc.ok || rep.Error != tc.reason {
			t.Errorf("%s: got %+v, %v", tc.line, rep, err)
		}
	}
}

// TestHandler checks the local reverse proxy: Host and forwarding headers
// arrive as the edge sent them, the service path is a prefix, and a dead
// service is a 502 from the connector.
func TestHandler(t *testing.T) {
	type seen struct {
		host, path, query string
		header            http.Header
	}
	got := make(chan seen, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Host, r.URL.Path, r.URL.RawQuery, r.Header.Clone()}
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	target, _ := url.Parse(origin.URL + "/base")
	h := newHandler(target, http.DefaultTransport, quietLogger())

	req := httptest.NewRequest(http.MethodGet, "http://app.example.test/x/y?a=1", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Forwarded-Host", "app.example.test")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Forwarded", "for=203.0.113.7")
	req.Header.Set("Connection", "close, X-Hop")
	req.Header.Set("X-Hop", "drop me")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "ok" {
		t.Fatalf("got %d %q", rec.Code, rec.Body)
	}
	s := <-got
	if s.host != "app.example.test" || s.path != "/base/x/y" || s.query != "a=1" {
		t.Errorf("host/path/query = %q %q %q", s.host, s.path, s.query)
	}
	for k, v := range map[string]string{
		"X-Forwarded-For": "203.0.113.7", "X-Forwarded-Host": "app.example.test",
		"X-Forwarded-Proto": "https", "Forwarded": "for=203.0.113.7", "X-Hop": "",
	} {
		if g := s.header.Get(k); g != v {
			t.Errorf("%s = %q, want %q", k, g, v)
		}
	}

	// Without forwarding headers from the edge none are invented.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://app.example.test/", nil))
	s = <-got
	for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
		if v := s.header.Values(k); len(v) != 0 {
			t.Errorf("%s invented: %q", k, v)
		}
	}

	dead, _ := url.Parse("http://127.0.0.1:1")
	rec = httptest.NewRecorder()
	newHandler(dead, http.DefaultTransport, quietLogger()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://a.test/", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "local service unreachable") {
		t.Fatalf("dead service: %d %q", rec.Code, rec.Body)
	}
}

// TestTunnelServesRequests pins the connector's side of the protocol
// against a hand-written edge and serves a request over it.
func TestTunnelServesRequests(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello "+r.Host+" "+r.URL.Path)
	}))
	defer origin.Close()
	e := newFakeEdge(t, nil)
	o := testOptions(e.addr)
	o.Service = origin.URL
	start(t, o, nil)

	h := e.nextHello(t)
	want := hello{V: 1, TunnelID: "tn_1", Secret: "s3cret", ConnectorID: "c-test", Version: helloVersion(Version)}
	if h != want {
		t.Fatalf("hello = %+v, want %+v", h, want)
	}
	cc := e.nextConn(t)
	res, err := get(t, cc, "http://app.test/path")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "hello app.test /path" {
		t.Fatalf("body %q", b)
	}
}

func TestVersionIsSanitized(t *testing.T) {
	defer func(v string) { Version = v }(Version)
	Version = "2.0 (custom build)"
	e := newFakeEdge(t, nil)
	start(t, testOptions(e.addr), nil)
	if h := e.nextHello(t); h.Version != "2.0_(custom_build)" {
		t.Fatalf("version %q", h.Version)
	}
}

// TestRetriesAfterRejection: a refused hello (say the tunnel is not yet in
// the edge's config) is retried with backoff until accepted; Run keeps
// running.
func TestRetriesAfterRejection(t *testing.T) {
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.decide = func(n int, h hello) (reply, string) {
			switch n {
			case 1:
				return reply{Error: "authentication failed"}, ""
			case 2:
				return reply{}, "this is not json\n"
			case 3:
				return reply{}, strings.Repeat("x", maxLineSize+10) // no newline within bounds
			}
			return reply{OK: true}, ""
		}
	})
	var delays []time.Duration
	rn := start(t, testOptions(e.addr), func(r *runner) {
		rand := r.randN
		r.randN = func(n int64) int64 {
			delays = append(delays, time.Duration(n)) // single edge: one goroutine
			return rand(n)
		}
	})
	for range 4 {
		e.nextHello(t)
	}
	e.nextConn(t)
	if err := rn.stop(t); err != nil {
		t.Fatal(err)
	}
	// Three failures: the jitter range doubled each time (10ms, 20ms, 40ms
	// bases; randN gets half of each).
	want := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond}
	if len(delays) < 3 || delays[0] != want[0] || delays[1] != want[1] || delays[2] != want[2] {
		t.Fatalf("jitter ranges %v, want prefix %v", delays, want)
	}
}

// TestReconnectsAfterDrop: an established connection that the edge closes is
// re-established (backoff starts over).
func TestReconnectsAfterDrop(t *testing.T) {
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.after = func(tc *tls.Conn) { _ = tc.Close() }
	})
	start(t, testOptions(e.addr), nil)
	for range 3 {
		e.nextHello(t)
	}
}

// TestDetectsDeadEdge: an edge that stops answering pings is abandoned and
// redialed, instead of the connector waiting on it forever.
func TestDetectsDeadEdge(t *testing.T) {
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.after = func(tc *tls.Conn) {
			// Preface and SETTINGS, then silence: no ACKs, no ping replies.
			_, _ = io.WriteString(tc, http2.ClientPreface)
			_ = http2.NewFramer(tc, nil).WriteSettings()
		}
	})
	start(t, testOptions(e.addr), func(r *runner) {
		r.h2.ReadIdleTimeout = 100 * time.Millisecond
		r.h2.PingTimeout = 100 * time.Millisecond
	})
	e.nextHello(t)
	e.nextHello(t) // redialed after the ping timed out
}

func TestRefusesBadEdges(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*fakeEdge)
		opts      func(*Options)
	}{
		{"untrusted certificate", nil, func(o *Options) { o.RootCAs = otherCert().pool }},
		{"wrong server name", nil, func(o *Options) { o.ServerName = "other.test" }},
		{"no alpn", func(e *fakeEdge) { e.alpn = []string{} }, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var accepted atomic.Int32
			e := newFakeEdge(t, func(e *fakeEdge) {
				if tc.configure != nil {
					tc.configure(e)
				}
				e.decide = func(int, hello) (reply, string) { accepted.Add(1); return reply{OK: true}, "" }
			})
			o := testOptions(e.addr)
			if tc.opts != nil {
				tc.opts(&o)
			}
			start(t, o, nil)
			time.Sleep(200 * time.Millisecond) // several attempts
			e.mu.Lock()
			dials := e.n
			e.mu.Unlock()
			if dials < 2 || accepted.Load() != 0 {
				t.Fatalf("dials %d, hellos sent %d: want retries and no hello (the secret stays home)", dials, accepted.Load())
			}
		})
	}
	// InsecureSkipVerify (development) connects to the untrusted edge.
	e := newFakeEdge(t, nil)
	o := testOptions(e.addr)
	o.RootCAs, o.InsecureSkipVerify = otherCert().pool, true
	start(t, o, nil)
	e.nextConn(t)
}

func TestAttachesToEveryEdge(t *testing.T) {
	e1, e2 := newFakeEdge(t, nil), newFakeEdge(t, nil)
	start(t, testOptions(e1.addr, e2.addr, e1.addr), nil)
	e1.nextConn(t)
	e2.nextConn(t)
	time.Sleep(100 * time.Millisecond)
	for i, e := range []*fakeEdge{e1, e2} {
		e.mu.Lock()
		n := e.n
		e.mu.Unlock()
		if n != 1 {
			t.Errorf("edge %d: %d connections, want 1", i+1, n)
		}
	}
}

// TestGracefulShutdown: when ctx ends the connector sends GOAWAY, finishes
// in-flight requests, and Run returns nil.
func TestGracefulShutdown(t *testing.T) {
	inHandler, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inHandler)
			<-release
		}
		_, _ = io.WriteString(w, "done")
	}))
	defer origin.Close()
	e := newFakeEdge(t, nil)
	o := testOptions(e.addr)
	o.Service = origin.URL
	rn := start(t, o, nil)
	cc := e.nextConn(t)

	type result struct {
		body string
		err  error
	}
	inflight := make(chan result, 1)
	go func() {
		res, err := get(t, cc, "http://g.test/slow")
		if err != nil {
			inflight <- result{err: err}
			return
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		inflight <- result{string(b), err}
	}()
	<-inHandler
	stopped := make(chan error, 1)
	go func() { stopped <- rn.stop(t) }()
	waitFor(t, "GOAWAY", func() bool { return !cc.CanTakeNewRequest() })
	close(release)
	if r := <-inflight; r.err != nil || r.body != "done" {
		t.Fatalf("in-flight request: %q, %v", r.body, r.err)
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the drain")
	}
}

// TestShutdownGraceIsBounded: a request that never finishes does not keep
// Run from returning.
func TestShutdownGraceIsBounded(t *testing.T) {
	inHandler, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(inHandler)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer origin.Close()
	defer close(release)
	e := newFakeEdge(t, nil)
	o := testOptions(e.addr)
	o.Service = origin.URL
	rn := start(t, o, func(r *runner) { r.grace = 100 * time.Millisecond })
	cc := e.nextConn(t)
	inflight := make(chan error, 1)
	go func() {
		res, err := get(t, cc, "http://g.test/")
		if err == nil {
			_, err = io.ReadAll(res.Body)
			res.Body.Close()
		}
		inflight <- err
	}()
	<-inHandler
	begin := time.Now()
	if err := rn.stop(t); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("Run took %v to return", d)
	}
	select {
	case err := <-inflight:
		if err == nil {
			t.Fatal("unfinished request reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request not ended")
	}
}

func TestRunReturnsPromptlyWhileDialing(t *testing.T) {
	// A black-hole edge: the listener accepts (backlog) but never speaks
	// TLS. Cancelling must abort the handshake, not wait 10s.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	rn := start(t, testOptions(ln.Addr().String()), nil)
	time.Sleep(100 * time.Millisecond)
	begin := time.Now()
	if err := rn.stop(t); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Fatalf("Run took %v", d)
	}
}
