package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// completion is one OnComplete call.
type completion struct {
	info   *reqctx.Info
	status int
	bytes  int64
	dur    time.Duration
}

// completions collects OnComplete calls.
type completions struct {
	mu    sync.Mutex
	calls []completion
}

func (c *completions) hook(info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, completion{info, status, bytes, dur})
}

func (c *completions) all() []completion {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]completion(nil), c.calls...)
}

// waitFor polls until n calls were recorded (upgraded requests complete
// asynchronously from the client's point of view).
func (c *completions) waitFor(t *testing.T, n int) []completion {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if got := c.all(); len(got) >= n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d completions, want %d", len(c.all()), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestOnCompleteOncePerRequest(t *testing.T) {
	type scenario struct {
		name      string
		target    string
		header    map[string]string
		next      http.HandlerFunc
		status    int
		code      string
		bytes     int64 // -1: don't check
		zone      string
		panics    uint64
		edgeFault bool
	}
	ok := func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "hello") }
	tests := []scenario{
		{name: "passed to next", target: "http://www.example.com/", next: ok, status: 200, bytes: 5, zone: "example.com"},
		{name: "unknown host", target: "http://nope.test/", next: ok, status: 421, code: "unknown_host", bytes: -1},
		{name: "redirect", target: "http://www.secure.test/", next: ok, status: 301, code: "https_redirect", bytes: -1, zone: "secure.test"},
		{name: "loop", target: "http://www.example.com/", header: map[string]string{"CDN-Loop": "platform"}, next: ok,
			status: 508, code: "loop_detected", bytes: -1, zone: "example.com"},
		{name: "too large", target: "http://www.example.com/" + strings.Repeat("a", DefaultMaxURIBytes), next: ok,
			status: 414, code: "request_too_large", bytes: -1, zone: "example.com"},
		{name: "acme", target: "http://www.secure.test/.well-known/acme-challenge/tok123", next: ok, status: 200,
			bytes: int64(len("tok123.thumbprint")), zone: "secure.test"},
		{name: "recovered panic", target: "http://www.example.com/", next: func(http.ResponseWriter, *http.Request) { panic("boom") },
			status: 502, code: "internal_error", bytes: -1, zone: "example.com", panics: 1, edgeFault: true},
		{name: "panic after writing", target: "http://www.example.com/", next: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, "abc")
			panic("late")
		}, status: 202, bytes: 3, zone: "example.com", panics: 1},
		{name: "next sets an edge fault", target: "http://www.example.com/", next: func(w http.ResponseWriter, r *http.Request) {
			writeEdgeError(w, r, reqctx.From(r.Context()), http.StatusServiceUnavailable, reqctx.ErrPolicyUnavailable)
		}, status: 503, code: "policy_unavailable", bytes: -1, zone: "example.com", edgeFault: true},
		{name: "client gone before an answer", target: "http://www.example.com/", next: func(_ http.ResponseWriter, r *http.Request) {
			reqctx.From(r.Context()).EdgeError = reqctx.ErrClientClosed
		}, status: 499, code: "client_closed", bytes: 0, zone: "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c completions
			rt := newRT(Options{OnComplete: c.hook})
			v := mustBuild(t, rt, ingressConfig())
			r := httptest.NewRequest(http.MethodGet, tt.target, nil)
			for k, val := range tt.header {
				r.Header.Set(k, val)
			}
			w := httptest.NewRecorder()
			v.Ingress(tt.next).ServeHTTP(w, r)

			calls := c.all()
			if len(calls) != 1 {
				t.Fatalf("%d OnComplete calls, want 1", len(calls))
			}
			got := calls[0]
			if got.status != tt.status || got.info.EdgeError != tt.code {
				t.Fatalf("status %d code %q, want %d %q", got.status, got.info.EdgeError, tt.status, tt.code)
			}
			if tt.status != 499 && w.Code != tt.status {
				t.Fatalf("response status %d, hook saw %d", w.Code, got.status)
			}
			if tt.bytes >= 0 && got.bytes != tt.bytes {
				t.Fatalf("bytes %d, want %d", got.bytes, tt.bytes)
			}
			if tt.bytes < 0 && got.bytes != int64(w.Body.Len()) {
				t.Fatalf("bytes %d, body %d", got.bytes, w.Body.Len())
			}
			if got.info.ZoneName != tt.zone || got.info.ConfigRev != 42 || !requestIDRE.MatchString(got.info.ID) {
				t.Fatalf("info zone %q rev %d id %q", got.info.ZoneName, got.info.ConfigRev, got.info.ID)
			}
			if got.dur < 0 {
				t.Fatalf("dur %v", got.dur)
			}
			want := Stats{Requests: 1, Panics: tt.panics}
			if tt.status >= 500 {
				want.Errors5xx = 1
			}
			if tt.code != "" && tt.code != "client_closed" {
				want.EdgeResponses = 1
			}
			if tt.edgeFault {
				want.EdgeErrors = 1
			}
			if s := v.Stats(); s != want {
				t.Fatalf("view stats %+v, want %+v", s, want)
			}
			if s := rt.Stats(); s != want {
				t.Fatalf("runtime stats %+v, want %+v", s, want)
			}
		})
	}
}

func TestOnCompleteAbortHandler(t *testing.T) {
	var c completions
	rt := newRT(Options{OnComplete: c.hook})
	v := mustBuild(t, rt, ingressConfig())
	h := v.Ingress(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		panic(http.ErrAbortHandler)
	}))
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Fatalf("recovered %v, want ErrAbortHandler re-raised", p)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	}()
	if calls := c.all(); len(calls) != 1 || calls[0].status != 200 {
		t.Fatalf("calls %+v", calls)
	}
	if s := rt.Stats(); s.Requests != 1 || s.Panics != 0 {
		t.Fatalf("stats %+v: an abort is not a panic", s)
	}
}

func TestOnCompletePanicIsContained(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	var calls int
	var mu sync.Mutex
	rt := newRT(Options{AccessLog: true, OnComplete: func(*reqctx.Info, int, int64, time.Duration) {
		mu.Lock()
		calls++
		mu.Unlock()
		panic("telemetry bug")
	}})
	v := mustBuild(t, rt, cfg)
	edge := newEdge(t, v)
	for i := 0; i < 3; i++ {
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 200 || decodeEcho(t, r).Origin != "o" {
			t.Fatalf("request %d: status %d", i, r.status)
		}
	}
	// The hook runs after the response was handed to net/http; wait for the
	// last one.
	deadline := time.Now().Add(5 * time.Second)
	for rt.Stats().HookPanics < 3 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	s := rt.Stats()
	if s.HookPanics != 3 || s.Panics != 0 || s.Requests != 3 || v.Stats().HookPanics != 3 {
		t.Fatalf("stats %+v (view %+v)", s, v.Stats())
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 3 {
		t.Fatalf("hook called %d times", calls)
	}
}

func TestOnCompleteEndToEnd(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	var c completions
	edge := newEdge(t, mustBuild(t, newRT(Options{OnComplete: c.hook}), cfg))

	r := get(t, edge.URL, "www.example.com", "/x?y=1")
	calls := c.waitFor(t, 1)
	got := calls[0]
	if got.status != 200 || got.bytes != int64(len(r.body)) || got.info.ID != r.header.Get("X-Edge-Request-ID") {
		t.Fatalf("completion %+v for response %d (%d bytes)", got, r.status, len(r.body))
	}
	if got.info.RouteID != "r1" || got.info.OriginKey != "p1/a" || got.info.EdgeError != "" {
		t.Fatalf("info %+v", got.info)
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(c.all()); n != 1 {
		t.Fatalf("%d completions for one request", n)
	}
}

func TestOnCompleteUpgrade(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				_, _ = io.Copy(conn, br) // echo
			}(conn)
		}
	}()

	var c completions
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "ws", "http://"+ln.Addr().String())))
	rt := newRT(Options{OnComplete: c.hook})
	v := mustBuild(t, rt, cfg)
	edge := newEdge(t, v)

	conn, err := net.Dial("tcp", edge.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET /chat HTTP/1.1\r\nHost: www.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	for _, msg := range []string{"hello", "world"} {
		if _, err := io.WriteString(conn, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != msg {
			t.Fatalf("echo %q: %v", buf, err)
		}
	}
	if n := len(c.all()); n != 0 {
		t.Fatalf("completed while the connection is still relaying (%d calls)", n)
	}
	conn.Close()

	calls := c.waitFor(t, 1)
	got := calls[0]
	if got.status != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", got.status)
	}
	// Both echoes were relayed to the client; the second write is counted
	// right after it completes, so allow for the client being faster.
	if got.bytes < 5 || got.bytes > 10 {
		t.Fatalf("bytes %d, want the relayed 5..10", got.bytes)
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(c.all()); n != 1 {
		t.Fatalf("%d completions for one upgraded request", n)
	}
	if s := v.Stats(); s.Requests != 1 || s.Errors5xx != 0 || s.EdgeResponses != 0 {
		t.Fatalf("stats %+v", s)
	}
}

func TestStatsPerSnapshot(t *testing.T) {
	rt := newRT(Options{})
	cfg := ingressConfig()
	v1 := mustBuild(t, rt, cfg)
	cfg2 := ingressConfig()
	cfg2.Rev = 43
	v2 := mustBuild(t, rt, cfg2)

	// A request that started on v1 is attributed to v1 even if it completes
	// after v2 was built and served traffic.
	release := make(chan struct{})
	started := make(chan struct{})
	slow := v1.Ingress(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusInternalServerError)
	}))
	done := make(chan struct{})
	go func() {
		defer close(done)
		slow.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	}()
	<-started

	fast := v2.Ingress(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for i := 0; i < 3; i++ {
		fast.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	}
	fast.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://nope.test/", nil))
	if s := v1.Stats(); s.Requests != 0 {
		t.Fatalf("v1 counted an unfinished request: %+v", s)
	}
	close(release)
	<-done

	if s := v1.Stats(); s != (Stats{Requests: 1, Errors5xx: 1}) {
		t.Fatalf("v1 %+v", s)
	}
	if s := v2.Stats(); s != (Stats{Requests: 4, EdgeResponses: 1}) {
		t.Fatalf("v2 %+v", s)
	}
	if s := rt.Stats(); s != (Stats{Requests: 5, Errors5xx: 1, EdgeResponses: 1}) {
		t.Fatalf("runtime %+v", s)
	}
}

func TestStatsCountTLSPanics(t *testing.T) {
	rt := newRT(Options{})
	v := mustBuild(t, rt, baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full")}))
	// A corrupt index entry (nil certificate) panics inside certificate
	// selection; the panic must be contained and counted.
	v.certExact["www.example.com"] = []*certEntry{{id: "broken", cert: nil}}
	if _, err := v.getCertificate(helloFor("www.example.com")); err == nil {
		t.Fatal("broken certificate entry selected")
	}
	if s := v.Stats(); s.Panics != 1 || rt.Stats().Panics != 1 {
		t.Fatalf("stats %+v", s)
	}
}
