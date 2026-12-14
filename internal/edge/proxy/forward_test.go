package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/health"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// simpleConfig serves www.example.com (zone mode) via the given pools.
func simpleConfig(mode string, route edgeconfig.Route, pools ...edgeconfig.Pool) *edgeconfig.Config {
	return baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", mode, hostCfg("www.example.com", route))}, pools...)
}

func TestForwardHeaders(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "flexible",
		hostCfg("www.example.com", routeCfg("r1", "/", "p1")),
		hostCfg("override.example.com", edgeconfig.Route{ID: "r2", PathPrefix: "/", Pools: []string{"p1"}, HostHeader: "origin.internal"}),
	)}, poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
	v := mustBuild(t, newRT(Options{}), cfg)
	edge := newEdge(t, v)

	raw := "GET /path/x?q=1&r=%20 HTTP/1.1\r\n" +
		"Host: www.example.com\r\n" +
		"X-Forwarded-For: 1.1.1.1, 2.2.2.2\r\n" +
		"X-Forwarded-For: 3.3.3.3\r\n" +
		"X-Forwarded-Host: spoofed.test\r\n" +
		"X-Forwarded-Proto: spoofed\r\n" +
		"Forwarded: for=6.6.6.6\r\n" +
		"CDN-Loop: other-cdn\r\n" +
		"Connection: X-Hop, keep-alive\r\n" +
		"X-Hop: secret\r\n" +
		"Keep-Alive: timeout=5\r\n" +
		"Proxy-Connection: keep-alive\r\n" +
		"X-Edge-Client-IP: 6.6.6.6\r\n" +
		"X-Edge-Whatever: spoofed\r\n" +
		"X-Custom: kept\r\n" +
		"\r\n"
	resp, body := rawExchange(t, edge.Listener.Addr().String(), raw)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	e := decodeEcho(t, response{status: 200, body: body})
	h := http.Header(e.Header)

	checks := []struct{ name, got, want string }{
		{"Host", e.Host, "www.example.com"},
		{"URI", e.URI, "/path/x?q=1&r=%20"},
		{"X-Forwarded-For", strings.Join(h.Values("X-Forwarded-For"), ","), "1.1.1.1, 2.2.2.2, 3.3.3.3, 127.0.0.1"},
		{"X-Forwarded-Host", h.Get("X-Forwarded-Host"), "www.example.com"},
		{"X-Forwarded-Proto", h.Get("X-Forwarded-Proto"), "http"},
		{"Forwarded", h.Get("Forwarded"), ""},
		{"CDN-Loop", strings.Join(h.Values("Cdn-Loop"), ","), "other-cdn,platform"},
		{"X-Hop", h.Get("X-Hop"), ""},
		{"Keep-Alive", h.Get("Keep-Alive"), ""},
		{"Proxy-Connection", h.Get("Proxy-Connection"), ""},
		{"X-Edge-Client-IP", h.Get("X-Edge-Client-IP"), "127.0.0.1"},
		{"X-Edge-Whatever", h.Get("X-Edge-Whatever"), ""},
		{"X-Edge-Request-ID", h.Get("X-Edge-Request-ID"), resp.Header.Get("X-Edge-Request-ID")},
		{"X-Custom", h.Get("X-Custom"), "kept"},
		// Response side.
		{"resp X-Origin", resp.Header.Get("X-Origin"), "o"},
		{"resp X-Edge-Spoofed", resp.Header.Get("X-Edge-Spoofed"), ""},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if !requestIDRE.MatchString(resp.Header.Get("X-Edge-Request-ID")) || len(resp.Header.Values("X-Edge-Request-ID")) != 1 {
		t.Errorf("response X-Edge-Request-ID = %v", resp.Header.Values("X-Edge-Request-ID"))
	}

	// Host override: Host changes, X-Forwarded-Host keeps the visitor host.
	r := get(t, edge.URL, "override.example.com", "/")
	e = decodeEcho(t, r)
	if e.Host != "origin.internal" || http.Header(e.Header).Get("X-Forwarded-Host") != "override.example.com" {
		t.Fatalf("override: Host %q X-Forwarded-Host %q", e.Host, http.Header(e.Header).Get("X-Forwarded-Host"))
	}
}

func TestSSLModes(t *testing.T) {
	originCA := newTestCA(t, "origin ca")
	otherCA := newTestCA(t, "other ca")
	certFor := func(ca *testCA, names ...string) *tls.Certificate {
		c := ca.tlsCert(t, leafOpts{dns: names})
		return &c
	}
	tests := []struct {
		name       string
		mode       string
		tlsOrigin  bool
		cert       *tls.Certificate // nil = httptest's self-signed
		hostHeader string
		status     int
		code       string
		wantSNI    string
		wantHost   string
	}{
		{name: "off uses http", mode: "off", status: 200, wantHost: "www.example.com"},
		{name: "flexible uses http", mode: "flexible", status: 200, wantHost: "www.example.com"},
		{name: "full accepts an untrusted cert", mode: "full", tlsOrigin: true, status: 200, wantSNI: "www.example.com", wantHost: "www.example.com"},
		{name: "full sends the override as SNI", mode: "full", tlsOrigin: true, hostHeader: "origin.example.net", status: 200, wantSNI: "origin.example.net", wantHost: "origin.example.net"},
		{name: "strict with a trusted cert", mode: "strict", tlsOrigin: true, cert: certFor(originCA, "www.example.com"), status: 200, wantSNI: "www.example.com", wantHost: "www.example.com"},
		{name: "strict verifies the override name", mode: "strict", tlsOrigin: true, cert: certFor(originCA, "origin.example.net"), hostHeader: "origin.example.net", status: 200, wantSNI: "origin.example.net", wantHost: "origin.example.net"},
		{name: "strict rejects an untrusted CA", mode: "strict", tlsOrigin: true, cert: certFor(otherCA, "www.example.com"), status: 502, code: "origin_tls_invalid"},
		{name: "strict rejects a wrong name", mode: "strict", tlsOrigin: true, cert: certFor(originCA, "other.test"), status: 502, code: "origin_tls_invalid"},
		{name: "strict rejects httptest self-signed", mode: "strict", tlsOrigin: true, status: 502, code: "origin_tls_invalid"},
		{name: "full against a plaintext origin fails", mode: "full", tlsOrigin: false, status: 502, code: "origin_tls_invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var origin *echoServer
			if tt.tlsOrigin {
				origin = newTLSEchoOrigin(t, "o", tt.cert)
			} else {
				origin = newEchoOrigin(t, "o")
			}
			route := edgeconfig.Route{ID: "r1", PathPrefix: "/", Pools: []string{"p1"}, HostHeader: tt.hostHeader}
			cfg := simpleConfig(tt.mode, route, poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
			v := mustBuild(t, newRT(Options{OriginRootCAs: originCA.pool}), cfg)
			edge := newEdge(t, v)
			r := get(t, edge.URL, "www.example.com", "/")
			if r.status != tt.status {
				t.Fatalf("status %d, want %d: %s", r.status, tt.status, r.body)
			}
			if tt.code != "" {
				if got := r.header.Get("X-Edge-Error"); got != tt.code {
					t.Fatalf("X-Edge-Error = %q, want %q", got, tt.code)
				}
				return
			}
			e := decodeEcho(t, r)
			if e.TLS != tt.tlsOrigin || e.SNI != tt.wantSNI || e.Host != tt.wantHost {
				t.Fatalf("origin saw tls=%v sni=%q host=%q, want %v %q %q", e.TLS, e.SNI, e.Host, tt.tlsOrigin, tt.wantSNI, tt.wantHost)
			}
		})
	}
}

func TestIPOriginOverTLSSendsHostAsSNI(t *testing.T) {
	// The visitor host is an IP literal: no SNI is sent (Go derives none).
	origin := newTLSEchoOrigin(t, "o", nil)
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full",
		hostCfg("www.example.com", edgeconfig.Route{ID: "r", PathPrefix: "/", Pools: []string{"p1"}, HostHeader: "127.0.0.1"}))},
		poolCfg("p1", "", originAt(t, "a", origin.URL)))
	edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
	e := decodeEcho(t, get(t, edge.URL, "www.example.com", "/"))
	if e.SNI != "" || e.Host != "127.0.0.1" {
		t.Fatalf("sni=%q host=%q", e.SNI, e.Host)
	}
}

func TestOriginTimeout(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(origin.Close)
	t.Cleanup(func() { close(release) })

	pv := newFakePassive()
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	v := mustBuild(t, newRT(Options{ResponseHeaderTimeout: 100 * time.Millisecond, Passive: pv}), cfg)
	edge := newEdge(t, v)
	start := time.Now()
	r := get(t, edge.URL, "www.example.com", "/")
	if r.status != 504 || r.header.Get("X-Edge-Error") != "origin_timeout" {
		t.Fatalf("status %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	if recs := pv.records(); len(recs) != 1 || recs[0].ok {
		t.Fatalf("passive records %v, want one failure", recs)
	}
}

func TestFailover(t *testing.T) {
	a1, a2, b1 := newEchoOrigin(t, "a1"), newEchoOrigin(t, "a2"), newEchoOrigin(t, "b1")
	tests := []struct {
		name     string
		down     []string // active health
		ejected  []string // passive health
		min1     int      // p1 min_healthy
		pools    []string
		want     []string // acceptable serving origins
		failOpen bool
	}{
		{name: "first pool healthy", want: []string{"a1", "a2"}},
		{name: "first pool down", down: []string{"p1/a1", "p1/a2"}, want: []string{"b1"}},
		{name: "ejected counts as down", ejected: []string{"p1/a1"}, down: []string{"p1/a2"}, want: []string{"b1"}},
		{name: "below min_healthy fails over", down: []string{"p1/a2"}, min1: 2, want: []string{"b1"}},
		{name: "one healthy is enough at min 1", down: []string{"p1/a1"}, want: []string{"a2"}},
		{name: "all down fails open on the first pool", down: []string{"p1/a1", "p1/a2", "p2/b1"}, want: []string{"a1", "a2"}, failOpen: true},
		{name: "fail open skips empty pools", down: []string{"p1/a1", "p1/a2", "p2/b1"}, pools: []string{"empty", "p2", "p1"}, want: []string{"b1"}, failOpen: true},
		{name: "unknown and empty pools skipped", down: []string{"p1/a1", "p1/a2"}, pools: []string{"nope", "empty", "p1", "p2"}, want: []string{"b1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pools := tt.pools
			if pools == nil {
				pools = []string{"p1", "p2"}
			}
			p1 := poolCfg("p1", "round_robin", originAt(t, "a1", a1.URL), originAt(t, "a2", a2.URL))
			if tt.min1 > 0 {
				p1.MinHealthy = tt.min1
			}
			cfg := simpleConfig("flexible", routeCfg("r1", "/", pools...), p1,
				poolCfg("p2", "round_robin", originAt(t, "b1", b1.URL)), poolCfg("empty", "round_robin"))
			var logs logBuffer
			v := mustBuild(t, newRT(Options{Health: newFakeHealth(tt.down...), Passive: newFakePassive(tt.ejected...),
				AccessLog: true, Logger: newJSONLogger(&logs)}), cfg)
			edge := newEdge(t, v)
			for i := 0; i < 4; i++ {
				r := get(t, edge.URL, "www.example.com", "/")
				if r.status != 200 {
					t.Fatalf("status %d: %s", r.status, r.body)
				}
				if got := r.header.Get("X-Origin"); !slices.Contains(tt.want, got) {
					t.Fatalf("served by %s, want one of %v", got, tt.want)
				}
			}
			// The access log records the pool and origin actually used.
			for _, l := range accessLines(t, logs.String()) {
				origin, _ := l["origin"].(string)
				if !slices.ContainsFunc(tt.want, func(n string) bool { return strings.HasSuffix(origin, "/"+n) }) {
					t.Fatalf("access log origin %q", origin)
				}
			}
		})
	}
}

func TestNoOrigins(t *testing.T) {
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "empty", "unknown"), poolCfg("empty", "round_robin"))
	v := mustBuild(t, newRT(Options{}), cfg)
	w := httptest.NewRecorder()
	v.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	assertEdgeError(t, w, http.StatusServiceUnavailable, "no_origins")
}

func TestRetryOnDialFailure(t *testing.T) {
	dead := closedPortURL(t)
	dead2 := closedPortURL(t)
	weighted := func(o edgeconfig.Origin, w int) edgeconfig.Origin { o.Weight = w; return o }

	t.Run("same pool", func(t *testing.T) {
		live := newEchoOrigin(t, "live")
		pv := newFakePassive()
		cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"),
			poolCfg("p1", "round_robin", weighted(originAt(t, "dead", dead), 10), originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{Passive: pv}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 200 || r.header.Get("X-Origin") != "live" {
			t.Fatalf("status %d origin %q: %s", r.status, r.header.Get("X-Origin"), r.body)
		}
		want := []recordCall{{2, "p1/dead", false}, {2, "p1/live", true}}
		if got := pv.records(); !slices.Equal(got, want) {
			t.Fatalf("passive records %v, want %v", got, want)
		}
	})

	t.Run("falls through to the next pool", func(t *testing.T) {
		live := newEchoOrigin(t, "live")
		cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1", "p2"),
			poolCfg("p1", "", originAt(t, "dead", dead)), poolCfg("p2", "", originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 200 || r.header.Get("X-Origin") != "live" {
			t.Fatalf("status %d origin %q", r.status, r.header.Get("X-Origin"))
		}
	})

	t.Run("only once", func(t *testing.T) {
		live := newEchoOrigin(t, "live")
		cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"),
			poolCfg("p1", "round_robin", weighted(originAt(t, "dead", dead), 10), weighted(originAt(t, "dead2", dead2), 5), originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_unreachable" || live.hits.Load() != 0 {
			t.Fatalf("status %d %q live hits %d", r.status, r.header.Get("X-Edge-Error"), live.hits.Load())
		}
	})

	t.Run("not with a body", func(t *testing.T) {
		live := newEchoOrigin(t, "live")
		cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"),
			poolCfg("p1", "round_robin", weighted(originAt(t, "dead", dead), 10), originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := do(t, plainClient, http.MethodPost, edge.URL+"/", "www.example.com", nil, strings.NewReader("payload"))
		if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_unreachable" || live.hits.Load() != 0 {
			t.Fatalf("status %d %q live hits %d", r.status, r.header.Get("X-Edge-Error"), live.hits.Load())
		}
	})

	t.Run("no alternative", func(t *testing.T) {
		cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "dead", dead)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_unreachable" {
			t.Fatalf("status %d %q", r.status, r.header.Get("X-Edge-Error"))
		}
	})
}

func TestPassiveEjection(t *testing.T) {
	var badHits atomic.Int64
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badHits.Add(1)
		w.Header().Set("X-Origin", "bad")
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(bad.Close)
	good := newEchoOrigin(t, "good")

	outlier := edgeconfig.Outlier{ConsecutiveFailures: 2, BaseEjection: edgeconfig.Duration(time.Minute), MaxEjectedPercent: 50}

	t.Run("bad origin ejected", func(t *testing.T) {
		badHits.Store(0)
		p := poolCfg("p1", "round_robin", originAt(t, "bad", bad.URL), originAt(t, "good", good.URL))
		p.Outlier = outlier
		out := health.NewOutliers(nil)
		edge := newEdge(t, mustBuild(t, newRT(Options{Passive: out}), simpleConfig("flexible", routeCfg("r1", "/", "p1"), p)))
		statuses := map[int]int{}
		for i := 0; i < 20; i++ {
			statuses[get(t, edge.URL, "www.example.com", "/").status]++
		}
		if badHits.Load() != 2 || statuses[502] != 2 || statuses[200] != 18 {
			t.Fatalf("bad hits %d statuses %v", badHits.Load(), statuses)
		}
		if !out.Ejected("p1/bad") || out.Ejected("p1/good") {
			t.Fatal("wrong ejection state")
		}
	})

	t.Run("max ejected percent caps ejection", func(t *testing.T) {
		bad2 := httptest.NewServer(bad.Config.Handler)
		t.Cleanup(bad2.Close)
		p := poolCfg("p1", "round_robin", originAt(t, "bad1", bad.URL), originAt(t, "bad2", bad2.URL))
		p.Outlier = outlier
		out := health.NewOutliers(nil)
		edge := newEdge(t, mustBuild(t, newRT(Options{Passive: out}), simpleConfig("flexible", routeCfg("r1", "/", "p1"), p)))
		for i := 0; i < 20; i++ {
			// Origin 502s are passed through, not replaced by an edge error.
			if r := get(t, edge.URL, "www.example.com", "/"); r.status != 502 || r.header.Get("X-Edge-Error") != "" {
				t.Fatalf("status %d edge error %q", r.status, r.header.Get("X-Edge-Error"))
			}
		}
		n := 0
		for _, k := range []string{"p1/bad1", "p1/bad2"} {
			if out.Ejected(k) {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%d of 2 ejected, cap is 50%%", n)
		}
	})
}

func TestWebSocketEndToEnd(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sawUpgrade := make(chan string, 1)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				sawUpgrade <- req.Header.Get("Upgrade") + "|" + req.Header.Get("Connection") + "|" + req.Host
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Edge-Leak: 1\r\n\r\n")
				_, _ = io.Copy(conn, br) // echo
			}(conn)
		}
	}()

	var logs logBuffer
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "ws", "http://"+ln.Addr().String())))
	v := mustBuild(t, newRT(Options{AccessLog: true, Logger: newJSONLogger(&logs)}), cfg)
	edge := newEdge(t, v)

	conn, err := net.Dial("tcp", edge.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "GET /chat HTTP/1.1\r\nHost: www.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !requestIDRE.MatchString(resp.Header.Get("X-Edge-Request-ID")) || resp.Header.Get("X-Edge-Leak") != "" {
		t.Fatalf("101 headers %v", resp.Header)
	}
	if got := <-sawUpgrade; got != "websocket|Upgrade|www.example.com" {
		t.Fatalf("origin saw %q", got)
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
	conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		lines := accessLines(t, logs.String())
		if len(lines) == 1 {
			if lines[0]["status"] != float64(101) {
				t.Fatalf("access log status %v", lines[0]["status"])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no access log line for the upgraded request:\n%s", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStreamingFlush(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		case <-time.After(10 * time.Second):
		}
		_, _ = io.WriteString(w, "data: two\n\n")
	}))
	t.Cleanup(origin.Close)

	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	edge := newEdge(t, mustBuild(t, newRT(Options{AccessLog: true, Logger: quietLogger()}), cfg))

	req, _ := http.NewRequest(http.MethodGet, edge.URL+"/events", nil)
	req.Host = "www.example.com"
	resp, err := plainClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		l, _ := br.ReadString('\n')
		first <- l
	}()
	select {
	case l := <-first:
		if l != "data: one\n" {
			t.Fatalf("first line %q", l)
		}
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("first event not flushed through the edge")
	}
	close(release)
	rest, _ := io.ReadAll(br)
	if string(rest) != "\ndata: two\n\n" {
		t.Fatalf("rest %q", rest)
	}
}

func TestTunnelOrigins(t *testing.T) {
	origin := newEchoOrigin(t, "behind-tunnel")
	dialer := &net.Dialer{}
	tunnelRT := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}}
	t.Cleanup(tunnelRT.CloseIdleConnections)
	var asked []string
	tunnels := func(id string) (http.RoundTripper, bool) {
		asked = append(asked, id)
		if id == "t1" {
			return tunnelRT, true
		}
		return nil, false
	}
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "strict",
		hostCfg("www.example.com", routeCfg("r1", "/", "p1")),
		hostCfg("down.example.com", routeCfg("r2", "/", "p2")))},
		poolCfg("p1", "", edgeconfig.Origin{Name: "t", Address: "tunnel:t1"}),
		poolCfg("p2", "", edgeconfig.Origin{Name: "t", Address: "tunnel:t2"}))

	edge := newEdge(t, mustBuild(t, newRT(Options{Tunnels: tunnels}), cfg))
	r := get(t, edge.URL, "www.example.com", "/x")
	if r.status != 200 || r.header.Get("X-Origin") != "behind-tunnel" {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	if e := decodeEcho(t, r); e.Host != "www.example.com" || e.URI != "/x" {
		t.Fatalf("origin saw host %q uri %q", e.Host, e.URI)
	}
	r = get(t, edge.URL, "down.example.com", "/")
	if r.status != 502 || r.header.Get("X-Edge-Error") != "tunnel_unavailable" {
		t.Fatalf("disconnected tunnel: %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	if !slices.Equal(asked, []string{"t1", "t2"}) {
		t.Fatalf("tunnels asked %v", asked)
	}

	// No tunnel provider at all.
	edge = newEdge(t, mustBuild(t, newRT(Options{}), cfg))
	r = get(t, edge.URL, "www.example.com", "/")
	if r.status != 502 || r.header.Get("X-Edge-Error") != "tunnel_unavailable" {
		t.Fatalf("no provider: %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
}

// errNotConnected mirrors tunnel.ErrNotConnected: the tunnel transport
// reports a tunnel whose connectors cannot take a request as a failed dial.
var errNotConnected = errors.New("tunnel: no connector connection available")

func TestTunnelNotConnectedAfterLookup(t *testing.T) {
	origin := newEchoOrigin(t, "behind-t2")
	dialer := &net.Dialer{}
	up := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", origin.Listener.Addr().String())
	}}
	t.Cleanup(up.CloseIdleConnections)
	// t1's connector went away between the lookup and the round trip.
	gone := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, &net.OpError{Op: "dial", Net: "tunnel", Err: errNotConnected}
	})
	tunnels := func(id string) (http.RoundTripper, bool) {
		if id == "t2" {
			return up, true
		}
		return gone, true
	}
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full",
		hostCfg("www.example.com", routeCfg("r1", "/", "p1")),
		hostCfg("one.example.com", routeCfg("r2", "/", "p2")))},
		poolCfg("p1", "round_robin", edgeconfig.Origin{Name: "a", Address: "tunnel:t1"}, edgeconfig.Origin{Name: "b", Address: "tunnel:t2"}),
		poolCfg("p2", "", edgeconfig.Origin{Name: "a", Address: "tunnel:t1"}))
	pv := newFakePassive()
	var c completions
	edge := newEdge(t, mustBuild(t, newRT(Options{Tunnels: tunnels, Passive: pv, OnComplete: c.hook}), cfg))

	// A bodyless request is retried on the other tunnel origin, whichever
	// round-robin picks first.
	for i := 0; i < 2; i++ {
		if r := get(t, edge.URL, "www.example.com", "/"); r.status != 200 || r.header.Get("X-Origin") != "behind-t2" {
			t.Fatalf("request %d: %d %q", i, r.status, r.header.Get("X-Edge-Error"))
		}
	}
	// No alternative: 502 tunnel_unavailable, a failure of that origin.
	r := get(t, edge.URL, "one.example.com", "/")
	if r.status != 502 || r.header.Get("X-Edge-Error") != "tunnel_unavailable" {
		t.Fatalf("not connected: %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	calls := c.waitFor(t, 3)
	if last := calls[2]; last.status != 502 || last.info.EdgeError != reqctx.ErrTunnelUnavailable || last.info.OriginKey != "p2/a" {
		t.Fatalf("completion %d %q %q", last.status, last.info.EdgeError, last.info.OriginKey)
	}
	recs := pv.records()
	if n := len(recs); n < 3 || recs[n-1] != (recordCall{1, "p2/a", false}) {
		t.Fatalf("passive records %v", recs)
	}
}

func TestClientGone(t *testing.T) {
	arrived := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-r.Context().Done()
	}))
	t.Cleanup(origin.Close)
	pv := newFakePassive()
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	v := mustBuild(t, newRT(Options{Passive: pv}), cfg)

	ctx, cancel := context.WithCancel(context.Background())
	info := &reqctx.Info{ID: "0123456789abcdef"}
	r := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil).WithContext(reqctx.With(ctx, info))
	w := httptest.NewRecorder()
	go func() { <-arrived; cancel() }()
	v.Router(v.Forwarder()).ServeHTTP(w, r)
	if w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatalf("wrote a response to a gone client: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	if info.EdgeError != "client_closed" || info.OriginKey != "p1/a" || info.PoolID != "p1" {
		t.Fatalf("info %+v", info)
	}
	if recs := pv.records(); len(recs) != 0 {
		t.Fatalf("client disconnect blamed on the origin: %v", recs)
	}
}

func TestInflightCountersSettle(t *testing.T) {
	a, b := newEchoOrigin(t, "a"), newEchoOrigin(t, "b")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"),
		poolCfg("p1", "least_requests", originAt(t, "a", a.URL), originAt(t, "b", b.URL)))
	rt := newRT(Options{})
	edge := newEdge(t, mustBuild(t, rt, cfg))
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 10; j++ {
				req, _ := http.NewRequest(http.MethodGet, edge.URL+"/", nil)
				req.Host = "www.example.com"
				if resp, err := plainClient.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	if a.hits.Load()+b.hits.Load() != 80 || a.hits.Load() == 0 || b.hits.Load() == 0 {
		t.Fatalf("hits a=%d b=%d", a.hits.Load(), b.hits.Load())
	}
	for _, k := range []string{"p1/a", "p1/b"} {
		if n := rt.counter(k).Load(); n != 0 {
			t.Fatalf("%s in-flight = %d after all requests finished", k, n)
		}
	}
}

func TestBalancingThroughTheEdge(t *testing.T) {
	a, b := newEchoOrigin(t, "a"), newEchoOrigin(t, "b")
	for _, strat := range []string{"round_robin", "random", "ip_hash", "least_requests"} {
		t.Run(strat, func(t *testing.T) {
			a.hits.Store(0)
			b.hits.Store(0)
			oa, ob := originAt(t, "a", a.URL), originAt(t, "b", b.URL)
			oa.Weight = 3
			cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", strat, oa, ob))
			edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
			for i := 0; i < 40; i++ {
				if r := get(t, edge.URL, "www.example.com", "/"); r.status != 200 {
					t.Fatalf("status %d", r.status)
				}
			}
			switch strat {
			case "round_robin":
				if a.hits.Load() != 30 || b.hits.Load() != 10 {
					t.Fatalf("a=%d b=%d, want 30/10", a.hits.Load(), b.hits.Load())
				}
			case "ip_hash":
				// One client IP: every request sticks to one origin.
				if a.hits.Load() != 40 && b.hits.Load() != 40 {
					t.Fatalf("a=%d b=%d, want all on one", a.hits.Load(), b.hits.Load())
				}
			default:
				if a.hits.Load()+b.hits.Load() != 40 {
					t.Fatalf("a=%d b=%d", a.hits.Load(), b.hits.Load())
				}
			}
		})
	}
}

func TestTransportCache(t *testing.T) {
	rt := newRT(Options{})
	k1 := transportKey{scheme: "https", sni: "a.test", verify: true}
	if rt.transport(k1, nil) != rt.transport(k1, nil) {
		t.Fatal("same key, different transports")
	}
	if rt.transport(k1, nil) == rt.transport(transportKey{scheme: "https", sni: "b.test", verify: true}, nil) {
		t.Fatal("different SNI shares a transport")
	}
	if rt.transport(k1, nil) == rt.transport(transportKey{scheme: "https", sni: "a.test", verify: false}, nil) {
		t.Fatal("verify and no-verify share a transport")
	}
	tr := rt.transport(k1, nil)
	if tr.TLSClientConfig.ServerName != "a.test" || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("tls config %+v", tr.TLSClientConfig)
	}
	if tr.ForceAttemptHTTP2 || tr.MaxIdleConnsPerHost != 64 || tr.IdleConnTimeout != 90*time.Second || tr.ResponseHeaderTimeout != defaultResponseHeaderTimeout {
		t.Fatal("transport settings")
	}
	// Bounded: a flood of distinct SNIs (e.g. via a wildcard host) cannot
	// grow the cache without limit.
	for i := 0; i < 3*maxTransports; i++ {
		rt.transport(transportKey{scheme: "https", sni: fmt.Sprintf("h%d.test", i)}, nil)
	}
	n := 0
	rt.transports.Range(func(any, any) bool { n++; return true })
	rt.tmu.Lock()
	count := rt.tcount
	rt.tmu.Unlock()
	if n > maxTransports || n != count {
		t.Fatalf("%d transports cached (count %d), limit %d", n, count, maxTransports)
	}
	rt.CloseIdleConnections()
}

func TestClassifyError(t *testing.T) {
	tests := []struct {
		err    error
		status int
		code   string
	}{
		{context.DeadlineExceeded, 504, "origin_timeout"},
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, 504, "origin_timeout"},
		{&net.OpError{Op: "dial", Err: fmt.Errorf("connection refused")}, 502, "origin_unreachable"},
		{&tls.CertificateVerificationError{Err: fmt.Errorf("x")}, 502, "origin_tls_invalid"},
		{fmt.Errorf("wrapped: %w", &tunnelError{id: "x"}), 502, "origin_unreachable"},
		{io.ErrUnexpectedEOF, 502, "origin_unreachable"},
	}
	for _, tt := range tests {
		if s, c := classifyError(tt.err, false, nil); s != tt.status || c != tt.code {
			t.Errorf("%v: %d %s, want %d %s", tt.err, s, c, tt.status, tt.code)
		}
	}
	// Tunnel origins: whatever did not reach a connector is
	// tunnel_unavailable; other failures keep their codes.
	tunnelTests := []struct {
		err    error
		status int
		code   string
	}{
		{&tunnelError{id: "x"}, 502, "tunnel_unavailable"},
		{&net.OpError{Op: "dial", Net: "tunnel", Err: errNotConnected}, 502, "tunnel_unavailable"},
		{fmt.Errorf("wrapped: %w", &net.OpError{Op: "dial", Net: "tunnel", Err: errNotConnected}), 502, "tunnel_unavailable"},
		{timeoutErr{}, 504, "origin_timeout"},
		{io.ErrUnexpectedEOF, 502, "origin_unreachable"},
	}
	for _, tt := range tunnelTests {
		if s, c := classifyError(tt.err, true, nil); s != tt.status || c != tt.code {
			t.Errorf("tunnel %v: %d %s, want %d %s", tt.err, s, c, tt.status, tt.code)
		}
	}
	if !isDialError(&net.OpError{Op: "dial", Err: fmt.Errorf("x")}) || isDialError(&net.OpError{Op: "read", Err: fmt.Errorf("x")}) ||
		!isDialError(&tunnelError{id: "x"}) || isDialError(io.EOF) {
		t.Fatal("isDialError")
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// The health package's types plug straight into the proxy's interfaces.
var (
	_ HealthView = (*health.Checker)(nil)
	_ Passive    = (*health.Outliers)(nil)
)
