package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// The policy of the zones that have one in hstsConfig, and its rendering.
var (
	hstsPolicy = &edgeconfig.HSTS{MaxAge: 31536000, IncludeSubdomains: true}
	hstsP      = "max-age=31536000; includeSubDomains"
	originSTS  = "max-age=5" // what the test origins send
)

func TestHSTSValue(t *testing.T) {
	tests := []struct {
		h    *edgeconfig.HSTS
		want string
		warn string
	}{
		{nil, "", ""},
		{&edgeconfig.HSTS{MaxAge: 31536000}, "max-age=31536000", ""},
		{&edgeconfig.HSTS{MaxAge: 31536000, IncludeSubdomains: true}, "max-age=31536000; includeSubDomains", ""},
		{&edgeconfig.HSTS{MaxAge: 63072000, IncludeSubdomains: true, Preload: true}, "max-age=63072000; includeSubDomains; preload", ""},
		{&edgeconfig.HSTS{MaxAge: 0}, "max-age=0", ""},
		{&edgeconfig.HSTS{MaxAge: -1, IncludeSubdomains: true}, "",
			"zone example.com: hsts max_age -1 is negative; Strict-Transport-Security left unchanged"},
		{&edgeconfig.HSTS{MaxAge: 63072001, Preload: true}, "max-age=63072000; preload",
			"zone example.com: hsts max_age 63072001 exceeds 63072000; using 63072000"},
	}
	for _, tt := range tests {
		cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full", hostCfg("www.example.com", routeCfg("r1", "/", "p1")))},
			poolCfg("p1", "round_robin", edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}))
		cfg.Zones[0].Settings.HSTS = tt.h
		v := mustBuild(t, newRT(Options{}), cfg)
		if got := v.zones["example.com"].hsts; got != tt.want {
			t.Errorf("%+v: value %q, want %q", tt.h, got, tt.want)
		}
		ws := v.Warnings()
		switch {
		case tt.warn == "" && len(ws) != 0:
			t.Errorf("%+v: warnings %q", tt.h, ws)
		case tt.warn != "" && !slices.Equal(ws, []string{tt.warn}):
			t.Errorf("%+v: warnings %q, want %q", tt.h, ws, tt.warn)
		}
	}
}

// hstsConfig: example.com (flexible, policy P) with www, *.example.com,
// empty (a pool without origins), down (an origin that refuses); redir.test
// (always_use_https, policy P); nows.test (websockets off, policy P);
// other.test (no policy). origin is the URL of every working origin.
func hstsConfig(t testing.TB, origin string) *edgeconfig.Config {
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "flexible",
			hostCfg("www.example.com", routeCfg("r1", "/", "p1")),
			hostCfg("*.example.com", routeCfg("r2", "/", "p1")),
			hostCfg("empty.example.com", routeCfg("r3", "/", "p0")),
			hostCfg("down.example.com", routeCfg("r4", "/", "p2")),
		),
		zoneCfg("z2", "redir.test", "flexible", hostCfg("www.redir.test", routeCfg("r5", "/", "p1"))),
		zoneCfg("z3", "nows.test", "flexible", hostCfg("www.nows.test", routeCfg("r6", "/", "p1"))),
		zoneCfg("z4", "other.test", "flexible", hostCfg("www.other.test", routeCfg("r7", "/", "p1"))),
	},
		poolCfg("p0", "round_robin"),
		poolCfg("p1", "round_robin", originAt(t, "a", origin)),
		poolCfg("p2", "round_robin", originAt(t, "b", closedPortURL(t))),
	)
	for _, i := range []int{0, 1, 2} {
		cfg.Zones[i].Settings.HSTS = hstsPolicy
	}
	cfg.Zones[1].Settings.AlwaysUseHTTPS = true
	cfg.Zones[2].Settings.WebSockets = false
	cfg.HTTPChallenges = []edgeconfig.HTTPChallenge{{Host: "www.example.com", Token: "tok", KeyAuth: "tok.thumb"}}
	return cfg
}

// overTLS marks r as received over TLS with server name sni.
func overTLS(r *http.Request, sni string) *http.Request {
	r.TLS = &tls.ConnectionState{ServerName: sni, HandshakeComplete: true, Version: tls.VersionTLS13}
	return r
}

// stsStage answers 200 with the origin's Strict-Transport-Security, as a
// proxied or cached response would carry it.
var stsStage = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(headerSTS, originSTS)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok")
})

func wantSTS(t *testing.T, what string, h http.Header, want ...string) {
	t.Helper()
	if got := h.Values(headerSTS); !slices.Equal(got, want) {
		t.Fatalf("%s: Strict-Transport-Security %q, want %q", what, got, want)
	}
}

// Ingress decides who owns the header: a zone with a policy (its value over
// TLS on a connection of the zone, none otherwise), or nobody (untouched).
func TestHSTSIngress(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), hstsConfig(t, "http://127.0.0.1:1"))
	tests := []struct {
		name   string
		req    *http.Request
		status int
		want   []string
	}{
		{"https, same host", overTLS(httptest.NewRequest("GET", "http://www.example.com/", nil), "www.example.com"), 200, []string{hstsP}},
		{"https, wildcard host", overTLS(httptest.NewRequest("GET", "http://a.example.com/", nil), "a.example.com"), 200, []string{hstsP}},
		{"https, sni of another name of the zone", overTLS(httptest.NewRequest("GET", "http://a.example.com/", nil), "www.example.com"), 200, []string{hstsP}},
		{"https, sni of another zone", overTLS(httptest.NewRequest("GET", "http://www.example.com/", nil), "www.other.test"), 421, nil},
		{"https, no sni", overTLS(httptest.NewRequest("GET", "http://www.example.com/", nil), ""), 421, nil},
		{"http", httptest.NewRequest("GET", "http://www.example.com/", nil), 200, nil},
		{"https, zone without policy", overTLS(httptest.NewRequest("GET", "http://www.other.test/", nil), "www.other.test"), 200, []string{originSTS}},
		{"http, zone without policy", httptest.NewRequest("GET", "http://www.other.test/", nil), 200, []string{originSTS}},
		{"https, unknown host", overTLS(httptest.NewRequest("GET", "http://www.unknown.test/", nil), "www.unknown.test"), 421, nil},
		{"http, redirect", httptest.NewRequest("GET", "http://www.redir.test/x", nil), 301, nil},
		{"https, redirect zone", overTLS(httptest.NewRequest("GET", "http://www.redir.test/x", nil), "www.redir.test"), 200, []string{hstsP}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			v.Ingress(stsStage).ServeHTTP(w, tt.req)
			if w.Code != tt.status {
				t.Fatalf("status %d, want %d (%s)", w.Code, tt.status, w.Body.String())
			}
			wantSTS(t, tt.name, w.Header(), tt.want...)
		})
	}
}

// Answers the edge generates itself carry the zone's value over HTTPS and
// none over HTTP.
func TestHSTSEdgeGenerated(t *testing.T) {
	v := mustBuild(t, newRT(Options{MaxURIBytes: 64, MaxHeaderValueBytes: 64}), hstsConfig(t, "http://127.0.0.1:1"))
	long := strings.Repeat("a", 100)
	tests := []struct {
		name   string
		host   string
		target string
		hdr    http.Header
		status int
		code   string
	}{
		{"uri too long", "www.example.com", "/" + long, nil, 414, "request_too_large"},
		{"header too large", "www.example.com", "/", http.Header{"X-Big": {long}}, 431, "request_too_large"},
		{"ambiguous path", "www.example.com", "/a/../b", nil, 400, "ambiguous_path"},
		{"acme answer", "www.example.com", "/.well-known/acme-challenge/tok", nil, 200, ""},
		{"websocket disabled", "www.nows.test", "/", http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, 403, "websocket_disabled"},
		{"no origins", "empty.example.com", "/", nil, 503, "no_origins"},
		{"origin unreachable", "down.example.com", "/", nil, 502, "origin_unreachable"},
		{"cdn loop", "www.example.com", "/", http.Header{"Cdn-Loop": {"platform"}}, 508, "loop_detected"},
	}
	for _, tt := range tests {
		for _, https := range []bool{true, false} {
			r := httptest.NewRequest("GET", "http://"+tt.host+tt.target, nil)
			for k, vs := range tt.hdr {
				r.Header[k] = vs
			}
			var want []string
			if https {
				overTLS(r, tt.host)
				want = []string{hstsP}
			}
			w := httptest.NewRecorder()
			v.Handler().ServeHTTP(w, r)
			if w.Code != tt.status || w.Header().Get("X-Edge-Error") != tt.code {
				t.Fatalf("%s (https %v): %d %q, want %d %q", tt.name, https, w.Code, w.Header().Get("X-Edge-Error"), tt.status, tt.code)
			}
			wantSTS(t, tt.name, w.Header(), want...)
		}
	}

	// A panicking later stage: the 502 internal_error carries it too.
	panicking := v.Ingress(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerSTS, originSTS)
		panic("boom")
	}))
	for _, https := range []bool{true, false} {
		r := httptest.NewRequest("GET", "http://www.example.com/", nil)
		var want []string
		if https {
			overTLS(r, "www.example.com")
			want = []string{hstsP}
		}
		w := httptest.NewRecorder()
		panicking.ServeHTTP(w, r)
		if w.Code != 502 || w.Header().Get("X-Edge-Error") != "internal_error" {
			t.Fatalf("panic: %d %q", w.Code, w.Header().Get("X-Edge-Error"))
		}
		wantSTS(t, "panic", w.Header(), want...)
	}
}

// A stage that writes its body without WriteHeader (an implicit 200), one
// that flushes first, and a 1xx before the final status: the value is set
// (or removed) before each status line.
func TestHSTSImplicitStatus(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), hstsConfig(t, "http://127.0.0.1:1"))
	stages := map[string]http.HandlerFunc{
		"write": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(headerSTS, originSTS)
			_, _ = io.WriteString(w, "body")
		},
		"flush": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(headerSTS, originSTS)
			_ = http.NewResponseController(w).Flush()
			_, _ = io.WriteString(w, "body")
		},
	}
	for name, stage := range stages {
		for _, https := range []bool{true, false} {
			r := httptest.NewRequest("GET", "http://www.example.com/", nil)
			var want []string
			if https {
				overTLS(r, "www.example.com")
				want = []string{hstsP}
			}
			w := httptest.NewRecorder()
			v.Ingress(stage).ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("%s: status %d", name, w.Code)
			}
			wantSTS(t, name, w.Result().Header, want...)
		}
	}

	// A 1xx, then the final status, each with the origin's value in the
	// map (as ReverseProxy relays an origin's 103): every status line gets
	// the zone's value over HTTPS, none over HTTP.
	early := v.Ingress(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(headerSTS, originSTS)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set(headerSTS, originSTS)
		w.WriteHeader(http.StatusOK)
	}))
	for _, https := range []bool{true, false} {
		r := httptest.NewRequest("GET", "http://www.example.com/", nil)
		var want []string
		if https {
			overTLS(r, "www.example.com")
			want = []string{hstsP}
		}
		w := &statusLines{h: http.Header{}}
		early.ServeHTTP(w, r)
		if len(w.lines) != 2 || w.lines[0].code != 103 || w.lines[1].code != 200 {
			t.Fatalf("status lines %+v", w.lines)
		}
		for _, l := range w.lines {
			wantSTS(t, "status "+http.StatusText(l.code), l.h, want...)
		}
	}
}

// statusLines is a ResponseWriter that keeps the header of every status
// line written.
type statusLines struct {
	h     http.Header
	lines []statusLine
}

type statusLine struct {
	code int
	h    http.Header
}

func (w *statusLines) Header() http.Header         { return w.h }
func (w *statusLines) Write(b []byte) (int, error) { return len(b), nil }
func (w *statusLines) WriteHeader(code int) {
	w.lines = append(w.lines, statusLine{code: code, h: w.h.Clone()})
}

// hstsOrigin is an origin that sends Strict-Transport-Security on every
// answer: 200 on /, 103 then 200 on /early, a 101 (from the raw
// connection) on an upgrade.
func hstsOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "websocket" {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
				"Strict-Transport-Security: " + originSTS + "\r\n\r\n")
			_ = brw.Flush()
			_, _ = io.Copy(conn, brw) // echo
			return
		}
		w.Header().Set(headerSTS, originSTS)
		if r.URL.Path == "/early" {
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
		}
		_, _ = io.WriteString(w, "from origin")
	}))
	t.Cleanup(s.Close)
	return s
}

// hstsEdges serves hstsConfig with a real origin over TLS and plain HTTP.
func hstsEdges(t *testing.T) (tlsURL, httpURL string, ca *testCA) {
	t.Helper()
	origin := hstsOrigin(t)
	ca = newTestCA(t, "edge ca")
	cfg := hstsConfig(t, origin.URL)
	cfg.Certs = []edgeconfig.Cert{ca.edgeCert(t, "c1", 1, leafOpts{dns: []string{"*.example.com", "www.other.test", "www.redir.test"}})}
	v := mustBuild(t, newRT(Options{}), cfg)
	return "https://" + newTLSEdge(t, v).Listener.Addr().String(), newEdge(t, v).URL, ca
}

// A proxied response: with a policy, HTTPS gets exactly the zone's value
// (the origin's is replaced, never duplicated) and HTTP none (the origin's
// is removed); without one, the origin's value passes on both schemes.
func TestHSTSProxied(t *testing.T) {
	tlsURL, httpURL, ca := hstsEdges(t)
	for _, path := range []string{"/", "/early"} {
		r := do(t, tlsClient(ca.pool, "www.example.com"), "GET", tlsURL+path, "www.example.com", nil, nil)
		if r.status != 200 || r.body != "from origin" {
			t.Fatalf("https %s: %d %q", path, r.status, r.body)
		}
		wantSTS(t, "https "+path, r.header, hstsP)
		r = do(t, plainClient, "GET", httpURL+path, "www.example.com", nil, nil)
		wantSTS(t, "http "+path, r.header)
		r = do(t, tlsClient(ca.pool, "www.other.test"), "GET", tlsURL+path, "www.other.test", nil, nil)
		wantSTS(t, "https, no policy "+path, r.header, originSTS)
		r = do(t, plainClient, "GET", httpURL+path, "www.other.test", nil, nil)
		wantSTS(t, "http, no policy "+path, r.header, originSTS)
	}
	// The always_use_https redirect over HTTP has none; HTTPS has it.
	r := do(t, plainClient, "GET", httpURL+"/", "www.redir.test", nil, nil)
	if r.status != 301 {
		t.Fatalf("redirect: %d", r.status)
	}
	wantSTS(t, "redirect", r.header)
	r = do(t, tlsClient(ca.pool, "www.redir.test"), "GET", tlsURL+"/", "www.redir.test", nil, nil)
	wantSTS(t, "https on the redirect zone", r.header, hstsP)
}

// A 103 the origin sends before its answer: over HTTP neither carries the
// header; over HTTPS the final answer carries exactly the zone's value.
func TestHSTSEarlyHints(t *testing.T) {
	tlsURL, httpURL, ca := hstsEdges(t)
	get := func(c *http.Client, url, host string) (early []textproto.MIMEHeader, final http.Header) {
		t.Helper()
		var mu sync.Mutex
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			mu.Lock()
			defer mu.Unlock()
			if code == http.StatusEarlyHints {
				early = append(early, h)
			}
			return nil
		}}
		req, _ := http.NewRequest("GET", url, nil)
		req.Host = host
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		mu.Lock()
		defer mu.Unlock()
		return early, resp.Header
	}
	early, final := get(plainClient, httpURL+"/early", "www.example.com")
	if len(early) != 1 || early[0].Get("Link") == "" {
		t.Fatalf("http: 103s %v", early)
	}
	if early[0].Values(headerSTS) != nil {
		t.Fatalf("http: the 103 carries %q", early[0].Values(headerSTS))
	}
	wantSTS(t, "http final", final)
	early, final = get(tlsClient(ca.pool, "www.example.com"), tlsURL+"/early", "www.example.com")
	if len(early) != 1 {
		t.Fatalf("https: 103s %v", early)
	}
	if got := early[0].Values(headerSTS); len(got) > 1 || (len(got) == 1 && got[0] != hstsP) {
		t.Fatalf("https: the 103 carries %q", got)
	}
	wantSTS(t, "https final", final, hstsP)
}

// The 101 ReverseProxy writes after the hijack, read from the raw
// connection: one Strict-Transport-Security line, the zone's, over HTTPS;
// none over HTTP; the origin's without a policy.
func TestHSTSUpgrade(t *testing.T) {
	tlsURL, httpURL, ca := hstsEdges(t)
	upgrade := func(conn net.Conn, host string) *http.Response {
		t.Helper()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.WriteString(conn, "GET /chat HTTP/1.1\r\nHost: "+host+"\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("%s: status %d", host, resp.StatusCode)
		}
		// The tunnel works: an echo through it.
		_, _ = io.WriteString(conn, "ping")
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
			t.Fatalf("%s: echo %q %v", host, buf, err)
		}
		return resp
	}
	dialTLS := func(sni string) net.Conn {
		t.Helper()
		c, err := tls.Dial("tcp", strings.TrimPrefix(tlsURL, "https://"),
			&tls.Config{RootCAs: ca.pool, ServerName: sni, NextProtos: []string{"http/1.1"}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	dial := func() net.Conn {
		t.Helper()
		c, err := net.Dial("tcp", strings.TrimPrefix(httpURL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	wantSTS(t, "https 101", upgrade(dialTLS("www.example.com"), "www.example.com").Header, hstsP)
	wantSTS(t, "http 101", upgrade(dial(), "www.example.com").Header)
	wantSTS(t, "https 101, no policy", upgrade(dialTLS("www.other.test"), "www.other.test").Header, originSTS)
	wantSTS(t, "http 101, no policy", upgrade(dial(), "www.other.test").Header, originSTS)
}

// A config from a control plane that predates the field (the signed
// fixture of internal/edgeconfig) builds with no HSTS warning, and its
// zones leave the header alone on both schemes.
func TestHSTSOlderConfig(t *testing.T) {
	raw, err := os.ReadFile("../../edgeconfig/testdata/signed-ed25519-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("hsts")) {
		t.Fatal("the fixture mentions hsts")
	}
	cfg, err := edgeconfig.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	v := mustBuild(t, newRT(Options{}), cfg)
	for _, w := range v.Warnings() {
		if strings.Contains(w, "hsts") {
			t.Fatalf("warning %q", w)
		}
	}
	for _, z := range v.zones {
		if z.hsts != "" {
			t.Fatalf("zone %s has a policy", z.name)
		}
	}
	for _, https := range []bool{true, false} {
		r := httptest.NewRequest("GET", "http://www.example.com/", nil)
		if https {
			overTLS(r, "www.example.com")
		}
		w := httptest.NewRecorder()
		v.Ingress(stsStage).ServeHTTP(w, r)
		wantSTS(t, "older config", w.Header(), originSTS)
	}
}
