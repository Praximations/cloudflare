package proxy

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var requestIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

// ingressConfig: example.com (full, websockets on), secure.test (strict,
// always_use_https, websockets off), other.test (full).
func ingressConfig() *edgeconfig.Config {
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "full",
			hostCfg("www.example.com", routeCfg("r1", "/", "p1")),
			hostCfg("*.example.com", routeCfg("r2", "/", "p1")),
		),
		zoneCfg("z2", "secure.test", "strict", hostCfg("www.secure.test", routeCfg("r3", "/", "p1"))),
		zoneCfg("z3", "other.test", "full", hostCfg("www.other.test", routeCfg("r4", "/", "p1"))),
	}, poolCfg("p1", "round_robin", edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}))
	cfg.Zones[1].Settings.AlwaysUseHTTPS = true
	cfg.Zones[1].Settings.WebSockets = false
	cfg.HTTPChallenges = []edgeconfig.HTTPChallenge{
		{Host: "www.secure.test", Token: "tok123", KeyAuth: "tok123.thumbprint"},
		{Host: "acme-only.example.com", Token: "abc", KeyAuth: "abc.xyz"},
	}
	return cfg
}

// captureNext records the Info a later stage sees and answers 200 "next".
type captureNext struct {
	info   *reqctx.Info
	header http.Header
	called bool
}

func (c *captureNext) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.called = true
	c.info = reqctx.From(r.Context())
	c.header = r.Header.Clone()
	_, _ = w.Write([]byte("next"))
}

func serveIngress(v *View, r *http.Request) (*httptest.ResponseRecorder, *captureNext) {
	next := &captureNext{}
	w := httptest.NewRecorder()
	v.Ingress(next).ServeHTTP(w, r)
	return w, next
}

func assertEdgeError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d (body %q)", w.Code, status, w.Body.String())
	}
	if got := w.Header().Get("X-Edge-Error"); got != code {
		t.Fatalf("X-Edge-Error = %q, want %q", got, code)
	}
	id := w.Header().Get("X-Edge-Request-ID")
	if !requestIDRE.MatchString(id) {
		t.Fatalf("X-Edge-Request-ID = %q", id)
	}
	want := strings.Join([]string{strconv.Itoa(status) + " " + http.StatusText(status), "request id: " + id, ""}, "\n")
	if w.Body.String() != want {
		t.Fatalf("body = %q, want %q", w.Body.String(), want)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("Content-Type = %q", ct)
	}
}

func TestIngressDecisions(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	tests := []struct {
		name     string
		method   string
		target   string
		host     string
		header   map[string]string
		status   int
		code     string // "" = passed to next
		location string
	}{
		{name: "known host passes", target: "http://www.example.com/x", status: 200},
		{name: "wildcard host passes", target: "http://api.example.com/x", status: 200},
		{name: "host normalised", target: "http://x/", host: "WWW.Example.COM.:8080", status: 200},
		{name: "unknown host", target: "http://www.unknown.test/", status: 421, code: "unknown_host"},
		{name: "zone apex without host entry", target: "http://example.com/", status: 421, code: "unknown_host"},
		{name: "wildcard is one label deep", target: "http://a.b.example.com/", status: 421, code: "unknown_host"},
		{name: "literal wildcard host rejected", target: "http://x/", host: "*.example.com", status: 421, code: "unknown_host"},
		{name: "empty host", target: "http://x/", host: " ", status: 421, code: "unknown_host"},
		{name: "cdn loop with our token", target: "http://www.example.com/", header: map[string]string{"CDN-Loop": "foo, Platform ; v=1"}, status: 508, code: "loop_detected"},
		{name: "cdn loop with other tokens", target: "http://www.example.com/", header: map[string]string{"CDN-Loop": "platformx, foo;platform"}, status: 200},
		{name: "http GET redirected", target: "http://www.secure.test/a/b?q=1&r=2", status: 301, code: "https_redirect", location: "https://www.secure.test/a/b?q=1&r=2"},
		{name: "http HEAD redirected 301", method: http.MethodHead, target: "http://www.secure.test/", status: 301, code: "https_redirect", location: "https://www.secure.test/"},
		{name: "http POST redirected 308", method: http.MethodPost, target: "http://www.secure.test/form", status: 308, code: "https_redirect", location: "https://www.secure.test/form"},
		{name: "redirect drops port", target: "http://x/p", host: "www.secure.test:8000", status: 301, code: "https_redirect", location: "https://www.secure.test/p"},
		{name: "https not redirected", target: "https://www.secure.test/", status: 200},
		{name: "websocket refused when disabled", target: "https://www.secure.test/ws", header: map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"}, status: 403, code: "websocket_disabled"},
		{name: "websocket allowed when enabled", target: "http://www.example.com/ws", header: map[string]string{"Connection": "Upgrade", "Upgrade": "WebSocket"}, status: 200},
		{name: "acme challenge answered before redirect", target: "http://www.secure.test/.well-known/acme-challenge/tok123", status: 200},
		{name: "unknown acme token falls through", target: "http://www.secure.test/.well-known/acme-challenge/nope", status: 301, code: "https_redirect", location: "https://www.secure.test/.well-known/acme-challenge/nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method := tt.method
			if method == "" {
				method = http.MethodGet
			}
			r := httptest.NewRequest(method, tt.target, nil)
			if tt.host != "" {
				r.Host = tt.host
				if r.TLS != nil {
					r.TLS.ServerName = normalizeHost(tt.host)
				}
			}
			for k, val := range tt.header {
				r.Header.Set(k, val)
			}
			w, next := serveIngress(v, r)
			if tt.code != "" {
				if next.called {
					t.Fatal("next stage called")
				}
				if method == http.MethodHead {
					if w.Code != tt.status || w.Body.Len() != 0 {
						t.Fatalf("HEAD: status %d body %q", w.Code, w.Body.String())
					}
				} else {
					assertEdgeError(t, w, tt.status, tt.code)
				}
				if got := w.Header().Get("Location"); got != tt.location {
					t.Fatalf("Location = %q, want %q", got, tt.location)
				}
				return
			}
			if w.Code != tt.status {
				t.Fatalf("status = %d, want %d (%q)", w.Code, tt.status, w.Body.String())
			}
		})
	}
}

func TestIngressInfo(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), ingressConfig())

	r := httptest.NewRequest(http.MethodGet, "http://api.example.com/x", nil)
	r.RemoteAddr = "[::ffff:192.0.2.7]:5555"
	_, next := serveIngress(v, r)
	i := next.info
	if !requestIDRE.MatchString(i.ID) {
		t.Errorf("ID = %q", i.ID)
	}
	if i.Start.IsZero() || i.ConfigRev != 42 {
		t.Errorf("Start=%v ConfigRev=%d", i.Start, i.ConfigRev)
	}
	if i.ClientIP.String() != "192.0.2.7" {
		t.Errorf("ClientIP = %v (must be unmapped)", i.ClientIP)
	}
	if i.TLS || i.SNI != "" {
		t.Errorf("TLS=%v SNI=%q", i.TLS, i.SNI)
	}
	if i.Host != "api.example.com" || i.ZoneID != "z1" || i.ZoneName != "example.com" || i.HostMatch != "*.example.com" {
		t.Errorf("host fields = %q %q %q %q", i.Host, i.ZoneID, i.ZoneName, i.HostMatch)
	}

	r = httptest.NewRequest(http.MethodGet, "https://www.example.com/", nil)
	r.TLS.ServerName = "WWW.EXAMPLE.COM."
	_, next = serveIngress(v, r)
	if !next.info.TLS || next.info.SNI != "www.example.com" || next.info.HostMatch != "www.example.com" {
		t.Errorf("TLS info = %v %q %q", next.info.TLS, next.info.SNI, next.info.HostMatch)
	}

	// IDs are unique.
	seen := map[string]bool{}
	for k := 0; k < 200; k++ {
		_, next := serveIngress(v, httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
		if seen[next.info.ID] {
			t.Fatalf("duplicate request ID %s", next.info.ID)
		}
		seen[next.info.ID] = true
	}
}

func TestIngressStripsEdgeHeaders(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	r := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	r.Header["X-Edge-Client-Ip"] = []string{"6.6.6.6"}
	r.Header["x-edge-raw"] = []string{"lowercase non-canonical"}
	r.Header.Set("X-Edge-Request-ID", "spoofed")
	r.Header.Set("X-Edgeless", "kept")
	r.Header.Set("X-Other", "kept")
	_, next := serveIngress(v, r)
	for k := range next.header {
		if hasEdgePrefix(k) {
			t.Errorf("inbound %s reached the next stage", k)
		}
	}
	if next.header.Get("X-Edgeless") != "kept" || next.header.Get("X-Other") != "kept" {
		t.Errorf("unrelated headers dropped: %v", next.header)
	}
}

func TestIngressACME(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	tests := []struct {
		target string
		host   string
		want   string
	}{
		{"http://www.secure.test/.well-known/acme-challenge/tok123", "", "tok123.thumbprint"},
		{"http://x/.well-known/acme-challenge/tok123", "WWW.SECURE.TEST:80", "tok123.thumbprint"},
		{"https://www.secure.test/.well-known/acme-challenge/tok123", "", "tok123.thumbprint"},
		// The challenge host need not be a configured HTTP host.
		{"http://acme-only.example.com/.well-known/acme-challenge/abc", "", "abc.xyz"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(http.MethodGet, tt.target, nil)
		if tt.host != "" {
			r.Host = tt.host
		}
		w, next := serveIngress(v, r)
		if next.called || w.Code != 200 || w.Body.String() != tt.want {
			t.Fatalf("%s: status %d body %q next %v", tt.target, w.Code, w.Body.String(), next.called)
		}
		if ct := w.Header().Get("Content-Type"); ct != "text/plain" {
			t.Fatalf("Content-Type = %q", ct)
		}
		if w.Header().Get("X-Edge-Error") != "" || !requestIDRE.MatchString(w.Header().Get("X-Edge-Request-ID")) {
			t.Fatalf("headers = %v", w.Header())
		}
	}
	// The token is bound to its host.
	w, _ := serveIngress(v, httptest.NewRequest(http.MethodGet, "http://www.example.com/.well-known/acme-challenge/tok123", nil))
	if w.Body.String() == "tok123.thumbprint" {
		t.Fatal("challenge answered for the wrong host")
	}
}

func TestIngressRecoversPanics(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	h := v.Ingress(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	assertEdgeError(t, w, http.StatusBadGateway, "internal_error")

	// http.ErrAbortHandler is re-raised so net/http aborts the connection.
	h = v.Ingress(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	func() {
		defer func() {
			if p := recover(); p != http.ErrAbortHandler {
				t.Fatalf("recovered %v, want ErrAbortHandler", p)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	}()
}

func TestIngressMisdirectedOverTLS(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	origin := newEchoOrigin(t, "o")
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "flexible", hostCfg("www.example.com", routeCfg("r1", "/", "p1"))),
		zoneCfg("z2", "other.test", "flexible", hostCfg("www.other.test", routeCfg("r2", "/", "p1"))),
	}, poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
	cfg.Certs = []edgeconfig.Cert{ca.edgeCert(t, "c1", 1, leafOpts{dns: []string{"www.example.com", "www.other.test"}})}
	v := mustBuild(t, newRT(Options{}), cfg)
	edge := newTLSEdge(t, v)
	url := "https://" + edge.Listener.Addr().String() + "/"

	// SNI www.example.com, Host www.other.test: a connection-reuse attack
	// across zones gets 421.
	r := do(t, tlsClient(ca.pool, "www.example.com"), http.MethodGet, url, "www.other.test", nil, nil)
	if r.status != 421 || r.header.Get("X-Edge-Error") != "misdirected" {
		t.Fatalf("status %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	// Matching SNI and Host pass through, over TLS.
	r = do(t, tlsClient(ca.pool, "www.other.test"), http.MethodGet, url, "www.other.test", nil, nil)
	if r.status != 200 {
		t.Fatalf("status %d: %s", r.status, r.body)
	}
	e := decodeEcho(t, r)
	if got := e.Header["X-Forwarded-Proto"]; len(got) != 1 || got[0] != "https" {
		t.Fatalf("X-Forwarded-Proto = %v", got)
	}
}

func TestIngressAccessLog(t *testing.T) {
	var buf logBuffer
	logger := newJSONLogger(&buf)
	origin := newEchoOrigin(t, "o")
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "flexible", hostCfg("www.example.com", routeCfg("r1", "/", "p1"))),
	}, poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
	v := mustBuild(t, newRT(Options{Logger: logger, AccessLog: true}), cfg)
	edge := newEdge(t, v)

	r := get(t, edge.URL, "www.example.com", "/hello?x=1")
	if r.status != 200 {
		t.Fatalf("status %d", r.status)
	}
	_ = get(t, edge.URL, "nope.test", "/")

	lines := accessLines(t, buf.String())
	if len(lines) != 2 {
		t.Fatalf("%d access log lines, want 2:\n%s", len(lines), buf.String())
	}
	ok := lines[0]
	for k, want := range map[string]any{"method": "GET", "host": "www.example.com", "path": "/hello", "status": float64(200),
		"zone": "example.com", "route": "r1", "pool": "p1", "origin": "p1/a", "client_ip": "127.0.0.1", "tls": false, "rev": float64(42)} {
		if ok[k] != want {
			t.Errorf("access log %s = %v, want %v", k, ok[k], want)
		}
	}
	if ok["request_id"] != r.header.Get("X-Edge-Request-ID") {
		t.Errorf("request_id %v != response header %q", ok["request_id"], r.header.Get("X-Edge-Request-ID"))
	}
	if b, _ := ok["bytes"].(float64); int(b) != len(r.body) {
		t.Errorf("bytes = %v, want %d", ok["bytes"], len(r.body))
	}
	if lines[1]["status"] != float64(421) || lines[1]["edge_error"] != "unknown_host" {
		t.Errorf("error line = %v", lines[1])
	}
}

func TestResponseRecorderInterfaces(t *testing.T) {
	// The recorder must expose Flush, Hijack and Unwrap so that streaming
	// and upgrades work through Ingress.
	var flushed, hijacked bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &responseRecorder{ResponseWriter: w}
		var _ http.Flusher = rec
		var _ http.Hijacker = rec
		if rec.Unwrap() != w {
			t.Error("Unwrap")
		}
		rc := http.NewResponseController(rec)
		if r.URL.Path == "/flush" {
			_, _ = rec.Write([]byte("a"))
			flushed = rc.Flush() == nil
			return
		}
		conn, brw, err := rc.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		hijacked = rec.hijacked && rec.status == http.StatusSwitchingProtocols
		_, _ = brw.WriteString("HTTP/1.1 204 No Content\r\n\r\n")
		_ = brw.Flush()
		conn.Close()
	}))
	defer srv.Close()
	get(t, srv.URL, "", "/flush")
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET /hijack HTTP/1.1\r\nHost: x\r\n\r\n"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || resp.StatusCode != 204 {
		t.Fatalf("hijacked response: %v %v", resp, err)
	}
	if !flushed || !hijacked {
		t.Fatalf("flushed=%v hijacked=%v", flushed, hijacked)
	}
}

func TestCDNLoopParsing(t *testing.T) {
	tests := []struct {
		values []string
		want   bool
	}{
		{nil, false},
		{[]string{"platform"}, true},
		{[]string{"PLATFORM"}, true},
		{[]string{"a, b", "c ,platform;x=1"}, true},
		{[]string{"platform-2", "xplatform"}, false},
		{[]string{"other; platform"}, false},
		{[]string{",,, ,"}, false},
	}
	for _, tt := range tests {
		if got := cdnLoopContains(tt.values, "platform"); got != tt.want {
			t.Errorf("%q: %v, want %v", tt.values, got, tt.want)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := map[string]string{
		"Example.COM":            "example.com",
		"example.com.":           "example.com",
		"example.com:8443":       "example.com",
		"example.com.:80":        "example.com",
		"[2001:DB8::1]:443":      "2001:db8::1",
		"[::1]":                  "::1",
		"2001:db8::1":            "2001:db8::1",
		"":                       "",
		"[::1":                   "",
		":80":                    "",
		".":                      "",
		strings.Repeat("a", 300): "",
	}
	for in, want := range tests {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNoTLSStateMeansPlain(t *testing.T) {
	// Requests that arrived over TLS carry r.TLS; ingress must treat a nil
	// r.TLS as plaintext even for https-looking URLs in absolute form.
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	r := httptest.NewRequest(http.MethodGet, "https://www.secure.test/", nil)
	r.TLS = nil
	w, _ := serveIngress(v, r)
	if w.Code != 301 {
		t.Fatalf("status %d, want redirect for plaintext", w.Code)
	}
	r = httptest.NewRequest(http.MethodGet, "http://www.secure.test/", nil)
	r.TLS = &tls.ConnectionState{ServerName: "www.secure.test", HandshakeComplete: true}
	w, _ = serveIngress(v, r)
	if w.Code != 200 {
		t.Fatalf("status %d over TLS", w.Code)
	}
}

func TestIngressRejectsAmbiguousPaths(t *testing.T) {
	// One path for everyone: a path that the WAF (http.path, decoded and
	// dot-resolved), the router (decoded, not dot-resolved) and the origin
	// (raw; Tomcat strips ';' parameters) could read differently is
	// answered 400 before any of them sees it.
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	tests := []struct {
		target string
		reject bool
	}{
		{"/admin/../internal", true},
		{"/admin/..%2Finternal", true},
		{"/admin/..%2finternal", true},
		{"/public/..;/admin/x", true},
		{"/admin;x/secret", true},
		{"/a/./b", true},
		{"/a/%2e%2e/b", true},
		{"/a/%2E/b", true},
		{"/a/.%2e", true},
		{"/..", true},
		{"/a/..", true},
		{"/a%5Cb", true},
		{"/a%5c..%5cb", true},
		{`/a\b`, true},
		{"/admin/x", false},
		{"/a..b/c.d/.../.x", false},
		{"/a%2e/b", false},
		{"/caf%C3%A9?x=../..;%2F", false}, // the query is not a path
		{"/%252e%252e/x", false},
		{"/a//b", false},
		{"/.well-known/acme-challenge/x", false},
		{"/", false},
	}
	for _, tc := range tests {
		r := httptest.NewRequest(http.MethodGet, tc.target, nil)
		r.Host = "www.example.com"
		w, next := serveIngress(v, r)
		if !tc.reject {
			if !next.called {
				t.Errorf("%s: not passed on (status %d)", tc.target, w.Code)
			}
			continue
		}
		if next.called {
			t.Errorf("%s: passed on", tc.target)
			continue
		}
		assertEdgeError(t, w, http.StatusBadRequest, reqctx.ErrAmbiguousPath)
	}
	// Also for unknown hosts.
	r := httptest.NewRequest(http.MethodGet, "/a/../b", nil)
	r.Host = "unknown.test"
	w, _ := serveIngress(v, r)
	assertEdgeError(t, w, http.StatusBadRequest, reqctx.ErrAmbiguousPath)
	// Over the wire, through the whole handler (the router would otherwise
	// match "/admin/..%2Finternal" against an "/admin" route).
	srv := newEdge(t, v)
	for _, target := range []string{"/admin/..%2Finternal", "/admin/../internal", "/public/..;/admin/x", `/a\b`} {
		resp, _ := rawExchange(t, srv.Listener.Addr().String(), "GET "+target+" HTTP/1.1\r\nHost: www.example.com\r\nConnection: close\r\n\r\n")
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("X-Edge-Error") != reqctx.ErrAmbiguousPath {
			t.Errorf("%s over the wire: %d %q", target, resp.StatusCode, resp.Header.Get("X-Edge-Error"))
		}
	}
}
