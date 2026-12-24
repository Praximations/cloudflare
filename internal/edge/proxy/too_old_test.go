package proxy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// A zone that needs what this edge does not have is answered 503
// edge_too_old whatever its settings say, before any later stage runs;
// ACME answers, 421s and 508s come first, and other zones are served.
func TestEdgeTooOldIngress(t *testing.T) {
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "flexible", hostCfg("www.example.com", routeCfg("r1", "/", "p1"))),
		zoneCfg("z2", "other.test", "flexible", hostCfg("www.other.test", routeCfg("r2", "/", "p1"))),
	}, poolCfg("p1", "round_robin", edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}))
	cfg.Zones[0].Requires = []string{"x-test-need", `odd "name"`, "x-test-need"}
	cfg.Zones[0].Settings.AlwaysUseHTTPS = true
	cfg.Zones[0].Settings.WebSockets = false
	cfg.Zones[0].Settings.HSTS = hstsPolicy
	cfg.HTTPChallenges = []edgeconfig.HTTPChallenge{{Host: "www.example.com", Token: "tok", KeyAuth: "tok.thumb"}}
	v := mustBuild(t, newRT(Options{}), cfg)

	want := `zone example.com needs "x-test-need", "odd \"name\"", which this edge does not have: its requests are answered 503 edge_too_old; upgrade this edge`
	if got := v.Warnings(); !slices.Equal(got, []string{want}) {
		t.Fatalf("warnings %q, want %q", got, want)
	}

	upgrade := http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}
	tests := []struct {
		name   string
		method string
		url    string
		sni    string // "" = plain HTTP
		hdr    http.Header
		status int
		code   string
		next   bool
	}{
		{"http, before the https redirect", "GET", "http://www.example.com/x", "", nil, 503, "edge_too_old", false},
		{"https", "GET", "http://www.example.com/x", "www.example.com", nil, 503, "edge_too_old", false},
		{"post", "POST", "http://www.example.com/x", "www.example.com", nil, 503, "edge_too_old", false},
		{"websocket upgrade", "GET", "http://www.example.com/x", "www.example.com", upgrade, 503, "edge_too_old", false},
		{"challenge answer", "POST", "http://www.example.com/.well-known/edge-challenge/verify", "www.example.com", nil, 503, "edge_too_old", false},
		{"unknown acme token", "GET", "http://www.example.com/.well-known/acme-challenge/other", "", nil, 503, "edge_too_old", false},
		{"acme", "GET", "http://www.example.com/.well-known/acme-challenge/tok", "", nil, 200, "", false},
		{"unknown host", "GET", "http://nope.example.com/", "", nil, 421, "unknown_host", false},
		{"sni of another zone", "GET", "http://www.example.com/", "www.other.test", nil, 421, "misdirected", false},
		{"loop", "GET", "http://www.example.com/", "", http.Header{"Cdn-Loop": {"platform"}}, 508, "loop_detected", false},
		{"other zone", "GET", "http://www.other.test/", "", nil, 200, "", true},
	}
	tooOld := uint64(0)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(tt.method, tt.url, nil)
			for k, vs := range tt.hdr {
				r.Header[k] = vs
			}
			if tt.sni != "" {
				overTLS(r, tt.sni)
			}
			next := false
			w := httptest.NewRecorder()
			v.Ingress(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { next = true })).ServeHTTP(w, r)
			if w.Code != tt.status || w.Header().Get("X-Edge-Error") != tt.code || next != tt.next {
				t.Fatalf("%d %q, later stages ran: %v; want %d %q %v", w.Code, w.Header().Get("X-Edge-Error"), next, tt.status, tt.code, tt.next)
			}
			if tt.code != "edge_too_old" {
				return
			}
			tooOld++
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control %q", got)
			}
			if tt.sni != "" {
				wantSTS(t, tt.name, w.Header(), hstsP)
			}
		})
	}
	s := v.Stats()
	if s.EdgeTooOld != tooOld || s.EdgeErrors != 0 || s.Requests != uint64(len(tests)) || s.Errors5xx != tooOld+1 {
		t.Fatalf("stats %+v, want %d edge_too_old", s, tooOld)
	}
}

// The TLS handshake of such a zone completes with its certificate, so a
// visitor sees the 503 and not a certificate error.
func TestEdgeTooOldOverTLS(t *testing.T) {
	origin := newEchoOrigin(t, "a")
	ca := newTestCA(t, "edge ca")
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "flexible", hostCfg("www.example.com", routeCfg("r1", "/", "p1"))),
	}, poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
	cfg.Zones[0].Requires = []string{"x-test-need"}
	cfg.Certs = []edgeconfig.Cert{ca.edgeCert(t, "c1", 1, leafOpts{dns: []string{"www.example.com"}})}
	s := newTLSEdge(t, mustBuild(t, newRT(Options{}), cfg))
	resp := do(t, tlsClient(ca.pool, "www.example.com"), "GET", s.URL+"/", "www.example.com", nil, nil)
	if resp.status != 503 || resp.header.Get("X-Edge-Error") != "edge_too_old" {
		t.Fatalf("%d %q", resp.status, resp.header.Get("X-Edge-Error"))
	}
	if n := origin.hits.Load(); n != 0 {
		t.Fatalf("%d origin requests", n)
	}
}
