package proxy

import (
	"crypto/tls"
	"net/http"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestKexOriginAndAccessLog: the origin transports (runtime.go) record
// their key exchange in Options.TLSKex, and the access log names the
// visitor connection's (ingress.go): the hybrid over TLS, "plaintext"
// over HTTP. An origin restricted to X25519 is recorded as classical, an
// http:// origin as plaintext. Visitor handshakes are not the proxy's to
// record (the edge's HTTPS server records them once complete:
// internal/edge TestKexVisitorCompletedHandshakesOnly).
func TestKexOriginAndAccessLog(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	tlsOrigin := newTLSOriginWith(t, "tls", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	plainOrigin := newEchoOrigin(t, "plain")
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "full", hostCfg("www.example.com", routeCfg("r1", "/", "p1"))),
		zoneCfg("z2", "other.test", "flexible", hostCfg("www.other.test", routeCfg("r2", "/", "p2"))),
	}, poolCfg("p1", "", originAt(t, "a", tlsOrigin.URL)), poolCfg("p2", "", originAt(t, "b", plainOrigin.URL)))
	cfg.Certs = []edgeconfig.Cert{ca.edgeCert(t, "c1", 1, leafOpts{dns: []string{"www.example.com", "www.other.test"}})}

	mon := tlskex.NewMonitor(nil)
	var logs logBuffer
	v := mustBuild(t, newRT(Options{TLSKex: mon, AccessLog: true, Logger: newJSONLogger(&logs)}), cfg)
	tlsEdge, plainEdge := newTLSEdge(t, v), newEdge(t, v)

	if r := do(t, tlsClient(ca.pool, "www.example.com"), http.MethodGet, "https://"+tlsEdge.Listener.Addr().String()+"/", "www.example.com", nil, nil); r.status != 200 {
		t.Fatalf("https: status %d: %s", r.status, r.body)
	}
	if r := get(t, plainEdge.URL, "www.other.test", "/"); r.status != 200 {
		t.Fatalf("http: status %d: %s", r.status, r.body)
	}

	for _, c := range []struct {
		p     tlskex.Path
		label string
	}{
		{tlskex.PathOrigin, tlskex.LabelX25519},
		{tlskex.PathOrigin, tlskex.LabelPlaintext},
	} {
		if n := mon.Count(c.p, c.label); n != 1 {
			t.Errorf("%s %s: %d handshakes recorded, want 1 (report %+v)", c.p, c.label, n, mon.Snapshot().Paths)
		}
	}
	if got := mon.Snapshot().Paths[tlskex.PathVisitor]; got.Total != 0 {
		t.Errorf("the proxy recorded visitor handshakes: %+v", got)
	}

	lines := accessLines(t, logs.String())
	if len(lines) != 2 {
		t.Fatalf("%d access log lines, want 2:\n%s", len(lines), logs.String())
	}
	for i, want := range []string{tlskex.LabelX25519MLKEM768, tlskex.LabelPlaintext} {
		if got := lines[i]["tls_kex"]; got != want {
			t.Errorf("access log line %d: tls_kex = %v, want %q", i, got, want)
		}
	}
}
