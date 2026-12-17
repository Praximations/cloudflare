package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"testing"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestKexOriginCompletedHandshakesOnly: an https origin whose chain the
// edge accepts (ssl_mode strict) but whose handshake signature does not
// verify (it signs with another key, as an on-path party replaying the
// origin's public chain would) is never recorded under path origin; a good
// origin is recorded once per connection, not once per request.
func TestKexOriginCompletedHandshakesOnly(t *testing.T) {
	originCA := newTestCA(t, "origin ca")
	good := originCA.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bad := tls.Certificate{Certificate: good.Certificate, PrivateKey: other}
	for _, c := range []struct {
		name   string
		cert   tls.Certificate
		status int
		want   uint64
	}{
		{"bad signature", bad, 502, 0},
		{"good", good, 200, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			origin := newTLSOriginWith(t, "o", &tls.Config{Certificates: []tls.Certificate{c.cert}})
			mon := tlskex.NewMonitor(nil)
			cfg := simpleConfig("strict", routeCfg("r1", "/", "p1"), poolCfg("p1", "round_robin", originAt(t, "a", origin.URL)))
			edge := newEdge(t, mustBuild(t, newRT(Options{OriginRootCAs: originCA.pool, TLSKex: mon}), cfg))
			for range 3 {
				if r := get(t, edge.URL, "www.example.com", "/"); r.status != c.status {
					t.Fatalf("status %d, want %d: %s", r.status, c.status, r.body)
				}
			}
			if got := mon.Snapshot().Paths[tlskex.PathOrigin]; got.Total != c.want || got.Hybrid != c.want {
				t.Fatalf("origin %+v, want %d recorded (hybrid)", got, c.want)
			}
		})
	}
}
