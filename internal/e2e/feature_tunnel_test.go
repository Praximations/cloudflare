package e2e

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// logLines collects log output so a test can wait for an event that leaves
// no other trace (a connector's rejected handshake).
type logLines struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logLines) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// runningConnector is a connector.Run in the background.
type runningConnector struct {
	cancel context.CancelFunc
	done   chan error
}

func (c *runningConnector) stop(t *testing.T) {
	t.Helper()
	c.cancel()
	select {
	case err := <-c.done:
		if err != nil {
			t.Errorf("connector: %v", err)
		}
	case <-time.After(testenv.WaitTimeout):
		t.Fatal("connector did not stop")
	}
}

// TestFeatureTunnel publishes an origin the edges cannot reach (their
// origin dial policy refuses loopback, as in production) through a tunnel
// created via the API and a connector (internal/connector) attached to
// every edge's tunnel listener. A hostname routed to tunnel:<id> is served
// through the connector; with the connector stopped the edges answer 502
// tunnel_unavailable; a restarted connector recovers; rotating the secret
// with no grace through the API detaches the running connector, which the
// edges then reject, until one with the new secret attaches.
func TestFeatureTunnel(t *testing.T) {
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		Edge:  func(_ int, c *assemble.EdgeConfig) { c.Origins = egress.Policy{} },
	})
	var hits atomic.Int64
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("private app " + r.URL.Path))
	}))

	// The same origin routed directly is refused by the edges' dial policy.
	zone := webSite(t, env, "tun.test", nil, origin, "direct")
	if r := send(t, env.HTTPClient(0), visit{url: "http://direct.tun.test/x"}); r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != "origin_forbidden" || hits.Load() != 0 {
		t.Fatalf("direct route to a loopback origin: %s (origin hits %d); want 502 origin_forbidden", r.describe(), hits.Load())
	}

	var created struct {
		TunnelID     string       `json:"tunnel_id"`
		TunnelSecret string       `json:"tunnel_secret"`
		Tunnel       model.Tunnel `json:"tunnel"`
	}
	env.Call("POST", "/api/v1/tunnels", map[string]any{"name": "office"}, &created)
	id, secret := created.TunnelID, created.TunnelSecret
	if id == "" || len(secret) < 32 || created.Tunnel.ID != id {
		t.Fatalf("create tunnel: id %q, secret of %d bytes, tunnel %+v", id, len(secret), created.Tunnel)
	}
	// The secret is shown once: never in reads.
	for _, p := range []string{"/api/v1/tunnels/" + id, "/api/v1/tunnels"} {
		if r := env.Do("GET", p, nil); r.Status != http.StatusOK || strings.Contains(string(r.Body), secret) || !strings.Contains(string(r.Body), id) {
			t.Errorf("GET %s: %d, lists the tunnel %v, shows the secret %v", p, r.Status, strings.Contains(string(r.Body), id), strings.Contains(string(r.Body), secret))
		}
	}
	pool, _ := env.CreatePool(model.Pool{Name: "office", Origins: []model.Origin{{Name: "connector", Address: "tunnel:" + id}}})
	env.CreateRecord(zone.ID, model.Record{Name: "app", Type: "A", Content: "192.0.2.10", Proxied: true})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "app.tun.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)

	const app = "http://app.tun.test/dashboard"
	unavailable := func(what string) {
		t.Helper()
		for i := range env.Edges() {
			if r := send(t, env.HTTPClient(i), visit{url: app}); r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != "tunnel_unavailable" {
				t.Errorf("%s: edge %d: %s; want 502 tunnel_unavailable", what, i, r.describe())
			}
		}
	}
	served := func(what string) {
		t.Helper()
		for i := range env.Edges() {
			expectOrigin(t, fmt.Sprintf("%s via edge %d", what, i), send(t, env.HTTPClient(i), visit{url: app}), "private app /dashboard")
		}
	}
	connected := func(want bool) {
		t.Helper()
		env.Eventually("tunnel attached to every edge = "+map[bool]string{true: "yes", false: "no"}[want], func() error {
			for i, e := range env.Edges() {
				if slices.Contains(e.Status().Tunnels, id) != want {
					return fmt.Errorf("edge %d lists tunnels %v", i, e.Status().Tunnels)
				}
			}
			return nil
		})
	}
	logs := &logLines{}
	start := func(secret string) *runningConnector {
		var edges []string
		for _, e := range env.Edges() {
			edges = append(edges, e.Addrs().Tunnel)
		}
		ctx, cancel := context.WithCancel(context.Background())
		rc := &runningConnector{cancel: cancel, done: make(chan error, 1)}
		go func() {
			rc.done <- connector.Run(ctx, connector.Options{
				Edges: edges, ServerName: "localhost", RootCAs: env.Control.DevCA.Pool(),
				TunnelID: id, Secret: secret, Service: origin.URL(),
				Logger:     slog.New(slog.NewTextHandler(logs, nil)),
				MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
			})
		}()
		t.Cleanup(cancel)
		return rc
	}

	unavailable("no connector yet")
	c1 := start(secret)
	connected(true)
	served("connector attached")
	if hits.Load() != 2 {
		t.Errorf("origin hits %d, want 2", hits.Load())
	}

	c1.stop(t)
	connected(false)
	unavailable("connector stopped")

	c2 := start(secret)
	connected(true)
	served("connector restarted")

	// Rotating the secret with no grace (the default keeps the old secret
	// for a day: TestTunnelSecretGrace) detaches the running connector; its
	// reconnects with the old secret are rejected by every edge.
	var rotated struct {
		TunnelSecret string `json:"tunnel_secret"`
	}
	rejected := logs.count("edge rejected the connector")
	rev = env.Call("POST", "/api/v1/tunnels/"+id+"/rotate_secret", map[string]any{"grace": "0s"}, &rotated)
	if rev == 0 || rotated.TunnelSecret == "" || rotated.TunnelSecret == secret {
		t.Fatalf("rotate: rev %d, a new secret: %v", rev, rotated.TunnelSecret != "" && rotated.TunnelSecret != secret)
	}
	env.WaitApplied(rev)
	connected(false)
	env.Eventually("the old secret rejected by both edges", func() error {
		if n := logs.count("edge rejected the connector") - rejected; n < 2 {
			return fmt.Errorf("%d rejections", n)
		}
		return nil
	})
	unavailable("old secret after rotation")
	c2.stop(t)

	c3 := start(rotated.TunnelSecret)
	connected(true)
	served("connector with the rotated secret")
	c3.stop(t)
	if logs.count(secret[:16]) != 0 || logs.count(rotated.TunnelSecret[:16]) != 0 {
		t.Error("a tunnel secret appears in the connector's logs")
	}
}
