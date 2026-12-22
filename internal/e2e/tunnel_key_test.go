package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// tunnelSite is a site at app.tkey.test behind a tunnel on two edges.
type tunnelSite struct {
	t      *testing.T
	env    *testenv.Env
	origin *testenv.Origin
	id     string
	secret string
	logs   *logLines
}

// tunnelView is what the API answers about a tunnel.
type tunnelView struct {
	TunnelSecret string                     `json:"tunnel_secret"`
	Tunnel       model.Tunnel               `json:"tunnel"`
	Key          model.TunnelKey            `json:"key"`
	Connections  *control.TunnelConnections `json:"connections"`
	Warnings     []control.TunnelWarning    `json:"warnings"`
}

func (v tunnelView) warns(kind string) bool {
	return slices.ContainsFunc(v.Warnings, func(w control.TunnelWarning) bool { return w.Kind == kind })
}

func newTunnelSite(t *testing.T) *tunnelSite {
	t.Helper()
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		Edge:  func(_ int, c *assemble.EdgeConfig) { c.Origins = egress.Policy{} },
	})
	s := &tunnelSite{t: t, env: env, logs: &logLines{}}
	s.origin = env.Origin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("private app")) }))
	var created struct {
		TunnelID     string `json:"tunnel_id"`
		TunnelSecret string `json:"tunnel_secret"`
	}
	env.Call("POST", "/api/v1/tunnels", map[string]any{"name": "office"}, &created)
	s.id, s.secret = created.TunnelID, created.TunnelSecret
	zone := webSite(t, env, "tkey.test", nil, s.origin, "direct")
	pool, _ := env.CreatePool(model.Pool{Name: "office", Origins: []model.Origin{{Name: "connector", Address: "tunnel:" + s.id}}})
	env.CreateRecord(zone.ID, model.Record{Name: "app", Type: "A", Content: "192.0.2.10", Proxied: true})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "app.tkey.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)
	return s
}

// call changes the tunnel through the API and waits until every edge runs
// the change.
func (s *tunnelSite) call(method, path string, body any) tunnelView {
	s.t.Helper()
	var out tunnelView
	r := s.env.Do(method, "/api/v1/tunnels/"+s.id+path, body)
	if r.Status/100 != 2 || r.Rev == 0 {
		s.t.Fatalf("%s %s: %d %s", method, path, r.Status, r.Body)
	}
	if len(r.Body) > 0 {
		r.Decode(s.t, &out)
	}
	s.env.WaitApplied(r.Rev)
	return out
}

func (s *tunnelSite) connect(name string, mod func(*connector.Options)) *runningConnector {
	s.t.Helper()
	o := connector.Options{
		ServerName: "localhost", RootCAs: s.env.Control.DevCA.Pool(), TunnelID: s.id, ConnectorID: name, Service: s.origin.URL(),
		Logger:     slog.New(slog.NewTextHandler(s.logs, nil)).With("connector", name),
		MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
	}
	for _, e := range s.env.Edges() {
		o.Edges = append(o.Edges, e.Addrs().Tunnel)
	}
	mod(&o)
	ctx, cancel := context.WithCancel(context.Background())
	rc := &runningConnector{cancel: cancel, done: make(chan error, 1)}
	go func() { rc.done <- connector.Run(ctx, o) }()
	s.t.Cleanup(cancel)
	return rc
}

// uses waits until, on every edge, the tunnel has connections on exactly
// the credentials in want ("secret", "secret_previous", "key").
func (s *tunnelSite) uses(what string, want ...string) {
	s.t.Helper()
	s.env.Eventually(what, func() error {
		for i, e := range s.env.Edges() {
			got := []string{}
			for _, c := range e.Status().TunnelAuth {
				if c.ID != s.id {
					continue
				}
				for name, n := range map[string]int{"secret": c.Secret, "secret_previous": c.SecretPrevious, "key": c.Key} {
					if n > 0 {
						got = append(got, name)
					}
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				return fmt.Errorf("edge %d has connections on %v, want %v", i, got, want)
			}
		}
		return nil
	})
}

func (s *tunnelSite) served(what string) {
	s.t.Helper()
	for i := range s.env.Edges() {
		expectOrigin(s.t, fmt.Sprintf("%s via edge %d", what, i), send(s.t, s.env.HTTPClient(i), visit{url: "http://app.tkey.test/"}), "private app")
	}
}

// refused waits until the connector name logs msg for both edges.
func (s *tunnelSite) refused(name, msg string) {
	s.t.Helper()
	s.env.Eventually(name+" refused by both edges", func() error {
		n := 0
		for i := range s.env.Edges() {
			addr := s.env.Edge(i).Addrs().Tunnel
			for _, line := range strings.Split(s.logs.text(), "\n") {
				if strings.Contains(line, "connector="+name) && strings.Contains(line, msg) && strings.Contains(line, addr) {
					n++
					break
				}
			}
		}
		if n < 2 {
			return fmt.Errorf("%d edges refused it", n)
		}
		return nil
	})
}

func (l *logLines) text() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestTunnelKeyMigration moves a tunnel from its secret to keys through the
// API without losing a request path: the keys are registered, the tunnel
// accepts both, the connectors change over one at a time (ed25519, then
// ML-DSA-65), the secret is turned off. A deleted key cuts its connector
// off, and only that one.
func TestTunnelKeyMigration(t *testing.T) {
	s := newTunnelSite(t)
	edKey := ed25519.NewKeyFromSeed(slices.Repeat([]byte{1}, 32))
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	signer := func(priv any) (*edgeconfig.TunnelAuthSigner, string) {
		t.Helper()
		k, err := edgeconfig.NewTunnelAuthSigner(priv)
		if err != nil {
			t.Fatal(err)
		}
		pem, err := edgeconfig.EncodeTunnelKeyPEM(k.Public())
		if err != nil {
			t.Fatal(err)
		}
		return k, string(pem)
	}
	ed, edPEM := signer(edKey)
	ml, mlPEM := signer(mlKey)

	old := s.connect("old", func(o *connector.Options) { o.Secret = s.secret })
	s.uses("the secret's connector", "secret")

	for _, pem := range []string{edPEM, mlPEM} {
		if v := s.call("POST", "/keys", map[string]any{"public_key_pem": pem}); !v.warns(control.WarnTunnelKeysUnused) {
			t.Errorf("a key registered on a tunnel in mode secret: warnings %+v", v.Warnings)
		}
	}
	s.connect("ed", func(o *connector.Options) { o.Key = ed })
	s.refused("ed", "edge refused the connector's key")
	s.uses("a key does not attach before the mode allows it", "secret")

	if v := s.call("PATCH", "", map[string]any{"auth": "secret_or_key"}); v.TunnelSecret != "" {
		t.Error("adding keys to the secret issued a new secret")
	}
	s.uses("both", "key", "secret")
	s.served("on both")
	old.stop(t)
	s.uses("the key alone", "key")
	s.served("on the ed25519 key")
	keyConns := func(i int) int {
		for _, c := range s.env.Edge(i).Status().TunnelAuth {
			if c.ID == s.id {
				return c.Key
			}
		}
		return 0
	}
	before := []int{keyConns(0), keyConns(1)}
	s.connect("ml", func(o *connector.Options) { o.Key, o.Secret = ml, s.secret })
	s.env.Eventually("the ML-DSA-65 connector on both edges", func() error {
		for i, n := range before {
			if got := keyConns(i); got <= n {
				return fmt.Errorf("edge %d has %d connections on keys, had %d", i, got, n)
			}
		}
		return nil
	})

	s.call("PATCH", "", map[string]any{"auth": "key"})
	s.connect("late", func(o *connector.Options) { o.Secret = s.secret })
	s.refused("late", "edge rejected the connector")
	s.uses("the secret is off", "key")
	if v := s.view(); v.Connections == nil || v.Connections.Secret != 0 || v.Connections.Key == 0 || v.Connections.PendingEdges != 0 {
		t.Errorf("the API shows connections %+v", v.Connections)
	}

	s.call("DELETE", "/keys/"+ed.KeyID(), nil)
	s.refused("ed", "edge refused the connector's key")
	s.uses("the other key still works", "key")
	s.served("on the ML-DSA-65 key")
	v := s.call("DELETE", "/keys/"+ml.KeyID(), nil)
	if !v.warns(control.WarnTunnelNoKeys) {
		t.Errorf("no key left: warnings %+v", v.Warnings)
	}
	s.uses("no credential left")
	if r := send(t, s.env.HTTPClient(0), visit{url: "http://app.tkey.test/"}); r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != "tunnel_unavailable" {
		t.Errorf("with every key deleted: %s", r.describe())
	}
	if strings.Contains(s.logs.text(), s.secret[:16]) {
		t.Error("the secret is in the connectors' logs")
	}
}

// view reads the tunnel.
func (s *tunnelSite) view() (out tunnelView) {
	s.t.Helper()
	s.env.Do("GET", "/api/v1/tunnels/"+s.id, nil).Decode(s.t, &out)
	return out
}

// TestTunnelSecretGrace rotates a tunnel's secret with the default grace:
// the running connector keeps serving on the previous secret, a new one
// attaches with either, the API shows that the previous one is in use, and
// ending the grace cuts it off at once.
func TestTunnelSecretGrace(t *testing.T) {
	s := newTunnelSite(t)
	s.connect("old", func(o *connector.Options) { o.Secret = s.secret })
	s.uses("the first secret", "secret")

	v := s.call("POST", "/rotate_secret", nil)
	if left := time.Until(v.Tunnel.PreviousSecretExpiresAt); left < 23*time.Hour || left > 24*time.Hour || !v.warns(control.WarnTunnelPreviousSecretValid) {
		t.Fatalf("rotate: grace %s, warnings %+v", left, v.Warnings)
	}
	s.uses("the previous secret keeps its connections", "secret_previous")
	s.served("on the previous secret")
	s.env.Eventually("the API shows the previous secret in use", func() error {
		if c := s.view().Connections; c == nil || c.SecretPrevious == 0 || c.Secret != 0 || c.PendingEdges != 0 {
			return fmt.Errorf("connections %+v", c)
		}
		return nil
	})
	s.connect("new", func(o *connector.Options) { o.Secret = v.TunnelSecret })
	s.connect("restarted", func(o *connector.Options) { o.Secret = s.secret })
	s.uses("both secrets", "secret", "secret_previous")

	s.call("POST", "/end_secret_grace", nil)
	s.uses("the previous secret is revoked", "secret")
	for _, name := range []string{"old", "restarted"} {
		s.refused(name, "edge rejected the connector")
	}
	s.served("on the new secret")
}
