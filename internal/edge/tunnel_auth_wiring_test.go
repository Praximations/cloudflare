package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func testTunnelKey(t testing.TB, seed byte) (*edgeconfig.TunnelAuthSigner, edgeconfig.TunnelKey) {
	t.Helper()
	s, err := edgeconfig.NewTunnelAuthSigner(ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	k, err := edgeconfig.NewTunnelKey(s.Public())
	if err != nil {
		t.Fatal(err)
	}
	return s, k
}

func tunnelWithAuth(t testing.TB, id, name, secret string, a edgeconfig.TunnelAuth) edgeconfig.Tunnel {
	t.Helper()
	tn := edgeconfig.Tunnel{ID: id, Name: name, SecretSHA256: hashHex(secret)}
	if a.Mode == edgeconfig.TunnelAuthKey {
		tn.SecretSHA256 = edgeconfig.NoTunnelSecret
	}
	if err := tn.SetAuth(a); err != nil {
		t.Fatal(err)
	}
	return tn
}

// TestTunnelAuthMetricsAndStatus: what an operator reads before ending a
// grace or turning the secret off. A rotation with a grace moves the live
// connection to secret_previous in the gauge, in /status and in the report
// to the control plane, although no connection came or went.
func TestTunnelAuthMetricsAndStatus(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "tunnel-ca")
	clock := newClock()
	key, pub := testTunnelKey(t, 1)
	ln := listen(t)
	e := newTestEdge(t, Options{
		Now: clock.Now, Listeners: Listeners{Tunnel: ln}, AdminToken: adminToken,
		TunnelTLS: &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"edge.test"}, false)}},
	})
	// Every series exists before anything connects.
	for _, m := range tunnel.AuthMethods() {
		for _, name := range []string{`edge_tunnel_auth_total{method=%q}`, `edge_tunnel_connections{auth=%q}`} {
			if got := metric(t, e, fmt.Sprintf(name, m)); got != "0" {
				t.Errorf(name+" = %q before any connection, want 0", m, got)
			}
		}
	}
	for _, r := range tunnel.AuthFailureReasons() {
		if got := metric(t, e, fmt.Sprintf(`edge_tunnel_auth_failures_total{reason=%q}`, r)); got != "0" {
			t.Errorf("edge_tunnel_auth_failures_total{reason=%q} = %q, want 0", r, got)
		}
	}

	load := func(rev uint64, a edgeconfig.TunnelAuth, secret string) {
		t.Helper()
		mustLoad(t, e, testConfig(t, rev, origin.URL, func(c *edgeconfig.Config) {
			c.Tunnels = []edgeconfig.Tunnel{tunnelWithAuth(t, "tn_a", "office", secret, a)}
		}))
	}
	either := edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthSecretOrKey, Keys: []edgeconfig.TunnelKey{pub}}
	load(1, either, "first")
	runEdge(t, e)
	run := func(id string, mod func(*connector.Options)) {
		o := connector.Options{
			Edges: []string{ln.Addr().String()}, ServerName: "edge.test", RootCAs: ca.pool, ConnectorID: id,
			TunnelID: "tn_a", Service: origin.URL, Logger: quietLogger(),
			MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		}
		mod(&o)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- connector.Run(ctx, o) }()
		t.Cleanup(func() { cancel(); <-done })
	}
	run("c-secret", func(o *connector.Options) { o.Secret = "first" })
	run("c-key", func(o *connector.Options) { o.Key = key })
	counts := func(want configsync.TunnelAuthCount) func() bool {
		return func() bool { return slices.Equal(e.Status().TunnelAuth, []configsync.TunnelAuthCount{want}) }
	}
	waitFor(t, 10*time.Second, "both connectors", counts(configsync.TunnelAuthCount{ID: "tn_a", Secret: 1, Key: 1}))
	gauge := func(secret, previous, keys string) {
		t.Helper()
		for m, want := range map[string]string{"secret": secret, "secret_previous": previous, "key": keys} {
			if got := metric(t, e, fmt.Sprintf(`edge_tunnel_connections{auth=%q}`, m)); got != want {
				t.Errorf("edge_tunnel_connections{auth=%q} = %q, want %s", m, got, want)
			}
		}
	}
	gauge("1", "0", "1")

	rotated := either
	rotated.PreviousSecretSHA256, rotated.PreviousSecretExpiresAt = hashHex("first"), clock.Now().Add(time.Hour)
	load(2, rotated, "second")
	if got := e.Status().TunnelAuth; !slices.Equal(got, []configsync.TunnelAuthCount{{ID: "tn_a", SecretPrevious: 1, Key: 1}}) {
		t.Errorf("status after a rotation with a grace: %+v", got)
	}
	gauge("0", "1", "1")
	var admStatus struct {
		TunnelAuth []configsync.TunnelAuthCount `json:"tunnel_auth"`
	}
	if err := json.Unmarshal(admin(e.AdminHandler(), "/status", adminToken).Body.Bytes(), &admStatus); err != nil || !slices.Equal(admStatus.TunnelAuth, e.Status().TunnelAuth) {
		t.Errorf("/status shows %+v (%v)", admStatus, err)
	}

	load(3, either, "second") // the grace is ended early
	waitFor(t, 10*time.Second, "the previous secret's connection to go", counts(configsync.TunnelAuthCount{ID: "tn_a", Key: 1}))
	gauge("0", "0", "1")
	waitFor(t, 10*time.Second, "its reconnect to be refused", func() bool {
		return metric(t, e, `edge_tunnel_auth_failures_total{reason="bad_secret"}`) != "0"
	})
	if got := metric(t, e, `edge_tunnel_auth_total{method="key"}`); got != "1" {
		t.Errorf("edge_tunnel_auth_total{method=key} = %s", got)
	}
}

// TestTrustedConfigKeyOpensNoTunnel: the keys an edge verifies its configs
// with authenticate no connector.
func TestTrustedConfigKeyOpensNoTunnel(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "tunnel-ca")
	priv := ed25519.NewKeyFromSeed(slices.Repeat([]byte{5}, 32))
	shared, sharedPub := testTunnelKey(t, 5)
	own, ownPub := testTunnelKey(t, 6)
	ln := listen(t)
	e := newTestEdge(t, Options{
		Listeners: Listeners{Tunnel: ln}, TrustedKeys: edgeconfig.NewKeys(priv.Public().(ed25519.PublicKey)),
		TunnelTLS: &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"edge.test"}, false)}},
	})
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Tunnels = []edgeconfig.Tunnel{tunnelWithAuth(t, "tn_a", "office", "",
			edgeconfig.TunnelAuth{Mode: edgeconfig.TunnelAuthKey, Keys: []edgeconfig.TunnelKey{sharedPub, ownPub}})}
	})
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	mustLoad(t, e, cfg)
	runEdge(t, e)
	for id, key := range map[string]*edgeconfig.TunnelAuthSigner{"shared": shared, "own": own} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- connector.Run(ctx, connector.Options{
				Edges: []string{ln.Addr().String()}, ServerName: "edge.test", RootCAs: ca.pool, ConnectorID: id,
				TunnelID: "tn_a", Key: key, Service: origin.URL, Logger: quietLogger(),
				MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
			})
		}()
		t.Cleanup(func() { cancel(); <-done })
	}
	waitFor(t, 10*time.Second, "the config key to be refused and the other one accepted", func() bool {
		return metric(t, e, `edge_tunnel_auth_failures_total{reason="unknown_key"}`) != "0" &&
			slices.Equal(e.Status().TunnelAuth, []configsync.TunnelAuthCount{{ID: "tn_a", Key: 1}})
	})
}

// TestTunnelAuthNotShown: the tunnel's name carries the previous secret's
// digest and the public keys; nothing the edge shows or logs repeats them.
func TestTunnelAuthNotShown(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	_, pub := testTunnelKey(t, 2)
	until := clock.Now().Add(time.Hour)
	bad := edgeconfig.Tunnel{ID: "tn_c", Name: "later\ntunnel-auth/9 {\"x\":\"" + hashHex("prev") + "\"}", SecretSHA256: hashHex("s")}
	e := newTestEdge(t, Options{Now: clock.Now, AdminToken: adminToken})
	mustLoad(t, e, testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Tunnels = []edgeconfig.Tunnel{
			tunnelWithAuth(t, "tn_a", "office", "s", edgeconfig.TunnelAuth{
				Mode: edgeconfig.TunnelAuthSecretOrKey, Keys: []edgeconfig.TunnelKey{pub},
				PreviousSecretSHA256: hashHex("prev"), PreviousSecretExpiresAt: until,
			}),
			tunnelWithAuth(t, "tn_b", "plain", "s", edgeconfig.TunnelAuth{}),
			bad,
		}
	}))
	debug := admin(e.AdminHandler(), "/debug/config", adminToken).Body.String()
	status, err := json.Marshal(e.Status())
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"/debug/config": debug, "Status()": string(status),
		"/status":  admin(e.AdminHandler(), "/status", adminToken).Body.String(),
		"/metrics": admin(e.AdminHandler(), "/metrics", "").Body.String(),
	} {
		for _, s := range []string{"tunnel-auth/", hashHex("prev"), hashHex("s"), pub.SPKI} {
			if strings.Contains(out, s) {
				t.Errorf("%s shows %.20s...", name, s)
			}
		}
	}
	var dc configSummary
	if err := json.Unmarshal([]byte(debug), &dc); err != nil || len(dc.Tunnels) != 3 {
		t.Fatalf("%s (%v)", debug, err)
	}
	a, b, c := dc.Tunnels[0], dc.Tunnels[1], dc.Tunnels[2]
	if a.Name != "office" || a.Auth != "secret_or_key" || a.Keys != 1 || a.PreviousSecretExpiresAt == nil || !a.PreviousSecretExpiresAt.Equal(until) {
		t.Errorf("office: %+v", a)
	}
	if b != (tunnelSummary{ID: "tn_b", Name: "plain"}) || c != (tunnelSummary{ID: "tn_c", Name: "later", Auth: "unreadable"}) {
		t.Errorf("plain: %+v, later: %+v", b, c)
	}
}

// worstTunnelAuth is more tunnels than a status holds, with the longest IDs
// a config can carry.
func worstTunnelAuth() map[string]tunnel.AuthCounts {
	m := map[string]tunnel.AuthCounts{}
	for i := range maxTunnels + 10 {
		m[fmt.Sprintf("%0128d", i)] = tunnel.AuthCounts{Secret: 16, SecretPrevious: 16, Key: 16}
	}
	return m
}

func TestBoundTunnelAuth(t *testing.T) {
	out, truncated := boundTunnelAuth(worstTunnelAuth(), maxTunnels, maxTunnelAuthBytes)
	b, err := json.Marshal(out)
	if err != nil || !truncated || len(b) > maxTunnelAuthBytes || len(out) < 500 {
		t.Fatalf("%d entries, %d bytes, truncated %v (%v)", len(out), len(b), truncated, err)
	}
	// The most tunnels a control plane has (model.MaxTunnels), with its IDs.
	m := map[string]tunnel.AuthCounts{}
	for i := range 1000 {
		m[fmt.Sprintf("tn_%020d", i)] = tunnel.AuthCounts{Secret: 5, SecretPrevious: 5, Key: 6}
	}
	out, truncated = boundTunnelAuth(m, maxTunnels, maxTunnelAuthBytes)
	b, _ = json.Marshal(out)
	if truncated || len(out) != 1000 || out[0].ID != "tn_00000000000000000000" {
		t.Fatalf("%d of 1000 tunnels, %d bytes", len(out), len(b))
	}
	if out, truncated := boundTunnelAuth(nil, maxTunnels, maxTunnelAuthBytes); out != nil || truncated {
		t.Fatalf("none: %v, %v", out, truncated)
	}
}
