package e2e

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// kexAlarms returns the key-exchange alarms of an edge's status.
func kexAlarms(st []string) []string {
	return slices.DeleteFunc(slices.Clone(st), func(a string) bool {
		return !slices.Contains([]string{edge.AlarmPQUnavailable, edge.AlarmControlLinkClassical, edge.AlarmControlLinkPlaintext, edge.AlarmControlKexRefused}, a) &&
			!strings.HasPrefix(a, edge.AlarmTunnelKexClassicalPrefix)
	})
}

// startTunnelConnector runs a real connector for tunnel id against every
// edge of env (configure adjusts its TLS config, onHandshake sees each
// handshake); it is stopped at the end of the test.
func startTunnelConnector(t *testing.T, env *testenv.Env, id, secret, service string, logs io.Writer,
	configure func(*tls.Config), onHandshake func(*tls.Conn)) *runningConnector {
	t.Helper()
	var edges []string
	for _, e := range env.Edges() {
		edges = append(edges, e.Addrs().Tunnel)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rc := &runningConnector{cancel: cancel, done: make(chan error, 1)}
	go func() {
		rc.done <- connector.Run(ctx, connector.Options{
			Edges: edges, ServerName: "localhost", RootCAs: env.Control.DevCA.Pool(),
			TunnelID: id, Secret: secret, Service: service,
			Logger:     slog.New(slog.NewTextHandler(logs, nil)),
			MinBackoff: 20 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
			ConfigureTLS: configure, OnHandshake: onHandshake,
		})
	}()
	t.Cleanup(func() { rc.stop(t) })
	return rc
}

// createTunnel creates a tunnel through the API, a pool reaching it and a
// route for host in zone; it returns the tunnel ID, its secret and the
// revision of the route.
func createTunnel(t *testing.T, env *testenv.Env, zone *model.Zone, name, host string) (id, secret string, rev uint64) {
	t.Helper()
	var created struct {
		TunnelID     string `json:"tunnel_id"`
		TunnelSecret string `json:"tunnel_secret"`
	}
	env.Call("POST", "/api/v1/tunnels", map[string]any{"name": name}, &created)
	pool, _ := env.CreatePool(model.Pool{Name: "tunnel-" + name, Origins: []model.Origin{{Name: "connector", Address: "tunnel:" + created.TunnelID}}})
	env.CreateRecord(zone.ID, model.Record{Name: strings.TrimSuffix(host, "."+zone.Name), Type: "A", Content: "192.0.2.10", Proxied: true})
	_, rev = env.CreateRoute(zone.ID, model.Route{Host: host, Pools: []string{pool.ID}})
	return created.TunnelID, created.TunnelSecret, rev
}

// TestPQKex runs every TLS path of the platform with Go's defaults and
// checks that each negotiates the X25519MLKEM768 hybrid and is recorded:
// on the edge's monitor visitor (HTTPS visitor), origin (an HTTPS origin),
// probe (an https health check), tunnel (a real connector) and
// control_client (HTTPSync over TLS); on the control plane's monitor
// control_server (also served by GET /api/v1/tls); in the connector's hook.
// The access log names each visitor connection's key exchange (tls_kex),
// the edge exports edge_tls_handshakes_total, its self-test passed and no
// key-exchange alarm is raised. An origin restricted to X25519 is recorded
// as such, without an alarm (origins stay prefer).
func TestPQKex(t *testing.T) {
	logs := &logLines{}
	env := testenv.Start(t, testenv.Options{
		HTTPSync: true, ControlTLS: true,
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
		Edge:   tuneEdges(func(_ int, o *edge.Options) { o.AccessLog = true }),
	})
	if !strings.HasPrefix(env.URL, "https://") {
		t.Fatalf("control plane URL %s: ControlTLS is not served over TLS", env.URL)
	}

	// A website on an HTTPS origin, health-checked over HTTPS.
	origin := env.TLSOrigin(text("pq origin"))
	zone, _ := env.CreateZone("pq.test", map[string]any{"ssl_mode": "full"})
	pool, _ := env.CreatePool(model.Pool{Name: "pq", Origins: []model.Origin{origin.PoolOrigin("o1")},
		HealthCheck: &model.HealthCheck{Type: "https", Interval: model.Duration(model.MinHealthInterval), Timeout: model.Duration(model.MinHealthInterval / 2), SkipVerify: true}})
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	env.CreateRoute(zone.ID, model.Route{Host: "www.pq.test", Pools: []string{pool.ID}})
	// A classical-only origin.
	classic, _ := env.CreateZone("classic.test", map[string]any{"ssl_mode": "full"})
	cpool, _ := env.CreatePool(model.Pool{Name: "classic", Origins: []model.Origin{tlsOrigin(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, text("classical origin"))}})
	env.CreateRecord(classic.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	env.CreateRoute(classic.ID, model.Route{Host: "www.classic.test", Pools: []string{cpool.ID}})
	// A tunnel.
	app := env.Origin(text("tunnel app"))
	id, secret, rev := createTunnel(t, env, zone, "pq", "app.pq.test")
	env.WaitApplied(rev)
	env.WaitCertificate(zone.ID, "www.pq.test")

	connMon := tlskex.NewMonitor(nil)
	startTunnelConnector(t, env, id, secret, app.URL(), logs, nil, func(tc *tls.Conn) {
		if r, ok := tlskex.ConnGroup(tc); ok {
			connMon.Record(tlskex.PathConnector, r)
		}
	})
	env.Eventually("the tunnel attached", func() error {
		if !slices.Contains(env.Edge(0).Status().Tunnels, id) {
			return fmt.Errorf("tunnels %v", env.Edge(0).Status().Tunnels)
		}
		return nil
	})

	c := env.HTTPClient(0)
	expectOrigin(t, "https visitor", send(t, c, visit{url: "https://www.pq.test/"}), "pq origin")
	expectOrigin(t, "http visitor", send(t, c, visit{url: "http://www.pq.test/"}), "pq origin")
	expectOrigin(t, "classical origin", send(t, c, visit{url: "http://www.classic.test/"}), "classical origin")
	expectOrigin(t, "tunnel", send(t, c, visit{url: "http://app.pq.test/"}), "tunnel app")

	mon := env.EdgeKex(0)
	env.Eventually("an https health probe", func() error {
		if mon.Count(tlskex.PathProbe, tlskex.LabelX25519MLKEM768) == 0 {
			return fmt.Errorf("probe %+v", mon.Snapshot().Paths[tlskex.PathProbe])
		}
		return nil
	})
	for _, p := range []tlskex.Path{tlskex.PathVisitor, tlskex.PathOrigin, tlskex.PathProbe, tlskex.PathTunnel, tlskex.PathControlClient} {
		if mon.Count(p, tlskex.LabelX25519MLKEM768) == 0 {
			t.Errorf("edge path %s: no X25519MLKEM768 handshake recorded: %+v", p, mon.Snapshot().Paths[p])
		}
	}
	if mon.Count(tlskex.PathOrigin, tlskex.LabelX25519) == 0 {
		t.Errorf("the classical origin was not recorded as X25519: %+v", mon.Snapshot().Paths[tlskex.PathOrigin])
	}
	if st := mon.SelfTest(); !st.Ran || !st.OK {
		t.Errorf("edge self-test %+v", st)
	}
	if got := kexAlarms(env.Edge(0).Status().Alarms); len(got) != 0 {
		t.Errorf("key-exchange alarms %v", got)
	}
	if n := metricValue(t, env.Edge(0), `edge_tls_handshakes_total{path="visitor",group="X25519MLKEM768"}`); n < 1 {
		t.Errorf("edge_tls_handshakes_total visitor X25519MLKEM768 = %v", n)
	}
	if connMon.Count(tlskex.PathConnector, tlskex.LabelX25519MLKEM768) == 0 {
		t.Errorf("connector hook: %+v", connMon.Snapshot().Paths[tlskex.PathConnector])
	}

	ctl := env.ControlKex()
	if ctl.Count(tlskex.PathControlServer, tlskex.LabelX25519MLKEM768) == 0 {
		t.Errorf("control_server: %+v", ctl.Snapshot().Paths[tlskex.PathControlServer])
	}
	var report tlskex.Report
	env.Call("GET", "/api/v1/tls", nil, &report)
	if cs := report.Paths[tlskex.PathControlServer]; cs.Hybrid == 0 || cs.Hybrid != cs.Total || !report.SelfTest.OK {
		t.Errorf("GET /api/v1/tls: %+v", report)
	}

	for _, want := range []string{"tls_kex=" + tlskex.LabelX25519MLKEM768, "tls_kex=" + tlskex.LabelPlaintext} {
		if logs.count(want) == 0 {
			t.Errorf("no access log line with %s", want)
		}
	}
}

// classicalProxy is a TLS-terminating reverse proxy in front of the
// control plane that speaks only X25519 to its clients (a middlebox
// without the hybrid). It presents a dev CA certificate for "localhost",
// as the control plane does.
func classicalProxy(t *testing.T, env *testenv.Env) string {
	t.Helper()
	conf, err := assemble.DevTLSConfig(context.Background(), env.Control.DevCA, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	conf.CurvePreferences = []tls.CurveID{tls.X25519}
	target, err := url.Parse(env.URL)
	if err != nil {
		t.Fatal(err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.Control.DevCA.Pool(), ServerName: "localhost"}}
	rp.FlushInterval = -1
	rp.ErrorLog = log.New(io.Discard, "", 0)
	srv := httptest.NewUnstartedServer(rp)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // refused handshakes
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
		rp.Transport.(*http.Transport).CloseIdleConnections()
	})
	return srv.URL
}

// TestPQKexClassicalControlLink puts a classical TLS proxy between edges
// and the control plane. An edge in prefer mode keeps syncing through it
// and raises control_link_classical. An edge with -control-kex require
// refuses the proxy at the handshake: it raises control_kex_refused and
// keeps serving its last-known-good config (fail static) without picking
// up newer revisions. A new edge in require mode without a last-known-good
// config stays unready.
func TestPQKexClassicalControlLink(t *testing.T) {
	var proxy atomic.Value
	proxy.Store("")
	env := testenv.Start(t, testenv.Options{
		Edges: 2, HTTPSync: true, ControlTLS: true,
		Edge: func(i int, c *assemble.EdgeConfig) {
			if u := proxy.Load().(string); u != "" {
				c.ControlURL, c.ControlKexRequire = u, i == 1
			}
		},
	})
	origin := env.Origin(text("served"))
	zone := webSite(t, env, "lkg.test", nil, origin)
	_, rev1 := env.CreateRecord(zone.ID, model.Record{Name: "v1", Type: "TXT", Content: "one"})
	env.WaitApplied(rev1)
	env.Edge(1).WaitLKG(rev1)

	proxy.Store(classicalProxy(t, env))
	env.RestartEdge(0)
	env.RestartEdge(1)
	_, rev2 := env.CreateRecord(zone.ID, model.Record{Name: "v2", Type: "TXT", Content: "two"})

	// prefer: syncs through the proxy, alarmed.
	env.Edge(0).WaitApplied(rev2)
	env.Eventually("edge 0 raises "+edge.AlarmControlLinkClassical, func() error {
		if got := kexAlarms(env.Edge(0).Status().Alarms); !slices.Equal(got, []string{edge.AlarmControlLinkClassical}) {
			return fmt.Errorf("alarms %v", got)
		}
		return nil
	})
	if last, _ := env.EdgeKex(0).Last(tlskex.PathControlClient); last.Label != tlskex.LabelX25519 {
		t.Errorf("edge 0 last control_client %+v", last)
	}

	// require: refused, fail static on the LKG.
	env.Eventually("edge 1 raises "+edge.AlarmControlKexRefused, func() error {
		if got := kexAlarms(env.Edge(1).Status().Alarms); !slices.Equal(got, []string{edge.AlarmControlKexRefused}) {
			return fmt.Errorf("alarms %v", got)
		}
		return nil
	})
	if got := env.Edge(1).Status().Applied.Rev; got < rev1 || got >= rev2 {
		t.Errorf("edge 1 runs revision %d; want its last-known-good %d, not %d", got, rev1, rev2)
	}
	expectOrigin(t, "edge 1 serving its last-known-good config", send(t, env.HTTPClient(1), visit{url: "http://www.lkg.test/"}), "served")
	if env.EdgeKex(1).Count(tlskex.PathControlClient, tlskex.LabelX25519) != 0 {
		t.Errorf("edge 1 completed a classical handshake with the proxy")
	}

	// require, no LKG: never ready.
	dir := t.TempDir()
	ident, err := os.ReadFile(filepath.Join(env.Edge(1).StateDir(), assemble.IdentityFileName))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, assemble.IdentityFileName), ident, 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := assemble.NewEdge(context.Background(), assemble.EdgeConfig{
		EdgeID: "fresh", StateDir: dir, ControlURL: proxy.Load().(string), ControlKexRequire: true, PollWait: time.Second,
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.Control.DevCA.Pool(), ServerName: "localhost"}}},
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- fresh.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("fresh edge: %v", err)
		}
	}()
	waitUntil(t, testenv.WaitTimeout, "the fresh edge raises "+edge.AlarmControlKexRefused, func() bool {
		return slices.Contains(fresh.Edge.Status().Alarms, edge.AlarmControlKexRefused)
	})
	rec := httptest.NewRecorder()
	fresh.Edge.AdminHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "no configuration loaded") {
		t.Errorf("fresh edge /readyz: %d %s; want 503 without a configuration", rec.Code, rec.Body)
	}
}

// TestPQKexTunnelRequire: an edge with -tunnel-kex require refuses a
// connector restricted to X25519 at the TLS handshake and accepts a
// default one; an edge in prefer mode accepts both and raises
// tunnel_kex_classical:<tunnel> for the classical one.
func TestPQKexTunnelRequire(t *testing.T) {
	logs := &logLines{}
	env := testenv.Start(t, testenv.Options{
		Edges:  2,
		Logger: slog.New(slog.NewTextHandler(logs, nil)),
		Edge:   func(i int, c *assemble.EdgeConfig) { c.TunnelKexRequire = i == 0 },
	})
	zone, _ := env.CreateZone("tun.test", map[string]any{"ssl_mode": "flexible"})
	classicID, classicSecret, _ := createTunnel(t, env, zone, "classic", "classic.tun.test")
	pqID, pqSecret, rev := createTunnel(t, env, zone, "pq", "pq.tun.test")
	env.WaitApplied(rev)
	app := env.Origin(text("app"))

	var classicalHandshakes atomic.Int64
	startTunnelConnector(t, env, classicID, classicSecret, app.URL(), io.Discard,
		func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} },
		func(*tls.Conn) { classicalHandshakes.Add(1) })
	startTunnelConnector(t, env, pqID, pqSecret, app.URL(), io.Discard, nil, nil)

	env.Eventually("tunnels attached", func() error {
		t0, t1 := env.Edge(0).Status().Tunnels, env.Edge(1).Status().Tunnels
		if !slices.Equal(t0, []string{pqID}) || !slices.Contains(t1, pqID) || !slices.Contains(t1, classicID) {
			return fmt.Errorf("edge 0 %v, edge 1 %v", t0, t1)
		}
		if logs.count("tunnel tls handshake failed") == 0 {
			return fmt.Errorf("no refused handshake logged yet")
		}
		return nil
	})
	if logs.count("kex_require=true") == 0 {
		t.Error("the refused handshake is not logged with kex_require=true")
	}
	expectOrigin(t, "pq tunnel via the require edge", send(t, env.HTTPClient(0), visit{url: "http://pq.tun.test/"}), "app")
	expectOrigin(t, "classical tunnel via the prefer edge", send(t, env.HTTPClient(1), visit{url: "http://classic.tun.test/"}), "app")
	if r := send(t, env.HTTPClient(0), visit{url: "http://classic.tun.test/"}); r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != "tunnel_unavailable" {
		t.Errorf("classical tunnel via the require edge: %s; want 502 tunnel_unavailable", r.describe())
	}

	if n := env.EdgeKex(0).Count(tlskex.PathTunnel, tlskex.LabelX25519); n != 0 {
		t.Errorf("the require edge completed %d classical tunnel handshakes", n)
	}
	if env.EdgeKex(0).Count(tlskex.PathTunnel, tlskex.LabelX25519MLKEM768) == 0 || env.EdgeKex(1).Count(tlskex.PathTunnel, tlskex.LabelX25519) == 0 {
		t.Errorf("tunnel paths: edge 0 %+v, edge 1 %+v", env.EdgeKex(0).Snapshot().Paths[tlskex.PathTunnel], env.EdgeKex(1).Snapshot().Paths[tlskex.PathTunnel])
	}
	if got := kexAlarms(env.Edge(0).Status().Alarms); len(got) != 0 {
		t.Errorf("require edge alarms %v", got)
	}
	if got := kexAlarms(env.Edge(1).Status().Alarms); !slices.Equal(got, []string{edge.AlarmTunnelKexClassicalPrefix + classicID}) {
		t.Errorf("prefer edge alarms %v, want %s", got, edge.AlarmTunnelKexClassicalPrefix+classicID)
	}
	if classicalHandshakes.Load() == 0 {
		t.Error("the classical connector's hook saw no handshake (with the prefer edge)")
	}
}
