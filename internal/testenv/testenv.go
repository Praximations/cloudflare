// Package testenv starts a complete platform in process for end-to-end
// tests, wired exactly as `platform dev` and `platform control`/`edge` wire
// it (package assemble):
//
//   - a control plane: memory store, control service (DevMode, dev CA,
//     immediate rollout lane unless Options.Lane says otherwise) and the
//     REST API served on 127.0.0.1:0 with a random admin token;
//   - its config Hub;
//   - N edges (default 1), each with real listeners on 127.0.0.1:0 (HTTP,
//     HTTPS, DNS over UDP and TCP, tunnel, admin) and a state directory. An
//     edge polls the Hub in process (Hub.SourceFor through the wire format),
//     or, with Options.HTTPSync, enrolls with a join token created through
//     the API and long-polls the API over HTTP, like `platform edge`.
//
// A test drives it through the API (Do, Call and the typed helpers),
// waits for its writes to reach the edges (WaitApplied with the
// X-Config-Revision of the write), then talks to the edges like a visitor
// would (HTTPClient, DNS). Origin starts an origin server for pools.
// StopControl and RestartEdge exercise fail-static behaviour. Everything is
// torn down by t.Cleanup; the platform's logs are kept in memory and
// printed when the test fails.
//
//	env := testenv.Start(t, testenv.Options{})
//	origin := env.Origin(handler)
//	zone, _ := env.CreateZone("example.test", map[string]any{"ssl_mode": "flexible"})
//	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
//	pool, _ := env.CreatePool(model.Pool{Name: "web", Origins: []model.Origin{origin.PoolOrigin("o1")}})
//	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.example.test", Pools: []string{pool.ID}})
//	env.WaitApplied(rev)
//	env.WaitCertificate(zone.ID, "www.example.test") // for https:// (issued after the zone)
//	resp, err := env.HTTPClient(0).Get("https://www.example.test/")
//
// Helpers that fail the test (WaitApplied, Call, ...) must be called from
// the test's goroutine.
package testenv

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// Platform parameters of every Env: proxied names resolve to the edge
// addresses, zones are delegated to ns1 and ns2 of the platform zone.
const (
	EdgeIPv4     = "192.0.2.80"
	EdgeIPv6     = "2001:db8::80"
	PlatformZone = "platform.test"
	NS1          = "ns1.platform.test"
	NS2          = "ns2.platform.test"
)

// Timing of an Env.
const (
	// WaitTimeout bounds every wait of the helpers (WaitApplied,
	// Eventually, ...).
	WaitTimeout = 10 * time.Second
	// RolloutTick is the control plane's rollout tick: a change reaches the
	// edges a tick after it is published.
	RolloutTick = 50 * time.Millisecond
	// WatchdogWindow is the edges' default watchdog window: a revision
	// that ran this long without faults is written as last-known-good.
	WatchdogWindow = 250 * time.Millisecond
	// stopTimeout bounds the shutdown of one component at teardown.
	stopTimeout = 20 * time.Second
	// seedWait is the rollout's start-up report round with a staged lane.
	seedWait = 100 * time.Millisecond
)

// Options configures Start. The zero value is one in-process edge on the
// immediate rollout lane.
type Options struct {
	// Edges is the number of edges (default 1).
	Edges int
	// HTTPSync makes every edge enroll with a join token (created through
	// the API) and long-poll the API over HTTP, as `platform edge` does,
	// instead of polling the Hub in process. Only such edges lose contact
	// when StopControl stops the control plane.
	HTTPSync bool
	// Lane is the rollout lane; "" is the immediate lane (DevMode). With a
	// staged lane Start approves the rollout's seed hold once, so the edges
	// start from a decided stable revision; later revisions roll out in
	// stages (set the plans with Control).
	Lane rollout.Lane
	// SigningKeys sign every config the control plane publishes; edges
	// verify with TrustedKeys (empty: no verification).
	SigningKeys []ed25519.PrivateKey
	TrustedKeys edgeconfig.Keys
	// Control, if set, adjusts the control options before the control
	// plane is built (rollout plans, gates, clocks, ...).
	Control func(*control.Options)
	// LiveWindow is how long after its last poll or report the control
	// plane counts an edge as live (configsync.HubOptions.LiveWindow;
	// default 90s). A short one lets a test see a stopped edge go down,
	// e.g. leave the health feed's answers. Keep it well above how often
	// the edges poll: with HTTPSync, EdgeConfig.PollWait (5s here unless
	// Edge sets it); in process, the Hub's long-poll wait (60s), so only
	// HTTPSync edges stay live under a short window.
	LiveWindow time.Duration
	// Edge, if set, adjusts edge i's configuration before it is built, at
	// Start and at every RestartEdge (Tune, labels, trusted keys, ...). It
	// must not change Listeners.
	Edge func(i int, cfg *assemble.EdgeConfig)
	// Logger receives the platform's logs. By default they are kept in
	// memory (the most recent ones) and printed if the test fails.
	Logger *slog.Logger
	// ACME, if set, also registers the ACME issuer ("acme"), as
	// `platform control -acme-directory` does: it answers challenges with
	// the platform's own solvers (dns-01 from the edges' DNS, http-01 from
	// their proxy). The dev CA stays the default issuer unless Control
	// sets DefaultIssuer; zones pick "acme" with the cert_issuer setting.
	ACME *assemble.ACMEConfig
	// AdminAuth, if set, adjusts the control plane's admin authorization
	// before it is built: it may set the ControlConfig fields
	// AdminTokenFiles, TokenReload, AuditLog and AuditLogMaxBytes (scoped
	// token files and the audit log, as `platform control` does). The
	// admin token AdminToken stays valid.
	AdminAuth func(*assemble.ControlConfig)
	// ControlTLS serves the control plane over TLS (kex.go): a dev CA
	// certificate for "localhost", URL https://127.0.0.1:port, and the
	// edges and the API client verify it (ServerName "localhost"). It
	// needs HTTPSync (Start fails the test otherwise).
	// ControlTLSConfig, if set, adjusts the server's TLS config (e.g. its
	// CurvePreferences) before Run.
	ControlTLS       bool
	ControlTLSConfig func(*tls.Config)
}

// Env is a running platform. Create it with Start.
type Env struct {
	// Control is the control plane: Service, Hub, Store, DevCA.
	Control *assemble.Control
	// URL is the control plane's base URL (http://127.0.0.1:port); the
	// API is under URL/api/v1 and the edge endpoints under URL/edge/v1.
	URL string
	// AdminToken is the API's bearer token.
	AdminToken string

	t         testing.TB
	o         Options
	dir       string
	log       *slog.Logger
	logs      *logBuffer
	tunnelTLS *tls.Config
	joinToken string
	api       *http.Client

	ctlCancel context.CancelFunc
	ctlDone   chan error
	ctlOnce   sync.Once

	edges   []*Edge
	mu      sync.Mutex // guards origins and clients
	origins []*Origin
	clients []*http.Client
}

// Platform returns the platform parameters of every Env.
func Platform() compile.Platform {
	return compile.Platform{
		EdgeAddrs: []edgeconfig.EdgeAddr{{IP: EdgeIPv4}, {IP: EdgeIPv6}},
		Nameservers: []compile.Nameserver{
			{Host: NS1, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
			{Host: NS2, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
		},
		Zone: PlatformZone,
	}
}

// Start builds and runs a platform for the test and registers its
// teardown with t.Cleanup. It returns once every edge has reached the
// control plane (and, with a staged lane, the seed hold is approved), so
// that a later WaitApplied waits for every edge.
func Start(t testing.TB, o Options) *Env {
	t.Helper()
	if o.Edges <= 0 {
		o.Edges = 1
	}
	env := &Env{t: t, o: o, dir: t.TempDir(), api: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{}}}
	env.log = o.Logger
	if env.log == nil {
		env.logs = newLogBuffer(logBufferSize)
		env.log = slog.New(slog.NewTextHandler(env.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	// Registered after t.TempDir: cleanups run last-in first-out, so
	// everything is stopped before the state directories are removed.
	t.Cleanup(env.teardown)

	token, err := assemble.RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	env.AdminToken = token
	opts := control.Options{
		DevMode:     true,
		Platform:    Platform(),
		RolloutLane: o.Lane,
		RolloutTick: RolloutTick,
		SigningKeys: o.SigningKeys,
		// The edges' origin policy (originPolicy), mirrored so pool saves
		// are judged as these edges judge origins.
		EdgeOrigins: control.EdgeOriginPolicy{AllowLoopback: originPolicy.AllowLoopback, AllowPrivate: originPolicy.AllowPrivate},
	}
	if env.staged() {
		opts.RolloutSeedWait = seedWait
	}
	if o.Control != nil {
		o.Control(&opts)
	}
	ctx := context.Background()
	if o.ControlTLS && !o.HTTPSync {
		t.Fatal("testenv: ControlTLS needs HTTPSync")
	}
	cc := assemble.ControlConfig{
		Options:     opts,
		Hub:         configsync.HubOptions{LiveWindow: o.LiveWindow},
		AdminTokens: []string{token},
		DevCA:       true,
		ACME:        o.ACME,
		Logger:      env.log,
	}
	if o.AdminAuth != nil {
		o.AdminAuth(&cc)
	}
	ctl, err := assemble.NewControl(ctx, cc)
	if err != nil {
		t.Fatalf("testenv: control plane: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ctl.Close()
		t.Fatalf("testenv: API listener: %v", err)
	}
	env.Control, env.URL = ctl, "http://"+ln.Addr().String()
	ctlTLS := env.controlTLS(ctx, ln) // kex.go: nil without ControlTLS
	runCtx, cancel := context.WithCancel(ctx)
	env.ctlCancel, env.ctlDone = cancel, make(chan error, 1)
	go func() { env.ctlDone <- ctl.Run(runCtx, ln, ctlTLS) }()

	if env.tunnelTLS, err = assemble.DevTLSConfig(ctx, ctl.DevCA, "localhost"); err != nil {
		t.Fatalf("testenv: tunnel certificate: %v", err)
	}
	if o.HTTPSync {
		var jt struct {
			Token string `json:"token"`
		}
		env.Call("POST", "/api/v1/join_tokens", map[string]any{"description": "testenv", "ttl": "1h", "max_uses": o.Edges}, &jt)
		env.joinToken = jt.Token
	}
	for i := range o.Edges {
		e := &Edge{env: env, index: i, stateDir: filepath.Join(env.dir, fmt.Sprintf("edge-%d", i))}
		env.edges = append(env.edges, e)
		e.start(anyPort)
	}
	env.waitLive()
	if env.staged() {
		env.ApproveSeedHold()
	}
	return env
}

// staged reports whether the rollout lane stages revisions.
func (env *Env) staged() bool {
	return env.o.Lane != "" && env.o.Lane != rollout.LaneImmediate
}

// waitLive waits until the control plane knows every edge as live.
func (env *Env) waitLive() {
	env.t.Helper()
	env.Eventually("every edge reaches the control plane", func() error {
		live := map[string]bool{}
		for _, st := range env.Control.Hub.EdgesWithoutSummary() {
			live[st.EdgeID] = st.Live
		}
		for _, e := range env.edges {
			if !live[e.ID()] {
				return fmt.Errorf("edge %d (%s) is not live", e.index, e.ID())
			}
		}
		return nil
	})
}

// ApproveSeedHold approves the rollout's seed hold (staged lanes, fresh
// edges): it waits until the hold appears, approves the latest revision
// and waits until every edge runs it. Start calls it for staged lanes.
func (env *Env) ApproveSeedHold() uint64 {
	env.t.Helper()
	var rev uint64
	env.Eventually("the rollout's seed hold", func() error {
		var err error
		if rev, err = env.Control.ApproveSeedHold(context.Background()); err != nil {
			return err
		}
		if rev == 0 {
			return errors.New("no seed hold to approve yet")
		}
		return nil
	})
	env.WaitApplied(rev)
	return rev
}

// WaitApplied waits until every live edge has applied revision rev (the
// X-Config-Revision of a write) or a later one, through the whole rollout.
// It fails the test if an edge rejects it or WaitTimeout passes.
func (env *Env) WaitApplied(rev uint64) {
	env.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), WaitTimeout)
	defer cancel()
	if err := env.Control.Service.WaitApplied(ctx, rev); err != nil {
		env.t.Fatalf("testenv: waiting for revision %d on every edge: %v", rev, err)
	}
}

// Eventually calls cond every few milliseconds until it returns nil, and
// fails the test with its last error after WaitTimeout.
func (env *Env) Eventually(what string, cond func() error) {
	env.t.Helper()
	deadline := time.Now().Add(WaitTimeout)
	for {
		err := cond()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			env.t.Fatalf("testenv: %s: still failing after %s: %v", what, WaitTimeout, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Edge returns edge i.
func (env *Env) Edge(i int) *Edge { return env.edges[i] }

// Edges returns every edge.
func (env *Env) Edges() []*Edge { return slices.Clone(env.edges) }

// HTTPClient returns a client that sends every request to edge i, whatever
// its host name: https:// URLs to the edge's HTTPS listener (verifying the
// certificate with the dev CA, SNI from the URL), any other to its HTTP
// listener. Redirects are not followed.
func (env *Env) HTTPClient(i int) *http.Client { return env.edges[i].HTTPClient() }

// DNS returns a DNS client of edge i.
func (env *Env) DNS(i int) *DNSClient { return env.edges[i].DNS() }

// RestartEdge stops edge i and starts it again with the same state
// directory (last-known-good config, node identity) and, when they can be
// bound again, the same addresses. It works with the control plane
// stopped: the edge then serves its last-known-good config.
func (env *Env) RestartEdge(i int) {
	env.t.Helper()
	env.StopEdge(i)
	env.StartEdge(i)
}

// StopEdge stops edge i and waits for its graceful shutdown; its state
// directory stays. It is a no-op for a stopped edge. The control plane
// counts a stopped edge as live for its live window (Options.LiveWindow,
// 90s by default), so Env.WaitApplied waits for it until StartEdge:
// meanwhile wait for the other edges with Edge.WaitApplied.
func (env *Env) StopEdge(i int) {
	env.t.Helper()
	if err := env.edges[i].stop(); err != nil {
		env.t.Fatalf("testenv: stopping edge %d: %v", i, err)
	}
}

// StartEdge starts edge i after StopEdge, as RestartEdge does.
func (env *Env) StartEdge(i int) {
	env.t.Helper()
	e := env.edges[i]
	if e.running() {
		env.t.Fatalf("testenv: edge %d is running", i)
	}
	e.start(e.Addrs())
}

// StopControl stops the control plane: the API (and with it the edges'
// HTTP endpoints) and its background loops; then it closes the store.
// Edges keep running: with HTTPSync they lose contact and keep serving
// what they run (fail static). In-process edges share the Hub's memory
// and are not cut off. The API is unusable afterwards.
func (env *Env) StopControl() {
	env.t.Helper()
	if err := env.stopControl(); err != nil {
		env.t.Fatalf("testenv: stopping the control plane: %v", err)
	}
}

func (env *Env) stopControl() error {
	var err error
	env.ctlOnce.Do(func() {
		// Connections that carry no request would hold the API server's
		// graceful shutdown for seconds.
		env.api.CloseIdleConnections()
		for _, e := range env.edges {
			e.closeIdle()
		}
		env.ctlCancel()
		select {
		case err = <-env.ctlDone:
		case <-time.After(stopTimeout):
			err = errors.New("the control plane did not stop in time")
		}
		if cerr := env.Control.Close(); err == nil {
			err = cerr
		}
	})
	return err
}

// teardown stops everything: the edges (in parallel), then the control
// plane, then the origins; it prints the logs if the test failed.
func (env *Env) teardown() {
	var wg sync.WaitGroup
	errs := make([]error, len(env.edges))
	for i, e := range env.edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = e.stop()
		}()
	}
	wg.Wait()
	if env.Control != nil {
		errs = append(errs, env.stopControl())
	}
	env.mu.Lock()
	origins, clients := env.origins, env.clients
	env.origins, env.clients = nil, nil
	env.mu.Unlock()
	for _, o := range origins {
		o.Close()
	}
	for _, c := range append(clients, env.api) {
		c.CloseIdleConnections()
	}
	if err := errors.Join(errs...); err != nil {
		env.t.Errorf("testenv teardown: %v", err)
	}
	if env.logs != nil && env.t.Failed() {
		env.t.Logf("platform logs (most recent last):\n%s", env.logs.String())
	}
}

// edgeConfig is the configuration of edge e, before Options.Edge.
func (env *Env) edgeConfig(e *Edge, lns edge.Listeners) assemble.EdgeConfig {
	cfg := assemble.EdgeConfig{
		EdgeID:      fmt.Sprintf("edge-%d", e.index),
		StateDir:    e.stateDir,
		TrustedKeys: env.o.TrustedKeys,
		Listeners:   lns,
		TunnelTLS:   env.tunnelTLS,
		Origins:     originPolicy,
		Logger:      env.log.With("edge", e.index),
		Tune:        func(o *edge.Options) { o.Watchdog.Window = WatchdogWindow },
	}
	if env.o.HTTPSync {
		cfg.ControlURL = env.URL
		cfg.JoinToken = env.joinToken
		cfg.Version = "testenv"
		cfg.PollWait = 5 * time.Second
	} else {
		cfg.Hub = env.Control.Hub
	}
	return cfg
}

// HubEdge returns what the control plane knows about edge i.
func (env *Env) HubEdge(i int) (configsync.EdgeState, bool) {
	id := env.edges[i].ID()
	for _, st := range env.Control.Hub.Edges() {
		if st.EdgeID == id {
			return st, true
		}
	}
	return configsync.EdgeState{}, false
}
