package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// Fleet timing.
const (
	// FleetTick is the control plane's rollout tick.
	FleetTick = 50 * time.Millisecond
	// FleetWatchdogWindow is the edges' watchdog window.
	FleetWatchdogWindow = 250 * time.Millisecond
	// fleetStopTimeout bounds the stop of one component.
	fleetStopTimeout = 20 * time.Second
	// rebindFor is how long a restart tries to bind the previous address.
	rebindFor = 3 * time.Second
)

// FleetOptions configures StartFleet.
type FleetOptions struct {
	// Edges is the number of edges (default 1).
	Edges int
	// Control adjusts the control options at every start of the control
	// plane (lane, plans, gate, signing keys, ...).
	Control func(*control.Options)
	// Edge adjusts edge i's configuration at every start (Tune, cohort,
	// trusted keys). It must not change Listeners, ControlURL or Token.
	Edge func(i int, cfg *assemble.EdgeConfig)
	// PollWait is the edges' long-poll wait. Default 1s.
	PollWait time.Duration
	// LiveWindow is the Hub's live window. Default 30s.
	LiveWindow time.Duration
	// DNS also opens a DNS listener on every edge.
	DNS bool
}

// Fleet is a platform whose control plane can be stopped and started
// again on the same address with the same store file and rollout state
// file, and whose edges long-poll it over HTTP (shared edge token, edge IDs
// "edge-<i>"). Every poll arrival is recorded (Polls). Create it with
// StartFleet; it is torn down with the test.
type Fleet struct {
	// AdminToken is the API's bearer token.
	AdminToken string
	// Polls records every poll the control plane receives.
	Polls *PollRecorder

	t         testing.TB
	o         FleetOptions
	dir       string
	storeFile string
	edgeToken string
	log       *slog.Logger
	logs      *logBuffer
	api       *http.Client

	mu        sync.Mutex
	addr      string
	ctl       *assemble.Control
	ctlCancel context.CancelFunc
	ctlDone   chan error
	edges     []*FleetEdge
	origins   []*httptest.Server
}

// StartFleet starts the control plane and the edges and waits until every
// edge is live; with a staged lane it then approves the seed hold.
func StartFleet(t testing.TB, o FleetOptions) *Fleet {
	t.Helper()
	if o.Edges <= 0 {
		o.Edges = 1
	}
	if o.PollWait <= 0 {
		o.PollWait = time.Second
	}
	if o.LiveWindow <= 0 {
		o.LiveWindow = 30 * time.Second
	}
	f := &Fleet{t: t, o: o, dir: t.TempDir(), Polls: &PollRecorder{}, logs: newLogBuffer(logBufferSize),
		api: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{}}}
	f.storeFile = filepath.Join(f.dir, "store.json")
	f.log = slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(f.teardown)
	var err error
	if f.AdminToken, err = assemble.RandomToken(); err != nil {
		t.Fatal(err)
	}
	if f.edgeToken, err = assemble.RandomToken(); err != nil {
		t.Fatal(err)
	}
	f.StartControl(nil)
	for i := range o.Edges {
		e := &FleetEdge{f: f, index: i, stateDir: filepath.Join(f.dir, fmt.Sprintf("edge-%d", i))}
		f.edges = append(f.edges, e)
		e.start()
	}
	f.WaitLive()
	if f.staged() {
		f.ApproveSeedHold()
	}
	return f
}

func (f *Fleet) staged() bool {
	opts := control.Options{DevMode: true}
	if f.o.Control != nil {
		f.o.Control(&opts)
	}
	return opts.RolloutLane != "" && opts.RolloutLane != rollout.LaneImmediate
}

// Control returns the running control plane (nil while stopped).
func (f *Fleet) Control() *assemble.Control {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ctl
}

// URL is the control plane's base URL; it stays the same across restarts.
func (f *Fleet) URL() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return "http://" + f.addr
}

// Edge returns edge i.
func (f *Fleet) Edge(i int) *FleetEdge { return f.edges[i] }

// Edges returns the number of edges.
func (f *Fleet) Edges() int { return len(f.edges) }

// StartControl starts the control plane (again) with FleetOptions.Control
// and then adjust (nil: none) applied to its options. It returns once the
// API listens.
func (f *Fleet) StartControl(adjust func(*control.Options)) {
	f.t.Helper()
	opts := control.Options{DevMode: true, Platform: testenv.Platform(), RolloutTick: FleetTick}
	if f.o.Control != nil {
		f.o.Control(&opts)
	}
	if adjust != nil {
		adjust(&opts)
	}
	ctx := context.Background()
	ctl, err := assemble.NewControl(ctx, assemble.ControlConfig{
		StoreFile:   f.storeFile,
		Options:     opts,
		Hub:         configsync.HubOptions{LiveWindow: f.o.LiveWindow},
		AdminTokens: []string{f.AdminToken},
		EdgeToken:   f.edgeToken,
		DevCA:       true,
		Logger:      f.log,
	})
	if err != nil {
		f.t.Fatalf("replay: control plane: %v", err)
	}
	ctl.Handler = f.Polls.Wrap(ctl.Handler)
	f.mu.Lock()
	addr := f.addr
	f.mu.Unlock()
	ln, err := listenAgain(addr)
	if err != nil {
		_ = ctl.Close()
		f.t.Fatalf("replay: API listener: %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	f.mu.Lock()
	f.ctl, f.addr, f.ctlCancel, f.ctlDone = ctl, ln.Addr().String(), cancel, done
	f.mu.Unlock()
	go func() { done <- ctl.Run(runCtx, ln, nil) }()
}

// listenAgain listens on addr (retrying while it is still taken), or on
// 127.0.0.1:0 when addr is "".
func listenAgain(addr string) (net.Listener, error) {
	if addr == "" {
		return net.Listen("tcp", "127.0.0.1:0")
	}
	deadline := time.Now().Add(rebindFor)
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil || time.Now().After(deadline) {
			return ln, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// StopControl stops the control plane (API, edge endpoints, loops) and
// closes its store. The edges keep running and lose contact.
func (f *Fleet) StopControl() {
	f.t.Helper()
	if err := f.stopControl(); err != nil {
		f.t.Fatalf("replay: stopping the control plane: %v", err)
	}
}

func (f *Fleet) stopControl() error {
	f.mu.Lock()
	ctl, cancel, done := f.ctl, f.ctlCancel, f.ctlDone
	f.ctl, f.ctlCancel, f.ctlDone = nil, nil, nil
	f.mu.Unlock()
	if ctl == nil {
		return nil
	}
	// Idle connections would hold the API server's graceful shutdown.
	f.api.CloseIdleConnections()
	for _, e := range f.edges {
		e.closeIdle()
	}
	cancel()
	var err error
	select {
	case err = <-done:
	case <-time.After(fleetStopTimeout):
		err = errors.New("the control plane did not stop in time")
	}
	return errors.Join(err, ctl.Close())
}

// RestartControl stops the control plane and starts it again with adjust.
func (f *Fleet) RestartControl(adjust func(*control.Options)) {
	f.t.Helper()
	f.StopControl()
	f.StartControl(adjust)
}

// WaitLive waits until the control plane counts every running edge as live.
func (f *Fleet) WaitLive() {
	f.t.Helper()
	Eventually(f.t, 10*time.Second, "every edge reaches the control plane", func() error {
		ctl := f.Control()
		if ctl == nil {
			return errors.New("control plane stopped")
		}
		live := map[string]bool{}
		for _, st := range ctl.Hub.Edges() {
			live[st.EdgeID] = st.Live
		}
		for _, e := range f.edges {
			if e.running() && !live[e.ID()] {
				return fmt.Errorf("%s is not live", e.ID())
			}
		}
		return nil
	})
}

// ApproveSeedHold approves the rollout's seed hold and waits until every
// edge runs the approved revision.
func (f *Fleet) ApproveSeedHold() uint64 {
	f.t.Helper()
	var rev uint64
	Eventually(f.t, 10*time.Second, "the rollout's seed hold", func() error {
		var err error
		if rev, err = f.Control().ApproveSeedHold(context.Background()); err != nil {
			return err
		}
		if rev == 0 {
			return errors.New("no seed hold to approve yet")
		}
		return nil
	})
	f.WaitApplied(rev, 10*time.Second)
	return rev
}

// WaitApplied waits until every live edge applied rev or later; it fails
// the test after timeout or if an edge rejects it.
func (f *Fleet) WaitApplied(rev uint64, timeout time.Duration) {
	f.t.Helper()
	if err := f.TryWaitApplied(rev, timeout); err != nil {
		f.t.Fatalf("replay: waiting for revision %d on every edge: %v", rev, err)
	}
}

// TryWaitApplied is WaitApplied returning the error.
func (f *Fleet) TryWaitApplied(rev uint64, timeout time.Duration) error {
	ctl := f.Control()
	if ctl == nil {
		return errors.New("control plane stopped")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return ctl.Service.WaitApplied(ctx, rev)
}

// Rollout returns the control plane's rollout status.
func (f *Fleet) Rollout() control.RolloutStatus {
	f.t.Helper()
	st, err := f.Control().Service.RolloutStatus(context.Background())
	if err != nil {
		f.t.Fatalf("replay: rollout status: %v", err)
	}
	return st
}

// Do sends an API request with the admin token (see testenv.Env.Do).
func (f *Fleet) Do(method, path string, body any) (status int, raw []byte, rev uint64) {
	f.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		enc, err := json.Marshal(b)
		if err != nil {
			f.t.Fatalf("replay: encode %s %s: %v", method, path, err)
		}
		rd = bytes.NewReader(enc)
	}
	req, err := http.NewRequest(method, f.URL()+path, rd)
	if err != nil {
		f.t.Fatalf("replay: %s %s: %v", method, path, err)
	}
	req.Header.Set("Authorization", "Bearer "+f.AdminToken)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.api.Do(req)
	if err != nil {
		f.t.Fatalf("replay: %s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		f.t.Fatalf("replay: %s %s: read: %v", method, path, err)
	}
	rev, _ = strconv.ParseUint(resp.Header.Get("X-Config-Revision"), 10, 64)
	return resp.StatusCode, raw, rev
}

// Call sends a request that must succeed (2xx), decodes the answer into
// out unless it is nil, and returns the revision of a write.
func (f *Fleet) Call(method, path string, body, out any) uint64 {
	f.t.Helper()
	status, raw, rev := f.Do(method, path, body)
	if status < 200 || status > 299 {
		f.t.Fatalf("replay: %s %s: %d %s", method, path, status, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			f.t.Fatalf("replay: decode %s: %v", raw, err)
		}
	}
	return rev
}

// Origin starts a plain HTTP origin on 127.0.0.1 serving h; it is closed
// at teardown.
func (f *Fleet) Origin(h http.Handler) model.Origin {
	srv := httptest.NewServer(h)
	f.mu.Lock()
	f.origins = append(f.origins, srv)
	f.mu.Unlock()
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	return model.Origin{Name: "o", Address: ap.Addr().String(), Port: ap.Port()}
}

// Logs returns the platform's most recent logs.
func (f *Fleet) Logs() string { return f.logs.String() }

func (f *Fleet) teardown() {
	var wg sync.WaitGroup
	errs := make([]error, len(f.edges))
	for i, e := range f.edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = e.stop()
		}()
	}
	wg.Wait()
	errs = append(errs, f.stopControl())
	f.mu.Lock()
	origins := f.origins
	f.origins = nil
	f.mu.Unlock()
	for _, o := range origins {
		o.CloseClientConnections()
		o.Close()
	}
	for _, e := range f.edges {
		e.closeClient()
	}
	f.api.CloseIdleConnections()
	if err := errors.Join(errs...); err != nil {
		f.t.Errorf("replay fleet teardown: %v", err)
	}
	if f.t.Failed() {
		f.t.Logf("platform logs (most recent last):\n%s", f.logs.String())
	}
}

// FleetEdge is one edge of a Fleet; it stays the same across restarts.
type FleetEdge struct {
	f        *Fleet
	index    int
	stateDir string

	mu     sync.Mutex
	adjust func(*assemble.EdgeConfig)
	cur    *assemble.Edge
	addrs  assemble.ListenAddrs
	cancel context.CancelFunc
	done   chan error
	tr     *http.Transport
	client *http.Client
}

// ID is the edge ID ("edge-<i>").
func (e *FleetEdge) ID() string { return fmt.Sprintf("edge-%d", e.index) }

// Status is what the running edge would report now.
func (e *FleetEdge) Status() configsync.Status {
	e.mu.Lock()
	cur := e.cur
	e.mu.Unlock()
	return cur.Edge.Status()
}

// Addrs returns the bound addresses of the edge's listeners.
func (e *FleetEdge) Addrs() assemble.ListenAddrs {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addrs
}

// Client returns an HTTP client that sends every request to the edge's
// HTTP listener (following it across restarts).
func (e *FleetEdge) Client() *http.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client == nil {
		e.client = DialClient(func() string { return e.Addrs().HTTP }, 10*time.Second)
	}
	return e.client
}

func (e *FleetEdge) closeClient() {
	e.mu.Lock()
	c := e.client
	e.mu.Unlock()
	if c != nil {
		c.CloseIdleConnections()
	}
}

func (e *FleetEdge) running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cancel != nil
}

func (e *FleetEdge) start() {
	f := e.f
	f.t.Helper()
	e.mu.Lock()
	addrs, adjust := e.addrs, e.adjust
	e.mu.Unlock()
	fresh := assemble.ListenAddrs{HTTP: "127.0.0.1:0"}
	if f.o.DNS {
		fresh.DNS = "127.0.0.1:0"
	}
	if addrs == (assemble.ListenAddrs{}) {
		addrs = fresh
	}
	lns, err := assemble.Listen(addrs)
	for deadline := time.Now().Add(rebindFor); err != nil && addrs != fresh && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
		lns, err = assemble.Listen(addrs)
	}
	if err != nil && addrs != fresh {
		lns, err = assemble.Listen(fresh)
	}
	if err != nil {
		f.t.Fatalf("replay: edge %d listeners: %v", e.index, err)
	}
	tr := &http.Transport{MaxIdleConnsPerHost: 4}
	cfg := assemble.EdgeConfig{
		EdgeID:     e.ID(),
		StateDir:   e.stateDir,
		ControlURL: f.URL(),
		Token:      f.edgeToken,
		HTTPClient: &http.Client{Transport: tr},
		PollWait:   f.o.PollWait,
		Listeners:  lns,
		Origins:    egress.Policy{AllowLoopback: true, AllowPrivate: true},
		Logger:     f.log.With("edge", e.index),
		Tune:       func(o *edge.Options) { o.Watchdog.Window = FleetWatchdogWindow },
	}
	if f.o.Edge != nil {
		f.o.Edge(e.index, &cfg)
	}
	if adjust != nil {
		adjust(&cfg)
	}
	cfg.Listeners = lns
	bctx, bcancel := context.WithTimeout(context.Background(), 10*time.Second)
	ae, err := assemble.NewEdge(bctx, cfg)
	bcancel()
	if err != nil {
		tr.CloseIdleConnections()
		f.t.Fatalf("replay: edge %d: %v", e.index, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	e.mu.Lock()
	e.cur, e.addrs, e.cancel, e.done, e.tr = ae, assemble.Addrs(lns), cancel, done, tr
	e.mu.Unlock()
	go func() { done <- ae.Run(ctx) }()
}

func (e *FleetEdge) stop() error {
	e.mu.Lock()
	cancel, done, tr := e.cancel, e.done, e.tr
	e.cancel, e.done, e.tr = nil, nil, nil
	e.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case err := <-done:
		if tr != nil {
			tr.CloseIdleConnections()
		}
		if err != nil {
			return fmt.Errorf("edge %d: %w", e.index, err)
		}
		return nil
	case <-time.After(fleetStopTimeout):
		return fmt.Errorf("edge %d did not stop in time", e.index)
	}
}

func (e *FleetEdge) closeIdle() {
	e.mu.Lock()
	tr := e.tr
	e.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// Restart stops the edge and starts it again with the same state
// directory and addresses; adjust, if not nil, replaces the adjustment
// applied (after FleetOptions.Edge) at this and every later start.
func (e *FleetEdge) Restart(adjust func(*assemble.EdgeConfig)) {
	e.f.t.Helper()
	if err := e.stop(); err != nil {
		e.f.t.Fatalf("replay: %v", err)
	}
	if adjust != nil {
		e.mu.Lock()
		e.adjust = adjust
		e.mu.Unlock()
	}
	e.start()
}

// PollRecorder wraps the control plane's handler and records the arrival
// of every poll (POST configsync.PollPath) with the polling edge's ID.
// Safe for concurrent use.
type PollRecorder struct {
	mu       sync.Mutex
	arrivals []PollArrival
}

// PollArrival is one poll.
type PollArrival struct {
	EdgeID string
	At     time.Time
}

// maxArrivals bounds the arrivals a PollRecorder keeps.
const maxArrivals = 200_000

// Wrap returns h recording polls.
func (p *PollRecorder) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == configsync.PollPath {
			at := time.Now()
			body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
			_ = r.Body.Close()
			var req struct {
				EdgeID string `json:"edge_id"`
			}
			if err == nil && json.Unmarshal(body, &req) == nil {
				p.add(PollArrival{EdgeID: req.EdgeID, At: at})
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		h.ServeHTTP(w, r)
	})
}

func (p *PollRecorder) add(a PollArrival) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.arrivals) < maxArrivals {
		p.arrivals = append(p.arrivals, a)
	}
}

// Since returns the arrivals at or after t, in arrival order.
func (p *PollRecorder) Since(t time.Time) []PollArrival {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []PollArrival
	for _, a := range p.arrivals {
		if !a.At.Before(t) {
			out = append(out, a)
		}
	}
	return out
}

// FirstSince returns, per edge ID, the first arrival at or after t.
func (p *PollRecorder) FirstSince(t time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	for _, a := range p.Since(t) {
		if _, ok := out[a.EdgeID]; !ok {
			out[a.EdgeID] = a.At
		}
	}
	return out
}

// Eventually calls cond every 10ms until it returns nil; it fails the test
// with the last error after timeout.
func Eventually(t testing.TB, timeout time.Duration, what string, cond func() error) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		err := cond()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("replay: %s: still failing after %s: %v", what, timeout, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// WaitUntil polls cond every 5ms until it is true or timeout passes; it
// returns whether it became true and when it was first seen true.
func WaitUntil(timeout time.Duration, cond func() bool) (bool, time.Time) {
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return true, time.Now()
		}
		if time.Now().After(deadline) {
			return false, time.Time{}
		}
		time.Sleep(5 * time.Millisecond)
	}
}
