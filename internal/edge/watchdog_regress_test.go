package edge

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// lkgRev returns the revision of the LKG file in dir, or 0 without one.
func lkgRev(t *testing.T, dir string) uint64 {
	t.Helper()
	cfg, err := configsync.ReadFile(filepath.Join(dir, lkgFile))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatalf("reading the LKG: %v", err)
	}
	return cfg.Rev
}

// panicOnPath is a Chaos hook that makes requests of rev for path panic;
// the revision serves everything else.
func panicOnPath(rev uint64, path string) func(*edgeconfig.Config, http.Handler) http.Handler {
	return func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
		if cfg.Rev != rev {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == path {
				panic("chaos: injected fault")
			}
			next.ServeHTTP(w, r)
		})
	}
}

// A verdict the edge cannot act on (nothing to revert to) must not mark the
// live revision reverted: it keeps serving, and the control plane can send
// it again later (an aborted rollout's target); the verdict reaches the
// control plane as Rejected (revert-1, spec-2).
func TestNoFallbackVerdictDoesNotBlacklistTheLiveRevision(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOnPath(1, "/boom")})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1)
	do(e.Handler(), "GET", "http://"+testHost+"/boom")
	e.checkWatchdog()

	st := e.Status()
	if st.Applied != configsync.Of(v1) || st.Reverted != nil || !slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
		t.Fatalf("applied %+v reverted %+v alarms %v", st.Applied, st.Reverted, st.Alarms)
	}
	if st.Rejected == nil || *st.Rejected != configsync.Of(v1) || !strings.Contains(st.Error, "panic") {
		t.Fatalf("rejected %+v error %q: the control plane is not told", st.Rejected, st.Error)
	}
	if e.wd.Reverted(configsync.Of(v1)) {
		t.Fatal("the live revision was remembered as reverted")
	}
	if _, err := os.Stat(filepath.Join(dir, revertedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reverted state written: %v", err)
	}
	// It keeps serving and never becomes good or LKG.
	clock.Advance(time.Hour)
	e.checkWatchdog()
	for range 100 {
		if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
			t.Fatalf("rev 1 answered %d", rec.Code)
		}
	}
	if n := lkgRev(t, dir); n != 0 {
		t.Fatalf("LKG rev %d written for a faulty revision", n)
	}
	e.mu.Lock()
	good := e.good
	e.mu.Unlock()
	if good != nil {
		t.Fatal("a faulty generation became good")
	}

	// A healthy rev 2 proves itself; the control plane then sends rev 1
	// back: it is applied.
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	markGood(t, e, clock)
	if err := e.Load(testConfig(t, 1, origin.URL)); err != nil {
		t.Fatalf("re-applying rev 1: %v", err)
	}
	if e.Status().Applied.Rev != 1 {
		t.Fatal("rev 1 not applied")
	}
	// It is watched like any revision: the same fault now reverts it to
	// rev 2, and only then is it remembered.
	do(e.Handler(), "GET", "http://"+testHost+"/boom")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 2 || st.Reverted == nil || st.Reverted.From.Rev != 1 || !e.wd.Reverted(configsync.Of(v1)) {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
}

// A revert to an unproven previous revision does not make it LKG; its own
// clean window does (spec-2).
func TestRevertToUnprovenTargetWritesNoLKGUntilItsWindowPasses(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOn(2)})
	mustLoad(t, e, testConfig(t, 1, a.URL))
	clock.Advance(10 * time.Second)
	mustLoad(t, e, testConfig(t, 2, b.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if n := lkgRev(t, dir); n != 0 {
		t.Fatalf("LKG rev %d right after a revert to an unproven revision", n)
	}
	e.mu.Lock()
	good := e.good
	e.mu.Unlock()
	if good != nil {
		t.Fatal("the unproven target became good by the revert")
	}
	markGood(t, e, clock)
	if n := lkgRev(t, dir); n != 1 {
		t.Fatalf("LKG rev %d after rev 1's clean window, want 1", n)
	}
}

// A reverted revision stays reverted across a restart while the source
// still targets it (lifecycle-2).
func TestRevertedRevisionIsNotReappliedAfterRestart(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	clock := newClock()
	dir := t.TempDir()
	v1, v2 := testConfig(t, 1, a.URL), testConfig(t, 2, b.URL)

	e1 := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOn(2)})
	mustLoad(t, e1, v1)
	markGood(t, e1, clock)
	mustLoad(t, e1, v2)
	do(e1.Handler(), "GET", "http://"+testHost+"/")
	e1.checkWatchdog()
	reverted := e1.Status().Reverted
	if reverted == nil || reverted.From != configsync.Of(v2) {
		t.Fatalf("reverted = %+v", reverted)
	}
	_ = e1.Close()

	// The restarted edge starts from LKG (rev 1) and the source still
	// targets rev 2.
	src := &fakeSource{next: func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		if have == configsync.Of(v2) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return testConfig(t, 2, b.URL), nil
	}}
	e2 := newTestEdge(t, Options{Source: src, Now: clock.Now, StateDir: dir, Listeners: Listeners{HTTP: listen(t)}})
	runEdge(t, e2)
	waitFor(t, 5*time.Second, "rev 2 fetched", func() bool {
		e2.mu.Lock()
		defer e2.mu.Unlock()
		return e2.fetched == configsync.Of(v2)
	})
	// The source is polled with rev 2 as have once Load returned.
	waitFor(t, 5*time.Second, "the attempt to load rev 2", func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return slices.Contains(src.haves, configsync.Of(v2))
	})
	if err := e2.Load(testConfig(t, 2, b.URL)); !errors.Is(err, errReverted) {
		t.Fatalf("Load rev 2 after restart = %v", err)
	}
	st := e2.Status()
	if st.Applied != configsync.Of(v1) {
		t.Fatalf("applied %+v after restart, want rev 1", st.Applied)
	}
	if st.Reverted == nil || st.Reverted.From != reverted.From || st.Reverted.To != reverted.To || !st.Reverted.At.Equal(reverted.At) {
		t.Fatalf("reverted after restart = %+v, want %+v", st.Reverted, reverted)
	}
	if rec := do(e2.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:a" {
		t.Fatalf("serving %q", rec.Body.String())
	}
	if fi, err := os.Stat(filepath.Join(dir, revertedFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("reverted state file: %v %v", fi, err)
	}
}

// An edge that was restarted before it had an LKG runs nothing. It takes the
// revision it is sent even if it reverted it, and from then on that revision
// is like any other: watched, never left for nothing, sent back later, and
// reverted when there is something to revert to.
func TestAnEdgeThatRunsNothingTakesARevertedRevision(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	v2 := configsync.Of(testConfig(t, 2, origin.URL))
	start := func() *Edge {
		e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOnPath(2, "/boom")})
		e.loadRevertedState()
		if _, ok := e.loadLKG(); ok {
			t.Fatal("setup: there is an LKG")
		}
		return e
	}
	fault := func(e *Edge) configsync.Status {
		do(e.Handler(), "GET", "http://"+testHost+"/boom")
		e.checkWatchdog()
		return e.Status()
	}
	e := start()
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	if st := fault(e); st.Applied.Rev != 1 || st.Reverted == nil || st.Reverted.From != v2 {
		t.Fatalf("setup: applied %+v, reverted %+v", st.Applied, st.Reverted)
	}
	_ = e.Close()

	e = start()
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	if st := e.Status(); st.Applied != v2 || st.Reverted != nil {
		t.Fatalf("applied %+v, reverted %+v", st.Applied, st.Reverted)
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
		t.Fatalf("serving %d", rec.Code)
	}
	for range 3 { // the same fault again: no revert to nothing, and no loop
		st := fault(e)
		if st.Applied != v2 || st.Reverted != nil || e.wd.Reverted(v2) || !slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
			t.Fatalf("applied %+v, reverted %+v, alarms %q", st.Applied, st.Reverted, st.Alarms)
		}
		clock.Advance(time.Hour)
	}
	_ = e.Close()

	e = start()
	if vs := e.wd.RevertedVersions(); len(vs) != 0 || e.Status().Reverted != nil {
		t.Fatalf("after another restart: reverted %v, %+v", vs, e.Status().Reverted)
	}
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	mustLoad(t, e, testConfig(t, 3, origin.URL))
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL)) // the rollout of 3 was aborted
	if st := fault(e); st.Applied.Rev != 3 || st.Reverted == nil || st.Reverted.From != v2 {
		t.Fatalf("applied %+v, reverted %+v", st.Applied, st.Reverted)
	}
	if err := e.Load(testConfig(t, 2, origin.URL)); !errors.Is(err, errReverted) {
		t.Fatalf("Load of a reverted revision on an edge that runs another = %v", err)
	}
}

// A failure to persist the reverted revisions is raised as an alarm.
func TestRevertedStateWriteFailureRaisesAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	// A directory in the way: the rename over it fails.
	if err := os.Mkdir(filepath.Join(dir, revertedFile), 0o700); err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOn(2)})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	st := e.Status()
	if st.Applied.Rev != 1 || !slices.Contains(st.Alarms, AlarmRevertedWriteFailed) {
		t.Fatalf("applied %+v alarms %v", st.Applied, st.Alarms)
	}
	if !e.wd.Reverted(configsync.Of(testConfig(t, 2, origin.URL))) {
		t.Fatal("rev 2 not remembered in memory")
	}
}

// A malformed or oversized reverted-state file is ignored.
func TestBadRevertedStateIsIgnored(t *testing.T) {
	for name, data := range map[string][]byte{
		"malformed": []byte("{not json"),
		"oversized": []byte(`{"versions":[` + strings.Repeat(`{"epoch":"e","rev":1},`, maxRevertedFileBytes/16) + `{"epoch":"e","rev":1}]}`),
		"long epoch": []byte(`{"versions":[{"epoch":"` + strings.Repeat("e", maxEpochLen+1) + `","rev":2}],` +
			`"last":{"from":{"epoch":"` + strings.Repeat("e", maxEpochLen+1) + `","rev":2},"to":{"epoch":"e","rev":1}}}`),
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, revertedFile), data, 0o600); err != nil {
				t.Fatal(err)
			}
			e := newTestEdge(t, Options{StateDir: dir})
			e.loadRevertedState()
			if vs := e.wd.RevertedVersions(); len(vs) != 0 || e.Status().Reverted != nil {
				t.Fatalf("restored %v / %+v", vs, e.Status().Reverted)
			}
		})
	}
}

// Requests still in flight on a reverted revision finish there: their
// faults are the reverted revision's, not the revert target's (revert-2).
func TestInFlightFaultsOfARevertedRevisionAreNotChargedToTheTarget(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	release := make(chan struct{})
	var entered atomic.Int64
	slow := netip.MustParseAddr("203.0.113.9")
	country := func(ip netip.Addr) string {
		if ip == slow {
			entered.Add(1)
			<-release
		}
		return "DE"
	}
	e := newTestEdge(t, Options{Now: clock.Now, Country: country})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1) // unproven: the revert target gets a window of its own
	clock.Advance(10 * time.Second)
	// Rev 2 reads the visitor's country, then runs a phase that cannot be
	// evaluated (fail open): every request is an edge fault.
	v2 := testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) {
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{
			{Name: "firewall", Rules: []edgeconfig.Rule{{ID: "geo", Expression: `ip.src.country == "XX"`, Action: "log"}}},
			{Name: "firewall_managed", Rules: []edgeconfig.Rule{{ID: "bad", Expression: `http.hots == "x"`, Action: "block"}}},
		}}
	})
	mustLoad(t, e, v2)

	var wg sync.WaitGroup
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer func() { unblock(); wg.Wait() }()
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("GET", "http://"+testHost+"/", nil)
			r.RemoteAddr = net.JoinHostPort(slow.String(), "40000")
			e.Handler().ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
	waitFor(t, 5*time.Second, "3 requests in flight on rev 2", func() bool { return entered.Load() == 3 })
	for range 50 {
		if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
			t.Fatalf("rev 2 answered %d", rec.Code)
		}
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied != configsync.Of(v1) || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	for range 50 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	// The requests in flight on rev 2 now finish, each with a phase failure.
	unblock()
	wg.Wait()
	if s := e.rts.sec.Stats(); s.PhaseFailures != 53 {
		t.Fatalf("security stats = %+v, want 53 phase failures", s)
	}
	if g := e.Status().Gate; g.Requests != 50 || g.EdgeErrors != 0 || g.Panics != 0 {
		t.Fatalf("rev 1 gate = %+v: rev 2's faults charged to rev 1", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied != configsync.Of(v1) || slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
		t.Fatalf("applied %+v alarms %v", st.Applied, st.Alarms)
	}
	markGood(t, e, clock)
}

// Edge errors on fewer than MinRequests requests are not a clean window: the
// revision is neither good nor LKG; the window is extended, and more
// failing requests revert it (revert-3).
func TestFewFailingRequestsNeverMakeARevisionGood(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1)
	markGood(t, e, clock)
	v2 := testConfig(t, 2, origin.URL, failClosedPolicy)
	mustLoad(t, e, v2)
	for range 49 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	clock.Advance(e.o.Watchdog.Window + time.Second)
	e.checkWatchdog()
	e.mu.Lock()
	goodRev := e.good.ver.Rev
	e.mu.Unlock()
	if goodRev != 1 || lkgRev(t, dir) != 1 {
		t.Fatalf("good rev %d, LKG rev %d after a window of 49 failing requests", goodRev, lkgRev(t, dir))
	}
	if v, _, ok := e.wd.Watching(); !ok || v != configsync.Of(v2) {
		t.Fatalf("watching %+v %v: the window was not extended", v, ok)
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied != configsync.Of(v1) || st.Reverted == nil || st.Reverted.From != configsync.Of(v2) {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
}

// Without enough requests to judge by MaxWindow, the window ends
// inconclusive: the revision keeps serving, the last good stays the revert
// target and LKG.
func TestInconclusiveWindowKeepsTheLastGood(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: dir, Chaos: panicOn(3)})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	v2 := testConfig(t, 2, origin.URL, failClosedPolicy)
	mustLoad(t, e, v2)
	for range 3 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	clock.Advance(e.o.Watchdog.MaxWindow)
	e.checkWatchdog()
	if _, _, ok := e.wd.Watching(); ok {
		t.Fatal("still watching after MaxWindow")
	}
	if e.watchdogState() != watchdogInconclusive || admin(e.AdminHandler(), "/status", "").Code != http.StatusOK {
		t.Fatalf("watchdog state = %v", e.watchdogState())
	}
	if st := e.Status(); st.Applied != configsync.Of(v2) || st.Reverted != nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if n := lkgRev(t, dir); n != 1 {
		t.Fatalf("LKG rev %d, want 1", n)
	}
	// A faulty rev 3 reverts to rev 1, the last good, not to rev 2.
	mustLoad(t, e, testConfig(t, 3, origin.URL))
	if e.watchdogState() != watchdogWatching {
		t.Fatalf("watchdog state = %v", e.watchdogState())
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil || st.Reverted.To.Rev != 1 {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
}

// ---- gate counters of each module (spec-3) --------------------------------------------

// panicDNSWriter is a fakeDNSWriter whose first WriteMsg panics if boom is
// set (a fault while answering); the SERVFAIL that follows is recorded.
type panicDNSWriter struct {
	fakeDNSWriter
	boom bool
}

func (w *panicDNSWriter) WriteMsg(m *dns.Msg) error {
	if w.boom {
		w.boom = false
		panic("dns: injected fault")
	}
	return w.fakeDNSWriter.WriteMsg(m)
}

// fakeDNSWriter records the answers of a dns.Handler.
type fakeDNSWriter struct {
	dns.ResponseWriter // nil: only the methods below are used
	msgs               []*dns.Msg
}

func (w *fakeDNSWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}

func (w *fakeDNSWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 40000}
}

func (w *fakeDNSWriter) WriteMsg(m *dns.Msg) error {
	w.msgs = append(w.msgs, m)
	return nil
}

func TestDNSPanicRevertsAndIsNotChargedToTheNextRevision(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	var boom atomic.Bool
	query := func() {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(testHost), dns.TypeA)
		// The fault strikes while answering, with the live view in hand:
		// it is charged to that view's generation.
		w := &panicDNSWriter{boom: boom.Swap(false)}
		e.dns.ServeDNS(w, m)
		if len(w.msgs) != 1 {
			t.Fatalf("%d answers", len(w.msgs))
		}
	}
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	boom.Store(true)
	query()
	if g := e.Status().Gate; g.Panics != 1 {
		t.Fatalf("gate = %+v", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	query()
	if g := e.Status().Gate; g.Panics != 0 {
		t.Fatalf("gate after the revert = %+v", g)
	}
	mustLoad(t, e, testConfig(t, 3, origin.URL))
	query()
	if g := e.Status().Gate; g.Panics != 0 {
		t.Fatalf("gate of rev 3 = %+v", g)
	}
}

func TestSecurityPanicReverts(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now, Country: func(netip.Addr) string { panic("geo database corrupt") }})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	// Rev 2 rate-limits per country; the lookup panics. Fail open: the
	// request is served; the panic is still a fault.
	mustLoad(t, e, testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) {
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{
			{Name: "ratelimit", Rules: []edgeconfig.Rule{{ID: "rl", Expression: `true`, Action: "rate_limit",
				Params: &edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
					Characteristics: []string{"ip.src.country"}, Period: edgeconfig.Duration(time.Minute), Requests: 100, Mitigation: "block"}}}}},
		}}
	}))
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if g := e.Status().Gate; g.Panics != 1 || g.EdgeErrors != 1 {
		t.Fatalf("gate = %+v", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil || st.Reverted.From.Rev != 2 {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
}

// panickyStorage is a cache storage whose reads panic.
type panickyStorage struct{ cache.Storage }

func (panickyStorage) Get(string) (*cache.Entry, bool) { panic("storage: injected fault") }

func TestCacheErrorsCountAsEdgeErrors(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	e.rts.cache = cache.NewRuntime(cache.Options{Logger: quietLogger(), Now: clock.Now, Storage: panickyStorage{cache.NewMemoryStorage(1 << 20)}})
	cached := func(c *edgeconfig.Config) {
		c.Zones[0].Cache = &edgeconfig.Cache{MaxObjectSize: 1 << 20, QueryString: "include"}
	}
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL, cached))
	for range 50 {
		if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
			t.Fatalf("status %d", rec.Code)
		}
	}
	if g := e.Status().Gate; g.Requests != 50 || g.EdgeErrors != 50 {
		t.Fatalf("gate = %+v", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
}

// A generation reinstated by a revert is judged from what it serves after
// the revert, not from what it served before (spec-3: baselines).
func TestRevertTargetStartsFromAFreshBaseline(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: panicOn(2)})
	e.rts.cache = cache.NewRuntime(cache.Options{Logger: quietLogger(), Now: clock.Now, Storage: panickyStorage{cache.NewMemoryStorage(1 << 20)}})
	// Rev 1: www is cached (every request is a cache error) and its policy
	// cannot compile (fail open: a phase failure per request).
	v1 := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		failClosedPolicy(c)
		c.Zones[0].Policy.FailMode = ""
		c.Zones[0].Cache = &edgeconfig.Cache{MaxObjectSize: 1 << 20, QueryString: "include"}
	})
	mustLoad(t, e, v1)
	clock.Advance(e.o.Watchdog.MaxWindow) // few requests: inconclusive
	for range 3 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	e.checkWatchdog()
	if g := e.Status().Gate; g.Requests != 3 || g.EdgeErrors != 6 {
		t.Fatalf("rev 1 gate = %+v", g)
	}
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	st := e.Status()
	if st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if st.Gate.Requests != 0 || st.Gate.EdgeErrors != 0 || st.Gate.Panics != 0 {
		t.Fatalf("gate right after the revert = %+v", st.Gate)
	}
}
