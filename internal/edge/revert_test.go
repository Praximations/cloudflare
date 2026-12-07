package edge

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// panicOn is a Chaos hook that makes every request of the given revision
// panic just inside Ingress.
func panicOn(rev uint64) func(*edgeconfig.Config, http.Handler) http.Handler {
	return func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
		if cfg.Rev != rev {
			return next
		}
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			panic("chaos: injected fault")
		})
	}
}

func TestWatchdogRevertsPanickingRevision(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	clock := newClock()
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src, Now: clock.Now, Chaos: panicOn(2)})
	v1 := testConfig(t, 1, a.URL)
	mustLoad(t, e, v1)
	markGood(t, e, clock)

	v2 := testConfig(t, 2, b.URL)
	mustLoad(t, e, v2)
	clock.Advance(time.Second)
	rec := do(e.Handler(), "GET", "http://"+testHost+"/")
	if rec.Code != http.StatusBadGateway || rec.Header().Get("X-Edge-Error") != "internal_error" {
		t.Fatalf("panicking request: %d %q", rec.Code, rec.Header().Get("X-Edge-Error"))
	}
	if g := e.Status().Gate; g.Panics != 1 || g.Requests != 1 {
		t.Fatalf("gate before revert: %+v", g)
	}
	e.checkWatchdog()

	st := e.Status()
	if st.Applied != configsync.Of(v1) {
		t.Fatalf("applied %+v after revert, want rev 1", st.Applied)
	}
	if st.Reverted == nil || st.Reverted.From != configsync.Of(v2) || st.Reverted.To != configsync.Of(v1) ||
		!st.Reverted.At.Equal(clock.Now()) || !strings.Contains(st.Reverted.Reason, "panic") {
		t.Fatalf("reverted = %+v", st.Reverted)
	}
	if st.Rejected == nil || *st.Rejected != configsync.Of(v2) || st.Error != st.Reverted.Reason {
		t.Fatalf("rejected %+v error %q", st.Rejected, st.Error)
	}
	if st.Gate.Requests != 0 || st.Gate.Panics != 0 {
		t.Fatalf("gate after revert counts the reverted revision: %+v", st.Gate)
	}
	if e.reverts.Value() != 1 {
		t.Fatalf("reverts counter = %d", e.reverts.Value())
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK || rec.Body.String() != "origin:a" {
		t.Fatalf("after revert: %d %q", rec.Code, rec.Body.String())
	}
	if _, _, watching := e.wd.Watching(); watching {
		t.Fatal("the reinstated good generation is being watched")
	}

	// The reverted revision is never re-applied automatically...
	if err := e.Load(testConfig(t, 2, b.URL)); !errors.Is(err, errReverted) {
		t.Fatalf("re-applying the reverted revision: %v", err)
	}
	if e.Status().Applied != configsync.Of(v1) {
		t.Fatal("the reverted revision came back")
	}
	// ...but a different revision is.
	v3 := testConfig(t, 3, b.URL)
	mustLoad(t, e, v3)
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:b" {
		t.Fatalf("rev 3 serves %q", rec.Body.String())
	}
	// The report after the revert carried it.
	waitFor(t, time.Second, "a report", func() bool { return len(e.reportCh) == 1 })
	e.reportOnce(t.Context(), time.Second)
	if r, ok := src.lastReport(); !ok || r.Reverted == nil || r.Reverted.From.Rev != 2 {
		t.Fatalf("report: %+v", r)
	}
}

func TestWatchdogRevertsOnEdgeErrorRatio(t *testing.T) {
	origin := newOrigin(t, "a")
	for _, tc := range []struct {
		name     string
		requests int
		revert   bool
	}{
		{"below MinRequests", 49, false},
		{"at MinRequests", 50, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			e := newTestEdge(t, Options{Now: clock.Now})
			v1 := testConfig(t, 1, origin.URL)
			mustLoad(t, e, v1)
			markGood(t, e, clock)

			// Rev 2's policy cannot compile and its zone fails closed:
			// every request is answered 503 policy_unavailable.
			v2 := testConfig(t, 2, origin.URL, failClosedPolicy)
			mustLoad(t, e, v2)
			for range tc.requests {
				rec := do(e.Handler(), "GET", "http://"+testHost+"/")
				if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("X-Edge-Error") != "policy_unavailable" {
					t.Fatalf("rev 2 request: %d %q", rec.Code, rec.Header().Get("X-Edge-Error"))
				}
			}
			g := e.Status().Gate
			if g.Requests != uint64(tc.requests) || g.EdgeErrors != uint64(tc.requests) || g.Errors5xx != uint64(tc.requests) {
				t.Fatalf("gate = %+v", g)
			}
			e.checkWatchdog()
			st := e.Status()
			if reverted := st.Applied == configsync.Of(v1); reverted != tc.revert {
				t.Fatalf("applied %+v, revert expected: %v", st.Applied, tc.revert)
			}
			if tc.revert && (st.Reverted == nil || !strings.Contains(st.Reverted.Reason, "edge errors")) {
				t.Fatalf("reverted = %+v", st.Reverted)
			}
		})
	}
}

func TestWatchdogWithoutFallbackRaisesAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: panicOn(1), StateDir: dir})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1)
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()

	st := e.Status()
	if st.Applied != configsync.Of(v1) || st.Reverted != nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if !slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
		t.Fatalf("alarms = %v", st.Alarms)
	}
	if e.watchdogState() != watchdogNoFallback {
		t.Fatalf("watchdog state = %v", e.watchdogState())
	}
	// The faulty generation never becomes good (no LKG, no revert target).
	clock.Advance(time.Hour)
	e.checkWatchdog()
	e.mu.Lock()
	good := e.good
	e.mu.Unlock()
	if good != nil {
		t.Fatal("a faulty generation became good")
	}
	if n := lkgRev(t, dir); n != 0 {
		t.Fatalf("LKG rev %d written for a faulty revision", n)
	}
	// The next revision clears the alarm and is watched.
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	if st := e.Status(); slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
		t.Fatalf("alarm survived a new revision: %v", st.Alarms)
	}
	if e.watchdogState() != watchdogWatching {
		t.Fatalf("watchdog state = %v", e.watchdogState())
	}
}

func TestOnCompletePokesWatchdogOnEdgeFaults(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{Chaos: panicOn(1)})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	select {
	case <-e.wdCh:
		t.Fatal("poked before any fault")
	default:
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	select {
	case <-e.wdCh:
	default:
		t.Fatal("an internal error did not poke the watchdog")
	}
}

func TestWatchdogRevertsToUnprovenPreviousWithoutGood(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	clock := newClock()
	dir := t.TempDir()
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: panicOn(2), StateDir: dir})
	// First boot without LKG: rev 1 is replaced before its window ends.
	v1 := testConfig(t, 1, a.URL)
	mustLoad(t, e, v1)
	clock.Advance(10 * time.Second)
	mustLoad(t, e, testConfig(t, 2, b.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()

	st := e.Status()
	if st.Applied != configsync.Of(v1) || st.Reverted == nil || st.Reverted.To != configsync.Of(v1) {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:a" {
		t.Fatalf("after revert: %q", rec.Body.String())
	}
	// Rev 1 is unproven: it is not LKG; it gets a window of its own and
	// becomes good (and LKG).
	if n := lkgRev(t, dir); n != 0 {
		t.Fatalf("LKG rev %d right after the revert", n)
	}
	if v, _, ok := e.wd.Watching(); !ok || v != configsync.Of(v1) {
		t.Fatalf("watching %+v %v, want rev 1", v, ok)
	}
	markGood(t, e, clock)
	if n := lkgRev(t, dir); n != 1 {
		t.Fatalf("LKG rev %d after rev 1's window, want 1", n)
	}
}

func TestWatchdogPrefersLastGoodOverUnprovenPrevious(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: panicOn(3)})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1)
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL)) // unproven
	mustLoad(t, e, testConfig(t, 3, origin.URL)) // faulty
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied != configsync.Of(v1) || st.Reverted == nil || st.Reverted.To.Rev != 1 {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if _, _, watching := e.wd.Watching(); watching {
		t.Fatal("the last good generation is watched again")
	}
}

func TestWatchdogFaultAfterRevertToUnprovenHasNoFallback(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	// Both revisions panic; rev 2 is reverted to rev 1, which then fails
	// its own window with nothing behind it.
	chaos := func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
		return panicOn(cfg.Rev)(cfg, next)
	}
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: chaos})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 {
		t.Fatalf("applied %+v, want rev 1", st.Applied)
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	st := e.Status()
	if st.Applied.Rev != 1 || !slices.Contains(st.Alarms, AlarmWatchdogNoFallback) {
		t.Fatalf("applied %+v alarms %v", st.Applied, st.Alarms)
	}
	// Rev 2 (reverted) is not a fallback for rev 1 either.
	if err := e.Load(testConfig(t, 2, origin.URL)); !errors.Is(err, errReverted) {
		t.Fatalf("Load reverted rev 2 = %v", err)
	}
}
