package rollout

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

const ep = "epoch-1"

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)} }

func (f *fakeClock) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) Advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

// simEdge is an edge that applies whatever Target says, unless frozen.
type simEdge struct {
	id, cohort string
	applied    uint64
	frozen     bool
	gate       configsync.GateMetrics
	rejected   *configsync.Version
	rejectErr  string
	reverted   *configsync.Revert
}

type sim struct {
	t     *testing.T
	clk   *fakeClock
	c     *Controller
	edges []*simEdge
}

var healthy = configsync.GateMetrics{Requests: 1000, Errors5xx: 10}

// newSim builds a controller and n edges named edge-00.. with healthy gate
// metrics, observes them and completes revision 1 as Stable.
func newSim(t *testing.T, n int, o Options, canary ...string) *sim {
	t.Helper()
	clk := newClock()
	o.Now = clk.Now
	s := &sim{t: t, clk: clk, c: New(o)}
	for i := range n {
		e := &simEdge{id: fmt.Sprintf("edge-%02d", i), gate: healthy}
		if slices.Contains(canary, e.id) {
			e.cohort = CohortCanary
		}
		s.edges = append(s.edges, e)
	}
	s.step(0)
	s.c.Propose(ep, 1, LaneNormal, nil)
	s.step(0)
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 1 {
		t.Fatalf("setup: state = %+v", st)
	}
	return s
}

func (s *sim) statuses() []configsync.Status {
	out := make([]configsync.Status, 0, len(s.edges))
	for _, e := range s.edges {
		out = append(out, configsync.Status{
			EdgeID: e.id, Cohort: e.cohort, Applied: configsync.Version{Epoch: ep, Rev: e.applied},
			Rejected: e.rejected, Error: e.rejectErr, Reverted: e.reverted, Gate: e.gate,
		})
	}
	return out
}

// step advances the clock by d, lets every edge fetch and apply its target,
// then reports all statuses.
func (s *sim) step(d time.Duration) {
	s.clk.Advance(d)
	for _, e := range s.edges {
		if e.frozen {
			continue
		}
		if r := s.c.Target(e.id, e.cohort); r != 0 {
			e.applied = r
		}
	}
	s.c.Observe(s.statuses(), s.clk.Now())
}

func (s *sim) edge(id string) *simEdge {
	for _, e := range s.edges {
		if e.id == id {
			return e
		}
	}
	s.t.Fatalf("no edge %s", id)
	return nil
}

// targeted returns the IDs Target sends to rev, sorted.
func (s *sim) targeted(rev uint64) []string {
	var ids []string
	for _, e := range s.edges {
		if s.c.Target(e.id, e.cohort) == rev {
			ids = append(ids, e.id)
		}
	}
	return ids
}

func (s *sim) onRev(rev uint64) int {
	n := 0
	for _, e := range s.edges {
		if e.applied == rev {
			n++
		}
	}
	return n
}

func (s *sim) expect(phase Phase, stage, targets int) State {
	s.t.Helper()
	st := s.c.State()
	if st.Phase != phase || st.Stage != stage || st.Targets != targets {
		s.t.Fatalf("state = phase %s stage %d targets %d (%+v), want phase %s stage %d targets %d",
			st.Phase, st.Stage, st.Targets, st, phase, stage, targets)
	}
	return st
}

func TestFirstRevisionCompletesImmediately(t *testing.T) {
	clk := newClock()
	c := New(Options{Now: clk.Now})
	if st := c.State(); st.Phase != PhaseIdle || c.Target("e1", "") != 0 {
		t.Fatalf("fresh controller: %+v target %d", st, c.Target("e1", ""))
	}
	c.Propose(ep, 5, LaneNormal, nil)
	st := c.State()
	if st.Phase != PhaseComplete || st.Stable != 5 || st.Candidate != 5 || st.Epoch != ep {
		t.Fatalf("state = %+v", st)
	}
	if got := c.Target("never-seen", ""); got != 5 {
		t.Errorf("Target = %d, want 5", got)
	}
}

func TestNewEpoch(t *testing.T) {
	t.Run("completes immediately", func(t *testing.T) {
		s := newSim(t, 4, Options{})
		s.c.Propose("epoch-2", 2, LaneNormal, nil)
		st := s.c.State()
		if st.Phase != PhaseComplete || st.Stable != 2 || st.Epoch != "epoch-2" {
			t.Fatalf("state = %+v", st)
		}
	})
	t.Run("held when guarded", func(t *testing.T) {
		s := newSim(t, 4, Options{})
		s.c.Propose("epoch-2", 2, LaneNormal, []Violation{{Section: "zones", Rule: RuleEmptied, Message: "zones: 120 -> 0 (emptied)"}})
		if st := s.c.State(); st.Phase != PhaseHeld || st.Stable != 0 {
			t.Fatalf("state = %+v", st)
		}
		// Nothing of the new epoch is approved: no target, edges keep what they run.
		if got := s.c.Target("edge-00", ""); got != 0 {
			t.Errorf("Target while held = %d, want 0", got)
		}
		if err := s.c.Approve(2); err != nil {
			t.Fatal(err)
		}
		if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 2 {
			t.Fatalf("after approve: %+v", st)
		}
	})
	t.Run("aborted while held", func(t *testing.T) {
		s := newSim(t, 4, Options{})
		s.c.Propose("epoch-2", 2, LaneNormal, []Violation{{Section: "zones", Rule: RuleEmptied}})
		s.c.Abort()
		if st := s.c.State(); st.Phase != PhaseHalted || s.c.Target("edge-00", "") != 0 {
			t.Fatalf("state = %+v", st)
		}
	})
	t.Run("replaces a rollout in flight", func(t *testing.T) {
		s := newSim(t, 10, Options{})
		s.c.Propose(ep, 5, LaneNormal, nil)
		s.step(0)
		s.step(2 * time.Minute)
		s.expect(PhaseRolling, 1, 1)
		// The store was reset: its revisions share nothing with the old ones,
		// so a lower revision of the new epoch is not stale.
		s.c.Propose("epoch-2", 3, LaneNormal, nil)
		st := s.c.State()
		if st.Phase != PhaseComplete || st.Stable != 3 || st.Candidate != 3 || st.Epoch != "epoch-2" || st.Halt != "" {
			t.Fatalf("state = %+v", st)
		}
		for _, e := range s.edges {
			if got := s.c.Target(e.id, e.cohort); got != 3 {
				t.Fatalf("Target(%s) = %d, want 3", e.id, got)
			}
		}
	})
}

func TestResumeAfterRestart(t *testing.T) {
	// A restarted controller has no Stable. Proposing the last completed
	// revision first makes the newest one roll out in stages again.
	s := newSim(t, 10, Options{})
	s.c = New(Options{Now: s.clk.Now})
	s.step(0)
	s.c.Propose(ep, 1, LaneNormal, nil)
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	st := s.expect(PhaseRolling, 0, 1)
	if st.Stable != 1 || st.Candidate != 2 || s.onRev(1) != 9 {
		t.Fatalf("state = %+v, %d edges on 1", st, s.onRev(1))
	}
}

func TestIdleController(t *testing.T) {
	clk := newClock()
	c := New(Options{Now: clk.Now})
	c.Abort()
	if err := c.Approve(1); !errors.Is(err, ErrNotHeld) {
		t.Errorf("Approve on idle = %v, want ErrNotHeld", err)
	}
	c.Observe([]configsync.Status{{EdgeID: "e1", Applied: configsync.Version{Epoch: ep, Rev: 9}}}, clk.Now())
	st := c.State()
	if st.Phase != PhaseIdle || st.Candidate != 0 || st.Stable != 0 || st.Halt != "" || st.Targets != 0 {
		t.Fatalf("state = %+v", st)
	}
	if got := c.Target("e1", ""); got != 0 {
		t.Errorf("Target on idle = %d, want 0", got)
	}
}

func TestNormalLaneProgression(t *testing.T) {
	s := newSim(t, 20, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	t0 := s.clk.Now()

	// 20 edges, no canary cohort: canary = first edge by order, 10% = 2,
	// 50% = 10, 100% = 20.
	steps := []struct {
		advance time.Duration
		stage   int
		name    string
		targets int
	}{
		{0, 0, "canary", 1},
		{time.Minute, 0, "canary", 1},
		{time.Minute, 1, "10%", 2}, // bake (2m) elapsed: next stage starts
		{0, 1, "10%", 2},
		{119 * time.Second, 1, "10%", 2},
		{time.Second, 2, "50%", 10},
		{0, 2, "50%", 10},
		{2 * time.Minute, 3, "100%", 20},
	}
	for i, st := range steps {
		s.step(st.advance)
		got := s.expect(PhaseRolling, st.stage, st.targets)
		if got.StageName != st.name {
			t.Fatalf("step %d: stage name %q, want %q", i, got.StageName, st.name)
		}
		if got.Candidate != 2 || got.Stable != 1 || got.Lane != LaneNormal {
			t.Fatalf("step %d: %+v", i, got)
		}
		// Edges not targeted stay on Stable.
		if n := len(s.targeted(1)); n != 20-st.targets {
			t.Fatalf("step %d: %d edges target stable, want %d", i, n, 20-st.targets)
		}
	}
	if st := s.c.State(); !st.StageStarted.Equal(t0.Add(6 * time.Minute)) {
		t.Errorf("100%% stage started %v, want %v", st.StageStarted, t0.Add(6*time.Minute))
	}
	// The last stage has no bake: complete as soon as every edge runs it.
	s.step(0)
	st := s.expect(PhaseComplete, 3, 20)
	if st.Stable != 2 || s.onRev(2) != 20 {
		t.Fatalf("state = %+v, %d edges on 2", st, s.onRev(2))
	}
	if got := s.c.Target("brand-new", ""); got != 2 {
		t.Errorf("unknown edge after completion: Target = %d, want 2", got)
	}
}

func TestEmergencyLane(t *testing.T) {
	// 10 edges, no canary cohort: 1, 1, 5, 10 targets. Same stages as the
	// normal lane, 30s bake each: compressed, never skipped.
	s := newSim(t, 10, Options{})
	s.c.Propose(ep, 2, LaneEmergency, nil)
	for _, st := range []struct{ stage, targets int }{{0, 1}, {1, 1}, {2, 5}} {
		s.step(0)
		s.expect(PhaseRolling, st.stage, st.targets)
		s.step(29 * time.Second)
		s.expect(PhaseRolling, st.stage, st.targets)
		s.step(time.Second)
		if got := s.c.State(); got.Stage != st.stage+1 {
			t.Fatalf("stage %d did not pass after 30s: %+v", st.stage, got)
		}
	}
	s.expect(PhaseRolling, 3, 10)
	s.step(0)
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 2 || st.Lane != LaneEmergency {
		t.Fatalf("emergency lane after 90s: %+v", st)
	}
}

func TestCanaryCohortFirst(t *testing.T) {
	s := newSim(t, 10, Options{}, "edge-07", "edge-03")
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.expect(PhaseRolling, 0, 2)
	if got := s.targeted(2); !slices.Equal(got, []string{"edge-03", "edge-07"}) {
		t.Fatalf("canary stage targets %v", got)
	}
	// 10% of the 8 others = ceil(0.8) = 1, plus the canaries.
	s.step(2 * time.Minute)
	s.expect(PhaseRolling, 1, 3)
	got := s.targeted(2)
	if !slices.Contains(got, "edge-03") || !slices.Contains(got, "edge-07") {
		t.Fatalf("10%% stage %v lost the canaries", got)
	}
	s.step(0)
	s.step(2 * time.Minute)
	s.expect(PhaseRolling, 2, 6) // 2 + ceil(4.0)
}

func TestCanaryFallbackIsFirstByOrder(t *testing.T) {
	s := newSim(t, 7, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	_, others := order(s.c.cohorts)
	if got := s.targeted(2); !slices.Equal(got, []string{others[0]}) {
		t.Fatalf("canary stage targets %v, want [%s]", got, others[0])
	}
}

func TestStageCount(t *testing.T) {
	for _, tc := range []struct{ percent, n, floor, want int }{
		{0, 10, 0, 0}, {0, 10, 1, 1}, {0, 0, 0, 0},
		{10, 7, 0, 1}, {50, 7, 0, 4}, {100, 7, 0, 7},
		{10, 3, 0, 1}, {50, 3, 0, 2}, {50, 0, 0, 0},
		{10, 20, 0, 2}, {10, 21, 0, 3}, {1, 1, 0, 1}, {1, 200, 0, 2}, {1, 101, 0, 2},
		{100, 10000, 0, 10000}, {10, 10, 1, 1}, {99, 10, 0, 10},
	} {
		if got := stageCount(tc.percent, tc.n, tc.floor); got != tc.want {
			t.Errorf("stageCount(%d%%, %d, floor %d) = %d, want %d", tc.percent, tc.n, tc.floor, got, tc.want)
		}
	}
}

func TestPercentRoundingThroughTargets(t *testing.T) {
	// 1 canary + 7 others: stages target 1, 1+1, 1+4, 1+7.
	s := newSim(t, 8, Options{}, "edge-05")
	s.c.Propose(ep, 2, LaneNormal, nil)
	for _, want := range []int{1, 2, 5} {
		s.step(0)
		if got := s.c.State().Targets; got != want {
			t.Fatalf("targets = %d, want %d (%+v)", got, want, s.c.State())
		}
		s.step(2 * time.Minute)
	}
	if got := s.c.State().Targets; got != 8 {
		t.Fatalf("targets = %d, want 8", got)
	}
}

func TestApplyTimeoutHalts(t *testing.T) {
	s := newSim(t, 5, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	canary := s.targeted(2)
	if len(canary) != 1 {
		t.Fatalf("canary = %v", canary)
	}
	s.edge(canary[0]).frozen = true
	s.step(0)
	s.step(2 * time.Minute) // exactly the timeout: still within
	if st := s.c.State(); st.Phase != PhaseRolling {
		t.Fatalf("halted at the timeout: %+v", st)
	}
	s.step(time.Second)
	st := s.c.State()
	if st.Phase != PhaseHalted || st.Halt != "apply timeout "+canary[0] {
		t.Fatalf("state = %+v", st)
	}
	if got := s.targeted(1); len(got) != 5 {
		t.Fatalf("after halt %v target stable", got)
	}
}

func TestApplyTimeoutCountsFromWhenTargeted(t *testing.T) {
	s := newSim(t, 3, Options{}, "edge-00")
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	// A second canary joins late and is slow to apply.
	s.clk.Advance(110 * time.Second)
	late := &simEdge{id: "edge-late", cohort: CohortCanary, applied: 1, frozen: true, gate: healthy}
	s.edges = append(s.edges, late)
	s.step(0)
	s.step(20 * time.Second) // 130s after the stage started, 20s after the join
	if st := s.c.State(); st.Phase != PhaseRolling || st.Stage != 0 {
		t.Fatalf("late joiner timed out early or stage passed without it: %+v", st)
	}
	late.frozen = false
	s.step(0) // applies; the bake restarts now
	s.step(119 * time.Second)
	s.expect(PhaseRolling, 0, 2)
	s.step(time.Second)
	if st := s.c.State(); st.Stage != 1 {
		t.Fatalf("stage did not pass after a full bake: %+v", st)
	}

	// And a late joiner that never applies times out 2m after joining.
	s2 := newSim(t, 3, Options{}, "edge-00")
	s2.c.Propose(ep, 2, LaneNormal, nil)
	s2.step(0)
	s2.clk.Advance(time.Minute)
	s2.edges = append(s2.edges, &simEdge{id: "edge-late", cohort: CohortCanary, applied: 1, frozen: true, gate: healthy})
	s2.step(0)
	s2.step(2 * time.Minute)
	if st := s2.c.State(); st.Phase != PhaseRolling {
		t.Fatalf("timed out at exactly 2m: %+v", st)
	}
	s2.step(time.Second)
	if st := s2.c.State(); st.Phase != PhaseHalted || st.Halt != "apply timeout edge-late" {
		t.Fatalf("state = %+v", st)
	}
}

func TestFleetChangesDuringStage(t *testing.T) {
	t.Run("departed edge is forgotten", func(t *testing.T) {
		s := newSim(t, 10, Options{}, "edge-00")
		s.edge("edge-00").frozen = true
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		s.step(time.Minute)
		// The stuck canary stops reporting: no apply timeout for it, and the
		// first edge by order becomes the canary.
		s.edges = slices.DeleteFunc(s.edges, func(e *simEdge) bool { return e.id == "edge-00" })
		s.step(0)
		_, others := order(s.c.cohorts)
		if got := s.targeted(2); !slices.Equal(got, others[:1]) {
			t.Fatalf("canary stage targets %v, want %v", got, others[:1])
		}
		s.step(0)
		s.step(2 * time.Minute) // 3m after edge-00 was targeted
		s.expect(PhaseRolling, 1, 1)
	})
	t.Run("edge leaving the stage goes back to stable", func(t *testing.T) {
		s := newSim(t, 10, Options{})
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		fallback := s.targeted(2)
		if len(fallback) != 1 || s.onRev(2) != 1 {
			t.Fatalf("canary stage targets %v", fallback)
		}
		// A canary-cohort edge appears: it replaces the fallback canary.
		s.edges = append(s.edges, &simEdge{id: "edge-new", cohort: CohortCanary, applied: 1, gate: healthy})
		s.step(0)
		s.expect(PhaseRolling, 0, 1)
		if got := s.targeted(2); !slices.Equal(got, []string{"edge-new"}) {
			t.Fatalf("canary stage targets %v", got)
		}
		s.step(0)
		if s.edge(fallback[0]).applied != 1 || s.edge("edge-new").applied != 2 {
			t.Fatalf("fallback on %d, new canary on %d", s.edge(fallback[0]).applied, s.edge("edge-new").applied)
		}
		// 10% of the 10 others is the former fallback canary again.
		s.step(2 * time.Minute)
		st := s.expect(PhaseRolling, 1, 2)
		if got := s.targeted(2); !slices.Contains(got, fallback[0]) {
			t.Fatalf("10%% stage targets %v (%+v)", got, st)
		}
	})
}

func TestGateFailures(t *testing.T) {
	cand := configsync.Version{Epoch: ep, Rev: 2}
	cases := []struct {
		name     string
		mutate   func(canary, control *simEdge)
		wantHalt string // "" = keeps rolling
	}{
		{name: "rejected", mutate: func(e, _ *simEdge) {
			e.frozen, e.applied = true, 1
			e.rejected, e.rejectErr = &cand, "load: too many records"
		}, wantHalt: "rejected by %s: load: too many records"},
		{name: "rejected without error text", mutate: func(e, _ *simEdge) {
			e.frozen, e.applied, e.rejected = true, 1, &cand
		}, wantHalt: "rejected by %s"},
		{name: "reverted by watchdog", mutate: func(e, _ *simEdge) {
			e.frozen, e.applied = true, 1
			e.reverted = &configsync.Revert{From: cand, To: configsync.Version{Epoch: ep, Rev: 1}, Reason: "watchdog: panics"}
		}, wantHalt: "reverted by %s: watchdog: panics"},
		{name: "panics on candidate", mutate: func(e, _ *simEdge) {
			e.gate.Panics = 3
		}, wantHalt: "panics on %s: 3"},
		{name: "rejected an older revision", mutate: func(e, _ *simEdge) {
			e.rejected = &configsync.Version{Epoch: ep, Rev: 1}
		}},
		{name: "rejected same rev of another epoch", mutate: func(e, _ *simEdge) {
			e.rejected = &configsync.Version{Epoch: "other", Rev: 2}
		}},
		{name: "reverted from another revision", mutate: func(e, _ *simEdge) {
			e.reverted = &configsync.Revert{From: configsync.Version{Epoch: ep, Rev: 9}}
		}},
		{name: "panics on a control edge", mutate: func(_, k *simEdge) {
			k.gate.Panics = 5
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t, 6, Options{}, "edge-02")
			s.c.Propose(ep, 2, LaneNormal, nil)
			s.step(0)
			canary, control := s.edge("edge-02"), s.edge("edge-04")
			tc.mutate(canary, control)
			s.step(10 * time.Second)
			st := s.c.State()
			if tc.wantHalt == "" {
				if st.Phase != PhaseRolling {
					t.Fatalf("state = %+v, want rolling", st)
				}
				return
			}
			if want := fmt.Sprintf(tc.wantHalt, canary.id); st.Phase != PhaseHalted || st.Halt != want {
				t.Fatalf("state = %+v, want halted %q", st, want)
			}
			if st.Targets != 0 {
				t.Errorf("targets = %d after halt", st.Targets)
			}
			// Fast revert: every edge targets Stable, and gets there on its next fetch.
			canary.frozen = false
			s.step(time.Second)
			if n := s.onRev(1); n != 6 {
				t.Errorf("%d edges back on stable, want 6", n)
			}
		})
	}
}

func TestErrorRateGate(t *testing.T) {
	cases := []struct {
		name      string
		canary    configsync.GateMetrics
		control   configsync.GateMetrics // each of the 9 control edges
		wantHalt  bool
		haltMatch string
	}{
		{name: "candidate below MinRequests: no decision", canary: configsync.GateMetrics{Requests: 199, Errors5xx: 199}, control: healthy},
		{name: "control below MinRequests: no decision", canary: configsync.GateMetrics{Requests: 5000, Errors5xx: 5000},
			control: configsync.GateMetrics{Requests: 20, Errors5xx: 0}},
		{name: "enough requests, delta too high", canary: configsync.GateMetrics{Requests: 300, Errors5xx: 60}, control: healthy,
			wantHalt: true, haltMatch: "5xx ratio 0.2000 on candidate vs 0.0100 on control (delta 0.1900 > 0.0200)"},
		{name: "delta exactly at the limit", canary: configsync.GateMetrics{Requests: 300, Errors5xx: 9}, control: healthy},
		{name: "delta within the limit", canary: configsync.GateMetrics{Requests: 1000, Errors5xx: 25}, control: healthy},
		{name: "both degraded alike (attack, not regression)", canary: configsync.GateMetrics{Requests: 1000, Errors5xx: 400},
			control: configsync.GateMetrics{Requests: 1000, Errors5xx: 390}},
		{name: "errors above requests are clamped", canary: configsync.GateMetrics{Requests: 300, Errors5xx: 1 << 40}, control: healthy,
			wantHalt: true, haltMatch: "5xx ratio 1.0000 on candidate"},
		{name: "huge counters saturate", canary: configsync.GateMetrics{Requests: ^uint64(0), Errors5xx: 0},
			control: configsync.GateMetrics{Requests: ^uint64(0) / 2, Errors5xx: 0}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t, 10, Options{}, "edge-00")
			for _, e := range s.edges {
				e.gate = tc.control
			}
			s.c.Propose(ep, 2, LaneNormal, nil)
			s.step(0)
			s.edge("edge-00").gate = tc.canary
			s.step(30 * time.Second)
			st := s.c.State()
			if !tc.wantHalt {
				if st.Phase != PhaseRolling {
					t.Fatalf("state = %+v, want rolling", st)
				}
				return
			}
			if st.Phase != PhaseHalted || !strings.HasPrefix(st.Halt, tc.haltMatch) {
				t.Fatalf("state = %+v, want halt %q", st, tc.haltMatch)
			}
		})
	}
}

func TestErrorRateGateDecidesOnceSampleIsLarge(t *testing.T) {
	s := newSim(t, 10, Options{Gate: GateOptions{MinRequests: 500}}, "edge-00")
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	canary := s.edge("edge-00")
	canary.gate = configsync.GateMetrics{Requests: 400, Errors5xx: 200}
	s.step(30 * time.Second)
	if st := s.c.State(); st.Phase != PhaseRolling {
		t.Fatalf("decided below MinRequests: %+v", st)
	}
	canary.gate = configsync.GateMetrics{Requests: 600, Errors5xx: 300}
	s.step(30 * time.Second)
	if st := s.c.State(); st.Phase != PhaseHalted || !strings.HasPrefix(st.Halt, "5xx ratio") {
		t.Fatalf("state = %+v", st)
	}
}

func TestInsufficientTrafficStagePassesOnOtherCriteria(t *testing.T) {
	// The 5xx comparison abstains without MinRequests; the stage then
	// passes on apply + bake + the other gate criteria (spec behaviour).
	s := newSim(t, 4, Options{}, "edge-00")
	for _, e := range s.edges {
		e.gate = configsync.GateMetrics{Requests: 3}
	}
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.step(2 * time.Minute)
	if st := s.c.State(); st.Phase != PhaseRolling || st.Stage != 1 {
		t.Fatalf("state = %+v", st)
	}
}

func TestHaltedTargetsStableForEveryEdge(t *testing.T) {
	s := newSim(t, 12, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.step(2 * time.Minute)
	s.step(0)
	s.step(2 * time.Minute)
	s.step(0)
	s.expect(PhaseRolling, 2, 6)
	s.edges[3].gate.Panics = 1
	s.edges[3].applied = 2 // make sure the panicking edge is a candidate edge
	s.c.Observe(s.statuses(), s.clk.Now())
	if st := s.c.State(); st.Phase != PhaseHalted {
		t.Fatalf("state = %+v", st)
	}
	for _, id := range []string{"edge-00", "edge-03", "edge-11", "unknown-edge", ""} {
		if got := s.c.Target(id, CohortCanary); got != 1 {
			t.Errorf("Target(%q) = %d, want stable 1", id, got)
		}
	}
	// Further healthy observations do not resume a halted candidate.
	s.edges[3].gate.Panics = 0
	s.step(time.Hour)
	if st := s.c.State(); st.Phase != PhaseHalted || st.Stable != 1 || s.onRev(1) != 12 {
		t.Fatalf("state = %+v, %d on stable", st, s.onRev(1))
	}
	if err := s.c.Approve(2); !errors.Is(err, ErrNotHeld) {
		t.Errorf("Approve(halted) = %v, want ErrNotHeld", err)
	}
	// A new revision rolls forward from the canary.
	s.c.Propose(ep, 3, LaneNormal, nil)
	if st := s.c.State(); st.Phase != PhaseRolling || st.Halt != "" || st.Targets != 1 {
		t.Fatalf("fix-forward state = %+v", st)
	}
}

func TestSupersedingProposalRestarts(t *testing.T) {
	s := newSim(t, 10, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.step(2 * time.Minute)
	s.step(0)
	s.step(2 * time.Minute)
	s.step(0)
	s.expect(PhaseRolling, 2, 5)
	if s.onRev(2) != 5 {
		t.Fatalf("%d edges on 2", s.onRev(2))
	}
	s.clk.Advance(10 * time.Second)
	s.c.Propose(ep, 3, LaneNormal, nil)
	st := s.expect(PhaseRolling, 0, 1)
	if st.Candidate != 3 || st.Stable != 1 || !st.StageStarted.Equal(s.clk.Now()) {
		t.Fatalf("state = %+v", st)
	}
	s.step(0)
	if s.onRev(2) != 0 || s.onRev(3) != 1 || s.onRev(1) != 9 {
		t.Fatalf("after supersede: on1=%d on2=%d on3=%d", s.onRev(1), s.onRev(2), s.onRev(3))
	}
	// Stale and repeated proposals are ignored.
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.c.Propose(ep, 3, LaneEmergency, []Violation{{Section: "zones", Rule: RuleShrink}})
	s.c.Propose(ep, 0, LaneNormal, nil)
	if st := s.c.State(); st.Candidate != 3 || st.Phase != PhaseRolling || st.Lane != LaneNormal {
		t.Fatalf("stale proposal changed state: %+v", st)
	}
	for range 3 {
		s.step(2 * time.Minute)
		s.step(0)
	}
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 3 {
		t.Fatalf("state = %+v", st)
	}
	s.c.Propose(ep, 3, LaneNormal, nil)
	s.c.Propose(ep, 2, LaneNormal, nil)
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 3 {
		t.Fatalf("proposal at or below stable changed state: %+v", st)
	}
}

func TestHeldApproveRolling(t *testing.T) {
	s := newSim(t, 10, Options{})
	vs := []Violation{{Section: "zones", Rule: RuleShrink, Message: "zones: 120 -> 3 (-97%)"}}
	s.c.Propose(ep, 2, LaneNormal, vs)
	vs[0].Message = "mutated by caller"
	st := s.expect(PhaseHeld, 0, 0)
	if len(st.Held) != 1 || st.Held[0].Message != "zones: 120 -> 3 (-97%)" {
		t.Fatalf("held = %+v", st.Held)
	}
	s.step(time.Hour)
	if s.onRev(1) != 10 {
		t.Fatal("held candidate reached an edge")
	}
	if err := s.c.Approve(3); !errors.Is(err, ErrWrongRevision) {
		t.Errorf("Approve(3) = %v, want ErrWrongRevision", err)
	}
	if err := s.c.Approve(2); err != nil {
		t.Fatalf("Approve(2) = %v", err)
	}
	st = s.expect(PhaseRolling, 0, 1)
	if !st.StageStarted.Equal(s.clk.Now()) || len(st.Held) != 1 {
		t.Fatalf("state = %+v", st)
	}
	if err := s.c.Approve(2); !errors.Is(err, ErrNotHeld) {
		t.Errorf("second Approve = %v, want ErrNotHeld", err)
	}
	// A newer proposal supersedes a held candidate too.
	s.c.Propose(ep, 4, LaneNormal, vs)
	s.c.Propose(ep, 5, LaneNormal, nil)
	if st := s.c.State(); st.Phase != PhaseRolling || st.Candidate != 5 || len(st.Held) != 0 {
		t.Fatalf("state = %+v", st)
	}
}

func TestHeldViolationsBounded(t *testing.T) {
	c := New(Options{})
	c.Propose(ep, 1, LaneNormal, nil)
	vs := make([]Violation, 1000)
	for i := range vs {
		vs[i] = Violation{Section: "zones", Rule: RuleShrink, Message: strings.Repeat("x", 10000)}
	}
	c.Propose(ep, 2, LaneNormal, vs)
	st := c.State()
	if len(st.Held) != maxHeld {
		t.Fatalf("held %d violations, want %d", len(st.Held), maxHeld)
	}
	if n := len(st.Held[0].Message); n > maxReason+len("…") {
		t.Fatalf("message of %d bytes kept", n)
	}
}

func TestImmediateLane(t *testing.T) {
	s := newSim(t, 5, Options{})
	s.c.Propose(ep, 2, LaneImmediate, nil)
	s.expect(PhaseRolling, 0, 5)
	s.step(0)
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 2 || st.Lane != LaneImmediate {
		t.Fatalf("state = %+v", st)
	}

	// The gate still applies: an edge that never applies halts it.
	s.edges[2].frozen = true
	s.c.Propose(ep, 3, LaneImmediate, nil)
	s.step(0)
	s.step(2*time.Minute + time.Second)
	if st := s.c.State(); st.Phase != PhaseHalted || st.Halt != "apply timeout edge-02" {
		t.Fatalf("state = %+v", st)
	}
}

func TestAbort(t *testing.T) {
	s := newSim(t, 10, Options{})
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.step(2 * time.Minute)
	s.step(0)
	s.c.Abort()
	st := s.c.State()
	if st.Phase != PhaseHalted || st.Halt != "aborted" || st.Targets != 0 || st.Stable != 1 {
		t.Fatalf("state = %+v", st)
	}
	s.step(0)
	if s.onRev(1) != 10 {
		t.Fatalf("%d edges on stable after abort", s.onRev(1))
	}

	// Abort is a no-op once complete or halted.
	s.c.Abort()
	if st := s.c.State(); st.Halt != "aborted" {
		t.Fatalf("state = %+v", st)
	}
	s.c.Propose(ep, 3, LaneImmediate, nil)
	s.step(0)
	s.c.Abort()
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 3 {
		t.Fatalf("abort after complete: %+v", st)
	}

	// Abort of a held candidate.
	s.c.Propose(ep, 4, LaneNormal, []Violation{{Section: "zones", Rule: RuleEmptied}})
	s.c.Abort()
	if st := s.c.State(); st.Phase != PhaseHalted || s.c.Target("edge-00", "") != 3 {
		t.Fatalf("abort while held: %+v", st)
	}
}

func TestEmptyFleetWaits(t *testing.T) {
	clk := newClock()
	c := New(Options{Now: clk.Now})
	c.Propose(ep, 1, LaneNormal, nil)
	c.Propose(ep, 2, LaneNormal, nil)
	for range 10 {
		clk.Advance(time.Hour)
		c.Observe(nil, clk.Now())
	}
	if st := c.State(); st.Phase != PhaseRolling || st.Stage != 0 || st.Targets != 0 {
		t.Fatalf("state = %+v", st)
	}
	if got := c.Target("e1", ""); got != 1 {
		t.Errorf("unknown edge Target = %d, want stable 1", got)
	}
}

func TestUnknownEdgesGetStable(t *testing.T) {
	s := newSim(t, 4, Options{}, "edge-00")
	s.c.Propose(ep, 2, LaneImmediate, nil)
	if got := s.c.Target("not-observed", CohortCanary); got != 1 {
		t.Errorf("Target = %d, want 1", got)
	}
	if got := s.c.Target("edge-01", ""); got != 2 {
		t.Errorf("known edge Target = %d, want 2", got)
	}
}

func TestEdgeOrderingDeterministic(t *testing.T) {
	ids := make([]string, 50)
	cohorts := make(map[string]string)
	for i := range ids {
		ids[i] = fmt.Sprintf("node-%03d.example", i)
		cohorts[ids[i]] = ""
		if i%17 == 0 {
			cohorts[ids[i]] = CohortCanary
		}
	}
	canary, others := order(cohorts)
	if want := []string{"node-000.example", "node-017.example", "node-034.example"}; !slices.Equal(canary, want) {
		t.Fatalf("canary = %v, want %v", canary, want)
	}
	// Independent FNV-1a 64 check of the order of the others.
	ref := func(s string) uint64 {
		h := uint64(14695981039346656037)
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= 1099511628211
		}
		return h
	}
	for i := 1; i < len(others); i++ {
		if ref(others[i-1]) > ref(others[i]) {
			t.Fatalf("others not sorted by fnv64a at %d: %v", i, others)
		}
	}
	if len(others) != 47 {
		t.Fatalf("%d others", len(others))
	}

	// Same set reported in different orders (and with duplicates) gives the
	// same targets at every stage.
	statuses := func(perm []int) []configsync.Status {
		out := []configsync.Status{{EdgeID: ids[0], Cohort: "stale-duplicate"}}
		for _, i := range perm {
			out = append(out, configsync.Status{EdgeID: ids[i], Cohort: cohorts[ids[i]], Applied: configsync.Version{Epoch: ep, Rev: 1}})
		}
		return append(out, configsync.Status{EdgeID: ""})
	}
	rng := rand.New(rand.NewPCG(1, 2))
	run := func(perm []int) [][]string {
		clk := newClock()
		c := New(Options{Now: clk.Now})
		c.Observe(statuses(perm), clk.Now())
		c.Propose(ep, 1, LaneNormal, nil)
		c.Propose(ep, 2, LaneNormal, nil)
		var stages [][]string
		for range 4 {
			var got []string
			for _, id := range ids {
				if c.Target(id, "") == 2 {
					got = append(got, id)
				}
			}
			stages = append(stages, got)
			// Every targeted edge applies; then bake.
			st := statuses(perm)
			for i := range st {
				if c.Target(st[i].EdgeID, "") == 2 {
					st[i].Applied.Rev = 2
				}
			}
			c.Observe(st, clk.Now())
			clk.Advance(2 * time.Minute)
			c.Observe(st, clk.Now())
		}
		return stages
	}
	base := make([]int, len(ids))
	for i := range base {
		base[i] = i
	}
	want := run(base)
	if got := []int{len(want[0]), len(want[1]), len(want[2]), len(want[3])}; !slices.Equal(got, []int{3, 3 + 5, 3 + 24, 50}) {
		t.Fatalf("stage sizes = %v", got)
	}
	for trial := range 5 {
		perm := rng.Perm(len(ids))
		if got := run(perm); !slices.EqualFunc(got, want, slices.Equal[[]string]) {
			t.Fatalf("trial %d: targets depend on report order", trial)
		}
	}
}

func TestObserveBoundsEdges(t *testing.T) {
	clk := newClock()
	c := New(Options{Now: clk.Now})
	st := make([]configsync.Status, configsync.MaxEdges+25)
	for i := range st {
		st[i] = configsync.Status{EdgeID: fmt.Sprintf("e%06d", i)}
	}
	c.Observe(st, clk.Now())
	c.Propose(ep, 1, LaneNormal, nil)
	if got := c.State().Targets; got != configsync.MaxEdges {
		t.Fatalf("targets = %d, want %d", got, configsync.MaxEdges)
	}
	if got := c.Target(fmt.Sprintf("e%06d", configsync.MaxEdges+1), ""); got != 1 {
		t.Fatalf("Target of a dropped edge = %d, want stable 1", got)
	}
}

func TestPlansAndDefaults(t *testing.T) {
	if got := New(Options{}).gate; got != DefaultGateOptions() {
		t.Errorf("default gate = %+v", got)
	}
	g := GateOptions{MinRequests: 5, MaxErrorRateDelta: -1, ApplyTimeout: time.Second}.withDefaults()
	if g != (GateOptions{MinRequests: 5, MaxErrorRateDelta: 0.02, ApplyTimeout: time.Second}) {
		t.Errorf("withDefaults = %+v", g)
	}

	for _, l := range []Lane{LaneNormal, LaneEmergency, "bogus"} {
		p := DefaultPlan(l)
		if len(p) != 4 || p[0].Name != "canary" || p[0].Percent != 0 || p[3].Percent != 100 || p[3].Bake != 0 {
			t.Errorf("DefaultPlan(%s) = %+v", l, p)
		}
	}
	if p := DefaultPlan(LaneNormal); p[1].Bake != 2*time.Minute {
		t.Errorf("normal bake = %v", p[1].Bake)
	}
	if p := DefaultPlan(LaneEmergency); p[2].Bake != 30*time.Second {
		t.Errorf("emergency bake = %v", p[2].Bake)
	}
	if p := DefaultPlan(LaneImmediate); len(p) != 1 || p[0].Percent != 100 {
		t.Errorf("immediate plan = %+v", p)
	}
	// The challenge lane: the canary, then every edge, no bakes.
	if p := DefaultPlan(LaneChallenge); len(p) != 2 || p[0].Name != "canary" || p[0].Percent != 0 || p[0].Bake != 0 ||
		p[1].Percent != 100 || p[1].Bake != 0 || normalizeLane(LaneChallenge) != LaneChallenge {
		t.Errorf("challenge plan = %+v", p)
	}

	custom := []Stage{{Percent: 0, Bake: time.Minute}, {Percent: 150, Bake: -time.Second}, {Percent: 30}}
	c := New(Options{Plans: map[Lane][]Stage{LaneNormal: custom, LaneEmergency: {}}})
	want := []Stage{
		{Name: "canary", Percent: 0, Bake: time.Minute},
		{Name: "100%", Percent: 100, Bake: 0},
		{Name: "30%", Percent: 30},
		{Name: "100%", Percent: 100},
	}
	if got := c.plans[LaneNormal]; !slices.Equal(got, want) {
		t.Errorf("normalised plan = %+v, want %+v", got, want)
	}
	if got := c.plans[LaneEmergency]; !slices.Equal(got, DefaultPlan(LaneEmergency)) {
		t.Errorf("empty plan not defaulted: %+v", got)
	}
	long := make([]Stage, 100)
	if got := normalizePlan(long); len(got) != maxStages+1 {
		t.Errorf("long plan normalised to %d stages", len(got))
	}
	custom[0].Bake = time.Hour
	if c.plans[LaneNormal][0].Bake != time.Minute {
		t.Error("plan aliases the caller's slice")
	}

	// Unknown lanes take the normal plan.
	c.Propose(ep, 1, LaneNormal, nil)
	c.Propose(ep, 2, "warp-speed", nil)
	if st := c.State(); st.Lane != LaneNormal || st.StageName != "canary" {
		t.Errorf("state = %+v", st)
	}
}

func TestCustomPlanProgression(t *testing.T) {
	// Non-monotonic percents: an edge stays targeted once any earlier stage
	// targeted it.
	plan := []Stage{{Name: "half", Percent: 50, Bake: time.Minute}, {Name: "tenth", Percent: 10, Bake: time.Minute}, {Name: "all", Percent: 100}}
	s := newSim(t, 10, Options{Plans: map[Lane][]Stage{LaneNormal: plan}})
	s.c.Propose(ep, 2, LaneNormal, nil)
	s.step(0)
	s.expect(PhaseRolling, 0, 5)
	s.step(time.Minute)
	s.expect(PhaseRolling, 1, 5)
	s.step(time.Minute)
	s.expect(PhaseRolling, 2, 10)
	s.step(0)
	if st := s.c.State(); st.Phase != PhaseComplete {
		t.Fatalf("state = %+v", st)
	}
}

func TestConcurrentUse(t *testing.T) {
	s := newSim(t, 30, Options{})
	s.c.Propose(ep, 2, LaneEmergency, nil)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = s.c.Target(fmt.Sprintf("edge-%02d", g), "")
				_ = s.c.State()
			}
		}()
	}
	for range 20 {
		s.step(0)
		s.step(30 * time.Second)
	}
	close(done)
	wg.Wait()
	if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 2 {
		t.Fatalf("state = %+v", st)
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Errorf("truncate = %q", got)
	}
	got := truncate(strings.Repeat("é", 10), 5) // cuts inside a rune
	if got != "éé…" {
		t.Errorf("truncate = %q, want %q", got, "éé…")
	}
}
