package control

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// Finding N1 (replay R8a, -race): after a control-plane restart the first
// stage of a candidate could target a non-canary edge, which was served the
// candidate before the canary. The controller builds a stage's members from
// the edges of its last Observe, which the rollout loop feeds once per run;
// a stage started between two runs (at the end of the report round, on a
// publish, on an approval) was built from the edges that had reported by
// the last run, after a restart the ones that reconnected first. These
// tests drive that order by hand on a fake clock: a non-canary edge
// reports, the loop runs, then the canary (and the others) report, then the
// stage starts with no run in between.

// offerSpy records every edge the Hub's Target hook sends rev to, from
// the moment it is installed.
type offerSpy struct {
	mu     sync.Mutex
	rev    uint64
	offers map[string]bool
}

func (e *rolloutEnv) spyOffers() *offerSpy {
	s := &offerSpy{offers: map[string]bool{}}
	f := func(edgeID string, rev uint64) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if rev != 0 && rev == s.rev {
			s.offers[edgeID] = true
		}
	}
	e.spy.Store(&f)
	return s
}

func (s *offerSpy) watch(rev uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rev, s.offers = rev, map[string]bool{}
}

func (s *offerSpy) edges() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id := range s.offers {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

// wantOnlyCanary fails unless cand is served to edge-canary and to no
// other edge of ids (the Target hook's answers, and what the Hub serves
// each known edge), before any further run of the rollout loop.
func (e *rolloutEnv) wantOnlyCanary(t *testing.T, cand uint64, ids ...string) {
	t.Helper()
	for _, id := range ids {
		tg, _ := e.svc.RolloutTarget(id, cohortOf(id))
		if (tg == cand) != (id == "edge-canary") {
			t.Errorf("RolloutTarget(%s) = %d at the start of the canary stage of %d; want the candidate on edge-canary only", id, tg, cand)
		}
	}
	for _, es := range e.hub.Edges() {
		if (es.Target == cand) != (es.EdgeID == "edge-canary") {
			t.Errorf("the Hub serves %s revision %d at the start of the canary stage of %d; want the candidate on edge-canary only", es.EdgeID, es.Target, cand)
		}
	}
}

// The stage that starts when the report round after a restart ends is built
// from every edge live then, not from those of the loop's last run: with
// the state file (stable known, a revision committed before the restart),
// edge-2 reconnects first and the loop runs, then the canary and edge-1
// report, and the round ends (the publisher's timer, or the loop's run
// that ends the extra round after the first report). The canary stage
// targets edge-canary only. The stages then follow the plan from the
// canary, none skipped or repeated, and the state file records the new
// stable revision.
func TestRolloutRestartCanaryFromFreshView(t *testing.T) {
	for _, extraRound := range []bool{false, true} {
		name := "round timer"
		if extraRound {
			name = "extra round after the first report"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			file := filepath.Join(t.TempDir(), "rollout.json")
			st := store.NewMemory()
			t.Cleanup(func() { st.Close() })
			const round = time.Minute
			withFile := func(o *Options) { o.RolloutStateFile = file; o.RolloutSeedWait = round }
			ids := []string{"edge-canary", "edge-1", "edge-2"}

			a := newRolloutEnv(t, st, withFile)
			a.zone(t, "example.com")
			stable := a.publish(t)
			for _, id := range ids {
				a.report(t, id, cohortOf(id), stable.Rev)
			}
			a.tick()
			if f, _, err := readRolloutFile(file); err != nil || f.Stable != stable.Rev {
				t.Fatalf("state file before the restart: %+v, %v", f, err)
			}
			// Committed while (or just before) the control plane restarts.
			_, next, err := a.svc.CreateZone(ctx, "example.net", noAutoCert())
			if err != nil {
				t.Fatal(err)
			}
			cand := uint64(next)

			b := newRolloutEnv(t, st, withFile)
			spy := b.spyOffers()
			spy.watch(cand)
			b.start(t)
			if extraRound {
				b.endRound() // nobody is back yet: wait for the first report
			}
			b.report(t, "edge-2", "", stable.Rev)
			b.tick() // the loop sees edge-2 alone (with extraRound: the extra round starts)
			b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
			b.report(t, "edge-1", "", stable.Rev)
			if extraRound {
				b.clk.Advance(round)
				b.svc.seedRound(false) // what the loop's next run does first, before it observes
			} else {
				b.endRound()
			}
			s := b.wantPhase(t, rollout.PhaseRolling, cand)
			if s.Stable != stable.Rev || !s.StableKnown || s.Restored != RestoredFromFile || s.Stage != 0 || s.StageName != "canary" {
				t.Fatalf("after the round: %+v", s)
			}
			b.wantOnlyCanary(t, cand, ids...)
			if got := spy.edges(); !slices.Equal(got, []string{"edge-canary"}) {
				t.Errorf("edges offered %d: %v, want [edge-canary]", cand, got)
			}

			// The plan from the canary: no stage skipped or repeated.
			var stages []string
			for range 12 {
				s := b.state()
				if s.Phase != rollout.PhaseRolling {
					break
				}
				if len(stages) == 0 || stages[len(stages)-1] != s.StageName {
					stages = append(stages, s.StageName)
				}
				b.applyTargets(t)
				b.tick()
				b.clk.Advance(2 * time.Minute)
				b.tick()
			}
			if want := []string{"canary", "10%", "50%", "100%"}; !slices.Equal(stages, want) {
				t.Fatalf("stages after the restart %v, want %v", stages, want)
			}
			b.wantPhase(t, rollout.PhaseComplete, cand)
			if f, _, err := readRolloutFile(file); err != nil || f.Stable != cand {
				t.Fatalf("state file after the rollout: %+v, %v; want stable %d", f, err, cand)
			}
		})
	}
}

// A change published after the restarted rollout decided its stable
// revision (replay R8a's order: the stable revision was seeded from the
// first edges back; the canary reports after the loop's last run; the
// change follows at once) starts at the canary.
func TestRolloutPublishCanaryFromFreshView(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)

	b := newRolloutEnv(t, st)
	spy := b.spyOffers()
	b.report(t, "edge-1", "", stable.Rev)
	b.report(t, "edge-2", "", stable.Rev)
	b.start(t)
	b.endRound()
	if s := b.state(); s.Seeding || s.Stable != stable.Rev || !s.StableKnown || s.Restored != RestoredFromEdges {
		t.Fatalf("seeded state %+v", s)
	}
	b.tick()                                                     // the loop sees edge-1 and edge-2
	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev) // back after the loop's run
	b.zone(t, "example.net")
	spy.watch(uint64(b.store.Rev()))
	cand := b.publish(t)
	b.wantPhase(t, rollout.PhaseRolling, cand.Rev)
	b.wantOnlyCanary(t, cand.Rev, "edge-canary", "edge-1", "edge-2")
	if got := spy.edges(); !slices.Equal(got, []string{"edge-canary"}) {
		t.Errorf("edges offered %d: %v, want [edge-canary]", cand.Rev, got)
	}
}

// Approving a candidate held after a restart (the stable revision's config
// is unknown) starts its canary stage from every edge live then.
func TestRolloutApproveCanaryFromFreshView(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)
	a.zone(t, "example.net") // committed, never rolled out before the restart

	b := newRolloutEnv(t, st)
	spy := b.spyOffers()
	b.report(t, "edge-2", "", stable.Rev)
	b.start(t)
	b.endRound()
	latest := b.hub.Current().Rev
	if s := b.wantPhase(t, rollout.PhaseHeld, latest); s.Stable != stable.Rev || s.StableKnown {
		t.Fatalf("seeded state %+v, want the latest held over an unknown stable config", s)
	}
	b.tick() // the loop sees edge-2 alone
	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	b.report(t, "edge-1", "", stable.Rev)
	spy.watch(latest)
	if _, err := b.svc.ApproveRollout(ctx, latest); err != nil {
		t.Fatal(err)
	}
	b.wantPhase(t, rollout.PhaseRolling, latest)
	b.wantOnlyCanary(t, latest, "edge-canary", "edge-1", "edge-2")
	if got := spy.edges(); !slices.Equal(got, []string{"edge-canary"}) {
		t.Errorf("edges offered %d: %v, want [edge-canary]", latest, got)
	}
}

// Without a canary cohort the first stage goes to the first edge by
// rollout order, whichever edge reconnected first: for every arrival order
// (one edge reports, the loop runs, the others report, a change is
// published) the canary stage targets the same edge as when every edge
// reported before the loop's run.
func TestRolloutCanaryNotByArrivalOrder(t *testing.T) {
	ids := []string{"edge-a", "edge-b", "edge-c", "edge-d"}
	first := func(t *testing.T, early string) string {
		t.Helper()
		st := store.NewMemory()
		t.Cleanup(func() { st.Close() })
		a := newRolloutEnv(t, st)
		a.zone(t, "example.com")
		stable := a.publish(t)

		b := newRolloutEnv(t, st)
		b.report(t, early, "", stable.Rev)
		b.start(t)
		b.endRound()
		b.tick() // the loop sees the first edge back alone
		for _, id := range ids {
			if id != early {
				b.report(t, id, "", stable.Rev)
			}
		}
		b.zone(t, "example.net")
		cand := b.publish(t)
		b.wantPhase(t, rollout.PhaseRolling, cand.Rev)
		var on []string
		for _, es := range b.hub.Edges() {
			if es.Target == cand.Rev {
				on = append(on, es.EdgeID)
			}
		}
		if len(on) != 1 {
			t.Fatalf("canary stage targets %v, want one edge", on)
		}
		return on[0]
	}
	// Reference: every edge reported before the round ended and the loop
	// ran.
	ref := func() string {
		st := store.NewMemory()
		t.Cleanup(func() { st.Close() })
		a := newRolloutEnv(t, st)
		a.zone(t, "example.com")
		stable := a.publish(t)
		b := newRolloutEnv(t, st)
		for _, id := range ids {
			b.report(t, id, "", stable.Rev)
		}
		b.start(t)
		b.endRound()
		b.tick()
		b.zone(t, "example.net")
		cand := b.publish(t)
		for _, es := range b.hub.Edges() {
			if es.Target == cand.Rev {
				return es.EdgeID
			}
		}
		t.Fatal("reference: no edge targeted")
		return ""
	}()
	for _, early := range ids {
		t.Run(fmt.Sprintf("%s first", early), func(t *testing.T) {
			if got := first(t, early); got != ref {
				t.Errorf("with %s back first the canary stage targets %s; with every edge back it targets %s", early, got, ref)
			}
		})
	}
}

// The rollout loop reads the edges with the rollout lock held. Its run is
// stopped right after it read the Hub's edges (edge-1 and edge-2: a
// blocking Cohort hook, which the Hub calls after that read); meanwhile the
// canary reports and a change is published. Had the loop read the edges
// before taking the lock, the publish would start the canary stage from
// the fresher view (with the canary), and the loop's Observe of its older
// view would then rebuild the rolling candidate's canary stage without the
// canary: the first edge by rollout order would be offered the candidate
// (finding N1, after the fix of the stage's own view). With the read under
// the lock, the publish waits for the run and starts from every live edge.
func TestRolloutTickViewNotOlderThanStage(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)

	var armed atomic.Bool
	entered := make(chan struct{})
	release := make(chan struct{})
	b := newRolloutEnvHub(t, st, func(o *configsync.HubOptions) {
		o.Cohort = func(string) (string, bool) {
			if armed.CompareAndSwap(true, false) {
				close(entered)
				<-release
			}
			return "", false
		}
	})
	spy := b.spyOffers()
	b.report(t, "edge-1", "", stable.Rev)
	b.report(t, "edge-2", "", stable.Rev)
	b.start(t)
	b.endRound()
	if s := b.state(); s.Seeding || s.Stable != stable.Rev || !s.StableKnown {
		t.Fatalf("seeded state %+v", s)
	}
	b.tick()

	armed.Store(true)
	tickDone := make(chan struct{})
	go func() { defer close(tickDone); b.tick() }()
	<-entered // the run has read edge-1 and edge-2 and is stopped

	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	b.zone(t, "example.net")
	cand := uint64(b.store.Rev())
	spy.watch(cand)
	pubDone := make(chan struct{})
	go func() { defer close(pubDone); b.svc.publish(context.Background()) }()
	select {
	case <-pubDone: // the publish did not wait for the run: it proposed from its own view
	case <-time.After(500 * time.Millisecond): // it waits for the run's lock
	}
	close(release)
	<-tickDone
	<-pubDone
	b.wantPhase(t, rollout.PhaseRolling, cand)
	b.wantOnlyCanary(t, cand, "edge-canary", "edge-1", "edge-2")
	if got := spy.edges(); !slices.Equal(got, []string{"edge-canary"}) {
		t.Errorf("edges offered %d: %v, want [edge-canary]", cand, got)
	}

	// The loop's next run (a fresh view) keeps the stage on the canary.
	b.tick()
	b.wantOnlyCanary(t, cand, "edge-canary", "edge-1", "edge-2")
}
