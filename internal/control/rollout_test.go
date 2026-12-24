package control

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// rolloutEnv is a control plane whose Hub serves per-edge targets
// (HubOptions.Target wired to RolloutTarget, as fleet.go documents), on a
// fake clock. Tests drive the publisher (publish) and the rollout loop
// (tick) by hand unless they call run.
type rolloutEnv struct {
	*testEnv
	clk *fakeClock
	// spy, if set, sees every answer of the Hub's Target hook.
	spy *atomic.Pointer[func(edgeID string, rev uint64)]
}

func newRolloutEnv(t *testing.T, st *store.Memory, mod ...func(*Options)) *rolloutEnv {
	t.Helper()
	return newRolloutEnvHub(t, st, nil, mod...)
}

// newRolloutEnvHub is newRolloutEnv with hubMod applied to the Hub's
// options (e.g. the production LiveWindow instead of the tests' 24h).
func newRolloutEnvHub(t *testing.T, st *store.Memory, hubMod func(*configsync.HubOptions), mod ...func(*Options)) *rolloutEnv {
	t.Helper()
	if st == nil {
		st = store.NewMemory()
		t.Cleanup(func() { st.Close() })
	}
	clk := newFakeClock()
	var (
		svc *Service
		spy atomic.Pointer[func(string, uint64)]
	)
	ho := configsync.HubOptions{
		Logger: quietLogger(), Now: clk.Now, LiveWindow: 24 * time.Hour,
		Target: func(edgeID, cohort string) (uint64, bool) {
			rev, ok := svc.RolloutTarget(edgeID, cohort)
			if f := spy.Load(); f != nil {
				(*f)(edgeID, rev)
			}
			return rev, ok
		},
	}
	if hubMod != nil {
		hubMod(&ho)
	}
	hub := configsync.NewHub(ho)
	o := Options{
		Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now,
		RolloutTick:     time.Hour, // tests tick by hand
		RolloutSeedWait: 20 * time.Millisecond,
		RolloutGate:     rollout.GateOptions{ApplyTimeout: time.Hour},
	}
	for _, m := range mod {
		m(&o)
	}
	var err error
	svc, err = New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// As after a first Run: the platform secret exists, so publishes and
	// previews do not add a revision of their own.
	if _, err := svc.platformSecret(context.Background()); err != nil {
		t.Fatal(err)
	}
	return &rolloutEnv{testEnv: &testEnv{svc: svc, store: st, hub: hub}, clk: clk, spy: &spy}
}

// start does by hand what Run does first: the publisher's start (whose
// report round rolloutSeed ends, standing in for its timer) and its first
// publish.
func (e *rolloutEnv) start(t *testing.T) {
	t.Helper()
	if tm := e.svc.rolloutStart(); tm != nil {
		tm.Stop()
	}
	e.svc.startPublishing(context.Background())
}

// endRound ends the first report round after a start, as the publisher's
// timer does.
func (e *rolloutEnv) endRound() { e.svc.rolloutSeed() }

func (e *rolloutEnv) publish(t *testing.T) *edgeconfig.Config {
	t.Helper()
	e.svc.publish(context.Background())
	st, _ := e.svc.ConfigStatus(context.Background())
	if st.LastError != "" {
		t.Fatalf("publish: %s", st.LastError)
	}
	return e.hub.Current()
}

func (e *rolloutEnv) tick() { e.svc.rolloutTick() }

func (e *rolloutEnv) state() RolloutState { return e.svc.rolloutState() }

func (e *rolloutEnv) wantPhase(t *testing.T, phase rollout.Phase, candidate uint64) RolloutState {
	t.Helper()
	st := e.state()
	if st.Phase != phase || st.Candidate != candidate {
		t.Fatalf("rollout = %s candidate %d (stable %d, stage %d, halt %q, held %v), want %s candidate %d",
			st.Phase, st.Candidate, st.Stable, st.Stage, st.Halt, st.Held, phase, candidate)
	}
	return st
}

// report records a status for edgeID, an edge of this build, applying rev of
// the store's epoch.
func (e *rolloutEnv) report(t *testing.T, edgeID, cohort string, rev uint64) {
	t.Helper()
	st := configsync.Status{EdgeID: edgeID, Cohort: cohort, MaxSchema: edgeconfig.SchemaVersion}
	if rev != 0 {
		st.Applied = configsync.Version{Epoch: e.store.Epoch(), Rev: rev}
	}
	if err := e.hub.Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

// applyTargets makes every edge the Hub knows report that it applied the
// revision it is served (status-only edges).
func (e *rolloutEnv) applyTargets(t *testing.T) {
	t.Helper()
	for _, es := range e.hub.Edges() {
		if es.Target != 0 {
			e.report(t, es.EdgeID, es.Cohort, es.Target)
		}
	}
}

// targets returns how many known edges are served each revision.
func (e *rolloutEnv) targets() map[uint64]int {
	out := make(map[uint64]int)
	for _, es := range e.hub.Edges() {
		out[es.Target]++
	}
	return out
}

// waitNext long-polls src in the background until the test ends; the
// channel receives what it is served (nil when the test ended first).
func waitNext(t *testing.T, src configsync.Source, have configsync.Version) <-chan *edgeconfig.Config {
	ctx, cancel := context.WithCancel(context.Background())
	out := make(chan *edgeconfig.Config, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, _ := src.Next(ctx, have)
		out <- c
	}()
	t.Cleanup(func() { cancel(); <-done })
	return out
}

// zones creates n zones named z<i>.test and returns them.
func (e *rolloutEnv) zones(t *testing.T, n int) []*model.Zone {
	t.Helper()
	out := make([]*model.Zone, n)
	for i := range out {
		out[i] = e.zone(t, fmt.Sprintf("z%d.test", i))
	}
	return out
}

func TestRolloutFirstRevisionCompletesAtOnce(t *testing.T) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	cfg := e.publish(t)
	st := e.wantPhase(t, rollout.PhaseComplete, cfg.Rev)
	if st.Stable != cfg.Rev || !st.StableKnown || st.Lane != rollout.LaneNormal || !st.Enforced {
		t.Fatalf("state = %+v", st)
	}
	// Every edge, known or new, is served it.
	e.report(t, "edge-1", "", 0)
	if got, _ := e.svc.RolloutTarget("edge-1", ""); got != cfg.Rev {
		t.Fatalf("target = %d, want %d", got, cfg.Rev)
	}
	if got, _ := e.svc.RolloutTarget("never-seen", ""); got != cfg.Rev {
		t.Fatalf("target of a new edge = %d, want %d", got, cfg.Rev)
	}
	var nilSvc *Service
	if rev, ok := nilSvc.RolloutTarget("edge-1", ""); rev != 0 || !ok {
		t.Fatalf("nil Service target = %d, %v; want hold", rev, ok)
	}
}

// The second revision walks canary -> 10% -> 50% -> 100% as healthy edges
// apply it and each stage bakes.
func TestRolloutWalksStages(t *testing.T) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	for i := range 10 {
		e.report(t, fmt.Sprintf("edge-%02d", i), "", first.Rev)
	}
	e.tick()

	e.zone(t, "example.net")
	next := e.publish(t)
	bake := rollout.DefaultPlan(rollout.LaneNormal)[0].Bake
	for i, want := range []struct {
		stage string
		on    int // edges served the candidate
	}{{"canary", 1}, {"10%", 2}, {"50%", 6}, {"100%", 11}} {
		st := e.wantPhase(t, rollout.PhaseRolling, next.Rev)
		if st.Stage != i || st.StageName != want.stage {
			t.Fatalf("stage %d %q, want %d %q", st.Stage, st.StageName, i, want.stage)
		}
		if got := e.targets(); got[next.Rev] != want.on || got[first.Rev] != 11-want.on {
			t.Fatalf("stage %s: targets %v, want %d on the candidate", want.stage, got, want.on)
		}
		if i == 0 {
			if got, _ := e.svc.RolloutTarget("edge-canary", ""); got != next.Rev {
				t.Fatal("the canary cohort is not first")
			}
		}
		e.applyTargets(t)
		e.tick() // starts the bake
		if e.state().Stage != i {
			t.Fatal("stage passed before its bake")
		}
		e.clk.Advance(bake)
		e.tick()
	}
	st := e.wantPhase(t, rollout.PhaseComplete, next.Rev)
	if st.Stable != next.Rev || e.targets()[next.Rev] != 11 {
		t.Fatalf("after the rollout: %+v, targets %v", st, e.targets())
	}
}

// A change that deletes most zones is held: no edge is served it until it
// is approved, and then it starts at the canary.
func TestRolloutHeldUntilApproved(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	zs := e.zones(t, 12)
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()

	// An in-process edge on the stable revision waits for a target.
	src := e.hub.SourceFor("edge-1")
	got := waitNext(t, src, configsync.Of(first))

	for _, z := range zs[:10] {
		if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	shrunk := e.publish(t)
	st := e.wantPhase(t, rollout.PhaseHeld, shrunk.Rev)
	if len(st.Held) == 0 || st.Held[0].Section != "zones" || st.Held[0].Rule != rollout.RuleShrink {
		t.Fatalf("held for %+v, want a zones shrink", st.Held)
	}
	e.tick()
	if tg := e.targets(); tg[first.Rev] != 2 {
		t.Fatalf("held candidate served: targets %v", tg)
	}
	select {
	case c := <-got:
		t.Fatalf("an edge was served revision %v of a held candidate", c.Rev)
	case <-time.After(50 * time.Millisecond):
	}

	if _, err := e.svc.ApproveRollout(ctx, shrunk.Rev+1); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("approve of another revision = %v, want ErrRolloutConflict", err)
	}
	if _, err := e.svc.ApproveRollout(ctx, shrunk.Rev); err != nil {
		t.Fatal(err)
	}
	e.wantPhase(t, rollout.PhaseRolling, shrunk.Rev)
	if tg, _ := e.svc.RolloutTarget("edge-canary", ""); tg != shrunk.Rev {
		t.Fatal("the approved candidate does not start at the canary")
	}
	if tg, _ := e.svc.RolloutTarget("edge-1", ""); tg != first.Rev {
		t.Fatal("the approved candidate reached a non-canary edge first")
	}
	if _, err := e.svc.ApproveRollout(ctx, shrunk.Rev); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("approve while rolling = %v, want ErrRolloutConflict", err)
	}
	// Held violations are kept as the record of what was approved.
	if st := e.state(); len(st.Held) == 0 {
		t.Fatal("held violations dropped after approval")
	}
	// edge-1 is still waiting: it was never handed the candidate.
	select {
	case c := <-got:
		t.Fatalf("edge-1 was served revision %v", c.Rev)
	case <-time.After(50 * time.Millisecond):
	}
}

// Abort sends every edge back to the stable revision at once, including
// edges that already run the candidate (an older target).
func TestRolloutAbortRevertsToStable(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)
	for i := range 4 {
		e.report(t, fmt.Sprintf("edge-%d", i), "", first.Rev)
	}
	e.tick()
	e.zone(t, "example.net")
	next := e.publish(t)
	for range 2 { // through the canary stage into 10%
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(time.Hour)
		e.tick()
	}
	if tg := e.targets(); tg[next.Rev] < 1 {
		t.Fatalf("targets %v, want some on the candidate", tg)
	}
	e.applyTargets(t)
	// An edge already on the candidate waits; the abort hands it the stable one.
	var onCand string
	for _, es := range e.hub.Edges() {
		if es.Applied.Rev == next.Rev {
			onCand = es.EdgeID
		}
	}
	// Wait until its long-poll has evaluated its target (the candidate, which
	// it has) and so waits on the wake-up it captured before: the abort must
	// wake it (Hub.Retarget).
	waiting := make(chan struct{})
	var once sync.Once
	spy := func(id string, rev uint64) {
		if id == onCand && rev == next.Rev {
			once.Do(func() { close(waiting) })
		}
	}
	e.spy.Store(&spy)
	ch := waitNext(t, e.hub.SourceFor(onCand), configsync.Of(next))
	<-waiting
	e.spy.Store(nil)
	if _, err := e.svc.AbortRollout(ctx, next.Rev+7); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("abort of another revision = %v", err)
	}
	st, err := e.svc.AbortRollout(ctx, next.Rev)
	if err != nil {
		t.Fatal(err)
	}
	if st.Phase != rollout.PhaseHalted || st.Halt != "aborted" || st.Stable != first.Rev {
		t.Fatalf("after abort: %+v", st)
	}
	if tg := e.targets(); tg[first.Rev] != 4 {
		t.Fatalf("after abort targets %v, want all on %d", tg, first.Rev)
	}
	select {
	case c := <-ch:
		if c == nil || c.Rev != first.Rev {
			t.Fatalf("edge on the candidate got %v, want the stable revision %d", c, first.Rev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("abort did not wake the edge's long-poll")
	}
	for _, phase := range []string{"halted", "complete"} {
		if phase == "complete" {
			// The halt is sticky: the next write still carries the
			// aborted change, so it is held until approved.
			e.zone(t, "example.org")
			c := e.publish(t)
			e.wantPhase(t, rollout.PhaseHeld, c.Rev)
			if _, err := e.svc.ApproveRollout(ctx, c.Rev); err != nil {
				t.Fatal(err)
			}
			e.applyTargets(t)
			for range 6 {
				e.applyTargets(t)
				e.tick()
				e.clk.Advance(time.Hour)
				e.tick()
			}
			e.wantPhase(t, rollout.PhaseComplete, c.Rev)
		}
		if _, err := e.svc.AbortRollout(ctx, 0); !errors.Is(err, ErrRolloutConflict) {
			t.Fatalf("abort while %s = %v, want ErrRolloutConflict", phase, err)
		}
	}
}

// An edge whose watchdog reverts the candidate halts the rollout: every
// edge targets the stable revision.
func TestRolloutGateFailureHalts(t *testing.T) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()
	e.zone(t, "example.net")
	next := e.publish(t)
	e.wantPhase(t, rollout.PhaseRolling, next.Rev)

	cand := configsync.Version{Epoch: e.store.Epoch(), Rev: next.Rev}
	stable := configsync.Version{Epoch: e.store.Epoch(), Rev: first.Rev}
	if err := e.hub.Report(context.Background(), configsync.Status{
		EdgeID: "edge-canary", Cohort: rollout.CohortCanary, Applied: stable,
		Reverted: &configsync.Revert{From: cand, To: stable, Reason: "watchdog: 5xx spike", At: e.clk.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	e.tick()
	st := e.wantPhase(t, rollout.PhaseHalted, next.Rev)
	if !strings.Contains(st.Halt, "reverted by edge-canary") {
		t.Fatalf("halt reason %q", st.Halt)
	}
	if tg := e.targets(); tg[first.Rev] != 2 {
		t.Fatalf("targets after the halt: %v", tg)
	}
	// A write that changes nothing compiled does not roll the halted content out again.
	if _, _, err := e.svc.CreatePool(context.Background(), &model.Pool{Name: "unused", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	later := e.publish(t)
	st = e.wantPhase(t, rollout.PhaseHalted, next.Rev)
	if st.Deferred != later.Rev {
		t.Fatalf("deferred = %d, want %d", st.Deferred, later.Rev)
	}
	if tg := e.targets(); tg[first.Rev] != 2 {
		t.Fatalf("targets after the no-op write: %v", tg)
	}
}

// A change of cache purges only rolls out in the emergency lane; content
// identical to the stable revision's completes in one immediate stage.
func TestRolloutLanes(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	z := e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()

	if _, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: []string{"product"}}); err != nil {
		t.Fatal(err)
	}
	purged := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, purged.Rev); st.Lane != rollout.LaneEmergency || st.StageName != "canary" {
		t.Fatalf("purge-only change: lane %s stage %q, want emergency canary", st.Lane, st.StageName)
	}
	// A record is not a purge: the normal lane. It waits for the purge in
	// flight (release train) and then rolls out on its own.
	e.record(t, z.ID, "www", model.TypeA, "192.0.2.7", false)
	rec := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, purged.Rev); st.Deferred != rec.Rev {
		t.Fatalf("record change while the purge rolls: deferred %d, want %d", st.Deferred, rec.Rev)
	}
	for range 4 {
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(time.Hour)
		e.tick()
	}
	if st := e.wantPhase(t, rollout.PhaseRolling, rec.Rev); st.Lane != rollout.LaneNormal || st.Stable != purged.Rev {
		t.Fatalf("record change after the purge: lane %s stable %d, want normal after %d", st.Lane, st.Stable, purged.Rev)
	}
	e2 := newRolloutEnv(t, nil)
	e2.zone(t, "example.com")
	base := e2.publish(t)
	e2.report(t, "edge-1", "", base.Rev)
	e2.tick()
	if _, _, err := e2.svc.CreatePool(ctx, &model.Pool{Name: "unused", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	same := e2.publish(t)
	if same.Digest != base.Digest {
		t.Fatal("test setup: the pool changed the compiled content")
	}
	st := e2.wantPhase(t, rollout.PhaseRolling, same.Rev)
	if st.Lane != rollout.LaneImmediate {
		t.Fatalf("content identical to stable: lane %s, want immediate", st.Lane)
	}
	if tg, _ := e2.svc.RolloutTarget("edge-1", ""); tg != same.Rev {
		t.Fatalf("immediate stage target %d, want %d", tg, same.Rev)
	}
	e2.applyTargets(t)
	e2.tick()
	e2.wantPhase(t, rollout.PhaseComplete, same.Rev)
}

// A write that changes nothing compiled while a candidate rolls does not
// restart the rollout; it follows once the candidate completes.
func TestRolloutDefersSameContent(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()
	e.zone(t, "example.net")
	next := e.publish(t)
	e.applyTargets(t)
	e.tick()
	e.clk.Advance(time.Hour)
	e.tick() // canary passed
	if e.state().Stage != 1 {
		t.Fatalf("stage %d, want 1", e.state().Stage)
	}
	if _, _, err := e.svc.CreatePool(ctx, &model.Pool{Name: "unused", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	noop := e.publish(t)
	st := e.wantPhase(t, rollout.PhaseRolling, next.Rev)
	if st.Stage != 1 || st.Deferred != noop.Rev {
		t.Fatalf("after a no-op write: stage %d deferred %d, want stage 1 deferred %d", st.Stage, st.Deferred, noop.Rev)
	}
	for range 4 {
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(time.Hour)
		e.tick()
	}
	// next completed; the deferred revision followed in one immediate stage.
	st = e.state()
	if st.Stable < next.Rev || st.Candidate != noop.Rev || st.Lane != rollout.LaneImmediate {
		t.Fatalf("after completion: %+v", st)
	}
	e.applyTargets(t)
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, noop.Rev)
}

// End to end: three in-process edges (Hub.SourceFor) apply what they are
// served; a new revision reaches the canary first, then the others.
func TestRolloutEndToEndCanaryFirst(t *testing.T) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	var (
		mu    sync.Mutex
		order []string // "<edge>@<rev>" in the order edges applied revisions
	)
	edges := map[string]string{"edge-a": rollout.CohortCanary, "edge-b": "", "edge-c": ""}
	for id, cohort := range edges {
		src := e.hub.SourceFor(id)
		if err := src.Report(ctx, configsync.Status{Cohort: cohort}); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var have configsync.Version
			for {
				cfg, err := configsync.RoundTrip(src).Next(ctx, have)
				if err != nil {
					return
				}
				have = configsync.Of(cfg)
				mu.Lock()
				order = append(order, fmt.Sprintf("%s@%d", id, cfg.Rev))
				mu.Unlock()
				_ = src.Report(ctx, configsync.Status{Applied: have, Cohort: cohort})
			}
		}()
	}
	applied := func(rev uint64) int {
		n := 0
		for _, es := range e.hub.Edges() {
			if es.Applied.Rev == rev {
				n++
			}
		}
		return n
	}
	waitFor(t, 5*time.Second, "edges on the first revision", func() bool { return applied(first.Rev) == 3 })
	e.tick()

	e.zone(t, "example.net")
	next := e.publish(t)
	waitFor(t, 5*time.Second, "canary on the candidate", func() bool { return applied(next.Rev) == 1 })
	time.Sleep(20 * time.Millisecond)
	if applied(next.Rev) != 1 {
		t.Fatal("the candidate reached more than the canary before the canary stage passed")
	}
	for i := 0; applied(next.Rev) < 3; i++ {
		if i == 50 {
			t.Fatalf("the rollout did not finish: %+v", e.state())
		}
		e.tick()
		e.clk.Advance(time.Hour)
		e.tick()
		time.Sleep(10 * time.Millisecond)
		if e.state().Phase == rollout.PhaseHalted {
			t.Fatalf("halted: %s", e.state().Halt)
		}
	}
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, next.Rev)
	mu.Lock()
	defer mu.Unlock()
	firstOn := slices.IndexFunc(order, func(s string) bool { return strings.HasSuffix(s, fmt.Sprintf("@%d", next.Rev)) })
	if firstOn < 0 || order[firstOn] != fmt.Sprintf("edge-a@%d", next.Rev) {
		t.Fatalf("apply order %v: the canary edge-a was not first on %d", order, next.Rev)
	}
}

// Signing: every published config carries one signature per key and
// verifies with either key (rotation); without keys configs are unsigned.
func TestRolloutSigning(t *testing.T) {
	pubA, privA, _ := ed25519.GenerateKey(nil)
	pubB, privB, _ := ed25519.GenerateKey(nil)
	e := newRolloutEnv(t, nil, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{privA, privB} })
	e.zone(t, "example.com")
	cfg := e.publish(t)
	if len(cfg.Signatures) != 2 {
		t.Fatalf("%d signatures, want 2", len(cfg.Signatures))
	}
	for name, keys := range map[string]edgeconfig.Keys{
		"old": edgeconfig.NewKeys(pubA), "new": edgeconfig.NewKeys(pubB), "both": edgeconfig.NewKeys(pubA, pubB),
	} {
		if err := edgeconfig.Verify(cfg, keys); err != nil {
			t.Errorf("verify with the %s key: %v", name, err)
		}
	}
	if ids := e.state().SigningKeys; !slices.Equal(ids, []string{edgeconfig.KeyID(pubA), edgeconfig.KeyID(pubB)}) {
		t.Fatalf("signing key IDs %v", ids)
	}

	dev := newRolloutEnv(t, nil, func(o *Options) { o.DevMode = true })
	dev.zone(t, "example.com")
	unsigned := dev.publish(t)
	if len(unsigned.Signatures) != 0 {
		t.Fatal("dev config signed without keys")
	}
	if err := edgeconfig.Verify(unsigned, edgeconfig.NewKeys(pubA)); !errors.Is(err, edgeconfig.ErrUnsigned) {
		t.Fatalf("verify unsigned = %v", err)
	}
	if st := dev.state(); st.DefaultLane != rollout.LaneImmediate || len(st.SigningKeys) != 0 {
		t.Fatalf("dev state %+v", st)
	}
}

// Bad signing keys are refused, and the error never shows key material.
func TestRolloutSigningKeyValidation(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	broken := slices.Clone(priv)
	broken[40] ^= 0xff // public half no longer matches the seed
	many := make([]ed25519.PrivateKey, edgeconfig.MaxSignatures+1)
	for i := range many {
		_, many[i], _ = ed25519.GenerateKey(nil)
	}
	for name, keys := range map[string][]ed25519.PrivateKey{
		"short":     {priv[:10]},
		"malformed": {broken},
		"repeated":  {priv, slices.Clone(priv)},
		"too many":  many,
	} {
		_, err := New(Options{Store: store.NewMemory(), Hub: configsync.NewHub(configsync.HubOptions{}), SigningKeys: keys})
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, k := range keys {
			for _, enc := range []string{hex.EncodeToString(k), base64.StdEncoding.EncodeToString(k), string(k)} {
				if len(k) > 0 && strings.Contains(err.Error(), enc) {
					t.Errorf("%s: error %q shows key material", name, err)
				}
			}
		}
	}
	for _, o := range []Options{
		{RolloutLane: "fast"},
		{RolloutPlans: map[rollout.Lane][]rollout.Stage{"fast": nil}},
		{RolloutTick: -time.Second},
		{RolloutSeedWait: time.Hour},
		{RolloutStateFile: "/does/not/exist/state.json"},
	} {
		o.Store, o.Hub = store.NewMemory(), configsync.NewHub(configsync.HubOptions{})
		if _, err := New(o); err == nil {
			t.Errorf("options %+v accepted", o)
		}
	}
}

// Restart with the state file: the stable revision and its config come
// back before any new revision, which then starts at the canary.
func TestRolloutRestartFromStateFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	file := filepath.Join(dir, "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	withFile := func(o *Options) { o.RolloutStateFile = file; o.SigningKeys = []ed25519.PrivateKey{priv} }

	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	stable := a.publish(t)
	a.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	a.report(t, "edge-1", "", stable.Rev)
	a.report(t, "edge-2", "", stable.Rev)
	a.tick()
	fi, err := os.Stat(file)
	if err != nil {
		t.Fatalf("state file not written: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v, want 0600", fi.Mode().Perm())
	}
	raw, _ := os.ReadFile(file)
	if strings.Contains(string(raw), hex.EncodeToString(priv.Seed())) || strings.Contains(string(raw), base64.StdEncoding.EncodeToString(priv)) {
		t.Fatal("the state file contains the signing key")
	}

	// N+1 is committed while (or just before) the control plane restarts:
	// the restarted publisher's first revision. It must not count as a
	// first revision that completes at once.
	_, rev, err := a.svc.CreateZone(ctx, "example.net", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}

	// Restart: a new Hub and Service over the same store and state file.
	b := newRolloutEnv(t, st, withFile)
	for _, id := range []string{"edge-canary", "edge-1", "edge-2"} {
		cohort := ""
		if id == "edge-canary" {
			cohort = rollout.CohortCanary
		}
		b.report(t, id, cohort, stable.Rev)
	}
	b.run(t)
	waitFor(t, 5*time.Second, "proposal", func() bool { return b.state().Candidate == uint64(rev) })
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, uint64(rev))
	if tg := b.targets(); tg[uint64(rev)] != 1 || tg[stable.Rev] != 2 {
		t.Fatalf("after restart, the new revision's targets %v: want only the canary", tg)
	}
	if tg, _ := b.svc.RolloutTarget("edge-canary", ""); tg != uint64(rev) {
		t.Fatal("the canary is not first after the restart")
	}
	if s := b.state(); s.Restored != RestoredFromFile || s.Stable != stable.Rev || !s.StableKnown || s.Seeding {
		t.Fatalf("after restart: %+v", s)
	}
	if c := b.hub.Retained(configsync.Of(stable)); c == nil || c.Digest != stable.Digest || len(c.Signatures) != 1 {
		t.Fatalf("restored stable config %+v not published and re-signed", c)
	}
}

// Restart without a state file: when every live edge runs the same
// revision at the end of the report round, it is the stable revision; a
// revision committed during the round starts at the canary (it is compared
// with the seeded stable config, not held as if that were unknown).
func TestRolloutRestartSeedsFromEdges(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)

	b := newRolloutEnv(t, st)
	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	b.report(t, "edge-1", "", stable.Rev)
	b.report(t, "edge-2", "", stable.Rev)
	b.start(t)
	if s := b.state(); !s.Seeding || s.Phase != rollout.PhaseIdle || s.Latest != stable.Rev {
		t.Fatalf("before the round ends: %+v", s)
	}
	if rev, ok := b.svc.RolloutTarget("edge-1", ""); rev != 0 || !ok {
		t.Fatal("an edge was given a target while seeding")
	}
	_, rev, err := b.svc.CreateZone(ctx, "example.net", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	b.publish(t)
	b.endRound()
	s := b.wantPhase(t, rollout.PhaseRolling, uint64(rev))
	if s.Stable != stable.Rev || !s.StableKnown || s.Restored != RestoredFromEdges || s.Seeding {
		t.Fatalf("seeded state %+v", s)
	}
	b.tick()
	if tg := b.targets(); tg[uint64(rev)] != 1 || tg[stable.Rev] != 2 {
		t.Fatalf("targets %v, want only the canary on %d", tg, rev)
	}
}

// Restart without a state file while no edge has reported yet: the
// control plane keeps holding past the report round instead of treating
// the latest revision as a first one, and once the first edge reports it
// waits one more round for the others before it decides.
func TestRolloutRestartWaitsForFirstReport(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)
	_, next, err := a.svc.CreateZone(context.Background(), "example.net", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}

	const round = time.Minute
	b := newRolloutEnv(t, st, func(o *Options) { o.RolloutSeedWait = round })
	b.start(t)
	b.endRound()
	b.tick()
	if s := b.state(); !s.Seeding || s.Phase != rollout.PhaseIdle {
		t.Fatalf("with no edge reporting: %+v", s)
	}
	if rev, ok := b.svc.RolloutTarget("edge-1", ""); rev != 0 || !ok {
		t.Fatalf("target %d while seeding; want hold", rev)
	}
	// The edges reconnect and report what they run, the first one alone.
	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	b.tick() // starts one more round
	b.report(t, "edge-1", "", stable.Rev)
	b.report(t, "edge-2", "", stable.Rev)
	b.clk.Advance(round - time.Second)
	b.tick()
	if s := b.state(); !s.Seeding {
		t.Fatalf("decided before the extra round ended: %+v", s)
	}
	b.clk.Advance(time.Second)
	b.tick() // seeds
	// next was committed before the restart, so this control plane never
	// had the stable revision's config: next is held, nothing is served.
	s := b.wantPhase(t, rollout.PhaseHeld, uint64(next))
	if s.Stable != stable.Rev || s.StableKnown || s.Restored != RestoredFromEdges {
		t.Fatalf("seeded state %+v", s)
	}
	if tg := b.targets(); tg[0] != 3 {
		t.Fatalf("targets %v: want every edge held", tg)
	}
	if _, err := b.svc.ApproveRollout(context.Background(), uint64(next)); err != nil {
		t.Fatal(err)
	}
	b.tick()
	if tg := b.targets(); tg[uint64(next)] != 1 || tg[0] != 2 {
		t.Fatalf("targets %v: want only the canary on %d", tg, next)
	}
}

// Restart without a state file after the store moved past what the edges
// run: the stable revision's config is unknown, so the latest revision is
// held for approval and no edge is served anything until then; approved,
// it starts at the canary while the others keep what they run.
func TestRolloutRestartUnknownStableHolds(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)
	a.zone(t, "example.net") // committed, never rolled out before the "crash"

	b := newRolloutEnv(t, st, func(o *Options) { o.RolloutSeedWait = 50 * time.Millisecond })
	b.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	b.report(t, "edge-1", "", stable.Rev)
	b.run(t)
	waitFor(t, 5*time.Second, "seed", func() bool { return b.state().Restored == RestoredFromEdges })
	latest := b.hub.Current()
	s := b.wantPhase(t, rollout.PhaseHeld, latest.Rev)
	if s.Stable != stable.Rev || s.StableKnown || len(s.Held) != 1 || s.Held[0].Rule != rollout.RuleInternal {
		t.Fatalf("state %+v", s)
	}
	b.tick()
	if tg := b.targets(); tg[0] != 2 {
		t.Fatalf("targets %v: every edge must be held", tg)
	}
	if _, err := b.svc.ApproveRollout(ctx, latest.Rev); err != nil {
		t.Fatal(err)
	}
	if tg, _ := b.svc.RolloutTarget("edge-canary", ""); tg != latest.Rev {
		t.Fatalf("canary target %d", tg)
	}
	if tg, ok := b.svc.RolloutTarget("edge-1", ""); tg != 0 || !ok {
		t.Fatalf("non-canary target %d: must keep what it runs", tg)
	}
}

// A candidate halted before a restart stays halted after it.
func TestRolloutRestartKeepsHalt(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	stable := a.publish(t)
	a.report(t, "edge-1", "", stable.Rev)
	a.tick()
	a.zone(t, "example.net")
	bad := a.publish(t)
	if _, err := a.svc.AbortRollout(ctx, bad.Rev); err != nil {
		t.Fatal(err)
	}

	b := newRolloutEnv(t, st, withFile)
	b.report(t, "edge-1", "", stable.Rev)
	b.run(t)
	waitFor(t, 5*time.Second, "restore", func() bool { return b.state().Candidate == bad.Rev })
	s := b.wantPhase(t, rollout.PhaseHalted, bad.Rev)
	if s.Stable != stable.Rev || len(s.Held) == 0 || !strings.Contains(s.Held[0].Message, "aborted") {
		t.Fatalf("state %+v", s)
	}
	b.tick()
	if tg, _ := b.svc.RolloutTarget("edge-1", ""); tg != stable.Rev {
		t.Fatalf("target %d, want the stable %d", tg, stable.Rev)
	}
	// Other content still carries the halted change: held, not rolled out.
	_, rev, err := b.svc.CreateZone(ctx, "example.org", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "proposal", func() bool { return b.state().Candidate == uint64(rev) })
	s = b.wantPhase(t, rollout.PhaseHeld, uint64(rev))
	if len(s.Held) == 0 || !strings.Contains(s.Held[0].Message, fmt.Sprintf("candidate %d was halted", bad.Rev)) {
		t.Fatalf("held for %+v, want the halt notice", s.Held)
	}
	if tg, _ := b.svc.RolloutTarget("edge-1", ""); tg != stable.Rev {
		t.Fatalf("target %d after a write, want the stable %d", tg, stable.Rev)
	}
}

// A new store epoch (store reset): the edges' revisions of the old epoch
// are ignored and the first revision of the new one completes at once.
func TestRolloutEpochChangeCompletesAtOnce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	old := newRolloutEnv(t, nil, func(o *Options) { o.RolloutStateFile = file })
	old.zone(t, "example.com")
	oldCfg := old.publish(t)
	old.report(t, "edge-1", "", oldCfg.Rev)
	old.tick()

	e := newRolloutEnv(t, nil, func(o *Options) { o.RolloutStateFile = file })
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-1", Applied: configsync.Of(oldCfg)}); err != nil {
		t.Fatal(err)
	}
	e.run(t)
	waitFor(t, 5*time.Second, "first revision", func() bool { return e.state().Phase == rollout.PhaseComplete })
	s := e.state()
	if s.Epoch != e.store.Epoch() || s.Restored != "" || s.Stable == 0 {
		t.Fatalf("state %+v", s)
	}
	// The state file now records the new epoch's stable revision.
	waitFor(t, 5*time.Second, "state file", func() bool {
		f, _, err := readRolloutFile(file)
		return err == nil && f.Epoch == e.store.Epoch() && f.Stable == s.Stable
	})
	if tg, _ := e.svc.RolloutTarget("edge-1", ""); tg != s.Stable || tg == 0 {
		t.Fatalf("target %d, want the new epoch's %d", tg, s.Stable)
	}
}

// The preview compiles without publishing and reports what the guard and
// the lane would say.
func TestRolloutPreview(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	zs := e.zones(t, 12)
	first := e.publish(t)
	p, err := e.svc.PreviewRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if p.Rev != first.Rev || p.Stable != first.Rev || p.Changed || len(p.Violations) != 0 || p.StatsNext["zones"].Items < 12 {
		t.Fatalf("preview of the stable state: %+v", p)
	}
	nz := p.StatsNext["zones"].Items // the 12 zones and the platform's
	for _, z := range zs[:10] {
		if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	p, err = e.svc.PreviewRollout(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Changed || p.StatsStable["zones"].Items != nz || p.StatsNext["zones"].Items != nz-10 || len(p.Violations) == 0 || p.Lane != rollout.LaneNormal {
		t.Fatalf("preview of a shrink: %+v", p)
	}
	if e.hub.Current().Rev != first.Rev || e.state().Candidate != first.Rev {
		t.Fatal("the preview published or proposed")
	}
	if _, _, err := e.svc.PurgeCache(ctx, zs[11].ID, PurgeRequest{PurgeEverything: true}); err != nil {
		t.Fatal(err)
	}
	e.publish(t) // held (the shrink)
	if _, err := e.svc.ApproveRollout(ctx, e.state().Candidate); err != nil {
		t.Fatal(err)
	}
}
