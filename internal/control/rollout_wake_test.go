package control

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// runEdges runs in-process edges (Hub.SourceFor) that apply whatever they
// are served and report it, until the test ends.
func runEdges(t *testing.T, e *rolloutEnv, ids ...string) {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); wg.Wait() })
	for _, id := range ids {
		src := e.hub.SourceFor(id)
		if err := src.Report(ctx, configsync.Status{}); err != nil {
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
				_ = src.Report(ctx, configsync.Status{Applied: have})
			}
		}()
	}
}

// startLoop runs the rollout loop (as Run does) until the test ends.
func startLoop(t *testing.T, e *rolloutEnv) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.svc.runRollout(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func (e *rolloutEnv) onRev(rev uint64) int {
	n := 0
	for _, es := range e.hub.EdgesWithoutSummary() {
		if es.Applied.Rev == rev {
			n++
		}
	}
	return n
}

// TestRolloutImmediateLaneDoesNotWaitForTick: with the immediate lane and a
// RolloutTick far longer than the test, revisions published back to back
// still reach every edge and complete promptly. The second one is deferred
// behind the first by the release train; the loop runs as soon as the
// edges report the first (it follows the Hub's changes while an immediate
// candidate rolls), completes it and proposes the second.
func TestRolloutImmediateLaneDoesNotWaitForTick(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.RolloutLane = rollout.LaneImmediate
		o.RolloutTick = time.Hour
	})
	e.zone(t, "example.com")
	first := e.publish(t)
	runEdges(t, e, "edge-a", "edge-b")
	waitFor(t, 5*time.Second, "edges on the first revision", func() bool { return e.onRev(first.Rev) == 2 })
	startLoop(t, e)

	e.zone(t, "example.net")
	second := e.publish(t)
	e.zone(t, "example.org")
	third := e.publish(t)
	if third.Rev <= second.Rev {
		t.Fatalf("revisions %d then %d", second.Rev, third.Rev)
	}
	waitFor(t, 5*time.Second, "both edges on the last revision and the rollout complete", func() bool {
		st := e.state()
		return e.onRev(third.Rev) == 2 && st.Phase == rollout.PhaseComplete && st.Stable == third.Rev
	})
}

// TestRolloutLoopWakeIsBounded: wake-ups never make the loop spin. An edge
// that never applies the immediate candidate but reports in a tight loop
// runs the loop at most once per rolloutWakeGap; with nothing rolling in
// the immediate lane, reports do not run it at all.
func TestRolloutLoopWakeIsBounded(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.RolloutLane = rollout.LaneImmediate
		o.RolloutTick = time.Hour
	})
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-stuck", "", first.Rev)
	startLoop(t, e)
	e.zone(t, "example.net")
	e.publish(t) // rolling: edge-stuck never applies it

	flood := func(d time.Duration) uint64 {
		before := e.svc.rollout.runs.Load()
		for end := time.Now().Add(d); time.Now().Before(end); {
			e.report(t, "edge-stuck", "", first.Rev)
			time.Sleep(100 * time.Microsecond)
		}
		return e.svc.rollout.runs.Load() - before
	}
	const window = 500 * time.Millisecond
	if runs, most := flood(window), uint64(window/rolloutWakeGap)+2; runs == 0 || runs > most {
		t.Errorf("%d loop runs during %s of reports while an immediate candidate rolls, want 1..%d", runs, window, most)
	}
	if st := e.state(); st.Phase != rollout.PhaseRolling {
		t.Fatalf("state %+v, want rolling", st)
	}

	// Nothing rolling in the immediate lane: reports do not wake the loop.
	if _, err := e.svc.AbortRollout(context.Background(), e.state().Candidate); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * rolloutWakeGap) // the run that followed the abort, if any
	if runs := flood(window); runs > 1 {
		t.Errorf("%d loop runs during %s of reports with nothing rolling, want at most 1", runs, window)
	}
}

// waitRun waits until the rollout loop has run since runs was read.
func (e *rolloutEnv) waitRun(t *testing.T, runs uint64) {
	t.Helper()
	waitFor(t, 5*time.Second, "a run of the rollout loop", func() bool { return e.svc.rollout.runs.Load() > runs })
	time.Sleep(2 * rolloutWakeGap) // and that it is back waiting
}

// TestRolloutImmediateLaneApproveDoesNotWaitForTick: an immediate-lane
// candidate held by the guard (the loop's last run saw it held, so it was
// not following the Hub) is approved; with a RolloutTick far longer than
// the test it still completes as soon as the edges apply it: the approval
// wakes the loop.
func TestRolloutImmediateLaneApproveDoesNotWaitForTick(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.RolloutLane = rollout.LaneImmediate
		o.RolloutTick = time.Hour
	})
	zs := e.zones(t, 12)
	first := e.publish(t)
	runEdges(t, e, "edge-a", "edge-b")
	waitFor(t, 5*time.Second, "edges on the first revision", func() bool { return e.onRev(first.Rev) == 2 })
	startLoop(t, e)

	for _, z := range zs[:10] {
		if _, err := e.svc.DeleteZone(context.Background(), z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	runs := e.svc.rollout.runs.Load()
	held := e.publish(t) // the zones section shrinks: held for approval
	e.wantPhase(t, rollout.PhaseHeld, held.Rev)
	e.waitRun(t, runs) // the run the publish asked for saw it held

	if _, err := e.svc.ApproveRollout(context.Background(), held.Rev); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the approved candidate on both edges and complete", func() bool {
		st := e.state()
		return e.onRev(held.Rev) == 2 && st.Phase == rollout.PhaseComplete && st.Stable == held.Rev
	})
}

// TestRolloutAbortProposesDeferredPromptly: a revision deferred behind an
// immediate-lane candidate that never completes is proposed as soon as the
// candidate is aborted (held, as the halt is sticky), not a RolloutTick
// later: the abort wakes the loop.
func TestRolloutAbortProposesDeferredPromptly(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.RolloutLane = rollout.LaneImmediate
		o.RolloutTick = time.Hour
	})
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-stuck", "", first.Rev)
	startLoop(t, e)
	e.zone(t, "example.net")
	cand := e.publish(t) // rolling: edge-stuck never applies it
	e.wantPhase(t, rollout.PhaseRolling, cand.Rev)
	e.zone(t, "example.org")
	runs := e.svc.rollout.runs.Load()
	deferred := e.publish(t) // waits for the candidate in flight (release train)
	e.wantPhase(t, rollout.PhaseRolling, cand.Rev)
	e.waitRun(t, runs)

	if _, err := e.svc.AbortRollout(context.Background(), cand.Rev); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "the deferred revision proposed (held after the halt)", func() bool {
		st := e.state()
		return st.Candidate == deferred.Rev && st.Phase == rollout.PhaseHeld
	})
}
