package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// budgetPlans are short staged plans: canary then 100%, one second each.
var budgetPlans = map[rollout.Lane][]rollout.Stage{
	rollout.LaneNormal: {{Name: "canary", Bake: time.Second}, {Name: "100%", Percent: 100, Bake: time.Second}},
}

func withBudgetPlans(o *Options) { o.RolloutPlans = budgetPlans }

// budgetEdges are the status-only edges of the budget tests.
var budgetEdges = []struct{ id, cohort string }{{"edge-canary", rollout.CohortCanary}, {"edge-1", ""}, {"edge-2", ""}}

// reportAll makes every budget edge report rev.
func (e *rolloutEnv) reportAll(t *testing.T, rev uint64) {
	t.Helper()
	for _, ed := range budgetEdges {
		e.report(t, ed.id, ed.cohort, rev)
	}
}

// settle drives a rolling candidate to completion: every edge applies its
// target and the fake clock passes each stage's bake. It returns the phase
// it ended in (complete, or held/halted if it never rolled).
func (e *rolloutEnv) settle(t *testing.T) rollout.Phase {
	t.Helper()
	for range 2 * len(budgetPlans[rollout.LaneNormal]) * 2 {
		st := e.state()
		if st.Phase != rollout.PhaseRolling {
			return st.Phase
		}
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(time.Second)
		e.tick()
	}
	t.Fatalf("rollout did not complete: %+v", e.state())
	return ""
}

// deleteAndPublish deletes zone z, publishes and settles the rollout; it
// returns the resulting state.
func (e *rolloutEnv) deleteAndPublish(t *testing.T, z *model.Zone) RolloutState {
	t.Helper()
	if _, err := e.svc.DeleteZone(context.Background(), z.ID, 0); err != nil {
		t.Fatal(err)
	}
	e.publish(t)
	e.settle(t)
	return e.state()
}

// budgetSetup creates n zones, publishes them as the first (stable)
// revision with every budget edge on it, and returns the zones.
func budgetSetup(t *testing.T, e *rolloutEnv, n int) []*model.Zone {
	t.Helper()
	zs := e.zones(t, n)
	first := e.publish(t)
	e.reportAll(t, first.Rev)
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first.Rev)
	return zs
}

// heldBy returns the violations of st with rule on section.
func heldBy(st RolloutState, section, rule string) []rollout.Violation {
	var out []rollout.Violation
	for _, v := range st.Held {
		if v.Section == section && v.Rule == rule {
			out = append(out, v)
		}
	}
	return out
}

// pacedUntilHeld deletes zs one at a time, each rolled out before the
// next, and returns how many were deleted when a candidate was held (0:
// never) and the state then.
func pacedUntilHeld(t *testing.T, e *rolloutEnv, zs []*model.Zone, step time.Duration) (int, RolloutState) {
	t.Helper()
	for i, z := range zs {
		st := e.deleteAndPublish(t, z)
		if st.Phase == rollout.PhaseHeld {
			return i + 1, st
		}
		if st.Phase != rollout.PhaseComplete {
			t.Fatalf("deletion %d: %+v", i+1, st)
		}
		e.clk.Advance(step)
	}
	return 0, e.state()
}

// F3: zone deletions paced one completed rollout apart, each under the
// per-change shrink rule, are held once together they remove more than the
// budget; the status and the preview say why.
func TestBudgetHoldsPacedDeletions(t *testing.T) {
	e := newRolloutEnv(t, nil, withBudgetPlans)
	zs := budgetSetup(t, e, 20) // 21 zones with the platform's
	n, st := pacedUntilHeld(t, e, zs[:10], time.Minute)
	// 21 -> 16 is -23.8%: the fifth deletion is the first past 20%.
	if n != 5 {
		t.Fatalf("held after deletion %d (state %+v), want 5", n, st)
	}
	vs := heldBy(st, "zones", rollout.RuleBudgetShrink)
	if len(vs) != 1 || !strings.HasPrefix(vs[0].Message, "zones: 21 -> 16 within 1h (-23%, change budget 20%") {
		t.Fatalf("held for %+v, want a zones budget_shrink", st.Held)
	}
	if len(heldBy(st, "zones", rollout.RuleShrink)) != 0 {
		t.Fatalf("the per-change rule held it too: %+v", st.Held)
	}
	if b := st.Budget; b == nil || b.Window != "1h0m0s" || b.Peak["zones"] != 21 || len(b.Revisions) != 5 {
		t.Fatalf("budget status %+v", st.Budget)
	}
	// The preview of the held state reports the same violation.
	p, err := e.svc.PreviewRollout(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(p.Violations, func(v rollout.Violation) bool {
		return v.Section == "zones" && v.Rule == rollout.RuleBudgetShrink
	}) || p.Budget == nil || p.Budget.Peak["zones"] != 21 {
		t.Fatalf("preview violations %+v, budget %+v", p.Violations, p.Budget)
	}
	raw, _ := json.Marshal(p)
	for _, field := range []string{`"rule":"budget_shrink"`, `"budget":{"window":"1h0m0s","revisions":[`, `"peak":{`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("preview JSON lacks %s: %s", field, raw)
		}
	}
}

// Approving the held candidate accepts the cumulative change: once it is
// stable the budget counts from it, so the next deletion rolls out.
func TestBudgetApprovalResetsBaseline(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil, withBudgetPlans)
	zs := budgetSetup(t, e, 20)
	n, st := pacedUntilHeld(t, e, zs[:10], time.Minute)
	if n != 5 {
		t.Fatalf("held after %d", n)
	}
	if _, err := e.svc.ApproveRollout(ctx, st.Candidate); err != nil {
		t.Fatal(err)
	}
	if ph := e.settle(t); ph != rollout.PhaseComplete {
		t.Fatalf("approved candidate: %s", ph)
	}
	if b := e.state().Budget; !slices.Equal(b.Revisions, []uint64{st.Candidate}) || b.Peak["zones"] != 16 {
		t.Fatalf("budget after the approved revision: %+v, want only %d", b, st.Candidate)
	}
	// Three more paced deletions (16 -> 13, -18.75%) are within the budget
	// counted from the approved revision; the fourth (-25%) is held again.
	n, st = pacedUntilHeld(t, e, zs[5:10], time.Minute)
	if n != 4 || len(heldBy(st, "zones", rollout.RuleBudgetShrink)) != 1 {
		t.Fatalf("after the approval: held after %d deletions for %+v, want 4 (budget_shrink)", n, st.Held)
	}
}

// The window slides with the (injected) clock: deletions stop counting once
// the revision before them was superseded more than an hour ago.
func TestBudgetWindowSlides(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pause time.Duration // after the first three deletions
		held  int           // deletions done when held
	}{
		{"within the window", 0, 5}, // 21 -> 16
		{"a minute short of the hour", 56 * time.Minute, 5},
		{"after the window", time.Hour, 7}, // 18 is the peak once 21..19 slid out: 18 -> 14
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newRolloutEnv(t, nil, withBudgetPlans)
			zs := budgetSetup(t, e, 20)
			if n, st := pacedUntilHeld(t, e, zs[:3], 0); n != 0 {
				t.Fatalf("held early: %+v", st)
			}
			e.clk.Advance(tc.pause)
			n, st := pacedUntilHeld(t, e, zs[3:10], 0)
			if n+3 != tc.held || len(heldBy(st, "zones", rollout.RuleBudgetShrink)) != 1 {
				t.Fatalf("held after deletion %d for %+v, want %d (budget_shrink)", n+3, st.Held, tc.held)
			}
		})
	}
}

// A restart with the state file keeps the budget: the deletion that would
// cross it after the restart is still held. Without a state file the
// restart starts the budget from the stable revision it learns from the
// edges (the documented limit: the budget is as durable as the file).
func TestBudgetSurvivesRestart(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(nil)
	for _, withFile := range []bool{true, false} {
		t.Run(fmt.Sprintf("state file %t", withFile), func(t *testing.T) {
			ctx := context.Background()
			st := store.NewMemory()
			t.Cleanup(func() { st.Close() })
			file := filepath.Join(t.TempDir(), "rollout.json")
			opts := func(o *Options) {
				withBudgetPlans(o)
				o.SigningKeys = []ed25519.PrivateKey{priv}
				if withFile {
					o.RolloutStateFile = file
				}
			}
			a := newRolloutEnv(t, st, opts)
			zs := budgetSetup(t, a, 20)
			if n, s := pacedUntilHeld(t, a, zs[:4], time.Minute); n != 0 { // 21 -> 17
				t.Fatalf("held early: %+v", s)
			}
			stable := a.state().Stable
			if withFile {
				raw, err := os.ReadFile(file)
				if err != nil || !strings.Contains(string(raw), `"budget":{"epoch":`) {
					t.Fatalf("state file without the budget: %v", err)
				}
			}

			b := newRolloutEnv(t, st, opts)
			b.clk.Advance(a.clk.Now().Sub(b.clk.Now()) + time.Minute) // the same wall clock, a minute later
			b.reportAll(t, stable)
			b.start(t)
			b.endRound()
			if s := b.state(); s.Stable != stable || s.Phase != rollout.PhaseComplete {
				t.Fatalf("after the restart: %+v", s)
			}
			if _, err := b.svc.DeleteZone(ctx, zs[4].ID, 0); err != nil {
				t.Fatal(err)
			}
			b.publish(t)
			s := b.state()
			if withFile {
				if s.Phase != rollout.PhaseHeld || len(heldBy(s, "zones", rollout.RuleBudgetShrink)) != 1 {
					t.Fatalf("21 -> 16 across a restart: %s, held for %+v; want a budget_shrink hold", s.Phase, s.Held)
				}
				if s.Budget.Peak["zones"] != 21 || len(s.Budget.Revisions) != 5 {
					t.Fatalf("restored budget %+v", s.Budget)
				}
				return
			}
			if s.Phase != rollout.PhaseRolling || !slices.Equal(s.Budget.Revisions, []uint64{stable}) {
				t.Fatalf("without a state file: %s, budget %+v; want rolling, counted from %d", s.Phase, s.Budget, stable)
			}
		})
	}
}

// A state file whose budget fails its checks still restores the stable
// revision; the budget starts from it (the reason is logged).
func TestBudgetUnusableInStateFile(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	file := filepath.Join(t.TempDir(), "rollout.json")
	opts := func(o *Options) { withBudgetPlans(o); o.RolloutStateFile = file }
	a := newRolloutEnv(t, st, opts)
	zs := budgetSetup(t, a, 20)
	pacedUntilHeld(t, a, zs[:2], time.Minute)
	stable := a.state().Stable

	f, _, err := readRolloutFile(file)
	if err != nil || f.Budget == nil || len(f.Budget.Entries) != 3 {
		t.Fatalf("saved budget %+v: %v", f, err)
	}
	f.Budget.Entries[1].Items["zones"] = -5
	if err := writeRolloutFile(file, f); err != nil {
		t.Fatal(err)
	}
	b := newRolloutEnv(t, st, opts)
	b.reportAll(t, stable)
	b.start(t)
	b.endRound()
	s := b.state()
	if s.Restored != RestoredFromFile || s.Stable != stable {
		t.Fatalf("state %+v", s)
	}
	if !slices.Equal(s.Budget.Revisions, []uint64{stable}) {
		t.Fatalf("budget %+v, want it to start from %d", s.Budget, stable)
	}
}

// The budget applies in the immediate lane too, as the guard does.
func TestBudgetImmediateLane(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) { o.RolloutLane = rollout.LaneImmediate })
	zs := budgetSetup(t, e, 20)
	n, st := pacedUntilHeld(t, e, zs[:10], time.Minute)
	if n != 5 || st.Lane != rollout.LaneImmediate || len(heldBy(st, "zones", rollout.RuleBudgetShrink)) != 1 {
		t.Fatalf("held after %d in lane %s for %+v", n, st.Lane, st.Held)
	}
}

// A negative BudgetWindow disables the budget: paced deletions are judged
// one by one, and the status shows no budget.
func TestBudgetDisabled(t *testing.T) {
	e := newRolloutEnv(t, nil, withBudgetPlans, func(o *Options) { o.RolloutLimits = rollout.Limits{BudgetWindow: -1} })
	zs := budgetSetup(t, e, 20)
	if n, st := pacedUntilHeld(t, e, zs[:10], time.Minute); n != 0 || st.Budget != nil {
		t.Fatalf("held after %d (%+v), budget %+v; want never, none", n, st.Held, st.Budget)
	}
}

// Review finding guard-budget-hold-expires: a hold by the change budget is
// sticky. Once the window has slid past the deletions that crossed the
// budget, the next unrelated write (which still carries the held deletion:
// configs are full state) is held too; only an approval ends the hold.
func TestBudgetHoldOutlastsWindow(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil, withBudgetPlans)
	zs := budgetSetup(t, e, 20)
	n, st := pacedUntilHeld(t, e, zs[:10], time.Minute)
	if n != 5 {
		t.Fatalf("held after deletion %d (%+v), want 5", n, st.Held)
	}
	if st.Budget == nil || st.Budget.Held.IsZero() {
		t.Fatalf("the hold is not recorded in the budget: %+v", st.Budget)
	}
	e.clk.Advance(61 * time.Minute) // past the window of every deletion
	e.tick()
	if s := e.state(); s.Phase != rollout.PhaseHeld || s.Candidate != st.Candidate {
		t.Fatalf("after the window: %s candidate %d, want still held %d", s.Phase, s.Candidate, st.Candidate)
	}
	// An unrelated write: a record in a zone that stays.
	e.record(t, zs[10].ID, "www."+zs[10].Name, model.TypeA, "192.0.2.10", false)
	next := e.publish(t)
	s := e.state()
	vs := heldBy(s, "zones", rollout.RuleBudgetShrink)
	if s.Phase != rollout.PhaseHeld || s.Candidate != next.Rev || len(vs) != 1 {
		t.Fatalf("unrelated write %d an hour after the hold: %s candidate %d, held for %+v; want held (zones budget_shrink)",
			next.Rev, s.Phase, s.Candidate, s.Held)
	}
	if !strings.HasPrefix(vs[0].Message, "zones: 21 -> 16 within 1h before the hold at ") {
		t.Errorf("message %q", vs[0].Message)
	}
	if s.Budget.Peak["zones"] != 21 || !s.Budget.Held.Equal(st.Budget.Held) {
		t.Errorf("budget %+v, want the window of the hold (peak 21, held at %s)", s.Budget, st.Budget.Held)
	}
	if p, err := e.svc.PreviewRollout(ctx); err != nil || len(heldBy(RolloutState{State: rollout.State{Held: p.Violations}}, "zones", rollout.RuleBudgetShrink)) != 1 {
		t.Fatalf("preview %+v: %v", p, err)
	}
	// The approval ends the hold: once the approved revision is stable the
	// budget counts from it, and the window slides again.
	if _, err := e.svc.ApproveRollout(ctx, next.Rev); err != nil {
		t.Fatal(err)
	}
	if ph := e.settle(t); ph != rollout.PhaseComplete {
		t.Fatalf("approved candidate: %s", ph)
	}
	if b := e.state().Budget; !b.Held.IsZero() || !slices.Equal(b.Revisions, []uint64{next.Rev}) {
		t.Fatalf("budget after the approval %+v, want no hold, counted from %d", b, next.Rev)
	}
}

// The hold is saved with the budget: a restart two hours later still holds
// the latest revision, which carries the held deletion.
func TestBudgetHoldSurvivesRestart(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	file := filepath.Join(t.TempDir(), "rollout.json")
	opts := func(o *Options) { withBudgetPlans(o); o.RolloutStateFile = file }
	a := newRolloutEnv(t, st, opts)
	zs := budgetSetup(t, a, 20)
	n, held := pacedUntilHeld(t, a, zs[:10], time.Minute)
	if n != 5 {
		t.Fatalf("held after deletion %d", n)
	}
	f, _, err := readRolloutFile(file)
	if err != nil || f.Budget == nil || !f.Budget.Held.Equal(held.Budget.Held) {
		t.Fatalf("saved budget %+v (%v), want the hold at %s", f, err, held.Budget.Held)
	}

	b := newRolloutEnv(t, st, opts)
	b.clk.Advance(a.clk.Now().Sub(b.clk.Now()) + 2*time.Hour)
	b.reportAll(t, held.Stable)
	b.start(t)
	b.endRound()
	s := b.state()
	if s.Phase != rollout.PhaseHeld || s.Candidate != held.Candidate || len(heldBy(s, "zones", rollout.RuleBudgetShrink)) != 1 {
		t.Fatalf("two hours after the hold, across a restart: %s candidate %d, held for %+v; want %d held (zones budget_shrink)",
			s.Phase, s.Candidate, s.Held, held.Candidate)
	}
}

// Review finding guard-budget-count-only-evasion: deletions interleaved
// with additions of other zones are counted by name, so the additions do
// not make room for more deletions within the window.
func TestBudgetCountsInterleavedAdditions(t *testing.T) {
	e := newRolloutEnv(t, nil, withBudgetPlans)
	zs := budgetSetup(t, e, 20) // 21 zones with the platform's
	// Four deletions, 21 -> 17, within the budget.
	if n, st := pacedUntilHeld(t, e, zs[:4], time.Minute); n != 0 {
		t.Fatalf("held early: %+v", st.Held)
	}
	for i := range 4 { // four new zones, one rollout each: 17 -> 21
		e.zone(t, fmt.Sprintf("filler%d.test", i))
		e.publish(t)
		if ph := e.settle(t); ph != rollout.PhaseComplete {
			t.Fatalf("filler %d: %s %+v", i, ph, e.state().Held)
		}
		e.clk.Advance(time.Minute)
	}
	if b := e.state().Budget; b.Peak["zones"] != 21 || b.Removed["zones"] != 4 {
		t.Fatalf("budget %+v, want peak 21 and 4 zones removed", b)
	}
	n, st := pacedUntilHeld(t, e, zs[4:8], time.Minute)
	vs := heldBy(st, "zones", rollout.RuleBudgetShrink)
	if n != 1 || len(vs) != 1 {
		t.Fatalf("held after %d more deletions for %+v; want the first (the fifth zone removed within the hour)", n, st.Held)
	}
	if want := "zones: 5 removed within 1h, 23% of the 21 it had at most (change budget 20%; additions leave 20;"; !strings.HasPrefix(vs[0].Message, want) {
		t.Errorf("message %q, want prefix %q", vs[0].Message, want)
	}
}

// Review finding guard-budget-churn-synth-records: creating a few empty
// zones and deleting them again within the hour is not held through the
// records section (each empty zone only has the apex SOA and NS the
// compiler synthesises), while the zones section is below MinItems.
func TestBudgetEmptyZoneChurnNotHeld(t *testing.T) {
	e := newRolloutEnv(t, nil, withBudgetPlans)
	site := e.zone(t, "site.test")
	for i := range 20 {
		e.record(t, site.ID, fmt.Sprintf("h%d.site.test", i), model.TypeA, fmt.Sprintf("192.0.2.%d", i+1), false)
	}
	first := e.publish(t)
	e.reportAll(t, first.Rev)
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first.Rev)
	var tmp []*model.Zone
	for i := range 3 {
		tmp = append(tmp, e.zone(t, fmt.Sprintf("tmp%d.test", i)))
		e.publish(t)
		if ph := e.settle(t); ph != rollout.PhaseComplete {
			t.Fatalf("empty zone %d: %s %+v", i, ph, e.state().Held)
		}
		e.clk.Advance(time.Minute)
	}
	if n, st := pacedUntilHeld(t, e, tmp, time.Minute); n != 0 {
		t.Fatalf("deleting the empty zones was held at deletion %d for %+v", n, st.Held)
	}
	// The site's own records are still counted.
	if p := e.state().Budget.Peak["records"]; p < 20 {
		t.Fatalf("records peak %d, want the site's 20 records counted", p)
	}
}
