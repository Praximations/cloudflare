package control

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// Regression tests for the safety properties of the rollout wiring: a
// candidate that kills edges halts, a restart never bypasses staging or an
// approval, writes do not starve a rollout, and halts are sticky.

// productionGate uses the production Hub LiveWindow (90s) and gate
// (ApplyTimeout 2m) instead of the long test defaults that hide the race
// between the two.
func newProductionLivenessEnv(t *testing.T) *rolloutEnv {
	t.Helper()
	return newRolloutEnvHub(t, nil,
		func(h *configsync.HubOptions) { h.LiveWindow = 0 },
		func(o *Options) { o.RolloutGate = rollout.GateOptions{} })
}

// reportEvery makes every edge that is not dead report that it applied its
// target, then ticks and advances the clock by step, n times. kill, if set,
// is asked about each edge served the candidate; it reports whether the
// edge dies (stops reporting for good).
func (e *rolloutEnv) reportEvery(t *testing.T, n int, step time.Duration, dead map[string]bool, kill func(es configsync.EdgeState) bool) {
	t.Helper()
	for range n {
		for _, es := range e.hub.Edges() {
			switch {
			case dead[es.EdgeID]:
			case kill != nil && kill(es):
				dead[es.EdgeID] = true
			case es.Target != 0:
				e.report(t, es.EdgeID, es.Cohort, es.Target)
			}
		}
		e.tick()
		e.clk.Advance(step)
	}
}

// A candidate that kills every edge it reaches (the edge fetches it and
// stops reporting: a crash loop on load) halts at the first edge with the
// production defaults. Before the fix the silent canary left the live set
// (90s) before its apply timeout (2m), the next edge by rollout order became
// the canary, and the candidate walked through the fleet edge by edge
// without ever halting.
func TestRolloutSilentTargetedEdgeHalts(t *testing.T) {
	e := newProductionLivenessEnv(t)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	for i := range 20 {
		e.report(t, fmt.Sprintf("edge-%02d", i), "", first.Rev)
	}
	e.tick()
	e.zone(t, "example.net")
	next := e.publish(t)
	e.wantPhase(t, rollout.PhaseRolling, next.Rev)

	dead := make(map[string]bool)
	e.reportEvery(t, 180, 10*time.Second, dead, func(es configsync.EdgeState) bool { return es.Target == next.Rev }) // 30 minutes
	st := e.state()
	if st.Phase != rollout.PhaseHalted || len(dead) != 1 || !dead["edge-canary"] {
		t.Fatalf("after 30m: phase %s halt %q stage %d; edges killed by the candidate: %d %v; want halted after the canary",
			st.Phase, st.Halt, st.Stage, len(dead), dead)
	}
	if !strings.Contains(st.Halt, "apply timeout edge-canary") {
		t.Fatalf("halt reason %q", st.Halt)
	}
	for _, es := range e.hub.Edges() {
		if es.Live && es.Target != first.Rev {
			t.Fatalf("%s targets %d after the halt, want the stable %d", es.EdgeID, es.Target, first.Rev)
		}
	}
}

// An edge that reports the candidate and then goes silent (a crash after
// load) does not count as running it: its stage does not pass on its last
// report, and the apply timeout halts the rollout before any other edge is
// targeted.
func TestRolloutSilentAfterApplyHalts(t *testing.T) {
	e := newProductionLivenessEnv(t)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	for i := range 10 {
		e.report(t, fmt.Sprintf("edge-%02d", i), "", first.Rev)
	}
	e.tick()
	e.zone(t, "example.net")
	next := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, next.Rev) // its last report
	dead := map[string]bool{"edge-canary": true}
	most := 0
	for range 30 { // 5 minutes
		e.reportEvery(t, 1, 10*time.Second, dead, nil)
		most = max(most, e.targets()[next.Rev])
	}
	st := e.state()
	if st.Phase != rollout.PhaseHalted || !strings.Contains(st.Halt, "apply timeout edge-canary") {
		t.Fatalf("phase %s halt %q stage %d, want halted on the silent canary", st.Phase, st.Halt, st.Stage)
	}
	if most > 1 {
		t.Fatalf("%d edges were targeted with the candidate, want only the canary", most)
	}
}

// An edge that went silent before the candidate targeted it is not a
// member of any stage and does not count toward the gate: the rollout
// completes with the live edges (only live edges are observed).
func TestRolloutIgnoresEdgesSilentBeforeTargeted(t *testing.T) {
	e := newRolloutEnvHub(t, nil,
		func(h *configsync.HubOptions) { h.LiveWindow = time.Minute },
		func(o *Options) { o.RolloutGate = rollout.GateOptions{ApplyTimeout: 30 * time.Minute} })
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	for i := range 4 {
		e.report(t, fmt.Sprintf("edge-%d", i), "", first.Rev)
	}
	e.tick()
	dead := map[string]bool{"edge-3": true} // stops reporting now
	e.reportEvery(t, 4, 30*time.Second, dead, nil)
	if es := e.hub.Edges(); es[slices.IndexFunc(es, func(s configsync.EdgeState) bool { return s.EdgeID == "edge-3" })].Live {
		t.Fatal("test setup: edge-3 is still live")
	}
	e.zone(t, "example.net")
	next := e.publish(t)
	for range 40 { // 20 minutes
		e.reportEvery(t, 1, 30*time.Second, dead, nil)
		if tg, _ := e.svc.RolloutTarget("edge-3", ""); tg == next.Rev && e.state().Phase == rollout.PhaseRolling {
			t.Fatal("the silent edge-3 was made a member of a stage")
		}
	}
	e.wantPhase(t, rollout.PhaseComplete, next.Rev)
}

// Restart without a state file while a held change (a shrink) is the
// latest revision: a new edge with no config is the only one to report in
// the round. It is no evidence of what the fleet runs, so every edge is
// held; once the established edges report, the stable revision is theirs
// and the shrink stays held. Before the fix the shrink completed at once
// and every edge was sent it, unapproved and unstaged.
func TestRolloutRestartFreshEdgeHolds(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	zs := a.zones(t, 12)
	stable := a.publish(t)
	ids := []string{"edge-canary", "edge-1", "edge-2"}
	for _, id := range ids {
		a.report(t, id, cohortOf(id), stable.Rev)
	}
	a.tick()
	for _, z := range zs[:10] {
		if _, err := a.svc.DeleteZone(ctx, z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	shrunk := a.publish(t)
	a.wantPhase(t, rollout.PhaseHeld, shrunk.Rev)

	b := newRolloutEnv(t, st)
	b.report(t, "edge-new", "", 0) // runs nothing yet
	b.start(t)
	b.endRound()
	s := b.state()
	if s.Phase != rollout.PhaseIdle || !s.Seeding || !strings.Contains(s.SeedHold, "no live edge runs a revision of this store epoch") {
		t.Fatalf("after a round with only a fresh edge: %+v", s)
	}
	for _, id := range append(ids, "edge-new") {
		if rev, ok := b.svc.RolloutTarget(id, ""); rev != 0 || !ok {
			t.Fatalf("%s targets %d during the seed hold, want hold", id, rev)
		}
	}
	// The established edges report: the stable revision is theirs.
	for _, id := range ids {
		b.report(t, id, cohortOf(id), stable.Rev)
	}
	b.tick()
	s = b.wantPhase(t, rollout.PhaseHeld, shrunk.Rev)
	if s.Stable != stable.Rev || s.SeedHold != "" || s.Seeding || s.Restored != RestoredFromEdges {
		t.Fatalf("after the established edges reported: %+v", s)
	}
	b.tick()
	for _, es := range b.hub.Edges() {
		if es.Target == shrunk.Rev {
			t.Fatalf("%s is served the held, never approved shrink %d", es.EdgeID, shrunk.Rev)
		}
	}
}

func cohortOf(id string) string {
	if id == "edge-canary" {
		return rollout.CohortCanary
	}
	return ""
}

// With no evidence of what the fleet runs (only edges without a config,
// or edges on revisions beyond the store's), every edge stays held until
// an operator approves the latest revision, which then completes at once.
func TestRolloutSeedHoldApproval(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	e.report(t, "edge-a", rollout.CohortCanary, 0)
	e.report(t, "edge-b", "", 0)
	e.start(t)
	e.endRound()
	s := e.state()
	latest := e.hub.Current().Rev
	if s.SeedHold == "" || s.Latest != latest || s.Phase != rollout.PhaseIdle {
		t.Fatalf("state %+v", s)
	}
	e.tick()
	if tg := e.targets(); tg[0] != 2 {
		t.Fatalf("targets %v during the seed hold, want every edge held", tg)
	}
	for _, rev := range []uint64{latest - 1, latest + 1} {
		if _, err := e.svc.ApproveRollout(ctx, rev); !errors.Is(err, ErrRolloutConflict) {
			t.Fatalf("approve %d during the seed hold of %d = %v, want a conflict", rev, latest, err)
		}
	}
	if _, err := e.svc.AbortRollout(ctx, 0); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("abort during the seed hold = %v", err)
	}
	s, err := e.svc.ApproveRollout(ctx, latest)
	if err != nil {
		t.Fatal(err)
	}
	if s.Phase != rollout.PhaseComplete || s.Stable != latest || s.Restored != RestoredApproved || s.Seeding || s.SeedHold != "" {
		t.Fatalf("after the approval: %+v", s)
	}
	e.tick()
	if tg := e.targets(); tg[latest] != 2 {
		t.Fatalf("targets %v after the approval, want every edge on %d", tg, latest)
	}

	// An edge on a revision beyond the store's (a store restored from a
	// backup): the store skips it, and what follows is held, since nothing
	// tells what that edge runs.
	f := newRolloutEnv(t, nil)
	f.zone(t, "example.com")
	top := uint64(f.store.Rev())
	f.report(t, "edge-a", "", top)
	f.report(t, "edge-b", "", top+5)
	f.start(t)
	f.endRound()
	if got := uint64(f.store.Rev()); got != top+6 || f.state().SeedHold != "" {
		t.Fatalf("with an edge ahead of the store it is at %d, want %d; %+v", got, top+6, f.state())
	}
	next := f.publish(t)
	f.wantPhase(t, rollout.PhaseHeld, next.Rev)
	f.tick()
	if tg := f.targets(); tg[next.Rev] != 0 {
		t.Fatalf("targets %v before an approval", tg)
	}
}

// Restart without a state file while a candidate was at the canary: the
// round ends before any edge is back, the canary (on the candidate) reports
// first, and the others report during the extra round. The first reporter
// alone does not decide: the stable revision is the one the others run,
// and the candidate does not reach them unstaged. Before the fix the
// canary's revision completed at once for every edge.
func TestRolloutRestartFirstReporterDoesNotDecide(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st)
	a.zone(t, "example.com")
	stable := a.publish(t)
	others := []string{"edge-0", "edge-1", "edge-2", "edge-3"}
	a.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	for _, id := range others {
		a.report(t, id, "", stable.Rev)
	}
	a.tick()
	a.zone(t, "example.net")
	cand := a.publish(t)
	a.wantPhase(t, rollout.PhaseRolling, cand.Rev)

	b := newRolloutEnv(t, st)
	b.start(t)
	b.endRound() // no edge is back yet
	b.report(t, "edge-canary", rollout.CohortCanary, cand.Rev)
	b.tick() // the first report starts one more round
	for _, id := range others {
		b.report(t, id, "", stable.Rev)
	}
	b.clk.Advance(time.Minute)
	b.tick()
	s := b.wantPhase(t, rollout.PhaseHeld, cand.Rev)
	if s.Stable != stable.Rev || s.StableKnown {
		t.Fatalf("seeded state %+v, want stable %d (unknown config) and the candidate held", s, stable.Rev)
	}
	b.tick()
	for _, id := range others {
		if tg, _ := b.svc.RolloutTarget(id, ""); tg == cand.Rev {
			t.Fatalf("%s (on the stable revision) is sent the candidate %d right after the restart", id, cand.Rev)
		}
	}
}

// Restart without a state file while edges run different revisions: the
// newest may be a candidate in flight (the canary ahead, or the 50% stage)
// or completed with stragglers behind; the reports cannot tell. The stable
// revision is the one the others run, its config unknown, and the latest
// revision is held: approved, it starts at the canary and edges keep what
// they run until their stage. Never complete.
func TestRolloutRestartMixedRevisionsHold(t *testing.T) {
	for _, c := range []struct {
		name         string
		onCandidate  int // non-canary edges on the candidate; the canary is too
		onStableEdge int // edges on the stable revision
	}{
		{"canary ahead", 0, 2},
		{"50% stage", 5, 5},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			st := store.NewMemory()
			t.Cleanup(func() { st.Close() })
			a := newRolloutEnv(t, st)
			a.zone(t, "example.com")
			stable := a.publish(t)
			a.zone(t, "example.net")
			cand := a.publish(t)

			b := newRolloutEnv(t, st)
			b.report(t, "edge-canary", rollout.CohortCanary, cand.Rev)
			var onStable []string
			for i := range c.onCandidate + c.onStableEdge {
				id := fmt.Sprintf("edge-%02d", i)
				rev := cand.Rev
				if i >= c.onCandidate {
					rev = stable.Rev
					onStable = append(onStable, id)
				}
				b.report(t, id, "", rev)
			}
			b.start(t)
			b.endRound()
			s := b.wantPhase(t, rollout.PhaseHeld, cand.Rev)
			if s.Stable != stable.Rev || s.StableKnown || s.Restored != RestoredFromEdges {
				t.Fatalf("seeded state %+v", s)
			}
			b.tick()
			if tg := b.targets(); tg[0] != 1+c.onCandidate+c.onStableEdge {
				t.Fatalf("targets %v, want every edge held until the approval", tg)
			}
			if _, err := b.svc.ApproveRollout(ctx, cand.Rev); err != nil {
				t.Fatal(err)
			}
			b.tick()
			if tg, _ := b.svc.RolloutTarget("edge-canary", ""); tg != cand.Rev {
				t.Fatalf("canary target %d after the approval", tg)
			}
			for _, id := range onStable {
				if tg, _ := b.svc.RolloutTarget(id, ""); tg == cand.Rev {
					t.Fatalf("%s (on the stable revision) is sent the candidate at the canary stage", id)
				}
			}
		})
	}
}

// A state file that lags the real stable revision (its write failed and
// the file could not be removed, or the process died before writing it) is
// not trusted when most edges run newer revisions: no edge is sent back to
// the file's older revision. Before the fix every edge was targeted with it
// at once.
func TestRolloutRestartStaleStateFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	ids := []string{"edge-canary", "edge-1", "edge-2", "edge-3"}

	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	tunnel, _ := a.tunnel(t, "office", "")
	if _, err := a.svc.RotateTunnelSecretGrace(context.Background(), tunnel, 0, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	s0 := a.publish(t)
	for _, id := range ids {
		a.report(t, id, cohortOf(id), s0.Rev)
	}
	a.tick()
	stale, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	a.zone(t, "example.net")
	s1 := a.publish(t)
	for range 6 {
		a.applyTargets(t)
		a.tick()
		a.clk.Advance(time.Hour)
		a.tick()
	}
	a.wantPhase(t, rollout.PhaseComplete, s1.Rev)
	if err := os.WriteFile(file, stale, 0o600); err != nil {
		t.Fatal(err)
	}

	b := newRolloutEnv(t, st, withFile)
	for _, id := range ids {
		b.report(t, id, cohortOf(id), s1.Rev)
	}
	b.start(t)
	b.endRound()
	s := b.wantPhase(t, rollout.PhaseComplete, s1.Rev)
	if s.Stable != s1.Rev || s.Restored != RestoredFromEdges {
		t.Fatalf("after a restart with a stale file: %+v", s)
	}
	b.tick()
	if tg := b.targets(); s.StableKnown || tg[0] != len(ids) {
		t.Fatalf("targets %v, stable known %t: want every edge to keep %d (the stale file's is %d), whose content nothing tells", tg, s.StableKnown, s1.Rev, s0.Rev)
	}
	// So it takes a new number, which is staged.
	s2 := b.publish(t)
	if s2.Rev != s1.Rev+1 {
		t.Fatalf("published rev %d, want %d", s2.Rev, s1.Rev+1)
	}
	// An older build may have compiled s1, without the tunnel's grace: until
	// the new revision reaches them the edges count as pending for it.
	if tn, err := b.svc.GetTunnel(context.Background(), tunnel); err != nil || uint64(tn.ModRev) != s2.Rev {
		t.Fatalf("the tunnel is of revision %d, %v; want %d", tn.ModRev, err, s2.Rev)
	}
	b.wantPhase(t, rollout.PhaseRolling, s2.Rev)
	b.wantOnlyCanary(t, s2.Rev, ids...)
	walkRollout(t, b, s2.Rev)
	if f, _, err := readRolloutFile(file); err != nil || f.Stable != s2.Rev {
		t.Fatalf("state file afterwards: %+v, %v; want it rewritten for %d", f, err, s2.Rev)
	}
}

// A minority of edges ahead of the saved stable revision (a restart during
// the canary stage) does not make the file stale: it is trusted and the
// latest revision rolls out again from the canary, which keeps it.
func TestRolloutRestartMidRolloutWithStateFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	ids := []string{"edge-canary", "edge-1", "edge-2", "edge-3"}
	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	stable := a.publish(t)
	for _, id := range ids {
		a.report(t, id, cohortOf(id), stable.Rev)
	}
	a.tick()
	a.zone(t, "example.net")
	cand := a.publish(t)

	b := newRolloutEnv(t, st, withFile)
	for _, id := range ids {
		rev := stable.Rev
		if id == "edge-canary" {
			rev = cand.Rev
		}
		b.report(t, id, cohortOf(id), rev)
	}
	b.start(t)
	b.endRound()
	s := b.wantPhase(t, rollout.PhaseRolling, cand.Rev)
	if s.Stable != stable.Rev || !s.StableKnown || s.Restored != RestoredFromFile {
		t.Fatalf("state %+v", s)
	}
	b.tick()
	if tg := b.targets(); tg[cand.Rev] != 1 || tg[stable.Rev] != 3 {
		t.Fatalf("targets %v, want the canary on %d and the others on %d", tg, cand.Rev, stable.Rev)
	}
}

// A failed state file write removes the file it leaves behind, shows the
// error, and is retried; a restart meanwhile decides from the edges and
// sends no edge back to an older revision.
func TestRolloutPersistFailureRemovesFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	s0 := a.publish(t)
	a.report(t, "edge-1", "", s0.Rev)
	a.tick()
	if f, _, err := readRolloutFile(file); err != nil || f.Stable != s0.Rev {
		t.Fatalf("state file %+v, %v", f, err)
	}
	a.svc.rollout.write = func(string, *rolloutFile) error { return errors.New("disk full") }
	a.zone(t, "example.net")
	s1 := a.publish(t)
	for range 6 {
		a.applyTargets(t)
		a.tick()
		a.clk.Advance(time.Hour)
		a.tick()
	}
	a.wantPhase(t, rollout.PhaseComplete, s1.Rev)
	if _, err := os.Stat(file); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the stale state file is still there after the failed write: %v", err)
	}
	if s := a.state(); !strings.Contains(s.PersistError, "disk full") {
		t.Fatalf("persist error %q", s.PersistError)
	}

	b := newRolloutEnv(t, st, withFile)
	b.report(t, "edge-1", "", s1.Rev)
	b.start(t)
	b.endRound()
	// Nothing tells how s1 was compiled: it is rolled out under a new number.
	if s := b.wantPhase(t, rollout.PhaseRolling, s1.Rev+1); s.Restored != RestoredFromEdges || s.Stable != s1.Rev {
		t.Fatalf("restart after the failure: %+v", s)
	}
	if tg, _ := b.svc.RolloutTarget("edge-1", ""); tg != 0 && tg < s1.Rev {
		t.Fatalf("edge-1 (on %d) targets %d after the restart", s1.Rev, tg)
	}

	// Writes work again: the next tick retries.
	a.svc.rollout.write = writeRolloutFile
	a.tick()
	if f, _, err := readRolloutFile(file); err != nil || f.Stable != s1.Rev {
		t.Fatalf("state file after the retry: %+v, %v", f, err)
	}
	if s := a.state(); s.PersistError != "" {
		t.Fatalf("persist error %q after a successful write", s.PersistError)
	}
}

// A state file whose config was changed (digest recomputed, signature left
// as it was) is refused when signing keys are configured: the control plane
// never re-signs and serves it. Before the fix it was re-signed and served
// as the stable revision.
func TestRolloutRestartTamperedStateFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	_, priv, _ := ed25519.GenerateKey(nil)
	withFile := func(o *Options) { o.RolloutStateFile = file; o.SigningKeys = []ed25519.PrivateKey{priv} }
	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	s1 := a.publish(t)
	a.report(t, "edge-1", "", s1.Rev)
	a.tick()

	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var f rolloutFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	cfg, err := edgeconfig.Decode(strings.NewReader(string(f.Config)))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Platform.CDNLoopToken = "attacker"
	cfg.Digest = edgeconfig.ComputeDigest(cfg) // the signature is left as it was
	if f.Config, err = encodeStable(cfg); err != nil {
		t.Fatal(err)
	}
	if raw, err = json.Marshal(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	b := newRolloutEnv(t, st, withFile)
	b.report(t, "edge-1", "", s1.Rev)
	b.start(t)
	if s := b.state(); !strings.Contains(s.PersistError, "signature") {
		t.Fatalf("the tampered state file was not refused: %+v", s)
	}
	b.endRound()
	if s := b.state(); s.Restored == RestoredFromFile {
		t.Fatalf("a tampered state file was used: %+v", s)
	}
	if c := b.hub.Current(); c == nil || c.Platform.CDNLoopToken == "attacker" {
		t.Fatalf("the Hub serves %+v", c)
	}
	if c := b.hub.Retained(configsync.Of(s1)); c != nil {
		t.Fatalf("the Hub still holds revision %d of the tampered file: %+v", s1.Rev, c)
	}
}

// Key rotation across restarts: step 1 ([old, new]) re-signs the restored
// stable config with both keys and rewrites the state file; it verifies
// with the new key alone. Step 4 ([new]) accepts that file. Skipping step 1
// ([old] straight to [new]) refuses the file signed by the old key only.
func TestRolloutRestartKeyRotation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	pubOld, privOld, _ := ed25519.GenerateKey(nil)
	pubNew, privNew, _ := ed25519.GenerateKey(nil)
	keys := func(path string, k ...ed25519.PrivateKey) func(*Options) {
		return func(o *Options) { o.RolloutStateFile = path; o.SigningKeys = k }
	}
	var s1 *edgeconfig.Config // what edge-1 runs
	restart := func(path string, k ...ed25519.PrivateKey) *rolloutEnv {
		e := newRolloutEnv(t, st, keys(path, k...))
		e.report(t, "edge-1", "", s1.Rev)
		e.start(t)
		return e
	}

	a := newRolloutEnv(t, st, keys(file, privOld))
	a.zone(t, "example.com")
	s1 = a.publish(t)
	a.report(t, "edge-1", "", s1.Rev)
	a.tick()
	oldOnly := filepath.Join(dir, "old-only.json")
	if raw, err := os.ReadFile(file); err != nil || os.WriteFile(oldOnly, raw, 0o600) != nil {
		t.Fatal("copy of the state file", err)
	}

	// Step 1.
	b := restart(file, privOld, privNew)
	b.endRound()
	if s := b.state(); s.Restored != RestoredFromFile || s.KeysSince != 0 {
		t.Fatalf("step 1 restart: %+v", s)
	}
	c := b.hub.Retained(configsync.Of(s1))
	if err := edgeconfig.Verify(c, edgeconfig.NewKeys(pubNew)); err != nil {
		t.Fatalf("the restored stable config does not verify with the new key: %v", err)
	}
	var ids []string
	for _, sig := range c.Signatures {
		ids = append(ids, sig.KeyID)
	}
	if want := b.state().SigningKeys; !slices.Equal(ids, want) {
		t.Fatalf("restored stable config signed by %v, want %v", ids, want)
	}
	if _, saved, err := readRolloutFile(file); err != nil || edgeconfig.Verify(saved, edgeconfig.NewKeys(pubNew)) != nil {
		t.Fatalf("the state file was not rewritten with the new key's signature: %v", err)
	}
	// Configs compiled from now on carry both signatures.
	b.zone(t, "example.net")
	s2 := b.publish(t)
	if s := b.state(); s.KeysSince != s2.Rev {
		t.Fatalf("keys_since %d, want %d", s.KeysSince, s2.Rev)
	}

	// Step 4.
	d := restart(file, privNew)
	d.endRound()
	if s := d.state(); s.Restored != RestoredFromFile {
		t.Fatalf("step 4 restart: %+v", s)
	}
	if err := edgeconfig.Verify(d.hub.Retained(configsync.Of(s1)), edgeconfig.NewKeys(pubNew)); err != nil {
		t.Fatal(err)
	}

	// Step 1 skipped: refused at the start.
	x := restart(oldOnly, privNew)
	if s := x.state(); s.Restored == RestoredFromFile || !strings.Contains(s.PersistError, "no signature from a trusted key") {
		t.Fatalf("a file signed only by a key the control plane no longer has was used: %+v", s)
	}
	_ = pubOld
}

// Release train: a steady stream of writes (a URL purge every 90s, more
// often than the canary bake) does not restart the rollout in flight; each
// write waits for it and the stable revision keeps advancing. Before the
// fix every purge superseded the candidate and restarted it at the canary,
// so nothing ever completed.
func TestRolloutReleaseTrain(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil, func(o *Options) { o.RolloutGate = rollout.GateOptions{} })
	z := e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	for i := range 10 {
		e.report(t, fmt.Sprintf("edge-%02d", i), "", first.Rev)
	}
	e.tick()
	e.record(t, z.ID, "www", model.TypeA, "192.0.2.7", false)
	rec := e.publish(t)
	e.wantPhase(t, rollout.PhaseRolling, rec.Rev)
	completions := 0
	for step := range 60 { // 30 minutes; edges apply their targets every 30s
		if step%3 == 0 {
			if _, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{URLs: []string{fmt.Sprintf("https://example.com/p%d", step)}}); err != nil {
				t.Fatal(err)
			}
			e.publish(t)
		}
		before := e.state().Stable
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(30 * time.Second)
		if e.state().Stable != before {
			completions++
		}
	}
	if st := e.state(); st.Stable <= rec.Rev || completions < 3 {
		t.Fatalf("after 30m of purges every 90s: stable %d after %d completions (phase %s, candidate %d stage %d), want the record change %d and later purges completed",
			st.Stable, completions, st.Phase, st.Candidate, st.Stage, rec.Rev)
	}
}

// An approved change keeps rolling when an unrelated write arrives: the
// write waits for it instead of re-holding it, and is compared with the
// approved change once that completed.
func TestRolloutApprovalSurvivesUnrelatedWrite(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	zs := e.zones(t, 12)
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()
	for _, z := range zs[:10] {
		if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	shrunk := e.publish(t)
	e.wantPhase(t, rollout.PhaseHeld, shrunk.Rev)
	if _, err := e.svc.ApproveRollout(ctx, shrunk.Rev); err != nil {
		t.Fatal(err)
	}
	e.zone(t, "other.test")
	later := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, shrunk.Rev); st.Deferred != later.Rev {
		t.Fatalf("deferred %d, want %d", st.Deferred, later.Rev)
	}
	if tg, _ := e.svc.RolloutTarget("edge-canary", ""); tg != shrunk.Rev {
		t.Fatalf("canary target %d after an unrelated write, want the approved %d", tg, shrunk.Rev)
	}
	for range 5 {
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(time.Hour)
		e.tick()
	}
	st := e.state()
	if st.Stable < shrunk.Rev || st.Candidate != later.Rev || st.Phase == rollout.PhaseHeld {
		t.Fatalf("after the approved change completed: %+v", st)
	}
}

// Halts are sticky: after the canary reverted a candidate, the next
// unrelated write (whose config still carries the halted change) is held
// with a notice instead of rolling the change out again. Approved, it
// starts at the canary. Before the fix it rolled out at once.
func TestRolloutHaltIsSticky(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()
	e.zone(t, "bad.example")
	bad := e.publish(t)
	e.wantPhase(t, rollout.PhaseRolling, bad.Rev)
	e.zone(t, "other.example") // while bad rolls: waits for it
	later := e.publish(t)

	cand := configsync.Version{Epoch: e.store.Epoch(), Rev: bad.Rev}
	stable := configsync.Version{Epoch: e.store.Epoch(), Rev: first.Rev}
	if err := e.hub.Report(ctx, configsync.Status{
		EdgeID: "edge-canary", Cohort: rollout.CohortCanary, Applied: stable,
		Reverted: &configsync.Revert{From: cand, To: stable, Reason: "watchdog: crash loop", At: e.clk.Now()},
	}); err != nil {
		t.Fatal(err)
	}
	e.tick()
	st := e.wantPhase(t, rollout.PhaseHeld, later.Rev)
	if len(st.Held) == 0 || st.Held[0].Rule != rollout.RuleInternal || !strings.Contains(st.Held[0].Message, fmt.Sprintf("candidate %d was halted", bad.Rev)) {
		t.Fatalf("held for %+v, want the halt notice", st.Held)
	}
	for _, id := range []string{"edge-canary", "edge-1"} {
		if tg, _ := e.svc.RolloutTarget(id, ""); tg != first.Rev {
			t.Fatalf("%s targets %d after an unrelated write, want the stable %d", id, tg, first.Rev)
		}
	}
	// Another write is held too.
	e.zone(t, "third.example")
	third := e.publish(t)
	e.wantPhase(t, rollout.PhaseHeld, third.Rev)
	if _, err := e.svc.ApproveRollout(ctx, third.Rev); err != nil {
		t.Fatal(err)
	}
	e.wantPhase(t, rollout.PhaseRolling, third.Rev)
	if tg, _ := e.svc.RolloutTarget("edge-canary", ""); tg != third.Rev {
		t.Fatal("the approved revision does not start at the canary")
	}
	if tg, _ := e.svc.RolloutTarget("edge-1", ""); tg != first.Rev {
		t.Fatal("the approved revision reached a non-canary edge first")
	}
}

// The Hub keeps the stable revision while more than MaxRetained revisions
// are published behind a held candidate (the rollout pins it): a non-canary
// edge is still served the stable config, never the latest held one.
func TestRolloutPinsStableWhileHeld(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	zs := e.zones(t, 12)
	first := e.publish(t)
	e.report(t, "edge-canary", rollout.CohortCanary, first.Rev)
	e.report(t, "edge-1", "", first.Rev)
	e.tick()
	for _, z := range zs[:10] {
		if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
			t.Fatal(err)
		}
	}
	e.publish(t)
	for i := range configsync.MaxRetained + 2 {
		e.record(t, zs[11].ID, fmt.Sprintf("r%d", i), model.TypeA, "192.0.2.1", false)
		e.publish(t)
	}
	latest := e.hub.Current()
	e.wantPhase(t, rollout.PhaseHeld, latest.Rev)
	e.tick()
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	got, err := e.hub.SourceFor("edge-1").Next(wctx, configsync.Version{})
	if err != nil || got.Rev != first.Rev {
		t.Fatalf("edge-1 (fresh) served %v, %v; want the stable %d (latest held is %d)", revOrNil(got), err, first.Rev, latest.Rev)
	}
}

func revOrNil(c *edgeconfig.Config) any {
	if c == nil {
		return nil
	}
	return c.Rev
}
