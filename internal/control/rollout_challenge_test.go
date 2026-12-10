package control

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// challengeConfig builds a one-zone config: the apex SOA (serial), NS, a
// www record, extra record lines and HTTP challenges, with its digest.
func challengeConfig(serial int, www string, extra []string, http []edgeconfig.HTTPChallenge, purges []edgeconfig.Purge) *edgeconfig.Config {
	c := edgeconfig.Empty()
	c.Epoch, c.Rev = "e", uint64(serial)
	recs := []string{
		fmt.Sprintf("example.com. 3600 IN SOA ns1.platform.test. hostmaster.platform.test. %d 3600 600 604800 300", serial),
		"example.com. 3600 IN NS ns1.platform.test.",
		"www.example.com. 300 IN A " + www,
	}
	c.Zones = []edgeconfig.Zone{{ID: "zn_1", Name: "example.com", Records: append(recs, extra...)}}
	c.Zones[0].Cache = &edgeconfig.Cache{Purges: purges}
	c.HTTPChallenges = http
	c.Digest = edgeconfig.ComputeDigest(c)
	return c
}

// TestChallengeOnlyClassification: a diff of the control plane's ACME
// challenge material only (the record lines of its dns-01 challenges,
// http-01 tokens, the SOA serials they bump), added or removed, is
// challenge-only; anything else riding along is not, and neither is a TXT
// record under an _acme-challenge name that no challenge of the zone has
// (a tenant's), nor a diff whose material is unknown.
func TestChallengeOnlyClassification(t *testing.T) {
	txt := `_acme-challenge.example.com. 60 IN TXT "dns-value"`
	txtWild := `_ACME-Challenge.www.example.com. 60 IN TXT "other"`
	tenant := `_acme-challenge.h1.example.com. 300 IN TXT "tenant"`
	tenantSameName := `_acme-challenge.example.com. 300 IN TXT "not-a-challenge-value"`
	chs := []*model.Challenge{
		{ZoneID: "zn_1", Type: "dns-01", Name: "_acme-challenge.example.com", Value: "dns-value"},
		{ZoneID: "zn_1", Type: "dns-01", Name: "_acme-challenge.www.example.com", Value: "other"},
		{ZoneID: "zn_2", Type: "dns-01", Name: "_acme-challenge.h1.example.com", Value: "tenant"}, // another zone's
		{ZoneID: "zn_1", Type: "http-01", Name: "_acme-challenge.h1.example.com", Token: "t", Value: "tenant"},
	}
	tok := []edgeconfig.HTTPChallenge{{Host: "www.example.com", Token: "tok", KeyAuth: "tok.thumb"}}
	purge := []edgeconfig.Purge{{Kind: edgeconfig.PurgeTag, Values: []string{"x"}, At: time.Unix(100, 0).UTC()}}
	base := challengeConfig(5, "192.0.2.1", nil, nil, nil)
	for _, tc := range []struct {
		name      string
		next      *edgeconfig.Config
		challenge bool
		purge     bool
	}{
		{"dns-01 added", challengeConfig(6, "192.0.2.1", []string{txt}, nil, nil), true, false},
		{"two dns-01 added, mixed case", challengeConfig(6, "192.0.2.1", []string{txt, txtWild}, nil, nil), true, false},
		{"http-01 added", challengeConfig(6, "192.0.2.1", nil, tok, nil), true, false},
		{"both added", challengeConfig(6, "192.0.2.1", []string{txt}, tok, nil), true, false},
		{"SOA serial only", challengeConfig(7, "192.0.2.1", nil, nil, nil), true, true},
		{"identical", base, false, false},
		{"record changed", challengeConfig(5, "192.0.2.2", nil, nil, nil), false, false},
		{"challenge and a record", challengeConfig(6, "192.0.2.2", []string{txt}, nil, nil), false, false},
		{"challenge and a purge", challengeConfig(6, "192.0.2.1", []string{txt}, nil, purge), false, false},
		{"purge only", challengeConfig(6, "192.0.2.1", nil, nil, purge), false, true},
		{"tenant TXT under _acme-challenge", challengeConfig(6, "192.0.2.1", []string{tenant}, nil, nil), false, false},
		{"tenant TXT at a challenge's name", challengeConfig(6, "192.0.2.1", []string{tenantSameName}, nil, nil), false, false},
		{"challenge and a tenant TXT", challengeConfig(6, "192.0.2.1", []string{txt, tenant}, tok, nil), false, false},
		{"TXT outside _acme-challenge", challengeConfig(6, "192.0.2.1", []string{`_acme-challengex.example.com. 60 IN TXT "v"`}, nil, nil), false, false},
		{"TXT named like the label only", challengeConfig(6, "192.0.2.1", []string{`_acme-challenge. 60 IN TXT "v"`}, nil, nil), false, false},
		{"CNAME at _acme-challenge", challengeConfig(6, "192.0.2.1", []string{`_acme-challenge.example.com. 300 IN CNAME other.example.net.`}, nil, nil), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, dir := range []struct {
				name string
				a, b *edgeconfig.Config
			}{{"added", base, tc.next}, {"removed", tc.next, base}} {
				ma, mb := challengeMaterialOf(dir.a, chs), challengeMaterialOf(dir.b, chs)
				if got := challengeOnly(dir.a, dir.b, ma, mb); got != tc.challenge {
					t.Errorf("%s: challengeOnly = %v, want %v", dir.name, got, tc.challenge)
				}
				if challengeOnly(dir.a, dir.b, nil, mb) || challengeOnly(dir.a, dir.b, ma, nil) {
					t.Errorf("%s: challenge-only with an unknown material", dir.name)
				}
				if got := purgeOnly(dir.a, dir.b); got != tc.purge {
					t.Errorf("%s: purgeOnly = %v, want %v", dir.name, got, tc.purge)
				}
			}
		})
	}
	// The material: the challenges' lines only, by zone.
	both := challengeConfig(6, "192.0.2.1", []string{txt, txtWild, tenant, tenantSameName}, tok, nil)
	m := challengeMaterialOf(both, chs)
	if len(m) != 1 || len(m["zn_1"]) != 2 || !m["zn_1"][txt] || !m["zn_1"][txtWild] {
		t.Fatalf("challengeMaterialOf = %v, want the two challenge lines of zn_1", m)
	}
	if m := challengeMaterialOf(both, nil); m == nil || len(m) != 0 {
		t.Fatalf("challengeMaterialOf without challenges = %v, want empty, not nil", m)
	}
	// The configs compared are not modified.
	next := challengeConfig(6, "192.0.2.1", []string{txt}, tok, nil)
	before := edgeconfig.ComputeDigest(next)
	challengeOnly(base, next, challengeMaterialOf(base, chs), challengeMaterialOf(next, chs))
	if edgeconfig.ComputeDigest(next) != before || len(next.HTTPChallenges) != 1 || len(next.Zones[0].Records) != 4 {
		t.Fatal("challengeOnly modified its argument")
	}
}

// presentAsync runs the dns-01 solver's PresentAll for names in the
// background (it returns once every live edge applied the challenge) and
// waits until its revision is committed.
func (e *rolloutEnv) presentAsync(t *testing.T, names ...string) <-chan error {
	t.Helper()
	var sv certs.BatchSolver
	for _, s := range e.svc.Solvers() {
		if s.Type() == "dns-01" {
			sv = s.(certs.BatchSolver)
		}
	}
	chs := make([]certs.Challenge, len(names))
	for i, n := range names {
		chs[i] = certs.Challenge{Type: "dns-01", Domain: n, Value: "value-for-" + n}
	}
	rev := e.store.Rev()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done <- sv.PresentAll(ctx, chs)
	}()
	t.Cleanup(func() { cancel(); <-finished })
	for deadline := time.Now().Add(10 * time.Second); e.store.Rev() == rev; {
		if time.Now().After(deadline) {
			t.Fatal("the challenge was not stored")
		}
		time.Sleep(time.Millisecond)
	}
	return done
}

// rollTo applies targets and ticks until rev is stable or n rounds passed,
// without moving the clock: no bake can elapse.
func (e *rolloutEnv) rollTo(t *testing.T, rev uint64, n int) RolloutState {
	t.Helper()
	for range n {
		e.applyTargets(t)
		e.tick()
		if st := e.state(); st.Phase == rollout.PhaseComplete && st.Stable == rev {
			return st
		}
	}
	return e.state()
}

// TestRolloutChallengeLane (ACME-1): with the normal lane configured
// (2-minute bakes) and a guard that holds any growth, a revision of
// challenge material only takes the challenge lane: the canary first,
// then every edge, without any bake and without a hold, so the solver's
// wait ends with the clock standing still. A revision with a challenge
// and a record change takes the normal lane and stays at the canary.
func TestRolloutChallengeLane(t *testing.T) {
	e := newRolloutEnv(t, nil, func(o *Options) {
		o.RolloutLimits = rollout.Limits{MaxGrowFactor: 1, MinGrowBytes: -1, MinArtifactBytes: -1}
	})
	z := e.zone(t, "example.com")
	first := e.publish(t)
	edges := []string{"edge-a", "edge-b", "edge-c"}
	for _, id := range edges {
		e.report(t, id, "", first.Rev)
	}
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first.Rev)
	start := e.clk.Now()

	done := e.presentAsync(t, "example.com", "www.example.com")
	ch := e.publish(t)
	st := e.wantPhase(t, rollout.PhaseRolling, ch.Rev)
	if st.Lane != rollout.LaneChallenge || st.StageName != "canary" || len(st.Held) != 0 {
		t.Fatalf("challenge revision: lane %s stage %q held %v, want the challenge lane's canary, not held", st.Lane, st.StageName, st.Held)
	}
	if got := e.targets(); got[ch.Rev] != 1 {
		t.Fatalf("targets %v: the canary alone must get the challenge first", got)
	}
	if st := e.rollTo(t, ch.Rev, 4); st.Phase != rollout.PhaseComplete || st.Stable != ch.Rev {
		t.Fatalf("challenge revision not on every edge without a bake: %s stable %d stage %q", st.Phase, st.Stable, st.StageName)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("PresentAll: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("PresentAll still waits although every edge applied the challenge")
	}
	if !e.clk.Now().Equal(start) {
		t.Fatal("test bug: the clock moved")
	}

	// Withdrawing it is challenge-only too.
	var sv certs.BatchSolver
	for _, s := range e.svc.Solvers() {
		if s.Type() == "dns-01" {
			sv = s.(certs.BatchSolver)
		}
	}
	if err := sv.CleanUpAll(context.Background(), []certs.Challenge{
		{Type: "dns-01", Domain: "example.com", Value: "value-for-example.com"},
		{Type: "dns-01", Domain: "www.example.com", Value: "value-for-www.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	clean := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, clean.Rev); st.Lane != rollout.LaneChallenge {
		t.Fatalf("withdrawal: lane %s, want challenge", st.Lane)
	}
	if st := e.rollTo(t, clean.Rev, 4); st.Stable != clean.Rev {
		t.Fatalf("withdrawal not complete: %+v", st)
	}

	// A challenge with a record change: the normal lane (here held by the
	// strict guard), nothing reaches the edges without approval.
	e.record(t, z.ID, "api", model.TypeA, "192.0.2.9", false)
	done = e.presentAsync(t, "example.com")
	mixed := e.publish(t)
	st = e.state()
	if st.Candidate != mixed.Rev || st.Lane != rollout.LaneNormal || st.Phase != rollout.PhaseHeld {
		t.Fatalf("challenge and record: %s candidate %d lane %s, want held on the normal lane", st.Phase, st.Candidate, st.Lane)
	}
	if _, err := e.svc.ApproveRollout(context.Background(), mixed.Rev); err != nil {
		t.Fatal(err)
	}
	st = e.rollTo(t, mixed.Rev, 4)
	if st.Phase != rollout.PhaseRolling || st.StageName != "canary" {
		t.Fatalf("challenge and record after approval: %s stage %q, want baking at the canary", st.Phase, st.StageName)
	}
	if got := e.targets(); got[mixed.Rev] != 1 {
		t.Fatalf("targets %v: only the canary may run the mixed revision before its bake", got)
	}
	select {
	case err := <-done:
		t.Fatalf("PresentAll returned (%v) before every edge applied the mixed revision", err)
	default:
	}
}

// TestRolloutChallengeIgnoresStickyHalt: after a halt, a revision that
// reverted the halted change and adds challenge material carries nothing
// the halt is about: it takes the challenge lane instead of being held.
// One that still carries the halted change is held.
func TestRolloutChallengeIgnoresStickyHalt(t *testing.T) {
	ctx := context.Background()
	e := newRolloutEnv(t, nil)
	z := e.zone(t, "example.com")
	first := e.publish(t)
	e.report(t, "edge-a", "", first.Rev)
	e.tick()

	r := e.record(t, z.ID, "api", model.TypeA, "192.0.2.9", false)
	bad := e.publish(t)
	e.wantPhase(t, rollout.PhaseRolling, bad.Rev)
	if _, err := e.svc.AbortRollout(ctx, 0); err != nil {
		t.Fatal(err)
	}
	e.wantPhase(t, rollout.PhaseHalted, bad.Rev)

	// Still carrying the halted record: held, challenge or not.
	done := e.presentAsync(t, "example.com")
	carrying := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseHeld, carrying.Rev); st.Lane == rollout.LaneChallenge {
		t.Fatalf("a revision carrying the halted change took the challenge lane")
	}
	// The record is reverted: challenge material only.
	if _, err := e.svc.DeleteRecord(ctx, z.ID, r.ID, 0); err != nil {
		t.Fatal(err)
	}
	clean := e.publish(t)
	st := e.wantPhase(t, rollout.PhaseRolling, clean.Rev)
	if st.Lane != rollout.LaneChallenge || len(st.Held) != 0 {
		t.Fatalf("reverted change plus challenge: lane %s held %v, want the challenge lane", st.Lane, st.Held)
	}
	if st := e.rollTo(t, clean.Rev, 4); st.Stable != clean.Rev {
		t.Fatalf("not complete: %+v", st)
	}
	if err := <-done; err != nil {
		t.Fatalf("PresentAll: %v", err)
	}
}

// TestRolloutTenantACMETXTTakesNormalLane: TXT records a tenant writes
// under _acme-challenge names are not the control plane's challenge
// material: with the normal lane, a revision that adds 200 of them, one
// that adds them with a challenge, and one that removes them start at the
// canary and bake (the clock standing still, they stay there), so the
// guard, the change budget and the bakes see them.
func TestRolloutTenantACMETXTTakesNormalLane(t *testing.T) {
	ctx := context.Background()
	// stable returns an env whose stable revision has the zone and n
	// tenant TXT records under _acme-challenge names, on three edges.
	stable := func(t *testing.T, n int) (*rolloutEnv, *model.Zone, []*model.Record) {
		e := newRolloutEnv(t, nil)
		z := e.zone(t, "example.com")
		recs := make([]*model.Record, n)
		for i := range recs {
			recs[i] = e.record(t, z.ID, fmt.Sprintf("_acme-challenge.h%d", i), model.TypeTXT, `"tenant"`, false)
		}
		first := e.publish(t)
		for _, id := range []string{"edge-a", "edge-b", "edge-c"} {
			e.report(t, id, "", first.Rev)
		}
		e.tick()
		e.wantPhase(t, rollout.PhaseComplete, first.Rev)
		return e, z, recs
	}
	wantBaking := func(t *testing.T, e *rolloutEnv, rev uint64) {
		t.Helper()
		st := e.wantPhase(t, rollout.PhaseRolling, rev)
		if st.Lane != rollout.LaneNormal || st.StageName != "canary" {
			t.Fatalf("lane %s stage %q, want the normal lane's canary", st.Lane, st.StageName)
		}
		if st := e.rollTo(t, rev, 4); st.Phase != rollout.PhaseRolling || st.StageName != "canary" {
			t.Fatalf("on every edge without a bake: %s stable %d stage %q", st.Phase, st.Stable, st.StageName)
		}
		if got := e.targets(); got[rev] != 1 {
			t.Fatalf("targets %v, want the canary only", got)
		}
	}

	t.Run("200 added", func(t *testing.T) {
		e, z, _ := stable(t, 0)
		for i := range 200 {
			e.record(t, z.ID, fmt.Sprintf("_acme-challenge.h%d", i), model.TypeTXT, `"tenant"`, false)
		}
		wantBaking(t, e, e.publish(t).Rev)
	})
	t.Run("added with a challenge", func(t *testing.T) {
		e, z, _ := stable(t, 0)
		e.presentAsync(t, "example.com")
		e.record(t, z.ID, "_acme-challenge.h1", model.TypeTXT, `"tenant"`, false)
		wantBaking(t, e, e.publish(t).Rev)
	})
	t.Run("50 removed", func(t *testing.T) {
		e, z, recs := stable(t, 50)
		for _, r := range recs {
			if _, err := e.svc.DeleteRecord(ctx, z.ID, r.ID, 0); err != nil {
				t.Fatal(err)
			}
		}
		wantBaking(t, e, e.publish(t).Rev)
	})
}

// TestRolloutChallengeLaneAfterRestart: the stable revision restored from
// the state file was compiled before the restart; its challenge material
// is worked out against the store's challenges at the next publish, so a
// revision that adds a challenge next to the one the stable revision
// carries takes the challenge lane after the restart.
func TestRolloutChallengeLaneAfterRestart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	edges := []string{"edge-a", "edge-b", "edge-c"}

	a := newRolloutEnv(t, st, withFile)
	a.zone(t, "example.com")
	first := a.publish(t)
	for _, id := range edges {
		a.report(t, id, "", first.Rev)
	}
	a.tick()
	done := a.presentAsync(t, "example.com")
	ch := a.publish(t)
	if st := a.wantPhase(t, rollout.PhaseRolling, ch.Rev); st.Lane != rollout.LaneChallenge {
		t.Fatalf("before the restart: lane %s, want challenge", st.Lane)
	}
	if st := a.rollTo(t, ch.Rev, 4); st.Stable != ch.Rev {
		t.Fatalf("before the restart: %+v", st)
	}
	if err := <-done; err != nil {
		t.Fatalf("PresentAll: %v", err)
	}

	b := newRolloutEnv(t, st, withFile)
	for _, id := range edges {
		b.report(t, id, "", ch.Rev)
	}
	b.start(t)
	b.endRound()
	if s := b.state(); s.Restored != RestoredFromFile || s.Stable != ch.Rev || !s.StableKnown {
		t.Fatalf("after the restart: %+v", s)
	}
	b.presentAsync(t, "www.example.com")
	next := b.publish(t)
	s := b.wantPhase(t, rollout.PhaseRolling, next.Rev)
	if s.Lane != rollout.LaneChallenge || len(s.Held) != 0 {
		t.Fatalf("a second challenge after the restart: lane %s held %v, want the challenge lane", s.Lane, s.Held)
	}
	if s := b.rollTo(t, next.Rev, 4); s.Stable != next.Rev {
		t.Fatalf("not on every edge without a bake: %+v", s)
	}
}
