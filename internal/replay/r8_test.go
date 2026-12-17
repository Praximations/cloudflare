package replay

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

var scR8a = Scenario{
	ID:         "R8a",
	Name:       "break-before-make key rotation",
	FaultClass: "the control plane signs with a new key before the edges trust it",
	Incident:   "2025-03-21 (R2: credential rotation deployed the new credential to the wrong place and retired the old one)",
	Protection: "edges refuse configs no trusted key signed and keep serving; the canary's rejection halts the rollout",
	Hypotheses: "H9 (break-before-make blocked in 100% of trials)",
}

var scR8b = Scenario{
	ID:         "R8b",
	Name:       "make-before-break key rotation",
	FaultClass: "the documented rotation: sign with both, trust both, drop the old",
	Incident:   "2025-03-21 (the safe procedure the incident skipped)",
	Protection: "every step applies cleanly (control.Options.SigningKeys rotation steps)",
	Hypotheses: "H9 (Mar 2025 class: the safe procedure applies cleanly)",
}

// replayKey derives a deterministic signing key from name.
func replayKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("replay signing key " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// r8Fleet starts three HTTP-polling edges trusting trusted, on the normal
// lane (canary edge 0, short bakes) with configs signed by signing.
func r8Fleet(t *testing.T, signing []ed25519.PrivateKey, trusted edgeconfig.Keys) *Fleet {
	return StartFleet(t, FleetOptions{
		Edges: 3,
		Control: func(o *control.Options) {
			o.RolloutLane = rollout.LaneNormal
			o.RolloutPlans = canaryPlan(200 * time.Millisecond)
			o.RolloutSeedWait = 300 * time.Millisecond
			o.RolloutGate = rollout.GateOptions{ApplyTimeout: 3 * time.Second}
			o.SigningKeys = signing
		},
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			if i == 0 {
				cfg.Cohort = "canary"
			}
			cfg.TrustedKeys = trusted
			cfg.Tune = func(o *edge.Options) { o.Watchdog.Window = FleetWatchdogWindow }
		},
	})
}

// restartSigning restarts the control plane signing with keys and waits
// until the edges reconnected and the rollout decided its stable revision.
func restartSigning(t *testing.T, f *Fleet, keys ...ed25519.PrivateKey) control.RolloutStatus {
	t.Helper()
	f.RestartControl(func(o *control.Options) { o.SigningKeys = keys })
	f.WaitLive()
	var st control.RolloutStatus
	Eventually(t, 10*time.Second, "the restarted rollout decides its stable revision", func() error {
		st = f.Rollout()
		if st.Seeding || st.SeedHold != "" {
			return fmt.Errorf("seeding %t, seed hold %q", st.Seeding, st.SeedHold)
		}
		return nil
	})
	return st
}

// change writes a record (a new revision) in zone and returns the revision.
func change(f *Fleet, zone, name string) uint64 {
	return f.Call("POST", "/api/v1/zones/"+zone+"/dns_records", model.Record{Name: name, Type: "A", Content: "192.0.2.77"}, nil)
}

// testR8a: edges trust key A; the control plane is restarted signing with
// key B only. The next change must not reach any edge's serving path:
// the canary refuses it (unsigned by a trusted key), keeps serving, and
// its rejection halts the rollout before any other edge is targeted.
func testR8a(t *testing.T, res *Result) {
	a, b := replayKey("A"), replayKey("B")
	f := r8Fleet(t, []ed25519.PrivateKey{a}, edgeconfig.NewKeys(pub(a)))
	zone, rev := Site(f, "keys.test", f.Origin(okHandler("origin")), nil)
	f.WaitApplied(rev, 10*time.Second)
	cs := fleetClients(t, f)
	warm := time.Now()
	tr := steady(t, cs, []string{"keys.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, 3, warm, 5)

	start := time.Now()
	st0 := restartSigning(t, f, b)
	changeAt := time.Now() // after the restart: "change -> halted" excludes it
	bad := change(f, zone, "rotated")
	approved := false
	halted, haltAt := WaitUntil(15*time.Second, func() bool {
		st := f.Rollout()
		if st.Phase == rollout.PhaseHeld && st.Candidate >= bad && !approved {
			// A restart whose state file no key verifies cannot tell the
			// stable content: the next change is held. Approve it to
			// replay the deployment going ahead.
			f.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": st.Candidate}, nil)
			approved = true
		}
		return st.Phase == rollout.PhaseHalted && st.Candidate >= bad
	})
	time.Sleep(500 * time.Millisecond) // observe: nothing else may follow
	end := time.Now()
	tr.Stop()
	st := f.Rollout()
	sum := Summarize(tr.Samples(start, end))
	// Every edge trusts key A only, so an edge served the revision signed
	// by B rejects it, and Status.Rejected keeps that until the edge
	// restarts: the edges that rejected it are the edges it was served to,
	// at any time (not a sample of the targets).
	canary := f.Edge(0).ID()
	var appliedBad, rejected, served []string
	for i := range 3 {
		s := f.Edge(i).Status()
		if s.Applied.Rev >= bad {
			appliedBad = append(appliedBad, f.Edge(i).ID())
		}
		if s.Rejected != nil && s.Rejected.Rev >= bad {
			rejected = append(rejected, fmt.Sprintf("%s (%s)", f.Edge(i).ID(), clip(s.Error, 120)))
			served = append(served, f.Edge(i).ID())
		}
	}
	// Read after the halt, which sends every edge the stable revision: this
	// shows the halt retargeted them, not which edges were targeted before.
	var targetedAfter []string
	for _, e := range st.Edges {
		if e.Target >= bad && e.Cohort != "canary" {
			targetedAfter = append(targetedAfter, e.EdgeID)
		}
	}
	haltedByCanary := st.Halt == "rejected by "+canary || strings.HasPrefix(st.Halt, "rejected by "+canary+": ")
	res.KeyMetric("requests failed during the rotation", "%d of %d", sum.Failed, sum.Total)
	res.KeyMetric("edges that applied the config signed by the untrusted key", "%d of 3", len(appliedBad))
	res.Metric("restart with key B only", "restored %q, stable known %t, signing keys %v", st0.Restored, st0.StableKnown, st0.SigningKeys)
	res.Metric("held for approval after the restart (approved to proceed)", "%t", approved)
	res.Metric("control-plane restart signing with key B (stop, start, edges back, rollout decided)", "%s", ms(changeAt.Sub(start)))
	res.Metric("change -> halted", "%s", msIf(halted, haltAt.Sub(changeAt)))
	res.Metric("halt reason", "%s", st.Halt)
	res.Metric("rejections reported", "%s", strings.Join(rejected, "; "))
	res.Check("requests failed", "0", sum.Failed == 0 && sum.Total > 0, "%d of %d", sum.Failed, sum.Total)
	res.Check("edges that applied the untrusted config", "0", len(appliedBad) == 0, "%v", appliedBad)
	res.Check("rollout halted on the rejection", "halted", halted, "phase %s, halt %q", st.Phase, st.Halt)
	res.Check("rejection reported by the canary", "the canary ("+canary+") rejected the untrusted revision", slices.Contains(served, canary), "edges that rejected it: %v", served)
	res.Check("edges served the untrusted revision (each rejected it)", "only the canary ("+canary+")", slices.Equal(served, []string{canary}), "%v", served)
	res.Check("the halt names the canary's rejection", "\"rejected by "+canary+": ...\"", haltedByCanary, "%q", st.Halt)
	res.Check("non-canary edges targeted with the untrusted revision after the halt", "0", len(targetedAfter) == 0, "%v", targetedAfter)
}

// testR8b replays the documented make-before-break rotation from key A to
// key B under traffic: sign with A+B, trust A+B, wait for KeysSince, sign
// with B, trust B. Every step must apply on every edge without a rejection
// or a halt, and no request may fail (edges restart one at a time, out of
// the traffic while they restart).
func testR8b(t *testing.T, res *Result) {
	a, b := replayKey("A"), replayKey("B")
	f := r8Fleet(t, []ed25519.PrivateKey{a}, edgeconfig.NewKeys(pub(a)))
	zone, rev := Site(f, "rotate.test", f.Origin(okHandler("origin")), nil)
	f.WaitApplied(rev, 10*time.Second)
	cs := fleetClients(t, f)
	warm := time.Now()
	tr := steady(t, cs, []string{"rotate.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, 3, warm, 5)
	start := time.Now()

	var steps []string
	var problems []string
	check := func(step string, rev uint64) {
		err := f.TryWaitApplied(rev, 15*time.Second)
		st := f.Rollout()
		msg := fmt.Sprintf("%s: rev %d phase %s", step, rev, st.Phase)
		if err != nil || st.Phase == rollout.PhaseHalted || st.Phase == rollout.PhaseHeld {
			problems = append(problems, fmt.Sprintf("%s (%v, halt %q, held %s)", msg, err, st.Halt, held(st)))
		}
		for i := range 3 {
			if s := f.Edge(i).Status(); s.Rejected != nil {
				problems = append(problems, fmt.Sprintf("%s: %s rejected %d: %s", step, f.Edge(i).ID(), s.Rejected.Rev, clip(s.Error, 120)))
			}
		}
		steps = append(steps, msg)
	}
	restartEdges := func(keys edgeconfig.Keys) {
		for i := range 3 {
			tr.PauseEdge(i, true)
			before := f.Edge(i).Status().Applied.Rev
			f.Edge(i).Restart(func(cfg *assemble.EdgeConfig) { cfg.TrustedKeys = keys })
			ok, _ := WaitUntil(10*time.Second, func() bool { return f.Edge(i).Status().Applied.Rev >= before })
			if !ok {
				problems = append(problems, fmt.Sprintf("edge-%d did not reload its last-known-good revision %d after the restart (applied %d, error %q)",
					i, before, f.Edge(i).Status().Applied.Rev, f.Edge(i).Status().Error))
			}
			tr.PauseEdge(i, false)
		}
		f.WaitLive()
	}

	// 1. Sign with A and B.
	restartSigning(t, f, a, b)
	check("1 sign A+B", change(f, zone, "step1"))
	// 2. Trust A and B.
	restartEdges(edgeconfig.NewKeys(pub(a), pub(b)))
	steps = append(steps, "2 edges trust A+B")
	// 3. A revision signed with both everywhere (KeysSince).
	r3 := change(f, zone, "step3")
	check("3 change signed A+B", r3)
	var since uint64
	Eventually(t, 10*time.Second, "KeysSince reached by the stable revision and every edge", func() error {
		st := f.Rollout()
		since = st.KeysSince
		if since == 0 || st.Stable < since {
			return fmt.Errorf("keys since %d, stable %d", since, st.Stable)
		}
		for _, e := range st.Edges {
			if e.Live && e.Applied.Rev < since {
				return fmt.Errorf("%s applied %d < keys since %d", e.EdgeID, e.Applied.Rev, since)
			}
		}
		return nil
	})
	// 4. Sign with B only.
	st4 := restartSigning(t, f, b)
	check("4 sign B", change(f, zone, "step4"))
	// 5. Trust B only (the last-known-good copies are signed by A and B).
	restartEdges(edgeconfig.NewKeys(pub(b)))
	steps = append(steps, "5 edges trust B")
	check("6 change signed B", change(f, zone, "step6"))
	end := time.Now()
	tr.Stop()
	sum := Summarize(tr.Samples(start, end))
	res.KeyMetric("rotation steps applied cleanly", "%d problems", len(problems))
	res.KeyMetric("requests failed during the rotation", "%d of %d", sum.Failed, sum.Total)
	res.Metric("steps", "%s", strings.Join(steps, "; "))
	res.Metric("KeysSince", "%d; restart with B restored %q", since, st4.Restored)
	res.Metric("rotation took", "%s", ms(end.Sub(start)))
	res.Check("every rotation step applies on every edge", "no rejection, halt or hold", len(problems) == 0, "%s", orNone(problems))
	res.Check("requests failed", "0", sum.Failed == 0 && sum.Total > 0, "%d of %d", sum.Failed, sum.Total)
}

// clip shortens s to n bytes.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
