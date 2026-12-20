package replay

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

var scR8d = Scenario{
	ID:         "R8d",
	Name:       "adding ML-DSA-65: dual-sign, trust, require",
	FaultClass: "the control plane adds an ML-DSA-65 key next to its ed25519 key, edges trust and then require mldsa65; an operator requires it on one edge before configs carry it; later the control plane restarts without its ML-DSA key",
	Incident:   "2025-03-21 (R2: a credential change deployed out of order), for the post-quantum signature algorithm",
	Protection: "dual-signed configs are accepted by edges that trust ed25519 alone; requiring mldsa65 too early is refused by check-config and, on the edge that took it, contained to that edge (lkg_untrusted); once required, a config without a valid ML-DSA-65 signature is refused by the canary and halts the rollout",
	Hypotheses: "H9 (Mar 2025 class: the safe order applies cleanly, the unsafe one is contained to the edge that took it)",
}

// R8d is registered here, after R8c, so that the scenario list keeps its
// report order without another file changing.
func init() {
	after := "R8c"
	idx := func(id string) int {
		return slices.IndexFunc(scenarios, func(s struct {
			sc Scenario
			fn func(t *testing.T, res *Result)
		}) bool {
			return s.sc.ID == id
		})
	}
	i := idx(after)
	if i < 0 {
		i = idx("R8b")
	}
	scenarios = slices.Insert(scenarios, i+1, struct {
		sc Scenario
		fn func(t *testing.T, res *Result)
	}{scR8d, testR8d})
}

// replayMLDSAKey derives a deterministic ML-DSA-65 key from name.
func replayMLDSAKey(t *testing.T, name string) *mldsa.PrivateKey {
	seed := sha256.Sum256([]byte("replay ML-DSA-65 key " + name))
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// checkConfigAs is what platform check-config decides about cfg for an
// edge trusting keys and requiring the algorithms required: the trust
// policy's verdict, then the edge's dry load (nil: it would be accepted).
func checkConfigAs(cfg *edgeconfig.Config, keys edgeconfig.Keys, required []string) error {
	p, err := edgeconfig.NewTrustPolicy(keys, required)
	if err != nil {
		return err
	}
	if _, err := p.Verify(cfg); err != nil {
		return err
	}
	_, err = edge.CheckConfig(cfg, p.RequiredKeys())
	return err
}

// readLKG reads edge i's last-known-good file and returns it with its
// size in bytes.
func readLKG(f *Fleet, i int) (*edgeconfig.Config, int64, error) {
	path := filepath.Join(f.Edge(i).stateDir, "lkg.json")
	fi, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	cfg, err := configsync.ReadFile(path)
	return cfg, fi.Size(), err
}

// sigAlgs lists the algorithms of cfg's signatures, in order.
func sigAlgs(cfg *edgeconfig.Config) []string {
	var out []string
	for _, s := range cfg.Signatures {
		out = append(out, s.Alg)
	}
	return out
}

// restartControlSettled restarts the control plane with adjust and waits
// until the edges reconnected and the rollout decided its stable revision.
func restartControlSettled(t *testing.T, f *Fleet, adjust func(*control.Options)) control.RolloutStatus {
	t.Helper()
	f.RestartControl(adjust)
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

// testR8d: three HTTP-polling edges (edge 0 the canary) trust ed25519 key
// A; the control plane signs with A. Under traffic:
//
//  0. wrong order: the canary is to require mldsa65 before configs carry
//     it. check-config on its last-known-good refuses; restarted that way
//     anyway it refuses its last-known-good and the source's config
//     (lkg_untrusted, out of the traffic) while the rollout stays
//     complete; restarted with its former trust it serves again;
//  1. dual-sign: the control plane restarts signing with A and ML-DSA-65
//     key M (its rollout state file, signed by A alone, is not used: the
//     stable revision comes from the edges); a change applies on every
//     edge, which trust A alone;
//  2. trust: every edge restarts trusting M too, not requiring it; each
//     reloads its dual-signed last-known-good and reports
//     sig_alg_requirable:mldsa65; check-config with mldsa65 required
//     accepts each last-known-good;
//  3. require: every edge restarts requiring ed25519 and mldsa65; each
//     reloads its last-known-good without alarm, and a change applies;
//  4. the control plane restarts without M: the next change is refused by
//     the canary (no ML-DSA-65 signature) and halts the rollout before any
//     other edge is targeted; restored with M, the fleet applies a change
//     again.
func testR8d(t *testing.T, res *Result) {
	a := replayKey("A")
	mk := replayMLDSAKey(t, "M")
	m, err := edgeconfig.NewMLDSA65Signer(mk)
	if err != nil {
		t.Fatal(err)
	}
	alg := edgeconfig.AlgMLDSA65
	edOnly := edgeconfig.NewKeys(pub(a))
	both := edgeconfig.NewKeys(pub(a))
	if _, err := both.Add(alg, mk.PublicKey()); err != nil {
		t.Fatal(err)
	}
	bothRequired := []string{edgeconfig.AlgEd25519, alg}
	withM := func(o *control.Options) { o.Signers = []edgeconfig.Signer{m} }
	f := StartFleet(t, FleetOptions{
		Edges: 3,
		Control: func(o *control.Options) {
			o.RolloutLane = rollout.LaneNormal
			o.RolloutPlans = canaryPlan(200 * time.Millisecond)
			o.RolloutSeedWait = 300 * time.Millisecond
			o.RolloutGate = rollout.GateOptions{ApplyTimeout: 3 * time.Second}
			o.SigningKeys = []ed25519.PrivateKey{a}
		},
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			if i == 0 {
				cfg.Cohort = "canary"
			}
			cfg.TrustedKeys = edOnly
			cfg.Tune = func(o *edge.Options) { o.Watchdog.Window = FleetWatchdogWindow }
		},
	})
	zone, rev := Site(f, "pq.test", f.Origin(okHandler("origin")), nil)
	f.WaitApplied(rev, 10*time.Second)
	waitSettled(t, f, rev)
	for i := range 3 {
		waitLKG(t, f, i, rev)
	}
	_, edSize, err := readLKG(f, 0)
	if err != nil {
		t.Fatal(err)
	}
	cs := fleetClients(t, f)
	warm := time.Now()
	tr := steady(t, cs, []string{"pq.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, 3, warm, 5)
	start := time.Now()
	requirableAlarm := edge.AlarmSigAlgRequirablePrefix + alg

	var problems []string
	noRejection := func(step string, from uint64) {
		st := f.Rollout()
		if st.Phase == rollout.PhaseHalted || st.Phase == rollout.PhaseHeld {
			problems = append(problems, fmt.Sprintf("%s: phase %s, halt %q, held %s", step, st.Phase, st.Halt, held(st)))
		}
		for i := range 3 {
			if s := f.Edge(i).Status(); s.Rejected != nil && s.Rejected.Rev >= from {
				problems = append(problems, fmt.Sprintf("%s: %s rejected %d: %s", step, f.Edge(i).ID(), s.Rejected.Rev, clip(s.Error, 120)))
			}
		}
	}
	// restartEdges restarts every edge with trust and required, one at a
	// time out of the traffic, and returns how many reloaded their
	// last-known-good (or a later revision) without a rejection.
	restartEdges := func(trust edgeconfig.Keys, required []string) int {
		reloaded := 0
		for i := range 3 {
			tr.PauseEdge(i, true)
			before := f.Edge(i).Status().Applied.Rev
			f.Edge(i).Restart(func(cfg *assemble.EdgeConfig) { cfg.TrustedKeys, cfg.RequiredSigAlgs = trust, slices.Clone(required) })
			ok, _ := WaitUntil(10*time.Second, func() bool { return f.Edge(i).Status().Applied.Rev >= before })
			if s := f.Edge(i).Status(); ok && s.Rejected == nil {
				reloaded++
			}
			tr.PauseEdge(i, false)
		}
		f.WaitLive()
		return reloaded
	}

	// 0. Wrong order: require mldsa65 on the canary before configs carry
	// it. The preflight refuses; the edge restarted that way anyway is
	// contained.
	lkg0, _, err := readLKG(f, 0)
	if err != nil {
		t.Fatal(err)
	}
	preflightEarly := checkConfigAs(lkg0, both, bothRequired)
	tr.PauseEdge(0, true)
	f.Edge(0).Restart(func(cfg *assemble.EdgeConfig) {
		cfg.TrustedKeys, cfg.RequiredSigAlgs = both, slices.Clone(bothRequired)
	})
	refused, _ := WaitUntil(10*time.Second, func() bool {
		s := f.Edge(0).Status()
		return s.Rejected != nil && s.Rejected.Rev >= rev
	})
	early := f.Edge(0).Status()
	time.Sleep(300 * time.Millisecond) // observe: the rejection of the stable revision decides nothing
	st0 := f.Rollout()
	f.Edge(0).Restart(func(cfg *assemble.EdgeConfig) { cfg.TrustedKeys, cfg.RequiredSigAlgs = edOnly, nil })
	backOK, _ := WaitUntil(10*time.Second, func() bool {
		s := f.Edge(0).Status()
		return s.Applied.Rev >= rev && s.Rejected == nil
	})
	backed := f.Edge(0).Status()
	tr.PauseEdge(0, false)
	f.WaitLive()

	// 1. Dual-sign: the control plane signs with A and M.
	st1 := restartControlSettled(t, f, withM)
	changeAt := time.Now()
	r1 := change(f, zone, "dualsigned")
	err1 := f.TryWaitApplied(r1, 15*time.Second)
	appliedAt := time.Now()
	noRejection("1 dual-signed change", r1)
	waitSettled(t, f, r1)
	dualLKG := 0
	var dualSize int64
	for i := range 3 {
		waitLKG(t, f, i, r1)
		if cfg, n, err := readLKG(f, i); err == nil && slices.Equal(sigAlgs(cfg), bothRequired) {
			dualLKG++
			dualSize = n
		}
	}
	keys1 := f.Rollout()

	// 2. Trust M on every edge, not requiring it.
	trusted := restartEdges(both, nil)
	requirable, preflightOK := 0, 0
	Eventually(t, 10*time.Second, "every edge reports "+requirableAlarm, func() error {
		requirable = 0
		for i := range 3 {
			if slices.Equal(sigAlarms(f.Edge(i).Status()), []string{requirableAlarm}) {
				requirable++
			}
		}
		if requirable < 3 {
			return fmt.Errorf("%d of 3", requirable)
		}
		return nil
	})
	var preflightErrs []string
	for i := range 3 {
		cfg, _, err := readLKG(f, i)
		if err == nil {
			err = checkConfigAs(cfg, both, bothRequired)
		}
		if err == nil {
			preflightOK++
		} else {
			preflightErrs = append(preflightErrs, fmt.Sprintf("edge-%d: %s", i, clip(err.Error(), 120)))
		}
	}

	// 3. Require mldsa65 on every edge.
	required := restartEdges(both, bothRequired)
	quiet := 0
	for i := range 3 {
		if len(sigAlarms(f.Edge(i).Status())) == 0 {
			quiet++
		}
	}
	r3 := change(f, zone, "required")
	err3 := f.TryWaitApplied(r3, 15*time.Second)
	noRejection("3 change with mldsa65 required", r3)
	waitSettled(t, f, r3)

	// 4. The control plane loses M: the canary refuses the next change.
	restartControlSettled(t, f, nil)
	lostAt := time.Now()
	r4 := change(f, zone, "nomldsa")
	halted, haltAt := WaitUntil(15*time.Second, func() bool { return f.Rollout().Phase == rollout.PhaseHalted })
	st4 := f.Rollout()
	canary4 := f.Edge(0).Status()
	var reached []string
	for i := 1; i < 3; i++ {
		if got := f.Edge(i).Status().Applied.Rev; got >= r4 {
			reached = append(reached, fmt.Sprintf("edge-%d applied %d", i, got))
		}
	}
	// Restored with M, the fleet applies a change again (the first change
	// after a halt waits for approval).
	restartControlSettled(t, f, withM)
	r5 := change(f, zone, "restored")
	approvals := 0
	err5 := func() error {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			st := f.Rollout()
			if st.Phase == rollout.PhaseHeld {
				if _, err := f.Control().Service.ApproveRollout(context.Background(), st.Candidate); err == nil {
					approvals++
				}
			}
			if st.Phase == rollout.PhaseComplete && st.Stable >= r5 {
				return f.TryWaitApplied(r5, 5*time.Second)
			}
			time.Sleep(50 * time.Millisecond)
		}
		return errors.New("the rollout did not complete the change after the restore")
	}()

	end := time.Now()
	tr.Stop()
	sum := Summarize(tr.Samples(start, end))

	res.KeyMetric("requests failed while adding ML-DSA-65", "%d of %d", sum.Failed, sum.Total)
	res.KeyMetric("config size (last-known-good file)", "%d B signed with ed25519, %d B dual-signed (+%d B)", edSize, dualSize, dualSize-edSize)
	res.Metric("check-config requiring mldsa65 before dual-signing", "%s", errText(preflightEarly))
	res.Metric("canary requiring it early", "applied %d, alarms %v, error %q", early.Applied.Rev, sigAlarms(early), clip(early.Error, 160))
	res.Metric("restart adding the ML-DSA-65 key", "rollout restored from %q, keys %v, keys since %d", st1.Restored, keys1.SigningKeys, keys1.KeysSince)
	res.Metric("dual-signed change -> applied on every edge", "%s", ms(appliedAt.Sub(changeAt)))
	res.Metric("check-config requiring mldsa65 after trusting it", "%d of 3 accepted; refused: %s", preflightOK, orNone(preflightErrs))
	res.Metric("control plane without its ML-DSA-65 key: change -> halted", "%s; halt %q", ms(haltAt.Sub(lostAt)), clip(st4.Halt, 160))
	res.Metric("approvals to resume after restoring the key", "%d", approvals)
	res.Check("requests failed", "0", sum.Failed == 0 && sum.Total > 0, "%d of %d", sum.Failed, sum.Total)
	res.Check("check-config refuses requiring mldsa65 before dual-signing, naming it", "refused",
		preflightEarly != nil && strings.Contains(preflightEarly.Error(), alg), "%s", errText(preflightEarly))
	res.Check("canary requiring it early refuses the ed25519-only configs, naming it", "rejected, nothing applied, lkg_untrusted",
		refused && early.Applied.Rev == 0 && strings.Contains(early.Error, alg) && slices.Equal(sigAlarms(early), []string{edge.AlarmLKGUntrusted}),
		"rejected %t, applied %d, alarms %v", refused, early.Applied.Rev, sigAlarms(early))
	res.Check("rollout while the canary refuses the stable revision", "complete", st0.Phase == rollout.PhaseComplete, "phase %s, halt %q", st0.Phase, st0.Halt)
	res.Check("canary back on its former trust", "serves, no alarm", backOK && len(sigAlarms(backed)) == 0, "applied %d, alarms %v", backed.Applied.Rev, sigAlarms(backed))
	res.Check("restart adding the key decides the stable revision from the edges", "edges",
		st1.Restored == control.RestoredFromEdges && slices.Equal(keys1.SigningKeys, []string{edgeconfig.KeyID(pub(a)), m.KeyID()}),
		"restored %q, keys %v", st1.Restored, keys1.SigningKeys)
	res.Check("dual-signed change applies on every edge trusting ed25519 alone", "applied", err1 == nil, "%v", err1)
	res.Check("dual-signed last-known-good files", "3 of 3", dualLKG == 3, "%d", dualLKG)
	res.Check("edges that reloaded their last-known-good trusting mldsa65", "3 of 3", trusted == 3, "%d", trusted)
	res.Check("edges reporting "+requirableAlarm, "3 of 3", requirable == 3, "%d", requirable)
	res.Check("check-config requiring mldsa65 accepts every last-known-good", "3 of 3", preflightOK == 3, "%d; refused: %s", preflightOK, orNone(preflightErrs))
	res.Check("edges that reloaded their last-known-good requiring mldsa65", "3 of 3, no alarm", required == 3 && quiet == 3, "%d reloaded, %d without alarm", required, quiet)
	res.Check("change with mldsa65 required applies on every edge", "applied", err3 == nil, "%v", err3)
	res.Check("change signed without ML-DSA-65 halts at the canary, naming it", "halted, rejected by the canary",
		halted && st4.Candidate == r4 && strings.Contains(st4.Halt, alg) && canary4.Rejected != nil && canary4.Rejected.Rev == r4 && canary4.Applied.Rev < r4,
		"halted %t, candidate %d, canary applied %d, halt %q", halted, st4.Candidate, canary4.Applied.Rev, clip(st4.Halt, 120))
	res.Check("edges other than the canary that applied it", "none", len(reached) == 0, "%s", orNone(reached))
	res.Check("change after restoring the key applies on every edge", "applied", err5 == nil, "%v", err5)
	res.Check("steps without rejection, halt or hold", "none", len(problems) == 0, "%s", orNone(problems))
}

// errText is err's text, or "accepted" for nil.
func errText(err error) string {
	if err == nil {
		return "accepted"
	}
	return clip(err.Error(), 160)
}
