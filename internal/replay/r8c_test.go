package replay

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

var scR8c = Scenario{
	ID:         "R8c",
	Name:       "adding a signature algorithm: trust before require",
	FaultClass: "edges trust a key of a new algorithm before the control plane signs with it; an operator requires it on one edge too early",
	Incident:   "2025-03-21 (R2: a credential change deployed out of order), for a new signature algorithm instead of a new key",
	Protection: "trusting never rejects (alarm sig_alg_unsigned); requiring too early refuses the edge's own last-known-good and the unsigned configs (lkg_untrusted) on that edge only; dual-signed configs are accepted everywhere and the edges report sig_alg_requirable",
	Hypotheses: "H9 (Mar 2025 class: the safe order applies cleanly, the unsafe one is contained to the edge that took it)",
}

// R8c is registered here, after R8b, so that the scenario list keeps its
// report order without another file changing.
func init() {
	edgeconfig.RegisterTestAlgorithm() // the stand-in for the new algorithm
	i := slices.IndexFunc(scenarios, func(s struct {
		sc Scenario
		fn func(t *testing.T, res *Result)
	}) bool {
		return s.sc.ID == "R8b"
	})
	scenarios = slices.Insert(scenarios, i+1, struct {
		sc Scenario
		fn func(t *testing.T, res *Result)
	}{scR8c, testR8c})
}

// coSignedSource adds a signature by signer to every config its source
// delivers while on is set: what a control plane signing with ed25519 and
// the new algorithm delivers. (The control plane's signing keys are
// ed25519 keys; see the trust-split known gaps.)
type coSignedSource struct {
	configsync.Source
	signer edgeconfig.Signer
	on     *atomic.Bool
}

func (s coSignedSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	c, err := s.Source.Next(ctx, have)
	if err != nil || c == nil || !s.on.Load() {
		return c, err
	}
	if err := edgeconfig.SignWith(c, s.signer); err != nil {
		return nil, err
	}
	return c, nil
}

// Flush and LastContact pass the HTTP source's through (the edge flushes
// its reports and raises "stale" from the last contact).
func (s coSignedSource) Flush(ctx context.Context) error {
	if f, ok := s.Source.(configsync.Flusher); ok {
		return f.Flush(ctx)
	}
	return nil
}

func (s coSignedSource) LastContact() time.Time {
	if cr, ok := s.Source.(configsync.ContactReporter); ok {
		return cr.LastContact()
	}
	return time.Now()
}

// waitSettled waits until the rollout completed revision rev (or a later
// one): a restart then changes no candidate's fate.
func waitSettled(t *testing.T, f *Fleet, rev uint64) {
	t.Helper()
	Eventually(t, 15*time.Second, fmt.Sprintf("the rollout completes revision %d", rev), func() error {
		if st := f.Rollout(); st.Phase != rollout.PhaseComplete || st.Stable < rev {
			return fmt.Errorf("phase %s, stable %d, halt %q", st.Phase, st.Stable, st.Halt)
		}
		return nil
	})
}

// waitLKG waits until edge i wrote revision rev (or a later one) as its
// last-known-good config.
func waitLKG(t *testing.T, f *Fleet, i int, rev uint64) {
	t.Helper()
	Eventually(t, 10*time.Second, fmt.Sprintf("edge-%d writes revision %d as last-known-good", i, rev), func() error {
		cfg, err := configsync.ReadFile(filepath.Join(f.Edge(i).stateDir, "lkg.json"))
		if err != nil {
			return err
		}
		if cfg.Rev < rev {
			return fmt.Errorf("its last-known-good revision is %d", cfg.Rev)
		}
		return nil
	})
}

// sigAlarms returns st's signature-trust alarms.
func sigAlarms(st configsync.Status) []string {
	var out []string
	for _, a := range st.Alarms {
		if a == edge.AlarmLKGUntrusted || strings.HasPrefix(a, edge.AlarmSigAlgUnsignedPrefix) || strings.HasPrefix(a, edge.AlarmSigAlgRequirablePrefix) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// testR8c: three HTTP-polling edges trust ed25519 key A; the control
// plane signs with A. Under traffic: (1) every edge restarts trusting a
// key of the new algorithm too, not requiring it: each reloads its
// last-known-good, and a change applies everywhere; (2) the canary
// restarts requiring the new algorithm before configs carry it: it
// refuses its last-known-good and the source's config and serves nothing
// (out of the traffic); (3) configs are dual-signed and a change applies
// on every edge, the canary included; the others report that the
// algorithm can be required.
func testR8c(t *testing.T, res *Result) {
	a := replayKey("A")
	alg := edgeconfig.AlgTestHMAC
	newKey := edgeconfig.TestHMACKey("replay R8c key")
	edOnly := edgeconfig.NewKeys(pub(a))
	both := edgeconfig.NewKeys(pub(a))
	if _, err := both.Add(alg, newKey); err != nil {
		t.Fatal(err)
	}
	var dual atomic.Bool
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
			cfg.Tune = func(o *edge.Options) {
				o.Watchdog.Window = FleetWatchdogWindow
				o.Source = coSignedSource{Source: o.Source, signer: edgeconfig.NewTestHMACSigner(newKey), on: &dual}
			}
		},
	})
	zone, rev := Site(f, "newalg.test", f.Origin(okHandler("origin")), nil)
	f.WaitApplied(rev, 10*time.Second)
	waitSettled(t, f, rev)
	for i := range 3 {
		waitLKG(t, f, i, rev)
	}
	cs := fleetClients(t, f)
	warm := time.Now()
	tr := steady(t, cs, []string{"newalg.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, 3, warm, 5)
	start := time.Now()
	unsignedAlarm, requirableAlarm := edge.AlarmSigAlgUnsignedPrefix+alg, edge.AlarmSigAlgRequirablePrefix+alg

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

	// 1. Trust the new algorithm everywhere, not requiring it. Each edge
	// restarts from its last-known-good (ed25519 only), which still
	// verifies.
	reloaded, unsigned := 0, 0
	for i := range 3 {
		tr.PauseEdge(i, true)
		before := f.Edge(i).Status().Applied.Rev
		f.Edge(i).Restart(func(cfg *assemble.EdgeConfig) { cfg.TrustedKeys = both })
		ok, _ := WaitUntil(10*time.Second, func() bool { return f.Edge(i).Status().Applied.Rev >= before })
		if s := f.Edge(i).Status(); ok && s.Rejected == nil {
			reloaded++
		}
		if slices.Equal(sigAlarms(f.Edge(i).Status()), []string{unsignedAlarm}) {
			unsigned++
		}
		tr.PauseEdge(i, false)
	}
	f.WaitLive()
	r1 := change(f, zone, "trusted")
	if err := f.TryWaitApplied(r1, 15*time.Second); err != nil {
		problems = append(problems, fmt.Sprintf("1 change after trusting %s: %v", alg, err))
	}
	noRejection("1 change after trusting", r1)
	waitSettled(t, f, r1)
	waitLKG(t, f, 0, r1)

	// 2. The canary requires the new algorithm before configs carry it.
	// (Had a candidate been rolling, its rejection would halt it: R8a.)
	tr.PauseEdge(0, true)
	f.Edge(0).Restart(func(cfg *assemble.EdgeConfig) {
		cfg.TrustedKeys, cfg.RequiredSigAlgs = both, []string{edgeconfig.AlgEd25519, alg}
	})
	refused, _ := WaitUntil(10*time.Second, func() bool {
		s := f.Edge(0).Status()
		return s.Rejected != nil && s.Rejected.Rev >= r1
	})
	early := f.Edge(0).Status()
	time.Sleep(300 * time.Millisecond) // observe: the rejection of the stable revision decides nothing
	st2 := f.Rollout()

	// 3. Configs carry both signatures.
	dual.Store(true)
	changeAt := time.Now()
	r3 := change(f, zone, "dualsigned")
	err3 := f.TryWaitApplied(r3, 15*time.Second)
	appliedAt := time.Now()
	noRejection("3 dual-signed change", r3)
	canary := f.Edge(0).Status()
	tr.PauseEdge(0, false)
	requirable := 0
	Eventually(t, 10*time.Second, "the not-requiring edges report "+requirableAlarm, func() error {
		requirable = 0
		for i := 1; i < 3; i++ {
			if slices.Equal(sigAlarms(f.Edge(i).Status()), []string{requirableAlarm}) {
				requirable++
			}
		}
		if requirable < 2 {
			return fmt.Errorf("%d of 2", requirable)
		}
		return nil
	})
	end := time.Now()
	tr.Stop()
	sum := Summarize(tr.Samples(start, end))

	res.KeyMetric("requests failed while adding the algorithm", "%d of %d", sum.Failed, sum.Total)
	res.KeyMetric("edges that kept serving after trusting the new algorithm", "%d of 3", reloaded)
	res.Metric("edges reporting "+unsignedAlarm+" before dual-signing", "%d of 3", unsigned)
	res.Metric("canary requiring it early", "applied %d, alarms %v, error %q", early.Applied.Rev, sigAlarms(early), clip(early.Error, 160))
	res.Metric("dual-signed change -> applied on every edge", "%s", ms(appliedAt.Sub(changeAt)))
	res.Metric("canary after the dual-signed change", "applied %d, alarms %v", canary.Applied.Rev, sigAlarms(canary))
	res.Check("requests failed", "0", sum.Failed == 0 && sum.Total > 0, "%d of %d", sum.Failed, sum.Total)
	res.Check("edges that reloaded their last-known-good trusting the new algorithm", "3 of 3", reloaded == 3, "%d", reloaded)
	res.Check("edges reporting "+unsignedAlarm, "3 of 3", unsigned == 3, "%d", unsigned)
	res.Check("canary requiring it early refuses the unsigned config, naming it", "rejected, nothing applied, lkg_untrusted",
		refused && early.Applied.Rev == 0 && strings.Contains(early.Error, alg) && slices.Equal(sigAlarms(early), []string{edge.AlarmLKGUntrusted}),
		"rejected %t, applied %d, alarms %v", refused, early.Applied.Rev, sigAlarms(early))
	res.Check("rollout while the canary refuses the stable revision", "complete", st2.Phase == rollout.PhaseComplete, "phase %s, halt %q", st2.Phase, st2.Halt)
	res.Check("dual-signed change applies on every edge", "applied", err3 == nil && canary.Applied.Rev >= r3, "%v; canary applied %d", err3, canary.Applied.Rev)
	res.Check("canary alarms after the dual-signed change", "none", len(sigAlarms(canary)) == 0, "%v", sigAlarms(canary))
	res.Check("not-requiring edges reporting "+requirableAlarm, "2 of 2", requirable == 2, "%d", requirable)
	res.Check("steps without rejection, halt or hold", "none", len(problems) == 0, "%s", orNone(problems))
}
