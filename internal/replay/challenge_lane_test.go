package replay

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// challengeTXT asks edge i's DNS for the TXT records of name.
func challengeTXT(f *Fleet, i int, name string) ([]string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	m.RecursionDesired = false
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	in, _, err := c.Exchange(m, f.Edge(i).Addrs().DNS)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range in.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

// dnsSolver returns the control plane's dns-01 solver.
func dnsSolver(t *testing.T, f *Fleet) certs.BatchSolver {
	t.Helper()
	for _, s := range f.Control().Service.Solvers() {
		if s.Type() == "dns-01" {
			return s.(certs.BatchSolver)
		}
	}
	t.Fatal("no dns-01 solver")
	return nil
}

// presentInBackground runs PresentAll for one dns-01 challenge; the
// channel receives its result. The call is cancelled when the test ends.
func presentInBackground(t *testing.T, sv certs.BatchSolver, domain, value string) <-chan error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	out := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		out <- sv.PresentAll(ctx, []certs.Challenge{{Type: "dns-01", Domain: domain, Value: value}})
	}()
	t.Cleanup(func() { cancel(); <-finished })
	return out
}

// TestChallengeLaneUnderNormalBakes (ACME-1, end to end over HTTP-polling
// edges): with the normal lane baking 10 minutes at its canary, a revision
// of ACME challenge material only reaches every edge's DNS in seconds, so
// the solver's wait (and the CA's validation) does not wait for a bake. A
// revision that also carries a record change takes the normal lane: only
// the canary runs it while it bakes, and the challenge it carries is not
// on the other edges.
func TestChallengeLaneUnderNormalBakes(t *testing.T) {
	if testing.Short() {
		t.Skip("starts and restarts a fleet")
	}
	f := StartFleet(t, FleetOptions{
		Edges: 3,
		DNS:   true,
		Control: func(o *control.Options) {
			o.RolloutLane = rollout.LaneNormal
			o.RolloutPlans = canaryPlan(100 * time.Millisecond) // a quick setup
			o.RolloutSeedWait = 300 * time.Millisecond
		},
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			if i == 0 {
				cfg.Cohort = rollout.CohortCanary
			}
		},
	})
	zone, rev := Site(f, "acme.test", f.Origin(okHandler("origin")), nil)
	f.WaitApplied(rev, 15*time.Second)

	// From now on a normal rollout bakes 10 minutes at its canary.
	f.RestartControl(func(o *control.Options) { o.RolloutPlans = canaryPlan(10 * time.Minute) })
	Eventually(t, 15*time.Second, "the stable revision restored after the restart", func() error {
		if st := f.Rollout(); st.Phase != rollout.PhaseComplete || st.Stable < rev {
			return fmt.Errorf("rollout %s stable %d", st.Phase, st.Stable)
		}
		return nil
	})
	f.WaitLive()

	start := time.Now()
	done := presentInBackground(t, dnsSolver(t, f), "acme.test", "first-challenge")
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("PresentAll: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the challenge did not reach every edge within 30s (rollout %+v)", f.Rollout().RolloutState)
	}
	took := time.Since(start)
	for i := range f.Edges() {
		txt, err := challengeTXT(f, i, "_acme-challenge.acme.test")
		if err != nil || len(txt) != 1 || txt[0] != "first-challenge" {
			t.Fatalf("edge %d answers _acme-challenge TXT %q (%v)", i, txt, err)
		}
	}
	Eventually(t, 10*time.Second, "the challenge revision's rollout complete", func() error {
		if st := f.Rollout(); st.Lane != rollout.LaneChallenge || st.Phase != rollout.PhaseComplete {
			return fmt.Errorf("lane %s phase %s, want the challenge lane, complete", st.Lane, st.Phase)
		}
		return nil
	})
	t.Logf("challenge-only revision on every edge's DNS %s after it was presented (a normal rollout bakes 10m at its canary)", took.Round(time.Millisecond))

	// A record change with a challenge: the normal lane.
	recRev := f.Call("POST", "/api/v1/zones/"+zone+"/dns_records", model.Record{Name: "api", Type: "A", Content: "192.0.2.77"}, nil)
	Eventually(t, 10*time.Second, "the record change rolling on the normal lane", func() error {
		if st := f.Rollout(); st.Candidate < recRev || st.Lane != rollout.LaneNormal || st.Phase != rollout.PhaseRolling {
			return fmt.Errorf("rollout %s candidate %d lane %s", st.Phase, st.Candidate, st.Lane)
		}
		return nil
	})
	mixed := presentInBackground(t, dnsSolver(t, f), "www.acme.test", "second-challenge")
	time.Sleep(2 * time.Second)
	select {
	case err := <-mixed:
		t.Fatalf("PresentAll returned (%v) although the challenge rides with a record change that bakes at the canary", err)
	default:
	}
	for i := 1; i < f.Edges(); i++ {
		if txt, err := challengeTXT(f, i, "_acme-challenge.www.acme.test"); err != nil || len(txt) != 0 {
			t.Fatalf("edge %d (not the canary) answers the second challenge %q (%v) while its record change bakes", i, txt, err)
		}
		if got := f.Edge(i).Status().Applied.Rev; got >= recRev {
			t.Fatalf("edge %d runs revision %d, which has the record change of %d, before the canary's bake", i, got, recRev)
		}
	}
	st := f.Rollout()
	if st.Lane != rollout.LaneNormal || st.StageName != "canary" {
		t.Fatalf("mixed revision: lane %s stage %q, want normal, canary", st.Lane, st.StageName)
	}
	t.Logf("challenge with a record change: lane %s, stage %s, candidate %d, deferred %d", st.Lane, st.StageName, st.Candidate, st.Deferred)
}
