package e2e

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestFeatureRolloutApproveAbort drives the staged rollout through the API
// with two edges (edge 0 in the canary cohort) and a two-stage plan:
//
//   - a change that shrinks a large section (an IP list from 12 items to 3)
//     is held: no edge is served it, the visitors it would unblock stay
//     blocked, and approving another revision is a conflict; POST approve
//     rolls it out and every edge serves it;
//   - a change first targets only the canary (the rollout status shows the
//     canary stage with edge 1 still on the stable revision); with the
//     second stage unable to finish (edge 1 stopped), it reaches only the
//     canary; POST abort halts it and the canary goes back to the stable
//     revision (its target and its behaviour revert);
//   - halts are sticky: the next change is held until approved, and then
//     every edge serves it (with the aborted change it still carries).
func TestFeatureRolloutApproveAbort(t *testing.T) {
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		Lane:  rollout.LaneNormal,
		Control: func(o *control.Options) {
			o.RolloutPlans = map[rollout.Lane][]rollout.Stage{rollout.LaneNormal: {
				{Name: "canary", Percent: 0}, {Name: "everyone", Percent: 100},
			}}
		},
		Edge: func(i int, c *assemble.EdgeConfig) {
			if i == 0 {
				c.Cohort = "canary"
			}
		},
	})
	origin := env.Origin(text("ok"))
	zone := webSite(t, env, "rollout.test", nil, origin)
	// Certificate issuance publishes revisions of its own; let it finish so
	// that the held candidate below stays the one this test made.
	env.WaitCertificate(zone.ID, "www.rollout.test")

	items := []string{"127.0.1.0/24"}
	for i := 1; i <= 11; i++ {
		items = append(items, fmt.Sprintf("198.51.100.%d", i))
	}
	var list model.List
	env.Call("POST", "/api/v1/lists", map[string]any{"name": "blocked", "kind": "ip", "items": items}, &list)
	env.WaitApplied(putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "block-listed", Expression: `ip.src in $blocked`, Action: "block"}))

	const page, secret = "http://www.rollout.test/", "http://www.rollout.test/secret"
	b := []*http.Client{env.HTTPClientFrom(0, visitorB), env.HTTPClientFrom(1, visitorB)}
	for i := range b {
		expectBlocked(t, fmt.Sprintf("listed visitor on edge %d", i), send(t, b[i], visit{url: page}), http.StatusForbidden, "block-listed")
		expectOrigin(t, fmt.Sprintf("other visitor on edge %d", i), send(t, env.HTTPClient(i), visit{url: page}), "ok")
	}

	// waitPhase waits until the rollout is in phase with a candidate of at
	// least rev, and returns the status.
	waitPhase := func(phase rollout.Phase, rev uint64) control.RolloutStatus {
		t.Helper()
		var st control.RolloutStatus
		env.Eventually(fmt.Sprintf("rollout %s with candidate >= %d", phase, rev), func() error {
			st = rolloutStatus(t, env)
			if st.Phase != phase || st.Candidate < rev {
				return fmt.Errorf("phase %s candidate %d stable %d held %v", st.Phase, st.Candidate, st.Stable, st.Held)
			}
			return nil
		})
		return st
	}
	applied := func(i int) uint64 { return env.Edge(i).Status().Applied.Rev }

	// 1. A big shrink is held until approved.
	r := env.Do("PUT", "/api/v1/lists/"+list.ID, map[string]any{"name": "blocked", "kind": "ip", "items": items[9:]})
	if r.Status != http.StatusOK || r.Rev == 0 {
		t.Fatalf("PUT list: %d %s", r.Status, r.Body)
	}
	st := waitPhase(rollout.PhaseHeld, r.Rev)
	held := st.Candidate
	if !strings.Contains(fmt.Sprint(st.Held), "list_items") {
		t.Errorf("held for %+v; want a list_items violation", st.Held)
	}
	for i := range b {
		if applied(i) >= held {
			t.Errorf("edge %d applied %d while %d is held", i, applied(i), held)
		}
		expectBlocked(t, fmt.Sprintf("held change, edge %d", i), send(t, b[i], visit{url: page}), http.StatusForbidden, "block-listed")
	}
	for _, e := range st.Edges {
		if e.Target >= held {
			t.Errorf("edge %s is targeted at %d while %d is held", e.EdgeID, e.Target, held)
		}
	}
	if r := env.Do("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": held - 1}); r.Status != http.StatusConflict {
		t.Errorf("approve another revision: %d %s; want 409", r.Status, r.Body)
	}
	env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": held}, nil)
	env.WaitApplied(held)
	for i := range b {
		expectOrigin(t, fmt.Sprintf("approved change, edge %d", i), send(t, b[i], visit{url: page}), "ok")
	}
	var stable uint64
	env.Eventually("the approved candidate completes", func() error {
		st := rolloutStatus(t, env)
		if st.Phase != rollout.PhaseComplete || st.Stable < held {
			return fmt.Errorf("phase %s stable %d", st.Phase, st.Stable)
		}
		stable = st.Stable
		return nil
	})

	// 2. The canary stage targets only the canary, and abort reverts it.
	// Both edges are stopped (the control plane still counts them live):
	// the canary stage, which has no bake, cannot pass while the canary
	// does not run the candidate, so the test sees it; once the canary is
	// back and runs the candidate, the second stage cannot finish.
	env.StopEdge(1)
	env.StopEdge(0)
	rev := putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "block-listed", Expression: `ip.src in $blocked`, Action: "block"},
		model.Rule{ID: "block-secret", Expression: `http.path == "/secret"`, Action: "block"})
	// The Hub serves a candidate once it is in its view, a moment after the
	// controller starts rolling it.
	canary := env.Edge(0).ID()
	env.Eventually("the Hub serves the canary the rolling candidate", func() error {
		st = rolloutStatus(t, env)
		for _, e := range st.Edges {
			if st.Phase == rollout.PhaseRolling && st.Candidate >= rev && e.EdgeID == canary && e.Target == st.Candidate {
				return nil
			}
		}
		return fmt.Errorf("phase %s candidate %d, edges %+v", st.Phase, st.Candidate, st.Edges)
	})
	candidate := st.Candidate
	if st.Stage != 0 || st.StageName != "canary" || st.Targets != 1 || len(st.Edges) != 2 {
		t.Errorf("rolling %d: stage %d %q targets %d of %d edges; want the canary stage targeting 1 of 2", candidate, st.Stage, st.StageName, st.Targets, len(st.Edges))
	}
	for _, e := range st.Edges {
		if e.EdgeID != canary && e.Target != stable {
			t.Errorf("canary stage: edge %s (cohort %q) targets %d, want the stable %d (candidate %d)", e.EdgeID, e.Cohort, e.Target, stable, candidate)
		}
	}
	env.StartEdge(0)
	env.Eventually("the canary runs the candidate", func() error {
		if applied(0) < candidate {
			return fmt.Errorf("canary applied %d", applied(0))
		}
		return nil
	})
	c := env.HTTPClient(0)
	expectBlocked(t, "candidate on the canary", send(t, c, visit{url: secret}), http.StatusForbidden, "block-secret")
	if r := env.Do("POST", "/api/v1/config/rollout/abort", map[string]any{"rev": candidate + 1}); r.Status != http.StatusConflict {
		t.Errorf("abort another revision: %d %s; want 409", r.Status, r.Body)
	}
	env.Call("POST", "/api/v1/config/rollout/abort", map[string]any{"rev": candidate}, nil)
	env.Eventually("the canary back on the stable revision", func() error {
		if applied(0) != stable {
			return fmt.Errorf("canary applied %d, stable is %d", applied(0), stable)
		}
		return nil
	})
	st = rolloutStatus(t, env)
	if st.Phase != rollout.PhaseHalted || st.Halt == "" {
		t.Errorf("after abort: phase %s halt %q", st.Phase, st.Halt)
	}
	for _, e := range st.Edges {
		if e.Target != stable {
			t.Errorf("after abort edge %s targets %d, want the stable %d", e.EdgeID, e.Target, stable)
		}
	}
	expectOrigin(t, "aborted change on the canary", send(t, c, visit{url: secret}), "ok")
	if r := env.Do("POST", "/api/v1/config/rollout/abort", nil); r.Status != http.StatusConflict {
		t.Errorf("abort with nothing in flight: %d %s; want 409", r.Status, r.Body)
	}

	// 3. Halts are sticky: the next revision waits for approval.
	env.StartEdge(1)
	_, rev = env.CreateRecord(zone.ID, model.Record{Name: "extra", Type: "A", Content: "192.0.2.55"})
	st = waitPhase(rollout.PhaseHeld, rev)
	if applied(0) != stable {
		t.Errorf("canary applied %d while %d is held after a halt", applied(0), st.Candidate)
	}
	expectOrigin(t, "held after a halt", send(t, c, visit{url: secret}), "ok")
	env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": st.Candidate}, nil)
	env.WaitApplied(st.Candidate)
	for i := range b {
		expectBlocked(t, fmt.Sprintf("approved after the halt, edge %d", i), send(t, env.HTTPClient(i), visit{url: secret}), http.StatusForbidden, "block-secret")
	}
}
