package replay

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR1 = Scenario{
	ID:         "R1",
	Name:       "panic path in a rarely used action",
	FaultClass: "code fault reachable only through a new config (killswitch on an execute rule)",
	Incident:   "2025-12-05 (WAF killswitch on an execute rule hit a nil reference; ~28% of HTTP requests failed)",
	Protection: "staged rollout (canary first), edge watchdog revert to LKG, rollout halt (the canary's report or the control plane's panic gate)",
	Hypotheses: "H1 (bad revision on at most 1% of requests during the exposure, with the canary cohort at O1's 1% of traffic; affected edges back on LKG within 120 s)",
}

var scR1b = Scenario{
	ID:         "R1b",
	Name:       "error path the edge watchdog cannot see",
	FaultClass: "the same config-reachable fault answering HTTP 500 (no panic, no edge error)",
	Incident:   "2025-12-05 (FL1's Lua exception answered HTTP 500)",
	Protection: "the control plane's 5xx gate (canary against the control cohort) halts at the canary and retargets it to stable",
	Hypotheses: "H1 (as R1), with the control-plane gate as the only protection",
}

// r1Canary is the share of the traffic O1 gives the canary cohort ("1 PoP,
// at most 1% of traffic"). In this harness every edge gets the same
// traffic, so the canary carries 1/edges of it; the H1 share is therefore
// also computed with the canary cohort weighted to r1Canary.
const r1Canary = 0.01

// r1Options are the knobs that make R1 and R1b differ.
type r1Options struct {
	// status, if non-zero, makes the fault answer this status instead of
	// panicking (Generations.Status).
	status int
	// plan is the normal lane's plan.
	plan []rollout.Stage
	// minRequests is the control plane's gate MinRequests.
	minRequests uint64
}

// testR1: five edges, edge 0 the canary, steady traffic to two zones on
// every edge. The fault: any generation whose policy for shop.test carries
// a killswitch (disabled managed rules on the execute rule) panics on every
// shop.test request. The change that sets the killswitch must reach the
// canary only, be reverted there by the local watchdog, and halt the
// rollout so no other edge ever builds it. The edges report every 50 ms,
// so the control plane's own panic gate can act too.
func testR1(t *testing.T, res *Result) {
	r := runR1(t, res, r1Options{plan: stagedPlan(300 * time.Millisecond)[rollout.LaneNormal], minRequests: 10})
	res.Check("canary reverted by its watchdog", "Status.Reverted from the bad revision", r.reverted != "", "%s", orNone(r.revertedList()))
}

// testR1b replays the same fault answering HTTP 500 without a panic and
// without an edge error: the edge watchdog does not see it (it judges
// panics and edge errors), so the control plane's 5xx gate (the canary's
// 5xx ratio against the control cohort's, once both served MinRequests)
// must halt the rollout at the canary stage and retarget the canary to
// the stable revision.
func testR1b(t *testing.T, res *Result) {
	// The canary bakes long enough for the gate to see MinRequests
	// requests from it (two zones at 50 requests/s, reported every 50 ms).
	plan := []rollout.Stage{
		{Name: "canary", Bake: 800 * time.Millisecond},
		{Name: "10%", Percent: 10, Bake: 200 * time.Millisecond},
		{Name: "50%", Percent: 50, Bake: 200 * time.Millisecond},
		{Name: "100%", Percent: 100},
	}
	r := runR1(t, res, r1Options{status: http.StatusInternalServerError, plan: plan, minRequests: 20})
	res.Check("halted by the control plane's 5xx gate", "halt reason \"5xx ratio ...\"", strings.HasPrefix(r.after.Halt, "5xx ratio"), "%q", r.after.Halt)
	res.Check("the canary's watchdog did not act (the gate alone protected)", "no Status.Reverted from the bad revision", r.reverted == "", "%s", orNone(r.revertedList()))
}

// r1Run is what runR1 observed, for the variant's own checks.
type r1Run struct {
	after    control.RolloutStatus
	reverted string // the canary's revert away from the bad revision ("": none)
}

func (r r1Run) revertedList() []string {
	if r.reverted == "" {
		return nil
	}
	return []string{r.reverted}
}

// runR1 replays the killswitch fault and records the checks R1 and R1b
// share.
func runR1(t *testing.T, res *Result, o r1Options) r1Run {
	const edges = 5
	gens := NewGenerations(func(_ int, cfg *edgeconfig.Config) string { return killswitchZone(cfg, "shop.test") })
	gens.Status = o.status
	env := testenv.Start(t, testenv.Options{
		Edges: edges,
		Lane:  rollout.LaneNormal,
		Control: func(c *control.Options) {
			c.RolloutPlans = map[rollout.Lane][]rollout.Stage{rollout.LaneNormal: o.plan}
			c.RolloutGate = rollout.GateOptions{ApplyTimeout: 5 * time.Second, MinRequests: o.minRequests}
		},
		// Report every 50 ms, well within a bake, so that the control
		// plane's gate sees the canary's counters while it bakes.
		Edge: withChaos(gens, true, func(_ int, e *edge.Options) { e.ReportInterval = 50 * time.Millisecond }),
	})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	shop, _ := Site(env, "shop.test", origin, map[string]any{"security": map[string]any{"waf": map[string]any{"mode": "block"}}})
	_, rev := Site(env, "news.test", origin, nil)
	env.WaitApplied(rev)
	for _, e := range env.Edges() {
		e.WaitLKG(rev) // the watchdog's revert target
	}

	cs := envClients(t, env)
	warm := time.Now()
	tr := steady(t, cs, []string{"shop.test", "news.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, edges, warm, 5)

	before := rolloutOf(t, env.Control.Service)
	stable := before.Stable
	start := time.Now()
	bad := env.Call("PATCH", "/api/v1/zones/"+shop+"/settings",
		map[string]any{"security": map[string]any{"waf": map[string]any{"disabled": []string{"sensitive-dumps"}}}}, nil)

	halted, haltAt := WaitUntil(15*time.Second, func() bool {
		st := rolloutOf(t, env.Control.Service)
		return st.Phase == rollout.PhaseHalted && st.Candidate >= bad
	})
	back, backAt := WaitUntil(15*time.Second, func() bool {
		for _, r := range appliedRevs(env) {
			if r >= bad {
				return false
			}
		}
		return !gens.FirstFault().IsZero()
	})
	// Observe for longer than the rest of the plan would take, to see
	// whether any other edge builds the bad revision after all.
	observe := time.Second
	for _, st := range o.plan[1:] {
		observe += st.Bake
	}
	time.Sleep(observe)
	end := time.Now()
	tr.Stop()

	after := rolloutOf(t, env.Control.Service)
	isBad := func(st *GenStats) bool { return st.PanicZone != "" }
	builtBad := gens.Edges(isBad)
	badByEdge := gens.RequestsByEdge(isBad)
	var badReqs, panics, failures uint64
	for _, n := range badByEdge {
		badReqs += n
	}
	for _, st := range gens.All() {
		panics += st.Panics.Load()
		failures += st.Failures.Load()
	}
	firstFault := gens.FirstFault()
	// Read after the halt (which sends every edge the stable revision) and
	// the observation window: which edges are still targeted with or run
	// the bad revision then. Which edges ever built it is builtBad.
	var targeted []string
	for _, e := range after.Edges {
		if e.Target >= bad || e.Applied.Rev >= bad {
			targeted = append(targeted, e.EdgeID)
		}
	}
	var run r1Run
	run.after = after
	if st := env.Edge(0).Status(); st.Reverted != nil && st.Reverted.From.Rev >= bad {
		run.reverted = fmt.Sprintf("%d -> %d (%s)", st.Reverted.From.Rev, st.Reverted.To.Rev, st.Reverted.Reason)
	}

	// H1's share is measured over the exposure: from the change until
	// every edge is back on the stable revision. Every edge gets the same
	// traffic here, so the canary carries 1/edges of it (raw share); O1
	// sizes the canary cohort at 1% of the traffic, so the share is also
	// computed with each edge's own share of bad answers weighted by its
	// cohort's traffic (canary 1%, the other edges 99% between them).
	exposureEnd := end
	if back {
		exposureEnd = backAt
	}
	exposure := tr.Samples(start, exposureEnd)
	perEdge := make([]int, edges)
	for _, s := range exposure {
		if s.Edge < edges {
			perEdge[s.Edge]++
		}
	}
	rawShare := 0.0
	if len(exposure) > 0 {
		rawShare = float64(badReqs) / float64(len(exposure))
	}
	weighted := 0.0
	for i := range edges {
		w := (1 - r1Canary) / float64(edges-1)
		if i == 0 {
			w = r1Canary
		}
		weighted += w * edgeShare(badByEdge[i], perEdge[i])
	}
	revert := time.Duration(0)
	if back && !firstFault.IsZero() {
		revert = backAt.Sub(firstFault)
	}
	kind := "panic"
	if o.status != 0 {
		kind = fmt.Sprintf("%d answer", o.status)
	}

	res.KeyMetric("edges that built the bad revision", "%d of %d (%s)", len(builtBad), edges, pct(float64(len(builtBad)), edges))
	res.KeyMetric("requests answered by the bad revision during the exposure", "%d of %d (%s raw; %s with the canary cohort at 1%% of traffic)",
		badReqs, len(exposure), pct(rawShare, 1), pct(weighted, 1))
	res.KeyMetric("first fault -> every edge on stable", "%s", msIf(back, revert))
	res.Metric("exposure (change -> every edge back on stable)", "%s; requests per edge %v; bad-revision answers per edge %v",
		msIf(back, exposureEnd.Sub(start)), perEdge, badByEdge)
	res.Metric("canary's own requests answered by the bad revision during the exposure", "%d of %d (%s)",
		badByEdge[0], perEdge[0], pct(edgeShare(badByEdge[0], perEdge[0]), 1))
	res.Metric("injected faults", "%d panics (recovered), %d error answers", panics, failures)
	res.Metric("change -> rollout halted", "%s", msIf(halted, haltAt.Sub(start)))
	res.Metric("halt reason", "%s (%s)", after.Halt, haltLayer(after.Halt))
	res.Metric("canary watchdog revert", "%s", orNone(run.revertedList()))
	all := Summarize(tr.Samples(start, end))
	res.Metric("requests from the change to "+ms(observe)+" after every edge was back", "%d, failed %d, by status %v", all.Total, all.Failed, all.ByStatus)
	res.Metric("stable before / after", "%d / %d (bad revision %d)", stable, after.Stable, bad)

	res.Check("edges that built the bad revision", "only the canary (1 of 5)", slices.Equal(builtBad, []int{0}), "%v", builtBad)
	res.Check("edges other than the canary targeted with or running the bad revision after the halt", "0", len(targeted) == 0 || slices.Equal(targeted, []string{env.Edge(0).ID()}), "%v", targeted)
	res.Check("rollout halted", "halted", halted, "phase %s, halt %q", after.Phase, after.Halt)
	res.Check("the fault was injected", "at least one "+kind, !firstFault.IsZero(), "%d panics, %d error answers", panics, failures)
	res.Check("share of requests answered by the bad revision during the exposure, canary cohort at 1% of traffic (H1)", "<= 1%",
		back && len(exposure) > 0 && weighted <= 0.01, "%s (canary's own share %s, weighted %.2f)",
		pct(weighted, 1), pct(edgeShare(badByEdge[0], perEdge[0]), 1), r1Canary)
	res.Soft("share of requests answered by the bad revision during the exposure, this harness's traffic (H1 unweighted)", "<= 1%",
		back && len(exposure) > 0 && rawShare <= 0.01,
		"%s (%d of %d): not testable with equal traffic per edge, where the canary carries %s of the requests",
		pct(rawShare, 1), badReqs, len(exposure), pct(1, edges))
	res.Check("first fault -> every edge back on stable (H1)", "<= 120 s", back && revert <= 120*time.Second, "%s", msIf(back, revert))
	return run
}

// edgeShare is bad/total, at most 1 (a bad answer whose sample started
// before the exposure counts in bad but not in total), and 1 when the edge
// answered bad requests but none was sampled.
func edgeShare(bad uint64, total int) float64 {
	switch {
	case bad == 0:
		return 0
	case total == 0:
		return 1
	}
	return min(1, float64(bad)/float64(total))
}

// haltLayer names the protection that raised a halt reason.
func haltLayer(reason string) string {
	switch {
	case strings.HasPrefix(reason, "rejected by"), strings.HasPrefix(reason, "reverted by"):
		return "the edge's own report (watchdog revert or rejection)"
	case strings.HasPrefix(reason, "panics on"):
		return "the control plane's panic gate"
	case strings.HasPrefix(reason, "5xx ratio"):
		return "the control plane's 5xx gate"
	case strings.HasPrefix(reason, "apply timeout"):
		return "the control plane's apply timeout"
	case reason == "":
		return "not halted"
	}
	return "other"
}
