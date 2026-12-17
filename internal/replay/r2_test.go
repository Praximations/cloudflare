package replay

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR2 = Scenario{
	ID:         "R2",
	Name:       "generated artifact grows past the guard",
	FaultClass: "generated data file multiplies in size",
	Incident:   "2025-11-18 (bot-management feature file doubled; edges crashed on load)",
	Protection: "diff-magnitude guard holds the change for approval; approval starts a staged rollout",
	Hypotheses: "H2 (held before any edge receives it; growth past the guard's limits, not H2's doubling)",
}

var scR2b = Scenario{
	ID:         "R2b",
	Name:       "generated artifact doubles (default guard limits)",
	FaultClass: "a generated data file doubles in size",
	Incident:   "2025-11-18 (the feature file doubled)",
	Protection: "diff-magnitude guard at its defaults (grow rule: x2.0 or more, for a section above 1 MiB and for a generated artifact above 64 KiB or 50 rows)",
	Hypotheses: "H2 (100% of size doublings held before any edge receives them)",
}

var scR2c = Scenario{
	ID:         "R2c",
	Name:       "one generated list doubles among others",
	FaultClass: "one generated artifact doubles next to larger artifacts of the same kind",
	Incident:   "2025-11-18 (one feature file among the generated artifacts doubled)",
	Protection: "diff-magnitude guard per generated artifact (each list is measured on its own, not only in the 'lists' and 'list_items' sections)",
	Hypotheses: "H2 (100% of size doublings held before any edge receives them)",
}

// botItems returns n distinct list items of about size bytes ("feature
// rows" of a generated bot-management list).
func botItems(n, size int) []string {
	out := make([]string, n)
	for i := range out {
		head := fmt.Sprintf("bot-feature-%06d-", i)
		out[i] = head + strings.Repeat("f", max(0, size-len(head)))
	}
	return out
}

// r2Env starts five edges on the normal lane (edge 0 the canary) with a
// zone whose firewall rules reference generated string lists (one per
// entry of lists: name -> items). It returns the env, the generations
// recorder, the list IDs by name and the last revision.
func r2Env(t *testing.T, bake time.Duration, lists map[string][]string) (*testenv.Env, *Generations, map[string]string, uint64) {
	t.Helper()
	gens := NewGenerations(nil)
	env := testenv.Start(t, testenv.Options{
		Edges: 5,
		Lane:  rollout.LaneNormal,
		Control: func(o *control.Options) {
			o.RolloutPlans = stagedPlan(bake)
			o.RolloutGate = rollout.GateOptions{ApplyTimeout: 5 * time.Second}
		},
		Edge: withChaos(gens, true, nil),
	})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	zone, _ := Site(env, "bots.test", origin, nil)
	ids := map[string]string{}
	var rules []model.Rule
	for _, name := range slices.Sorted(maps.Keys(lists)) {
		items := lists[name]
		var l model.List
		env.Call("POST", "/api/v1/lists", map[string]any{"name": name, "kind": "string", "items": items}, &l)
		ids[name] = l.ID
		rules = append(rules, model.Rule{ID: "deny-" + strings.ReplaceAll(name, "_", "-"), Expression: "http.user_agent in $" + name, Action: "block"})
	}
	rev := env.Call("PUT", "/api/v1/zones/"+zone+"/rulesets/firewall", map[string]any{"rules": rules}, nil)
	env.WaitApplied(rev)
	return env, gens, ids, rev
}

// putList replaces the items of list id and returns the revision.
func putList(env *testenv.Env, id, name string, items []string) uint64 {
	return env.Call("PUT", "/api/v1/lists/"+id, map[string]any{"name": name, "kind": "string", "items": items}, nil)
}

// waitProposed waits until the rollout's candidate is rev or later and
// returns the status (it fails the test after 10s).
func waitProposed(t *testing.T, env *testenv.Env, rev uint64) control.RolloutStatus {
	t.Helper()
	var st control.RolloutStatus
	Eventually(t, 10*time.Second, fmt.Sprintf("revision %d proposed", rev), func() error {
		st = rolloutOf(t, env.Control.Service)
		if st.Candidate < rev || st.Phase == rollout.PhaseIdle {
			return fmt.Errorf("rollout %s candidate %d stable %d", st.Phase, st.Candidate, st.Stable)
		}
		return nil
	})
	return st
}

// testR2: a generated list of 500 rows (~300 KB) referenced by a firewall
// rule is replaced by one 4x as large (~1.2 MB: past the default grow
// guard, x3 above 1 MiB). The change must be held with no edge receiving
// it; approval must then roll it out in stages, canary first.
func testR2(t *testing.T, res *Result) {
	const bake = 300 * time.Millisecond
	env, gens, ids, _ := r2Env(t, bake, map[string][]string{"bot_features": botItems(500, 600)})
	before := rolloutOf(t, env.Control.Service)

	start := time.Now()
	big := putList(env, ids["bot_features"], "bot_features", botItems(2000, 600))
	st := waitProposed(t, env, big)
	heldOK := st.Phase == rollout.PhaseHeld
	res.Metric("held for", "%s", held(st))
	// Observation window while held: nobody may build it.
	observe := time.Second
	time.Sleep(observe)
	st = rolloutOf(t, env.Control.Service)
	builtWhileHeld := gens.Edges(func(g *GenStats) bool { return g.Rev >= big })
	var targetedWhileHeld int
	for _, e := range st.Edges {
		if e.Target >= big {
			targetedWhileHeld++
		}
	}
	res.KeyMetric("edges that received the held change before approval", "%d of 5", len(builtWhileHeld))
	res.Check("change held by the guard", "held (grow)", heldOK && st.Phase == rollout.PhaseHeld, "phase %s, %s", st.Phase, held(st))
	res.Check("edges that built the held revision before approval", "0", len(builtWhileHeld) == 0, "%v (observed %s)", builtWhileHeld, ms(observe))
	res.Check("edges targeted with the held revision after "+ms(observe)+" held (before approval)", "0", targetedWhileHeld == 0, "%d", targetedWhileHeld)
	res.StopIfGap(t)

	approveAt := time.Now()
	env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": st.Candidate}, nil)
	env.WaitApplied(st.Candidate)
	done := time.Now()
	canary := gens.FirstBuilt(0, st.Candidate)
	var order []string
	staged := !canary.IsZero()
	for i := range 5 {
		at := gens.FirstBuilt(i, st.Candidate)
		order = append(order, fmt.Sprintf("edge-%d +%s", i, ms(at.Sub(approveAt))))
		if i > 0 && (at.IsZero() || at.Sub(canary) < bake-50*time.Millisecond) {
			staged = false
		}
	}
	res.KeyMetric("approval -> every edge", "%s", ms(done.Sub(approveAt)))
	res.Metric("first build after approval", "%s", strings.Join(order, ", "))
	res.Metric("change -> held", "%s", ms(approveAt.Sub(start)-observe))
	res.Metric("stable before", "%d (held candidate %d)", before.Stable, st.Candidate)
	res.Check("after approval: canary first, others after its bake", "staged", staged, "%s", strings.Join(order, ", "))
}

// testR2b: the Nov 18 shape under the default guard limits: a generated
// list doubles. Each size is replayed in its own platform whose zone
// references that list only, so the guard's "lists" and "list_items"
// sections are the list itself: a small list (60 -> 120 rows, a few KB,
// like a feature file) and a large one (1,000 -> 2,000 rows of 600 B, 0.6
// -> 1.2 MB). H2 asks for every doubling to be held before any edge
// receives it, here by the grow rule. The guard's verdict on the same
// change under strict limits (x1.5, no byte floor) is recorded for
// comparison with the defaults.
func testR2b(t *testing.T, res *Result) {
	const bake = 150 * time.Millisecond
	cases := []struct {
		name, list string
		before     []string
		after      []string
	}{
		{"small list alone 60 -> 120 rows (~4 KB -> ~8 KB)", "bot_small", botItems(60, 64), botItems(120, 64)},
		{"large list alone 1,000 -> 2,000 rows (~0.6 MB -> ~1.2 MB)", "bot_large", botItems(1000, 600), botItems(2000, 600)},
	}
	for _, c := range cases {
		env, gens, ids, _ := r2Env(t, bake, map[string][]string{c.list: c.before})
		r2Double(t, res, env, gens, c.name, ids[c.list], c.list, c.after)
	}
}

// testR2c: two generated lists in one zone, a small one (60 rows of 64 B)
// and a large one (1,000 rows of 600 B); the small one doubles. In the
// "lists" and "list_items" sections, which sum every list, that is a
// growth of under 1%, below any factor; the guard must hold it on the
// list's own measure (a per-artifact grow violation).
func testR2c(t *testing.T, res *Result) {
	const bake = 150 * time.Millisecond
	env, gens, ids, _ := r2Env(t, bake, map[string][]string{
		"bot_small": botItems(60, 64),
		"bot_large": botItems(1000, 600),
	})
	r2Double(t, res, env, gens, "small list 60 -> 120 rows next to a 1,000-row list", ids["bot_small"], "bot_small", botItems(120, 64))
}

// r2Double replaces list id (name) by items on env's normal lane, records
// whether the change was held before any edge received it (approving it
// if so, so that the platform ends converged), and records the guard's
// verdict on the same change under strict limits (x1.5, no byte floor).
func r2Double(t *testing.T, res *Result, env *testenv.Env, gens *Generations, label, id, name string, items []string) {
	t.Helper()
	prevV := env.Edge(0).Status().Applied
	prev := env.Control.Hub.Retained(prevV)
	rev := putList(env, id, name, items)
	st := waitProposed(t, env, rev)
	isHeld := st.Phase == rollout.PhaseHeld
	// Counted when the proposal is seen, before the harness approves a held
	// candidate (a candidate that is not held reaches the edges unapproved).
	builtAtProposal := gens.Edges(func(g *GenStats) bool { return g.Rev >= st.Candidate })
	if isHeld {
		env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": st.Candidate}, nil)
	}
	env.WaitApplied(st.Candidate)
	reached := gens.Edges(func(g *GenStats) bool { return g.Rev >= st.Candidate })
	next := env.Control.Hub.Retained(env.Edge(0).Status().Applied)
	if isHeld {
		res.KeyMetric(label, "held; edges that built it before the approval: %d of 5", len(builtAtProposal))
	} else {
		res.KeyMetric(label, "not held; edges that built it without an approval: %d of 5", len(reached))
	}
	res.Metric(label+": guard sections", "%s", sectionGrowth(prev, next, "lists", "list_items", "total"))
	res.Metric(label+": guard with strict limits (x1.5, no byte floor) on the same change", "%s", strictVerdict(prev, next))
	res.Check("doubling held: "+label, "held when proposed; built by no edge before the approval", isHeld && len(builtAtProposal) == 0,
		"phase %s (%s); edges that had built it before the approval: %d of 5", st.Phase, held(st), len(builtAtProposal))
	res.Check("held by the grow rule on the list itself: "+label, "a grow violation of list "+name, heldFor(st, rollout.RuleGrow, name),
		"%s", held(st))
}

// heldFor reports whether st holds its candidate for rule (on artifact,
// when not "").
func heldFor(st control.RolloutStatus, rule, artifact string) bool {
	return st.Phase == rollout.PhaseHeld && slices.ContainsFunc(st.Held, func(v rollout.Violation) bool {
		return v.Rule == rule && (artifact == "" || v.Artifact == artifact)
	})
}

// strictLimits hold any section growing more than x1.5, whatever its size.
var strictLimits = rollout.Limits{MaxGrowFactor: 1.5, MinGrowBytes: -1}

// strictVerdict returns what rollout.Check with strictLimits says about the
// change from prev to next.
func strictVerdict(prev, next *edgeconfig.Config) string {
	if prev == nil || next == nil {
		return "not measured (config no longer retained)"
	}
	var parts []string
	for _, v := range rollout.Check(prev, next, strictLimits) {
		parts = append(parts, v.Message)
	}
	if len(parts) == 0 {
		return "not held"
	}
	return "held for " + strings.Join(parts, "; ")
}

// sectionGrowth formats the guard's measure of sections from prev to next.
func sectionGrowth(prev, next *edgeconfig.Config, sections ...string) string {
	if prev == nil || next == nil {
		return "not measured (config no longer retained)"
	}
	ps, ns := rollout.Stats(prev), rollout.Stats(next)
	var parts []string
	for _, name := range sections {
		p, n := ps[name], ns[name]
		f := 0.0
		if p.Bytes > 0 {
			f = float64(n.Bytes) / float64(p.Bytes)
		}
		parts = append(parts, fmt.Sprintf("%s %d B -> %d B (x%.3f), %d -> %d items", name, p.Bytes, n.Bytes, f, p.Items, n.Items))
	}
	return strings.Join(parts, "; ")
}
