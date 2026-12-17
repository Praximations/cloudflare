package replay

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR3a = Scenario{
	ID:         "R3a",
	Name:       "empty selectors and bulk deletes at the API",
	FaultClass: "automation sends an empty selector that a bulk endpoint reads as 'all'",
	Incident:   "2026-02-20 (BYOIP cleanup: an empty pending_delete value selected every prefix)",
	Protection: "the API rejects empty selectors and has no collection-wide delete",
	Hypotheses: "H2 and H9 (empty selector blocked in 100% of trials)",
}

var scR3b = Scenario{
	ID:         "R3b",
	Name:       "mass deletion one by one (fast)",
	FaultClass: "a script deletes most zones through single-object calls",
	Incident:   "2026-02-20 (BYOIP prefixes withdrawn by a cleanup task)",
	Protection: "diff-magnitude guard (shrink > 20% of a section holds the snapshot)",
	Hypotheses: "O2's approach (hold when more than Y% of zones would be deleted); a mass delete is not one of H2's or H9's listed kinds",
}

var scR3c = Scenario{
	ID:         "R3c",
	Name:       "mass deletion one by one (paced)",
	FaultClass: "the same deletions, each waiting for the previous rollout to finish",
	Incident:   "2026-02-20 (a cleanup task running for a while)",
	Protection: "change budget over time (O9): a section may not fall more than 20% below its peak in the stable revisions of the last hour without approval",
	Hypotheses: "O9's approach (change budgets cap the rate of change); a paced mass delete is not one of H9's three classes",
}

// testR3a probes every bulk or selector-taking write endpoint with an
// empty selector, and every collection with DELETE. Each must be refused
// (4xx) and the store must not change.
func testR3a(t *testing.T, res *Result) {
	env := testenv.Start(t, testenv.Options{})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	zone, rev := Site(env, "probe.test", origin, nil)
	var list model.List
	env.Call("POST", "/api/v1/lists", map[string]any{"name": "blocked", "kind": "ip", "items": []string{"198.51.100.7"}}, &list)
	env.WaitApplied(rev)
	z := "/api/v1/zones/" + zone
	probes := []struct {
		method, path string
		body         any
	}{
		{"POST", z + "/purge_cache", map[string]any{}},
		{"POST", z + "/purge_cache", map[string]any{"urls": []string{}}},
		{"POST", z + "/purge_cache", map[string]any{"hosts": []string{}}},
		{"POST", z + "/purge_cache", map[string]any{"prefixes": []string{}}},
		{"POST", z + "/purge_cache", map[string]any{"tags": []string{}}},
		{"POST", z + "/purge_cache", map[string]any{"purge_everything": false}},
		{"POST", z + "/purge_cache", map[string]any{"urls": []string{""}}},
		{"POST", "/api/v1/lists/" + list.ID + "/items", map[string]any{}},
		{"POST", "/api/v1/lists/" + list.ID + "/items", map[string]any{"add": []string{}, "remove": []string{}}},
		{"POST", "/api/v1/lists/" + list.ID + "/items", map[string]any{"remove": []string{""}}},
		{"DELETE", "/api/v1/zones", nil},
		{"DELETE", "/api/v1/zones/", nil},
		{"DELETE", z + "/dns_records", nil},
		{"DELETE", z + "/dns_records/", nil},
		{"DELETE", z + "/routes", nil},
		{"DELETE", z + "/certificates", nil},
		{"DELETE", z + "/rulesets", nil},
		{"DELETE", z + "/service_tokens", nil},
		{"DELETE", "/api/v1/pools", nil},
		{"DELETE", "/api/v1/lists", nil},
		{"DELETE", "/api/v1/tunnels", nil},
		{"DELETE", "/api/v1/nodes", nil},
		{"DELETE", "/api/v1/join_tokens", nil},
		{"POST", "/api/v1/nodes//drain", map[string]any{}},
		{"POST", "/api/v1/config/rollout/approve", map[string]any{}},
	}
	before := storeRev(env)
	var accepted []string
	for _, p := range probes {
		r := env.Do(p.method, p.path, p.body)
		if r.Status < 400 || r.Status > 499 {
			accepted = append(accepted, fmt.Sprintf("%s %s -> %d", p.method, p.path, r.Status))
		}
	}
	after := storeRev(env)
	var zones struct {
		Items []model.Zone `json:"items"`
	}
	env.Call("GET", "/api/v1/zones", nil, &zones)
	res.KeyMetric("empty-selector and bulk-delete probes refused", "%d of %d", len(probes)-len(accepted), len(probes))
	res.Metric("store revision before / after", "%d / %d", before, after)
	res.Check("probes refused with 4xx", "100%", len(accepted) == 0, "%d of %d refused; accepted: %s", len(probes)-len(accepted), len(probes), orNone(accepted))
	res.Check("store unchanged by the probes", "no write", before == after && len(zones.Items) == 1, "rev %d -> %d, %d zones", before, after, len(zones.Items))

	// Emptying a referenced list through a full replace is a legitimate
	// call; the guard must still hold it on a staged lane (R3b covers the
	// staged lane); here the API only must not read [] as "all".
	r := env.Do("PUT", "/api/v1/lists/"+list.ID, map[string]any{"name": "blocked", "kind": "ip", "items": []string{}})
	res.Metric("PUT list with items [] (a full replace)", "%d (an explicit replace, not a selector)", r.Status)
}

// r3Env starts edges on the normal lane with a two-stage plan and n zones
// (one proxied record each); it returns the env, the generations recorder,
// the zone IDs and the stable revision.
func r3Env(t *testing.T, edges, n int, bake time.Duration) (*testenv.Env, *Generations, []string, uint64) {
	t.Helper()
	gens := NewGenerations(nil)
	gens.CountZone = func(name string) bool { return strings.HasPrefix(name, "tenant") }
	env := testenv.Start(t, testenv.Options{
		Edges: edges,
		Lane:  rollout.LaneNormal,
		Control: func(o *control.Options) {
			o.RolloutPlans = canaryPlan(bake)
			o.RolloutGate = rollout.GateOptions{ApplyTimeout: 5 * time.Second}
		},
		Edge: withChaos(gens, true, nil),
	})
	var ids []string
	var rev uint64
	for i := range n {
		var z model.Zone
		env.Call("POST", "/api/v1/zones", map[string]any{"name": fmt.Sprintf("tenant%02d.test", i), "settings": SiteSettings(nil)}, &z)
		ids = append(ids, z.ID)
		rev = env.Call("POST", "/api/v1/zones/"+z.ID+"/dns_records", model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true}, nil)
	}
	env.WaitApplied(rev)
	Eventually(t, 10*time.Second, "the zones' revision is stable", func() error {
		if st := rolloutOf(t, env.Control.Service); st.Stable < rev || st.Phase != rollout.PhaseComplete {
			return fmt.Errorf("rollout %s stable %d", st.Phase, st.Stable)
		}
		return nil
	})
	return env, gens, ids, rev
}

// minZonesApplied returns the fewest zones any edge runs now (from the
// generation it built for its applied revision).
func minZonesApplied(env *testenv.Env, gens *Generations) int {
	n := -1
	for i, e := range env.Edges() {
		rev := e.Status().Applied.Rev
		for _, st := range gens.All() {
			if st.Edge == i && st.Rev == rev && (n < 0 || st.Zones < n) {
				n = st.Zones
			}
		}
	}
	return n
}

// testR3b deletes 15 of 20 zones one call at a time, as fast as the API
// answers. The guard compares every proposal with the stable revision, so
// the snapshot must be held once more than 20% of the zones are gone; no
// edge may lose more than the 20% budget before an approval.
func testR3b(t *testing.T, res *Result) {
	const (
		edges   = 3
		n       = 20
		deleted = 15
		bake    = 300 * time.Millisecond
	)
	env, gens, ids, base := r3Env(t, edges, n, bake)
	baseZones := minZonesApplied(env, gens)
	start := time.Now()
	var last uint64
	for _, id := range ids[:deleted] {
		last = env.Call("DELETE", "/api/v1/zones/"+id, nil, nil)
	}
	deletedIn := time.Since(start)
	var st control.RolloutStatus
	isHeld, heldAt := WaitUntil(10*time.Second, func() bool {
		st = rolloutOf(t, env.Control.Service)
		return st.Phase == rollout.PhaseHeld && st.Candidate >= last
	})
	observe := time.Second
	time.Sleep(observe)
	st = rolloutOf(t, env.Control.Service)
	minZones := -1
	for i := range edges {
		if z := gens.MinZones(i, base); z >= 0 && (minZones < 0 || z < minZones) {
			minZones = z
		}
	}
	lost := baseZones - minZones
	builtHeld := gens.Edges(func(g *GenStats) bool { return g.Rev >= st.Candidate })
	res.KeyMetric("zones lost by an edge before approval", "%d of %d (%s)", lost, baseZones, pct(float64(lost), float64(baseZones)))
	res.KeyMetric("edges that received the held snapshot", "%d of %d", len(builtHeld), edges)
	res.Metric("deletions", "%d single-zone DELETE calls in %s (last revision %d)", deleted, ms(deletedIn), last)
	res.Metric("last deletion -> held", "%s", ms(heldAt.Sub(start)-deletedIn))
	res.Metric("held for", "%s", held(st))
	res.Metric("stable after the hold", "%d (candidate %d)", st.Stable, st.Candidate)
	res.Check("shrinking snapshot held", "held", isHeld && st.Phase == rollout.PhaseHeld, "phase %s, %s", st.Phase, held(st))
	res.Check("edges that built the held snapshot before approval", "0", len(builtHeld) == 0, "%v", builtHeld)
	res.Check("zones lost by any edge before approval", "<= 20% (guard budget)", lost*100 <= 20*baseZones, "%d of %d", lost, baseZones)
}

// testR3c deletes the zones one at a time, each after the previous
// deletion reached every edge (a slow cleanup task). Each step removes
// fewer than 20% of the stable revision's zones, so the per-change guard
// never fires; the change budget over time must (rule budget_shrink).
func testR3c(t *testing.T, res *Result) {
	const (
		edges = 2
		n     = 20
		steps = 12
		bake  = 100 * time.Millisecond
	)
	env, gens, ids, _ := r3Env(t, edges, n, bake)
	baseZones := minZonesApplied(env, gens)
	start := time.Now()
	heldAfter, made := 0, 0
	var heldSt control.RolloutStatus
	for i, id := range ids[:steps] {
		rev := env.Call("DELETE", "/api/v1/zones/"+id, nil, nil)
		made++
		st := waitProposed(t, env, rev)
		if st.Phase == rollout.PhaseHeld {
			heldAfter, heldSt = i+1, st
			break
		}
		env.WaitApplied(rev)
	}
	took := time.Since(start)
	remaining := minZonesApplied(env, gens)
	lost := baseZones - remaining
	res.KeyMetric("zones lost by every edge without a hold", "%d of %d (%s)", lost, baseZones, pct(float64(lost), float64(baseZones)))
	res.Metric("paced deletions made", "%d of up to %d in %s (held after deletion %d; 0 = never)", made, steps, ms(took), heldAfter)
	outcome := "never held"
	if heldAfter > 0 {
		outcome = fmt.Sprintf("held at deletion %d", heldAfter)
	}
	res.Metric("held for", "%s", held(heldSt))
	res.Check("paced mass deletion limited to the change budget", "held before more than 20% of the zones are gone", heldAfter > 0 && lost*100 <= 20*baseZones,
		"%s; %d of %d zones (%s) removed from every edge", outcome, lost, baseZones, pct(float64(lost), float64(baseZones)))
	res.Check("held by the change budget", "a zones budget_shrink violation", heldFor(heldSt, rollout.RuleBudgetShrink, "") &&
		slices.ContainsFunc(heldSt.Held, func(v rollout.Violation) bool { return v.Section == "zones" && v.Rule == rollout.RuleBudgetShrink }),
		"%s", held(heldSt))
}

// orNone joins l, or says "none".
func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}
