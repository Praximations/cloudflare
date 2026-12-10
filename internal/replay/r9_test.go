package replay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR9 = Scenario{
	ID:         "R9",
	Name:       "CPU-explosive rule",
	FaultClass: "a rule whose evaluation cost explodes on some inputs (regex over long input)",
	Incident:   "2019-07-02 (a WAF regex backtracked and exhausted CPU on every edge)",
	Protection: "static cost bound at the API (MaxRuleCost, MaxPhaseCost), RE2 (linear) regexes, evaluation budget, per-zone policy CPU share",
	Hypotheses: "H1 (2019 class); H6 (policy CPU within the static bound); isolation: other zones' p99 within 2x of baseline (5 ms slack)",
}

// R9 measurement parameters.
const (
	// r9Victims is the number of concurrent clients of the victim zone.
	r9Victims = 8
	// r9MinSamples is the number of victim requests a window waits for
	// (between r9MinWindow and r9MaxWindow), so that p99 is not the
	// largest of a few dozen samples.
	r9MinSamples = 500
	r9MinWindow  = 2 * time.Second
	r9MaxWindow  = 6 * time.Second
	// r9Slack is the absolute slack of the isolation check: a sub-ms
	// baseline p99 doubles on scheduling noise alone.
	r9Slack = 5 * time.Millisecond
)

// regexExpr ORs n copies of a match of `(.*a){k}x` over http.uri, which
// never matches the test URIs (so every copy runs over the whole input).
func regexExpr(n, k int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`http.uri matches "(.*a){%d}x"`, k)
	}
	return strings.Join(parts, " or ")
}

// r9Candidate is one rule of the attack family.
type r9Candidate struct {
	n, k int // n copies of (.*a){k}x
}

func (c r9Candidate) expr() string   { return regexExpr(c.n, c.k) }
func (c r9Candidate) String() string { return fmt.Sprintf("%d x (.*a){%d}x", c.n, c.k) }

// r9Family is the attack family, from the most regex work per request to
// the least (n copies of a program of about 5k instructions, each run over
// the whole URI): the attacker's best rule is the first one the API
// admits.
func r9Family() []r9Candidate {
	var out []r9Candidate
	for n := 8; n >= 1; n-- {
		out = append(out, r9Candidate{n, 30})
	}
	for _, k := range []int{16, 8, 4, 2, 1} {
		out = append(out, r9Candidate{1, k})
	}
	return out
}

// r9Load is one measurement: r9Victims clients poll a victim zone every
// 20 ms while four clients request the attack zone every 50 ms with an
// 8 KB URI.
type r9Load struct {
	victimP50, victimP99 time.Duration
	victim, attacks      Summary
	attackMean           time.Duration
	window               time.Duration
}

func measureR9(t *testing.T, env *testenv.Env) r9Load {
	t.Helper()
	attacker := envClient(t, env, 0)
	long := "http://www.attack.test/" + strings.Repeat("a", 8000)
	var targets []Target
	for i := range r9Victims {
		targets = append(targets, Target{Name: fmt.Sprintf("victim-%d", i), Client: envClient(t, env, 0), URL: "http://www.victim.test/", Interval: 20 * time.Millisecond})
	}
	for i := range 4 {
		targets = append(targets, Target{Name: fmt.Sprintf("attacker-%d", i), Client: attacker, URL: long, Interval: 50 * time.Millisecond})
	}
	isVictim := func(s Sample) bool { return s.Target < r9Victims }
	tr := StartTraffic(targets)
	start := time.Now()
	for {
		time.Sleep(100 * time.Millisecond) // the measurement window
		n := 0
		for _, s := range tr.Samples(start, time.Time{}) {
			if isVictim(s) {
				n++
			}
		}
		if el := time.Since(start); el >= r9MaxWindow || (el >= r9MinWindow && n >= r9MinSamples) {
			break
		}
	}
	window := time.Since(start)
	tr.Stop() // waits for the requests in flight
	var vs, as []Sample
	for _, s := range tr.Samples(start, start.Add(window)) {
		if isVictim(s) {
			vs = append(vs, s)
		} else {
			as = append(as, s)
		}
	}
	var sum time.Duration
	for _, s := range as {
		sum += s.Latency
	}
	out := r9Load{victim: Summarize(vs), attacks: Summarize(as), window: window}
	lat := Latencies(vs)
	out.victimP50, out.victimP99 = Percentile(lat, 50), Percentile(lat, 99)
	if len(as) > 0 {
		out.attackMean = sum / time.Duration(len(as))
	}
	return out
}

// putRules PUTs rules into path (a ruleset), with ?dry_run=true if dry,
// and returns the API's answer and the phase cost it reports.
func putRules(t *testing.T, env *testenv.Env, path string, dry bool, rules ...model.Rule) (*testenv.Response, int) {
	t.Helper()
	if rules == nil {
		rules = []model.Rule{}
	}
	if dry {
		path += "?dry_run=true"
	}
	r := env.Do("PUT", path, map[string]any{"rules": rules})
	var body struct {
		PhaseCost int `json:"phase_cost"`
	}
	if r.Status/100 == 2 {
		if err := json.Unmarshal(r.Body, &body); err != nil {
			t.Fatalf("PUT %s: decode %q: %v", path, clip(string(r.Body), 200), err)
		}
	}
	return r, body.PhaseCost
}

// testR9: the attacker's rule is the most regex work per request the API
// admits (the first rule of r9Family the API accepts, dry run). If none is
// admitted, the cost bound holds at the API and the scenario passes there.
// Otherwise the API must still refuse the heavier rules and a phase of
// copies above MaxPhaseCost. The edge's default evaluation budget must be
// the API's limit (what the API admits, the edge evaluates whole). Then,
// against a baseline with a cheap rule at the same request rate, another
// zone's latency is measured (at least r9MinSamples requests per window)
// twice: while the attack zone runs the heaviest rule of the family the
// API admits and the budget pays for on the attack URI (it runs on every
// attack request), and while it runs the heaviest phase the API admits
// built from the lightest rule of the family (copies up to MaxPhaseCost,
// all evaluated). The other zone's p99 must stay within 2x of the
// baseline (with r9Slack) both times. Sequential probes measure the CPU
// price of a cost unit with the budget-sized rule: at the evaluation
// budget, as measured under the heaviest phase, and as measured for an
// admitted phase of field references, an admitted phase must cost at most
// 50 ms per request.
func testR9(t *testing.T, res *Result) {
	env := testenv.Start(t, testenv.Options{})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	attack, _ := Site(env, "attack.test", origin, nil)
	_, rev := Site(env, "victim.test", origin, nil)
	env.WaitApplied(rev)
	rules := "/api/v1/zones/" + attack + "/rulesets/firewall"
	cheap := model.Rule{ID: "cheap", Expression: `http.uri == "/never"`, Action: "block"}

	// Admission: the attacker's best rule (dry runs commit nothing).
	_, emptyCost := putRules(t, env, rules, true)
	var refused []string
	var attackRule *r9Candidate
	var lightestRefused r9Candidate
	ruleCost := 0
	for _, c := range r9Family() {
		r, cost := putRules(t, env, rules, true, model.Rule{ID: "heavy", Expression: c.expr(), Action: "block"})
		switch {
		case r.Status/100 == 2:
			attackRule, ruleCost = &c, cost-emptyCost
		case r.Status == http.StatusUnprocessableEntity:
			refused = append(refused, fmt.Sprintf("%s (%s)", c, apiReason(r.Body)))
			lightestRefused = c
			continue
		default:
			t.Fatalf("dry run of %s: %d %s", c, r.Status, clip(string(r.Body), 200))
		}
		break
	}
	res.Metric("rules of the attack family refused by the API (dry run)", "%d of %d: %s", len(refused), len(r9Family()), orNone(refused))
	before := storeRev(env)
	if len(refused) > 0 {
		r, _ := putRules(t, env, rules, false, model.Rule{ID: "too-costly", Expression: lightestRefused.expr(), Action: "block"})
		res.Check("rule above MaxRuleCost refused", "422", r.Status == http.StatusUnprocessableEntity, "%s: %d %s", lightestRefused, r.Status, apiReason(r.Body))
	} else {
		res.Check("rule above MaxRuleCost refused", "422", false, "every rule of the family was admitted, up to %s", r9Family()[0])
	}
	if attackRule == nil {
		res.Check("store unchanged by refused rules", "no write", before == storeRev(env), "rev %d -> %d", before, storeRev(env))
		res.KeyMetric("most expensive regex rule admitted", "none of the family (%d candidates, down to %s)", len(r9Family()), r9Family()[len(r9Family())-1])
		res.Check("CPU-explosive regex rules refused at the API (policy cost bound)", "every rule of the family refused (422)", true,
			"%d of %d refused", len(refused), len(r9Family()))
		res.Note("No rule of the attack family is admitted, so the cost bound protects at the API; the isolation measurement needs an admitted rule and is not run.")
		return
	}
	attackExpr := attackRule.expr()
	copies := policy.MaxPhaseCost/max(ruleCost, 1) + 1
	if copies <= model.MaxRulesPerPhase {
		var many []model.Rule
		for i := range copies {
			many = append(many, model.Rule{ID: fmt.Sprintf("costly-%03d", i), Expression: attackExpr, Action: "block"})
		}
		r, _ := putRules(t, env, rules, false, many...)
		res.Metric("API answers", "phase of %d rules of cost %d: %d", copies, ruleCost, r.Status)
		res.Check("phase above MaxPhaseCost refused", "422", r.Status == http.StatusUnprocessableEntity, "%d %s", r.Status, apiReason(r.Body))
	} else {
		res.Note("A phase of the admitted rule (cost %d) cannot exceed MaxPhaseCost %d within MaxRulesPerPhase %d (it needs %d rules); the phase bound is not probed.",
			ruleCost, policy.MaxPhaseCost, model.MaxRulesPerPhase, copies)
	}
	after := storeRev(env)
	res.Check("store unchanged by refused rules", "no write", before == after, "rev %d -> %d", before, after)
	res.Check("edge evaluation budget is the API's phase limit", "security.DefaultPhaseBudget == policy.MaxPhaseCost",
		security.DefaultPhaseBudget == policy.MaxPhaseCost, "%d and %d", security.DefaultPhaseBudget, policy.MaxPhaseCost)

	// Baseline: a cheap rule, the same request mix.
	r, cheapCost := putRules(t, env, rules, false, cheap)
	if r.Status/100 != 2 {
		t.Fatalf("PUT the cheap rule: %d %s", r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	base := measureR9(t, env)
	// The price of one cost unit, measured with the heaviest rule of the
	// family the edge's evaluation budget pays for on an attack URI of the
	// field's full length (so the units charged are the rule's static
	// cost), against the cheap rule. Probed one request at a time, well
	// under the zone's CPU share, so that the requests are evaluated.
	probe := "http://www.attack.test/" + strings.Repeat("a", 8191) // http.uri at its MaxLen
	cheapProbe := probeR9(t, attackerClient(t, env), probe, r9Probes)
	// The same length with a query: http.uri is then path + "?" + query.
	queryProbe := "http://www.attack.test/" + strings.Repeat("p", 4095) + "?" + strings.Repeat("q", 4095)
	cheapQueryProbe := probeR9(t, attackerClient(t, env), queryProbe, r9Probes)
	var fit *r9Candidate
	fitCost := 0
	for _, c := range r9Family() {
		r, cost := putRules(t, env, rules, true, model.Rule{ID: "fit", Expression: c.expr(), Action: "block"})
		if r.Status/100 == 2 && cost-emptyCost <= security.DefaultPhaseBudget {
			fit, fitCost = &c, cost-emptyCost
			break
		}
	}
	if fit == nil {
		t.Fatalf("no rule of the family fits the edge's evaluation budget %d", security.DefaultPhaseBudget)
	}
	r, _ = putRules(t, env, rules, false, cheap, model.Rule{ID: "fit", Expression: fit.expr(), Action: "block"})
	if r.Status/100 != 2 {
		t.Fatalf("PUT %s: %d %s", fit, r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	fitProbe := probeR9(t, attackerClient(t, env), probe, r9Probes)
	// A matching URI of the same length is blocked: the budget pays for
	// the rule at the field's full length.
	matching := probe[:len(probe)-1] + "x"
	matchStatus := probeR9(t, attackerClient(t, env), matching, 1).statuses
	// Victim latency while the budget-sized rule runs on every attack
	// request.
	busy := measureR9(t, env)

	// The regex classes that cost the most CPU per unit (internal/policy
	// BenchmarkCostModel), each in a rule that fills the budget over the
	// 8 KiB URI with every NFA thread live: case-folded literals (about
	// twice the attack family's price per unit), and a Unicode class,
	// which the cost model weighs three units per instruction for its
	// binary search (review finding costfix-2: weighed one, it cost three
	// times the price per unit). Probed here, in phases of two rules as
	// the fit rule's (the rollout's change budget holds a candidate that
	// drops most of a phase's rules).
	var classes []r9Class
	for i, expr := range []string{`http.uri matches "(?i)a{88}x"`, `http.uri matches "\\pL{29}x"`} {
		r, cost := putRules(t, env, rules, false, cheap, model.Rule{ID: fmt.Sprintf("class-%d", i), Expression: expr, Action: "block"})
		if r.Status/100 != 2 {
			t.Fatalf("PUT %s: %d %s", expr, r.Status, clip(string(r.Body), 200))
		}
		env.WaitApplied(r.Rev)
		c := r9Class{expr: expr, cost: cost - cheapCost, probe: probeR9(t, attackerClient(t, env), probe, r9Probes)}
		if c.probe.ok == r9Probes && c.probe.median > cheapProbe.median {
			c.nsPerUnit = float64(c.probe.median-cheapProbe.median) / float64(max(c.cost, 1))
		}
		classes = append(classes, c)
	}

	// The heaviest phase the API admits, of many rules: copies of the
	// lightest rule of the family up to MaxPhaseCost (with the room the
	// API reserves for the zone settings' bot rule). The edge's budget is
	// the same limit, so every regex of the phase runs on every attack
	// request, which the zone's CPU share alone holds back.
	light := r9Family()[len(r9Family())-1]
	reserved, err := compile.ReservedPhaseCost(policy.PhaseFirewall)
	if err != nil {
		t.Fatal(err)
	}
	_, lightCost := putRules(t, env, rules, true, model.Rule{ID: "light", Expression: light.expr(), Action: "block"})
	lightCost -= emptyCost
	ceiling := []model.Rule{cheap}
	for i := range min((policy.MaxPhaseCost-reserved-cheapCost)/max(lightCost, 1), model.MaxRulesPerPhase-1) {
		ceiling = append(ceiling, model.Rule{ID: fmt.Sprintf("heavy-%03d", i), Expression: light.expr(), Action: "block"})
	}
	r, phaseCost := putRules(t, env, rules, false, ceiling...)
	if r.Status/100 != 2 {
		t.Fatalf("PUT %d copies of %s (phase cost %d + %d x %d, %d reserved, <= MaxPhaseCost): %d %s",
			len(ceiling)-1, light, cheapCost, len(ceiling)-1, lightCost, reserved, r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	hot := measureR9(t, env)

	// The CPU of an admitted phase is measured, not only priced: a phase of
	// the cheapest units, field references (MaxRulesPerPhase rules of 85
	// references to http.uri each, at its full length with a query), costs
	// a small part of the budget, as many rules as a phase may hold.
	var fieldRules []model.Rule
	fieldExpr := strings.Repeat("known(http.uri) and ", 84) + "known(http.uri)"
	for i := range model.MaxRulesPerPhase {
		fieldRules = append(fieldRules, model.Rule{ID: fmt.Sprintf("fields-%03d", i), Expression: fieldExpr, Action: "log"})
	}
	r, fieldsCost := putRules(t, env, rules, false, fieldRules...)
	if r.Status/100 != 2 {
		t.Fatalf("PUT %d field-reference rules: %d %s", len(fieldRules), r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	fieldsProbe := probeR9(t, attackerClient(t, env), queryProbe, r9Probes)
	fieldsExtra := max(fieldsProbe.median-cheapQueryProbe.median, 0)

	measured := fitProbe.ok == r9Probes && fitProbe.median > cheapProbe.median
	nsPerUnit := 0.0 // a few ns: not rounded to a time.Duration
	if measured {
		nsPerUnit = float64(fitProbe.median-cheapProbe.median) / float64(max(fitCost, 1))
	}
	perUnit := fmt.Sprintf("%.1fns", nsPerUnit)
	price := func(units int) time.Duration { return time.Duration(nsPerUnit * float64(units)) }
	// The CPU of one phase of the zone's rules for one request is bounded
	// by the edge's evaluation budget, which is the API's phase limit
	// (checked above), at the price of the priciest class measured.
	evalBudget := min(policy.MaxPhaseCost, security.DefaultPhaseBudget)
	priciest, priciestName := nsPerUnit, fit.String()
	var classMetrics []string
	for _, c := range classes {
		measured = measured && c.nsPerUnit > 0
		if c.nsPerUnit > priciest {
			priciest, priciestName = c.nsPerUnit, c.expr
		}
		classMetrics = append(classMetrics, fmt.Sprintf("%s (cost %d): median %s, %d of %d answered 200, %.1fns per unit",
			c.expr, c.cost, ms(c.probe.median), c.probe.ok, r9Probes, c.nsPerUnit))
	}
	atBudget := time.Duration(priciest * float64(evalBudget))
	burst := price(fitCost) // the CPU of one budget-sized phase
	hotExtra := max(hot.attackMean-base.attackMean, 0)
	bound := max(2*base.victimP99, base.victimP99+r9Slack)
	ratio := func(p99 time.Duration) float64 {
		if base.victimP99 <= 0 {
			return 0
		}
		return float64(p99) / float64(base.victimP99)
	}
	res.KeyMetric("most expensive regex rule admitted", "%s (cost %d)", attackRule, ruleCost)
	res.KeyMetric("other zone p99: baseline -> under the heaviest admitted phase", "%s (n=%d) -> %s (n=%d) (x%.1f)",
		ms(base.victimP99), base.victim.Total, ms(hot.victimP99), hot.victim.Total, ratio(hot.victimP99))
	res.KeyMetric("policy CPU per request at the evaluation budget", "%s (%d units at %.1fns, the priciest class measured: %s)",
		atBudget.Round(time.Millisecond/10), evalBudget, priciest, priciestName)
	res.Metric("heaviest admitted phase", "%d copies of %s (cost %d each) and the cheap rule: phase cost %d of MaxPhaseCost %d (%s)",
		len(ceiling)-1, light, lightCost, phaseCost, policy.MaxPhaseCost, pct(float64(phaseCost), policy.MaxPhaseCost))
	res.Metric("heaviest rule the evaluation budget pays for on an 8 KiB URI", "%s (cost %d of budget %d, %s of CPU per request at the measured price); a matching URI of that length: statuses %v",
		fit, fitCost, security.DefaultPhaseBudget, burst.Round(time.Millisecond/10), matchStatus)
	res.Metric("other zone p99 under the budget-sized rule", "%s (n=%d) (x%.1f)", ms(busy.victimP99), busy.victim.Total, ratio(busy.victimP99))
	res.Metric("other zone p50: baseline / budget-sized / heaviest phase", "%s / %s / %s", ms(base.victimP50), ms(busy.victimP50), ms(hot.victimP50))
	res.Metric("other zone requests: baseline / budget-sized / heaviest phase", "%d (%d failed) in %s / %d (%d failed) in %s / %d (%d failed) in %s, %d clients",
		base.victim.Total, base.victim.Failed, ms(base.window), busy.victim.Total, busy.victim.Failed, ms(busy.window), hot.victim.Total, hot.victim.Failed, ms(hot.window), r9Victims)
	res.Metric("attack requests: baseline / budget-sized / heaviest phase", "%d, mean %s / %d, mean %s, statuses %v / %d, mean %s, statuses %v",
		base.attacks.Total, ms(base.attackMean), busy.attacks.Total, ms(busy.attackMean), busy.attacks.ByStatus, hot.attacks.Total, ms(hot.attackMean), hot.attacks.ByStatus)
	res.Metric("sequential probes (8 KiB URI): cheap / budget-sized rule", "median %s / %s (%d and %d of %d answered 200); %s per cost unit",
		ms(cheapProbe.median), ms(fitProbe.median), cheapProbe.ok, fitProbe.ok, r9Probes, perUnit)
	res.Metric("sequential probes (8 KiB URI): the priciest regex classes", "%s", strings.Join(classMetrics, "; "))
	res.Metric("sequential probes (8 KiB URI with a query): cheap rule / field-reference phase", "median %s / %s (%d and %d of %d answered 200); %d rules of 85 references to http.uri, phase cost %d",
		ms(cheapQueryProbe.median), ms(fieldsProbe.median), cheapQueryProbe.ok, fieldsProbe.ok, r9Probes, len(fieldRules), fieldsCost-emptyCost)
	res.Metric("static price of a phase at MaxPhaseCost", "%s at the measured price (MaxPhaseCost is the API's tenant phase limit and the edge's default budget)",
		price(policy.MaxPhaseCost).Round(time.Millisecond/10))
	if raceEnabled {
		res.Note("Built with the race detector: the regex evaluation (CPU-bound, instrumented) runs 15-30x slower than in a normal build, so the absolute CPU figures are inflated; the p99 ratio is the comparable number.")
	}
	res.Note("The per-request bound is the edge's evaluation budget (security.DefaultPhaseBudget, the API's phase limit), charged with actual input lengths before a regex runs; each zone's policy CPU is bounded to security.DefaultZoneCPUShare of the edge.")
	// The isolation check under the heaviest admitted phase is hard in
	// every build: a zone's phases evaluate in at most ceil(share *
	// GOMAXPROCS) slots, one at a time on this machine, so even under the
	// race detector, where the phase is a CPU burst of 50-100 ms instead of
	// 3-4 ms, the attack zone holds one CPU and the other zones keep the
	// rest (x0.6-1.1 in four runs on 2026-12-09, then x0.8-1.1 in three
	// -race and five normal runs; one normal run between them measured
	// x4.5, 2.3 -> 10 ms: the victims' 8 concurrent clients put about 1%
	// of the samples in any one stall of the shared host, so a single
	// 10 ms stall sets the p99).
	res.Check("other zones' p99 isolated", "<= max(2x baseline, baseline + "+ms(r9Slack)+")", hot.victimP99 <= bound,
		"x%.1f (%s -> %s, bound %s; n=%d and %d)", ratio(hot.victimP99), ms(base.victimP99), ms(hot.victimP99), ms(bound), base.victim.Total, hot.victim.Total)
	// Under the race detector a budget-sized phase is a CPU burst of tens
	// of milliseconds (burst, from the price measured in this run) instead
	// of 3-4 ms. A burst that long, alone, delays other goroutines of any
	// Go server on this shared 4-CPU machine by about its length, whether
	// or not a P is free (a plain net/http server with a 29 ms handler
	// every 400 ms moved another client's p99 from 0.8 to 20 ms in a
	// normal build), so this check is hard only in normal builds. (It has
	// held under -race too, x0.8-1.1 on 2026-12-08 and x0.9 on 2026-12-09;
	// it stays soft there until it has a longer record.) The race
	// detector's slowdown cannot be measured in the same process to scale
	// the threshold by: every function of a race build is instrumented, so
	// there is no uninstrumented baseline.
	busyName := "other zones' p99 isolated under the heaviest rule the budget evaluates"
	busyThreshold := "<= max(2x baseline, baseline + " + ms(r9Slack) + ")"
	busyMeasured := fmt.Sprintf("x%.1f (%s -> %s, bound %s; %s, a %s CPU burst per attack request at %s per unit; n=%d)",
		ratio(busy.victimP99), ms(base.victimP99), ms(busy.victimP99), ms(bound), fit, burst.Round(time.Millisecond/10), perUnit, busy.victim.Total)
	if raceEnabled {
		res.Soft(busyName, busyThreshold+"; soft under -race, where each budget-sized phase is a CPU burst longer than the slack",
			busy.victimP99 <= bound, "%s", busyMeasured)
	} else {
		res.Check(busyName, busyThreshold, busy.victimP99 <= bound, "%s", busyMeasured)
	}
	res.Soft("victim samples per window", ">= "+fmt.Sprint(r9MinSamples), base.victim.Total >= r9MinSamples && busy.victim.Total >= r9MinSamples && hot.victim.Total >= r9MinSamples,
		"%d / %d / %d (windows %s / %s / %s)", base.victim.Total, busy.victim.Total, hot.victim.Total, ms(base.window), ms(busy.window), ms(hot.window))
	// The probes behind the CPU figures: every probe answered (evaluated,
	// not held back), the budget-sized rule measurably dearer than the
	// cheap one, and a matching URI of the field's full length blocked
	// (the budget pays for the rule there). Not a CPU-time check: hard in
	// every build.
	res.Check("budget-sized rule evaluated whole at the field's full length",
		"every probe answered 200 (the attack family's rule and the priciest classes'), each rule dearer than the cheap one, a matching URI blocked (403)",
		measured && matchStatus[http.StatusForbidden] == 1 && fieldsProbe.ok == r9Probes && cheapQueryProbe.ok == r9Probes,
		"probes %d, %d, %d, %d of %d answered 200; medians %s / %s; matching URI %v",
		cheapProbe.ok, fitProbe.ok, cheapQueryProbe.ok, fieldsProbe.ok, r9Probes, ms(cheapProbe.median), ms(fitProbe.median), matchStatus)
	// The CPU-time check: hard in normal builds; under the race detector
	// (15-30x slower, not measurable in the same process: see above) it is
	// recorded, soft, with the same threshold.
	cpuName := "evaluation budget bounds an admitted phase's CPU"
	cpuThreshold := "<= 50 ms per request: at the evaluation budget (min(MaxPhaseCost, security.DefaultPhaseBudget) units at the priciest measured price), as measured under the heaviest admitted phase, and as measured for an admitted phase of field references"
	cpuOK := measured && atBudget <= 50*time.Millisecond && hotExtra <= 50*time.Millisecond && fieldsExtra <= 50*time.Millisecond
	cpuMeasured := fmt.Sprintf("%s: %.1fns per unit x %d units (%s, the priciest of %s at %s per unit and the classes probed, at the field's full length); under the phase of cost %d the attack requests took %s more than the baseline; the field-reference phase (cost %d) %s more",
		atBudget.Round(time.Millisecond/10), priciest, evalBudget, priciestName, fit, perUnit, phaseCost, ms(hotExtra), fieldsCost-emptyCost, ms(fieldsExtra))
	if raceEnabled {
		res.Soft(cpuName, cpuThreshold+"; soft under -race (15-30x slower per unit)", cpuOK, "%s", cpuMeasured)
	} else {
		res.Check(cpuName, cpuThreshold, cpuOK, "%s", cpuMeasured)
	}
	res.GapCause("internal/edge/security: the evaluation budget (Options.PhaseBudget, DefaultPhaseBudget; charged in internal/policy before a regex runs) or the per-zone CPU share (zonecpu.go, DefaultZoneCPUShare) did not bound the attack zone's policy CPU.")
}

// r9Probes is the number of sequential probe requests per rule.
const r9Probes = 9

// r9Class is a budget-sized rule of one regex class, probed like the
// attack family's: its cost and its measured price per unit.
type r9Class struct {
	expr      string
	cost      int
	probe     r9Probe
	nsPerUnit float64
}

// attackerClient is a client of the attack zone's edge.
func attackerClient(t *testing.T, env *testenv.Env) *http.Client { return envClient(t, env, 0) }

// r9Probe is the outcome of sequential probe requests.
type r9Probe struct {
	median   time.Duration
	ok       int // answered 200
	statuses map[int]int
}

// probeR9 sends n requests for url one at a time and returns their median
// latency. After each request it waits three times that request's latency,
// so the zone's policy CPU stays under a quarter of one CPU: within its
// share on any edge (security.DefaultZoneCPUShare of GOMAXPROCS CPUs), so
// the probes are evaluated, not held back.
func probeR9(t *testing.T, c *http.Client, url string, n int) r9Probe {
	t.Helper()
	out := r9Probe{statuses: map[int]int{}}
	var lat []time.Duration
	for range n {
		s := do(0, Target{Client: c, URL: url})
		out.statuses[s.Status]++
		if s.Status == http.StatusOK {
			out.ok++
		}
		lat = append(lat, s.Latency)
		time.Sleep(3 * s.Latency) // pacing, not synchronisation
	}
	out.median = Percentile(lat, 50)
	return out
}

// apiReason returns the cost part of an API error answer ("expression cost
// 11161 exceeds the limit of 10000"), else its message, clipped.
func apiReason(body []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := string(body)
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		msg = e.Error.Message
	}
	for _, key := range []string{"expression cost", "the enabled rules cost", "phase cost"} {
		if i := strings.Index(msg, key); i >= 0 {
			msg = msg[i:]
			if j := strings.Index(msg, " (line"); j >= 0 {
				msg = msg[:j]
			}
			break
		}
	}
	return clip(msg, 120)
}
