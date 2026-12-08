package replay

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR9 = Scenario{
	ID:         "R9",
	Name:       "CPU-explosive rule",
	FaultClass: "a rule whose evaluation cost explodes on some inputs (regex over long input)",
	Incident:   "2019-07-02 (a WAF regex backtracked and exhausted CPU on every edge)",
	Protection: "static cost bound at the API (MaxRuleCost, MaxPhaseCost), RE2 (linear) regexes, evaluation budget",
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
// copies above MaxPhaseCost; then the admitted rule runs on one zone while
// another zone's latency is measured (at least r9MinSamples requests per
// window), against a baseline with a cheap rule at the same request rate.
// The other zone's p99 must stay within 2x of the baseline (with r9Slack).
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

	// Baseline: a cheap rule, the same request mix.
	r, _ := putRules(t, env, rules, false, cheap)
	if r.Status/100 != 2 {
		t.Fatalf("PUT the cheap rule: %d %s", r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	base := measureR9(t, env)
	// The admitted expensive ruleset.
	r, phaseCost := putRules(t, env, rules, false, cheap, model.Rule{ID: "heavy", Expression: attackExpr, Action: "block"})
	if r.Status/100 != 2 {
		t.Fatalf("PUT the admitted rule %s (admitted by the dry run): %d %s", attackRule, r.Status, clip(string(r.Body), 200))
	}
	env.WaitApplied(r.Rev)
	hot := measureR9(t, env)

	// The attack requests' latency is almost all policy evaluation (the
	// cheap baseline's mean is a few ms): per cost unit, and extrapolated
	// to a phase at MaxPhaseCost.
	measured := hot.attacks.Total > 0 && hot.attackMean > base.attackMean
	perUnit := time.Duration(0)
	if measured {
		perUnit = (hot.attackMean - base.attackMean) / time.Duration(max(ruleCost, 1))
	}
	atLimit := perUnit * time.Duration(policy.MaxPhaseCost)
	ratio := 0.0
	if base.victimP99 > 0 {
		ratio = float64(hot.victimP99) / float64(base.victimP99)
	}
	bound := max(2*base.victimP99, base.victimP99+r9Slack)
	res.KeyMetric("most expensive regex rule admitted", "%s (cost %d)", attackRule, ruleCost)
	res.KeyMetric("other zone p99: baseline -> under the admitted expensive rule", "%s (n=%d) -> %s (n=%d) (x%.1f)",
		ms(base.victimP99), base.victim.Total, ms(hot.victimP99), hot.victim.Total, ratio)
	res.KeyMetric("policy CPU per request at the admitted phase limit (extrapolated)", "%s", atLimit.Round(time.Millisecond))
	res.Metric("other zone p50: baseline / expensive", "%s / %s", ms(base.victimP50), ms(hot.victimP50))
	res.Metric("other zone requests: baseline / expensive", "%d (%d failed) in %s / %d (%d failed) in %s, %d clients",
		base.victim.Total, base.victim.Failed, ms(base.window), hot.victim.Total, hot.victim.Failed, ms(hot.window), r9Victims)
	res.Metric("attack requests: baseline / expensive", "%d, mean %s / %d, mean %s, statuses %v", base.attacks.Total, ms(base.attackMean), hot.attacks.Total, ms(hot.attackMean), hot.attacks.ByStatus)
	res.Metric("admitted rule cost / phase cost", "%d / %d of MaxPhaseCost %d (%s); measured %s per cost unit", ruleCost, phaseCost, policy.MaxPhaseCost, pct(float64(phaseCost), policy.MaxPhaseCost), perUnit)
	if raceEnabled {
		res.Note("Built with the race detector: the regex evaluation (CPU-bound, instrumented) runs about 20x slower than in a normal build, so the absolute CPU figures are inflated; the p99 ratio is the comparable number.")
	}
	res.GapCause("internal/policy/compile.go:584-598 (regexWeight, regexChunks at :227) prices a regex match at 20 + progSize/4 per 256 input bytes, while Go's RE2 NFA does about progSize steps per input byte, so the static bound (MaxRuleCost, MaxPhaseCost) admits rules that cost %s of CPU per cost unit (%s per request at MaxPhaseCost). The edge's evaluation budget, internal/edge/security/runtime.go:94-99 Options.PhaseBudget (charged at view.go:451), counts the same static units and is set by no composition root, and nothing isolates one tenant's policy CPU from another's.",
		perUnit, atLimit.Round(time.Millisecond))
	res.Check("other zones' p99 isolated", "<= max(2x baseline, baseline + "+ms(r9Slack)+")", hot.victimP99 <= bound,
		"x%.1f (%s -> %s, bound %s; n=%d and %d)", ratio, ms(base.victimP99), ms(hot.victimP99), ms(bound), base.victim.Total, hot.victim.Total)
	res.Soft("victim samples per window", ">= "+fmt.Sprint(r9MinSamples), base.victim.Total >= r9MinSamples && hot.victim.Total >= r9MinSamples,
		"%d / %d (windows %s / %s)", base.victim.Total, hot.victim.Total, ms(base.window), ms(hot.window))
	res.Soft("evaluation budget bounds an admitted phase's CPU", "<= 50 ms per request at MaxPhaseCost", measured && atLimit <= 50*time.Millisecond,
		"%s: the static cost of a regex (20 + size/4 per 256 input bytes) under-prices RE2's work by orders of magnitude, and the edge's runtime budget counts the same static units (security.Options.PhaseBudget is not wired)", atLimit.Round(time.Millisecond))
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
	for _, key := range []string{"expression cost", "phase cost"} {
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
