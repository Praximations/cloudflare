package security

import (
	"fmt"
	"math"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// stepClock advances by step at every reading, so the time a phase takes
// is the number of clock readings it makes, times step.
type stepClock struct {
	mu   sync.Mutex
	t    time.Time
	step time.Duration
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.t
	c.t = c.t.Add(c.step)
	return t
}

func TestBudgetOptionDefaults(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{0, DefaultPhaseBudget}, {-5, -1}, {1234, 1234}} {
		if got := NewRuntime(Options{PhaseBudget: tc.in}).opts.PhaseBudget; got != tc.want {
			t.Errorf("PhaseBudget %d -> %d, want %d", tc.in, got, tc.want)
		}
	}
	if got := NewRuntime(Options{ManagedBudget: -3}).opts.ManagedBudget; got != 0 {
		t.Errorf("negative ManagedBudget -> %d, want 0 (no cap)", got)
	}
	for _, tc := range []struct{ in, want float64 }{{0, DefaultZoneCPUShare}, {math.NaN(), DefaultZoneCPUShare}, {-1, -1}, {3, 1}, {0.5, 0.5}} {
		if got := NewRuntime(Options{ZoneCPUShare: tc.in}).opts.ZoneCPUShare; got != tc.want {
			t.Errorf("ZoneCPUShare %v -> %v, want %v", tc.in, got, tc.want)
		}
	}
	if got := NewRuntime(Options{ZoneCPUBurst: -time.Second}).opts.ZoneCPUBurst; got != DefaultZoneCPUBurst {
		t.Errorf("ZoneCPUBurst default = %v", got)
	}
	if rt := NewRuntime(Options{ZoneCPUShare: -1}); rt.cpu.params.Load().scale != 0 {
		t.Errorf("a negative share must disable the limit (scale %v)", rt.cpu.params.Load().scale)
	}
}

// TestPhaseBudgets: the zone's rules are capped at PhaseBudget, the
// managed rules at their static cost unless ManagedBudget is set.
func TestPhaseBudgets(t *testing.T) {
	heavy := `http.uri matches "(.*a){30}x"` // about 1.25M units
	prog, err := policy.Compile(heavy, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	m := edgeconfig.ManagedRule{ID: "m1", Expression: `http.request.body contains "EVIL"`, Action: "block"}
	mprog, err := policy.Compile(m.Expression, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := config(pol(
		phase("firewall", rule("h", heavy, "block")),
		phase("firewall_managed", withParams(rule("x", `true`, "execute"), edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: "m", Mode: "block"}})),
	))
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{ID: "m", Version: "1", Rules: []edgeconfig.ManagedRule{m}}}
	for _, tc := range []struct {
		name                   string
		opts                   Options
		firewall, managed, own int
	}{
		{"defaults", Options{}, DefaultPhaseBudget, mprog.Cost(), 1},
		{"no cap", Options{PhaseBudget: -1}, prog.Cost(), mprog.Cost(), 1},
		{"managed cap", Options{ManagedBudget: 10}, DefaultPhaseBudget, 10, 1},
	} {
		te := newTestEnv(t, tc.opts, cfg)
		z := te.view.zones[testZoneID]
		fw, mg := z.phases[phFirewall], z.phases[phFirewallManaged]
		if fw.budget != tc.firewall || fw.managedBudget != 0 || mg.budget != tc.own || mg.managedBudget != tc.managed {
			t.Errorf("%s: firewall %d/%d, firewall_managed %d/%d; want %d/0, %d/%d", tc.name,
				fw.budget, fw.managedBudget, mg.budget, mg.managedBudget, tc.firewall, tc.own, tc.managed)
		}
	}
}

// TestExpensiveRuleStoppedByPhaseBudget is the regression test of finding
// F4 (replay scenario R9): a rule whose static cost is far above the
// edge's per-request budget (the API admitted it under its earlier limits;
// it now refuses it and reports it stored as over_budget) runs normally
// on short inputs and, on long ones, is stopped without running the regex
// it cannot pay for. A block rule then fails its phase closed whatever the
// zone's FailMode (a padded request must not get past it); a log rule is
// skipped.
func TestExpensiveRuleStoppedByPhaseBudget(t *testing.T) {
	expr := `http.uri matches "(.*a){30}x"`
	if prog, err := policy.Compile(expr, policy.Options{}); err != nil || prog.Cost() <= policy.MaxRuleCost {
		t.Fatalf("the rule must cost more than the tenant limit: %v", err)
	}
	short := "/" + strings.Repeat("a", 31) + "x"
	long := "/" + strings.Repeat("a", 6000) + "x" // 153 instructions x 6003 > DefaultPhaseBudget
	for _, tc := range []struct {
		mode, action string
		want         int
	}{
		{"open", "block", http.StatusServiceUnavailable},
		{"closed", "block", http.StatusServiceUnavailable},
		{"open", "log", http.StatusOK},
		{"closed", "log", http.StatusServiceUnavailable},
	} {
		name := tc.mode + "/" + tc.action
		p := pol(phase("firewall", rule("heavy", expr, tc.action)))
		p.FailMode = tc.mode
		te := newTestEnv(t, Options{}, config(p))
		if rec, _ := te.do(req("GET", short, "")); tc.action == "block" && rec.Code != http.StatusForbidden {
			t.Errorf("%s: short URI: status %d, want 403 (evaluated)", name, rec.Code)
		}
		rec, info := te.do(req("GET", long, ""))
		st := te.rt.Stats()
		// A limit, not a fault: the edge must not count it against its
		// configuration (PhaseFailures, FailClosed, ViewStats).
		limitClosed := uint64(0)
		if tc.want == http.StatusServiceUnavailable {
			limitClosed = 1
		}
		if rec.Code != tc.want || st.BudgetExceeded != 1 || st.PhaseFailures != 0 || st.FailClosed != 0 || st.LimitFailClosed != limitClosed ||
			st.Evaluations != 2 || te.view.Stats() != (ViewStats{}) {
			t.Errorf("%s: long URI: status %d, stats %+v, view %+v; want %d and one budget failure", name, rec.Code, st, te.view.Stats(), tc.want)
		}
		// Fail closed answers policy_limited, which the proxy does not
		// count as an edge fault (only internal_error and
		// policy_unavailable), so the watchdog cannot revert on it.
		if tc.want == http.StatusServiceUnavailable && (info.EdgeError != ErrPolicyLimited || rec.Header().Get("X-Edge-Error") != ErrPolicyLimited ||
			rec.Header().Get(HeaderRuleID) != "heavy") {
			t.Errorf("%s: edge error %q (header %q), rule %q", name, info.EdgeError, rec.Header().Get("X-Edge-Error"), rec.Header().Get(HeaderRuleID))
		}
	}
	// Without the cap the same request is evaluated (and matches).
	te := newTestEnv(t, Options{PhaseBudget: -1}, config(pol(phase("firewall", rule("heavy", expr, "block")))))
	if rec, _ := te.do(req("GET", long, "")); rec.Code != http.StatusForbidden || te.rt.Stats().BudgetExceeded != 0 {
		t.Errorf("no cap: status %d, stats %+v", rec.Code, te.rt.Stats())
	}
}

// TestStoredLargeRegexIsBudgeted: a rule stored before
// policy.MaxRegexInsts existed, with a regex of 32,002 instructions over a
// short field (admitted then, refused to a write now), still builds at
// the edge: it is evaluated on short inputs and stopped by the evaluation
// budget on long ones, like any rule over the cost limits.
func TestStoredLargeRegexIsBudgeted(t *testing.T) {
	expr := `http.method matches "^(?:(abcdefghijklmnopqrstuvwxyz0123){1000}|PURGE)$"`
	if _, err := policy.Compile(expr, policy.Options{}); err == nil {
		t.Fatal("a write of the large regex must be refused")
	}
	prog, err := policy.Compile(expr, policy.Options{Stored: true})
	if err != nil || prog.RegexInsts() <= policy.MaxRegexInsts {
		t.Fatalf("the stored rule must compile with its large regex: %v", err)
	}
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("legacy", expr, "block")))))
	// "PURGE" costs 32,0xx x 6 units: evaluated, and it matches.
	if rec, _ := te.do(req("PURGE", "/", "")); rec.Code != http.StatusForbidden || rec.Header().Get(HeaderRuleID) != "legacy" {
		t.Errorf("short method: status %d, rule %q; want 403 by legacy", rec.Code, rec.Header().Get(HeaderRuleID))
	}
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusOK {
		t.Errorf("GET: status %d, want 200", rec.Code)
	}
	// A 32-byte method without the regex's literals ("PURGE" and the
	// group's first bytes) is ruled out by the prefilter scan, so the
	// regex is not run, nor charged.
	if rec, _ := te.do(req(strings.Repeat("A", 32), "/", "")); rec.Code != http.StatusOK || te.rt.Stats().BudgetExceeded != 0 {
		t.Errorf("32-byte method without the literals: status %d, stats %+v; want 200", rec.Code, te.rt.Stats())
	}
	// One that holds "PURGE" must run the regex, which costs more than
	// the budget: the block rule is stopped, and fails its phase closed.
	rec, info := te.do(req("PURGE"+strings.Repeat("A", 27), "/", ""))
	st := te.rt.Stats()
	if rec.Code != http.StatusServiceUnavailable || info.EdgeError != ErrPolicyLimited || st.BudgetExceeded != 1 || st.LimitFailClosed != 1 ||
		st.PhaseFailures != 0 || te.view.Stats() != (ViewStats{}) {
		t.Errorf("long method: status %d (%q), stats %+v, view %+v; want 503 policy_limited by the budget", rec.Code, info.EdgeError, st, te.view.Stats())
	}
}

// TestOverBudgetPhaseIsReported is the regression test of review finding
// costfix-4: a phase stored under the earlier model's limits can cost many
// times the budget, and the budget then stops it on inputs of ordinary
// length (here 50 body signatures, 1,703 units each under the old model
// and 297,764 now: POSTs of about 830 bytes and more that hold the
// signatures' literals answer 503; the regex prefilter rules the others
// out with a scan the budget pays for at any length).
// That stays the semantics (decision D3: the budget bounds the CPU, and a
// mitigating rule is never skipped), but it is no longer silent: Build
// reports the phase with the share of the inputs the budget pays for, so
// operators see the zones an upgrade to the limits degrades.
func TestOverBudgetPhaseIsReported(t *testing.T) {
	var sigs []edgeconfig.Rule
	var progs []*policy.Program
	for i := range 50 {
		expr := fmt.Sprintf(`http.request.body matches "(?i)union\\s+select%02d"`, i)
		prog, err := policy.Compile(expr, policy.Options{})
		if err != nil {
			t.Fatal(err)
		}
		progs = append(progs, prog)
		sigs = append(sigs, rule(fmt.Sprintf("sig%02d", i), expr, "block"))
	}
	cost := policy.SumCost(progs...)
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", sigs...))))
	share := 100 * float64(DefaultPhaseBudget) / float64(cost)
	want := fmt.Sprintf("zone %s: phase firewall: its rules cost %d, over the evaluation budget of %d, which pays for them on inputs up to about %.1f%% of their fields' length bounds",
		testZoneName, cost, DefaultPhaseBudget, share)
	if w := te.view.Warnings(); len(w) != 1 || !strings.HasPrefix(w[0], want) || !strings.Contains(w[0], "503 "+ErrPolicyLimited) {
		t.Errorf("warnings %q, want one starting %q", w, want)
	}
	cutoff := int(float64(DefaultMaxBodyInspect) * share / 100)
	t.Logf("phase cost %d: the budget pays for %.1f%% of the inputs, about %d bytes of body", cost, share, cutoff)
	// The body holds every signature's literal ("select00" to
	// "select49", without the "union" before it), so that every
	// prefilter passes and every regex runs, without a match.
	var lits strings.Builder
	for i := range sigs {
		fmt.Fprintf(&lits, "select%02d ", i)
	}
	post := func(body string, n int) int {
		r := req("POST", "/form", body+strings.Repeat("a", n-len(body)))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec, _ := te.do(r)
		return rec.Code
	}
	if got := post(lits.String(), cutoff-64); got != http.StatusOK {
		t.Errorf("POST of %d bytes: %d, want 200", cutoff-64, got)
	}
	if got := post(lits.String(), cutoff+64); got != http.StatusServiceUnavailable {
		t.Errorf("POST of %d bytes: %d, want 503 (the budget stops the block rules)", cutoff+64, got)
	}
	if got := post("", DefaultMaxBodyInspect); got != http.StatusOK {
		t.Errorf("POST of %d bytes without the literals: %d, want 200 (the prefilters rule the regexes out)", DefaultMaxBodyInspect, got)
	}

	// A phase within the budget is not reported, and neither is one the
	// operator's budget is not set for.
	for _, o := range []Options{{}, {PhaseBudget: -1}} {
		te := newTestEnv(t, o, config(pol(phase("firewall", sigs[:2]...))))
		if w := te.view.Warnings(); len(w) != 0 {
			t.Errorf("phase within the budget (%+v): warnings %q", o, w)
		}
	}
	if te := newTestEnv(t, Options{PhaseBudget: -1}, config(pol(phase("firewall", sigs...)))); len(te.view.Warnings()) != 0 {
		t.Errorf("no budget: warnings %q", te.view.Warnings())
	}
}

// TestLimitsNeverSkipMitigations is the regression test of review finding
// cost-padding-bypass: a zone fails open by default, and a rule may cost
// more at its fields' full length than the edge's evaluation budget (a
// rule stored before the tenant limits, or an operator's PhaseBudget
// below them, as here). Padding the input used to stop the first such
// rule and fail the whole phase open: the padded attack and even requests
// from an address a later rule blocks reached the origin. Now a rule that
// can mitigate fails its phase closed when a limit stops it, and a rule
// that cannot (log) is skipped without stopping the rules after it.
// (TestAdmittedRulesRunWholeAtDefaults: with the default budget the API's
// rules are never stopped.)
func TestLimitsNeverSkipMitigations(t *testing.T) {
	opts := Options{PhaseBudget: 100_000} // below the sqli rule's cost over a 14 KiB body
	sqli := `http.request.body matches "(?i)union\\s+select"`
	ipBlock := rule("ip-block", `ip.src in {198.51.100.0/24}`, "block")
	attack := "id=1 union select password from users"
	// Past what the budget pays for, and holding the regex's literal
	// ("select") so that its prefilter passes and the regex must run.
	pad := "&pad=" + strings.Repeat("select+", 2<<10)
	// Without the literal the prefilter scan rules the regex out: the
	// rule is evaluated, within the budget, at any length.
	plain := "&pad=" + strings.Repeat("a", 14<<10)
	const blocked, other = "198.51.100.7:4000", "203.0.113.9:4000"
	post := func(body, from string) *http.Request {
		r := req("POST", "/login", body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = from
		return r
	}
	for _, tc := range []struct {
		name   string
		action string // of the body rule
		r      *http.Request
		want   int
	}{
		{"short attack", "block", post(attack, other), http.StatusForbidden},
		{"padded attack", "block", post(attack+pad, other), http.StatusServiceUnavailable},
		{"padded benign body from a blocked address", "block", post("a=1"+pad, blocked), http.StatusServiceUnavailable},
		{"short benign body", "block", post("a=1", other), http.StatusOK},
		{"padded body without the literal from a blocked address", "block", post("a=1"+plain, blocked), http.StatusForbidden},
		{"padded body without the literal", "block", post("a=1"+plain, other), http.StatusOK},
		// A log rule the budget stops is skipped; the IP block after it
		// still applies, and other requests pass.
		{"padded body from a blocked address, log rule", "log", post("a=1"+pad, blocked), http.StatusForbidden},
		{"padded body, log rule", "log", post("a=1"+pad, other), http.StatusOK},
	} {
		te := newTestEnv(t, opts, config(pol(phase("firewall", rule("sqli", sqli, tc.action), ipBlock))))
		rec, info := te.do(tc.r)
		if rec.Code != tc.want || (tc.want == http.StatusOK) != (te.origin.count() == 1) {
			t.Errorf("%s: status %d (origin calls %d, decisions %+v, stats %+v), want %d", tc.name, rec.Code, te.origin.count(), decisions(info), te.rt.Stats(), tc.want)
		}
		if strings.Contains(tc.name, "without the literal") && te.rt.Stats().BudgetExceeded != 0 {
			t.Errorf("%s: stats %+v; want the rule evaluated within the budget", tc.name, te.rt.Stats())
		}
		if tc.want == http.StatusServiceUnavailable && (info.EdgeError != ErrPolicyLimited || rec.Header().Get(HeaderRuleID) != "sqli") {
			t.Errorf("%s: edge error %q, rule %q", tc.name, info.EdgeError, rec.Header().Get(HeaderRuleID))
		}
	}

	// A scanner user-agent blocklist: padding the header must not get a
	// scanner past it.
	ua := `http.user_agent matches "(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|acunetix|nessus|openvas|w3af|havij|arachni|skipfish|wfuzz|ffuf|feroxbuster|jaeles)"`
	te := newTestEnv(t, opts, config(pol(phase("firewall", rule("bad-ua", ua, "block")))))
	for _, n := range []int{0, 1200, 4000} {
		r := req("GET", "/", "")
		r.Header.Set("User-Agent", "sqlmap/1.7.2#stable"+strings.Repeat(" ", n))
		if rec, _ := te.do(r); rec.Code == http.StatusOK {
			t.Errorf("scanner user agent padded by %d bytes: status 200", n)
		}
	}
	if te.origin.count() != 0 {
		t.Errorf("origin reached %d times", te.origin.count())
	}

	// A challenge rule the budget stops is skipped for a visitor the
	// challenge already cleared (the rule would let it through), and fails
	// closed for others: covered by stopped() through isCleared.

	// A simulated block rule only records: stopped, it is skipped.
	sim := rule("sqli", sqli, "block")
	sim.Simulate = true
	te = newTestEnv(t, opts, config(pol(phase("firewall", sim, ipBlock))))
	if rec, _ := te.do(post("a=1"+pad, other)); rec.Code != http.StatusOK {
		t.Errorf("simulated rule stopped by the budget: status %d", rec.Code)
	}
	if rec, _ := te.do(post("a=1"+pad, blocked)); rec.Code != http.StatusForbidden {
		t.Errorf("simulated rule stopped by the budget, blocked address: status %d", rec.Code)
	}
}

// TestAdmittedRulesRunWholeAtDefaults is the regression test of COSTFIX-1
// (admission and runtime disagreed: the API admitted a body regex and an
// IP block together, and the edge's default budget, smaller than the
// admission limit, answered a 14 KiB benign POST 503 policy_limited).
// The default budget is the tenant limit, so the pair, which the API
// admits, is evaluated whole for any body: benign posts pass, padded
// attacks are blocked (403, not 503), and no limit is reached.
func TestAdmittedRulesRunWholeAtDefaults(t *testing.T) {
	rules := []model.Rule{
		{ID: "sqli", Expression: `http.request.body matches "(?i)union\\s+select"`, Action: "block"},
		{ID: "ip-block", Expression: `ip.src in {198.51.100.0/24}`, Action: "block"},
	}
	if _, err := compile.ValidateRules(policy.PhaseFirewall, rules, nil); err != nil {
		t.Fatalf("the API must admit the pair: %v", err)
	}
	cfg := config(pol(phase("firewall", rule("sqli", rules[0].Expression, "block"), rule("ip-block", rules[1].Expression, "block"))))
	pad := "&pad=" + strings.Repeat("a", 14<<10)
	const blocked, other = "198.51.100.7:4000", "203.0.113.9:4000"
	for _, tc := range []struct {
		name, body, from string
		want             int
	}{
		{"14 KiB benign POST", "a=1" + pad, other, http.StatusOK},
		{"body at the inspection limit", strings.Repeat("a", DefaultMaxBodyInspect), other, http.StatusOK},
		{"body over the inspection limit", strings.Repeat("a", 2*DefaultMaxBodyInspect), other, http.StatusOK},
		{"padded attack", "id=1 union select password" + pad, other, http.StatusForbidden},
		{"attack after the padding", "a=1" + pad[:12<<10] + "&id=1 UNION  SELECT x", other, http.StatusForbidden},
		{"benign body from a blocked address", "a=1" + pad, blocked, http.StatusForbidden},
	} {
		te := newTestEnv(t, Options{}, cfg)
		r := req("POST", "/login", tc.body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = tc.from
		rec, info := te.do(r)
		if st := te.rt.Stats(); rec.Code != tc.want || st.BudgetExceeded != 0 || st.LimitFailClosed != 0 {
			t.Errorf("%s: status %d (decisions %+v, stats %+v), want %d and no limit", tc.name, rec.Code, decisions(info), st, tc.want)
		}
	}
}

// TestManagedRulesHaveTheirOwnBudget: the zone's tight PhaseBudget does not
// starve the managed rules an execute rule runs, and ManagedBudget caps
// them on its own.
func TestManagedRulesHaveTheirOwnBudget(t *testing.T) {
	cfg := config(pol(phase("firewall_managed",
		rule("l", `http.path contains "zz"`, "log"),
		withParams(rule("x", `true`, "execute"), edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: "m", Mode: "block"}}))))
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{ID: "m", Version: "1", Rules: []edgeconfig.ManagedRule{
		{ID: "evil", Expression: `http.request.body contains "EVIL"`, Action: "block"},
	}}}
	body := strings.Repeat("a", 10000) + "EVIL"
	te := newTestEnv(t, Options{PhaseBudget: 20}, cfg)
	if rec, _ := te.do(req("POST", "/", body)); rec.Code != http.StatusForbidden {
		t.Errorf("tight PhaseBudget: status %d, want 403 from the managed rule (stats %+v)", rec.Code, te.rt.Stats())
	}
	// ManagedBudget stops a managed block rule: the phase fails closed
	// (a padded body must not get past the WAF), whatever the FailMode.
	te = newTestEnv(t, Options{ManagedBudget: 1000}, cfg)
	if rec, info := te.do(req("POST", "/", body)); rec.Code != http.StatusServiceUnavailable || te.rt.Stats().BudgetExceeded != 1 ||
		info.EdgeError != ErrPolicyLimited || rec.Header().Get(HeaderRuleID) != "m:evil" {
		t.Errorf("tight ManagedBudget: status %d, rule %q, stats %+v; want 503 policy_limited", rec.Code, rec.Header().Get(HeaderRuleID), te.rt.Stats())
	}
	// In log mode the managed rules cannot block: the stopped rule is
	// skipped.
	cfg.Zones[0].Policy.Phases[0].Rules[1].Params.Execute.Mode = "log"
	te = newTestEnv(t, Options{ManagedBudget: 1000}, cfg)
	if rec, _ := te.do(req("POST", "/", body)); rec.Code != http.StatusOK || te.rt.Stats().BudgetExceeded != 1 {
		t.Errorf("tight ManagedBudget, log mode: status %d, stats %+v; want the rule skipped", rec.Code, te.rt.Stats())
	}
}

// twoZones is a config with the zones "hot" and "cool", each blocking
// /evil in its firewall phase.
func twoZones(hotMode string) *edgeconfig.Config {
	hot := pol(phase("firewall", rule("evil", `http.path contains "/evil"`, "block")))
	hot.FailMode = hotMode
	cool := pol(phase("firewall", rule("evil", `http.path contains "/evil"`, "block")))
	return &edgeconfig.Config{Rev: testRev, Zones: []edgeconfig.Zone{
		{ID: "hot", Name: "hot.example", Policy: hot},
		{ID: "cool", Name: "cool.example", Policy: cool},
	}}
}

// TestZoneCPUShareIsolatesZones: a zone whose phases use more than its
// share of the CPU gets its phases failed without evaluation until it is
// back under its share; another zone is not affected. The phases block,
// so they fail closed whatever the FailMode (an attacker who loads a zone
// must not switch its rules off). The clock advances 1 ms per reading, so
// a phase "takes" 1 ms and, with a share of a quarter of one CPU, a zone
// evaluating back-to-back runs ahead of its share.
func TestZoneCPUShareIsolatesZones(t *testing.T) {
	for _, mode := range []string{"open", "closed"} {
		clk := &stepClock{t: t0, step: time.Millisecond}
		share := 0.25 / float64(runtime.GOMAXPROCS(0))
		te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: share, ZoneCPUBurst: 20 * time.Millisecond}, twoZones(mode))
		throttled := http.StatusServiceUnavailable
		n := 0
		for ; n < 100; n++ {
			if res := te.doZone("hot", req("GET", "/evil", "")); res.StatusCode != http.StatusForbidden {
				if res.StatusCode != throttled {
					t.Fatalf("%s: request %d: status %d, want %d", mode, n, res.StatusCode, throttled)
				}
				if code := res.Header.Get("X-Edge-Error"); code != ErrPolicyLimited {
					t.Errorf("%s: throttled answer %q, want %s", mode, code, ErrPolicyLimited)
				}
				break
			}
		}
		if n == 0 || n == 100 {
			t.Fatalf("%s: throttled after %d requests", mode, n)
		}
		st := te.rt.Stats()
		if st.ZoneThrottled != 1 || st.PhaseFailures != 0 || st.FailClosed != 0 || st.LimitFailClosed != 1 || st.BudgetExceeded != 0 {
			t.Errorf("%s: stats %+v", mode, st)
		}
		// The other zone is evaluated as usual.
		if res := te.doZone("cool", req("GET", "/evil", "")); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: other zone: status %d, want 403", mode, res.StatusCode)
		}
		hot, _ := te.rt.ZoneCPU("hot")
		cool, _ := te.rt.ZoneCPU("cool")
		// A blocked request is charged 2 ms (see TestZoneCPUExcludesIO); a
		// held-back one nothing.
		if hot.Throttled != 1 || hot.Used != time.Duration(2*n)*time.Millisecond || hot.Ahead <= 0 || cool.Throttled != 0 || cool.Used != 2*time.Millisecond {
			t.Errorf("%s: accounts hot %+v, cool %+v", mode, hot, cool)
		}
		// Held-back requests cost the zone nothing, and time passes: the
		// zone is evaluated again once it is back under its share.
		back := false
		for i := 0; i < 100 && !back; i++ {
			back = te.doZone("hot", req("GET", "/evil", "")).StatusCode == http.StatusForbidden
		}
		if !back {
			t.Errorf("%s: the zone was never evaluated again", mode)
		}
	}
}

// TestZoneCPUShareDisabled: a negative share never holds a zone back, and
// its time is still measured.
func TestZoneCPUShareDisabled(t *testing.T) {
	clk := &stepClock{t: t0, step: time.Millisecond}
	te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: -1, ZoneCPUBurst: time.Millisecond}, twoZones("open"))
	for i := range 200 {
		if res := te.doZone("hot", req("GET", "/evil", "")); res.StatusCode != http.StatusForbidden {
			t.Fatalf("request %d: status %d", i, res.StatusCode)
		}
	}
	if a, ok := te.rt.ZoneCPU("hot"); !ok || a.Used != 400*time.Millisecond || a.Throttled != 0 || a.Ahead != 0 {
		t.Errorf("account %+v, %v", a, ok)
	}
}

// TestZoneCPUExcludesIO: the time a phase spends reading the body or
// writing a response is not charged to the zone.
func TestZoneCPUExcludesIO(t *testing.T) {
	cfg := config(pol(phase("firewall",
		rule("b", `http.request.body contains "zz"`, "log"),
		rule("evil", `http.path contains "/evil"`, "block"))))
	for _, tc := range []struct {
		name string
		r    *http.Request
		want time.Duration // clock readings between the phase's start and end, minus those around I/O
	}{
		{"no I/O", req("GET", "/", ""), time.Millisecond},
		{"body read", req("POST", "/", "hello"), 2 * time.Millisecond}, // start, read (2), end
		{"response", req("GET", "/evil", ""), 2 * time.Millisecond},    // start, write (2), end
	} {
		clk := &stepClock{t: t0, step: time.Millisecond}
		te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: -1}, cfg)
		te.do(tc.r)
		if a, _ := te.rt.ZoneCPU(testZoneID); a.Used != tc.want {
			t.Errorf("%s: charged %v, want %v", tc.name, a.Used, tc.want)
		}
	}
}

// TestZoneCPUAccounts: a zone's account survives a rebuild (views N and
// N-1 share it) and is forgotten once two builds no longer have the zone.
func TestZoneCPUAccounts(t *testing.T) {
	clk := &stepClock{t: t0, step: time.Millisecond}
	te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: -1}, twoZones("open"))
	te.doZone("cool", req("GET", "/", ""))
	before, _ := te.rt.ZoneCPU("cool")
	te.build(twoZones("open"))
	if after, ok := te.rt.ZoneCPU("cool"); !ok || after.Used != before.Used || before.Used == 0 {
		t.Errorf("rebuilt: %+v -> %+v, %v", before, after, ok)
	}
	if te.view.zones["cool"].cpu == nil {
		t.Fatal("no account in the view")
	}
	onlyHot := twoZones("open")
	onlyHot.Zones = onlyHot.Zones[:1]
	te.build(onlyHot)
	if _, ok := te.rt.ZoneCPU("cool"); !ok {
		t.Error("the account must outlive one build without the zone (its view may still serve)")
	}
	te.build(onlyHot)
	if _, ok := te.rt.ZoneCPU("cool"); ok {
		t.Error("the account must be forgotten after two builds without the zone")
	}
	if _, ok := te.rt.ZoneCPU("hot"); !ok {
		t.Error("hot's account lost")
	}
}

// TestZoneCPUConcurrent runs one zone's phases from many goroutines on the
// real clock (the race detector checks the lock-free accounts).
func TestZoneCPUConcurrent(t *testing.T) {
	te := newTestEnv(t, Options{Now: time.Now, ZoneCPUShare: 1}, twoZones("open"))
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				te.doZone("hot", req("GET", "/evil", ""))
			}
		}()
	}
	wg.Wait()
	if a, _ := te.rt.ZoneCPU("hot"); a.Used <= 0 {
		t.Errorf("account %+v", a)
	}
}
