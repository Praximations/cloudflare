package compile

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile/managed"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// fieldErrors returns the fields of a *model.ValidationError, in order.
func fieldErrors(t *testing.T, err error) []string {
	t.Helper()
	var ve *model.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("error %v (%T) is not a *model.ValidationError", err, err)
	}
	var out []string
	for _, fe := range ve.Errors {
		out = append(out, fe.Field)
	}
	return out
}

// fieldError returns the message of field f of ve ("" if absent).
func fieldError(ve *model.ValidationError, f string) string {
	for _, fe := range ve.Errors {
		if fe.Field == f {
			return fe.Message
		}
	}
	return ""
}

func dur(d time.Duration) model.Duration { return model.Duration(d) }

func rule(id, expr, action string) model.Rule {
	return model.Rule{ID: id, Expression: expr, Action: action}
}

func withParams(r model.Rule, p *model.RuleParams) model.Rule { r.Params = p; return r }

func rateLimit(chars ...string) *model.RuleParams {
	return &model.RuleParams{RateLimit: &model.RateLimitParams{
		Characteristics: chars, Period: dur(time.Minute), Requests: 100, Mitigation: "block",
	}}
}

func TestValidateRules(t *testing.T) {
	lists := map[string]string{"bad_ips": model.ListKindIP, "bad_agents": model.ListKindString}
	tests := []struct {
		name  string
		phase string
		rules []model.Rule
		want  []string // error fields; nil = valid
		text  string   // substring of the first error message
	}{
		{"valid firewall", "firewall", []model.Rule{
			rule("a", `ip.src in $bad_ips`, "block"),
			withParams(rule("b", `http.path starts_with "/admin"`, "block"), &model.RuleParams{Status: 451}),
			withParams(rule("c", `http.host == "api.example.com"`, "skip"), &model.RuleParams{Phases: []string{"ratelimit", "firewall_managed"}}),
			rule("d", `http.user_agent in $bad_agents`, "challenge"),
			rule("e", `true`, "log"),
		}, nil, ""},
		{"unknown phase", "waf", []model.Rule{rule("a", "true", "block")}, []string{"phase"}, `unknown phase "waf"`},
		{"syntax error has a caret", "firewall", []model.Rule{rule("a", "true", "log"), rule("b", `http.hots == "a"`, "block")},
			[]string{"rules[1].expression"}, "rule b: unknown field \"http.hots\" (line 1, column 1)\n  http.hots == \"a\"\n  ^"},
		{"disabled rules must compile too", "firewall", []model.Rule{{ID: "a", Expression: "1 ==", Action: "block", Enabled: new(bool)}},
			[]string{"rules[0].expression"}, ""},
		{"unknown list", "firewall", []model.Rule{rule("a", `ip.src in $nope`, "block")}, []string{"rules[0].expression"}, "nope"},
		{"list kind mismatch", "firewall", []model.Rule{rule("a", `ip.src in $bad_agents`, "block")}, []string{"rules[0].expression"}, ""},
		{"action not in phase", "firewall", []model.Rule{rule("a", "true", "cache")}, []string{"rules[0].action"}, "not allowed"},
		{"unknown action", "firewall", []model.Rule{rule("a", "true", "drop")}, []string{"rules[0].action"}, "unknown action"},
		{"execute reserved", "firewall_managed", []model.Rule{rule("a", "true", "execute")}, []string{"rules[0].action"}, "reserved"},
		{"block status low", "firewall", []model.Rule{withParams(rule("a", "true", "block"), &model.RuleParams{Status: 302})}, []string{"rules[0].params.status"}, ""},
		{"block status high", "access", []model.Rule{withParams(rule("a", "true", "block"), &model.RuleParams{Status: 500})}, []string{"rules[0].params.status"}, ""},
		{"block with phases", "firewall", []model.Rule{withParams(rule("a", "true", "block"), &model.RuleParams{Phases: []string{"cache"}})}, []string{"rules[0].params.phases"}, "does not take"},
		{"log with params", "firewall", []model.Rule{withParams(rule("a", "true", "log"), &model.RuleParams{Status: 403})}, []string{"rules[0].params.status"}, ""},
		{"skip without phases", "firewall", []model.Rule{rule("a", "true", "skip")}, []string{"rules[0].params.phases"}, "at least one"},
		{"skip backwards", "firewall", []model.Rule{withParams(rule("a", "true", "skip"), &model.RuleParams{Phases: []string{"access"}})}, []string{"rules[0].params.phases"}, "does not come after"},
		{"valid rate limit", "ratelimit", []model.Rule{withParams(rule("a", `http.path starts_with "/api"`, "rate_limit"),
			rateLimit("ip.src", `http.request.headers["X-Api-Key"]`))}, nil, ""},
		{"rate limit without params", "ratelimit", []model.Rule{rule("a", "true", "rate_limit")}, []string{"rules[0].params.rate_limit"}, "required"},
		{"rate limit no characteristics", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"), rateLimit())},
			[]string{"rules[0].params.rate_limit.characteristics"}, ""},
		{"rate limit too many characteristics", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"),
			rateLimit("ip.src", "http.host", "http.path", "http.method", "http.user_agent", "http.referer"))},
			[]string{"rules[0].params.rate_limit.characteristics"}, ""},
		{"rate limit bad characteristic", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"), rateLimit("ip.src", "ip.nope"))},
			[]string{"rules[0].params.rate_limit.characteristics[1]"}, ""},
		{"rate limit duplicate characteristic", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"),
			rateLimit(`http.request.headers["X-Key"]`, `http.request.headers["x-key"]`))},
			[]string{"rules[0].params.rate_limit.characteristics[1]"}, "duplicate"},
		{"rate limit ranges", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"), &model.RuleParams{RateLimit: &model.RateLimitParams{
			Characteristics: []string{"ip.src"}, Period: dur(2 * time.Hour), Requests: 0, Mitigation: "log", Timeout: dur(25 * time.Hour),
		}})}, []string{"rules[0].params.rate_limit.period", "rules[0].params.rate_limit.requests",
			"rules[0].params.rate_limit.mitigation", "rules[0].params.rate_limit.timeout"}, ""},
		{"rate limit short period", "ratelimit", []model.Rule{withParams(rule("a", "true", "rate_limit"), &model.RuleParams{RateLimit: &model.RateLimitParams{
			Characteristics: []string{"ip.src"}, Period: dur(500 * time.Millisecond), Requests: 1_000_001, Mitigation: "challenge",
		}})}, []string{"rules[0].params.rate_limit.period", "rules[0].params.rate_limit.requests"}, ""},
		{"valid cache", "cache", []model.Rule{
			withParams(rule("a", `http.path ends_with ".css"`, "cache"), &model.RuleParams{Cache: &model.CacheParams{EdgeTTL: dur(24 * time.Hour), IgnoreQuery: true}}),
			withParams(rule("b", `http.path starts_with "/api"`, "cache"), &model.RuleParams{Cache: &model.CacheParams{Bypass: true}}),
		}, nil, ""},
		{"cache without params", "cache", []model.Rule{rule("a", "true", "cache")}, []string{"rules[0].params.cache"}, "required"},
		{"cache empty", "cache", []model.Rule{withParams(rule("a", "true", "cache"), &model.RuleParams{Cache: &model.CacheParams{}})},
			[]string{"rules[0].params.cache"}, "at least one"},
		{"cache bypass with ttl", "cache", []model.Rule{withParams(rule("a", "true", "cache"), &model.RuleParams{Cache: &model.CacheParams{Bypass: true, EdgeTTL: dur(time.Hour)}})},
			[]string{"rules[0].params.cache.bypass"}, ""},
		{"cache ttl too long", "cache", []model.Rule{withParams(rule("a", "true", "cache"), &model.RuleParams{Cache: &model.CacheParams{
			EdgeTTL: dur(MaxCacheTTL + time.Hour), BrowserTTL: dur(-time.Second),
		}})}, []string{"rules[0].params.cache.edge_ttl", "rules[0].params.cache.browser_ttl"}, ""},
		{"several rules report each", "firewall", []model.Rule{rule("a", "(", "block"), rule("b", "true", "cache"), rule("c", "true", "block")},
			[]string{"rules[0].expression", "rules[1].action"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateRules(tc.phase, tc.rules, lists)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got.Cost <= 0 || len(got.Programs) != len(tc.rules) {
					t.Errorf("checked = %+v", got)
				}
				return
			}
			if err == nil {
				t.Fatalf("want errors for %v, got nil", tc.want)
			}
			if f := fieldErrors(t, err); !slices.Equal(f, tc.want) {
				t.Fatalf("fields = %q, want %q (%v)", f, tc.want, err)
			}
			if tc.text != "" {
				msg := err.(*model.ValidationError).Errors[0].Message
				if !strings.Contains(msg, tc.text) {
					t.Errorf("message %q does not contain %q", msg, tc.text)
				}
			}
		})
	}
}

func TestValidateRulesPhaseCost(t *testing.T) {
	expensive := `http.request.body matches "a.*b" or http.request.body matches "c.*d" or http.request.body matches "e.*f" or http.request.body matches "g.*h"`
	prog, err := policy.Compile(expensive, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if prog.Cost() > policy.MaxRuleCost {
		t.Fatalf("expression too costly (%d) for one rule", prog.Cost())
	}
	n := policy.MaxPhaseCost/prog.Cost() + 1
	if n > model.MaxRulesPerPhase {
		t.Fatalf("expression too cheap (%d) to exceed the phase cost in %d rules", prog.Cost(), model.MaxRulesPerPhase)
	}
	rules := make([]model.Rule, n)
	for i := range rules {
		rules[i] = rule(fmt.Sprintf("r%d", i), expensive, "log")
	}
	_, err = ValidateRules("firewall", rules, nil)
	if f := fieldErrors(t, err); !slices.Equal(f, []string{"rules"}) {
		t.Fatalf("fields = %q (%v)", f, err)
	}
	// The message names the total, the reserve for the bot rule, the
	// limit, the costliest rule and its costliest operation.
	msg := err.(*model.ValidationError).Errors[0].Message
	reserved, _ := ReservedPhaseCost(policy.PhaseFirewall)
	for _, want := range []string{
		fmt.Sprintf("the enabled rules cost %d", n*prog.Cost()),
		fmt.Sprintf("%d are reserved for the rule security.bot may add", reserved),
		fmt.Sprintf("limit of %d", policy.MaxPhaseCost),
		"rule r0",
		"matches over http.request.body (up to 16384 bytes",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q does not contain %q", msg, want)
		}
	}
	// Disabled rules do not count.
	rules[0].Enabled = new(bool)
	if _, err := ValidateRules("firewall", rules, nil); err != nil {
		t.Fatalf("with one rule disabled: %v", err)
	}

	// One rule over the per-rule limit: refused at the rule, naming its
	// costliest operation.
	heavy := rule("heavy", `http.request.body matches "[a-z]{60}"`, "block")
	_, err = ValidateRules("firewall", []model.Rule{heavy}, nil)
	if f := fieldErrors(t, err); !slices.Equal(f, []string{"rules[0].expression"}) ||
		!strings.Contains(err.Error(), fmt.Sprintf("exceeds the limit of %d per rule", policy.MaxRuleCost)) ||
		!strings.Contains(err.Error(), "matches over http.request.body (up to 16384 bytes") {
		t.Fatalf("fields = %q (%v)", f, err)
	}
	// A disabled rule costs nothing at the edge (it is not published): the
	// cost limits apply when a write enables it (review finding
	// costfix-3; they applied to disabled rules too, so a rule stored over
	// the limits could not be disabled).
	if _, err := ValidateRules("firewall", []model.Rule{disabled(heavy)}, nil); err != nil {
		t.Errorf("a disabled rule over the per-rule limit was refused: %v", err)
	}
}

// TestTenantLimitAdmitsOrdinaryRules: the tenant limit is sized so that
// ordinary rules fit together in one phase (decision D2 of the cost work):
// three case-insensitive regexes over the body, a path regex, twenty
// simple contains rules over 8 KiB fields and an IP list lookup, with the
// room reserved for the bot rule.
func TestTenantLimitAdmitsOrdinaryRules(t *testing.T) {
	rules := []model.Rule{
		rule("sqli", `http.request.body matches "(?i)union\\s+select"`, "block"),
		rule("xss", `http.request.body matches "(?i)<script"`, "block"),
		rule("traversal", `http.request.body matches "(?i)\\.\\./"`, "block"),
		rule("wp", `http.path matches "^/wp-(admin|login)"`, "block"),
		rule("listed", `ip.src in $blocked`, "block"),
	}
	fields := []string{`http.path`, `http.uri`, `http.query`, `http.user_agent`, `http.cookie`, `http.referer`, `http.request.headers["x-a"]`}
	for i := range 20 {
		rules = append(rules, rule(fmt.Sprintf("simple-%d", i), fmt.Sprintf(`%s contains "/x%d"`, fields[i%len(fields)], i), "block"))
	}
	checked, err := ValidateRules(policy.PhaseFirewall, rules, map[string]string{"blocked": model.ListKindIP})
	if err != nil {
		t.Fatalf("ordinary rules refused: %v", err)
	}
	t.Logf("cost %d + %d reserved of %d", checked.Cost, checked.Reserved, policy.MaxPhaseCost)
	if checked.Reserved <= 0 || checked.Cost+checked.Reserved > policy.MaxPhaseCost {
		t.Errorf("cost %d, reserved %d", checked.Cost, checked.Reserved)
	}
}

func TestChallengeKey(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	k := ChallengeKey(secret, "zn_a")
	raw, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(raw) != sha256.Size {
		t.Fatalf("key %q: %v (%d bytes)", k, err, len(raw))
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("challenge|zn_a"))
	if !hmac.Equal(raw, m.Sum(nil)) {
		t.Error("key is not HMAC-SHA256(secret, \"challenge|\"+zoneID)")
	}
	if ChallengeKey(secret, "zn_a") != k || ChallengeKey(secret, "zn_b") == k || ChallengeKey([]byte("other"), "zn_a") == k {
		t.Error("keys must be deterministic per (secret, zone)")
	}
	if ChallengeKey(nil, "zn_a") != "" {
		t.Error("no secret, no key")
	}
}

func TestCheckSettings(t *testing.T) {
	s := model.DefaultZoneSettings()
	if err := CheckSettings(s); err != nil {
		t.Fatal(err)
	}
	rs, _, _ := managed.Get(managed.CoreID)
	// Indexes refer to the normalised (sorted) list; the message names the ID.
	s.Security.WAF.Disabled = model.NewRuleIDs(rs.Rules[0].ID, "zz-no-such-rule")
	err := CheckSettings(s)
	if f := fieldErrors(t, err); !slices.Equal(f, []string{"security.waf.disabled[1]"}) || !strings.Contains(err.Error(), "zz-no-such-rule") {
		t.Fatalf("fields = %q (%v)", f, err)
	}
}

func TestBotExpressionCompiles(t *testing.T) {
	for _, th := range []int{1, 30, 99} {
		prog, err := policy.Compile(BotExpression(th), policy.Options{})
		if err != nil {
			t.Fatal(err)
		}
		env := policy.StaticEnv{"bot.score": policy.IntValue(int64(th - 1)), "bot.verified": policy.BoolValue(false), "bot.cleared": policy.BoolValue(false)}
		if ok, _ := prog.Eval(env, nil, nil); !ok {
			t.Errorf("threshold %d: score %d must match", th, th-1)
		}
		env["bot.score"] = policy.IntValue(int64(th))
		if ok, _ := prog.Eval(env, nil, nil); ok {
			t.Errorf("threshold %d: score %d must not match", th, th)
		}
	}
}

func TestAnalyzePolicy(t *testing.T) {
	p := &edgeconfig.Policy{Phases: []edgeconfig.Phase{
		{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "a", Expression: `http.host == "x"`, Action: "log"},
			{ID: "b", Expression: `(http.host == "x")`, Action: "block"},
			{ID: "c", Expression: `true`, Action: "block"},
			{ID: "d", Expression: `ip.src in $ips`, Action: "block"},
		}},
	}}
	findings, costs, err := AnalyzePolicy(p, map[string]string{"ips": "ip"})
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, f := range findings {
		kinds = append(kinds, f.Kind+":"+f.RuleID+"<"+f.Related)
	}
	if want := []string{"duplicate:b<a", "shadowed:d<c"}; !slices.Equal(kinds, want) {
		t.Errorf("findings = %q, want %q", kinds, want)
	}
	if costs["firewall"] <= 0 {
		t.Errorf("costs = %v", costs)
	}
	if f, c, err := AnalyzePolicy(nil, nil); f != nil || len(c) != 0 || err != nil {
		t.Error("a nil policy has no findings")
	}
	if _, _, err := AnalyzePolicy(p, nil); err == nil {
		t.Error("an unknown list must fail")
	}
}

// costlyRule is a firewall_managed log rule of a known static cost.
func costlyRule(t *testing.T) (string, int) {
	t.Helper()
	expr := `http.request.body matches "a.*b" or http.request.body matches "c.*d" or http.request.body matches "e.*f" or http.request.body matches "g.*h"`
	prog, err := policy.Compile(expr, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return expr, prog.Cost()
}

// TestManagedRulesAccountedApart: the managed rules a phase's execute rule
// runs have their own limit and budget, and never count against the
// zone's own rules (decision D1 of the cost work): a firewall_managed
// ruleset at the tenant limit compiles with the WAF at every paranoia
// level, and AnalyzePolicy reports the cost the edge budgets for the
// zone's rules (rules + the execute rule), without the managed rules.
func TestManagedRulesAccountedApart(t *testing.T) {
	expr, c := costlyRule(t)
	settings := func(paranoia int) model.ZoneSettings {
		s := model.DefaultZoneSettings()
		s.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: paranoia}
		return s
	}
	reserved, err := ReservedPhaseCost(policy.PhaseFirewallManaged)
	if err != nil || reserved != 1 {
		t.Fatalf("reserved = %d, %v; want 1 (the execute rule's \"true\")", reserved, err)
	}
	// The most rules of cost c that the tenant limit admits.
	n := (policy.MaxPhaseCost - reserved) / c
	rules := make([]model.Rule, n)
	for i := range rules {
		rules[i] = rule(fmt.Sprintf("r%d", i), expr, "log")
	}
	if _, err := ValidateRules(policy.PhaseFirewallManaged, rules, nil); err != nil {
		t.Fatalf("the rules fit: %v", err)
	}
	for paranoia := 1; paranoia <= managed.MaxParanoia; paranoia++ {
		managedCost, ok, err := managed.ExecutedCost(managed.CoreID, paranoia, nil)
		if err != nil || !ok || managedCost <= policy.MaxPhaseCost || managedCost > policy.MaxManagedPhaseCost {
			t.Fatalf("paranoia %d: managed cost %d, %v, %v", paranoia, managedCost, ok, err)
		}
		z := newZone("zn_a", "example.com", 1)
		z.Settings = settings(paranoia)
		f := ZoneFeatures{Rulesets: []*model.Ruleset{ruleset("rs_1", z.ID, policy.PhaseFirewallManaged, rules...)}}
		cz, _, err := CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
		if err != nil {
			t.Fatalf("paranoia %d: the WAF cannot fail because of the zone's rules: %v", paranoia, err)
		}
		if extra, err := SettingsPhaseCost(policy.PhaseFirewallManaged, z.Settings); err != nil || extra != 1 {
			t.Errorf("paranoia %d: SettingsPhaseCost = %d, %v; want 1", paranoia, extra, err)
		}
		if m, err := ManagedPhaseCost(policy.PhaseFirewallManaged, z.Settings); err != nil || m != managedCost {
			t.Errorf("paranoia %d: ManagedPhaseCost = %d, %v; want %d", paranoia, m, err, managedCost)
		}
		findings, costs, err := AnalyzePolicy(cz.Policy, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := n*c + 1; costs[policy.PhaseFirewallManaged] != want {
			t.Errorf("paranoia %d: AnalyzePolicy cost = %d, want %d (rules + execute rule)", paranoia, costs[policy.PhaseFirewallManaged], want)
		}
		for _, f := range findings {
			if f.Kind == FindingOverBudget {
				t.Errorf("paranoia %d: %+v", paranoia, f)
			}
		}
	}
	if m, err := ManagedPhaseCost(policy.PhaseFirewall, settings(4)); m != 0 || err != nil {
		t.Errorf("firewall phase: managed cost %d, %v", m, err)
	}
	// Disabled managed rules do not count; an unknown ruleset is reported.
	rs, _, _ := managed.Get(managed.CoreID)
	all, _, _ := managed.ExecutedCost(managed.CoreID, managed.MaxParanoia, nil)
	var ids []string
	for _, r := range rs.Rules {
		ids = append(ids, managed.CoreID+":"+r.ID)
	}
	if none, ok, err := managed.ExecutedCost(managed.CoreID, managed.MaxParanoia, ids); none != 0 || !ok || err != nil || all == 0 {
		t.Errorf("every rule disabled: %d, %v, %v (all %d)", none, ok, err, all)
	}
	if _, ok, err := managed.ExecutedCost("nope", 1, nil); ok || err != nil {
		t.Errorf("unknown ruleset: %v, %v", ok, err)
	}
	// The bot rule counts in the firewall phase; phases without implicit
	// rules cost nothing.
	s := settings(1)
	s.Security.Bot.Mode = model.BotBlock
	bot, err := SettingsPhaseCost(policy.PhaseFirewall, s)
	if prog, _ := policy.Compile(BotExpression(s.Security.Bot.Threshold), policy.Options{}); err != nil || bot != prog.Cost() {
		t.Errorf("bot cost = %d, %v", bot, err)
	}
	if n, err := SettingsPhaseCost(policy.PhaseCache, s); n != 0 || err != nil {
		t.Errorf("cache phase: %d, %v", n, err)
	}
}

// TestStoredRulesOverTheLimitStillCompile: rules stored under earlier,
// higher limits (decision D3 of the cost work) keep compiling, so the
// control plane keeps publishing; AnalyzePolicy reports each rule over
// the per-rule limit, and each phase over the phase limit (naming its
// costliest rule), as FindingOverBudget with what drives the cost, while
// a write of the same rules is refused.
func TestStoredRulesOverTheLimitStillCompile(t *testing.T) {
	expr, c := costlyRule(t)
	n := policy.MaxPhaseCost/c + 1
	var under []model.Rule // each within the per-rule limit, over the phase limit together
	for i := range n {
		under = append(under, rule(fmt.Sprintf("r%d", i), expr, "block"))
	}
	// A single rule far over the per-rule limit too (and over the old
	// managed-sized per-rule ceiling of 8M).
	huge := rule("huge", strings.Repeat(`http.request.body matches "[a-z]{200}" or `, 3)+`http.request.body matches "[a-z]{200}"`, "log")
	for _, tc := range []struct {
		name  string
		rules []model.Rule
		want  []string // rule ID and limit of each finding, in order
	}{
		{"phase over", under, []string{"r0 per phase"}},
		{"rule and phase over", append(slices.Clone(under), huge), []string{"huge per rule", "huge per phase"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateRules(policy.PhaseFirewall, tc.rules, nil); err == nil {
				t.Fatal("a write over the limits was admitted")
			}
			z := newZone("zn_a", "example.com", 1)
			f := ZoneFeatures{Rulesets: []*model.Ruleset{ruleset("rs_1", z.ID, policy.PhaseFirewall, tc.rules...)}}
			cz, _, err := CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
			if err != nil {
				t.Fatalf("stored rules over the limit must compile: %v", err)
			}
			findings, costs, err := AnalyzePolicy(cz.Policy, nil)
			if err != nil {
				t.Fatal(err)
			}
			if costs[policy.PhaseFirewall] <= policy.MaxPhaseCost {
				t.Errorf("cost %d", costs[policy.PhaseFirewall])
			}
			var got []string
			for _, f := range findings {
				if f.Kind != FindingOverBudget {
					continue
				}
				limit := "per rule"
				if strings.Contains(f.Message, "per phase") {
					limit = "per phase"
				}
				got = append(got, f.RuleID+" "+limit)
				if f.Phase != policy.PhaseFirewall || !strings.Contains(f.Message, "503 policy_limited") ||
					!strings.Contains(f.Message, "matches over http.request.body") || !strings.Contains(f.Message, "rules a write adds or changes must fit the limits") ||
					!strings.Contains(f.Message, "bytes of http.request.body (") {
					t.Errorf("finding %+v", f)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("over_budget findings %v, want %v", got, tc.want)
			}
		})
	}
}

// TestStoredLargeRegexesStillCompile: rules stored before
// policy.MaxRegexInsts existed, with regexes of up to about 40,000
// instructions over http.host (within the old per-rule limit), compile and
// publish with an over_budget warning each; a write of them is refused at
// the expression.
func TestStoredLargeRegexesStillCompile(t *testing.T) {
	rules := []model.Rule{
		rule("ok", `http.host == "a.example.com"`, "block"),
		rule("big", `http.host matches "[a-z]{1000}[0-9]{1000}[A-Z]{100}"`, "block"),               // about 2,100 instructions, under the cost limit
		rule("huge", `http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`, "log"),          // 32,002 instructions, over it
		disabled(rule("off", `http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`, "log")), // stored, not published
	}
	_, err := ValidateRules(policy.PhaseFirewall, rules, nil)
	var ve *model.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("write of large regexes = %v, want a validation error", err)
	}
	if fieldError(ve, "rules[0].expression") != "" {
		t.Errorf("rule ok refused: %v", ve)
	}
	for _, f := range []string{"rules[1].expression", "rules[2].expression"} {
		if msg := fieldError(ve, f); !strings.Contains(msg, "too large") || !strings.Contains(msg, fmt.Sprintf("the limit is %d", policy.MaxRegexInsts)) {
			t.Errorf("%s: %q, want the regex size limit", f, msg)
		}
	}
	// A disabled rule compiles with the bound of stored rules: it is not
	// published, and enabling it is a write the limits apply to.
	if msg := fieldError(ve, "rules[3].expression"); msg != "" {
		t.Errorf("disabled rule refused: %q", msg)
	}
	z := newZone("zn_a", "example.com", 1)
	f := ZoneFeatures{Rulesets: []*model.Ruleset{ruleset("rs_1", z.ID, policy.PhaseFirewall, rules...)}}
	cz, _, err := CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
	if err != nil {
		t.Fatalf("stored large regexes must compile: %v", err)
	}
	var ids []string
	for _, ph := range cz.Policy.Phases {
		if ph.Name == policy.PhaseFirewall {
			for _, r := range ph.Rules {
				ids = append(ids, r.ID)
			}
		}
	}
	if !slices.Equal(ids[:3], []string{"ok", "big", "huge"}) {
		t.Fatalf("published firewall rules %v", ids)
	}
	findings, _, err := AnalyzePolicy(cz.Policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range findings {
		if f.Kind == FindingOverBudget {
			got[f.RuleID]++
			if f.Phase != policy.PhaseFirewall || !strings.Contains(f.Message, "keep") || !strings.Contains(f.Message, "unchanged") {
				t.Errorf("finding %+v", f)
			}
		}
	}
	// big and huge each have a regex over the limit; huge is also over the
	// per-rule cost limit, and the costliest rule of a phase over the phase
	// limit.
	if got["big"] != 1 || got["huge"] != 3 || got["ok"] != 0 || got["off"] != 0 {
		t.Errorf("over_budget findings by rule = %v", got)
	}
}

// TestValidateRulesUpdateKeepsStoredRules is the regression test of review
// finding costfix-3: with a rule stored over the tenant limits in a phase,
// every write of the phase was refused (the per-rule limit applied to every
// rule, disabled or kept unchanged, and the phase limit counted it), so the
// tenant could neither disable the rule, nor reorder the rules, nor add an
// emergency block without first deleting or rewriting it. A write may now
// keep such rules unchanged; what it adds, changes or enables must fit the
// limits, and the phase's cost cannot grow past what it was stored with.
func TestValidateRulesUpdateKeepsStoredRules(t *testing.T) {
	ok := rule("ok", `http.path contains "/admin"`, "block")
	legacy := rule("legacy", `http.uri matches "(.*a){30}x"`, "block")                          // over the per-rule cost limit
	bigre := rule("bigre", `http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`, "log") // over the regex size limit
	emergency := rule("emergency", `ip.src in {203.0.113.0/24}`, "block")
	expr, c := costlyRule(t) // within the per-rule limit
	n := policy.MaxPhaseCost/c + 1
	var heavy []model.Rule // within the per-rule limit each, over the phase limit together, even without one
	for i := range n + 1 {
		heavy = append(heavy, rule(fmt.Sprintf("h%d", i), expr, "block"))
	}
	fits := heavy[:n-1]
	for _, tc := range []struct {
		name          string
		stored, write []model.Rule
		wantErr       string // "" accepted
	}{
		// A phase holding rules stored over the per-rule limits.
		{"unchanged", []model.Rule{ok, legacy, bigre}, []model.Rule{ok, legacy, bigre}, ""},
		{"reordered", []model.Rule{ok, legacy, bigre}, []model.Rule{bigre, legacy, ok}, ""},
		{"legacy disabled", []model.Rule{ok, legacy, bigre}, []model.Rule{ok, disabled(legacy), disabled(bigre)}, ""},
		{"emergency added", []model.Rule{ok, legacy, bigre}, []model.Rule{emergency, ok, legacy, bigre}, ""},
		{"legacy removed", []model.Rule{ok, legacy, bigre}, []model.Rule{ok}, ""},
		{"rules within the limits fill the phase", []model.Rule{ok, legacy}, append(slices.Clone(fits), legacy), ""},
		{"legacy changed", []model.Rule{ok, legacy}, []model.Rule{ok, rule("legacy", `http.uri matches "(.*a){31}x"`, "block")},
			"rules[1].expression: rule legacy: expression cost"},
		{"large regex changed", []model.Rule{ok, bigre}, []model.Rule{ok, rule("bigre", `http.host matches "(abcdefghijklmnopqrstuvwxyz0124){1000}"`, "log")},
			"rules[1].expression: rule bigre: regular expression too large"},
		{"legacy copied under another ID", []model.Rule{ok, legacy}, []model.Rule{ok, legacy, rule("copy", legacy.Expression, "block")},
			"rules[2].expression: rule copy: expression cost"},
		{"legacy enabled", []model.Rule{ok, disabled(legacy)}, []model.Rule{ok, legacy}, "rules[1].expression: rule legacy: expression cost"},
		{"rules within the limits over the phase limit", []model.Rule{ok, legacy}, append(slices.Clone(heavy), legacy), "over the phase cost limit"},
		// A phase stored over the phase limit only (each rule within the
		// per-rule limit): a write may not raise its cost.
		{"heavy phase unchanged", heavy, slices.Concat(heavy[1:], heavy[:1]), ""},
		{"heavy phase, one disabled", heavy, append(slices.Clone(heavy[1:]), disabled(heavy[0])), ""},
		{"heavy phase, one replaced", heavy, append(slices.Clone(heavy[1:]), rule("cheap", `http.host == "a"`, "block")), ""},
		{"heavy phase, emergency added", heavy, append(slices.Clone(heavy), emergency), "The phase is stored over the limits"},
		// A phase within the limits: kept rules count as before, so a phase
		// cannot grow past the limit one write at a time.
		{"fitting phase grown", fits, append(slices.Clone(fits), rule("more", expr, "block")), "over the phase cost limit"},
		{"new phase", nil, heavy, "over the phase cost limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateRulesUpdate(policy.PhaseFirewall, tc.stored, tc.write, nil)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("admitted, want %q", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestOverBudgetFindingStatesCoverage is the regression test of review
// finding costfix-4: a phase stored under the earlier model's limits can
// cost many times the edge's budget, which then stops its rules on inputs
// of ordinary length, not only on long ones (50 body signatures, 1,703
// units each under the old model and 295,033 now, exhaust the budget above
// about 830 bytes of body). The finding said only "long inputs"; it now
// states the share of the fields' length bounds the budget pays for.
func TestOverBudgetFindingStatesCoverage(t *testing.T) {
	var sigs []model.Rule
	for i := range 50 {
		sigs = append(sigs, rule(fmt.Sprintf("sig%02d", i), fmt.Sprintf(`http.request.body matches "(?i)union\\s+select%02d"`, i), "block"))
	}
	z := newZone("zn_a", "example.com", 1)
	f := ZoneFeatures{Rulesets: []*model.Ruleset{ruleset("rs_1", z.ID, policy.PhaseFirewall, sigs...)}}
	cz, _, err := CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
	if err != nil {
		t.Fatal(err)
	}
	findings, costs, err := AnalyzePolicy(cz.Policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	cost := costs[policy.PhaseFirewall]
	share := float64(policy.MaxPhaseCost) / float64(cost)
	want := fmt.Sprintf("inputs up to about %d of the 16384 bytes of http.request.body (%.1f%% of the fields' length bounds)", int(16384*share), 100*share)
	var found bool
	for _, f := range findings {
		if f.Kind == FindingOverBudget && strings.Contains(f.Message, "per phase") {
			found = true
			t.Logf("%s", f.Message)
			if !strings.Contains(f.Message, want) {
				t.Errorf("finding %q does not state %q", f.Message, want)
			}
		}
	}
	if !found {
		t.Fatalf("no over_budget finding for a phase costing %d", cost)
	}
	if n := int(16384 * share); n > 2048 {
		t.Errorf("the budget covers %d bytes of body; the case is meant to show a short cut-off", n)
	}
}

// TestCompileAppliesPurgeBudget: Compile bounds the purges of all zones
// together (model.PrunePurgeStates), oldest folded first, so stored purge
// data can never grow the snapshot without bound.
func TestCompileAppliesPurgeBudget(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	var zones []*model.Zone
	var states []*model.PurgeState
	for i := range 4 {
		z := newZone(fmt.Sprintf("zn_%d", i), fmt.Sprintf("example%d.com", i), 1)
		zones = append(zones, z)
		ps := &model.PurgeState{Meta: model.Meta{ID: z.ID}, ZoneID: z.ID}
		for j := range 5 {
			ps.Purges = append(ps.Purges, model.Purge{Kind: model.PurgeTag, Values: []string{fmt.Sprintf("tag-%d-%d", i, j)},
				At: now.Add(-time.Hour + time.Duration(4*j+i)*time.Second)})
		}
		states = append(states, ps)
	}
	in := newInput(zones...)
	in.Now = now
	in.PurgeStates = states
	in.PurgeBudget = model.PurgeBudget{MaxBytes: 1 << 30, MaxValues: 10}
	cfg, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	values := 0
	var oldestKept, newestFolded time.Time
	for _, z := range cfg.Zones {
		if z.Cache == nil {
			continue
		}
		if z.Cache.PurgedBefore.After(newestFolded) {
			newestFolded = z.Cache.PurgedBefore
		}
		for _, p := range z.Cache.Purges {
			values += len(p.Values)
			if oldestKept.IsZero() || p.At.Before(oldestKept) {
				oldestKept = p.At
			}
		}
	}
	if values != 10 || !oldestKept.After(newestFolded) || newestFolded.IsZero() {
		t.Errorf("kept %d values (budget 10); oldest kept %v, newest folded %v", values, oldestKept, newestFolded)
	}
	for _, ps := range states {
		if len(ps.Purges) != 5 || !ps.PurgedBefore.IsZero() {
			t.Fatal("Compile modified its input")
		}
	}
}
