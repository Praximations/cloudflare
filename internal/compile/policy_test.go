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
	// Disabled rules do not count.
	rules[0].Enabled = new(bool)
	if _, err := ValidateRules("firewall", rules, nil); err != nil {
		t.Fatalf("with one rule disabled: %v", err)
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

// TestManagedRulesCountInPhaseCost: the edge bounds a phase's cost with the
// managed rules its execute rule runs included (security/view.go
// buildPhase), so the compiler must count them too. A firewall_managed
// ruleset that fits the limit alone but not together with the WAF's
// managed rules must not compile, and AnalyzePolicy reports the cost the
// edge computes.
func TestManagedRulesCountInPhaseCost(t *testing.T) {
	expr, c := costlyRule(t)
	settings := func(paranoia int) model.ZoneSettings {
		s := model.DefaultZoneSettings()
		s.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: paranoia}
		return s
	}
	for paranoia := 1; paranoia <= managed.MaxParanoia; paranoia++ {
		managedCost, ok, err := managed.ExecutedCost(managed.CoreID, paranoia, nil)
		if err != nil || !ok || managedCost <= c {
			t.Fatalf("paranoia %d: managed cost %d, %v, %v (must exceed one rule's cost %d)", paranoia, managedCost, ok, err, c)
		}
		// The most rules of cost c that fit alone; with the managed rules
		// (and the execute rule, cost 1) they do not.
		n := policy.MaxPhaseCost / c
		if n*c+managedCost+1 <= policy.MaxPhaseCost {
			t.Fatalf("paranoia %d: %d rules plus the managed rules fit", paranoia, n)
		}
		rules := make([]model.Rule, n)
		for i := range rules {
			rules[i] = rule(fmt.Sprintf("r%d", i), expr, "log")
		}
		if _, err := ValidateRules(policy.PhaseFirewallManaged, rules, nil); err != nil {
			t.Fatalf("the rules alone fit: %v", err)
		}
		z := newZone("zn_a", "example.com", 1)
		z.Settings = settings(paranoia)
		f := ZoneFeatures{Rulesets: []*model.Ruleset{ruleset("rs_1", z.ID, policy.PhaseFirewallManaged, rules...)}}
		_, _, err = CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
		if err == nil || !strings.Contains(err.Error(), "exceeds the limit") || !strings.Contains(err.Error(), "managed") {
			t.Fatalf("paranoia %d: CompileZoneWith = %v, want a phase cost error counting the managed rules", paranoia, err)
		}
		extra, err := SettingsPhaseCost(policy.PhaseFirewallManaged, z.Settings)
		if err != nil || extra != managedCost+1 {
			t.Errorf("paranoia %d: SettingsPhaseCost = %d, %v; want %d", paranoia, extra, err, managedCost+1)
		}

		// One rule fewer fits, and the reported cost is the edge's.
		f.Rulesets[0] = ruleset("rs_1", z.ID, policy.PhaseFirewallManaged, rules[:n-(managedCost/c+1)]...)
		cz, _, err := CompileZoneWith(Platform{}, z, nil, nil, nil, nil, time.Unix(0, 0), f)
		if err != nil {
			t.Fatalf("paranoia %d: %v", paranoia, err)
		}
		_, costs, err := AnalyzePolicy(cz.Policy, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := len(f.Rulesets[0].Rules)*c + 1 + managedCost; costs[policy.PhaseFirewallManaged] != want {
			t.Errorf("paranoia %d: AnalyzePolicy cost = %d, want %d (rules + execute + managed)", paranoia, costs[policy.PhaseFirewallManaged], want)
		}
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
