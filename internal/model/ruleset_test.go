package model

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func validRuleset() Ruleset {
	return Ruleset{ZoneID: "zn_1", Phase: "firewall", Rules: []Rule{
		{ID: "block-admin", Expression: `http.request.uri.path starts_with "/admin"`, Action: "block"},
		{ID: "r2", Expression: `ip.src in {192.0.2.0/24}`, Action: "allow", Description: "office\twith a tab\nand a newline"},
	}}
}

func TestRulesetNormalize(t *testing.T) {
	rs := Ruleset{Phase: " firewall ", Rules: []Rule{
		{ID: "", Expression: "true", Action: " block ", Params: &RuleParams{}},
		{ID: " keep ", Expression: "true", Action: "log", Enabled: new(bool)},
		{ID: "p", Expression: "true", Action: "block", Params: &RuleParams{Status: 429}},
	}}
	rs.Normalize()
	if rs.Phase != "firewall" {
		t.Errorf("phase = %q", rs.Phase)
	}
	if !regexp.MustCompile(`^r[a-z2-7]{16}$`).MatchString(rs.Rules[0].ID) {
		t.Errorf("generated rule ID %q, want r + 16 base32 characters", rs.Rules[0].ID)
	}
	if ValidateRuleID(rs.Rules[0].ID) != nil {
		t.Errorf("generated rule ID %q does not validate", rs.Rules[0].ID)
	}
	if rs.Rules[0].Action != "block" || rs.Rules[0].Params != nil {
		t.Errorf("rule 0 = %+v; want trimmed action and zero params dropped", rs.Rules[0])
	}
	if rs.Rules[0].Enabled == nil || !*rs.Rules[0].Enabled || !rs.Rules[0].IsEnabled() {
		t.Error("omitted enabled must default to true and be explicit")
	}
	if rs.Rules[1].ID != "keep" || rs.Rules[1].IsEnabled() {
		t.Errorf("rule 1 = %+v; want ID trimmed and explicit false kept", rs.Rules[1])
	}
	if rs.Rules[2].Params == nil || rs.Rules[2].Params.Status != 429 {
		t.Error("non-zero params must be kept")
	}
	if a, b := NewRuleID(), NewRuleID(); a == b {
		t.Errorf("NewRuleID repeated %q", a)
	}
}

func TestRuleEnabledJSON(t *testing.T) {
	var r Rule
	if err := json.Unmarshal([]byte(`{"id":"a","expression":"true","action":"block"}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.Enabled != nil || !r.IsEnabled() {
		t.Errorf("absent enabled: %v", r.Enabled)
	}
	if err := json.Unmarshal([]byte(`{"enabled":false}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.IsEnabled() {
		t.Error("enabled:false must disable")
	}
}

func TestRulesetValidate(t *testing.T) {
	long := func(n int) string { return strings.Repeat("a", n) }
	tests := []struct {
		name   string
		mutate func(*Ruleset)
		want   []string
	}{
		{"valid", func(*Ruleset) {}, nil},
		{"no zone", func(r *Ruleset) { r.ZoneID = "" }, []string{"zone_id"}},
		{"no phase", func(r *Ruleset) { r.Phase = "" }, []string{"phase"}},
		{"empty rules", func(r *Ruleset) { r.Rules = nil }, nil},
		{"missing id", func(r *Ruleset) { r.Rules[0].ID = "" }, []string{"rules[0].id"}},
		{"uppercase id", func(r *Ruleset) { r.Rules[0].ID = "Block" }, []string{"rules[0].id"}},
		{"id starting with dash", func(r *Ruleset) { r.Rules[0].ID = "-x" }, []string{"rules[0].id"}},
		{"id with dot", func(r *Ruleset) { r.Rules[0].ID = "a.b" }, []string{"rules[0].id"}},
		{"id 64 chars", func(r *Ruleset) { r.Rules[0].ID = long(64) }, nil},
		{"id 65 chars", func(r *Ruleset) { r.Rules[0].ID = long(65) }, []string{"rules[0].id"}},
		{"reserved prefix", func(r *Ruleset) { r.Rules[0].ID = "platform-waf" }, []string{"rules[0].id"}},
		{"duplicate id", func(r *Ruleset) { r.Rules[1].ID = r.Rules[0].ID }, []string{"rules[1].id"}},
		{"no expression", func(r *Ruleset) { r.Rules[0].Expression = "  " }, []string{"rules[0].expression"}},
		{"expression at limit", func(r *Ruleset) { r.Rules[0].Expression = long(MaxRuleExpression) }, nil},
		{"expression too long", func(r *Ruleset) { r.Rules[0].Expression = long(MaxRuleExpression + 1) }, []string{"rules[0].expression"}},
		{"no action", func(r *Ruleset) { r.Rules[1].Action = "" }, []string{"rules[1].action"}},
		{"description too long", func(r *Ruleset) { r.Rules[0].Description = long(MaxRuleDescription + 1) }, []string{"rules[0].description"}},
		{"description control char", func(r *Ruleset) { r.Rules[0].Description = "a\x00b" }, []string{"rules[0].description"}},
		{"description invalid utf8", func(r *Ruleset) { r.Rules[0].Description = "a\xffb" }, []string{"rules[0].description"}},
		{"too many characteristics", func(r *Ruleset) {
			r.Rules[0].Params = &RuleParams{RateLimit: &RateLimitParams{Characteristics: make([]string, 65)}}
		}, []string{"rules[0].params.rate_limit.characteristics"}},
		{"too many skip phases", func(r *Ruleset) {
			r.Rules[0].Params = &RuleParams{Phases: make([]string, 17)}
		}, []string{"rules[0].params.phases"}},
		{"too many rules", func(r *Ruleset) {
			r.Rules = make([]Rule, MaxRulesPerPhase+1)
		}, []string{"rules"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rs := validRuleset()
			tc.mutate(&rs)
			checkFields(t, rs.Validate(), tc.want...)
		})
	}
}

func TestRulesetLimitIsInclusive(t *testing.T) {
	rs := Ruleset{ZoneID: "zn_1", Phase: "firewall", Rules: make([]Rule, MaxRulesPerPhase)}
	for i := range rs.Rules {
		rs.Rules[i] = Rule{Expression: "true", Action: "log"}
	}
	rs.Normalize()
	checkFields(t, rs.Validate())
	if rs.ScopeID() != "zn_1" {
		t.Error("rulesets are zone-scoped")
	}
}
