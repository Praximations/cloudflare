package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// rulesetGET is the body of GET /zones/{zone_id}/rulesets/{phase}.
type rulesetGET struct {
	model.Ruleset
	Warnings  []control.RuleWarning `json:"warnings"`
	PhaseCost int                   `json:"phase_cost"`
	DryRun    bool                  `json:"dry_run"`
}

// TestRulesetGETReportsAnalysis: GET of a phase's ruleset answers the
// warnings and the phase cost a write would report, over_budget included
// for rules stored over today's cost limits (they were only reported on a
// write before), with the ruleset's version as its ETag.
func TestRulesetGETReportsAnalysis(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID

	// A ruleset written through the API: its duplicate warning and cost.
	body := map[string]any{"rules": []map[string]any{
		{"id": "www", "expression": `http.host == "www.example.com"`, "action": "log"},
		{"id": "dup", "expression": `(http.host == "www.example.com")`, "action": "log"},
	}}
	var put rulesetGET
	e.do(t, "PUT", zp+"/rulesets/firewall", body).write(t, http.StatusCreated).decode(t, &put)
	var got rulesetGET
	r := e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, http.StatusOK)
	r.decode(t, &got)
	if got.ID != put.ID || got.Version != put.Version || len(got.Rules) != 2 || got.DryRun {
		t.Fatalf("GET = %s", r.body)
	}
	if r.header.Get("ETag") != etag(got.Version) {
		t.Errorf("ETag = %q, want %q", r.header.Get("ETag"), etag(got.Version))
	}
	if got.PhaseCost <= 0 || got.PhaseCost != put.PhaseCost {
		t.Errorf("GET phase_cost %d, PUT's %d", got.PhaseCost, put.PhaseCost)
	}
	if len(got.Warnings) != 1 || got.Warnings[0].Kind != "duplicate" || got.Warnings[0].RuleID != "dup" {
		t.Errorf("GET warnings = %+v, want the duplicate PUT reported (%+v)", got.Warnings, put.Warnings)
	}

	// Rules stored by an earlier version over today's cost limit (a write
	// would refuse them): GET reports them over_budget, naming the rule.
	legacy := model.Rule{ID: "legacy", Expression: `http.uri matches "(.*a){30}x"`, Action: "block"}
	if prog, err := policy.Compile(legacy.Expression, policy.Options{}); err != nil || prog.Cost() <= policy.MaxRuleCost {
		t.Fatalf("the legacy rule must compile over the tenant limit: %v", err)
	}
	z2 := e.createZone(t, "example.net")
	if _, err := e.store.Update(context.Background(), func(tx store.Tx) error {
		rs := &model.Ruleset{ZoneID: z2.ID, Phase: policy.PhaseFirewall, Rules: []model.Rule{legacy}}
		rs.Normalize()
		rs.Meta = model.Meta{ID: model.NewID(model.PrefixRuleset)}
		return store.Create(tx, model.KindRuleset, rs)
	}); err != nil {
		t.Fatal(err)
	}
	got = rulesetGET{}
	r = e.do(t, "GET", "/api/v1/zones/"+z2.ID+"/rulesets/firewall", nil).want(t, http.StatusOK)
	r.decode(t, &got)
	if len(got.Rules) != 1 || got.PhaseCost <= policy.MaxRuleCost {
		t.Errorf("GET of the stored rules: %s", r.body)
	}
	found := false
	for _, w := range got.Warnings {
		if w.Kind == compile.FindingOverBudget && w.RuleID == "legacy" && strings.Contains(w.Message, "http.uri") {
			found = true
		}
	}
	if !found {
		t.Errorf("GET warnings = %+v, want over_budget for rule legacy", got.Warnings)
	}

	// Errors stay as they were.
	e.do(t, "GET", zp+"/rulesets/ratelimit", nil).want(t, http.StatusNotFound)
	e.do(t, "GET", zp+"/rulesets/waf", nil).want(t, http.StatusNotFound)
	e.do(t, "GET", "/api/v1/zones/zn_missing/rulesets/firewall", nil).want(t, http.StatusNotFound)
}

// TestRulesetGETZoneDoesNotCompile: when the zone's stored configuration
// does not compile (a rule naming a list that is gone, or a broken rule in
// another phase: a legacy or damaged store, which stops every publish),
// GET still answers the ruleset with its version as ETag, phase_cost 0
// and one not_compiled warning with the compiler's message, so the
// operator can read the rules and fix them with a conditional PUT.
func TestRulesetGETZoneDoesNotCompile(t *testing.T) {
	e := newAPI(t)
	store1 := func(zoneID, phase string, rules ...model.Rule) *model.Ruleset {
		t.Helper()
		rs := &model.Ruleset{ZoneID: zoneID, Phase: phase, Rules: rules}
		rs.Normalize()
		rs.Meta = model.Meta{ID: model.NewID(model.PrefixRuleset)}
		if _, err := e.store.Update(context.Background(), func(tx store.Tx) error {
			return store.Create(tx, model.KindRuleset, rs)
		}); err != nil {
			t.Fatal(err)
		}
		return rs
	}
	wantNotCompiled := func(path, phase, mention string, rules int) rulesetGET {
		t.Helper()
		var got rulesetGET
		r := e.do(t, "GET", path, nil).want(t, http.StatusOK)
		r.decode(t, &got)
		if got.Phase != phase || len(got.Rules) != rules || got.PhaseCost != 0 {
			t.Fatalf("GET %s = %s", path, r.body)
		}
		if r.header.Get("ETag") != etag(got.Version) || got.Version == 0 {
			t.Errorf("ETag = %q, version %d", r.header.Get("ETag"), got.Version)
		}
		if len(got.Warnings) != 1 || got.Warnings[0].Kind != warningNotCompiled || got.Warnings[0].Phase != phase ||
			!strings.Contains(got.Warnings[0].Message, mention) {
			t.Fatalf("GET %s warnings = %+v, want one not_compiled naming %q", path, got.Warnings, mention)
		}
		return got
	}

	// The rule itself names a list that is gone.
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID
	store1(z.ID, policy.PhaseFirewall, model.Rule{ID: "gone", Expression: `ip.src in $gone`, Action: "block"})
	got := wantNotCompiled(zp+"/rulesets/firewall", policy.PhaseFirewall, "$gone", 1)
	e.do(t, "GET", zp+"/rulesets", nil).want(t, http.StatusOK)
	// The conditional PUT that fixes it, with GET's ETag, is accepted and
	// GET is back to the analysis.
	fixed := map[string]any{"rules": []map[string]any{{"id": "ok", "expression": `ip.src == 192.0.2.1`, "action": "block"}}}
	e.do(t, "PUT", zp+"/rulesets/firewall", fixed, "If-Match", etag(got.Version)).write(t, http.StatusOK)
	var after rulesetGET
	e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, http.StatusOK).decode(t, &after)
	if len(after.Warnings) != 0 || after.PhaseCost <= 0 || len(after.Rules) != 1 || after.Rules[0].ID != "ok" {
		t.Fatalf("GET after the fix = %+v", after)
	}

	// The cause is in another phase: this phase's GET still answers.
	z2 := e.createZone(t, "example.net")
	store1(z2.ID, policy.PhaseFirewall, model.Rule{ID: "fine", Expression: `http.host == "example.net"`, Action: "log"})
	store1(z2.ID, policy.PhaseRateLimit, model.Rule{ID: "broken", Expression: `http.host ==`, Action: "block"})
	wantNotCompiled("/api/v1/zones/"+z2.ID+"/rulesets/firewall", policy.PhaseFirewall, "broken", 1)

	// Errors other than a configuration that does not compile stay.
	e.do(t, "GET", zp+"/rulesets/waf", nil).want(t, http.StatusNotFound)
	e.do(t, "GET", "/api/v1/zones/zn_missing/rulesets/firewall", nil).want(t, http.StatusNotFound)
}
