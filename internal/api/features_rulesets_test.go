package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// errorBodyOf decodes an error response.
func errorBodyOf(t *testing.T, r *response) errorDetail {
	t.Helper()
	var b errorBody
	r.decode(t, &b)
	if b.Error.Code == "" {
		t.Fatalf("not an error envelope: %s", r.body)
	}
	return b.Error
}

func TestRulesetsAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID

	// Empty to begin with.
	if got := decodeList[model.Ruleset](t, e.do(t, "GET", zp+"/rulesets", nil).want(t, 200)); len(got) != 0 {
		t.Fatalf("rulesets = %+v", got)
	}
	e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, 404)

	// Create.
	body := map[string]any{"rules": []map[string]any{
		{"id": "admin", "expression": `http.path starts_with "/admin"`, "action": "block", "params": map[string]any{"status": 451}},
		{"expression": `http.host == "www.example.com"`, "action": "log"},
		{"id": "dup", "expression": `(http.host == "www.example.com")`, "action": "log"},
	}}
	r := e.do(t, "PUT", zp+"/rulesets/firewall", body).write(t, http.StatusCreated)
	var out struct {
		model.Ruleset
		Warnings  []control.RuleWarning `json:"warnings"`
		PhaseCost int                   `json:"phase_cost"`
		DryRun    bool                  `json:"dry_run"`
	}
	r.decode(t, &out)
	if out.ID == "" || out.Phase != "firewall" || len(out.Rules) != 3 || out.Rules[1].ID == "" || out.PhaseCost <= 0 || out.DryRun {
		t.Fatalf("ruleset = %s", r.body)
	}
	if len(out.Warnings) != 1 || out.Warnings[0].Kind != "duplicate" || out.Warnings[0].RuleID != "dup" {
		t.Errorf("warnings = %+v", out.Warnings)
	}
	if r.header.Get("ETag") != etag(out.Version) {
		t.Errorf("ETag = %q", r.header.Get("ETag"))
	}
	rev := r.rev(t)

	// Read back.
	var got model.Ruleset
	e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, 200).decode(t, &got)
	if got.Version != out.Version || got.Rules[0].Params.Status != 451 {
		t.Errorf("GET = %+v", got)
	}
	if all := decodeList[model.Ruleset](t, e.do(t, "GET", zp+"/rulesets", nil).want(t, 200)); len(all) != 1 {
		t.Errorf("list = %+v", all)
	}

	// A dry run validates and reports but commits nothing.
	dry := map[string]any{"rules": []map[string]any{{"id": "x", "expression": "true", "action": "block"}}}
	r = e.do(t, "PUT", zp+"/rulesets/firewall?dry_run=true", dry).want(t, 200)
	r.decode(t, &out)
	if !out.DryRun || r.rev(t) != rev || len(out.Rules) != 1 {
		t.Errorf("dry run: rev %d (was %d) %s", r.rev(t), rev, r.body)
	}
	e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, 200).decode(t, &got)
	if len(got.Rules) != 3 {
		t.Error("the dry run replaced the rules")
	}
	e.do(t, "PUT", zp+"/rulesets/firewall?dry_run=maybe", dry).want(t, 400)

	// If-Match.
	e.do(t, "PUT", zp+"/rulesets/firewall", dry, "If-Match", etag(got.Version+1)).want(t, http.StatusPreconditionFailed)
	e.do(t, "PUT", zp+"/rulesets/firewall", dry, "If-Match", etag(got.Version)).write(t, 200)

	// Validation: details per rule, with the caret rendering.
	bad := map[string]any{"rules": []map[string]any{
		{"id": "ok", "expression": "true", "action": "log"},
		{"id": "typo", "expression": `http.hots == "a"`, "action": "block"},
		{"id": "wrong-action", "expression": "true", "action": "cache"},
	}}
	eb := errorBodyOf(t, e.do(t, "PUT", zp+"/rulesets/firewall", bad).want(t, 422))
	if eb.Code != "validation_failed" || len(eb.Details) != 2 || eb.Details[0].Field != "rules[1].expression" || eb.Details[1].Field != "rules[2].action" {
		t.Fatalf("details = %+v", eb.Details)
	}
	if want := "rule typo: unknown field \"http.hots\" (line 1, column 1)\n  http.hots == \"a\"\n  ^"; eb.Details[0].Message != want {
		t.Errorf("message = %q, want %q", eb.Details[0].Message, want)
	}
	e.do(t, "PUT", zp+"/rulesets/firewall", `{}`).want(t, 422)
	e.do(t, "PUT", zp+"/rulesets/firewall", `{"rules":[{"id":"a","expression":"true","action":"log","nope":1}]}`).want(t, 400)
	e.do(t, "PUT", zp+"/rulesets/waf", dry).want(t, 422)
	e.do(t, "GET", zp+"/rulesets/waf", nil).want(t, 404)
	e.do(t, "PUT", "/api/v1/zones/zn_missing/rulesets/firewall", dry).want(t, 404)
	e.do(t, "PUT", zp+"/rulesets/firewall", `{"rules":[`+strings.Repeat(`{"id":"a","expression":"true","action":"log"},`, 100000)+`{}]}`).want(t, 413)

	// Methods.
	r = e.do(t, "POST", zp+"/rulesets/firewall", `{}`).want(t, 405)
	if r.header.Get("Allow") == "" {
		t.Error("no Allow header")
	}
	e.do(t, "PATCH", zp+"/rulesets/firewall", `{}`).want(t, 405)

	// Delete.
	e.do(t, "GET", zp+"/rulesets/firewall", nil).want(t, 200).decode(t, &got)
	e.do(t, "DELETE", zp+"/rulesets/firewall", nil, "If-Match", etag(got.Version+1)).want(t, 412)
	e.do(t, "DELETE", zp+"/rulesets/firewall", nil, "If-Match", etag(got.Version)).write(t, 204)
	e.do(t, "DELETE", zp+"/rulesets/firewall", nil).want(t, 404)
}

func TestRulesetsTestAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID
	e.do(t, "PUT", zp+"/rulesets/firewall", map[string]any{"rules": []map[string]any{
		{"id": "admin", "expression": `http.path starts_with "/admin"`, "action": "block"},
		{"id": "agent", "expression": `http.request.headers["x-agent"] == "bad"`, "action": "challenge"},
	}}).write(t, 201)
	e.do(t, "PATCH", zp+"/settings", `{"security":{"waf":{"mode":"block"}}}`).write(t, 200)

	type result struct {
		Phases []struct {
			Phase string `json:"phase"`
			Rules []struct {
				RuleID  string `json:"rule_id"`
				Action  string `json:"action"`
				Result  string `json:"result"`
				Reached bool   `json:"reached"`
			} `json:"rules"`
		} `json:"phases"`
		FirstTerminating *struct {
			Phase         string `json:"phase"`
			RuleID        string `json:"rule_id"`
			ManagedRuleID string `json:"managed_rule_id"`
			Action        string `json:"action"`
		} `json:"first_terminating"`
		Fields map[string]string `json:"fields"`
	}
	var res result
	e.do(t, "POST", zp+"/rulesets/test", map[string]any{
		"method": "GET", "url": "https://www.example.com/admin", "headers": map[string]string{"X-Agent": "bad"},
		"client_ip": "198.51.100.1", "signals": map[string]any{"bot.score": 80},
	}).want(t, 200).decode(t, &res)
	if len(res.Phases) != 2 || res.Phases[0].Phase != "firewall" || res.Phases[1].Phase != "firewall_managed" {
		t.Fatalf("phases = %+v", res.Phases)
	}
	fw := res.Phases[0].Rules
	if fw[0].RuleID != "admin" || fw[0].Result != "true" || !fw[0].Reached || fw[1].Result != "true" || fw[1].Reached {
		t.Errorf("firewall = %+v", fw)
	}
	if ft := res.FirstTerminating; ft == nil || ft.Phase != "firewall" || ft.RuleID != "admin" || ft.Action != "block" {
		t.Errorf("first_terminating = %+v", res.FirstTerminating)
	}
	if res.Fields["bot.score"] != "80" || res.Fields[`http.request.headers["x-agent"]`] != "bad" {
		t.Errorf("fields = %v", res.Fields)
	}
	// The managed WAF.
	e.do(t, "POST", zp+"/rulesets/test", map[string]any{"url": "https://www.example.com/.git/config"}).want(t, 200).decode(t, &res)
	if ft := res.FirstTerminating; ft == nil || ft.RuleID != "platform-waf" || ft.ManagedRuleID != "sensitive-vcs" {
		t.Errorf("first_terminating = %+v", res.FirstTerminating)
	}
	// A request nothing stops.
	e.do(t, "POST", zp+"/rulesets/test", map[string]any{"url": "https://www.example.com/"}).want(t, 200).decode(t, &res)
	if res.FirstTerminating != nil || !strings.Contains(string(e.do(t, "POST", zp+"/rulesets/test", map[string]any{"url": "https://www.example.com/"}).body), `"first_terminating":null`) {
		t.Errorf("first_terminating = %+v", res.FirstTerminating)
	}
	// Validation.
	eb := errorBodyOf(t, e.do(t, "POST", zp+"/rulesets/test", map[string]any{"url": "nope"}).want(t, 422))
	if len(eb.Details) != 1 || eb.Details[0].Field != "url" {
		t.Errorf("details = %+v", eb.Details)
	}
	e.do(t, "POST", zp+"/rulesets/test", map[string]any{"url": "https://www.example.com/", "signals": map[string]any{"bot.score": "x"}}).want(t, 422)
	e.do(t, "POST", zp+"/rulesets/test", `{"url":"https://www.example.com/","extra":1}`).want(t, 400)
	e.do(t, "POST", "/api/v1/zones/zn_missing/rulesets/test", map[string]any{"url": "https://www.example.com/"}).want(t, 404)
	// "test" is not a phase.
	e.do(t, "GET", zp+"/rulesets/test", nil).want(t, 404)
}

func TestManagedRulesetsAPI(t *testing.T) {
	e := newAPI(t)
	all := decodeList[edgeconfig.ManagedRuleset](t, e.do(t, "GET", "/api/v1/managed_rulesets", nil).want(t, 200))
	if len(all) != 1 || all[0].ID != "platform-core" || all[0].Version == "" || len(all[0].Rules) < 25 {
		t.Fatalf("managed rulesets = %+v", all)
	}
	for _, r := range all[0].Rules {
		if r.ID == "" || r.Description == "" || r.Paranoia < 1 || len(r.Tags) == 0 {
			t.Errorf("rule = %+v", r)
		}
	}
	e.do(t, "POST", "/api/v1/managed_rulesets", `{}`).want(t, 405)
}

func TestSecuritySettingsAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID
	if z.Settings.Security.Bot.Threshold != 30 || !z.Settings.Cache.Enabled || z.Settings.Cache.MaxObjectSize != 32<<20 {
		t.Fatalf("defaults = %+v", z.Settings)
	}
	// Nested PATCH keeps sibling settings.
	var out model.Zone
	e.do(t, "PATCH", zp+"/settings", `{"security":{"bot":{"mode":"challenge"}},"cache":{"query_string":"sort"}}`).write(t, 200).decode(t, &out)
	if s := out.Settings; s.Security.Bot.Mode != "challenge" || s.Security.Bot.Threshold != 30 || s.Security.WAF.Mode != "off" ||
		s.Cache.QueryString != "sort" || !s.Cache.Enabled || s.Cache.MaxObjectSize != 32<<20 {
		t.Errorf("settings = %+v", s)
	}
	eb := errorBodyOf(t, e.do(t, "PATCH", zp+"/settings", `{"security":{"waf":{"mode":"block","disabled":["sqli-body","no-such-rule"]}}}`).want(t, 422))
	if len(eb.Details) != 1 || eb.Details[0].Field != "settings.security.waf.disabled[0]" || !strings.Contains(eb.Details[0].Message, "no-such-rule") {
		t.Errorf("details = %+v", eb.Details)
	}
	eb = errorBodyOf(t, e.do(t, "PATCH", zp+"/settings", `{"security":{"bot":{"threshold":100}},"cache":{"max_object_size":2147483648}}`).want(t, 422))
	var fields []string
	for _, d := range eb.Details {
		fields = append(fields, d.Field)
	}
	if strings.Join(fields, ",") != "settings.security.bot.threshold,settings.cache.max_object_size" {
		t.Errorf("fields = %v", fields)
	}
	e.do(t, "PATCH", zp+"/settings", `{"security":{"waf":{"mode":"log","paranoia":3,"disabled":["sqli-body"]}}}`).write(t, 200).decode(t, &out)
	if out.Settings.Security.WAF.Paranoia != 3 || out.Settings.Security.WAF.Disabled.Len() != 1 {
		t.Errorf("waf = %+v", out.Settings.Security.WAF)
	}
}
