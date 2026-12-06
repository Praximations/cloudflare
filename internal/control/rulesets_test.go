package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

func fwRule(id, expr, action string) model.Rule {
	return model.Rule{ID: id, Expression: expr, Action: action}
}

// mustList creates a list.
func (e *testEnv) list(t *testing.T, name, kind string, items ...string) *model.List {
	t.Helper()
	res, err := e.svc.CreateList(context.Background(), &model.List{Name: name, Kind: kind, Items: items}, false)
	if err != nil {
		t.Fatalf("CreateList(%s): %v", name, err)
	}
	return res.List
}

// putRules stores rules for a phase and fails the test on error.
func (e *testEnv) putRules(t *testing.T, zoneID, phase string, rules ...model.Rule) *RulesetResult {
	t.Helper()
	res, err := e.svc.PutRuleset(context.Background(), zoneID, phase, rules, 0, false)
	if err != nil {
		t.Fatalf("PutRuleset(%s): %v", phase, err)
	}
	return res
}

func TestPutRuleset(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	before := e.zoneContentRev(t, z.ID)

	res, err := e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{
		fwRule("admin", `http.path starts_with "/admin"`, "block"),
		{Expression: `http.user_agent contains "bot"`, Action: "log"},
	}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	rs := res.Ruleset
	if !res.Created || res.DryRun || rs.ID == "" || rs.ZoneID != z.ID || rs.Phase != "firewall" || len(rs.Rules) != 2 {
		t.Fatalf("result = %+v", res)
	}
	if !strings.HasPrefix(rs.Rules[1].ID, "r") || rs.Rules[1].Enabled == nil || !*rs.Rules[1].Enabled {
		t.Errorf("rule 1 = %+v; want a generated ID and explicit enabled", rs.Rules[1])
	}
	if res.PhaseCost <= 0 || res.Warnings == nil {
		t.Errorf("cost %d warnings %v", res.PhaseCost, res.Warnings)
	}
	if cr := e.zoneContentRev(t, z.ID); cr != res.Rev || cr == before {
		t.Errorf("content_rev = %d, want the write's revision %d", cr, res.Rev)
	}

	got, err := e.svc.GetRuleset(ctx, z.ID, "firewall")
	if err != nil || got.Version != rs.Version || got.Rules[1].ID != rs.Rules[1].ID {
		t.Fatalf("GetRuleset = %+v, %v", got, err)
	}

	// Replace with If-Match.
	if _, err := e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("a", "true", "log")}, rs.Version+1, false); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale If-Match: %v", err)
	}
	res2, err := e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("a", "true", "log")}, rs.Version, false)
	if err != nil || res2.Created || res2.Ruleset.ID != rs.ID || res2.Ruleset.Version == rs.Version {
		t.Fatalf("replace = %+v, %v", res2, err)
	}
	// Writing the same rules again changes nothing.
	res3, err := e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("a", "true", "log")}, 0, false)
	if err != nil || res3.Rev != res2.Rev || e.zoneContentRev(t, z.ID) != res2.Rev {
		t.Fatalf("no-op put: rev %d (was %d), %v", res3.Rev, res2.Rev, err)
	}

	// Other phases, listed in pipeline order.
	e.putRules(t, z.ID, "cache", model.Rule{ID: "c", Expression: "true", Action: "cache",
		Params: &model.RuleParams{Cache: &model.CacheParams{EdgeTTL: model.Duration(time.Hour)}}})
	e.putRules(t, z.ID, "access", fwRule("acc", `http.host == "x.example.com"`, "challenge"))
	all, err := e.svc.ListRulesets(ctx, z.ID)
	if err != nil || len(all) != 3 || all[0].Phase != "access" || all[1].Phase != "firewall" || all[2].Phase != "cache" {
		t.Fatalf("ListRulesets = %v, %v", all, err)
	}

	// Errors.
	if _, err := e.svc.PutRuleset(ctx, z.ID, "waf", nil, 0, false); err == nil {
		t.Error("unknown phase accepted")
	} else {
		wantValidation(t, err, "unknown phase")
	}
	if _, err := e.svc.PutRuleset(ctx, "zn_missing", "firewall", nil, 0, false); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown zone: %v", err)
	}
	if _, err := e.svc.PutRuleset(ctx, z.ID, "ratelimit", []model.Rule{fwRule("x", "true", "log")}, 3, false); !errors.Is(err, store.ErrConflict) {
		t.Errorf("If-Match without a ruleset: %v", err)
	}
	if _, err := e.svc.GetRuleset(ctx, z.ID, "ratelimit"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRuleset of an empty phase: %v", err)
	}
	if _, err := e.svc.GetRuleset(ctx, z.ID, "waf"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRuleset of an unknown phase: %v", err)
	}
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("ok", "true", "log"), fwRule("bad", `http.hots == "a"`, "block")}, 0, false)
	wantValidation(t, err, "rules[1].expression")
	wantValidation(t, err, "^")
	var ve *model.ValidationError
	if errors.As(err, &ve); ve.Errors[0].Field != "rules[1].expression" || !strings.Contains(ve.Errors[0].Message, "http.hots == \"a\"\n  ^") {
		t.Errorf("error = %+v", ve.Errors)
	}
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("acc", "true", "log")}, 0, false)
	wantValidation(t, err, `"acc" is already used in the access phase`)
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("l", "ip.src in $nope", "block")}, 0, false)
	wantValidation(t, err, "nope")
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("platform-x", "true", "block")}, 0, false)
	wantValidation(t, err, "reserved")
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall_managed", []model.Rule{fwRule("x", "true", "execute")}, 0, false)
	wantValidation(t, err, "reserved for the managed WAF")
	if _, err := e.svc.GetRuleset(ctx, z.ID, "firewall"); err != nil {
		t.Fatal(err)
	}

	// Delete.
	cur, _ := e.svc.GetRuleset(ctx, z.ID, "firewall")
	if _, err := e.svc.DeleteRuleset(ctx, z.ID, "firewall", cur.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	rev, err := e.svc.DeleteRuleset(ctx, z.ID, "firewall", cur.Version)
	if err != nil || e.zoneContentRev(t, z.ID) != rev {
		t.Fatalf("delete: rev %d, %v", rev, err)
	}
	if _, err := e.svc.DeleteRuleset(ctx, z.ID, "firewall", 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}

	// Deleting the zone deletes its rulesets.
	if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
		t.Fatal(err)
	}
	err = e.store.View(ctx, func(tx store.Tx) error {
		docs, err := tx.List(model.KindRuleset, "")
		if err == nil && len(docs) != 0 {
			t.Errorf("%d rulesets survive their zone", len(docs))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPutRulesetDryRun(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	rev := e.store.Rev()
	res, err := e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{
		fwRule("a", `http.host == "www.example.com"`, "log"),
		fwRule("b", `(http.host == "www.example.com")`, "block"),
		fwRule("c", "true", "block"),
		fwRule("d", `http.path == "/"`, "block"),
	}, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.DryRun || res.Rev != rev || e.store.Rev() != rev {
		t.Fatalf("dry run changed the revision: result %d, store %d, before %d", res.Rev, e.store.Rev(), rev)
	}
	if _, err := e.svc.GetRuleset(ctx, z.ID, "firewall"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("dry run stored the ruleset: %v", err)
	}
	var kinds []string
	for _, w := range res.Warnings {
		kinds = append(kinds, w.Kind+":"+w.RuleID+"<"+w.Related)
	}
	if strings.Join(kinds, ",") != "duplicate:b<a,shadowed:d<c" {
		t.Errorf("warnings = %v", kinds)
	}
	// A dry run still validates.
	_, err = e.svc.PutRuleset(ctx, z.ID, "firewall", []model.Rule{fwRule("a", "(", "block")}, 0, true)
	wantValidation(t, err, "rules[0].expression")
	if e.store.Rev() != rev {
		t.Error("a failed dry run changed the revision")
	}
}

func TestZoneSecuritySettings(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	if z.Settings.Security.Bot.Threshold != model.DefaultBotThreshold || !z.Settings.Cache.Enabled {
		t.Fatalf("new zone settings = %+v", z.Settings)
	}
	st := z.Settings
	st.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: 2, Disabled: model.NewRuleIDs("sqli-body", "unknown-rule")}
	_, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, 0)
	wantValidation(t, err, "settings.security.waf.disabled[1]")
	st.Security.WAF.Disabled = model.NewRuleIDs("sqli-body")
	st.Security.Bot = model.BotSettings{Mode: model.BotChallenge} // threshold defaults
	out, rev, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, 0)
	if err != nil {
		t.Fatal(err)
	}
	if out.Settings.Security.Bot.Threshold != model.DefaultBotThreshold || out.ContentRev != rev {
		t.Errorf("settings %+v content_rev %d rev %d", out.Settings.Security, out.ContentRev, rev)
	}
	st.Cache.StaleIfError = model.Duration(30 * 24 * time.Hour)
	_, _, err = e.svc.UpdateZoneSettings(ctx, z.ID, st, 0)
	wantValidation(t, err, "settings.cache.stale_if_error")

	// A zone stored before the settings existed reads back normalised.
	var old model.ZoneSettings
	if err := json.Unmarshal([]byte(`{"ssl_mode":"full","min_tls_version":"1.2"}`), &old); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getZone(tx, z.ID)
		if err != nil {
			return err
		}
		cur.Settings = old
		return store.Update(tx, model.KindZone, cur)
	}); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.GetZone(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Settings.Security.FailMode != model.FailOpen || got.Settings.Cache.Enabled || got.Settings.Cache.MaxObjectSize != model.DefaultCacheMaxObjectSize {
		t.Errorf("old zone settings = %+v", got.Settings)
	}
}

func TestRulesetsPublish(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	z := e.zone(t, "example.com")
	other := e.zone(t, "example.org")
	e.list(t, "office", model.ListKindIP, "192.0.2.0/24")
	e.list(t, "unused", model.ListKindString, "x")
	e.putRules(t, z.ID, "firewall", fwRule("office", "ip.src in $office", "allow"))
	st := other.Settings
	st.Security.Bot.Mode = model.BotLog
	_, rev, err := e.svc.UpdateZoneSettings(ctx, other.ID, st, 0)
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	if len(cfg.Lists) != 1 || cfg.Lists[0].Name != "office" {
		t.Errorf("lists = %+v; want only the referenced list", cfg.Lists)
	}
	var keys []string
	for _, zc := range cfg.Zones {
		if zc.Name == testPlatform().Zone {
			continue
		}
		if zc.Policy == nil {
			t.Fatalf("zone %s has no policy", zc.Name)
		}
		raw, err := base64Std(zc.Policy.ChallengeKey)
		if err != nil || len(raw) != 32 {
			t.Errorf("zone %s challenge key %q", zc.Name, zc.Policy.ChallengeKey)
		}
		keys = append(keys, zc.Policy.ChallengeKey)
	}
	if len(keys) != 2 || keys[0] == keys[1] {
		t.Errorf("challenge keys = %v; want one per zone", keys)
	}
	// The secret is stable: a later publish derives the same keys.
	res := e.putRules(t, z.ID, "firewall", fwRule("office", "ip.src in $office", "allow"), fwRule("x", "true", "log"))
	cfg = e.waitPublished(t, res.Rev)
	for _, zc := range cfg.Zones {
		if zc.Name == testPlatform().Zone {
			continue
		}
		if zc.Policy.ChallengeKey != keys[0] && zc.Policy.ChallengeKey != keys[1] {
			t.Errorf("zone %s challenge key changed", zc.Name)
		}
		if zc.Name == "example.com" && len(zc.Policy.Phases[0].Rules) != 2 {
			t.Errorf("published firewall rules = %+v", zc.Policy.Phases[0].Rules)
		}
	}
}

// TestRulesetPhaseCostCountsManagedRules: the edge bounds the
// firewall_managed phase with the managed WAF rules included, so writes
// that only fit without them fail at write time (422), PUT ruleset with a
// positioned error, and the reported phase_cost is the edge's.
func TestRulesetPhaseCostCountsManagedRules(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	expr := `http.request.body matches "a.*b" or http.request.body matches "c.*d" or http.request.body matches "e.*f" or http.request.body matches "g.*h"`
	prog, err := policy.Compile(expr, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := prog.Cost()
	rules := func(n int) []model.Rule {
		out := make([]model.Rule, n)
		for i := range out {
			out[i] = fwRule(fmt.Sprintf("r%d", i), expr, "log")
		}
		return out
	}
	settings := func(paranoia int) model.ZoneSettings {
		st := z.Settings
		st.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: paranoia}
		return st
	}
	p1, err := compile.SettingsPhaseCost(policy.PhaseFirewallManaged, settings(1))
	if err != nil {
		t.Fatal(err)
	}
	p4, err := compile.SettingsPhaseCost(policy.PhaseFirewallManaged, settings(4))
	if err != nil || p4 <= p1 {
		t.Fatalf("paranoia 4 cost %d, paranoia 1 cost %d, %v", p4, p1, err)
	}
	// n rules fit with the paranoia-1 WAF but not with the paranoia-4 one.
	n := (policy.MaxPhaseCost - p1) / c
	if n*c+p4 <= policy.MaxPhaseCost {
		t.Fatalf("cannot build a near-limit ruleset: c=%d p1=%d p4=%d", c, p1, p4)
	}
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, settings(4), 0); err != nil {
		t.Fatal(err)
	}
	rev := e.store.Rev()
	_, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseFirewallManaged, rules(n), 0, false)
	wantValidation(t, err, "rules: ")
	wantValidation(t, err, "managed")
	if e.store.Rev() != rev {
		t.Error("a rejected ruleset changed the revision")
	}
	// With paranoia 1 the same rules fit, and phase_cost counts the
	// managed rules as the edge does.
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, settings(1), 0); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.PutRuleset(ctx, z.ID, policy.PhaseFirewallManaged, rules(n), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if want := n*c + p1; res.PhaseCost != want {
		t.Errorf("phase_cost = %d, want %d (rules %d + WAF %d)", res.PhaseCost, want, n*c, p1)
	}
	// Raising the paranoia level would break the phase at the edge.
	rev = e.store.Rev()
	_, _, err = e.svc.UpdateZoneSettings(ctx, z.ID, settings(4), 0)
	wantValidation(t, err, "exceeds the limit")
	if e.store.Rev() != rev {
		t.Error("rejected settings changed the revision")
	}
}
