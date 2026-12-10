package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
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

// TestRulesetCostAccounting: the zone's rules and the managed WAF's are
// accounted apart. A firewall_managed phase filled to the tenant limit
// stays writable at every paranoia level, its phase_cost is the rules' own
// cost (plus the implicit rule the WAF setting adds), changing the
// paranoia level never fails because of the zone's rules, and a write over
// the tenant limits fails with 422 naming the costliest rule and what
// drives its cost.
func TestRulesetCostAccounting(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	const phase = policy.PhaseFirewallManaged
	expr := `http.request.body matches "a.*b"`
	prog, err := policy.Compile(expr, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	c := prog.Cost()
	reserved, err := compile.ReservedPhaseCost(phase)
	if err != nil {
		t.Fatal(err)
	}
	n := (policy.MaxPhaseCost - reserved) / c
	if n < 2 || c > policy.MaxRuleCost {
		t.Fatalf("cannot build a near-limit ruleset: c=%d reserved=%d", c, reserved)
	}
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
	// The costliest WAF first: its managed rules take no room from the
	// zone's own.
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, settings(4), 0); err != nil {
		t.Fatal(err)
	}
	res, err := e.svc.PutRuleset(ctx, z.ID, phase, rules(n), 0, false)
	if err != nil {
		t.Fatalf("rules at the tenant limit with the paranoia-4 WAF: %v", err)
	}
	implicit, err := compile.SettingsPhaseCost(phase, settings(4))
	if err != nil {
		t.Fatal(err)
	}
	if want := n*c + implicit; res.PhaseCost != want {
		t.Errorf("phase_cost = %d, want %d (rules %d + the WAF's execute rule %d)", res.PhaseCost, want, n*c, implicit)
	}
	for _, w := range res.Warnings {
		if w.Kind == compile.FindingOverBudget {
			t.Errorf("unexpected warning %+v", w)
		}
	}
	// Lowering, raising and switching off the WAF all succeed.
	for _, p := range []int{1, 4, 2} {
		if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, settings(p), 0); err != nil {
			t.Errorf("paranoia %d with the phase at the tenant limit: %v", p, err)
		}
	}
	off := z.Settings
	off.Security.WAF = model.WAFSettings{Mode: model.WAFOff}
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, off, 0); err != nil {
		t.Errorf("WAF off: %v", err)
	}
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, settings(4), 0); err != nil {
		t.Errorf("WAF back on at paranoia 4: %v", err)
	}

	// One rule more is over the phase limit: 422, nothing written.
	rev := e.store.Rev()
	_, err = e.svc.PutRuleset(ctx, z.ID, phase, rules(n+1), 0, false)
	wantValidation(t, err, "rules: ")
	wantValidation(t, err, fmt.Sprintf("over the phase cost limit of %d", policy.MaxPhaseCost))
	wantValidation(t, err, "matches over http.request.body (up to 16384 bytes")
	if e.store.Rev() != rev {
		t.Error("a rejected ruleset changed the revision")
	}
	// A rule over the per-rule limit is refused enabled. Disabled, it is
	// not published and costs nothing at the edge: the limits apply when
	// a write enables it (review finding costfix-3).
	heavy := fwRule("heavy", `http.uri matches "(.*a){30}x"`, "log")
	_, err = e.svc.PutRuleset(ctx, z.ID, phase, []model.Rule{heavy}, 0, true)
	wantValidation(t, err, "rules[0].expression: rule heavy: expression cost")
	wantValidation(t, err, "matches over http.uri (up to 8192 bytes")
	heavy.Enabled = new(bool)
	if _, err := e.svc.PutRuleset(ctx, z.ID, phase, []model.Rule{heavy}, 0, true); err != nil {
		t.Errorf("disabled rule over the per-rule limit: %v", err)
	}
}

// TestOverBudgetRulesSurviveRestart: rules stored before the tenant cost
// limits and the regex size limit (written to the store directly here, as
// an earlier control plane with higher limits did) keep compiling and
// publishing, across a restart too, and the rule test evaluates them; GET
// and writes of any phase report them as over_budget warnings; writes of
// their phase may keep them unchanged (reorder them, disable them, add a
// rule), while changing or enabling one is refused with 422 naming what
// drives its cost; and a fix clears the warnings.
func TestOverBudgetRulesSurviveRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.json")
	open := func() *testEnv {
		t.Helper()
		st, err := store.OpenFile(path)
		if err != nil {
			t.Fatal(err)
		}
		hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
		svc, err := New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger()})
		if err != nil {
			t.Fatal(err)
		}
		return &testEnv{svc: svc, store: st, hub: hub}
	}
	e := open()
	z := e.zone(t, "example.com")
	ok := fwRule("ok", `http.path contains "/admin"`, "block")
	legacy := fwRule("legacy", `http.uri matches "(.*a){30}x"`, "block")
	prog, err := policy.Compile(legacy.Expression, policy.Options{})
	if err != nil || prog.Cost() <= policy.MaxRuleCost {
		t.Fatalf("the legacy rule must compile over the tenant limit: %v", err)
	}
	// 32,002 instructions over http.host: admitted by earlier versions
	// (cost 8,024 of 10,000 then), over policy.MaxRegexInsts now.
	bigRegex := fwRule("bigre", `http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`, "log")
	if _, err := policy.Compile(bigRegex.Expression, policy.Options{}); err == nil {
		t.Fatal("the large regex must be refused to a write")
	}
	if _, err := e.store.Update(ctx, func(tx store.Tx) error {
		rs := &model.Ruleset{ZoneID: z.ID, Phase: policy.PhaseFirewall, Rules: []model.Rule{ok, legacy, bigRegex}}
		rs.Normalize()
		rs.Meta = model.Meta{ID: model.NewID(model.PrefixRuleset)}
		if err := store.Create(tx, model.KindRuleset, rs); err != nil {
			return err
		}
		cur, err := getZone(tx, z.ID)
		if err != nil {
			return err
		}
		return touchZone(tx, cur)
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart: the stored configuration compiles and publishes as stored.
	e = open()
	t.Cleanup(func() { e.store.Close() })
	e.run(t)
	cfg := e.waitPublished(t, e.store.Rev())
	var published []string
	for _, zc := range cfg.Zones {
		if zc.Name != "example.com" || zc.Policy == nil {
			continue
		}
		for _, ph := range zc.Policy.Phases {
			if ph.Name == policy.PhaseFirewall {
				for _, r := range ph.Rules {
					published = append(published, r.ID)
				}
			}
		}
	}
	if strings.Join(published, ",") != "ok,legacy,bigre" {
		t.Fatalf("published firewall rules = %v, want ok,legacy,bigre", published)
	}
	tr, err := e.svc.TestRules(ctx, z.ID, RuleTestRequest{URL: "https://example.com/"})
	if err != nil {
		t.Fatalf("rule test over the stored rules: %v", err)
	}
	for _, ph := range tr.Phases {
		for _, o := range ph.Rules {
			if o.Error != "" {
				t.Errorf("rule test: %s: %s", o.RuleID, o.Error)
			}
		}
	}

	overBudget := func(what string, ws []RuleWarning) {
		t.Helper()
		var cost, insts bool
		for _, w := range ws {
			if w.Kind != compile.FindingOverBudget || w.Phase != policy.PhaseFirewall {
				continue
			}
			switch {
			case w.RuleID == "legacy" && strings.Contains(w.Message, "matches over http.uri (up to 8192 bytes"):
				cost = true
			case w.RuleID == "bigre" && strings.Contains(w.Message, fmt.Sprintf("32002 instructions, over the limit of %d", policy.MaxRegexInsts)):
				insts = true
			}
		}
		if !cost || !insts {
			t.Errorf("%s: warnings %+v, want over_budget for rule legacy naming its cost driver and for rule bigre naming its regex size", what, ws)
		}
	}
	got, err := e.svc.DescribeRuleset(ctx, z.ID, policy.PhaseFirewall)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Ruleset.Rules) != 3 || got.PhaseCost <= policy.MaxPhaseCost {
		t.Errorf("GET: %d rules, phase_cost %d; want the stored rules and their cost", len(got.Ruleset.Rules), got.PhaseCost)
	}
	overBudget("GET", got.Warnings)
	// Another phase stays writable and carries the warning.
	res := e.putRules(t, z.ID, policy.PhaseFirewallManaged, fwRule("m", `http.host == "example.com"`, "log"))
	overBudget("PUT firewall_managed", res.Warnings)
	e.waitPublished(t, res.Rev)

	// The phase itself stays writable while the rules stored over the
	// limits are kept unchanged (review finding costfix-3: every write of
	// it was refused, so the rule could not even be disabled): the rules
	// written again, reordered, an emergency block added; each response
	// reports them.
	emergency := fwRule("emergency", `ip.src in {203.0.113.0/24}`, "block")
	for _, w := range []struct {
		name  string
		rules []model.Rule
	}{
		{"unchanged", []model.Rule{ok, legacy, bigRegex}},
		{"reordered", []model.Rule{bigRegex, legacy, ok}},
		{"emergency block added", []model.Rule{emergency, bigRegex, legacy, ok}},
	} {
		res := e.putRules(t, z.ID, policy.PhaseFirewall, w.rules...)
		overBudget("PUT firewall, "+w.name, res.Warnings)
	}
	// Disabled, the legacy rule is no longer published nor reported.
	off := legacy
	off.Enabled = new(bool)
	res = e.putRules(t, z.ID, policy.PhaseFirewall, emergency, bigRegex, off, ok)
	for _, w := range res.Warnings {
		if w.Kind == compile.FindingOverBudget && w.RuleID == "legacy" {
			t.Errorf("legacy disabled: warning %+v", w)
		}
	}
	e.waitPublished(t, res.Rev)

	// Changing (or enabling) a rule stored over the limits is a new
	// write: 422 naming the cost driver.
	rev := e.store.Rev()
	_, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseFirewall, []model.Rule{ok, legacy, bigRegex}, 0, false)
	wantValidation(t, err, "rules[1].expression: rule legacy: expression cost")
	wantValidation(t, err, "matches over http.uri (up to 8192 bytes")
	_, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseFirewall, []model.Rule{ok, off,
		fwRule("bigre", `http.host matches "(abcdefghijklmnopqrstuvwxyz0124){1000}"`, "log")}, 0, false)
	wantValidation(t, err, "rules[2].expression: rule bigre: regular expression too large")
	wantValidation(t, err, fmt.Sprintf("the limit is %d", policy.MaxRegexInsts))
	if e.store.Rev() != rev {
		t.Error("a rejected ruleset changed the revision")
	}
	// A fix within the limits clears the warning.
	res = e.putRules(t, z.ID, policy.PhaseFirewall, ok, fwRule("legacy", `http.path contains "aaax"`, "block"))
	for _, w := range res.Warnings {
		if w.Kind == compile.FindingOverBudget {
			t.Errorf("after the fix: unexpected warning %+v", w)
		}
	}
}
