package compile

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

// ---- feature fixtures -----------------------------------------------------------

var testSecret = []byte("platform-secret-for-tests-32byte")

func hash(c byte) string { return strings.Repeat(string([]byte{c}), 64) }

func ruleset(id, zoneID, phase string, rules ...model.Rule) *model.Ruleset {
	rs := &model.Ruleset{Meta: model.Meta{ID: id}, ZoneID: zoneID, Phase: phase, Rules: rules}
	rs.Normalize()
	return rs
}

func disabled(r model.Rule) model.Rule { r.Enabled = new(bool); return r }

func simulated(r model.Rule) model.Rule { r.Simulate = true; return r }

func list(id, name, kind string, items ...string) *model.List {
	return &model.List{Meta: model.Meta{ID: id}, Name: name, Kind: kind, Items: items}
}

// testJWKS is a fixed Ed25519 JWKS (x = bytes 1..32).
func testJWKS(kid string) string {
	x := make([]byte, 32)
	for i := range x {
		x[i] = byte(i + 1)
	}
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"` + base64.RawURLEncoding.EncodeToString(x) + `"}]}`
}

func featureCases() []goldenCase {
	return []goldenCase{
		{"features_policy", featuresPolicyInput},
		{"features_waf_log", featuresWAFLogInput},
		{"features_access", featuresAccessInput},
		{"features_tunnels", featuresTunnelsInput},
		{"features_purge", featuresPurgeInput},
	}
}

// featuresPolicyInput: firewall, rate-limit and cache rules (a disabled
// rule omitted, a simulated rule kept), referenced lists shipped once and
// sorted (an unreferenced list omitted), WAF in block mode with a disabled
// rule, a challenging bot rule appended after the user rules, fail closed,
// the derived challenge key, and a zone without rules (no policy).
func featuresPolicyInput(t testing.TB) *Input {
	sec := newZone("zn_sec", "example.net", 4)
	sec.Settings.Security = model.SecuritySettings{
		FailMode: model.FailClosed,
		Bot:      model.BotSettings{Mode: model.BotChallenge, Threshold: 20},
		WAF:      model.WAFSettings{Mode: model.WAFBlock, Paranoia: 2, Disabled: model.NewRuleIDs("sqli-comment-evasion")},
	}
	sec.Settings.Cache.QueryString = model.CacheQuerySort
	sec.Settings.Cache.StaleWhileRevalidate = model.Duration(time.Minute)
	sec.Settings.Cache.StaleIfError = model.Duration(time.Hour)
	other := newZone("zn_other", "example.org", 2)
	other2 := newZone("zn_other2", "example.info", 1)
	in := newInput(sec, other, other2)
	in.Platform.Secret = testSecret
	in.Records = []*model.Record{proxied(rec(t, "rr_1", "zn_sec", "www.example.net", model.TypeA, "192.0.2.10"))}
	in.Lists = []*model.List{
		list("ls_3", "unused", model.ListKindIP, "198.51.100.1"),
		list("ls_2", "office_ips", model.ListKindIP, "192.0.2.0/24", "2001:db8::/48", "192.0.2.7"),
		list("ls_1", "bad_agents", model.ListKindString, "evilbot", "badcrawler"),
	}
	in.Rulesets = []*model.Ruleset{
		ruleset("rs_c", "zn_sec", "cache",
			withParams(rule("static", `http.path ends_with ".css" or http.path ends_with ".js"`, "cache"),
				&model.RuleParams{Cache: &model.CacheParams{EdgeTTL: dur(24 * time.Hour), BrowserTTL: dur(time.Hour), IgnoreQuery: true}}),
			withParams(rule("no-cache-api", `http.path starts_with "/api/"`, "cache"), &model.RuleParams{Cache: &model.CacheParams{Bypass: true}}),
		),
		ruleset("rs_f", "zn_sec", "firewall",
			rule("office", `ip.src in $office_ips`, "allow"),
			withParams(rule("health", `http.path == "/healthz"`, "skip"), &model.RuleParams{Phases: []string{"ratelimit", "firewall_managed"}}),
			withParams(rule("admin", `http.path starts_with "/admin"`, "block"), &model.RuleParams{Status: 451}),
			disabled(rule("old-rule", `ip.src in $unused`, "block")),
			simulated(rule("agents", `lower(http.user_agent) in $bad_agents`, "block")),
		),
		ruleset("rs_r", "zn_sec", "ratelimit",
			withParams(rule("login", `http.path == "/login" and http.method == "POST"`, "rate_limit"), &model.RuleParams{RateLimit: &model.RateLimitParams{
				Characteristics: []string{"ip.src", `http.request.headers["X-Api-Key"]`},
				Period:          dur(time.Minute), Requests: 10, Mitigation: "challenge", Timeout: dur(10 * time.Minute),
			}}),
		),
		ruleset("rs_o", "zn_other", "firewall", rule("block-all-agents", `http.user_agent in $bad_agents`, "block")),
		// A ruleset of an unknown zone is ignored.
		ruleset("rs_x", "zn_gone", "firewall", rule("x", `ip.src in $unused`, "block")),
	}
	return in
}

// featuresWAFLogInput: WAF in log mode at paranoia 4 (an unknown disabled
// ID is dropped), bot rule blocking, and a zone stored before caching
// existed (cache off, no cache section).
func featuresWAFLogInput(t testing.TB) *Input {
	z := newZone("zn_waf", "example.com", 3)
	z.Settings.Security.WAF = model.WAFSettings{Mode: model.WAFLog, Paranoia: 4, Disabled: model.NewRuleIDs("retired-rule", "scanner-empty-user-agent")}
	z.Settings.Security.Bot = model.BotSettings{Mode: model.BotBlock}
	old := newZone("zn_old", "example.org", 1)
	old.Settings.Cache = model.CacheSettings{}
	old.Settings.Security = model.SecuritySettings{Bot: model.BotSettings{Mode: model.BotLog}}
	in := newInput(z, old)
	in.Platform.Secret = testSecret
	return in
}

// featuresAccessInput: JWT validators in configured order (audiences
// sorted, default header), service tokens sorted by ID with expired ones
// omitted, and a zone with only service tokens.
func featuresAccessInput(t testing.TB) *Input {
	in := newInput(newZone("zn_app", "example.com", 2), newZone("zn_tok", "example.org", 1), newZone("zn_exp", "example.net", 1))
	ac := &model.AccessConfig{Meta: model.Meta{ID: "ac_1"}, ZoneID: "zn_app", JWT: []model.JWTValidator{
		{Name: "sso", Issuer: "https://idp.example.com", Audiences: []string{"web", "api"}, JWKS: testJWKS("sso-1")},
		{Name: "ci", Issuer: "https://ci.example.com", JWKS: testJWKS("ci-1"), Header: "X-CI-Token", Cookie: "ci_token"},
	}}
	ac.Normalize()
	in.AccessConfigs = []*model.AccessConfig{ac}
	future := now.Add(30 * 24 * time.Hour)
	past := now.Add(-time.Minute)
	in.ServiceTokens = []*model.ServiceToken{
		{Meta: model.Meta{ID: "st_b"}, ZoneID: "zn_app", Name: "deploy", SecretSHA256: hash('b'), ExpiresAt: &future},
		{Meta: model.Meta{ID: "st_a"}, ZoneID: "zn_app", Name: "monitor", SecretSHA256: hash('a')},
		{Meta: model.Meta{ID: "st_c"}, ZoneID: "zn_app", Name: "expired", SecretSHA256: hash('c'), ExpiresAt: &past},
		{Meta: model.Meta{ID: "st_d"}, ZoneID: "zn_tok", Name: "only-token", SecretSHA256: hash('d')},
		{Meta: model.Meta{ID: "st_e"}, ZoneID: "zn_exp", Name: "all-expired", SecretSHA256: hash('e'), ExpiresAt: &now},
	}
	return in
}

// featuresTunnelsInput: every tunnel ships (sorted by ID, secret hashes
// only); a pool origin reaches one of them.
func featuresTunnelsInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 6))
	in.Records = []*model.Record{proxied(rec(t, "rr_app", "zn_com", "app.example.com", model.TypeA, "192.0.2.80"))}
	in.Tunnels = []*model.Tunnel{
		{Meta: model.Meta{ID: "tn_b"}, Name: "datacenter", SecretSHA256: hash('2')},
		{Meta: model.Meta{ID: "tn_a"}, Name: "office", Description: "office connector", SecretSHA256: hash('1')},
	}
	in.Pools = []*model.Pool{pool("pl_tun", model.Origin{Name: "office", Address: "tunnel:tn_a", Port: 8080})}
	in.Routes = []*model.Route{route("rt_app", "zn_com", "app.example.com", "/", 0, now, "pl_tun")}
	return in
}

// featuresPurgeInput: purge retention at compile time. A purge older than
// 7 days is folded into the watermark, a purge before the watermark is
// dropped, recent purges ship oldest first.
func featuresPurgeInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 8), newZone("zn_all", "example.org", 2))
	in.PurgeStates = []*model.PurgeState{
		{Meta: model.Meta{ID: "zn_com"}, ZoneID: "zn_com", PurgedBefore: now.Add(-9 * 24 * time.Hour), Purges: []model.Purge{
			{Kind: model.PurgeTag, Values: []string{"product-42", "catalog"}, At: now.Add(-time.Hour)},
			{Kind: model.PurgeURL, Values: []string{"www.example.com/old"}, At: now.Add(-8 * 24 * time.Hour)},
			{Kind: model.PurgeURL, Values: []string{"www.example.com/index.html", "www.example.com/?a=1"}, At: now.Add(-2 * time.Hour)},
			{Kind: model.PurgePrefix, Values: []string{"www.example.com/assets/"}, At: now.Add(-30 * time.Minute)},
			{Kind: model.PurgeHost, Values: []string{"img.example.com"}, At: now.Add(-10 * time.Minute)},
		}},
		{Meta: model.Meta{ID: "zn_all"}, ZoneID: "zn_all", PurgedBefore: now.Add(-time.Minute), Purges: []model.Purge{
			{Kind: model.PurgeTag, Values: []string{"covered"}, At: now.Add(-2 * time.Minute)},
		}},
	}
	return in
}

func TestFeatureGolden(t *testing.T) {
	for _, tc := range featureCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Compile(tc.input(t))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			got := marshalConfig(t, cfg)
			path := filepath.Join("testdata", tc.name+".golden")
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (run with -update to create): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s (run with -update to accept):\n--- got\n%s", path, got)
			}
		})
	}
}

// TestFeatureCompileZoneWithMatchesCompile: the dry-run entry point
// produces the same zone as a full compile, given the zone's features.
func TestFeatureCompileZoneWithMatchesCompile(t *testing.T) {
	for _, tc := range featureCases() {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.input(t)
			cfg, err := Compile(in)
			if err != nil {
				t.Fatal(err)
			}
			poolMap := map[string]*model.Pool{}
			for _, p := range in.Pools {
				poolMap[p.ID] = p
			}
			kinds := map[string]string{}
			for _, l := range in.Lists {
				kinds[l.Name] = l.Kind
			}
			tunnels := map[string]bool{}
			for _, tn := range in.Tunnels {
				tunnels[tn.ID] = true
			}
			for _, z := range in.Zones {
				f := ZoneFeatures{
					Rulesets: in.Rulesets, AccessConfigs: in.AccessConfigs, ServiceTokens: in.ServiceTokens,
					PurgeStates: in.PurgeStates, ListKinds: kinds, Tunnels: tunnels,
				}
				got, _, err := CompileZoneWith(in.Platform, z, in.Records, in.Routes, poolMap, in.Challenges, in.Now, f)
				if err != nil {
					t.Fatalf("CompileZoneWith(%s): %v", z.Name, err)
				}
				if g, w := mustJSON(t, got), mustJSON(t, findZone(t, cfg, z.Name)); g != w {
					t.Errorf("zone %s:\n got %s\nwant %s", z.Name, g, w)
				}
			}
		})
	}
}

func TestFeatureCompileErrors(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Input)
		want   string
	}{
		{"unknown tunnel", func(in *Input) {
			in.Pools = []*model.Pool{pool("pl_t", model.Origin{Name: "o", Address: "tunnel:tn_gone"})}
			in.Routes = []*model.Route{route("rt", "zn_sec", "www.example.net", "/", 0, now, "pl_t")}
		}, `unknown tunnel "tn_gone"`},
		{"unknown list", func(in *Input) { in.Lists = in.Lists[:1] }, "office_ips"},
		{"duplicate list name", func(in *Input) {
			in.Lists = append(in.Lists, list("ls_9", "office_ips", model.ListKindIP))
		}, "same name"},
		{"invalid list item", func(in *Input) { in.Lists[1].Items = []string{"nope"} }, "office_ips"},
		{"rule ID in two phases", func(in *Input) {
			in.Rulesets[2].Rules[0].ID = "office"
		}, `rule ID "office" is used in phases`},
		{"two rulesets for a phase", func(in *Input) {
			in.Rulesets = append(in.Rulesets, ruleset("rs_f2", "zn_sec", "firewall", rule("z", "true", "log")))
		}, "both for phase firewall"},
		{"invalid stored rule", func(in *Input) {
			in.Rulesets[1].Rules[2].Params = &model.RuleParams{Status: 200}
		}, "rules[2].params.status"},
		{"invalid settings", func(in *Input) { in.Zones[0].Settings.Security.Bot.Threshold = 100 }, "settings"},
		{"duplicate tunnel", func(in *Input) {
			tn := &model.Tunnel{Meta: model.Meta{ID: "tn_a"}, Name: "a", SecretSHA256: hash('1')}
			in.Tunnels = []*model.Tunnel{tn, tn}
		}, "duplicate tunnel"},
		{"invalid tunnel", func(in *Input) {
			in.Tunnels = []*model.Tunnel{{Meta: model.Meta{ID: "tn_a"}, Name: "A"}}
		}, "tunnel tn_a"},
		{"two access configs", func(in *Input) {
			ac := &model.AccessConfig{Meta: model.Meta{ID: "ac_1"}, ZoneID: "zn_sec", JWT: []model.JWTValidator{{Name: "a", Issuer: "i", JWKS: testJWKS("k")}}}
			ac2 := *ac
			ac2.ID = "ac_2"
			in.AccessConfigs = []*model.AccessConfig{ac, &ac2}
		}, "more than one access configuration"},
		{"invalid service token", func(in *Input) {
			in.ServiceTokens = []*model.ServiceToken{{Meta: model.Meta{ID: "st_1"}, ZoneID: "zn_sec", Name: "x", SecretSHA256: "nope"}}
		}, "service token st_1"},
		{"invalid purge state", func(in *Input) {
			in.PurgeStates = []*model.PurgeState{{Meta: model.Meta{ID: "zn_x"}, ZoneID: "zn_sec"}}
		}, "purge state"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := featuresPolicyInput(t)
			tc.mutate(in)
			_, err := Compile(in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Compile error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestFeaturePolicyShape(t *testing.T) {
	cfg, err := Compile(featuresPolicyInput(t))
	if err != nil {
		t.Fatal(err)
	}
	z := findZone(t, cfg, "example.net")
	p := z.Policy
	if p == nil {
		t.Fatal("no policy")
	}
	var names []string
	for _, ph := range p.Phases {
		names = append(names, ph.Name)
	}
	if strings.Join(names, ",") != "firewall,firewall_managed,ratelimit,cache" {
		t.Errorf("phases = %v", names)
	}
	fw := p.Phases[0].Rules
	if last := fw[len(fw)-1]; last.ID != RuleIDBot || last.Action != "challenge" || last.Expression != BotExpression(20) {
		t.Errorf("bot rule = %+v, want it last in firewall", last)
	}
	for _, r := range fw {
		if r.ID == "old-rule" {
			t.Error("disabled rules must not be compiled")
		}
	}
	waf := p.Phases[1].Rules[0]
	if waf.ID != RuleIDWAF || waf.Params.Execute.Mode != "block" || waf.Params.Execute.Paranoia != 2 {
		t.Errorf("waf rule = %+v", waf)
	}
	if p.ChallengeKey != ChallengeKey(testSecret, "zn_sec") || p.FailMode != "closed" || p.Bot == nil || p.Bot.Version != BotConfigVersion {
		t.Errorf("policy = %+v", p)
	}
	if len(cfg.Lists) != 2 || cfg.Lists[0].Name != "bad_agents" || cfg.Lists[1].Name != "office_ips" {
		t.Errorf("lists = %+v", cfg.Lists)
	}
	if len(cfg.ManagedRulesets) != 1 {
		t.Errorf("managed rulesets = %d", len(cfg.ManagedRulesets))
	}
	if findZone(t, cfg, "example.info").Policy != nil {
		t.Error("a zone without rules or bot/WAF settings has no policy")
	}
	// Without the WAF and with no rules referencing lists, neither ships.
	in := featuresWAFLogInput(t)
	in.Zones[0].Settings.Security.WAF.Mode = model.WAFOff
	cfg, err = Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ManagedRulesets) != 0 || len(cfg.Lists) != 0 {
		t.Errorf("managed %d, lists %d; want none", len(cfg.ManagedRulesets), len(cfg.Lists))
	}
}
