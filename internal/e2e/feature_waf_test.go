package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// Visitor addresses: the default client (visitor A) connects from
// 127.0.0.1; the others from other loopback addresses (other /24 prefixes).
var (
	visitorB = netip.MustParseAddr("127.0.1.5")
	visitorC = netip.MustParseAddr("127.0.2.9")
)

// TestFeatureWAFCustomRules drives the firewall phase through the API and
// the edge: a custom block rule answers 403 with the attributable headers;
// an allow rule ends the phase and skips the later security phases (the
// managed WAF); a skip rule skips only the phases it names and evaluation
// of its own phase goes on; an IP list referenced as $name blocks the
// listed visitors with the rule's status, and follows list updates; a
// simulated rule lets the request through and its decision shows in the
// zone's analytics, next to the enforced ones.
func TestFeatureWAFCustomRules(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var hits atomic.Int64
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	zone := webSite(t, env, "waf.test", map[string]any{"security": map[string]any{"waf": map[string]any{"mode": "block"}}}, origin)

	var list model.List
	env.Call("POST", "/api/v1/lists", map[string]any{
		"name": "denied_ips", "kind": "ip", "items": []string{"127.0.1.0/24", "198.51.100.7"},
	}, &list)
	rev := putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "allow-trusted", Expression: `http.request.headers["x-trusted"] == "yes"`, Action: "allow"},
		model.Rule{ID: "skip-waf-api", Expression: `http.path starts_with "/api/"`, Action: "skip",
			Params: &model.RuleParams{Phases: []string{"firewall_managed"}}},
		model.Rule{ID: "deny-listed", Expression: `ip.src in $denied_ips`, Action: "block", Params: &model.RuleParams{Status: 451}},
		model.Rule{ID: "block-admin", Expression: `http.path starts_with "/admin"`, Action: "block"},
		model.Rule{ID: "probe-sim", Expression: `http.path == "/probe"`, Action: "block", Simulate: true},
		model.Rule{ID: "block-header", Expression: `http.request.headers["x-attack"] == "1"`, Action: "block"},
	)
	env.WaitApplied(rev)

	const sqli = "/search?q=1+union+select+password+from+users"
	trusted := map[string]string{"X-Trusted": "yes"}
	a, b := env.HTTPClient(0), env.HTTPClientFrom(0, visitorB)
	url := func(p string) string { return "http://www.waf.test" + p }

	expectOrigin(t, "benign request", send(t, a, visit{url: url("/hello")}), "ok /hello")
	r := send(t, a, visit{url: url("/admin/panel")})
	expectBlocked(t, "custom block rule", r, http.StatusForbidden, "block-admin")
	if !strings.Contains(r.body, "rule: block-admin") || r.header.Get("X-Edge-Request-ID") == "" || r.header.Get("Cache-Control") != "no-store" {
		t.Errorf("block page: body %q, request ID %q, Cache-Control %q", r.body, r.header.Get("X-Edge-Request-ID"), r.header.Get("Cache-Control"))
	}
	// allow ends the firewall phase before block-admin...
	expectOrigin(t, "allow before block", send(t, a, visit{url: url("/admin/panel"), header: trusted}), "ok /admin/panel")
	// ...and skips the later security phases: the managed WAF blocks the
	// probe, except for a trusted visitor.
	r = send(t, a, visit{url: url(sqli)})
	expectBlocked(t, "SQL injection probe", r, http.StatusForbidden, "platform-core:sqli-union-select")
	expectOrigin(t, "allow skips the managed WAF", send(t, a, visit{url: url(sqli), header: trusted}), "ok /search")
	// skip names firewall_managed only: the probe passes under /api/, and the
	// firewall phase itself goes on after the skip rule.
	expectOrigin(t, "skip the managed WAF", send(t, a, visit{url: url("/api" + sqli)}), "ok /api/search")
	expectBlocked(t, "rule after a skip rule", send(t, a, visit{url: url("/api/x"), header: map[string]string{"X-Attack": "1"}}), http.StatusForbidden, "block-header")

	// The IP list: visitor B's prefix is listed, with the rule's status.
	expectBlocked(t, "listed visitor", send(t, b, visit{url: url("/hello")}), 451, "deny-listed")
	expectOrigin(t, "listed visitor, trusted", send(t, b, visit{url: url("/hello"), header: trusted}), "ok /hello")

	// A simulated rule records its decision and lets the request through.
	expectOrigin(t, "simulated block", send(t, a, visit{url: url("/probe")}), "ok /probe")

	// HTTPS is enforced the same way.
	env.WaitCertificate(zone.ID, "www.waf.test")
	expectBlocked(t, "custom block over HTTPS", send(t, a, visit{url: "https://www.waf.test/admin"}), http.StatusForbidden, "block-admin")

	// List updates reach the edge like any change: B is no longer listed,
	// C's prefix now is.
	var upd model.List
	rev = env.Call("POST", "/api/v1/lists/"+list.ID+"/items", map[string]any{"remove": []string{"127.0.1.0/24"}, "add": []string{"127.0.2.0/24"}}, &upd)
	if !slices.Equal(upd.Items, []string{"127.0.2.0/24", "198.51.100.7"}) {
		t.Errorf("list items after the update: %v", upd.Items)
	}
	env.WaitApplied(rev)
	expectOrigin(t, "visitor B after the list update", send(t, b, visit{url: url("/hello")}), "ok /hello")
	expectBlocked(t, "visitor C after the list update", send(t, env.HTTPClientFrom(0, visitorC), visit{url: url("/hello")}), 451, "deny-listed")

	// Enforced requests never reached the origin: 7 answers came from it.
	if n := hits.Load(); n != 7 {
		t.Errorf("the origin saw %d requests, want 7", n)
	}

	// Every decision is in the zone's analytics: the simulated block as
	// simulated; blocks (5 custom and managed, 1 over HTTPS), allows and
	// skips as enforced.
	flushAnalytics(t, env)
	za := zoneAnalytics(t, env, zone.ID)
	tot := za.Totals
	if tot.Requests != 13 || tot.Simulated["block"] != 1 || tot.Decisions["block"] != 6 || tot.Decisions["allow"] != 3 || tot.Decisions["skip"] != 2 {
		t.Errorf("analytics: requests %d, decisions %v, simulated %v; want 13 requests, block 6, allow 3, skip 2, simulated block 1",
			tot.Requests, tot.Decisions, tot.Simulated)
	}
	if tot.Status["4xx"] != 6 || tot.Status["2xx"] != 7 {
		t.Errorf("analytics status classes %v; want 2xx 7, 4xx 6", tot.Status)
	}
}

// corpusRequest is a request of internal/compile/managed/testdata/corpus.json.
type corpusRequest struct {
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func loadWAFCorpus(t *testing.T) (attacks, benign []corpusRequest) {
	t.Helper()
	b, err := os.ReadFile("../compile/managed/testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Attacks []corpusRequest `json:"attacks"`
		Benign  []corpusRequest `json:"benign"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Attacks) == 0 || len(c.Benign) == 0 {
		t.Fatal("empty corpus")
	}
	return c.Attacks, c.Benign
}

func (q corpusRequest) visit(host string) visit {
	return visit{method: q.Method, url: "http://" + host + q.URI, header: q.Headers, body: q.Body}
}

// TestFeatureWAFManagedRuleset enables the managed WAF through the zone
// settings and runs the managed ruleset's request corpus through the edge:
// at paranoia 1 every attack (SQL injection, XSS, command injection,
// Log4Shell, in the query, headers, cookies and bodies) is blocked by a
// managed rule and every benign request reaches the origin. Raising the
// paranoia level blocks what only stricter rules catch (including a known
// false positive); a disabled rule stops matching; log mode only records.
func TestFeatureWAFManagedRuleset(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	origin := env.Origin(text("origin"))
	zone := webSite(t, env, "managed.test", map[string]any{"security": map[string]any{"waf": map[string]any{"mode": "block", "paranoia": 1}}}, origin)
	const host = "www.managed.test"

	var rulesets struct {
		Items []edgeconfig.ManagedRuleset `json:"items"`
	}
	env.Call("GET", "/api/v1/managed_rulesets", nil, &rulesets)
	paranoia := map[string]int{}
	for _, rs := range rulesets.Items {
		for _, r := range rs.Rules {
			paranoia[rs.ID+":"+r.ID] = r.Paranoia // Edge-Rule-ID names managed rules <ruleset>:<rule>
		}
	}
	if len(paranoia) == 0 {
		t.Fatal("no managed rules listed")
	}

	client := env.HTTPClient(0)
	attacks, benign := loadWAFCorpus(t)
	for i, q := range attacks {
		r := send(t, client, q.visit(host))
		rule := r.header.Get(hdrRuleID)
		if r.status != http.StatusForbidden || r.header.Get(hdrEdgeError) != "blocked" || paranoia[rule] != 1 {
			t.Errorf("attack %d %s %s: %s; want 403 blocked by a paranoia-1 managed rule", i, q.Method, q.URI, r.describe())
		}
	}
	for i, q := range benign {
		want := "origin"
		if q.Method == http.MethodHead {
			want = ""
		}
		if r := send(t, client, q.visit(host)); r.status != http.StatusOK || r.body != want || r.header.Get(hdrEdgeError) != "" {
			t.Errorf("benign request %d %s %s: %s; want it to reach the origin", i, q.Method, q.URI, r.describe())
		}
	}

	// Requests only paranoia-2 rules catch; the last is benign (a relative
	// redirect target), a known false positive of the stricter level.
	strict := []struct{ uri, rule string }{
		{"/q?x=select+*+from+information_schema.tables", "platform-core:sqli-catalog-access"},
		{"/backup/db.sql", "platform-core:sensitive-dumps"},
		{"/p?next=..%2Faccount", "platform-core:traversal-relative"},
	}
	for _, s := range strict {
		if r := send(t, client, visit{url: "http://" + host + s.uri}); r.status != http.StatusOK {
			t.Errorf("paranoia 1: %s: %s; want 200", s.uri, r.describe())
		}
	}
	patchSettings(t, env, zone.ID, map[string]any{"security": map[string]any{"waf": map[string]any{"paranoia": 2}}})
	for _, s := range strict {
		expectBlocked(t, "paranoia 2: "+s.uri, send(t, client, visit{url: "http://" + host + s.uri}), http.StatusForbidden, s.rule)
	}

	// A disabled managed rule no longer matches; the others still do.
	patchSettings(t, env, zone.ID, map[string]any{"security": map[string]any{"waf": map[string]any{"disabled": []string{"sensitive-dumps"}}}})
	expectOrigin(t, "disabled rule", send(t, client, visit{url: "http://" + host + "/backup/db.sql"}), "origin")
	expectBlocked(t, "other rule", send(t, client, visit{url: "http://" + host + strict[0].uri}), http.StatusForbidden, strict[0].rule)

	// Log mode records matches without acting.
	patchSettings(t, env, zone.ID, map[string]any{"security": map[string]any{"waf": map[string]any{"mode": "log"}}})
	for i, q := range attacks[:3] {
		if r := send(t, client, q.visit(host)); r.status != http.StatusOK {
			t.Errorf("log mode: attack %d: %s; want 200", i, r.describe())
		}
	}
	// A disabled rule ID must exist in the managed ruleset.
	if r := env.Do("PATCH", "/api/v1/zones/"+zone.ID+"/settings", map[string]any{"security": map[string]any{"waf": map[string]any{"disabled": []string{"no-such-rule"}}}}); r.Status != http.StatusUnprocessableEntity {
		t.Errorf("unknown disabled rule: %d %s, want 422", r.Status, r.Body)
	}
	flushAnalytics(t, env)
	tot := zoneAnalytics(t, env, zone.ID).Totals
	if want := uint64(len(attacks) + 3 + 1); tot.Decisions["block"] != want || tot.Decisions["log"] < 3 {
		t.Errorf("analytics decisions %v; want block %d, log >= 3", tot.Decisions, want)
	}
}

// TestFeatureWAFCostLimits is the end-to-end reproduction of COSTFIX-1:
// the API admitted a body SQL-injection regex and an IP block together,
// and the edge, whose evaluation budget was smaller than the admission
// limit, answered a 14 KiB benign POST 503 policy_limited. The tenant
// limit is now the edge's budget: the pair is admitted next to the
// costliest managed WAF, the benign POST reaches the origin, a padded
// attack is blocked by the rule itself, raising the WAF's paranoia level
// cannot fail because of the zone's rules, and a rule over the limit is
// refused with 422 naming what drives its cost.
func TestFeatureWAFCostLimits(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	origin := env.Origin(text("origin"))
	zone := webSite(t, env, "cost.test", map[string]any{"security": map[string]any{"waf": map[string]any{"mode": "block", "paranoia": 1}}}, origin)
	rev := putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "sqli-body", Expression: `http.request.body matches "(?i)union\\s+select"`, Action: "block"},
		model.Rule{ID: "deny-b", Expression: `ip.src in {127.0.1.0/24}`, Action: "block"},
	)
	env.WaitApplied(rev)
	patchSettings(t, env, zone.ID, map[string]any{"security": map[string]any{"waf": map[string]any{"paranoia": 4}}})

	const url = "http://www.cost.test/login"
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	pad := "&pad=" + strings.Repeat("a", 14<<10)
	a, b := env.HTTPClient(0), env.HTTPClientFrom(0, visitorB)
	expectOrigin(t, "14 KiB benign POST", send(t, a, visit{method: "POST", url: url, header: form, body: "user=alice" + pad}), "origin")
	expectBlocked(t, "padded attack", send(t, a, visit{method: "POST", url: url, header: form, body: "id=1 union select password" + pad}),
		http.StatusForbidden, "sqli-body")
	expectBlocked(t, "benign POST from a blocked address", send(t, b, visit{method: "POST", url: url, header: form, body: "user=bob" + pad}),
		http.StatusForbidden, "deny-b")

	r := env.Do("PUT", "/api/v1/zones/"+zone.ID+"/rulesets/firewall", map[string]any{"rules": []model.Rule{
		{ID: "sqli-body", Expression: `http.request.body matches "(?i)union\\s+select"`, Action: "block"},
		{ID: "heavy", Expression: `http.request.body matches "(?i)(union|select|insert|update|delete|drop)\\s+[a-z0-9_]{1,64}\\s+(from|into|where|table)"`, Action: "block"},
	}})
	if r.Status != http.StatusUnprocessableEntity || !strings.Contains(string(r.Body), "matches over http.request.body (up to 16384 bytes") {
		t.Errorf("rule over the tenant limit: %d %s; want 422 naming its cost driver", r.Status, r.Body)
	}
}
