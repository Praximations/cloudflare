package control

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

func strp(s string) *string { return &s }

// outcome returns the outcome of rule id in phase.
func outcome(t *testing.T, res *RuleTestResult, phase, id string) RuleTestOutcome {
	t.Helper()
	for _, ph := range res.Phases {
		if ph.Phase != phase {
			continue
		}
		for _, o := range ph.Rules {
			if o.RuleID == id {
				return o
			}
		}
	}
	t.Fatalf("no outcome for %s/%s in %+v", phase, id, res.Phases)
	return RuleTestOutcome{}
}

func TestTestRules(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	e.list(t, "office", model.ListKindIP, "192.0.2.0/24")
	e.putRules(t, z.ID, "firewall",
		fwRule("office", "ip.src in $office", "allow"),
		fwRule("admin", `http.path starts_with "/admin"`, "block"),
		fwRule("suspicious", `http.request.headers["x-suspicious"] == "1"`, "challenge"),
		model.Rule{ID: "sim", Expression: `http.path == "/sim"`, Action: "block", Simulate: true},
		model.Rule{ID: "off", Expression: "true", Action: "block", Enabled: new(bool)},
	)
	e.putRules(t, z.ID, "ratelimit", model.Rule{ID: "rl", Expression: `http.path == "/login"`, Action: "rate_limit",
		Params: &model.RuleParams{RateLimit: &model.RateLimitParams{Characteristics: []string{"ip.src"}, Period: model.Duration(time.Minute), Requests: 1, Mitigation: "block"}}})
	st := z.Settings
	st.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: 1}
	st.Security.Bot = model.BotSettings{Mode: model.BotChallenge, Threshold: 30}
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, 0); err != nil {
		t.Fatal(err)
	}
	rev := e.store.Rev()

	run := func(req RuleTestRequest) *RuleTestResult {
		t.Helper()
		res, err := e.svc.TestRules(ctx, z.ID, req)
		if err != nil {
			t.Fatalf("TestRules(%+v): %v", req, err)
		}
		return res
	}

	// A blocked admin path.
	res := run(RuleTestRequest{URL: "https://www.example.com/admin/users?x=1", ClientIP: "198.51.100.7"})
	if ft := res.FirstTerminating; ft == nil || ft.Phase != "firewall" || ft.RuleID != "admin" || ft.Action != "block" {
		t.Errorf("first_terminating = %+v", res.FirstTerminating)
	}
	if o := outcome(t, res, "firewall", "admin"); o.Result != "true" || !o.Reached {
		t.Errorf("admin = %+v", o)
	}
	if o := outcome(t, res, "firewall", "office"); o.Result != "false" {
		t.Errorf("office = %+v", o)
	}
	// Disabled rules are not compiled, so not reported.
	for _, ph := range res.Phases {
		for _, o := range ph.Rules {
			if o.RuleID == "off" {
				t.Error("a disabled rule was evaluated")
			}
		}
	}
	// Later rules are evaluated but not reached.
	if o := outcome(t, res, "ratelimit", "rl"); o.Reached || o.Result != "false" {
		t.Errorf("rl = %+v", o)
	}
	if res.Fields["http.host"] != "www.example.com" || res.Fields["http.path"] != "/admin/users" || res.Fields["ip.src"] != "198.51.100.7" {
		t.Errorf("fields = %v", res.Fields)
	}

	// The office allow skips the later security phases (the WAF too).
	res = run(RuleTestRequest{URL: "https://www.example.com/admin?id=1%20UNION%20SELECT%20x", ClientIP: "192.0.2.9"})
	if res.FirstTerminating != nil {
		t.Errorf("first_terminating = %+v; want none", res.FirstTerminating)
	}
	if o := outcome(t, res, "firewall", "admin"); o.Reached || o.Result != "true" {
		t.Errorf("admin after allow = %+v", o)
	}
	if o := outcome(t, res, "firewall_managed", "platform-waf"); o.Reached {
		t.Errorf("waf after allow = %+v", o)
	}

	// The managed WAF blocks an injection.
	res = run(RuleTestRequest{URL: "https://www.example.com/item?id=1%20UNION%20SELECT%20password", ClientIP: "198.51.100.7",
		Headers: map[string]string{"User-Agent": "Mozilla/5.0"}, Signals: map[string]json.RawMessage{"bot.score": json.RawMessage("90"), "bot.verified": json.RawMessage("false")}})
	ft := res.FirstTerminating
	if ft == nil || ft.Phase != "firewall_managed" || ft.RuleID != "platform-waf" || ft.ManagedRuleID != "sqli-union-select" || ft.Action != "block" {
		t.Errorf("first_terminating = %+v", ft)
	}
	waf := outcome(t, res, "firewall_managed", "platform-waf")
	if len(waf.Managed) == 0 {
		t.Fatal("no managed outcomes")
	}
	for _, m := range waf.Managed {
		if m.RuleID == "sqli-comment-evasion" {
			t.Error("a paranoia-2 rule ran at paranoia 1")
		}
	}
	if o := outcome(t, res, "firewall", "platform-bot"); o.Result != "false" {
		t.Errorf("bot = %+v", o)
	}

	// The bot rule challenges a low score unless the visitor cleared it.
	sig := map[string]json.RawMessage{"bot.score": json.RawMessage("5"), "bot.verified": json.RawMessage("false"), "bot.cleared": json.RawMessage("false")}
	res = run(RuleTestRequest{URL: "http://www.example.com/", Signals: sig})
	if ft := res.FirstTerminating; ft == nil || ft.RuleID != "platform-bot" || ft.Action != "challenge" {
		t.Errorf("first_terminating = %+v", res.FirstTerminating)
	}
	sig["bot.cleared"] = json.RawMessage("true")
	res = run(RuleTestRequest{URL: "http://www.example.com/", Signals: sig})
	if res.FirstTerminating != nil {
		t.Errorf("cleared visitor: first_terminating = %+v", res.FirstTerminating)
	}
	// Unknown signals stay unknown and never terminate.
	res = run(RuleTestRequest{URL: "http://www.example.com/"})
	if o := outcome(t, res, "firewall", "platform-bot"); o.Result != "unknown" || res.FirstTerminating != nil {
		t.Errorf("bot without signals = %+v, %+v", o, res.FirstTerminating)
	}

	// Headers are case-insensitive; a challenge rule; simulate never acts;
	// rate limits count but never terminate.
	res = run(RuleTestRequest{Method: "POST", URL: "https://www.example.com/sim", Headers: map[string]string{"X-Suspicious": "1"},
		Signals: map[string]json.RawMessage{"bot.cleared": json.RawMessage("true")}})
	if o := outcome(t, res, "firewall", "sim"); o.Result != "true" || !o.Simulate {
		t.Errorf("sim = %+v", o)
	}
	if o := outcome(t, res, "firewall", "suspicious"); o.Result != "true" || !o.Reached || res.FirstTerminating != nil {
		t.Errorf("suspicious (cleared) = %+v, %+v", o, res.FirstTerminating)
	}
	res = run(RuleTestRequest{Method: "POST", URL: "https://www.example.com/login", Body: strp("user=a")})
	if o := outcome(t, res, "ratelimit", "rl"); o.Result != "true" || !o.Reached || res.FirstTerminating != nil {
		t.Errorf("rl = %+v, %+v", o, res.FirstTerminating)
	}
	if res.Fields["http.request.content_length"] != "6" || res.Fields["http.method"] != "POST" {
		t.Errorf("fields = %v", res.Fields)
	}

	// Validation.
	for _, tc := range []struct {
		req  RuleTestRequest
		want string
	}{
		{RuleTestRequest{URL: "/relative"}, "url"},
		{RuleTestRequest{URL: "ftp://www.example.com/"}, "url"},
		{RuleTestRequest{URL: "https:///path"}, "url"},
		{RuleTestRequest{URL: "https://www.example.com/", ClientIP: "nope"}, "client_ip"},
		{RuleTestRequest{URL: "https://www.example.com/", Signals: map[string]json.RawMessage{"bot.nope": json.RawMessage("1")}}, "signals"},
		{RuleTestRequest{URL: "https://www.example.com/", Signals: map[string]json.RawMessage{"bot.score": json.RawMessage(`"high"`)}}, "must be an integer"},
		{RuleTestRequest{URL: "https://www.example.com/", Method: "GET POST"}, "method"},
	} {
		_, err := e.svc.TestRules(ctx, z.ID, tc.req)
		wantValidation(t, err, tc.want)
	}
	if e.store.Rev() != rev {
		t.Error("TestRules wrote to the store")
	}

	// A zone without rules has no phases.
	other := e.zone(t, "example.org")
	res, err := e.svc.TestRules(ctx, other.ID, RuleTestRequest{URL: "https://example.org/"})
	if err != nil || len(res.Phases) != 0 || res.FirstTerminating != nil {
		t.Errorf("empty zone: %+v, %v", res, err)
	}
}

func TestNormalizeTestPath(t *testing.T) {
	for in, want := range map[string]string{
		"/":             "/",
		"/a/./b":        "/a/b",
		"/a/../b":       "/b",
		"/../../etc":    "/etc",
		"/a/%2e%2e/b":   "/b",
		"/a//b":         "/a//b",
		"/a/b/..":       "/a/",
		"/caf%C3%A9":    "/café",
		"/bad%zzescape": "/bad%zzescape",
		"relative/./x":  "/relative/x",
		"/a/b/.":        "/a/b/",
		"/%2Fencoded":   "//encoded",
	} {
		if got := normalizeTestPath(in); got != want {
			t.Errorf("normalizeTestPath(%q) = %q, want %q", in, got, want)
		}
	}
}
