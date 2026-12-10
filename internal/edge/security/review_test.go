package security

// Regression tests for the findings of the security review: each test
// reproduces a reported bypass or fail-open and asserts the safe behaviour.

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

func warningsContain(v *View, s string) bool {
	return strings.Contains(strings.Join(v.Warnings(), "\n"), s)
}

// doZone serves r with the zone ID of the request set to zoneID.
func (e *testEnv) doZone(zoneID string, r *http.Request) *http.Response {
	e.t.Helper()
	info := testInfo(r)
	info.ZoneID = zoneID
	rec := httptestRecorder()
	e.handler().ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	return rec.Result()
}

func goodJWT(t *testing.T, extra map[string]any) string {
	t.Helper()
	c := map[string]any{"iss": "https://idp.example", "aud": "app", "exp": t0.Add(time.Hour).Unix(), "sub": "alice"}
	for k, v := range extra {
		c[k] = v
	}
	return edJWT(t, c)
}

// ---- access fails closed ------------------------------------------------------

func TestAccessRulesFailClosedWithoutAccessSection(t *testing.T) {
	// A zone whose Access section disappeared (its last service token
	// expired, the config was deleted): no credential can verify, so an
	// anonymous request must not pass `not auth.valid -> block`.
	for _, ph := range []string{"access", "firewall"} {
		t.Run(ph, func(t *testing.T) {
			te := newTestEnv(t, Options{}, config(pol(phase(ph, rule("deny-anon", `not auth.valid`, "block")))))
			rec, _ := te.do(req("GET", "/secret", ""))
			if rec.Code != http.StatusForbidden || te.origin.count() != 0 {
				t.Fatalf("anonymous request: status %d, origin calls %d", rec.Code, te.origin.count())
			}
			if !warningsContain(te.view, "no access configuration") {
				t.Errorf("warnings = %q", te.view.Warnings())
			}
		})
	}
	// The same holds for client certificates when the zone requests none.
	te := newTestEnv(t, Options{}, config(pol(phase("access", rule("mtls", `not tls.client.verified`, "block")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusForbidden {
		t.Errorf("no client CAs, rule `not tls.client.verified`: status %d", rec.Code)
	}
}

func TestClaimRulesFailClosedWithoutJWT(t *testing.T) {
	te := newTestEnv(t, Options{}, accessConfig(pol(phase("access", rule("admins", `auth.claims["role"] != "admin"`, "block")))))
	svc := req("GET", "/", "")
	svc.Header.Set(access.HeaderClientID, "svc1")
	svc.Header.Set(access.HeaderClientSecret, "s3cret")
	bearer := func(role string) *http.Request {
		r := req("GET", "/", "")
		r.Header.Set("Authorization", "Bearer "+goodJWT(t, map[string]any{"role": role}))
		return r
	}
	tests := []struct {
		name   string
		r      *http.Request
		status int
	}{
		{"anonymous", req("GET", "/", ""), 403},
		{"service token (no claims)", svc, 403},
		{"JWT without the role", bearer("user"), 403},
		{"JWT with the role", bearer("admin"), 200},
	}
	for _, tc := range tests {
		if rec, _ := te.do(tc.r); rec.Code != tc.status {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.status)
		}
	}
}

func TestBrokenRuleReadingAuthFailsClosed(t *testing.T) {
	// The rule reading auth.* is itself the one that does not compile (its
	// list is defined twice): the phase must still fail closed.
	cfg := accessConfig(pol(phase("firewall",
		rule("adm", `http.path starts_with "/admin" and not auth.valid and not ip.src in $office`, "block"))))
	office := edgeconfig.List{Name: "office", Kind: "ip", Items: []string{"192.0.2.0/24"}}
	cfg.Lists = []edgeconfig.List{office, office}
	te := newTestEnv(t, Options{}, cfg)
	if !warningsContain(te.view, "phase firewall broken (closed fails)") {
		t.Errorf("warnings = %q", te.view.Warnings())
	}
	if rec, _ := te.do(req("GET", "/admin/users", "")); rec.Code != http.StatusServiceUnavailable || te.origin.count() != 0 {
		t.Errorf("anonymous /admin/users: status %d, origin calls %d", rec.Code, te.origin.count())
	}

	// A phase defined twice, where only the second definition reads auth.*.
	cfg = accessConfig(pol(
		phase("firewall", rule("a", `http.path contains "/x"`, "log")),
		phase("firewall", rule("b", `not auth.valid`, "block")),
	))
	te = newTestEnv(t, Options{}, cfg)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("duplicate phase reading auth.*: status %d", rec.Code)
	}

	// "auth." inside a string literal is not a field reference: a broken
	// phase that only mentions it in a literal keeps the zone's fail mode.
	te = newTestEnv(t, Options{}, accessConfig(pol(phase("firewall",
		rule("o", `http.path contains "/oauth.php" and nope`, "block")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusOK {
		t.Errorf("literal mention of auth.: status %d", rec.Code)
	}
}

func TestManagedRulesReadingAuthFailClosed(t *testing.T) {
	// The zone's own execute rule reads nothing, but the executed managed
	// rules read auth.*: a runtime failure of the phase fails closed.
	p := pol(phase("firewall_managed", withParams(rule("x", `true`, "execute"),
		edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: "m", Mode: "block"}})))
	cfg := accessConfig(p)
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{ID: "m", Version: "1", Rules: []edgeconfig.ManagedRule{
		{ID: "1", Expression: `http.path contains "/admin" and not auth.valid`, Action: "block"},
	}}}
	// Managed rules are charged to their own budget (ManagedBudget), not
	// to the zone's (PhaseBudget).
	te := newTestEnv(t, Options{ManagedBudget: 3}, cfg)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("managed auth rule over budget: status %d", rec.Code)
	}
}

// ---- WAF field parsing ---------------------------------------------------------

func TestArgsAreParsedLeniently(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("sqli", `http.request.args["id"] contains "union"`, "block")))))
	for _, target := range []string{"/?id=1union", "/?id=1;union", "/?id=1%zzunion", "/?x=1&id=1+union", "/?id=ok&id=union"} {
		if rec, _ := te.do(req("GET", target, "")); rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", target, rec.Code)
		}
	}
	if rec, _ := te.do(req("GET", "/?id=1", "")); rec.Code != http.StatusOK {
		t.Errorf("clean argument: status %d", rec.Code)
	}
}

func TestCookiesAreParsedLeniently(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("sqli", `http.request.cookies["id"] contains "union"`, "block")))))
	for _, c := range []string{`id=1union`, `id=1"union`, `id=1\union`, "id=1; id=1 union", "id=caf\xc3\xa9 union", `a(b)=1; id=union`} {
		r := req("GET", "/", "")
		r.Header.Set("Cookie", c)
		if rec, _ := te.do(r); rec.Code != http.StatusForbidden {
			t.Errorf("Cookie %q: status %d, want 403", c, rec.Code)
		}
	}
	r := req("GET", "/", "")
	r.Header.Set("Cookie", "id=1")
	r.Header.Add("Cookie", "other=union")
	if rec, _ := te.do(r); rec.Code != http.StatusOK {
		t.Errorf("clean cookie: status %d", rec.Code)
	}
}

func TestBodyInspectionCannotBeSwitchedOff(t *testing.T) {
	// The buffer matches what the policy engine inspects.
	if f, _ := policy.LookupField("http.request.body"); NewRuntime(Options{MaxBodyInspect: 1 << 20}).opts.MaxBodyInspect != f.MaxLen {
		t.Errorf("MaxBodyInspect is not capped at the field bound %d", f.MaxLen)
	}
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("evil", `http.request.body contains "EVIL"`, "block")))))
	tests := []struct {
		name       string
		hdr        [][2]string
		declaredCL int64
	}{
		{name: "non-text first Content-Type", hdr: [][2]string{{"Content-Type", "image/png"}, {"Content-Type", "application/x-www-form-urlencoded"}}},
		{name: "unknown Content-Encoding", hdr: [][2]string{{"Content-Encoding", "x"}}},
		{name: "identity listed twice", hdr: [][2]string{{"Content-Encoding", "identity"}, {"Content-Encoding", "identity"}}},
		{name: "declared larger than 10 MiB", declaredCL: 11 << 20},
	}
	for _, tc := range tests {
		r := req("POST", "/", "a=EVIL")
		for _, h := range tc.hdr {
			r.Header.Add(h[0], h[1])
		}
		if tc.declaredCL != 0 {
			r.ContentLength = tc.declaredCL
		}
		if rec, _ := te.do(r); rec.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", tc.name, rec.Code)
		}
	}
	// A real compression among several encodings makes the body unknown.
	te = newTestEnv(t, Options{}, config(pol(phase("firewall", rule("u", `not known(http.request.body)`, "block")))))
	r := req("POST", "/", "a=EVIL")
	r.Header.Add("Content-Encoding", "identity")
	r.Header.Add("Content-Encoding", "gzip")
	if rec, _ := te.do(r); rec.Code != http.StatusForbidden {
		t.Errorf("gzip among encodings: status %d, want 403 (body unknown)", rec.Code)
	}
}

// ---- managed phase cost -----------------------------------------------------------

// TestManagedPhaseCostIsBounded: the managed rules a phase executes are
// bounded by their own ceiling, policy.MaxManagedPhaseCost (not by the
// zone's limit, which they never count against): one ruleset fits, the
// same ruleset executed twice does not, and the phase is broken.
func TestManagedPhaseCostIsBounded(t *testing.T) {
	expr := `http.request.body contains "zz" or http.request.body matches "a.*b.*c"`
	prog, err := policy.Compile(expr, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	n := policy.MaxManagedPhaseCost/2/prog.Cost() + 1 // one ruleset fits, two do not
	rules := make([]edgeconfig.ManagedRule, n)
	for i := range rules {
		rules[i] = edgeconfig.ManagedRule{ID: fmt.Sprint(i), Expression: expr, Action: "block"}
	}
	exec := func(id string) edgeconfig.Rule {
		return withParams(rule(id, `true`, "execute"), edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: "big", Mode: "block"}})
	}
	cfg := config(pol(phase("firewall_managed", exec("x1"), exec("x2"))))
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{ID: "big", Version: "1", Rules: rules}}
	te := newTestEnv(t, Options{}, cfg)
	if !warningsContain(te.view, "phase firewall_managed broken") || !warningsContain(te.view, "managed phase limit") {
		t.Errorf("warnings = %q", te.view.Warnings())
	}
	if pv := te.view.zones[testZoneID].phases[phFirewallManaged]; pv.broken == "" || pv.rules != nil {
		t.Errorf("phase %+v; want it broken", pv)
	}
	// Executed once, the ruleset fits its ceiling, far above the zone's.
	cfg = config(pol(phase("firewall_managed", exec("x1"))))
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{ID: "big", Version: "1", Rules: rules}}
	te = newTestEnv(t, Options{}, cfg)
	if pv := te.view.zones[testZoneID].phases[phFirewallManaged]; pv.broken != "" || pv.managedBudget != n*prog.Cost() || pv.managedBudget <= policy.MaxPhaseCost {
		t.Errorf("one execution: broken %q, managed budget %d; want %d", pv.broken, pv.managedBudget, n*prog.Cost())
	}
}

// ---- credentials -------------------------------------------------------------------

func accessConfigWithCookie(p *edgeconfig.Policy) *edgeconfig.Config {
	cfg := accessConfig(p)
	cfg.Zones[0].Access.JWT[0].Cookie = "tok"
	return cfg
}

func TestAmbiguousCredentialsAreInvalid(t *testing.T) {
	p := pol(phase("access", withParams(rule("deny", `not auth.valid`, "block"), edgeconfig.ActionParams{Status: 401})))
	te := newTestEnv(t, Options{}, accessConfigWithCookie(p))
	good := goodJWT(t, nil)
	forged := goodJWT(t, map[string]any{"sub": "admin"})
	forged = forged[:strings.LastIndexByte(forged, '.')] + ".AAAA"
	other := goodJWT(t, map[string]any{"sub": "bob"})
	build := func(f func(r *http.Request)) *http.Request {
		r := req("GET", "/", "")
		f(r)
		return r
	}
	svc := func(r *http.Request) {
		r.Header.Set(access.HeaderClientID, "svc1")
		r.Header.Set(access.HeaderClientSecret, "s3cret")
	}
	tests := []struct {
		name   string
		r      *http.Request
		status int
	}{
		{"one JWT header", build(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+good) }), 200},
		{"one JWT cookie", build(func(r *http.Request) { r.Header.Set("Cookie", "tok="+good) }), 200},
		{"same token in header and cookie", build(func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cookie", "tok="+good)
		}), 200},
		{"two Authorization headers", build(func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+good)
			r.Header.Add("Authorization", "Bearer forged.admin.token")
		}), 401},
		{"two token cookies", build(func(r *http.Request) { r.Header.Set("Cookie", "tok="+good+"; tok="+forged) }), 401},
		{"second token cookie hidden from a strict parser", build(func(r *http.Request) {
			r.Header.Set("Cookie", "tok="+good)
			r.Header.Add("Cookie", `tok=x"`+forged)
		}), 401},
		{"header and cookie carry different valid tokens", build(func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cookie", "tok="+other)
		}), 401},
		{"forged JWT next to a valid service token", build(func(r *http.Request) {
			svc(r)
			r.Header.Set("Authorization", "Bearer "+forged)
		}), 401},
		{"valid service token", build(svc), 200},
		{"duplicate client ID headers", build(func(r *http.Request) {
			svc(r)
			r.Header.Add(access.HeaderClientID, "svc2")
		}), 401},
		{"duplicate secret headers", build(func(r *http.Request) {
			svc(r)
			r.Header.Add(access.HeaderClientSecret, "s3cret")
		}), 401},
	}
	for _, tc := range tests {
		if rec, _ := te.do(tc.r); rec.Code != tc.status {
			t.Errorf("%s: status %d, want %d", tc.name, rec.Code, tc.status)
		}
	}
}

func TestEdgeCredentialsAreStripped(t *testing.T) {
	p := pol(
		phase("access", withParams(rule("deny", `not auth.valid`, "block"), edgeconfig.ActionParams{Status: 401})),
		phase("cache", withParams(rule("c", `bot.cleared and auth.method == "service_token"`, "cache"),
			edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{Bypass: true}})),
	)
	te := newTestEnv(t, Options{}, accessConfig(p))
	const addr = "198.51.100.7:1"
	clearance := te.view.zones[testZoneID].challenger.Clearance(netipAddr(addr), t0)
	r := reqFrom(addr, "/")
	r.Header.Set(access.HeaderClientID, "svc1")
	r.Header.Set(access.HeaderClientSecret, "s3cret")
	r.Header.Set("Cookie", "a=1; "+bot.CookieName+"="+clearance+"; b=2")
	if rec, _ := te.do(r); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	h := te.origin.lastHeader()
	if h.Get(access.HeaderClientID) != "" || h.Get(access.HeaderClientSecret) != "" {
		t.Errorf("service token forwarded: %v", h)
	}
	if got := h.Values("Cookie"); len(got) != 1 || got[0] != "a=1; b=2" {
		t.Errorf("forwarded Cookie = %q, want [\"a=1; b=2\"]", got)
	}
	// Signals read by the cache phase were taken before the credentials
	// were removed.
	if c := te.origin.lastCache(); c == nil || c.RuleID != "c" {
		t.Errorf("cache directive = %+v", c)
	}

	// Zones without rules and unknown zones get the same treatment.
	cfg := config(nil)
	cfg.Zones[0].Access = &edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "a", SecretSHA256: strings.Repeat("0", 64)}}}
	te = newTestEnv(t, Options{}, cfg)
	for _, zone := range []string{testZoneID, "unknown"} {
		r := req("GET", "/", "")
		r.Header.Set(access.HeaderClientSecret, "s3cret")
		r.Header.Set("Cookie", bot.CookieName+"=x")
		if res := te.doZone(zone, r); res.StatusCode != http.StatusOK {
			t.Fatalf("zone %s: status %d", zone, res.StatusCode)
		}
		if h := te.origin.lastHeader(); h.Get(access.HeaderClientSecret) != "" || h.Get("Cookie") != "" {
			t.Errorf("zone %s: forwarded %v", zone, h)
		}
	}
}

// ---- rate limiting -----------------------------------------------------------------

func TestRateLimitNoCrossTenantFailOpen(t *testing.T) {
	o := Options{}
	o.RateLimit.MaxKeys = 800
	o.RateLimit.MaxTotalKeys = 1600
	flood := func(id string) edgeconfig.Rule {
		return withParams(rule(id, `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
			Characteristics: []string{`http.request.headers["x-k"]`}, Period: edgeconfig.Duration(time.Minute), Requests: 1000, Mitigation: "block"}})
	}
	cfg := config(pol(phase("ratelimit", flood("a1"), flood("a2"), flood("a3"))))
	cfg.Zones = append(cfg.Zones, edgeconfig.Zone{ID: "z2", Name: "victim.example", Policy: pol(phase("ratelimit",
		withParams(rule("b", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
			Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 2, Mitigation: "block"}})))})
	te := newTestEnv(t, o, cfg)
	for i := range 3000 {
		te.do(reqFrom("203.0.113.9:1", "/", "X-K", fmt.Sprint(i)))
	}
	var got []int
	for range 6 {
		got = append(got, te.doZone("z2", reqFrom("198.51.100.7:1", "/")).StatusCode)
	}
	if want := []int{200, 200, 429, 429, 429, 429}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("victim zone statuses = %v, want %v", got, want)
	}
	if st := te.rt.RateLimitStats(); st.Untracked != 0 || st.Keys > 1600 {
		t.Errorf("rate limit stats = %+v", st)
	}
}

func TestClearedVisitorIsStillLimited(t *testing.T) {
	rl := rlRule("rl", edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 2, Mitigation: "challenge"})
	te := newTestEnv(t, Options{}, config(pol(phase("ratelimit", rl))))
	const addr = "198.51.100.7:1"
	te.do(reqFrom(addr, "/api"))
	te.do(reqFrom(addr, "/api"))
	rec, _ := te.do(reqFrom(addr, "/api"))
	c := parseChallenge(t, rec)
	rec, _ = te.do(verifyReq(addr, url.Values{bot.FieldExpires: {c.exp}, bot.FieldSalt: {c.salt}, bot.FieldNonce: {solve(t, c)}, bot.FieldURL: {"/api"}}))
	cookie := clearanceCookie(t, rec)
	var got []int
	for range 6 {
		r := reqFrom(addr, "/api")
		r.AddCookie(cookie)
		rec, _ := te.do(r)
		got = append(got, rec.Code)
	}
	// A cleared visitor gets one more limit's worth, then is rate limited.
	if want := []int{200, 200, 429, 429, 429, 429}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("cleared visitor statuses = %v, want %v", got, want)
	}
}
