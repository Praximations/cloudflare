package security

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func dec(phase, rule, action string, simulated bool) reqctx.Decision {
	return reqctx.Decision{Phase: phase, RuleID: rule, Action: action, Simulated: simulated, ConfigRev: testRev}
}

func TestActions(t *testing.T) {
	cacheParams := edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{EdgeTTL: edgeconfig.Duration(time.Minute)}}
	tests := []struct {
		name       string
		phases     []edgeconfig.Phase
		target     string
		status     int
		edgeError  string
		ruleHeader string
		decisions  []reqctx.Decision
		cacheRule  string // rule ID of the cache directive the origin saw ("" = none)
		warnings   int
	}{
		{
			name:   "no match",
			phases: []edgeconfig.Phase{phase("firewall", rule("b", `http.path == "/admin"`, "block"))},
			target: "/", status: 200,
		},
		{
			name:   "block with default status",
			phases: []edgeconfig.Phase{phase("firewall", rule("b", `http.path == "/admin"`, "block"))},
			target: "/admin", status: 403, edgeError: "blocked", ruleHeader: "b",
			decisions: []reqctx.Decision{dec("firewall", "b", "block", false)},
		},
		{
			name: "block with custom status",
			phases: []edgeconfig.Phase{phase("firewall",
				withParams(rule("b", `http.path == "/admin"`, "block"), edgeconfig.ActionParams{Status: 451}))},
			target: "/admin", status: 451, edgeError: "blocked", ruleHeader: "b",
			decisions: []reqctx.Decision{dec("firewall", "b", "block", false)},
		},
		{
			name: "block status outside 4xx falls back to 403",
			phases: []edgeconfig.Phase{phase("firewall",
				withParams(rule("b", `true`, "block"), edgeconfig.ActionParams{Status: 200}))},
			target: "/", status: 403, edgeError: "blocked", ruleHeader: "b",
			decisions: []reqctx.Decision{dec("firewall", "b", "block", false)},
			warnings:  1,
		},
		{
			name: "path normalisation applies to rules",
			phases: []edgeconfig.Phase{phase("firewall",
				rule("b", `http.path starts_with "/admin"`, "block"))},
			target: "/public/..%2fadmin/x", status: 403, edgeError: "blocked", ruleHeader: "b",
			decisions: []reqctx.Decision{dec("firewall", "b", "block", false)},
		},
		{
			name: "log continues",
			phases: []edgeconfig.Phase{phase("firewall",
				rule("l1", `true`, "log"), rule("l2", `http.method == "GET"`, "log"))},
			target: "/", status: 200,
			decisions: []reqctx.Decision{dec("firewall", "l1", "log", false), dec("firewall", "l2", "log", false)},
		},
		{
			name: "first terminating rule wins",
			phases: []edgeconfig.Phase{phase("firewall",
				rule("l", `true`, "log"), rule("b1", `true`, "block"), rule("b2", `true`, "block"))},
			target: "/", status: 403, edgeError: "blocked", ruleHeader: "b1",
			decisions: []reqctx.Decision{dec("firewall", "l", "log", false), dec("firewall", "b1", "block", false)},
		},
		{
			name: "allow skips the rest of the phase and later security phases, not cache",
			phases: []edgeconfig.Phase{
				phase("access", rule("a", `ip.src in {198.51.100.0/24}`, "allow"), rule("ab", `true`, "block")),
				phase("firewall", rule("fb", `true`, "block")),
				phase("ratelimit", withParams(rule("rl", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
					Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "block"}})),
				phase("cache", withParams(rule("c", `true`, "cache"), cacheParams)),
			},
			target: "/", status: 200,
			decisions: []reqctx.Decision{dec("access", "a", "allow", false), dec("cache", "c", "cache", false)},
			cacheRule: "c",
		},
		{
			name: "allow in firewall leaves earlier phases' effects",
			phases: []edgeconfig.Phase{
				phase("access", rule("al", `true`, "log")),
				phase("firewall", rule("a", `true`, "allow")),
				phase("firewall_managed", rule("ml", `true`, "log")),
			},
			target: "/", status: 200,
			decisions: []reqctx.Decision{dec("access", "al", "log", false), dec("firewall", "a", "allow", false)},
		},
		{
			name: "skip skips the listed later phases; the current phase continues",
			phases: []edgeconfig.Phase{
				phase("access",
					withParams(rule("s", `true`, "skip"), edgeconfig.ActionParams{Phases: []string{"firewall", "cache"}}),
					rule("al", `true`, "log")),
				phase("firewall", rule("fb", `true`, "block")),
				phase("ratelimit", rule("rlog", `true`, "log")),
				phase("cache", withParams(rule("c", `true`, "cache"), cacheParams)),
			},
			target: "/", status: 200,
			decisions: []reqctx.Decision{dec("access", "s", "skip", false), dec("access", "al", "log", false), dec("ratelimit", "rlog", "log", false)},
		},
		{
			name: "simulated rules record and continue",
			phases: []edgeconfig.Phase{
				phase("access", simulated(rule("sa", `true`, "allow"))),
				phase("firewall", simulated(rule("sb", `true`, "block")), simulated(rule("sc", `true`, "challenge")),
					simulated(withParams(rule("ss", `true`, "skip"), edgeconfig.ActionParams{Phases: []string{"cache"}}))),
				phase("cache", simulated(withParams(rule("sca", `true`, "cache"), cacheParams)), withParams(rule("c", `true`, "cache"), cacheParams)),
			},
			target: "/", status: 200,
			decisions: []reqctx.Decision{
				dec("access", "sa", "allow", true), dec("firewall", "sb", "block", true), dec("firewall", "sc", "challenge", true),
				dec("firewall", "ss", "skip", true), dec("cache", "sca", "cache", true), dec("cache", "c", "cache", false),
			},
			cacheRule: "c",
		},
		{
			name:   "challenge",
			phases: []edgeconfig.Phase{phase("firewall", rule("ch", `true`, "challenge"))},
			target: "/", status: 403, edgeError: "challenged", ruleHeader: "ch",
			decisions: []reqctx.Decision{dec("firewall", "ch", "challenge", false)},
		},
		{
			name: "first matching cache rule wins",
			phases: []edgeconfig.Phase{phase("cache",
				rule("cl", `true`, "log"),
				withParams(rule("c1", `http.path starts_with "/static"`, "cache"), cacheParams),
				withParams(rule("c2", `true`, "cache"), edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{Bypass: true}}))},
			target: "/static/a.css", status: 200,
			decisions: []reqctx.Decision{dec("cache", "cl", "log", false), dec("cache", "c1", "cache", false)},
			cacheRule: "c1",
		},
		{
			name:   "no cache rule matches",
			phases: []edgeconfig.Phase{phase("cache", withParams(rule("c1", `http.path starts_with "/static"`, "cache"), cacheParams))},
			target: "/", status: 200,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			te := newTestEnv(t, Options{}, config(pol(tc.phases...)))
			if w := te.view.Warnings(); len(w) != tc.warnings {
				t.Fatalf("warnings: %q", w)
			}
			rec, info := te.do(req("GET", tc.target, ""))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body %q", rec.Code, tc.status, rec.Body.String())
			}
			if got := rec.Header().Get("X-Edge-Error"); got != tc.edgeError || info.EdgeError != tc.edgeError {
				t.Errorf("X-Edge-Error = %q / Info.EdgeError = %q, want %q", got, info.EdgeError, tc.edgeError)
			}
			if got := rec.Header().Get(HeaderRuleID); got != tc.ruleHeader {
				t.Errorf("Edge-Rule-ID = %q, want %q", got, tc.ruleHeader)
			}
			if got := decisions(info); !slices.Equal(got, tc.decisions) {
				t.Errorf("decisions:\n got %+v\nwant %+v", got, tc.decisions)
			}
			if (tc.status == 200) != (te.origin.count() == 1) {
				t.Errorf("origin calls = %d", te.origin.count())
			}
			if tc.status == 200 {
				c := te.origin.lastCache()
				got := ""
				if c != nil {
					got = c.RuleID
				}
				if got != tc.cacheRule {
					t.Errorf("cache directive rule = %q, want %q", got, tc.cacheRule)
				}
			} else if rec.Header().Get("X-Edge-Request-ID") != "req-1" || rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("edge response headers = %v", rec.Header())
			}
		})
	}
}

func TestCacheDirective(t *testing.T) {
	p := pol(phase("cache", withParams(rule("c", `true`, "cache"), edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{
		Bypass: true, EdgeTTL: edgeconfig.Duration(time.Hour), BrowserTTL: edgeconfig.Duration(time.Minute), IgnoreQuery: true}})))
	te := newTestEnv(t, Options{}, config(p))
	te.do(req("GET", "/", ""))
	want := reqctx.CacheDirective{RuleID: "c", Bypass: true, EdgeTTL: time.Hour, BrowserTTL: time.Minute, IgnoreQuery: true}
	if c := te.origin.lastCache(); c == nil || *c != want {
		t.Errorf("directive = %+v, want %+v", c, want)
	}
	// The directive is a copy per request.
	te.origin.lastCache().EdgeTTL = 0
	te.do(req("GET", "/", ""))
	if c := te.origin.lastCache(); c.EdgeTTL != time.Hour {
		t.Error("directive shared between requests")
	}
}

func TestBlockResponse(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("blk", `true`, "block")))))
	rec, _ := te.do(req("GET", "/", ""))
	body := rec.Body.String()
	if !strings.Contains(body, "403 Forbidden") || !strings.Contains(body, "request id: req-1") || !strings.Contains(body, "rule: blk") {
		t.Errorf("body = %q", body)
	}
	if rec.Header().Get("Content-Type") != "text/plain; charset=utf-8" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers = %v", rec.Header())
	}
	rec, _ = te.do(req("HEAD", "/", ""))
	if rec.Code != 403 || rec.Body.Len() != 0 {
		t.Errorf("HEAD: %d with %d body bytes", rec.Code, rec.Body.Len())
	}
	st := te.rt.Stats()
	if st.Blocks != 2 || st.Evaluations != 2 || st.Matches != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestLists(t *testing.T) {
	cfg := config(pol(
		phase("access", rule("bad-ip", `ip.src in $blocked_ips`, "block")),
		phase("firewall", rule("bad-ua", `lower(http.user_agent) in $bad_agents`, "block")),
	))
	cfg.Lists = []edgeconfig.List{
		{Name: "bad_agents", Kind: "string", Items: []string{"evilbot", "scanner"}},
		{Name: "blocked_ips", Kind: "ip", Items: []string{"203.0.113.0/24", "2001:db8::/32"}},
	}
	te := newTestEnv(t, Options{}, cfg)
	tests := []struct {
		remote, ua string
		status     int
		rule       string
	}{
		{"198.51.100.7:1", "Mozilla/5.0", 200, ""},
		{"203.0.113.50:1", "Mozilla/5.0", 403, "bad-ip"},
		{"[2001:db8::1]:1", "Mozilla/5.0", 403, "bad-ip"},
		{"198.51.100.7:1", "EvilBot", 403, "bad-ua"},
	}
	for _, tc := range tests {
		r := req("GET", "/", "")
		r.RemoteAddr = tc.remote
		r.Header.Set("User-Agent", tc.ua)
		rec, _ := te.do(r)
		if rec.Code != tc.status || rec.Header().Get(HeaderRuleID) != tc.rule {
			t.Errorf("%s %s: %d %q, want %d %q", tc.remote, tc.ua, rec.Code, rec.Header().Get(HeaderRuleID), tc.status, tc.rule)
		}
	}
}

func TestListProblemsBreakPhases(t *testing.T) {
	tests := []struct {
		name  string
		lists []edgeconfig.List
	}{
		{"missing list", nil},
		{"invalid list", []edgeconfig.List{{Name: "ips", Kind: "ip", Items: []string{"not-an-ip"}}}},
		{"duplicate list", []edgeconfig.List{{Name: "ips", Kind: "ip", Items: []string{"192.0.2.1"}}, {Name: "ips", Kind: "ip", Items: []string{"192.0.2.2"}}}},
		{"wrong kind", []edgeconfig.List{{Name: "ips", Kind: "string", Items: []string{"192.0.2.1"}}}},
		{"unknown kind", []edgeconfig.List{{Name: "ips", Kind: "asn", Items: []string{"1"}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := pol(phase("firewall", rule("r", `ip.src in $ips`, "block")))
			p.FailMode = "closed"
			cfg := config(p)
			cfg.Lists = tc.lists
			te := newTestEnv(t, Options{}, cfg)
			if len(te.view.Warnings()) == 0 {
				t.Error("no warning")
			}
			rec, _ := te.do(req("GET", "/", ""))
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("X-Edge-Error") != "policy_unavailable" {
				t.Errorf("status %d %q, want 503 policy_unavailable", rec.Code, rec.Header().Get("X-Edge-Error"))
			}
		})
	}
}

func TestDecisionsCarryConfigRev(t *testing.T) {
	cfg := config(pol(phase("firewall", rule("l", `true`, "log"), rule("b", `true`, "block"))))
	cfg.Rev = 42
	te := newTestEnv(t, Options{}, cfg)
	_, info := te.do(req("GET", "/", ""))
	for _, d := range decisions(info) {
		if d.ConfigRev != 42 {
			t.Errorf("decision %+v lacks the config revision", d)
		}
	}
	if len(decisions(info)) != 2 {
		t.Errorf("decisions = %+v", decisions(info))
	}
}

func TestTrace(t *testing.T) {
	p := pol(
		phase("access", withParams(rule("s", `true`, "skip"), edgeconfig.ActionParams{Phases: []string{"firewall"}})),
		phase("firewall", rule("b", `true`, "block")),
		phase("ratelimit", rule("l", `true`, "log")),
	)
	te := newTestEnv(t, Options{}, config(p))
	r := req("GET", "/", "")
	info := testInfo(r)
	info.EnableTrace()
	te.handler().ServeHTTP(httptestRecorder(), r.WithContext(reqctx.With(r.Context(), info)))
	var lines []string
	for _, e := range info.TraceEntries() {
		lines = append(lines, e.Stage+": "+e.Detail)
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"access: rule s matched: skip", "phase firewall skipped", "ratelimit: rule l matched: log"} {
		if !strings.Contains(joined, want) {
			t.Errorf("trace lacks %q:\n%s", want, joined)
		}
	}
	// Without tracing nothing is recorded.
	_, info = te.do(req("GET", "/", ""))
	if len(info.TraceEntries()) != 0 {
		t.Error("trace recorded without tracing")
	}
}

func TestZonesWithoutRules(t *testing.T) {
	cfg := config(pol(phase("firewall", rule("b", `true`, "block"))))
	cfg.Zones = append(cfg.Zones, edgeconfig.Zone{ID: "z2", Name: "other.example"})
	te := newTestEnv(t, Options{}, cfg)
	r := req("GET", "/", "")
	info := testInfo(r)
	info.ZoneID = "z2"
	rec := httptestRecorder()
	te.handler().ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	if rec.Code != 200 {
		t.Errorf("zone without policy: %d", rec.Code)
	}
	// No reqctx.Info at all (unknown zone).
	rec = httptestRecorder()
	te.handler().ServeHTTP(rec, req("GET", "/", ""))
	if rec.Code != 200 {
		t.Errorf("request without Info: %d", rec.Code)
	}
}
