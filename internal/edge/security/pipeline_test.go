package security

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- execute -------------------------------------------------------------------

func managedConfig(p *edgeconfig.Policy) *edgeconfig.Config {
	cfg := config(p)
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{{
		ID: "owasp", Version: "2026.1",
		Rules: []edgeconfig.ManagedRule{
			{ID: "1", Expression: `http.path contains "/etc/passwd"`, Action: "block", Paranoia: 1},
			{ID: "2", Expression: `http.query contains "union"`, Action: "block", Paranoia: 2},
			{ID: "3", Expression: `http.path contains "/admin"`, Action: "log"},
			{ID: "4", Expression: `http.query contains "select"`, Action: "block", Paranoia: 3},
		},
	}}
	return cfg
}

func TestExecute(t *testing.T) {
	exec := func(e edgeconfig.Execute) edgeconfig.Rule {
		return withParams(rule("x", `http.host == "example.com"`, "execute"), edgeconfig.ActionParams{Execute: &e})
	}
	tests := []struct {
		name      string
		rule      edgeconfig.Rule
		target    string
		status    int
		ruleID    string
		decisions []reqctx.Decision
		simulated uint64
	}{
		{
			name: "managed block", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"}),
			target: "/etc/passwd", status: 403, ruleID: "owasp:1",
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false), dec("firewall_managed", "owasp:1", "block", false)},
		},
		{
			name: "paranoia 2 rule not run at the default paranoia", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"}),
			target: "/?q=union", status: 200,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false)},
		},
		{
			name: "paranoia 2", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Paranoia: 2}),
			target: "/?q=union+select", status: 403, ruleID: "owasp:2",
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false), dec("firewall_managed", "owasp:2", "block", false)},
		},
		{
			name: "paranoia 3 runs lower levels too", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Paranoia: 3}),
			target: "/etc/passwd", status: 403, ruleID: "owasp:1",
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false), dec("firewall_managed", "owasp:1", "block", false)},
		},
		{
			name: "disabled by bare ID", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Disabled: []string{"1"}}),
			target: "/etc/passwd", status: 200,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false)},
		},
		{
			name: "disabled by qualified ID", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Disabled: []string{"owasp:1"}}),
			target: "/etc/passwd", status: 200,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false)},
		},
		{
			name: "log mode", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "log", Paranoia: 2}),
			target: "/etc/passwd?q=union", status: 200,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false),
				dec("firewall_managed", "owasp:1", "log", false), dec("firewall_managed", "owasp:2", "log", false)},
		},
		{
			name: "managed log rule then block", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"}),
			target: "/admin/etc/passwd", status: 403, ruleID: "owasp:1",
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false),
				dec("firewall_managed", "owasp:1", "block", false)},
		},
		{
			name: "managed log rule", rule: exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"}),
			target: "/admin", status: 200,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", false), dec("firewall_managed", "owasp:3", "log", false)},
		},
		{
			name: "simulated execute", rule: simulated(exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"})),
			target: "/etc/passwd", status: 200, simulated: 1,
			decisions: []reqctx.Decision{dec("firewall_managed", "x", "execute", true), dec("firewall_managed", "owasp:1", "block", true)},
		},
		{
			name: "execute rule not matching", rule: func() edgeconfig.Rule {
				r := exec(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"})
				r.Expression = `http.host == "other.example"`
				return r
			}(),
			target: "/etc/passwd", status: 200,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			te := newTestEnv(t, Options{}, managedConfig(pol(phase("firewall_managed", tc.rule))))
			if w := te.view.Warnings(); len(w) != 0 {
				t.Fatalf("warnings: %q", w)
			}
			rec, info := te.do(req("GET", tc.target, ""))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := rec.Header().Get(HeaderRuleID); got != tc.ruleID {
				t.Errorf("Edge-Rule-ID = %q, want %q", got, tc.ruleID)
			}
			if got := decisions(info); !slices.Equal(got, tc.decisions) {
				t.Errorf("decisions = %+v\nwant %+v", got, tc.decisions)
			}
			if got := te.rt.Stats().Simulated; got != tc.simulated {
				t.Errorf("Simulated = %d, want %d", got, tc.simulated)
			}
		})
	}
}

func TestExecuteWarnings(t *testing.T) {
	ex := func(e edgeconfig.Execute) edgeconfig.Rule {
		return withParams(rule("x", `true`, "execute"), edgeconfig.ActionParams{Execute: &e})
	}
	tests := []struct {
		name   string
		rule   edgeconfig.Rule
		warn   string
		broken bool
	}{
		{name: "unknown disabled rule", rule: ex(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Disabled: []string{"99"}}), warn: `disabled managed rule "99" is not in ruleset owasp`},
		{name: "bad mode", rule: ex(edgeconfig.Execute{Ruleset: "owasp", Mode: "simulate"}), warn: `unknown execute mode "simulate"`, broken: true},
		{name: "negative paranoia", rule: ex(edgeconfig.Execute{Ruleset: "owasp", Mode: "block", Paranoia: -1}), warn: "negative paranoia", broken: true},
		{name: "no parameters", rule: rule("x", `true`, "execute"), warn: "without execute parameters", broken: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := pol(phase("firewall_managed", tc.rule))
			p.FailMode = "closed"
			te := newTestEnv(t, Options{}, managedConfig(p))
			if all := strings.Join(te.view.Warnings(), "\n"); !strings.Contains(all, tc.warn) {
				t.Errorf("warnings %q lack %q", all, tc.warn)
			}
			rec, _ := te.do(req("GET", "/", ""))
			if (rec.Code == 503) != tc.broken {
				t.Errorf("status %d, broken %v", rec.Code, tc.broken)
			}
		})
	}
	// A managed ruleset that fails to compile breaks the phases executing it.
	cfg := managedConfig(pol(phase("firewall_managed", ex(edgeconfig.Execute{Ruleset: "owasp", Mode: "block"}))))
	cfg.Zones[0].Policy.FailMode = "closed"
	cfg.ManagedRulesets[0].Rules = append(cfg.ManagedRulesets[0].Rules, edgeconfig.ManagedRule{ID: "5", Expression: `http.path ~~ 1`, Action: "block"})
	te := newTestEnv(t, Options{}, cfg)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 503 {
		t.Errorf("status %d with a broken managed ruleset", rec.Code)
	}
}

// ---- rate limiting ------------------------------------------------------------

func rlRule(id string, rl edgeconfig.RateLimit) edgeconfig.Rule {
	return withParams(rule(id, `http.path contains "/api"`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &rl})
}

func reqFrom(addr, target string, hdr ...string) *http.Request {
	r := req("GET", target, "")
	r.RemoteAddr = addr
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	return r
}

func TestRateLimitPipeline(t *testing.T) {
	base := edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(10 * time.Second), Requests: 3, Mitigation: "block"}
	cfg := config(pol(phase("ratelimit", rlRule("rl", base))))
	te := newTestEnv(t, Options{}, cfg)
	const a = "198.51.100.7:1"
	expect := func(r *http.Request, status int) *httptest.ResponseRecorder {
		t.Helper()
		rec, _ := te.do(r)
		if rec.Code != status {
			t.Fatalf("%s %s from %s: status %d, want %d", r.Method, r.URL, r.RemoteAddr, rec.Code, status)
		}
		return rec
	}
	for range 3 {
		expect(reqFrom(a, "/api"), 200)
	}
	expect(reqFrom(a, "/static"), 200) // rule does not match: not counted
	rec, info := te.do(reqFrom(a, "/api"))
	if rec.Code != 429 || rec.Header().Get("X-Edge-Error") != "rate_limited" || rec.Header().Get(HeaderRuleID) != "rl" {
		t.Fatalf("over the limit: %d %v", rec.Code, rec.Header())
	}
	if d := decisions(info); !slices.Equal(d, []reqctx.Decision{dec("ratelimit", "rl", "rate_limit", false)}) {
		t.Errorf("decisions = %+v", d)
	}
	if info.EdgeError != reqctx.ErrRateLimited {
		t.Errorf("EdgeError = %q", info.EdgeError)
	}
	retry, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	// 3 requests in the previous window weigh 3*(1-e/10); one more fits once
	// that is <= 2, i.e. 3.34s into the next window: 13.34s -> 14s.
	if err != nil || retry != 14 {
		t.Errorf("Retry-After = %q, want 14", rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "retry after: 14s") {
		t.Errorf("body = %q", rec.Body.String())
	}
	expect(reqFrom("198.51.100.8:1", "/api"), 200) // other address
	te.clock.Advance(13 * time.Second)
	expect(reqFrom(a, "/api"), 429)
	te.clock.Advance(time.Second)
	expect(reqFrom(a, "/api"), 200)
	expect(reqFrom(a, "/api"), 429)
	// Two windows later the history is gone.
	te.clock.Advance(20 * time.Second)
	for range 3 {
		expect(reqFrom(a, "/api"), 200)
	}
	expect(reqFrom(a, "/api"), 429)

	// Rebuilding the same rule keeps its counters ...
	te.build(cfg)
	expect(reqFrom(a, "/api"), 429)
	// ... changing a counting parameter starts afresh.
	more := base
	more.Requests = 4
	te.build(config(pol(phase("ratelimit", rlRule("rl", more)))))
	expect(reqFrom(a, "/api"), 200)

	st := te.rt.Stats()
	if st.RateLimited != 5 || st.Blocks != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRateLimitTimeout(t *testing.T) {
	rl := edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(10 * time.Second), Requests: 1,
		Mitigation: "block", Timeout: edgeconfig.Duration(time.Minute)}
	te := newTestEnv(t, Options{}, config(pol(phase("ratelimit", rlRule("rl", rl)))))
	r := func() *httptest.ResponseRecorder { rec, _ := te.do(reqFrom("198.51.100.7:1", "/api")); return rec }
	if rec := r(); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := r(); rec.Code != 429 || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("%d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	te.clock.Advance(30 * time.Second) // the window would allow, the timeout does not
	if rec := r(); rec.Code != 429 || rec.Header().Get("Retry-After") != "30" {
		t.Fatalf("%d Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	te.clock.Advance(30 * time.Second)
	if rec := r(); rec.Code != 200 {
		t.Fatalf("after the timeout: %d", rec.Code)
	}
}

func TestRateLimitCharacteristics(t *testing.T) {
	one := func(chars ...string) *edgeconfig.Config {
		return config(pol(phase("ratelimit", rlRule("rl", edgeconfig.RateLimit{Characteristics: chars,
			Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "block"}))))
	}
	tests := []struct {
		name  string
		chars []string
		reqs  []*http.Request
		want  []int
	}{
		{
			name:  "header",
			chars: []string{`http.request.headers["x-api-key"]`},
			reqs: []*http.Request{
				reqFrom("198.51.100.7:1", "/api", "X-Api-Key", "a"),
				reqFrom("198.51.100.8:1", "/api", "X-Api-Key", "a"),
				reqFrom("198.51.100.7:1", "/api", "X-Api-Key", "b"),
				reqFrom("198.51.100.7:1", "/api"), // missing reads as "": one shared key
				reqFrom("198.51.100.8:1", "/api"),
				reqFrom("198.51.100.8:1", "/api", "X-Api-Key", ""), // same as missing
			},
			want: []int{200, 429, 200, 200, 429, 429},
		},
		{
			name:  "IPv6 counts per /64",
			chars: []string{"ip.src"},
			reqs: []*http.Request{
				reqFrom("[2001:db8:1:2::1]:1", "/api"),
				reqFrom("[2001:db8:1:2:ffff::9]:1", "/api"),
				reqFrom("[2001:db8:1:3::1]:1", "/api"),
				reqFrom("198.51.100.7:1", "/api"),
				reqFrom("198.51.100.8:1", "/api"),
			},
			want: []int{200, 429, 200, 200, 200},
		},
		{
			name:  "IP and path",
			chars: []string{"ip.src", "http.path"},
			reqs: []*http.Request{
				reqFrom("198.51.100.7:1", "/api/a"),
				reqFrom("198.51.100.7:1", "/api/b"),
				reqFrom("198.51.100.7:1", "/api/a"),
				reqFrom("198.51.100.7:1", "/api/./a"), // normalised path
			},
			want: []int{200, 200, 429, 429},
		},
		{
			name:  "no characteristics: one counter for the rule",
			chars: nil,
			reqs:  []*http.Request{reqFrom("198.51.100.7:1", "/api"), reqFrom("203.0.113.1:1", "/api")},
			want:  []int{200, 429},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			te := newTestEnv(t, Options{}, one(tc.chars...))
			for i, r := range tc.reqs {
				if rec, _ := te.do(r); rec.Code != tc.want[i] {
					t.Errorf("request %d: %d, want %d", i, rec.Code, tc.want[i])
				}
			}
		})
	}
}

func TestRateLimitSimulated(t *testing.T) {
	rl := rlRule("rl", edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "block"})
	te := newTestEnv(t, Options{}, config(pol(phase("ratelimit", simulated(rl)))))
	te.do(req("GET", "/api", ""))
	rec, info := te.do(req("GET", "/api", ""))
	if rec.Code != 200 {
		t.Fatalf("simulated rate limit answered %d", rec.Code)
	}
	if d := decisions(info); !slices.Equal(d, []reqctx.Decision{dec("ratelimit", "rl", "rate_limit", true)}) {
		t.Errorf("decisions = %+v", d)
	}
	if st := te.rt.Stats(); st.Simulated != 1 || st.RateLimited != 0 {
		t.Errorf("stats = %+v", st)
	}
}

func TestRateLimitTablesStayBounded(t *testing.T) {
	// Tiny bounds: the table churns its own keys (each address sends one
	// request, within the limit) and never grows past the total bound.
	o := Options{}
	o.RateLimit.MaxKeys = 1
	o.RateLimit.MaxTotalKeys = 1
	rl := rlRule("rl", edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "block"})
	te := newTestEnv(t, o, config(pol(phase("ratelimit", rl))))
	for i := range 50 {
		if rec, _ := te.do(reqFrom(fmt.Sprintf("198.51.100.%d:1", i), "/api")); rec.Code != 200 {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if te.rt.RateLimitStats().Keys > 1 {
		t.Errorf("rate limit stats = %+v", te.rt.RateLimitStats())
	}
}

// ---- challenges ---------------------------------------------------------------

type challengePage struct {
	exp, salt, value, url string
	difficulty            int
}

func parseChallenge(t *testing.T, rec *httptest.ResponseRecorder) challengePage {
	t.Helper()
	body := rec.Body.String()
	m1, m2, m3, m4 := reExp.FindStringSubmatch(body), reSalt.FindStringSubmatch(body), reValue.FindStringSubmatch(body), reURL.FindStringSubmatch(body)
	if m1 == nil || m2 == nil || m3 == nil || m4 == nil {
		t.Fatalf("not a challenge page: %d %q", rec.Code, body)
	}
	d, _ := strconv.Atoi(m3[2])
	return challengePage{exp: m1[1], salt: m2[1], value: m3[1], url: html.UnescapeString(m4[1]), difficulty: d}
}

func solve(t *testing.T, c challengePage) string {
	t.Helper()
	n, ok := bot.Solve(c.value, c.difficulty, 1<<24)
	if !ok {
		t.Fatal("challenge not solved")
	}
	return n
}

func verifyReq(addr string, form url.Values) *http.Request {
	r := req("POST", bot.VerifyPath, form.Encode())
	r.RemoteAddr = addr
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func formOf(c challengePage, nonce string) url.Values {
	return url.Values{bot.FieldExpires: {c.exp}, bot.FieldSalt: {c.salt}, bot.FieldNonce: {nonce}, bot.FieldURL: {c.url}}
}

func clearanceCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == bot.CookieName {
			return c
		}
	}
	t.Fatalf("no clearance cookie in %v", rec.Header())
	return nil
}

func TestChallengeRoundTrip(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("ch", `http.path contains "/page"`, "challenge")))))
	const addr = "198.51.100.7:1"

	rec, info := te.do(reqFrom(addr, "/page?a=1&b=<2>"))
	if rec.Code != 403 || info.EdgeError != reqctx.ErrChallenged || rec.Header().Get("X-Edge-Error") != "challenged" || rec.Header().Get(HeaderRuleID) != "ch" {
		t.Fatalf("challenge response: %d %v", rec.Code, rec.Header())
	}
	h := rec.Header()
	if !strings.HasPrefix(h.Get("Content-Type"), "text/html") || !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'nonce-") ||
		h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("challenge headers: %v", h)
	}
	nonce := strings.TrimSuffix(strings.SplitN(strings.SplitN(h.Get("Content-Security-Policy"), "'nonce-", 2)[1], "'", 2)[0], "")
	if !strings.Contains(rec.Body.String(), `nonce="`+nonce+`"`) {
		t.Error("script nonce does not match the CSP")
	}
	c := parseChallenge(t, rec)
	if c.difficulty != 8 || c.url != "/page?a=1&b=<2>" {
		t.Errorf("challenge = %+v", c)
	}
	if te.origin.count() != 0 {
		t.Fatal("origin reached")
	}

	rec, _ = te.do(verifyReq(addr, formOf(c, solve(t, c))))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != c.url {
		t.Fatalf("verify: %d %v", rec.Code, rec.Header())
	}
	cookie := clearanceCookie(t, rec)
	if !cookie.HttpOnly || cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 1800 || cookie.Path != "/" {
		t.Errorf("cookie = %+v", cookie)
	}
	if te.rt.Stats().ChallengesSolved != 1 || te.origin.count() != 0 {
		t.Errorf("stats %+v, origin calls %d", te.rt.Stats(), te.origin.count())
	}

	withCookie := func(addr string) *http.Request {
		r := reqFrom(addr, "/page")
		r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
		return r
	}
	rec, info = te.do(withCookie(addr))
	if rec.Code != 200 || len(decisions(info)) != 0 {
		t.Fatalf("cleared visitor: %d %+v", rec.Code, decisions(info))
	}
	if rec, _ = te.do(withCookie("198.51.100.200:1")); rec.Code != 200 {
		t.Errorf("same /24: %d", rec.Code)
	}
	if rec, _ = te.do(withCookie("203.0.113.7:1")); rec.Code != 403 {
		t.Errorf("other /24: %d", rec.Code)
	}
	te.clock.Advance(29 * time.Minute)
	if rec, _ = te.do(withCookie(addr)); rec.Code != 200 {
		t.Errorf("after 29 min: %d", rec.Code)
	}
	te.clock.Advance(2 * time.Minute)
	if rec, _ = te.do(withCookie(addr)); rec.Code != 403 {
		t.Errorf("after 31 min: %d", rec.Code)
	}
	// A clearance issued for another zone is not accepted.
	other := bot.NewChallenger("z2", []byte("0123456789abcdef0123456789abcdef"), 8)
	r := reqFrom(addr, "/page")
	r.AddCookie(other.ClearanceCookie(netipAddr(addr), te.clock.Now(), false))
	if rec, _ = te.do(r); rec.Code != 403 {
		t.Errorf("other zone's clearance: %d", rec.Code)
	}
}

func TestChallengeCookieSecureOverTLS(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("ch", `true`, "challenge")))))
	r := reqFrom("198.51.100.7:1", "/")
	r.TLS = &tls.ConnectionState{}
	rec, _ := te.do(r)
	c := parseChallenge(t, rec)
	v := verifyReq("198.51.100.7:1", formOf(c, solve(t, c)))
	v.TLS = &tls.ConnectionState{}
	rec, _ = te.do(v)
	if rec.Code != http.StatusSeeOther || !clearanceCookie(t, rec).Secure {
		t.Errorf("verify over TLS: %d %v", rec.Code, rec.Header())
	}
}

func TestChallengeVerifyFailures(t *testing.T) {
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("ch", `true`, "challenge")))))
	const addr = "198.51.100.7:1"
	rec, _ := te.do(reqFrom(addr, "/"))
	c := parseChallenge(t, rec)
	good := solve(t, c)
	bad := ""
	for i := 0; ; i++ {
		n := fmt.Sprint("bad", i)
		if bot.LeadingZeroBits(bot.PowHash(c.value, n)) < c.difficulty {
			bad = n
			break
		}
	}
	with := func(f func(url.Values)) url.Values {
		v := formOf(c, good)
		f(v)
		return v
	}
	tests := []struct {
		name     string
		r        *http.Request
		status   int
		location string
	}{
		{name: "GET", r: reqFrom(addr, bot.VerifyPath), status: 405},
		{name: "wrong content type", r: func() *http.Request {
			r := verifyReq(addr, formOf(c, good))
			r.Header.Set("Content-Type", "text/plain")
			return r
		}(), status: 415},
		{name: "body too large", r: verifyReq(addr, with(func(v url.Values) { v.Set("pad", strings.Repeat("x", 5000)) })), status: 400},
		{name: "malformed escape", r: func() *http.Request {
			r := req("POST", bot.VerifyPath, "exp=%zz")
			r.RemoteAddr = addr
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}(), status: 400},
		{name: "insufficient work", r: verifyReq(addr, formOf(c, bad)), status: 403},
		{name: "missing nonce", r: verifyReq(addr, with(func(v url.Values) { v.Del(bot.FieldNonce) })), status: 403},
		{name: "tampered salt", r: verifyReq(addr, with(func(v url.Values) { v.Set(bot.FieldSalt, strings.Repeat("0", 32)) })), status: 403},
		{name: "tampered expiry", r: verifyReq(addr, with(func(v url.Values) { v.Set(bot.FieldExpires, "99999999999") })), status: 403},
		{name: "other prefix", r: verifyReq("203.0.113.7:1", formOf(c, good)), status: 403},
		{name: "same prefix", r: verifyReq("198.51.100.99:1", formOf(c, good)), status: 303, location: "/"},
		{name: "open redirect", r: verifyReq(addr, with(func(v url.Values) { v.Set(bot.FieldURL, "//evil.example/x") })), status: 303, location: "/"},
		{name: "absolute URL", r: verifyReq(addr, with(func(v url.Values) { v.Set(bot.FieldURL, "https://evil.example/") })), status: 303, location: "/"},
		{name: "backslash", r: verifyReq(addr, with(func(v url.Values) { v.Set(bot.FieldURL, `/\evil.example`) })), status: 303, location: "/"},
		{name: "first value wins", r: func() *http.Request {
			r := req("POST", bot.VerifyPath, formOf(c, good).Encode()+"&n="+bad)
			r.RemoteAddr = addr
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			return r
		}(), status: 303, location: "/"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, _ := te.do(tc.r)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != tc.location {
				t.Errorf("Location = %q, want %q", got, tc.location)
			}
			if tc.status == 405 && rec.Header().Get("Allow") != "POST" {
				t.Errorf("Allow = %q", rec.Header().Get("Allow"))
			}
			if tc.status != 303 && len(rec.Result().Cookies()) != 0 {
				t.Error("cookie set on failure")
			}
		})
	}
	if te.origin.count() != 0 {
		t.Error("verify requests reached the origin")
	}
	// The challenge expires after five minutes.
	te.clock.Advance(bot.ChallengeTTL + time.Second)
	if rec, _ := te.do(verifyReq(addr, formOf(c, good))); rec.Code != 403 {
		t.Errorf("expired challenge: %d", rec.Code)
	}
}

func TestChallengeEndpointScope(t *testing.T) {
	// Zones without a policy do not own the verify path: it goes to the origin.
	cfg := config(nil)
	cfg.Zones[0].Access = &edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "a", SecretSHA256: strings.Repeat("0", 64)}}}
	te := newTestEnv(t, Options{}, cfg)
	if rec, _ := te.do(verifyReq("198.51.100.7:1", url.Values{})); rec.Code != 200 || te.origin.count() != 1 {
		t.Errorf("verify path on a zone without rules: %d", rec.Code)
	}
	// Unknown zones pass untouched.
	r := req("GET", "/", "")
	info := testInfo(r)
	info.ZoneID = "unknown"
	rec := httptestRecorder()
	te.handler().ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	if rec.Code != 200 {
		t.Errorf("unknown zone: %d", rec.Code)
	}
	// HandleChallenge ignores other paths.
	if te.view.HandleChallenge(httptestRecorder(), req("POST", "/", "")) {
		t.Error("HandleChallenge handled another path")
	}
}

func TestRateLimitChallengeMitigation(t *testing.T) {
	rl := rlRule("rl", edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "challenge"})
	te := newTestEnv(t, Options{}, config(pol(phase("ratelimit", rl))))
	const addr = "198.51.100.7:1"
	te.do(reqFrom(addr, "/api"))
	rec, info := te.do(reqFrom(addr, "/api"))
	if rec.Code != 403 || rec.Header().Get(HeaderRuleID) != "rl" || info.EdgeError != reqctx.ErrChallenged {
		t.Fatalf("over the limit: %d %v", rec.Code, rec.Header())
	}
	c := parseChallenge(t, rec)
	rec, _ = te.do(verifyReq(addr, formOf(c, solve(t, c))))
	cookie := clearanceCookie(t, rec)
	r := reqFrom(addr, "/api")
	r.AddCookie(cookie)
	if rec, _ = te.do(r); rec.Code != 200 {
		t.Errorf("cleared visitor over the limit: %d", rec.Code)
	}
	if st := te.rt.Stats(); st.Challenges != 1 || st.RateLimited != 1 {
		t.Errorf("stats = %+v", st)
	}
}

func TestBotSignals(t *testing.T) {
	p := pol(
		phase("firewall", rule("bots", `bot.score < 30 and not bot.verified`, "block")),
		phase("ratelimit", rule("cleared", `bot.cleared`, "log")),
	)
	p.Bot = &edgeconfig.BotConfig{Version: "b1", BadUserAgents: []string{"evilbot"}}
	te := newTestEnv(t, Options{}, config(p))
	tests := []struct {
		ua     string
		status int
	}{
		{"Mozilla/5.0 (X11) Firefox/140.0", 200}, // 90-25-15 = 50
		{"EvilBot/1.0", 403},
		{"", 403},
		{"curl/8.0", 200}, // not a browser: 30
	}
	for _, tc := range tests {
		r := req("GET", "/", "")
		r.Header.Set("User-Agent", tc.ua)
		r.Header.Set("Accept", "*/*")
		if rec, _ := te.do(r); rec.Code != tc.status {
			t.Errorf("UA %q: %d, want %d", tc.ua, rec.Code, tc.status)
		}
	}
	// Without a bot config bot.score is unknown: the rule never matches.
	p.Bot = nil
	te.build(config(p))
	r := req("GET", "/", "")
	r.Header.Set("User-Agent", "EvilBot/1.0")
	if rec, _ := te.do(r); rec.Code != 200 {
		t.Errorf("no bot config: %d", rec.Code)
	}
}

// ---- access -------------------------------------------------------------------

var testEdKey = ed25519.NewKeyFromSeed(bytes32(0x42))

func bytes32(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

func edJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	hdr, _ := json.Marshal(map[string]any{"alg": "EdDSA", "typ": "JWT", "kid": "k1"})
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64(hdr) + "." + b64(body)
	return input + "." + b64(ed25519.Sign(testEdKey, []byte(input)))
}

func accessConfig(p *edgeconfig.Policy) *edgeconfig.Config {
	pub := testEdKey.Public().(ed25519.PublicKey)
	jwks := fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":%q}]}`, base64.RawURLEncoding.EncodeToString(pub))
	sum := sha256.Sum256([]byte("s3cret"))
	cfg := config(p)
	cfg.Zones[0].Access = &edgeconfig.Access{
		JWT:           []edgeconfig.JWTValidator{{Name: "idp", Issuer: "https://idp.example", Audiences: []string{"app"}, JWKS: jwks}},
		ServiceTokens: []edgeconfig.ServiceToken{{ID: "svc1", Name: "ci", SecretSHA256: hex.EncodeToString(sum[:])}},
	}
	return cfg
}

func TestAccessPipeline(t *testing.T) {
	p := pol(
		phase("access", withParams(rule("deny", `not auth.valid`, "block"), edgeconfig.ActionParams{Status: 401})),
		phase("firewall",
			rule("admin", `http.path contains "/admin" and auth.claims["role"] != "admin"`, "block"),
			rule("svc", `http.path contains "/admin" and auth.method != "jwt"`, "block"),
			rule("who", `auth.subject == "alice"`, "log"),
		),
	)
	te := newTestEnv(t, Options{}, accessConfig(p))
	exp := t0.Add(time.Hour).Unix()
	token := func(claims map[string]any) string {
		base := map[string]any{"iss": "https://idp.example", "aud": "app", "exp": exp, "sub": "alice"}
		for k, v := range claims {
			base[k] = v
		}
		return edJWT(t, base)
	}
	bearer := func(target, tok string) *http.Request {
		r := req("GET", target, "")
		r.Header.Set("Authorization", "Bearer "+tok)
		return r
	}
	svc := func(target, secret string) *http.Request {
		r := req("GET", target, "")
		r.Header.Set("Platform-Access-Client-Id", "svc1")
		r.Header.Set("Platform-Access-Client-Secret", secret)
		return r
	}
	tests := []struct {
		name      string
		r         *http.Request
		status    int
		ruleID    string
		decisions []reqctx.Decision
	}{
		{name: "no credentials", r: req("GET", "/", ""), status: 401, ruleID: "deny"},
		{name: "valid JWT", r: bearer("/", token(nil)), status: 200,
			decisions: []reqctx.Decision{dec("firewall", "who", "log", false)}},
		{name: "JWT with the admin role", r: bearer("/admin", token(map[string]any{"role": "admin"})), status: 200},
		{name: "JWT without the admin role", r: bearer("/admin", token(map[string]any{"role": "user"})), status: 403, ruleID: "admin"},
		{name: "JWT without a role claim", r: bearer("/admin", token(nil)), status: 403, ruleID: "admin"},
		{name: "expired JWT", r: bearer("/", token(map[string]any{"exp": t0.Add(-2 * time.Minute).Unix()})), status: 401, ruleID: "deny"},
		{name: "JWT within the leeway", r: bearer("/", token(map[string]any{"exp": t0.Add(-30 * time.Second).Unix()})), status: 200},
		{name: "wrong audience", r: bearer("/", token(map[string]any{"aud": "other"})), status: 401, ruleID: "deny"},
		{name: "wrong issuer", r: bearer("/", token(map[string]any{"iss": "https://evil.example"})), status: 401, ruleID: "deny"},
		{name: "service token", r: svc("/", "s3cret"), status: 200},
		// A service token has no claims: auth.claims["role"] is "" (not
		// unknown), so the claim rule denies it before the method rule.
		{name: "service token on admin", r: svc("/admin", "s3cret"), status: 403, ruleID: "admin"},
		{name: "wrong service secret", r: svc("/", "guess"), status: 401, ruleID: "deny"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, info := te.do(tc.r)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			if got := rec.Header().Get(HeaderRuleID); got != tc.ruleID {
				t.Errorf("Edge-Rule-ID = %q, want %q", got, tc.ruleID)
			}
			if tc.decisions != nil && !slices.Equal(decisions(info), tc.decisions) {
				t.Errorf("decisions = %+v", decisions(info))
			}
		})
	}
	// The access result is computed once per request (memoised signal).
	r := bearer("/", token(nil))
	info := testInfo(r)
	te.handler().ServeHTTP(httptestRecorder(), r.WithContext(reqctx.With(r.Context(), info)))
	n := 0
	info.Signal(SignalAuth, func() any { n++; return nil })
	if n != 0 {
		t.Error("auth signal not memoised")
	}
}

func TestAccessWithoutVerifier(t *testing.T) {
	// No Access section: no credential can verify, so auth.valid is false
	// (not unknown) and `not auth.valid` blocks (fail closed, D6); the
	// zone is warned about.
	te := newTestEnv(t, Options{}, config(pol(
		phase("access", rule("allow", `auth.valid`, "allow"), rule("deny", `not auth.valid`, "block")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 403 || rec.Header().Get(HeaderRuleID) != "deny" {
		t.Errorf("status %d, rule %q", rec.Code, rec.Header().Get(HeaderRuleID))
	}
	if !strings.Contains(strings.Join(te.view.Warnings(), "\n"), "no access configuration") {
		t.Errorf("warnings = %q", te.view.Warnings())
	}
}

func TestBrokenVerifier(t *testing.T) {
	broken := func(p *edgeconfig.Policy) *edgeconfig.Config {
		cfg := accessConfig(p)
		cfg.Zones[0].Access.JWT[0].JWKS = `{"keys":[`
		return cfg
	}
	// Rules reading auth.* fail closed, whatever the fail mode.
	for _, ph := range []string{"access", "firewall"} {
		te := newTestEnv(t, Options{}, broken(pol(phase(ph, rule("deny", `not auth.valid`, "block")))))
		if !strings.Contains(strings.Join(te.view.Warnings(), "\n"), "access verification unusable") {
			t.Errorf("warnings = %q", te.view.Warnings())
		}
		rec, info := te.do(req("GET", "/", ""))
		if rec.Code != 503 || info.EdgeError != reqctx.ErrPolicyUnavailable || rec.Header().Get(HeaderRuleID) != "deny" {
			t.Errorf("%s: status %d %v", ph, rec.Code, rec.Header())
		}
	}
	// Phases not reading auth.* still work.
	te := newTestEnv(t, Options{}, broken(pol(phase("access", rule("b", `http.path contains "/x"`, "block")))))
	if rec, _ := te.do(req("GET", "/x", "")); rec.Code != 403 {
		t.Errorf("unrelated rule: %d", rec.Code)
	}
}

func TestAccessPhasesFailClosed(t *testing.T) {
	// A firewall phase reading auth.* fails closed on a runtime failure even
	// though the zone fails open; one that does not read it fails open.
	// (The rules log: a limit that stops a block rule fails closed anyway,
	// see TestLimitsNeverSkipMitigations.)
	o := Options{PhaseBudget: 3}
	te := newTestEnv(t, o, accessConfig(pol(phase("firewall",
		rule("a", `http.path contains "/admin" and not auth.valid`, "log")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 503 || te.rt.Stats().BudgetExceeded != 1 {
		t.Errorf("auth phase over budget: %d %+v", rec.Code, te.rt.Stats())
	}
	te = newTestEnv(t, o, accessConfig(pol(phase("firewall",
		rule("a", `http.path contains "/admin" or http.user_agent contains "x"`, "log")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 200 {
		t.Errorf("plain phase over budget: %d", rec.Code)
	}
}

func TestClientCertSignals(t *testing.T) {
	// Over plain HTTP with client CAs configured, tls.client.verified is false.
	cfg := config(pol(phase("access", rule("mtls", `not tls.client.verified`, "block"))))
	cfg.Zones[0].Access = &edgeconfig.Access{ClientCAs: testCAPEM(t)}
	te := newTestEnv(t, Options{}, cfg)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 403 {
		t.Errorf("no client certificate: %d", rec.Code)
	}
	// Without client CAs no certificate can verify: the field is false and
	// the rule blocks (fail closed).
	te.build(config(pol(phase("access", rule("mtls", `not tls.client.verified`, "block")))))
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 403 {
		t.Errorf("no client CAs: %d", rec.Code)
	}
}

// ---- concurrency --------------------------------------------------------------

func TestConcurrentRequestsAndBuilds(t *testing.T) {
	p := pol(
		phase("firewall", rule("body", `http.request.body contains "attack"`, "block")),
		phase("ratelimit", rlRule("rl", edgeconfig.RateLimit{Characteristics: []string{"ip.src"}, Period: edgeconfig.Duration(time.Minute), Requests: 50, Mitigation: "block"})),
		phase("cache", withParams(rule("c", `true`, "cache"), edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{}})),
	)
	cfg := config(p)
	te := newTestEnv(t, Options{}, cfg)
	var mu sync.Mutex
	view := te.view
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				mu.Lock()
				v := view
				mu.Unlock()
				body := "hello"
				if i%3 == 0 {
					body = "an attack"
				}
				r := req("POST", "/api", body)
				r.Header.Set("Content-Type", "text/plain")
				r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1", w)
				info := testInfo(r)
				rec := httptestRecorder()
				v.Security(v.CachePhase(te.origin)).ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
				if i%3 == 0 && rec.Code != 403 {
					t.Errorf("attack body: %d", rec.Code)
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 20 {
			v, err := te.rt.Build(cfg)
			if err != nil {
				t.Error(err)
				return
			}
			_ = te.rt.Stats()
			mu.Lock()
			view = v
			mu.Unlock()
		}
	}()
	wg.Wait()
	st := te.rt.Stats()
	if st.Blocks == 0 || st.RateLimited == 0 || st.Blocks+st.RateLimited+uint64(te.origin.count()) != 800 {
		t.Errorf("stats = %+v, origin calls %d", st, te.origin.count())
	}
}

func netipAddr(hostport string) netip.Addr {
	return netip.MustParseAddrPort(hostport).Addr()
}

// testCAPEM returns a self-signed CA certificate (PEM).
func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test CA"},
		NotBefore:             t0.Add(-time.Hour),
		NotAfter:              t0.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
