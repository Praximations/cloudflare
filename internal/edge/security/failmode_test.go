package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestFailModes(t *testing.T) {
	rl := func(chars ...string) edgeconfig.Rule {
		return withParams(rule("rl", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
			Characteristics: chars, Period: edgeconfig.Duration(time.Minute), Requests: 100, Mitigation: "block"}})
	}
	panicky := Options{Country: func(netip.Addr) string { panic("geo database corrupt") }}
	tests := []struct {
		name     string
		phases   []edgeconfig.Phase
		opts     Options
		failMode string
		status   int // 200 = passed to the origin
		panics   uint64
		budget   uint64
		warn     string // substring of a Build warning
	}{
		{
			name:   "broken rule, fail open",
			phases: []edgeconfig.Phase{phase("firewall", rule("ok", `true`, "log"), rule("bad", `http.hots == "x"`, "block"))},
			status: 200, warn: `unknown field "http.hots"`,
		},
		{
			name:     "broken rule, fail closed",
			phases:   []edgeconfig.Phase{phase("firewall", rule("bad", `http.hots == "x"`, "block"))},
			failMode: "closed", status: 503, warn: "phase firewall broken (closed fails)",
		},
		{
			name:   "action not allowed in phase",
			phases: []edgeconfig.Phase{phase("ratelimit", rule("bad", `true`, "block"))},
			status: 200, warn: "not allowed in phase",
		},
		{
			name:   "broken access phase fails closed even when the zone fails open",
			phases: []edgeconfig.Phase{phase("access", rule("bad", `(`, "block"))},
			status: 503, warn: "phase access broken (closed fails)",
		},
		{
			name:   "empty rule ID",
			phases: []edgeconfig.Phase{phase("firewall", rule("", `true`, "block"))},
			status: 200, warn: "empty rule ID",
		},
		{
			name:   "skip to an earlier phase",
			phases: []edgeconfig.Phase{phase("firewall", withParams(rule("s", `true`, "skip"), edgeconfig.ActionParams{Phases: []string{"access"}}))},
			status: 200, warn: "does not come after",
		},
		{
			name:   "rate limit without parameters",
			phases: []edgeconfig.Phase{phase("ratelimit", rule("rl", `true`, "rate_limit"))},
			status: 200, warn: "without rate_limit parameters",
		},
		{
			name:   "rate limit with a bad characteristic",
			phases: []edgeconfig.Phase{phase("ratelimit", rl("http.request.headers"))},
			status: 200, warn: "characteristic",
		},
		{
			name: "rate limit with a bad mitigation",
			phases: []edgeconfig.Phase{phase("ratelimit", withParams(rule("rl", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
				Period: edgeconfig.Duration(time.Minute), Requests: 1, Mitigation: "tarpit"}}))},
			status: 200, warn: "mitigation",
		},
		{
			name: "rate limit with a zero period",
			phases: []edgeconfig.Phase{phase("ratelimit", withParams(rule("rl", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
				Requests: 1, Mitigation: "block"}}))},
			failMode: "closed", status: 503, warn: "period",
		},
		{
			name:   "execute of an unknown ruleset",
			phases: []edgeconfig.Phase{phase("firewall_managed", withParams(rule("x", `true`, "execute"), edgeconfig.ActionParams{Execute: &edgeconfig.Execute{Ruleset: "nope", Mode: "block"}}))},
			status: 200, warn: "unknown managed ruleset",
		},
		{
			// A limit never lets a request past a rule that could block it.
			name:   "budget exhausted on a block rule, fail open zone",
			phases: []edgeconfig.Phase{phase("firewall", rule("b", `http.user_agent contains "x" or http.path contains "y"`, "block"))},
			opts:   Options{PhaseBudget: 3}, status: 503, budget: 1,
		},
		{
			name:   "budget exhausted on a log rule, fail open",
			phases: []edgeconfig.Phase{phase("firewall", rule("l", `http.user_agent contains "x" or http.path contains "y"`, "log"))},
			opts:   Options{PhaseBudget: 3}, status: 200, budget: 1,
		},
		{
			name:     "budget exhausted, fail closed",
			phases:   []edgeconfig.Phase{phase("firewall", rule("b", `http.user_agent contains "x" or http.path contains "y"`, "block"))},
			opts:     Options{PhaseBudget: 3},
			failMode: "closed", status: 503, budget: 1,
		},
		{
			name: "budget shared by the rules of a phase",
			phases: []edgeconfig.Phase{phase("firewall",
				rule("l1", `http.path contains "a"`, "log"), rule("l2", `http.path contains "b"`, "log"), rule("b", `http.path contains "c"`, "block"))},
			opts:     Options{PhaseBudget: 12},
			failMode: "closed", status: 503, budget: 1,
		},
		{
			name:   "panic in a phase, fail open",
			phases: []edgeconfig.Phase{phase("ratelimit", rl("ip.src.country"))},
			opts:   panicky, status: 200, panics: 1,
		},
		{
			name:     "panic in a phase, fail closed",
			phases:   []edgeconfig.Phase{phase("ratelimit", rl("ip.src.country"))},
			opts:     panicky,
			failMode: "closed", status: 503, panics: 1,
		},
		{
			name:     "panic inside an expression is an evaluation error",
			phases:   []edgeconfig.Phase{phase("firewall", rule("geo", `ip.src.country == "XX"`, "block"))},
			opts:     panicky,
			failMode: "closed", status: 503,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := pol(tc.phases...)
			p.FailMode = tc.failMode
			te := newTestEnv(t, tc.opts, config(p))
			if tc.warn != "" && !strings.Contains(strings.Join(te.view.Warnings(), "\n"), tc.warn) {
				t.Errorf("warnings %q lack %q", te.view.Warnings(), tc.warn)
			}
			rec, info := te.do(req("GET", "/", ""))
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (%s)", rec.Code, tc.status, rec.Body.String())
			}
			st := te.rt.Stats()
			// A budget exhausted by the zone's rules is a limit, not a
			// fault: it fails the phase the same way but is counted apart
			// (BudgetExceeded, LimitFailClosed).
			wantFaults, wantClosed, wantLimitClosed := uint64(1), uint64(0), uint64(0)
			if tc.budget > 0 {
				wantFaults = 0
			}
			if tc.status == 503 {
				wantClosed, wantLimitClosed = wantFaults, 1-wantFaults
			}
			if st.PhaseFailures != wantFaults {
				t.Errorf("PhaseFailures = %d, want %d", st.PhaseFailures, wantFaults)
			}
			if st.FailClosed != wantClosed || st.LimitFailClosed != wantLimitClosed {
				t.Errorf("FailClosed = %d, LimitFailClosed = %d; want %d, %d", st.FailClosed, st.LimitFailClosed, wantClosed, wantLimitClosed)
			}
			if st.Panics != tc.panics || st.BudgetExceeded != tc.budget {
				t.Errorf("stats = %+v", st)
			}
			// The view that served the request counts the same faults.
			if vs := te.view.Stats(); vs != (ViewStats{PhaseFailures: st.PhaseFailures, FailClosed: st.FailClosed, Panics: st.Panics}) {
				t.Errorf("view stats = %+v, runtime stats = %+v", vs, st)
			}
			if tc.status == 503 {
				// A fault is answered policy_unavailable (an edge fault for
				// the watchdog), a limit policy_limited (not one).
				code := reqctx.ErrPolicyUnavailable
				if tc.budget > 0 {
					code = ErrPolicyLimited
				}
				if rec.Header().Get("X-Edge-Error") != code || info.EdgeError != code {
					t.Errorf("headers = %v, want X-Edge-Error %s", rec.Header(), code)
				}
				d := decisions(info)
				if len(d) != 1 || d[0].Action != ActionFailClosed || d[0].ConfigRev != testRev {
					t.Errorf("decisions = %+v", d)
				}
			}
			if (tc.status == 200) != (te.origin.count() == 1) {
				t.Errorf("origin calls = %d", te.origin.count())
			}
		})
	}
}

func TestFailOpenSkipsOnlyTheFailedPhase(t *testing.T) {
	p := pol(
		phase("firewall", rule("bad", `nope`, "block")),
		phase("firewall_managed", rule("l", `true`, "log")),
		phase("ratelimit", rule("l2", `true`, "log")),
	)
	cfg := config(p)
	cfg.Zones = append(cfg.Zones, edgeconfig.Zone{ID: "z2", Name: "other.example", Policy: pol(phase("firewall", rule("b2", `true`, "block")))})
	te := newTestEnv(t, Options{}, cfg)
	rec, info := te.do(req("GET", "/", ""))
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	want := []reqctx.Decision{dec("firewall_managed", "l", "log", false), dec("ratelimit", "l2", "log", false)}
	if got := decisions(info); !slices.Equal(got, want) {
		t.Errorf("decisions = %+v", got)
	}
	// Another zone of the same snapshot is unaffected.
	r := req("GET", "/", "")
	info = testInfo(r)
	info.ZoneID = "z2"
	rec = httptestRecorder()
	te.handler().ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	if rec.Code != 403 {
		t.Errorf("other zone: %d, want 403", rec.Code)
	}
}

func TestCachePhaseFailureBypasses(t *testing.T) {
	for _, mode := range []string{"open", "closed"} {
		t.Run(mode, func(t *testing.T) {
			p := pol(phase("cache", withParams(rule("c", `bogus(`, "cache"), edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{}})))
			p.FailMode = mode
			te := newTestEnv(t, Options{}, config(p))
			rec, _ := te.do(req("GET", "/", ""))
			if rec.Code != 200 {
				t.Fatalf("status %d", rec.Code)
			}
			if c := te.origin.lastCache(); c == nil || !c.Bypass {
				t.Errorf("cache directive = %+v, want bypass", c)
			}
			if te.rt.Stats().PhaseFailures != 1 {
				t.Error("cache phase failure not counted")
			}
		})
	}
}

func TestBuildWarningsAndErrors(t *testing.T) {
	rt := NewRuntime(Options{})
	if _, err := rt.Build(nil); err == nil {
		t.Error("Build(nil) succeeded")
	}
	dup := config(pol())
	dup.Zones = append(dup.Zones, dup.Zones[0])
	if _, err := rt.Build(dup); err == nil {
		t.Error("duplicate zone IDs accepted")
	}

	p := pol(
		phase("waf2", rule("x", `true`, "log")),
		phase("firewall", rule("a", `true`, "log")),
		phase("firewall", rule("b", `true`, "log")),
		phase("access", rule("c", `true`, "challenge")),
	)
	p.FailMode = "sometimes"
	p.ChallengeKey = "c2hvcnQ=" // "short"
	p.Bot = &edgeconfig.BotConfig{Version: "b1", BadUserAgents: []string{""}}
	cfg := config(p)
	cfg.Zones = append(cfg.Zones, edgeconfig.Zone{Name: "noid.example", Policy: pol()})
	cfg.Lists = []edgeconfig.List{{Name: "", Kind: "ip"}}
	cfg.ManagedRulesets = []edgeconfig.ManagedRuleset{
		{ID: "m1", Rules: []edgeconfig.ManagedRule{{ID: "1", Expression: `(`, Action: "block"}}},
		{ID: "m2", Rules: []edgeconfig.ManagedRule{{ID: "1", Expression: `true`, Action: "challenge"}}},
	}
	v, err := rt.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(v.Warnings(), "\n")
	for _, want := range []string{
		`unknown phase "waf2" ignored`,
		"phase firewall defined twice",
		`unknown fail_mode "sometimes"`,
		"challenge_key is not base64 of at least 16 bytes",
		"bad user agent entries skipped",
		`zone "noid.example": empty ID`,
		"list with empty name skipped",
		"managed ruleset m1",
		`action "challenge" is not block or log`,
	} {
		if !strings.Contains(all, want) {
			t.Errorf("warnings lack %q:\n%s", want, all)
		}
	}
	// A zone without a challenge key that uses challenges is warned about.
	p2 := pol(phase("firewall", rule("c", `true`, "challenge")))
	p2.ChallengeKey = ""
	v, _ = rt.Build(config(p2))
	if !strings.Contains(strings.Join(v.Warnings(), "\n"), "no challenge_key") {
		t.Errorf("warnings = %q", v.Warnings())
	}
	// Warnings are bounded.
	many := &edgeconfig.Config{Rev: testRev}
	for i := 0; i < maxWarnings+10; i++ {
		many.Zones = append(many.Zones, edgeconfig.Zone{ID: fmt.Sprint("z", i), Name: "x.example", Policy: pol(phase("firewall",
			withParams(rule("r", `true`, "block"), edgeconfig.ActionParams{Status: 999})))})
	}
	v, _ = rt.Build(many)
	if n := len(v.Warnings()); n != maxWarnings+1 {
		t.Errorf("%d warnings, want %d", n, maxWarnings+1)
	}
}

func TestRecoveredPanicAfterResponse(t *testing.T) {
	// A panic after the stage started answering must not produce a second
	// response, and must not reach the origin.
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("b", `true`, "block")))))
	r := req("GET", "/", "")
	info := testInfo(r)
	w := &panicWriter{ResponseWriter: httptestRecorder()}
	te.handler().ServeHTTP(w, r.WithContext(reqctx.With(r.Context(), info)))
	if te.origin.count() != 0 || w.headers != 1 {
		t.Errorf("origin calls %d, WriteHeader calls %d", te.origin.count(), w.headers)
	}
	if te.rt.Stats().Panics != 1 {
		t.Errorf("stats = %+v", te.rt.Stats())
	}
}

type panicWriter struct {
	http.ResponseWriter
	headers int
}

func (w *panicWriter) WriteHeader(code int) {
	w.headers++
	w.ResponseWriter.WriteHeader(code)
	panic("connection exploded")
}

func TestViewStatsCountOnlyTheirOwnRequests(t *testing.T) {
	// Two snapshots of one runtime: faults of requests served by the old
	// one (still in flight at a swap) must not be charged to the new one.
	panicky := Options{Country: func(netip.Addr) string { panic("geo database corrupt") }}
	broken := pol(phase("ratelimit", withParams(rule("rl", `true`, "rate_limit"), edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
		Characteristics: []string{"ip.src.country"}, Period: edgeconfig.Duration(time.Minute), Requests: 100, Mitigation: "block"}})))
	broken.FailMode = "closed"
	te := newTestEnv(t, panicky, config(broken))
	old := te.view
	oldHandler := te.handler()
	te.build(config(pol(phase("firewall", rule("ok", `true`, "log")))))
	if te.view == old {
		t.Fatal("no new view")
	}
	for range 3 {
		r := req("GET", "/", "")
		rec := httptest.NewRecorder()
		oldHandler.ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), testInfo(r))))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("old view: status %d", rec.Code)
		}
	}
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != http.StatusOK {
		t.Fatalf("new view: status %d", rec.Code)
	}
	if got, want := old.Stats(), (ViewStats{PhaseFailures: 3, FailClosed: 3, Panics: 3}); got != want {
		t.Errorf("old view stats = %+v, want %+v", got, want)
	}
	if got := te.view.Stats(); got != (ViewStats{}) {
		t.Errorf("new view stats = %+v, want zero", got)
	}
	if st := te.rt.Stats(); st.PhaseFailures != 3 || st.FailClosed != 3 || st.Panics != 3 {
		t.Errorf("runtime stats = %+v", st)
	}
	var nilView *View
	if nilView.Stats() != (ViewStats{}) {
		t.Error("nil view stats")
	}
}
