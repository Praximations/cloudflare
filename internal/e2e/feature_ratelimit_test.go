package e2e

import (
	"math"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestFeatureRateLimit drives a rate-limit rule through the API and the
// edge: within the window the limit's worth of requests per visitor
// passes and the next one is answered 429 with the attributable headers and
// the exact Retry-After of the sliding window; visitors (client IPs) are
// counted separately and requests the rule does not match are not limited;
// the counters survive an unrelated config change, and start afresh when
// the rule itself changes.
//
// The limiter's windows are aligned to the Unix epoch, so the edge's clock
// is pinned one minute into a window whatever the wall clock: the test
// never crosses a window boundary, and Retry-After has a known value.
func TestFeatureRateLimit(t *testing.T) {
	const period = 10 * time.Minute
	clock := &offsetClock{}
	window := clock.pinToWindow(period, time.Minute)
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.Now = clock.Now })})
	origin := env.Origin(text("served"))
	zone := webSite(t, env, "rl.test", nil, origin)

	limit := func(requests int) model.Rule {
		return model.Rule{
			ID: "api-limit", Expression: `http.path starts_with "/api/"`, Action: "rate_limit",
			Params: &model.RuleParams{RateLimit: &model.RateLimitParams{
				Characteristics: []string{"ip.src"}, Period: model.Duration(period),
				Requests: requests, Mitigation: "block",
			}},
		}
	}
	env.WaitApplied(putRules(t, env, zone.ID, "ratelimit", limit(5)))

	a, b := env.HTTPClient(0), env.HTTPClientFrom(0, visitorB)
	const api = "http://www.rl.test/api/items"
	burst := func(who string, client *http.Client, n int) {
		t.Helper()
		for i := range n {
			if r := send(t, client, visit{url: api}); r.status != http.StatusOK {
				t.Fatalf("%s: request %d of %d within the limit: %s", who, i+1, n, r.describe())
			}
		}
	}
	// limited expects a 429 for a visitor who sent n requests (the limit)
	// in this window; mitigated requests are not counted. One more request
	// fits once the sliding estimate drops to n-1: after the rollover this
	// window's n become the previous window's count and slide out, which
	// happens period*(n+1)/n after the window's start (12 minutes for 5,
	// 11m15s for 8; more than the period). Retry-After is that wait in
	// whole seconds, rounded up; the edge's clock read before and after the
	// request brackets it.
	limited := func(what string, client *http.Client, n int) {
		t.Helper()
		before := clock.Now()
		r := send(t, client, visit{url: api})
		after := clock.Now()
		if !after.Before(window.Add(period)) {
			t.Fatalf("%s: the edge's clock left the pinned window (%s past its start)", what, after.Sub(window))
		}
		allowed := window.Add(period * time.Duration(n+1) / time.Duration(n))
		lo, hi := ceilSeconds(allowed.Sub(after)), ceilSeconds(allowed.Sub(before))
		secs, err := strconv.ParseInt(r.header.Get("Retry-After"), 10, 64)
		if r.status != http.StatusTooManyRequests || r.header.Get(hdrEdgeError) != "rate_limited" || r.header.Get(hdrRuleID) != "api-limit" ||
			err != nil || secs < lo || secs > hi {
			t.Fatalf("%s: %s Retry-After %q; want 429 rate_limited by api-limit with Retry-After %d..%d (%d requests counted, %s into the window)",
				what, r.describe(), r.header.Get("Retry-After"), lo, hi, n, before.Sub(window).Round(time.Millisecond))
		}
	}

	burst("visitor A", a, 5)
	limited("visitor A, request 6", a, 5)
	limited("visitor A, request 7", a, 5)
	// Another client IP has its own counter; paths outside the rule are
	// never limited.
	burst("visitor B", b, 5)
	limited("visitor B, request 6", b, 5)
	expectOrigin(t, "visitor A outside the rule", send(t, a, visit{url: "http://www.rl.test/static/app.js"}), "served")

	// An unrelated change (another phase's rules) builds a new snapshot
	// (its rule is enforced); the rate-limit rule is the same, so its
	// counters carry over.
	env.WaitApplied(putRules(t, env, zone.ID, "firewall", model.Rule{ID: "block-admin", Expression: `http.path starts_with "/admin"`, Action: "block"}))
	expectBlocked(t, "the unrelated rule", send(t, a, visit{url: "http://www.rl.test/admin"}), http.StatusForbidden, "block-admin")
	limited("visitor A after an unrelated change", a, 5)
	limited("visitor B after an unrelated change", b, 5)

	// Changing the rule (its limit) starts fresh counters.
	env.WaitApplied(putRules(t, env, zone.ID, "ratelimit", limit(8)))
	burst("visitor A under the new rule", a, 8)
	limited("visitor A, request 9 under the new rule", a, 8)
	expectOrigin(t, "visitor B under the new rule", send(t, b, visit{url: api}), "served")

	// The mitigations are in the zone's analytics.
	flushAnalytics(t, env)
	tot := zoneAnalytics(t, env, zone.ID).Totals
	if tot.Decisions["rate_limit"] != 6 || tot.Status["4xx"] != 7 {
		t.Errorf("analytics: decisions %v, status %v; want rate_limit 6, 4xx 7 (6 limited, 1 blocked)", tot.Decisions, tot.Status)
	}
}

// ceilSeconds is d in whole seconds, rounded up, at least 1 (how the edge
// renders Retry-After).
func ceilSeconds(d time.Duration) int64 {
	return max(1, int64(math.Ceil(d.Seconds())))
}
