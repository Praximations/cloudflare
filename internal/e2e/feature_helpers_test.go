package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// Helpers shared by the feature end-to-end tests (feature_*_test.go).

// Response headers of edge-generated answers.
const (
	hdrEdgeError   = "X-Edge-Error"
	hdrRuleID      = "Edge-Rule-ID"
	hdrCacheStatus = "Edge-Cache-Status"
)

// visit is a visitor request: method (default GET), URL, headers and an
// optional body.
type visit struct {
	method string
	url    string
	header map[string]string
	body   string
}

// send sends v through client (an edge's HTTPClient) and fails the test on
// a transport error.
func send(t *testing.T, client *http.Client, v visit) response {
	t.Helper()
	method := v.method
	if method == "" {
		method = http.MethodGet
	}
	var rd io.Reader
	if v.body != "" {
		rd = strings.NewReader(v.body)
	}
	req, err := http.NewRequest(method, v.url, rd)
	if err != nil {
		t.Fatalf("%s %s: %v", method, v.url, err)
	}
	for k, val := range v.header {
		if strings.EqualFold(k, "Host") {
			req.Host = val
			continue
		}
		req.Header.Set(k, val)
	}
	return mustDo(t, client, req)
}

// describe renders what a visitor got, for failure messages.
func (r response) describe() string {
	return fmt.Sprintf("%d (X-Edge-Error %q, Edge-Rule-ID %q, Edge-Cache-Status %q) %q",
		r.status, r.header.Get(hdrEdgeError), r.header.Get(hdrRuleID), r.header.Get(hdrCacheStatus), clipBody(r.body))
}

func clipBody(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// expectBlocked fails the test unless r is an edge block by rule with
// status.
func expectBlocked(t *testing.T, what string, r response, status int, rule string) {
	t.Helper()
	if r.status != status || r.header.Get(hdrEdgeError) != "blocked" || r.header.Get(hdrRuleID) != rule {
		t.Errorf("%s: got %s; want %d blocked by rule %s", what, r.describe(), status, rule)
	}
}

// expectOrigin fails the test unless r is the origin's 200 answer body.
func expectOrigin(t *testing.T, what string, r response, body string) {
	t.Helper()
	if r.status != http.StatusOK || r.body != body || r.header.Get(hdrEdgeError) != "" {
		t.Errorf("%s: got %s; want 200 %q from the origin", what, r.describe(), body)
	}
}

// webSite creates zone name (ssl_mode flexible plus settings), a proxied
// www record and a route for each host (relative to the zone, e.g. "www")
// to a pool of origin; it waits until every edge runs the result.
func webSite(t *testing.T, env *testenv.Env, name string, settings map[string]any, origin *testenv.Origin, hosts ...string) *model.Zone {
	t.Helper()
	s := map[string]any{"ssl_mode": "flexible"}
	for k, v := range settings {
		s[k] = v
	}
	zone, _ := env.CreateZone(name, s)
	pool, _ := env.CreatePool(model.Pool{Name: "web-" + strings.ReplaceAll(name, ".", "-"), Origins: []model.Origin{origin.PoolOrigin("o1")}})
	var rev uint64
	if len(hosts) == 0 {
		hosts = []string{"www"}
	}
	for _, h := range hosts {
		env.CreateRecord(zone.ID, model.Record{Name: h, Type: "A", Content: "192.0.2.10", Proxied: true})
		_, rev = env.CreateRoute(zone.ID, model.Route{Host: h + "." + name, Pools: []string{pool.ID}})
	}
	env.WaitApplied(rev)
	return zone
}

// putRules replaces the rules of a phase of the zone through the API and
// returns the revision of the write.
func putRules(t *testing.T, env *testenv.Env, zoneID, phase string, rules ...model.Rule) uint64 {
	t.Helper()
	r := env.Do("PUT", "/api/v1/zones/"+zoneID+"/rulesets/"+phase, map[string]any{"rules": rules})
	if r.Status != http.StatusOK && r.Status != http.StatusCreated {
		t.Fatalf("PUT %s rules: %d %s", phase, r.Status, r.Body)
	}
	if r.Rev == 0 {
		t.Fatalf("PUT %s rules: no X-Config-Revision", phase)
	}
	return r.Rev
}

// patchSettings changes zone settings through the API and waits until every
// edge runs the change.
func patchSettings(t *testing.T, env *testenv.Env, zoneID string, settings map[string]any) {
	t.Helper()
	env.WaitApplied(env.Call("PATCH", "/api/v1/zones/"+zoneID+"/settings", settings, nil))
}

// tuneEdges adjusts every edge's options (after testenv's own tuning).
func tuneEdges(f func(i int, o *edge.Options)) func(int, *assemble.EdgeConfig) {
	return func(i int, c *assemble.EdgeConfig) {
		base := c.Tune
		c.Tune = func(o *edge.Options) {
			if base != nil {
				base(o)
			}
			f(i, o)
		}
	}
}

// offsetClock is a clock for edges that a test can move: Advance moves it
// by d (back for a negative d), pinToWindow to a known point of a window.
type offsetClock struct{ offset atomic.Int64 }

func (c *offsetClock) Now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *offsetClock) Advance(d time.Duration) { c.offset.Add(int64(d)) }

// pinToWindow sets the clock back, by less than period, so that it reads at
// (in [0, period)) into a window of period aligned to the Unix epoch, as the
// edge's rate limiter aligns its windows, and returns that window's start
// (without a monotonic reading, so that durations to it are wall-clock
// durations, as the limiter computes them). Call it before the edges start
// so that their clock never jumps.
//
// The clock then runs behind real time by up to period: with a period of
// at most 10 minutes, the analytics of such an edge stay inside the range
// zoneAnalytics queries.
func (c *offsetClock) pinToWindow(period, at time.Duration) time.Time {
	now := time.Now().UnixNano()
	back := now%int64(period) - int64(at) // now is after the epoch
	if back < 0 {
		back += int64(period)
	}
	c.offset.Store(-back)
	return time.Unix(0, now-back-int64(at))
}

// flushAnalytics makes every edge's traffic so far visible to the control
// plane's analytics deterministically: it stops the edges (each sends a
// final status report carrying the telemetry summary of its last interval)
// and runs one collector pass, which folds every summary the edges sent
// since the control plane started (the Hub queues them for the collector
// from control.New on: the periodic reports' too, whenever their random
// phase falls within the test). The edges stay stopped.
//
// It fails the test if the pass's ingestion counters show a summary lost
// on the way (a gap, one the Hub dropped, one off the window or rejected),
// so that an analytics assertion that fails names where the data went.
func flushAnalytics(t *testing.T, env *testenv.Env) {
	t.Helper()
	for i := range env.Edges() {
		env.StopEdge(i)
	}
	env.Control.Service.CollectAnalytics()
	pa, err := env.Control.Service.Analytics(context.Background(), control.AnalyticsQuery{Since: zoneAnalyticsSince})
	if err != nil {
		t.Fatalf("analytics after the flush: %v", err)
	}
	in := pa.Ingestion
	t.Logf("analytics after the flush: %d summaries, %d requests; ingestion %+v", pa.Totals.Summaries, pa.Totals.Requests, in)
	if in.Gaps+in.MissingSummaries+in.UnplacedGaps+in.HubEvicted+in.Late+in.Future+in.SchemaRejected+in.Malformed+in.Oversize+in.EdgesOverflow+in.Panics != 0 {
		t.Errorf("analytics lost edge summaries on the way: ingestion %+v", in)
	}
}

// zoneAnalyticsSince is how far back zoneAnalytics looks: an edge files a
// summary under the minute its own clock gives, and tests run edges whose
// clocks are behind real time by up to 10 minutes (pinToWindow).
const zoneAnalyticsSince = 15 * time.Minute

// zoneAnalytics returns GET /api/v1/zones/{id}/analytics over the last
// zoneAnalyticsSince, one point per minute (the last point is the current
// minute).
func zoneAnalytics(t *testing.T, env *testenv.Env, zoneID string) control.ZoneAnalytics {
	t.Helper()
	var za control.ZoneAnalytics
	env.Call("GET", fmt.Sprintf("/api/v1/zones/%s/analytics?since=%dm&until=0m&step=1m", zoneID, int(zoneAnalyticsSince/time.Minute)), nil, &za)
	return za
}

// rolloutStatus returns GET /api/v1/config/rollout.
func rolloutStatus(t *testing.T, env *testenv.Env) control.RolloutStatus {
	t.Helper()
	var st control.RolloutStatus
	env.Call("GET", "/api/v1/config/rollout", nil, &st)
	return st
}

// switchOrigin is an origin that can be taken down and brought back on the
// same address: while down it closes every connection without answering,
// so health checks and proxied requests fail as for a crashed server.
type switchOrigin struct {
	*testenv.Origin
	down atomic.Bool
	hits atomic.Int64
}

// newSwitchOrigin starts a switchOrigin answering body.
func newSwitchOrigin(env *testenv.Env, body string) *switchOrigin {
	o := &switchOrigin{}
	o.Origin = env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.down.Load() {
			if hj, ok := w.(http.Hijacker); ok {
				if c, _, err := hj.Hijack(); err == nil {
					_ = c.Close()
					return
				}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path != "/health" {
			o.hits.Add(1)
		}
		_, _ = io.WriteString(w, body)
	}))
	return o
}

// counter counts origin requests per path.
type counter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *counter) add(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[path]++
	return c.n[path]
}

func (c *counter) get(path string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[path]
}
