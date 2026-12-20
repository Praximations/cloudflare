package e2e

import (
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// statusClass is the analytics name of an HTTP status class.
func statusClass(code int) string {
	if code < 100 || code > 599 {
		return "other"
	}
	return fmt.Sprintf("%dxx", code/100)
}

// TestFeatureAnalytics sends a known mix of traffic through two edges and
// checks GET /api/v1/zones/{id}/analytics against what the visitors saw:
// request totals, status classes, cache statuses (from each answer's
// Edge-Cache-Status), enforced and simulated policy decisions, the
// series point by point, the zone's top hosts and paths, and that another
// zone's traffic is not counted.
func TestFeatureAnalytics(t *testing.T) {
	// Summaries rotate only at the final report when an edge stops
	// (flushAnalytics), so the counts are exact. Edge 0's summary clock
	// (Options.Now) runs two minutes behind, but its config source stamps
	// send times with the real clock, so the control plane measures no
	// offset and files each summary under the minute the edge's clock gave
	// at the summary's end: the two edges' traffic lands in different
	// points of the series, with an empty minute between them. (An edge
	// whose whole clock is off is placed on the control plane's clock;
	// see TestAnalyticsSkewedEdgeIsPlacedOnTheHubsClock in internal/control.)
	const lag = 2 * time.Minute
	edge0Clock := &offsetClock{}
	edge0Clock.Advance(-lag)
	env := testenv.Start(t, testenv.Options{Edges: 2, Edge: tuneEdges(func(i int, o *edge.Options) {
		o.ReportInterval = time.Hour
		if i == 0 {
			o.Now = edge0Clock.Now
		}
	})})
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/static/"):
			w.Header().Set("Cache-Control", "public, max-age=600")
			_, _ = w.Write([]byte("static"))
		case p == "/missing":
			http.NotFound(w, r)
		case p == "/boom":
			http.Error(w, "boom", http.StatusInternalServerError)
		case p == "/moved":
			http.Redirect(w, r, "/static/a", http.StatusFound)
		default:
			_, _ = w.Write([]byte("dynamic"))
		}
	}))
	zone := webSite(t, env, "stats.test", nil, origin, "www", "api")
	other := webSite(t, env, "other-stats.test", nil, origin)
	putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "block-admin", Expression: `http.path starts_with "/admin"`, Action: "block"},
		model.Rule{ID: "log-probe", Expression: `http.path == "/probe"`, Action: "log"},
		model.Rule{ID: "sim-block", Expression: `http.path == "/sim"`, Action: "block", Simulate: true},
	)
	env.WaitApplied(putRules(t, env, zone.ID, "cache",
		model.Rule{ID: "api-bypass", Expression: `http.host == "api.stats.test"`, Action: "cache", Params: &model.RuleParams{Cache: &model.CacheParams{Bypass: true}}}))

	want := control.Traffic{Status: map[string]uint64{}, Cache: map[string]uint64{}}
	perEdge := [2]control.Traffic{{Status: map[string]uint64{}}, {Status: map[string]uint64{}}}
	hosts, paths := map[string]uint64{}, map[string]uint64{}
	var bytes uint64
	hit := func(via int, from string, host, path string, status int) {
		t.Helper()
		client := env.HTTPClient(via)
		if from == "b" {
			client = env.HTTPClientFrom(via, visitorB)
		}
		r := send(t, client, visit{url: "http://" + host + path})
		if r.status != status {
			t.Fatalf("GET %s%s via edge %d: %s; want %d", host, path, via, r.describe(), status)
		}
		if !strings.HasSuffix(host, ".stats.test") || strings.HasSuffix(host, "other-stats.test") {
			return
		}
		want.Requests++
		want.Status[statusClass(r.status)]++
		perEdge[via].Requests++
		perEdge[via].Status[statusClass(r.status)]++
		cs := strings.ToLower(r.header.Get(hdrCacheStatus))
		if cs == "" {
			cs = "none"
		}
		want.Cache[cs]++
		hosts[host]++
		paths[host+path]++
		bytes += uint64(len(r.body))
	}
	const www, api = "www.stats.test", "api.stats.test"
	hit(0, "a", www, "/static/a", 200) // MISS
	hit(0, "a", www, "/static/a", 200) // HIT
	hit(0, "b", www, "/static/a", 200) // HIT
	hit(0, "a", www, "/missing", 404)
	hit(0, "a", www, "/boom", 500)
	hit(0, "a", www, "/moved", 302)
	hit(0, "a", www, "/admin/x", 403)
	hit(0, "b", www, "/probe", 200)
	hit(0, "a", www, "/sim", 200)
	hit(0, "a", api, "/v1/items", 200)
	hit(1, "b", www, "/static/a", 200) // MISS on the other edge
	hit(1, "b", www, "/static/a", 200) // HIT
	hit(1, "a", www, "/admin/y", 403)
	hit(1, "b", api, "/v1/items", 200)
	for range 3 {
		hit(1, "a", "www.other-stats.test", "/elsewhere", 200)
	}
	if want.Cache["hit"] != 3 || want.Cache["bypass"] != 2 {
		t.Fatalf("unexpected cache statuses seen by visitors: %v", want.Cache)
	}

	before := time.Now()
	flushAnalytics(t, env)
	after := time.Now()
	za := zoneAnalytics(t, env, zone.ID)
	got := za.Totals
	if got.Requests != want.Requests || !maps.Equal(got.Status, want.Status) || !maps.Equal(got.Cache, want.Cache) {
		t.Errorf("totals: %d requests, status %v, cache %v; want %d, %v, %v", got.Requests, got.Status, got.Cache, want.Requests, want.Status, want.Cache)
	}
	if got.Bytes < bytes {
		t.Errorf("bytes %d; the visitors received at least %d body bytes", got.Bytes, bytes)
	}
	if got.Decisions["block"] != 2 || got.Decisions["log"] != 1 || got.Simulated["block"] != 1 {
		t.Errorf("decisions %v simulated %v; want 2 block and 1 log enforced, 1 block simulated", got.Decisions, got.Simulated)
	}
	if got.CacheHitRatio == nil {
		t.Error("cache hit ratio missing")
	} else if lookups := want.Cache["hit"] + want.Cache["miss"] + want.Cache["expired"]; lookups > 0 {
		if r := float64(want.Cache["hit"]) / float64(lookups); *got.CacheHitRatio < r-1e-9 || *got.CacheHitRatio > r+1e-9 {
			t.Errorf("cache hit ratio %v, want %v", *got.CacheHitRatio, r)
		}
	}
	// Each edge's traffic is in the point of the minute its clock gave when
	// it stopped (between before and after); every other point is empty.
	if len(za.Series) != int(zoneAnalyticsSince/time.Minute) {
		t.Errorf("the series has %d points, want one per minute of %s", len(za.Series), zoneAnalyticsSince)
	}
	// filedAt returns the index of the point holding exactly edge i's
	// traffic, among the minutes its clock (behind by lagged) can have
	// given, or -1.
	filedAt := func(i int, lagged time.Duration) int {
		first, last := before.Add(-lagged).Truncate(time.Minute), after.Add(-lagged).Truncate(time.Minute)
		for j, p := range za.Series {
			if !p.Start.Before(first) && !p.Start.After(last) &&
				p.Requests == perEdge[i].Requests && maps.Equal(p.Status, perEdge[i].Status) && p.EdgesReporting == 1 {
				return j
			}
		}
		return -1
	}
	p0, p1 := filedAt(0, lag), filedAt(1, 0)
	if p0 < 0 || p1 < 0 {
		t.Errorf("series: edge 0's traffic (%d requests, status %v, its clock %s behind) at point %d, edge 1's (%d, %v) at point %d; want both: %+v",
			perEdge[0].Requests, perEdge[0].Status, lag, p0, perEdge[1].Requests, perEdge[1].Status, p1, za.Series)
	}
	for j, p := range za.Series {
		if j != p0 && j != p1 && (p.Requests != 0 || len(p.Status) != 0 || p.EdgesReporting != 0) {
			t.Errorf("series point %s: %d requests, status %v, %d edges; want an empty minute", p.Start.Format(time.TimeOnly), p.Requests, p.Status, p.EdgesReporting)
		}
	}
	top := func(items []control.TopItem) map[string]uint64 {
		m := map[string]uint64{}
		for _, it := range items {
			m[it.Key] = it.Count
		}
		return m
	}
	if th := top(za.TopHosts); !maps.Equal(th, hosts) {
		t.Errorf("top hosts %v, want %v", th, hosts)
	}
	if tp := top(za.TopPaths); tp[www+"/static/a"] != paths[www+"/static/a"] || tp["www.other-stats.test/elsewhere"] != 0 {
		t.Errorf("top paths %v, want %v", tp, paths)
	}
	if za.UniqueVisitors.Estimate < 2 || za.TopClientIPsScope != "platform" {
		t.Errorf("unique visitors %+v (scope of client IPs %q); want at least 2 platform-wide", za.UniqueVisitors, za.TopClientIPsScope)
	}
	if o := zoneAnalytics(t, env, other.ID).Totals; o.Requests != 3 || o.Status["2xx"] != 3 {
		t.Errorf("the other zone: %d requests, status %v; want 3 2xx", o.Requests, o.Status)
	}
	if t.Failed() {
		t.Logf("analytics: %+v", za)
	}
}
