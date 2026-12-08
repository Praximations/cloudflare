package control

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/store"
)

// base is a minute boundary; tests run "now" at base+50s unless noted.
var base = time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

var bg = context.Background()

func newTestAnalytics(t *testing.T, window time.Duration) *analytics {
	t.Helper()
	a, err := newAnalytics(Options{AnalyticsWindow: window, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// sum builds a schema-1 summary of [start, end) whose totals are the sums
// of its zones.
func sum(start, end time.Time, zones ...wireZone) wireSummary {
	s := wireSummary{Schema: summarySchema, Start: start, End: end, Zones: zones}
	for _, z := range zones {
		s.Requests += z.Requests
		s.Bytes += z.Bytes
	}
	return s
}

// zn is a zone entry with requests split as given by status class.
func zn(id string, status map[string]uint64) wireZone {
	z := wireZone{ID: id, Name: id + ".test", Status: status}
	for _, n := range status {
		z.Requests += n
		z.Bytes += 100 * n
	}
	return z
}

func encode(t *testing.T, s wireSummary) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func edge(id string, reported time.Time, raw []byte) configsync.EdgeState {
	return configsync.EdgeState{Status: configsync.Status{EdgeID: id, Reported: reported, Summary: raw}, Live: true}
}

func mustPlatform(t *testing.T, a *analytics, q AnalyticsQuery, now time.Time) *PlatformAnalytics {
	t.Helper()
	res, err := a.platform(q, now)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func mustZone(t *testing.T, a *analytics, id string, q AnalyticsQuery, now time.Time) *ZoneAnalytics {
	t.Helper()
	res, err := a.zone(id, id+".test", nil, q, now)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func wantCounts(t *testing.T, what string, got, want map[string]uint64) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %v, want %v", what, got, want)
		}
	}
}

func TestAnalyticsMergeTwoEdges(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)

	za := zn("z1", map[string]uint64{"2xx": 8, "5xx": 2})
	za.Cache = map[string]uint64{"hit": 6, "miss": 2, "none": 2}
	za.Decisions = map[string]uint64{"block": 1, "mystery": 1}
	za.Simulated = map[string]uint64{"challenge": 3}
	sA := sum(base, base.Add(15*time.Second), za, zn("z2", map[string]uint64{"4xx": 5}))
	sA.Errors = map[string]uint64{"origin_timeout": 2}
	sA.DNS = wireDNS{Queries: 7, RCodes: map[string]uint64{"NOERROR": 6, "NXDOMAIN": 1}}
	sA.Dropped = 3

	zb := zn("z1", map[string]uint64{"2xx": 4})
	zb.Cache = map[string]uint64{"hit": 1, "stale": 1, "expired": 2}
	sB := sum(base.Add(-20*time.Second), base.Add(40*time.Second), zb)
	sB.DNS = wireDNS{Queries: 3, RCodes: map[string]uint64{"NOERROR": 2, "WEIRD": 1}}
	// B's previous interval ended in the previous minute: an overlapping
	// series of minutes from two edges.
	sB0 := sum(base.Add(-50*time.Second), base.Add(-20*time.Second), zn("z1", map[string]uint64{"3xx": 1}))

	a.collect(bg, []configsync.EdgeState{edge("edge-b", base.Add(-20*time.Second), encode(t, sB0))}, base.Add(-19*time.Second))
	a.collect(bg, []configsync.EdgeState{
		edge("edge-a", base.Add(15*time.Second), encode(t, sA)),
		edge("edge-b", base.Add(40*time.Second), encode(t, sB)),
	}, now)

	res := mustPlatform(t, a, AnalyticsQuery{Since: 2 * time.Minute}, now)
	if res.Window != "60m" || res.Step != "1m" || !res.Since.Equal(base.Add(-time.Minute)) || !res.Until.Equal(base.Add(time.Minute)) {
		t.Fatalf("range = %+v", res.AnalyticsRange)
	}
	tot := res.Totals
	if tot.Requests != 20 || tot.Bytes != 2000 || res.EdgesReporting != 2 || tot.Summaries != 3 {
		t.Fatalf("totals = %+v, edges %d", tot, res.EdgesReporting)
	}
	wantCounts(t, "status", tot.Status, map[string]uint64{"2xx": 12, "3xx": 1, "4xx": 5, "5xx": 2})
	wantCounts(t, "cache", tot.Cache, map[string]uint64{"hit": 7, "miss": 2, "stale": 1, "expired": 2, "none": 2})
	wantCounts(t, "decisions", tot.Decisions, map[string]uint64{"block": 1, "other": 1})
	wantCounts(t, "simulated", tot.Simulated, map[string]uint64{"challenge": 3})
	wantCounts(t, "errors", tot.Errors, map[string]uint64{"origin_timeout": 2})
	wantCounts(t, "rcodes", tot.DNS.RCodes, map[string]uint64{"NOERROR": 8, "NXDOMAIN": 1, "other": 1})
	if tot.DNS.Queries != 10 || tot.RecordsDropped != 3 {
		t.Fatalf("dns = %+v, records dropped %d", tot.DNS, tot.RecordsDropped)
	}
	if r := tot.CacheHitRatio; r == nil || math.Abs(*r-8.0/12.0) > 1e-9 {
		t.Fatalf("hit ratio = %v, want 8/12", r)
	}
	if len(res.Series) != 2 || res.Series[0].Requests != 1 || res.Series[1].Requests != 19 ||
		res.Series[0].EdgesReporting != 1 || res.Series[1].EdgesReporting != 2 {
		t.Fatalf("series = %+v", res.Series)
	}
	if !res.Partial || !res.Series[1].Partial {
		t.Fatal("the current minute is open: want partial")
	}
	if len(res.TopZones) != 2 || res.TopZones[0].ZoneID != "z1" || res.TopZones[0].Requests != 15 || res.TopZones[0].Name != "z1.test" {
		t.Fatalf("top zones = %+v", res.TopZones)
	}

	z1 := mustZone(t, a, "z1", AnalyticsQuery{Since: 2 * time.Minute}, now)
	if z1.Totals.Requests != 15 || z1.EdgesReporting != 2 || z1.Series[1].EdgesReporting != 2 || z1.Series[0].EdgesReporting != 1 {
		t.Fatalf("z1 = %+v", z1)
	}
	z2 := mustZone(t, a, "z2", AnalyticsQuery{Since: 2 * time.Minute}, now)
	if z2.Totals.Requests != 5 || z2.EdgesReporting != 1 || z2.Totals.CacheHitRatio != nil {
		t.Fatalf("z2 = %+v", z2)
	}

	// Two minutes later the minute is closed: not partial any more.
	later := now.Add(2 * time.Minute)
	a.collect(bg, nil, later)
	res = mustPlatform(t, a, AnalyticsQuery{Since: 4 * time.Minute, Until: time.Minute}, later)
	if res.Partial || res.Totals.Requests != 20 || len(res.Series) != 3 {
		t.Fatalf("closed range: partial %v, totals %+v, series %d", res.Partial, res.Totals.Traffic, len(res.Series))
	}
	// A 5-minute step folds the minutes.
	res = mustPlatform(t, a, AnalyticsQuery{Since: 5 * time.Minute, Step: 5 * time.Minute}, later)
	if len(res.Series) != 1 || res.Series[0].Requests != 20 || res.Series[0].EdgesReporting != 2 {
		t.Fatalf("5m series = %+v", res.Series)
	}
}

func TestAnalyticsDedup(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	s := sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 3}))
	raw := encode(t, s)

	a.collect(bg, []configsync.EdgeState{edge("e1", base.Add(15*time.Second), raw)}, now)
	// Same report again (no new Reported): not even looked at.
	a.collect(bg, []configsync.EdgeState{edge("e1", base.Add(15*time.Second), raw)}, now)
	// A state report re-sends the same summary.
	a.collect(bg, []configsync.EdgeState{edge("e1", base.Add(20*time.Second), raw)}, now)
	// The same interval encoded differently (e.g. by a restarted encoder).
	s.Errors = map[string]uint64{"x": 1}
	a.collect(bg, []configsync.EdgeState{edge("e1", base.Add(25*time.Second), encode(t, s))}, now)

	res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now)
	if res.Totals.Requests != 3 || res.Totals.Summaries != 1 || res.Ingestion.Duplicates != 2 || res.Ingestion.Summaries != 1 {
		t.Fatalf("requests %d summaries %d ingestion %+v", res.Totals.Requests, res.Totals.Summaries, res.Ingestion)
	}
	// Another edge reporting the same interval is not a duplicate.
	a.collect(bg, []configsync.EdgeState{edge("e2", base.Add(25*time.Second), raw)}, now)
	if res = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now); res.Totals.Requests != 6 || res.EdgesReporting != 2 {
		t.Fatalf("second edge: %+v", res.Totals.Traffic)
	}
	// A dead edge is not looked at.
	dead := edge("e3", base.Add(25*time.Second), raw)
	dead.Live = false
	a.collect(bg, []configsync.EdgeState{dead}, now)
	if res = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now); res.Totals.Requests != 6 {
		t.Fatalf("dead edge counted: %+v", res.Totals.Traffic)
	}
}

func TestAnalyticsLateAndFuture(t *testing.T) {
	a := newTestAnalytics(t, 10*time.Minute)
	now := base.Add(50 * time.Second)
	late := sum(base.Add(-10*time.Minute), base.Add(-9*time.Minute-30*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
	edgeOfWindow := sum(base.Add(-9*time.Minute), base.Add(-9*time.Minute+30*time.Second), zn("z1", map[string]uint64{"2xx": 2}))
	soon := sum(base.Add(time.Minute), base.Add(2*time.Minute+59*time.Second), zn("z1", map[string]uint64{"2xx": 4}))
	future := sum(base.Add(2*time.Minute), base.Add(3*time.Minute), zn("z1", map[string]uint64{"2xx": 8}))
	a.collect(bg, []configsync.EdgeState{
		edge("late", now, encode(t, late)),
		edge("edge", now, encode(t, edgeOfWindow)),
		edge("soon", now, encode(t, soon)),
		edge("future", now, encode(t, future)),
	}, now)
	res := mustPlatform(t, a, AnalyticsQuery{Since: 10 * time.Minute}, now)
	if res.Totals.Requests != 2 || res.Ingestion.Late != 1 || res.Ingestion.Future != 1 || res.Ingestion.Summaries != 2 {
		t.Fatalf("requests %d, ingestion %+v", res.Totals.Requests, res.Ingestion)
	}
	// The summary from a clock running ahead counts once its minute comes.
	later := now.Add(2 * time.Minute)
	res = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, later)
	if res.Totals.Requests != 4 {
		t.Fatalf("ahead-of-clock summary: %d requests", res.Totals.Requests)
	}
}

func TestAnalyticsZoneOverflow(t *testing.T) {
	a := newTestAnalytics(t, 0)
	a.maxZones = 3
	now := base.Add(50 * time.Second)
	s1 := sum(base, base.Add(15*time.Second),
		zn("z1", map[string]uint64{"2xx": 5}), zn("z2", map[string]uint64{"2xx": 4}), zn("z3", map[string]uint64{"2xx": 3}),
		zn("z4", map[string]uint64{"2xx": 2}), wireZone{ID: otherZoneID, Requests: 1, Status: map[string]uint64{"2xx": 1}})
	s1.ZonesOmitted = 7
	s2 := sum(base, base.Add(15*time.Second), zn("z5", map[string]uint64{"4xx": 1}), zn("z1", map[string]uint64{"2xx": 1}))
	a.collect(bg, []configsync.EdgeState{edge("e1", now, encode(t, s1)), edge("e2", now, encode(t, s2))}, now)

	res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now)
	if res.Totals.Requests != 17 || res.ZonesFolded != 2 || res.Ingestion.ZonesFolded != 2 || res.ZonesOmitted != 7 {
		t.Fatalf("totals %d, folded %d (%d), omitted %d", res.Totals.Requests, res.ZonesFolded, res.Ingestion.ZonesFolded, res.ZonesOmitted)
	}
	got := map[string]uint64{}
	for _, z := range res.TopZones {
		got[z.ZoneID] = z.Requests
	}
	wantCounts(t, "top zones", got, map[string]uint64{"z1": 6, "z2": 4, "z3": 3, otherZoneID: 4})
	wantCounts(t, "status", res.Totals.Status, map[string]uint64{"2xx": 16, "4xx": 1})
	if z4 := mustZone(t, a, "z4", AnalyticsQuery{Since: time.Minute}, now); z4.Totals.Requests != 0 || z4.ZonesFolded != 2 {
		t.Fatalf("folded zone: %+v", z4)
	}
	// A closed minute with folded zones stays partial.
	later := now.Add(5 * time.Minute)
	a.collect(bg, nil, later)
	if res = mustPlatform(t, a, AnalyticsQuery{Since: 10 * time.Minute, Until: 2 * time.Minute}, later); !res.Partial {
		t.Fatal("folded minute: want partial")
	}
}

func TestAnalyticsTopKMerge(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	var hostsA, hostsB []wireItem
	for i := 0; i < 15; i++ {
		hostsA = append(hostsA, wireItem{Key: fmt.Sprintf("h%02d.a.test", i), Count: uint64(100 - i)})
		hostsB = append(hostsB, wireItem{Key: fmt.Sprintf("h%02d.a.test", i+10), Count: uint64(50 + i)})
	}
	sA := sum(base, base.Add(10*time.Second))
	sA.TopHosts = hostsA
	sA.TopPaths = []wireItem{{Key: "www.a.test/x", Count: 3}, {Key: "www.b.test/y", Count: 9}}
	sA.TopClientIPs = []wireItem{{Key: "192.0.2.1", Count: 4}}
	sB := sum(base, base.Add(20*time.Second))
	sB.TopHosts = hostsB
	sB.TopPaths = []wireItem{{Key: "www.a.test/x", Count: 2}, {Key: "a.test", Count: 1}}
	sB.TopClientIPs = []wireItem{{Key: "192.0.2.1", Count: 1}, {Key: "192.0.2.2", Count: 7}}
	a.collect(bg, []configsync.EdgeState{edge("a", now, encode(t, sA)), edge("b", now, encode(t, sB))}, now)

	res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now)
	if len(res.TopHosts) != analyticsTopK {
		t.Fatalf("top hosts: %d entries, want %d", len(res.TopHosts), analyticsTopK)
	}
	// h10..h14 are in both lists: their counts add up.
	if res.TopHosts[0] != (TopItem{Key: "h10.a.test", Count: 90 + 50}) || res.TopHosts[1] != (TopItem{Key: "h11.a.test", Count: 89 + 51}) {
		t.Fatalf("top hosts = %v", res.TopHosts[:3])
	}
	for i := 1; i < len(res.TopHosts); i++ {
		if res.TopHosts[i].Count > res.TopHosts[i-1].Count {
			t.Fatalf("top hosts not sorted: %v", res.TopHosts)
		}
	}
	if res.TopClientIPs[0] != (TopItem{"192.0.2.2", 7}) || res.TopClientIPs[1] != (TopItem{"192.0.2.1", 5}) {
		t.Fatalf("top IPs = %v", res.TopClientIPs)
	}
	// A zone sees the top lists under its names only (not a more specific
	// zone's), and the platform-wide IPs.
	z, err := a.zone("za", "a.test", []string{"h12.a.test"}, AnalyticsQuery{Since: time.Minute}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range z.TopHosts {
		if h.Key == "h12.a.test" || !strings.HasSuffix(h.Key, ".a.test") {
			t.Fatalf("zone top hosts include %q", h.Key)
		}
	}
	if len(z.TopPaths) != 2 || z.TopPaths[0] != (TopItem{"www.a.test/x", 5}) || z.TopPaths[1] != (TopItem{"a.test", 1}) {
		t.Fatalf("zone top paths = %v", z.TopPaths)
	}
	if len(z.TopClientIPs) != 2 || z.TopClientIPsScope != ScopePlatform || z.UniqueVisitors.Scope != ScopePlatform {
		t.Fatalf("zone IPs = %v (%s)", z.TopClientIPs, z.TopClientIPsScope)
	}

	// A bucket list is pruned to bucketTopKeep keys past bucketTopPrune.
	var many []wireItem
	for i := 0; i < maxSummaryTopItems; i++ {
		many = append(many, wireItem{Key: fmt.Sprintf("k%03d", i), Count: 1})
	}
	for i := 0; i < bucketTopPrune/maxSummaryTopItems+1; i++ {
		s := sum(base.Add(time.Duration(i)*time.Second), base.Add(time.Duration(i+1)*time.Second))
		for j := range many {
			many[j].Key = fmt.Sprintf("k%d-%03d", i, j)
		}
		s.TopHosts = many
		a.collect(bg, []configsync.EdgeState{edge("p", now.Add(time.Duration(i)*time.Millisecond), encode(t, s))}, now)
	}
	a.mu.RLock()
	n := len(a.buckets[minuteOf(base)].hosts)
	a.mu.RUnlock()
	if n > bucketTopPrune {
		t.Fatalf("bucket top list holds %d keys, limit %d", n, bucketTopPrune)
	}
}

func TestAnalyticsPartial(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(10 * time.Minute)
	trunc := sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
	trunc.Truncated = true
	ok := sum(base.Add(time.Minute), base.Add(time.Minute+15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
	a.collect(bg, []configsync.EdgeState{edge("a", now, encode(t, trunc)), edge("b", now, encode(t, ok))}, now)

	res := mustPlatform(t, a, AnalyticsQuery{Since: 11 * time.Minute, Until: 9 * time.Minute}, now)
	if !res.Partial || !res.Series[0].Partial || res.Series[1].Partial || res.Totals.Requests != 2 {
		t.Fatalf("partial = %v, series %v %v", res.Partial, res.Series[0].Partial, res.Series[1].Partial)
	}
	if res = mustPlatform(t, a, AnalyticsQuery{Since: 10 * time.Minute, Until: 9 * time.Minute}, now); res.Partial || res.Totals.Requests != 1 {
		t.Fatal("complete minute reported partial")
	}
	// A rejected summary marks the current minute lossy.
	a.collect(bg, []configsync.EdgeState{edge("c", now, []byte(`{"schema":2}`))}, now)
	later := now.Add(5 * time.Minute)
	a.collect(bg, nil, later)
	if res = mustPlatform(t, a, AnalyticsQuery{Since: 6 * time.Minute, Until: 5 * time.Minute}, later); !res.Partial || res.Ingestion.SchemaRejected != 1 {
		t.Fatalf("after a rejected summary: partial %v, ingestion %+v", res.Partial, res.Ingestion)
	}
}

func TestAnalyticsWindowEviction(t *testing.T) {
	a := newTestAnalytics(t, 5*time.Minute)
	now := base.Add(50 * time.Second)
	a.collect(bg, []configsync.EdgeState{edge("e1", now, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 2}))))}, now)
	idx := a.edges["e1"].idx

	at := func(d time.Duration) *PlatformAnalytics {
		return mustPlatform(t, a, AnalyticsQuery{Since: 5 * time.Minute}, now.Add(d))
	}
	if r := at(4 * time.Minute); r.Totals.Requests != 2 {
		t.Fatalf("within the window: %d requests", r.Totals.Requests)
	}
	// The edge stops reporting; its minute leaves the window.
	a.collect(bg, nil, now.Add(5*time.Minute))
	a.mu.RLock()
	nb := len(a.buckets)
	a.mu.RUnlock()
	if r := at(5 * time.Minute); r.Totals.Requests != 0 || nb != 0 {
		t.Fatalf("after the window: %d requests, %d buckets", r.Totals.Requests, nb)
	}
	if _, ok := a.edges["e1"]; ok {
		t.Fatal("edge e1 still tracked after its data left the window")
	}
	// Its index is reused by the next edge.
	later := now.Add(6 * time.Minute)
	a.collect(bg, []configsync.EdgeState{edge("e2", later, encode(t, sum(later.Add(-10*time.Second), later, zn("z1", map[string]uint64{"2xx": 1}))))}, later)
	if a.edges["e2"].idx != idx {
		t.Fatalf("index %d not reused (got %d)", idx, a.edges["e2"].idx)
	}
	// A query beyond the window is refused.
	if _, err := a.platform(AnalyticsQuery{Since: 6 * time.Minute}, later); !isParamErr(err, "since") {
		t.Fatalf("since beyond the window: %v", err)
	}
	// The clock stepping back drops buckets ahead of it.
	a.collect(bg, nil, base.Add(-time.Hour))
	a.mu.RLock()
	nb = len(a.buckets)
	a.mu.RUnlock()
	if nb != 0 {
		t.Fatalf("%d buckets kept after the clock stepped back", nb)
	}
}

func TestAnalyticsEdgeLimits(t *testing.T) {
	a := newTestAnalytics(t, 0)
	a.maxEdges, a.maxEdgePairs = 2, 2
	now := base.Add(50 * time.Second)
	raw := encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1})))
	a.collect(bg, []configsync.EdgeState{edge("e1", now, raw), edge("e2", now, raw), edge("e3", now, raw)}, now)
	res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now)
	if res.Ingestion.EdgesOverflow != 1 || res.Totals.Requests != 2 || res.EdgesReporting != 2 {
		t.Fatalf("edge overflow: %+v, requests %d", res.Ingestion, res.Totals.Requests)
	}
	// A third (zone, edge) pair exceeds the budget: counted, zone edge
	// count is a lower bound and the minute partial.
	raw2 := encode(t, sum(base.Add(15*time.Second), base.Add(30*time.Second), zn("z2", map[string]uint64{"2xx": 1})))
	a.collect(bg, []configsync.EdgeState{edge("e1", now.Add(time.Second), raw2)}, now)
	a.collect(bg, nil, now.Add(5*time.Minute))
	res = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now.Add(5*time.Minute))
	z := mustZone(t, a, "z2", AnalyticsQuery{Since: 6 * time.Minute}, now.Add(5*time.Minute))
	if res.Ingestion.EdgePairsDropped != 1 || z.Totals.Requests != 1 || z.EdgesReporting != 0 || !z.Partial {
		t.Fatalf("pair budget: %+v, zone %+v", res.Ingestion, z)
	}
}

func TestAnalyticsRejects(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	good := sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
	neg := encode(t, good)
	neg = []byte(strings.Replace(string(neg), `"zones_omitted":0`, `"zones_omitted":-1`, 1))
	backwards := good
	backwards.Start, backwards.End = good.End, good.Start
	cases := []struct {
		name string
		raw  []byte
	}{
		{"schema", []byte(`{"schema":2,"start":"2026-12-07T10:00:00Z","end":"2026-12-07T10:00:15Z"}`)},
		{"no schema", []byte(`{"requests":1}`)},
		{"not json", []byte(`{"schema":1,`)},
		{"wrong type", []byte(`{"schema":1,"start":"2026-12-07T10:00:00Z","end":"2026-12-07T10:00:15Z","requests":-1}`)},
		{"no end", []byte(`{"schema":1,"start":"2026-12-07T10:00:00Z"}`)},
		{"backwards", encode(t, backwards)},
		{"negative omitted", neg},
		{"oversize", append([]byte(`{"schema":1,"pad":"`), append([]byte(strings.Repeat("x", maxSummaryBytes)), `"}`...)...)},
	}
	var states []configsync.EdgeState
	for i, c := range cases {
		states = append(states, edge(fmt.Sprintf("e%d", i), now, c.raw))
	}
	a.collect(bg, states, now)
	// Each rejected summary is reported again: not counted twice.
	for i := range states {
		states[i].Reported = states[i].Reported.Add(time.Second)
	}
	a.collect(bg, states, now)

	st := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now).Ingestion
	if st.SchemaRejected != 2 || st.Malformed != 5 || st.Oversize != 1 || st.Duplicates != uint64(len(cases)) || st.Summaries != 0 {
		t.Fatalf("ingestion = %+v", st)
	}
}

// ---- visitors -----------------------------------------------------------------------

// testHash is the telemetry key hash (FNV-1a 64, MurmurHash3 fmix64).
func testHash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// sketch returns the registers of keys prefix0..prefix(n-1), as the edge
// would build them.
func sketch(prefix string, n int) []uint8 {
	reg := make([]uint8, hllM)
	for i := 0; i < n; i++ {
		x := testHash(fmt.Sprintf("%s%d", prefix, i))
		idx := x >> hllQ
		r := uint8(min(bits.LeadingZeros64(x<<hllP), hllQ) + 1)
		reg[idx] = max(reg[idx], r)
	}
	return reg
}

// encodeSketch is the telemetry HyperLogLog encoding (sparse below a
// quarter of the registers set) in base64.
func encodeSketch(reg []uint8) string {
	nz := 0
	for _, r := range reg {
		if r != 0 {
			nz++
		}
	}
	b := []byte{'H', 'L', 1, hllP}
	if nz < hllM/4 {
		b = append(b, 1)
		b = binary.AppendUvarint(b, uint64(nz))
		prev := 0
		for i, r := range reg {
			if r != 0 {
				b = binary.AppendUvarint(b, uint64(i-prev))
				b = append(b, r)
				prev = i
			}
		}
	} else {
		b = append(b, 0)
		b = append(b, reg...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestAnalyticsVisitors(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	// Edge A saw u0..u2999 (sparse encoding), edge B u2000..u7999 (dense):
	// 8000 distinct visitors in all.
	regA := sketch("u", 3000)
	regB := make([]uint8, hllM)
	for i := 2000; i < 8000; i++ {
		x := testHash(fmt.Sprintf("u%d", i))
		idx := x >> hllQ
		regB[idx] = max(regB[idx], uint8(min(bits.LeadingZeros64(x<<hllP), hllQ)+1))
	}
	sA := sum(base, base.Add(15*time.Second))
	encA, encB := encodeSketch(regA), encodeSketch(regB)
	sA.Visitors, sA.UniqueVisitors = &encA, estimateHLL(regA)
	sB := sum(base, base.Add(30*time.Second))
	sB.Visitors, sB.UniqueVisitors = &encB, estimateHLL(regB)
	a.collect(bg, []configsync.EdgeState{edge("a", now, encode(t, sA)), edge("b", now, encode(t, sB))}, now)

	v := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now).Totals.UniqueVisitors
	union := make([]uint8, hllM)
	mergeHLL(union, regA)
	mergeHLL(union, regB)
	if v.Method != VisitorsHLL || v.Estimate != estimateHLL(union) || math.Abs(float64(v.Estimate)-8000) > 8000*0.03 {
		t.Fatalf("visitors = %+v, want the union's estimate %d (about 8000)", v, estimateHLL(union))
	}
	if e := estimateHLL(sketch("u", 3000)); math.Abs(float64(e)-3000) > 3000*0.03 {
		t.Fatalf("estimate of 3000 keys = %d", e)
	}

	// A summary without a sketch (shed for size) or with a broken one adds
	// its own estimate: an approximate upper bound.
	sC := sum(base, base.Add(45*time.Second))
	sC.UniqueVisitors = 100
	bad := base64.StdEncoding.EncodeToString([]byte{'H', 'L', 1, 12, 0})
	sD := sum(base.Add(time.Second), base.Add(46*time.Second))
	sD.Visitors, sD.UniqueVisitors = &bad, 50
	a.collect(bg, []configsync.EdgeState{edge("c", now, encode(t, sC)), edge("d", now, encode(t, sD))}, now)
	res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now)
	v = res.Totals.UniqueVisitors
	if v.Method != VisitorsUpperBound || v.Estimate != estimateHLL(union)+150 || res.Ingestion.SketchErrors != 1 {
		t.Fatalf("visitors = %+v, sketch errors %d", v, res.Ingestion.SketchErrors)
	}
	if p := res.Series[0].UniqueVisitors; p == nil || *p != v {
		t.Fatalf("series visitors = %v", p)
	}
}

func TestDecodeHLL(t *testing.T) {
	dense := append([]byte{'H', 'L', 1, hllP, 0}, make([]byte, hllM)...)
	tooHigh := append([]byte(nil), dense...)
	tooHigh[5+7] = hllMaxR + 1
	cases := []struct {
		name string
		b    []byte
		ok   bool
	}{
		{"dense empty", dense, true},
		{"sparse", []byte{'H', 'L', 1, hllP, 1, 2, 3, 5, 4, 1}, true},
		{"sparse empty", []byte{'H', 'L', 1, hllP, 1, 0}, true},
		{"short", []byte{'H', 'L', 1}, false},
		{"magic", []byte{'X', 'L', 1, hllP, 1, 0}, false},
		{"version", []byte{'H', 'L', 2, hllP, 1, 0}, false},
		{"precision", []byte{'H', 'L', 1, 12, 1, 0}, false},
		{"encoding", []byte{'H', 'L', 1, hllP, 2}, false},
		{"dense short", dense[:len(dense)-1], false},
		{"register too high", tooHigh, false},
		{"sparse zero register", []byte{'H', 'L', 1, hllP, 1, 1, 3, 0}, false},
		{"sparse repeat index", []byte{'H', 'L', 1, hllP, 1, 2, 3, 5, 0, 1}, false},
		{"sparse out of range", append([]byte{'H', 'L', 1, hllP, 1, 1}, append(binary.AppendUvarint(nil, hllM), 1)...), false},
		{"sparse count too big", []byte{'H', 'L', 1, hllP, 1, 9, 3, 5}, false},
		{"sparse trailing", []byte{'H', 'L', 1, hllP, 1, 1, 3, 5, 7}, false},
		{"sparse huge delta", append([]byte{'H', 'L', 1, hllP, 1, 2, 3, 5}, append(binary.AppendUvarint(nil, math.MaxUint64), 1)...), false},
	}
	for _, c := range cases {
		sk, ok := decodeHLL(c.b)
		if ok != c.ok || (ok && sk == nil) {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.ok)
		}
	}
	sk, _ := decodeHLL([]byte{'H', 'L', 1, hllP, 1, 2, 3, 5, 4, 1})
	if reg := registers(sk); reg[3] != 5 || reg[7] != 1 {
		t.Fatalf("sparse registers: reg[3]=%d reg[7]=%d", reg[3], reg[7])
	}
	// A sparse sketch stays sparse: a few bytes, not 16 KiB of registers.
	if sk.dense != nil || len(sk.sparse) != 2 {
		t.Fatalf("sparse sketch decoded to %d dense registers, %d sparse", len(sk.dense), len(sk.sparse))
	}
	sk, _ = decodeHLL(dense)
	if len(sk.dense) != hllM {
		t.Fatalf("dense sketch: %d registers", len(sk.dense))
	}
}

// registers returns the dense registers of a decoded sketch.
func registers(sk *hllSketch) []uint8 {
	reg := make([]uint8, hllM)
	sk.mergeInto(reg)
	return reg
}

// ---- query parameters ------------------------------------------------------------------

func isParamErr(err error, field string) bool {
	var pe *AnalyticsParamError
	return errors.As(err, &pe) && pe.Field == field
}

func TestAnalyticsQueryParams(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	cases := []struct {
		since, until, step string
		field              string // "" = valid
		points             int
	}{
		{"", "", "", "", 15},
		{"15m", "0m", "1m", "", 15},
		{"1h", "", "15m", "", 4},
		{"60m", "30m", "5m", "", 6},
		{"1m", "", "", "", 1},
		{"61m", "", "", "since", 0},
		{"2h", "", "", "since", 0},
		{"0m", "", "", "since", 0},
		{"-5m", "", "", "since", 0},
		{"90s", "", "", "since", 0},
		{"abc", "", "", "since", 0},
		{"15m", "15m", "", "until", 0},
		{"15m", "20m", "", "until", 0},
		{"15m", "x", "", "until", 0},
		{"15m", "", "2m", "step", 0},
		{"15m", "", "0m", "step", 0},
		{"15m", "", "1h", "step", 0},
		{"14m", "", "5m", "step", 0},
		{"20m", "6m", "5m", "step", 0},
	}
	for _, c := range cases {
		q, err := ParseAnalyticsQuery(c.since, c.until, c.step)
		var res *PlatformAnalytics
		if err == nil {
			res, err = a.platform(q, now)
		}
		switch {
		case c.field == "" && err != nil:
			t.Errorf("%q %q %q: %v", c.since, c.until, c.step, err)
		case c.field != "" && !isParamErr(err, c.field):
			t.Errorf("%q %q %q: err = %v, want a %s error", c.since, c.until, c.step, err, c.field)
		case c.field == "" && len(res.Series) != c.points:
			t.Errorf("%q %q %q: %d points, want %d", c.since, c.until, c.step, len(res.Series), c.points)
		}
	}
	// A window shorter than 15m is the default range.
	small := newTestAnalytics(t, 5*time.Minute)
	if res, err := small.platform(AnalyticsQuery{}, now); err != nil || len(res.Series) != 5 || res.Window != "5m" {
		t.Fatalf("short window default: %v, %+v", err, res)
	}
}

func TestAnalyticsOptions(t *testing.T) {
	for _, o := range []Options{
		{AnalyticsWindow: 30 * time.Second},
		{AnalyticsWindow: 90 * time.Second},
		{AnalyticsWindow: 4 * time.Hour},
		{AnalyticsWindow: -time.Minute},
		{AnalyticsInterval: 2 * time.Minute},
		{AnalyticsInterval: 16 * time.Second},
	} {
		if _, err := newAnalytics(o); err == nil {
			t.Errorf("newAnalytics(%+v) succeeded", o)
		}
	}
	a, err := newAnalytics(Options{AnalyticsInterval: -1})
	if err != nil || a.interval >= 0 || a.window != 60 {
		t.Fatalf("disabled collector: %v %+v", err, a)
	}
}

// ---- failures --------------------------------------------------------------------------

func TestAnalyticsRecoversPanics(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	// A decoder that breaks an invariant (decoded OK without data) makes
	// ingestion panic: the panic is recovered, counted and the minute is
	// lossy.
	a.decode = func([]byte) (*summaryData, decodeFailure) { return nil, decodeOK }
	a.collect(bg, []configsync.EdgeState{edge("e1", now, []byte(`{}`))}, now)
	a.decode = safeDecode
	a.recovered("test", "boom", now)
	a.collect(bg, nil, now.Add(5*time.Minute))
	res := mustPlatform(t, a, AnalyticsQuery{Since: 10 * time.Minute, Until: 2 * time.Minute}, now.Add(5*time.Minute))
	if res.Ingestion.Panics != 2 || !res.Partial {
		t.Fatalf("panics = %d, partial %v", res.Ingestion.Panics, res.Partial)
	}
	// The aggregator keeps working afterwards.
	a.collect(bg, []configsync.EdgeState{edge("e2", now, encode(t, sum(base, base.Add(time.Second), zn("z1", map[string]uint64{"2xx": 1}))))}, now)
	if res = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now); res.Totals.Requests != 1 {
		t.Fatalf("after a panic: %d requests", res.Totals.Requests)
	}
}

func FuzzDecodeSummary(f *testing.F) {
	enc := base64.StdEncoding.EncodeToString([]byte{'H', 'L', 1, hllP, 1, 2, 3, 5, 4, 1})
	s := sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 3, "bogus": 1}))
	s.Visitors = &enc
	seed, _ := json.Marshal(s)
	f.Add(seed)
	f.Add([]byte(`{"schema":1,"start":"2026-12-07T10:00:00Z","end":"2026-12-07T10:00:15Z","zones":[{"id":"\xff\xfe"}],"top_hosts":[{"key":"","count":1}]}`))
	f.Add([]byte(`{"schema":1,"visitors":"SEwBDgA="}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		sd, fail := decodeSummary(raw)
		if fail != decodeOK {
			if sd != nil {
				t.Fatal("failure with data")
			}
			return
		}
		if sd.end.Before(sd.start) {
			t.Fatal("end before start")
		}
		for _, z := range sd.zones {
			if len(z.id) > maxAnalyticsKey || len(z.name) > maxAnalyticsKey {
				t.Fatal("key not clipped")
			}
		}
		if v := sd.visitors; v != nil {
			if (v.dense != nil && len(v.dense) != hllM) || (v.dense == nil && len(v.sparse) > hllM) {
				t.Fatal("sketch of the wrong size")
			}
			for _, r := range v.sparse {
				if r.idx >= hllM {
					t.Fatal("sparse register out of range")
				}
			}
		}
		if len(sd.zones) > maxWireZones {
			t.Fatal("more zones than an edge lists")
		}
		a := newTestAnalytics(t, 0)
		a.collect(bg, []configsync.EdgeState{edge("e", sd.end, raw)}, sd.end)
	})
}

func TestClipKey(t *testing.T) {
	long := strings.Repeat("é", 200) // 400 bytes
	got := clipKey(long, maxAnalyticsKey)
	if len(got) != maxAnalyticsKey || !strings.HasPrefix(long, got) {
		t.Fatalf("clipKey: %d bytes", len(got))
	}
	odd := "x" + long
	if got = clipKey(odd, maxAnalyticsKey); len(got) != maxAnalyticsKey-1 {
		t.Fatalf("clipKey split a rune: %d bytes", len(got))
	}
}

// ---- service wiring ----------------------------------------------------------------------

func TestServiceAnalytics(t *testing.T) {
	clk := &fakeClock{t: base.Add(50 * time.Second)}
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	svc, err := New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now, AnalyticsInterval: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{svc: svc, store: st, hub: hub}
	z := e.zone(t, "a.test")
	raw := encode(t, sum(base, base.Add(15*time.Second), wireZone{ID: z.ID, Name: "a.test", Requests: 4, Status: map[string]uint64{"2xx": 4}}))
	if err := hub.Report(context.Background(), configsync.Status{EdgeID: "e1", Reported: base.Add(15 * time.Second), Summary: raw}); err != nil {
		t.Fatal(err)
	}
	e.run(t) // the collector loop picks the report up
	ctx := context.Background()
	waitFor(t, 5*time.Second, "the analytics collector", func() bool {
		res, err := svc.Analytics(ctx, AnalyticsQuery{Since: time.Minute})
		return err == nil && res.Totals.Requests == 4
	})
	za, err := svc.ZoneAnalytics(ctx, z.ID, AnalyticsQuery{Since: time.Minute})
	if err != nil || za.Totals.Requests != 4 || za.Name != "a.test" || za.EdgesReporting != 1 {
		t.Fatalf("ZoneAnalytics = %+v, %v", za, err)
	}
	if _, err := svc.ZoneAnalytics(ctx, "nope", AnalyticsQuery{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown zone: %v", err)
	}
	if _, err := svc.ZoneAnalytics(ctx, z.ID, AnalyticsQuery{Step: 2 * time.Minute}); !isParamErr(err, "step") {
		t.Fatalf("bad step: %v", err)
	}
	// Repeated passes over the same report count it once.
	svc.CollectAnalytics()
	svc.CollectAnalytics()
	if res, _ := svc.Analytics(ctx, AnalyticsQuery{Since: time.Minute}); res.Totals.Requests != 4 || res.Ingestion.Summaries != 1 {
		t.Fatalf("after more passes: %+v", res.Ingestion)
	}
}
