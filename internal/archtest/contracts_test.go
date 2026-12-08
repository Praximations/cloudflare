package archtest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/store"
)

// Cross-package contract tests: each builds data with one side's public
// API and checks that the other side reads it the same way, so a change of
// the wire format on either side breaks here.

// contractClock is a manual clock shared by the edge collector, the Hub and
// the control plane.
type contractClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *contractClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *contractClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type analyticsContract struct {
	clk *contractClock
	svc *control.Service
	hub *configsync.Hub
}

func newAnalyticsContract(t *testing.T) *analyticsContract {
	t.Helper()
	clk := &contractClock{t: time.Date(2026, 12, 7, 10, 0, 5, 0, time.UTC)}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quiet, Now: clk.Now})
	svc, err := control.New(control.Options{
		Store: st, Hub: hub, Logger: quiet, Now: clk.Now,
		Platform: compile.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone: "platform.test",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &analyticsContract{clk: clk, svc: svc, hub: hub}
}

// newCollector returns an edge telemetry collector on the shared clock
// whose log sink blocks until the test ends, with a queue of one record,
// so that records are dropped (and counted in the summary).
func (c *analyticsContract) newCollector(t *testing.T) *telemetry.Collector {
	t.Helper()
	release := make(chan struct{})
	col := telemetry.NewCollector(telemetry.Options{
		Now: c.clk.Now, SampleRate: 1, QueueSize: 1,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		LogSink: func(telemetry.Record) { <-release },
	})
	t.Cleanup(func() {
		close(release)
		col.Close()
	})
	return col
}

// report sends s as edge edgeID's status summary and runs one analytics
// pass.
func (c *analyticsContract) report(t *testing.T, edgeID string, s telemetry.Summary) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.hub.Report(context.Background(), configsync.Status{EdgeID: edgeID, Reported: c.clk.Now(), Summary: raw}); err != nil {
		t.Fatal(err)
	}
	c.svc.CollectAnalytics()
}

func observe(col *telemetry.Collector, zoneID, zone, host, path, ip string, status int, cache string, bytes int64, mutate func(*reqctx.Info)) {
	info := &reqctx.Info{ID: "r", ConfigRev: 7, Host: host, ZoneID: zoneID, ZoneName: zone, CacheStatus: cache}
	if ip != "" {
		info.ClientIP = netip.MustParseAddr(ip)
	}
	if mutate != nil {
		mutate(info)
	}
	r := &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}}
	col.ObserveRequest(r, info, status, bytes, time.Millisecond)
}

func decision(phase, action string, simulated bool) func(*reqctx.Info) {
	return func(i *reqctx.Info) {
		i.AddDecision(reqctx.Decision{Phase: phase, RuleID: "rule-" + action, Action: action, Simulated: simulated, ConfigRev: i.ConfigRev})
	}
}

func wantMap(t *testing.T, what string, got, want map[string]uint64) {
	t.Helper()
	n := 0
	for k, v := range want {
		if v == 0 {
			continue
		}
		n++
		if got[k] != v {
			t.Errorf("%s = %v, want %v", what, got, want)
			return
		}
	}
	if len(got) != n {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func wantItems(t *testing.T, what string, got []control.TopItem, want []telemetry.Item) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s = %v, want %v", what, got, want)
		return
	}
	for i := range want {
		if got[i].Key != want[i].Key || got[i].Count != want[i].Count {
			t.Errorf("%s = %v, want %v", what, got, want)
			return
		}
	}
}

// TestTelemetrySummaryContract checks that control-plane analytics decodes
// the summary the edge's telemetry collector produces (contract C5): the
// same totals, per-zone breakdowns, top lists, DNS counts, error codes,
// dropped records and the same unique-visitor estimate from the merged
// HyperLogLog sketch.
func TestTelemetrySummaryContract(t *testing.T) {
	c := newAnalyticsContract(t)
	ctx := context.Background()
	za, _, err := c.svc.CreateZone(ctx, "a.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	zb, _, err := c.svc.CreateZone(ctx, "b.test", nil)
	if err != nil {
		t.Fatal(err)
	}

	col := c.newCollector(t)
	for i := 0; i < 300; i++ { // 300 distinct visitors
		observe(col, za.ID, "a.test", "www.a.test", fmt.Sprintf("/p%d", i%7), fmt.Sprintf("198.51.100.%d", i%250), 200, "HIT", 1000, nil)
		if i%250 >= 200 {
			observe(col, za.ID, "a.test", "www.a.test", "/", fmt.Sprintf("2001:db8::%x", i), 200, "MISS", 10, nil)
		}
	}
	observe(col, za.ID, "a.test", "api.a.test", "/v1", "192.0.2.1", 403, "", 0, decision("firewall", "block", false))
	observe(col, za.ID, "a.test", "api.a.test", "/v1", "192.0.2.1", 200, "STALE", 5, decision("firewall_managed", "challenge", true))
	observe(col, za.ID, "a.test", "api.a.test", "/v1", "192.0.2.2", 200, "REVALIDATED", 5, decision("ratelimit", "rate_limit", false))
	observe(col, zb.ID, "b.test", "b.test", "/", "192.0.2.3", 502, "BYPASS", 0, func(i *reqctx.Info) { i.EdgeError = "origin_timeout" })
	observe(col, zb.ID, "b.test", "b.test", "/x", "192.0.2.3", 304, "EXPIRED", 0, decision("cache", "cache", false))
	observe(col, zb.ID, "b.test", "b.test", "/x", "192.0.2.4", 101, "SOMETHING", 0, decision("firewall", "skip", false))
	observe(col, "", "", "unknown.test", "/", "192.0.2.5", 421, "", 0, func(i *reqctx.Info) { i.EdgeError = "unknown_host" })
	col.ObserveDNS("a.test", 0, time.Millisecond)
	col.ObserveDNS("a.test", 3, time.Millisecond)
	col.ObserveDNS("", 5, time.Millisecond)
	col.ObserveDNS("b.test", 16, time.Millisecond)

	c.clk.Advance(15 * time.Second)
	s := col.Rotate()
	if s.Visitors == nil || s.UniqueVisitors < 290 || s.Dropped == 0 || len(s.Zones) != 3 || s.Truncated {
		t.Fatalf("unexpected edge summary: visitors %v (%d), dropped %d, %d zones, truncated %v",
			s.Visitors != nil, s.UniqueVisitors, s.Dropped, len(s.Zones), s.Truncated)
	}
	c.report(t, "edge-1", s)

	res, err := c.svc.Analytics(ctx, control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if in := res.Ingestion; in.Summaries != 1 || in.SchemaRejected+in.Malformed+in.Oversize+in.SketchErrors+in.Gaps+in.Panics != 0 {
		t.Fatalf("ingestion = %+v", in)
	}
	tot := res.Totals
	if tot.Requests != s.Requests || tot.Bytes != s.Bytes || tot.RecordsDropped != s.Dropped || tot.DNS.Queries != s.DNS.Queries {
		t.Errorf("totals: requests %d/%d bytes %d/%d dropped %d/%d dns %d/%d",
			tot.Requests, s.Requests, tot.Bytes, s.Bytes, tot.RecordsDropped, s.Dropped, tot.DNS.Queries, s.DNS.Queries)
	}
	if tot.UniqueVisitors.Estimate != s.UniqueVisitors || tot.UniqueVisitors.Method != control.VisitorsHLL {
		t.Errorf("unique visitors = %+v, edge estimate %d", tot.UniqueVisitors, s.UniqueVisitors)
	}
	wantMap(t, "errors", tot.Errors, s.Errors)
	wantMap(t, "dns rcodes", tot.DNS.RCodes, s.DNS.RCodes)
	var status, cache, decisions, simulated map[string]uint64
	for _, z := range s.Zones {
		status = addMap(status, z.Status)
		cache = addMap(cache, z.Cache)
		decisions = addMap(decisions, z.Decisions)
		simulated = addMap(simulated, z.Simulated)
	}
	wantMap(t, "status", tot.Status, status)
	wantMap(t, "cache", tot.Cache, cache)
	wantMap(t, "decisions", tot.Decisions, decisions)
	wantMap(t, "simulated", tot.Simulated, simulated)
	wantItems(t, "top hosts", res.TopHosts, s.TopHosts)
	wantItems(t, "top paths", res.TopPaths, s.TopPaths)
	wantItems(t, "top client IPs", res.TopClientIPs, s.TopClientIPs)
	if res.EdgesReporting != 1 || res.ZonesOmitted != 0 {
		t.Errorf("edges %d, zones omitted %d", res.EdgesReporting, res.ZonesOmitted)
	}

	top := map[string]control.ZoneTraffic{}
	for _, z := range res.TopZones {
		top[z.ZoneID] = z
	}
	for _, z := range s.Zones {
		if got := top[z.ID]; got.Requests != z.Requests || got.Bytes != z.Bytes || got.Name != z.Name {
			t.Errorf("zone %q: %+v, edge %+v", z.ID, got, z)
		}
		if z.ID == "" {
			continue
		}
		zr, err := c.svc.ZoneAnalytics(ctx, z.ID, control.AnalyticsQuery{Since: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if zr.Totals.Requests != z.Requests || zr.Totals.Bytes != z.Bytes || zr.EdgesReporting != 1 {
			t.Errorf("zone %s analytics: %+v, edge %+v", z.Name, zr.Totals, z)
		}
		wantMap(t, z.Name+" status", zr.Totals.Status, z.Status)
		wantMap(t, z.Name+" cache", zr.Totals.Cache, z.Cache)
		wantMap(t, z.Name+" decisions", zr.Totals.Decisions, z.Decisions)
		wantMap(t, z.Name+" simulated", zr.Totals.Simulated, z.Simulated)
	}
}

// TestTelemetrySummaryContractFolds checks the fields that report folded
// and shed detail: ZonesOmitted with the "__other__" zone, and Truncated.
func TestTelemetrySummaryContractFolds(t *testing.T) {
	c := newAnalyticsContract(t)
	ctx := context.Background()
	col := c.newCollector(t)
	for i := 0; i < 105; i++ { // the edge lists 100 zones per summary
		for j := 0; j <= i%3; j++ {
			observe(col, fmt.Sprintf("zone-%03d", i), fmt.Sprintf("z%03d.test", i), fmt.Sprintf("z%03d.test", i), "/", "192.0.2.1", 200, "", 1, nil)
		}
	}
	c.clk.Advance(15 * time.Second)
	s := col.Rotate()
	other := s.Zones[len(s.Zones)-1]
	if s.ZonesOmitted != 5 || other.ID != telemetry.OtherZoneID {
		t.Fatalf("edge summary: %d zones omitted, last zone %q", s.ZonesOmitted, other.ID)
	}
	c.report(t, "edge-1", s)
	res, err := c.svc.Analytics(ctx, control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.ZonesOmitted != uint64(s.ZonesOmitted) || res.Totals.Requests != s.Requests {
		t.Fatalf("zones omitted %d, requests %d; edge %d, %d", res.ZonesOmitted, res.Totals.Requests, s.ZonesOmitted, s.Requests)
	}
	found := false
	for _, z := range res.TopZones {
		if z.ZoneID == telemetry.OtherZoneID {
			found = z.Requests == other.Requests
		}
	}
	if !found {
		t.Fatalf("top zones lack %q with %d requests: %+v", telemetry.OtherZoneID, other.Requests, res.TopZones)
	}

	// A truncated summary makes its minute partial even once it is closed.
	c.clk.Advance(time.Second)
	s2 := col.Rotate()
	s2.Truncated = true
	c.report(t, "edge-2", s2)
	c.clk.Advance(5 * time.Minute)
	c.svc.CollectAnalytics() // a pass after the minutes closed: partial only for the truncation
	res, err = c.svc.Analytics(ctx, control.AnalyticsQuery{Since: 10 * time.Minute, Until: 2 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Partial || res.EdgesReporting != 2 {
		t.Fatalf("truncated summary: partial %v, edges %d", res.Partial, res.EdgesReporting)
	}
}

// TestTelemetrySummaryContractLabels exercises every label the edge counts
// by name (each action enforced and simulated, an unknown action, every
// status class including "other", every cache status, every DNS rcode
// including "other"), each with its own count, so renaming or swapping a
// label on either side breaks here: control-plane analytics folds names it
// does not know into "other".
func TestTelemetrySummaryContractLabels(t *testing.T) {
	c := newAnalyticsContract(t)
	ctx := context.Background()
	za, _, err := c.svc.CreateZone(ctx, "a.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	col := c.newCollector(t)
	req := func(status int, cache string, mutate func(*reqctx.Info)) {
		observe(col, za.ID, "a.test", "www.a.test", "/", "192.0.2.1", status, cache, 1, mutate)
	}
	for i, status := range []int{101, 200, 302, 404, 503, 600} {
		for n := 0; n <= i; n++ {
			req(status, "", nil)
		}
	}
	for i, cache := range []string{"HIT", "MISS", "EXPIRED", "STALE", "REVALIDATED", "BYPASS", "", "SOMETHING"} {
		for n := 0; n <= i; n++ {
			req(200, cache, nil)
		}
	}
	for i, action := range []string{"allow", "block", "challenge", "log", "skip", "rate_limit", "execute", "cache", "mystery"} {
		for n := 0; n <= i; n++ {
			req(200, "", decision("firewall", action, false))
		}
		for n := 0; n < 10+i; n++ {
			req(200, "", decision("firewall", action, true))
		}
	}
	for i, rcode := range []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 23} {
		for n := 0; n <= i; n++ {
			col.ObserveDNS("a.test", rcode, time.Millisecond)
		}
	}
	c.clk.Advance(15 * time.Second)
	s := col.Rotate()
	if len(s.Zones) != 1 || s.Truncated {
		t.Fatalf("edge summary: %d zones, truncated %v", len(s.Zones), s.Truncated)
	}
	z := s.Zones[0]
	// The edge's label names, each with a count of its own.
	labels(t, "edge status", z.Status, "1xx", "2xx", "3xx", "4xx", "5xx", "other")
	labels(t, "edge cache", z.Cache, "hit", "miss", "expired", "stale", "revalidated", "bypass", "none", "other")
	actions := []string{"allow", "block", "challenge", "log", "skip", "rate_limit", "execute", "cache", "other"}
	labels(t, "edge decisions", z.Decisions, actions...)
	labels(t, "edge simulated", z.Simulated, actions...)
	labels(t, "edge rcodes", s.DNS.RCodes, "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
		"YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "BADVERS", "other")
	c.report(t, "edge-1", s)

	res, err := c.svc.Analytics(ctx, control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	wantMap(t, "status", res.Totals.Status, z.Status)
	wantMap(t, "cache", res.Totals.Cache, z.Cache)
	wantMap(t, "decisions", res.Totals.Decisions, z.Decisions)
	wantMap(t, "simulated", res.Totals.Simulated, z.Simulated)
	wantMap(t, "dns rcodes", res.Totals.DNS.RCodes, s.DNS.RCodes)
	zr, err := c.svc.ZoneAnalytics(ctx, za.ID, control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	wantMap(t, "zone status", zr.Totals.Status, z.Status)
	wantMap(t, "zone cache", zr.Totals.Cache, z.Cache)
	wantMap(t, "zone decisions", zr.Totals.Decisions, z.Decisions)
	wantMap(t, "zone simulated", zr.Totals.Simulated, z.Simulated)
}

// labels fails unless m has exactly the given names, with pairwise distinct
// counts (so that a swap of two names shows).
func labels(t *testing.T, what string, m map[string]uint64, names ...string) {
	t.Helper()
	seen := map[uint64]string{}
	for _, n := range names {
		v, ok := m[n]
		if !ok {
			t.Fatalf("%s lacks %q: %v", what, n, m)
		}
		if o, dup := seen[v]; dup {
			t.Fatalf("%s: %q and %q have the same count %d", what, o, n, v)
		}
		seen[v] = n
	}
	if len(m) != len(names) {
		t.Fatalf("%s = %v, want the names %v", what, m, names)
	}
}

// TestTelemetrySummaryContractVisitorsShed checks the estimate an edge
// sends without its sketch (it sheds the sketch first when a summary nears
// its size limit): analytics adds it as an approximate upper bound.
func TestTelemetrySummaryContractVisitorsShed(t *testing.T) {
	c := newAnalyticsContract(t)
	col := c.newCollector(t)
	for i := 0; i < 50; i++ {
		observe(col, "", "", "x.test", "/", fmt.Sprintf("198.51.100.%d", i), 200, "", 1, nil)
	}
	c.clk.Advance(15 * time.Second)
	s := col.Rotate()
	if s.Visitors == nil || s.UniqueVisitors < 45 {
		t.Fatalf("edge summary: visitors %v (%d)", s.Visitors != nil, s.UniqueVisitors)
	}
	s.Visitors = nil
	c.report(t, "edge-1", s)
	res, err := c.svc.Analytics(context.Background(), control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	want := control.VisitorEstimate{Estimate: s.UniqueVisitors, Method: control.VisitorsUpperBound, Scope: control.ScopePlatform}
	if res.Totals.UniqueVisitors != want {
		t.Fatalf("unique visitors = %+v, want %+v", res.Totals.UniqueVisitors, want)
	}
}

// TestTelemetrySummaryContractDenseSketch checks the dense HyperLogLog
// encoding, which a busy edge sends (a quarter of the registers set, about
// 4,700 distinct client IPs per interval and more): analytics decodes and
// merges it to the edge's own estimate.
func TestTelemetrySummaryContractDenseSketch(t *testing.T) {
	c := newAnalyticsContract(t)
	col := c.newCollector(t)
	for i := 0; i < 8000; i++ {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		observe(col, "", "", "x.test", "/", ip.String(), 200, "", 1, nil)
	}
	c.clk.Advance(15 * time.Second)
	s := col.Rotate()
	if s.Visitors == nil || s.Truncated {
		t.Fatalf("edge summary: visitors %v, truncated %v", s.Visitors != nil, s.Truncated)
	}
	if enc, err := s.Visitors.MarshalBinary(); err != nil || len(enc) != 5+1<<s.Visitors.Precision() {
		t.Fatalf("the edge did not encode a dense sketch (%d bytes, %v)", len(enc), err)
	}
	c.report(t, "edge-1", s)
	res, err := c.svc.Analytics(context.Background(), control.AnalyticsQuery{Since: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if v := res.Totals.UniqueVisitors; v.Estimate != s.UniqueVisitors || v.Method != control.VisitorsHLL || res.Ingestion.SketchErrors != 0 {
		t.Fatalf("unique visitors = %+v (sketch errors %d), edge estimate %d", v, res.Ingestion.SketchErrors, s.UniqueVisitors)
	}
}

func addMap(dst, src map[string]uint64) map[string]uint64 {
	if dst == nil {
		dst = map[string]uint64{}
	}
	for k, v := range src {
		dst[k] += v
	}
	return dst
}
