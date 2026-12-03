package telemetry

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

func rawRequest(path string) *http.Request {
	return &http.Request{Method: http.MethodGet, URL: &url.URL{Path: path}}
}

func TestSummaryContent(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{Now: clk.Now, SampleRate: 0.25})

	obs := func(zoneID, zone, host, path, ip string, status int, cache string, bytes int64, mutate func(i *reqctx.Info)) {
		info := req(zoneID, zone, host)
		info.ClientIP = netip.MustParseAddr(ip)
		info.CacheStatus = cache
		if mutate != nil {
			mutate(info)
		}
		c.ObserveRequest(rawRequest(path), info, status, bytes, time.Millisecond)
	}
	obs("z1", "a.test", "www.a.test", "/x", "192.0.2.1", 200, "HIT", 100, nil)
	obs("z1", "a.test", "www.a.test", "/x", "192.0.2.2", 200, "HIT", 100, nil)
	obs("z1", "a.test", "api.a.test", "/y", "192.0.2.1", 403, "MISS", 10, func(i *reqctx.Info) {
		withDecision(i, "firewall", "block", false)
		withDecision(i, "firewall_managed", "challenge", true)
	})
	obs("z2", "b.test", "b.test", "/", "2001:db8::1", 502, "", 0, func(i *reqctx.Info) { i.EdgeError = "origin_timeout" })
	c.ObserveDNS("a.test", 0, time.Millisecond)
	c.ObserveDNS("a.test", 0, time.Millisecond)
	c.ObserveDNS("b.test", 3, time.Millisecond)
	c.ObserveDNS("", 5, time.Millisecond)
	clk.Advance(time.Minute)

	got := c.Summary()
	if got.Visitors == nil || got.Visitors.Estimate() != 3 {
		t.Fatalf("Visitors sketch = %v", got.Visitors)
	}
	got.Visitors = nil
	want := Summary{
		Schema:     SummarySchema,
		Start:      t0,
		End:        t0.Add(time.Minute),
		SampleRate: 0.25,
		Requests:   4,
		Bytes:      210,
		Errors:     map[string]uint64{"origin_timeout": 1},
		Zones: []ZoneSummary{
			{
				ID: "z1", Name: "a.test", Requests: 3, Bytes: 210,
				Status:    map[string]uint64{"2xx": 2, "4xx": 1},
				Cache:     map[string]uint64{"hit": 2, "miss": 1},
				Decisions: map[string]uint64{"block": 1},
				Simulated: map[string]uint64{"challenge": 1},
			},
			{
				ID: "z2", Name: "b.test", Requests: 1,
				Status: map[string]uint64{"5xx": 1},
				Cache:  map[string]uint64{"none": 1},
			},
		},
		TopHosts:       []Item{{Key: "www.a.test", Count: 2}, {Key: "api.a.test", Count: 1}, {Key: "b.test", Count: 1}},
		TopPaths:       []Item{{Key: "www.a.test/x", Count: 2}, {Key: "api.a.test/y", Count: 1}, {Key: "b.test/", Count: 1}},
		TopClientIPs:   []Item{{Key: "192.0.2.1", Count: 2}, {Key: "192.0.2.2", Count: 1}, {Key: "2001:db8::1", Count: 1}},
		UniqueVisitors: 3,
		DNS: DNSSummary{
			Queries:  4,
			RCodes:   map[string]uint64{"NOERROR": 2, "NXDOMAIN": 1, "REFUSED": 1},
			TopZones: []Item{{Key: "a.test", Count: 2}, {Key: "b.test", Count: 1}},
		},
	}
	if !reflect.DeepEqual(got, want) {
		gj, _ := json.MarshalIndent(got, "", " ")
		wj, _ := json.MarshalIndent(want, "", " ")
		t.Errorf("summary mismatch\n got %s\nwant %s", gj, wj)
	}

	// The JSON encoding round-trips, sketch included.
	full := c.Summary()
	enc, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	var back Summary
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if back.Visitors.Estimate() != 3 {
		t.Error("visitors sketch lost in JSON")
	}
	if enc2, _ := json.Marshal(back); string(enc2) != string(enc) {
		t.Errorf("summary JSON not stable:\n%s\n%s", enc, enc2)
	}
}

func TestSummaryResetAndRotate(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{Now: clk.Now})
	c.Observe(req("z", "a.test", "a.test"), 200, 5, 0)
	c.ObserveDNS("a.test", 0, 0)

	clk.Advance(10 * time.Second)
	rot := c.Rotate()
	if rot.Requests != 1 || rot.DNS.Queries != 1 || !rot.Start.Equal(t0) || !rot.End.Equal(t0.Add(10*time.Second)) {
		t.Errorf("Rotate returned %+v", rot)
	}
	s := c.Summary()
	if s.Requests != 0 || s.Zones != nil || s.TopHosts != nil || s.Visitors != nil || s.UniqueVisitors != 0 || s.DNS.Queries != 0 {
		t.Errorf("new interval not empty: %+v", s)
	}
	if !s.Start.Equal(t0.Add(10 * time.Second)) {
		t.Errorf("new interval starts %v", s.Start)
	}

	c.Observe(req("z", "a.test", "a.test"), 200, 5, 0)
	clk.Advance(time.Second)
	c.Reset()
	if s := c.Summary(); s.Requests != 0 || !s.Start.Equal(t0.Add(11*time.Second)) {
		t.Errorf("after Reset: %+v", s)
	}
	// Metrics are cumulative across intervals.
	wantLines(t, scrape(t, c), `edge_requests_total{zone="a.test",status_class="2xx",cache="none"} 2`)
}

func TestSummaryRealisticFitsWithSketch(t *testing.T) {
	c, _ := newTestCollector(t, Options{SampleRate: -1})
	for z := 0; z < 150; z++ {
		for i := 0; i <= z%5; i++ {
			info := req(fmt.Sprintf("0123456789abcdef0123456789abcdef-%03d", z), fmt.Sprintf("customer-%03d.example.com", z), fmt.Sprintf("www.customer-%03d.example.com", z))
			info.CacheStatus = []string{"HIT", "MISS", "EXPIRED", "STALE", "BYPASS"}[i]
			withDecision(info, "firewall", []string{"block", "challenge", "log", "allow", "skip"}[i], i%2 == 0)
			info.ClientIP = netip.AddrFrom4([4]byte{10, 0, byte(z), byte(i)})
			c.ObserveRequest(rawRequest("/index.html"), info, 200+100*(i%4), 1000, time.Millisecond)
		}
	}
	for i := 0; i < 20_000; i++ { // dense HLL
		info := req("z", "z.test", "z.test")
		info.ClientIP = netip.AddrFrom4([4]byte{172, 16, byte(i >> 8), byte(i)})
		c.Observe(info, 200, 1, 0)
	}
	s := c.Summary()
	enc, _ := json.Marshal(s)
	if len(enc) > MaxSummaryBytes {
		t.Fatalf("summary %d bytes > %d", len(enc), MaxSummaryBytes)
	}
	if s.Truncated || s.Visitors == nil {
		t.Errorf("a realistic summary (%d bytes) should keep all detail: truncated=%v", len(enc), s.Truncated)
	}
	if listedZones(s.Zones) != maxSummaryZones || s.Zones[len(s.Zones)-1].ID != OtherZoneID || s.ZonesOmitted != 51 {
		t.Errorf("zones listed %d, omitted %d", listedZones(s.Zones), s.ZonesOmitted)
	}
	checkZoneTotals(t, s)
	if got := float64(s.UniqueVisitors); math.Abs(got-20_450) > 0.02*20_450 {
		t.Errorf("UniqueVisitors = %v", got)
	}
}

func checkZoneTotals(t *testing.T, s Summary) {
	t.Helper()
	var req, bytes uint64
	for i, z := range s.Zones {
		req += z.Requests
		bytes += z.Bytes
		if i > 0 && z.ID != OtherZoneID && compareZones(s.Zones[i-1], z) > 0 {
			t.Errorf("zones not sorted at %d", i)
		}
	}
	if req != s.Requests || bytes != s.Bytes {
		t.Errorf("zone totals %d/%d, summary %d/%d: folding lost counts", req, bytes, s.Requests, s.Bytes)
	}
}

func TestSummaryBoundedUnderHostileInput(t *testing.T) {
	c, _ := newTestCollector(t, Options{SampleRate: -1})
	nasty := strings.Repeat("<&>\xff", 200) // worst case for JSON escaping
	for z := 0; z < 5000; z++ {             // far more zones than a summary lists
		info := req(fmt.Sprint(z, "-", nasty), fmt.Sprint(nasty, z), fmt.Sprint(nasty, z))
		info.ClientIP = netip.AddrFrom4([4]byte{10, 1, byte(z >> 8), byte(z)})
		info.EdgeError = fmt.Sprint("code-", z%100, nasty) // more codes than tracked
		info.CacheStatus = nasty
		withDecision(info, nasty, nasty, z%2 == 0)
		c.ObserveRequest(rawRequest("/"+nasty+fmt.Sprint(z)), info, z, int64(z), 0)
		c.ObserveDNS(fmt.Sprint(nasty, z), z, 0)
	}
	for i := 0; i < 50_000; i++ {
		info := req("hot", "hot.test", "hot.test")
		info.ClientIP = netip.AddrFrom4([4]byte{172, 17, byte(i >> 8), byte(i)})
		c.Observe(info, 200, 1, 0)
	}
	s := c.Summary()
	enc, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if len(enc) > MaxSummaryBytes {
		t.Fatalf("summary is %d bytes, limit %d", len(enc), MaxSummaryBytes)
	}
	if !s.Truncated {
		t.Error("expected Truncated")
	}
	if s.Requests != 55_000 {
		t.Errorf("Requests = %d", s.Requests)
	}
	if len(s.Zones) > 0 {
		checkZoneTotals(t, s)
		if s.Zones[0].ID != "hot" {
			t.Errorf("busiest zone first, got %q", s.Zones[0].ID)
		}
	}
	if len(s.Errors) > maxErrorCodes+1 {
		t.Errorf("%d error codes", len(s.Errors))
	}
	if got := float64(s.UniqueVisitors); math.Abs(got-55_000) > 0.02*55_000 {
		t.Errorf("UniqueVisitors = %v (estimate must survive truncation)", got)
	}
	var back Summary
	if err := json.Unmarshal(enc, &back); err != nil {
		t.Errorf("bounded summary does not decode: %v", err)
	}
	// Metric label folding kept the registry bounded too.
	checkExposition(t, scrape(t, c))
}

func TestFitSummary(t *testing.T) {
	huge := strings.Repeat("<", maxTopKKeyLen)
	items := func(n int) []Item {
		out := make([]Item, n)
		for i := range out {
			out[i] = Item{Key: fmt.Sprint(i, huge), Count: uint64(n - i)}
		}
		return out
	}
	s := fitSummary(Summary{Schema: 1, TopHosts: items(10), TopPaths: items(10), TopClientIPs: items(10), DNS: DNSSummary{TopZones: items(10)}})
	enc, _ := json.Marshal(s)
	if len(enc) > MaxSummaryBytes || !s.Truncated || len(s.TopHosts) == 0 || len(s.TopHosts) >= 10 {
		t.Errorf("top lists: %d bytes, truncated=%v, hosts=%d", len(enc), s.Truncated, len(s.TopHosts))
	}

	errs := map[string]uint64{}
	for i := 0; i < 20_000; i++ {
		errs[fmt.Sprint("e", i)] = 1
	}
	s = fitSummary(Summary{Schema: 1, Requests: 7, Errors: errs, Zones: []ZoneSummary{{ID: "a", Requests: 7}}})
	enc, _ = json.Marshal(s)
	if len(enc) > MaxSummaryBytes || s.Errors != nil || s.Zones != nil || s.Requests != 7 || !s.Truncated {
		t.Errorf("scalar fallback: %d bytes %+v", len(enc), s)
	}

	small := Summary{Schema: 1, Requests: 1}
	if got := fitSummary(small); !reflect.DeepEqual(got, small) {
		t.Error("a small summary must pass through unchanged")
	}
}

func TestFoldZones(t *testing.T) {
	zs := []ZoneSummary{
		{ID: "a", Requests: 5, Status: map[string]uint64{"2xx": 5}},
		{ID: "b", Requests: 3, Status: map[string]uint64{"2xx": 2, "5xx": 1}},
		{ID: "c", Requests: 1, Decisions: map[string]uint64{"block": 1}},
		{ID: OtherZoneID, Requests: 2, Status: map[string]uint64{"2xx": 2}},
	}
	got, omitted := foldZones(zs, 1, 4)
	want := []ZoneSummary{
		{ID: "a", Requests: 5, Status: map[string]uint64{"2xx": 5}},
		{ID: OtherZoneID, Requests: 6, Status: map[string]uint64{"2xx": 4, "5xx": 1}, Decisions: map[string]uint64{"block": 1}},
	}
	if !reflect.DeepEqual(got, want) || omitted != 6 {
		t.Errorf("foldZones = %+v (omitted %d)", got, omitted)
	}
	got, omitted = foldZones([]ZoneSummary{{ID: "a", Requests: 1}, {ID: "b", Requests: 1}}, 1, 0)
	if len(got) != 2 || got[1].ID != OtherZoneID || got[1].Requests != 1 || omitted != 1 {
		t.Errorf("fold without other entry: %+v", got)
	}
}

func TestIntervalZoneLimit(t *testing.T) {
	iv := newInterval(t0)
	for i := 0; i < maxTrackedZones; i++ {
		iv.zone(fmt.Sprint("z", i), "")
	}
	info := req("late", "late.test", "late.test")
	iv.observeHTTP(info, 1, cacheNone, 10, nil, "/")
	iv.observeHTTP(info, 1, cacheNone, 10, nil, "/")
	if len(iv.zones) != maxTrackedZones || iv.zoneOther.requests.Load() != 2 {
		t.Fatalf("zones %d, other %d", len(iv.zones), iv.zoneOther.requests.Load())
	}
	s := iv.summarize(t0, 0)
	if last := s.Zones[len(s.Zones)-1]; last.ID != OtherZoneID || last.Requests != 2 || last.Bytes != 20 {
		t.Errorf("late zone not folded into %s: %+v", OtherZoneID, last)
	}
	checkZoneTotals(t, s)
	// Zones already tracked keep their own entry.
	iv.observeHTTP(req("z7", "", "x"), 1, cacheNone, 1, nil, "")
	if iv.zones["z7"].requests.Load() != 1 {
		t.Error("tracked zone folded")
	}
}
