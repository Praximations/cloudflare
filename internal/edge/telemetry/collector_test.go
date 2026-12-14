package telemetry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

var t0 = time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

// clock is an injectable, advanceable clock.
type clock struct{ ns atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.ns.Store(t0.UnixNano())
	return c
}
func (c *clock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *clock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

// seqRand returns values from a fixed sequence (cycling) and counts calls.
type seqRand struct {
	vals  []float64
	calls atomic.Int64
}

func (s *seqRand) Float64() float64 {
	n := s.calls.Add(1) - 1
	return s.vals[int(n)%len(s.vals)]
}

// sink collects records; safe to read after Collector.Close.
type sink struct {
	mu   sync.Mutex
	recs []Record
}

func (s *sink) put(r Record) {
	s.mu.Lock()
	s.recs = append(s.recs, r)
	s.mu.Unlock()
}

func (s *sink) records() []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Record(nil), s.recs...)
}

// syncBuffer is a goroutine-safe log destination.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func newTestCollector(t *testing.T, o Options) (*Collector, *sink) {
	t.Helper()
	s := &sink{}
	if o.LogSink == nil {
		o.LogSink = s.put
	}
	if o.Now == nil {
		o.Now = newClock().Now
	}
	if o.Rand == nil {
		o.Rand = func() float64 { return 0.999 }
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(&syncBuffer{}, nil))
	}
	c := NewCollector(o)
	t.Cleanup(c.Close)
	return c, s
}

func req(zoneID, zone, host string) *reqctx.Info {
	return &reqctx.Info{
		ID:        "req-" + host,
		Start:     t0,
		ConfigRev: 42,
		ClientIP:  netip.MustParseAddr("192.0.2.10"),
		Host:      host,
		ZoneID:    zoneID,
		ZoneName:  zone,
	}
}

func withDecision(info *reqctx.Info, phase, action string, simulated bool) *reqctx.Info {
	info.AddDecision(reqctx.Decision{Phase: phase, RuleID: "rule-" + action, Action: action, Simulated: simulated, ConfigRev: info.ConfigRev})
	return info
}

func scrape(t *testing.T, c *Collector) string {
	t.Helper()
	return exposition(t, c.Registry())
}

func wantLines(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("missing %q in exposition:\n%s", l, text)
		}
	}
}

func TestCollectorMetrics(t *testing.T) {
	c, _ := newTestCollector(t, Options{})
	a := req("z1", "example.com", "www.example.com")
	a.CacheStatus = "HIT"
	c.Observe(a, 200, 1000, 50*time.Millisecond)
	b := withDecision(req("z1", "example.com", "www.example.com"), "firewall", "block", false)
	b.CacheStatus = "MISS"
	c.Observe(b, 403, 10, time.Millisecond)
	d := req("z1", "example.com", "api.example.com")
	d.EdgeError = "origin_unreachable"
	withDecision(d, "firewall_managed", "challenge", true)
	withDecision(d, "ratelimit", "weird-action", false)
	c.Observe(d, 502, 0, 2*time.Second)
	u := req("", "", "unknown.test")
	u.EdgeError = "unknown_host"
	c.Observe(u, 421, -5, -time.Second) // negative inputs clamp to 0
	c.ObserveDNS("example.com", 0, time.Millisecond)
	c.ObserveDNS("", 5, -1)

	got := scrape(t, c)
	wantLines(t, got,
		`edge_requests_total{zone="example.com",status_class="2xx",cache="hit"} 1`,
		`edge_requests_total{zone="example.com",status_class="4xx",cache="miss"} 1`,
		`edge_requests_total{zone="example.com",status_class="5xx",cache="none"} 1`,
		`edge_requests_total{zone="",status_class="4xx",cache="none"} 1`,
		`edge_response_bytes_total{zone="example.com"} 1010`,
		`edge_response_bytes_total{zone=""} 0`,
		`edge_policy_decisions_total{zone="example.com",phase="firewall",action="block",simulated="false"} 1`,
		`edge_policy_decisions_total{zone="example.com",phase="firewall_managed",action="challenge",simulated="true"} 1`,
		`edge_policy_decisions_total{zone="example.com",phase="ratelimit",action="other",simulated="false"} 1`,
		`edge_errors_total{code="origin_unreachable"} 1`,
		`edge_errors_total{code="unknown_host"} 1`,
		`edge_dns_queries_total{rcode="NOERROR"} 1`,
		`edge_dns_queries_total{rcode="REFUSED"} 1`,
		`edge_request_duration_seconds_bucket{le="0.001"} 2`,
		`edge_request_duration_seconds_bucket{le="0.05"} 3`,
		`edge_request_duration_seconds_bucket{le="2.5"} 4`,
		`edge_request_duration_seconds_count 4`,
		`edge_dns_query_duration_seconds_count 2`,
		`telemetry_dropped_total{reason="queue_full"} 0`,
		`telemetry_dropped_total{reason="internal_error"} 0`,
		`telemetry_records_total{reason="decision"} 1`,
		`telemetry_records_total{reason="error"} 2`,
		`telemetry_records_total{reason="sampled"} 0`,
	)
	if !strings.Contains(got, "# TYPE telemetry_queue_length gauge\ntelemetry_queue_length ") {
		t.Errorf("queue length gauge missing:\n%s", got)
	}
	if err := c.Registry().Err(); err != nil {
		t.Errorf("registry errors: %v", err)
	}
}

func TestCollectorSharedRegistry(t *testing.T) {
	reg := NewRegistry()
	c1, _ := newTestCollector(t, Options{Registry: reg})
	c2, _ := newTestCollector(t, Options{Registry: reg})
	c1.Observe(req("z", "a.test", "a.test"), 200, 1, 0)
	c2.Observe(req("z", "a.test", "a.test"), 200, 1, 0)
	wantLines(t, exposition(t, reg), `edge_requests_total{zone="a.test",status_class="2xx",cache="none"} 2`)
	if err := reg.Err(); err != nil {
		t.Errorf("second collector on a registry: %v", err)
	}
	if c1.Summary().Requests != 1 || c2.Summary().Requests != 1 {
		t.Error("summaries must stay per collector")
	}
}

func TestCollectorSampling(t *testing.T) {
	tests := []struct {
		name      string
		rate      float64
		rand      []float64
		n         int
		wantLogs  int
		wantRate  float64
		wantCalls int64
	}{
		{"half", 0.5, []float64{0.1, 0.6, 0.49, 0.5, 0.0}, 5, 3, 0.5, 5},
		{"default rate", 0, []float64{0.005, 0.02, 0.0099, 0.5}, 4, 2, DefaultSampleRate, 4},
		{"NaN means default", math.NaN(), []float64{0.005}, 3, 3, DefaultSampleRate, 3},
		{"disabled", -1, []float64{0}, 10, 0, 0, 0},
		{"all", 1, []float64{0.999}, 4, 4, 1, 0},
		{"above one clamps", 7, []float64{0.999}, 2, 2, 1, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &seqRand{vals: tc.rand}
			c, s := newTestCollector(t, Options{SampleRate: tc.rate, Rand: r.Float64})
			if c.SampleRate() != tc.wantRate {
				t.Errorf("SampleRate() = %v, want %v", c.SampleRate(), tc.wantRate)
			}
			for i := 0; i < tc.n; i++ {
				c.Observe(req("z", "a.test", "a.test"), 200, 1, time.Millisecond)
			}
			c.Close()
			recs := s.records()
			if len(recs) != tc.wantLogs {
				t.Errorf("logged %d records, want %d", len(recs), tc.wantLogs)
			}
			for _, rec := range recs {
				if rec.SampleRate != tc.wantRate {
					t.Errorf("record SampleRate %v, want %v", rec.SampleRate, tc.wantRate)
				}
			}
			if got := r.calls.Load(); got != tc.wantCalls {
				t.Errorf("Rand called %d times, want %d", got, tc.wantCalls)
			}
			if got := c.Summary().SampleRate; got != tc.wantRate {
				t.Errorf("Summary.SampleRate = %v", got)
			}
		})
	}
}

func TestCollectorAlwaysLogs(t *testing.T) {
	tests := []struct {
		name   string
		info   func() *reqctx.Info
		status int
		want   bool
	}{
		{"block", func() *reqctx.Info { return withDecision(req("z", "a.test", "a.test"), "firewall", "block", false) }, 403, true},
		{"challenge", func() *reqctx.Info { return withDecision(req("z", "a.test", "a.test"), "firewall", "challenge", false) }, 403, true},
		{"rate_limit", func() *reqctx.Info {
			return withDecision(req("z", "a.test", "a.test"), "ratelimit", "rate_limit", false)
		}, 429, true},
		{"block after log", func() *reqctx.Info {
			return withDecision(withDecision(req("z", "a.test", "a.test"), "firewall", "log", false), "firewall", "block", false)
		}, 403, true},
		{"simulated block", func() *reqctx.Info { return withDecision(req("z", "a.test", "a.test"), "firewall", "block", true) }, 200, false},
		{"log action", func() *reqctx.Info { return withDecision(req("z", "a.test", "a.test"), "firewall", "log", false) }, 200, false},
		{"allow", func() *reqctx.Info { return withDecision(req("z", "a.test", "a.test"), "firewall", "allow", false) }, 200, false},
		{"edge error", func() *reqctx.Info { i := req("z", "a.test", "a.test"); i.EdgeError = "origin_timeout"; return i }, 504, true},
		{"policy fail-closed", func() *reqctx.Info { i := req("z", "a.test", "a.test"); i.EdgeError = "policy_error"; return i }, 503, true},
		{"https redirect is routine", func() *reqctx.Info { i := req("z", "a.test", "a.test"); i.EdgeError = "https_redirect"; return i }, 301, false},
		{"client closed is routine", func() *reqctx.Info { i := req("z", "a.test", "a.test"); i.EdgeError = "client_closed"; return i }, 499, false},
		{"plain", func() *reqctx.Info { return req("z", "a.test", "a.test") }, 200, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &seqRand{vals: []float64{0}} // would sample everything if consulted
			c, s := newTestCollector(t, Options{SampleRate: -1, Rand: r.Float64})
			c.Observe(tc.info(), tc.status, 0, 0)
			c.Close()
			recs := s.records()
			if (len(recs) == 1) != tc.want {
				t.Fatalf("logged %d records, want logged=%v", len(recs), tc.want)
			}
			if r.calls.Load() != 0 {
				t.Errorf("sampling disabled, yet Rand was called %d times", r.calls.Load())
			}
			if tc.want && recs[0].SampleRate != 1 {
				t.Errorf("always-logged record has SampleRate %v, want 1", recs[0].SampleRate)
			}
		})
	}
}

func TestCollectorAlwaysLogConsumesNoRandomness(t *testing.T) {
	r := &seqRand{vals: []float64{0.9}}
	c, s := newTestCollector(t, Options{SampleRate: 0.5, Rand: r.Float64})
	c.Observe(withDecision(req("z", "a.test", "a.test"), "firewall", "block", false), 403, 0, 0)
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	c.Close()
	if r.calls.Load() != 1 || len(s.records()) != 1 {
		t.Errorf("rand calls %d, records %d; want 1, 1", r.calls.Load(), len(s.records()))
	}
}

func TestCollectorRecordContent(t *testing.T) {
	c, s := newTestCollector(t, Options{SampleRate: 1})
	info := withDecision(req("zone-1", "example.com", "www.example.com"), "firewall", "block", false)
	info.ID = "abc123"
	info.RouteID, info.PoolID, info.OriginKey = "route-1", "pool-1", "pool-1/o1"
	info.CacheStatus = "BYPASS"
	info.ClientIP = netip.MustParseAddr("2001:db8::1")
	r := httptest.NewRequest("POST", "http://www.example.com/login?user=secret", nil)
	c.ObserveRequest(r, info, 403, 123, 1500*time.Microsecond)

	long := req("zone-1", "example.com", strings.Repeat("h", 600))
	long.Start = time.Time{} // falls back to now - duration
	long.ID = "bad\xffid"
	for i := 0; i < maxRecordDecisions+5; i++ {
		withDecision(long, "firewall", "log", false)
	}
	r2 := httptest.NewRequest(strings.Repeat("M", 100), "/"+strings.Repeat("p", 3000), nil)
	c.ObserveRequest(r2, long, 200, 0, time.Second)
	c.ObserveRequest(nil, req("z", "a.test", "a.test"), 200, 0, 0)
	c.Close()

	recs := s.records()
	if len(recs) != 3 {
		t.Fatalf("got %d records", len(recs))
	}
	want := Record{
		Time:        t0,
		RequestID:   "abc123",
		ZoneID:      "zone-1",
		Host:        "www.example.com",
		Method:      "POST",
		Path:        "/login", // never the query
		Status:      403,
		Bytes:       123,
		Duration:    1500 * time.Microsecond,
		ClientIP:    "2001:db8::1",
		ConfigRev:   42,
		Route:       "route-1",
		Pool:        "pool-1",
		Origin:      "pool-1/o1",
		CacheStatus: "BYPASS",
		Decisions:   []reqctx.Decision{{Phase: "firewall", RuleID: "rule-block", Action: "block", ConfigRev: 42}},
		SampleRate:  1,
	}
	if !reflect.DeepEqual(recs[0], want) {
		t.Errorf("record:\n got %+v\nwant %+v", recs[0], want)
	}
	b := recs[1]
	if len(b.Host) > maxRecordFieldLen || len(b.Method) > maxRecordMethodLen || len(b.Path) > maxRecordPathLen ||
		len(b.Decisions) != maxRecordDecisions || b.RequestID != "bad�id" {
		t.Errorf("record not bounded: host %d method %d path %d decisions %d id %q",
			len(b.Host), len(b.Method), len(b.Path), len(b.Decisions), b.RequestID)
	}
	if !b.Time.Equal(t0.Add(-time.Second)) {
		t.Errorf("Time = %v, want now-duration", b.Time)
	}
	if recs[2].Method != "" || recs[2].Path != "" {
		t.Errorf("nil request should leave method/path empty: %+v", recs[2])
	}
	if _, err := json.Marshal(recs); err != nil {
		t.Errorf("records must be JSON-encodable: %v", err)
	}
}

// Observe (no request at hand, as in the proxy's completion hook) takes the
// method and path from the Info set by ingress.
func TestObserveUsesInfoMethodAndPath(t *testing.T) {
	c, s := newTestCollector(t, Options{SampleRate: 1})
	info := req("z", "a.test", "a.test")
	info.Method, info.Path = "PUT", "/items/1"
	c.Observe(info, 200, 0, 0)
	sum := c.Summary()
	c.Close()
	recs := s.records()
	if len(recs) != 1 || recs[0].Method != "PUT" || recs[0].Path != "/items/1" {
		t.Fatalf("records = %+v, want method PUT and path /items/1", recs)
	}
	if len(sum.TopPaths) != 1 || sum.TopPaths[0].Key != "a.test/items/1" {
		t.Errorf("top paths = %+v, want a.test/items/1", sum.TopPaths)
	}
}

func TestCollectorQueueOverflowNeverBlocks(t *testing.T) {
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var mu sync.Mutex
	var delivered []Record
	blocking := func(r Record) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		mu.Lock()
		delivered = append(delivered, r)
		mu.Unlock()
	}
	const queue, burst = 4, 100
	c, _ := newTestCollector(t, Options{SampleRate: 1, QueueSize: queue, LogSink: blocking})
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	<-entered // the sink goroutine now holds record 1 and is stuck

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < burst; i++ {
			c.Observe(withDecision(req("z", "a.test", "a.test"), "firewall", "block", false), 403, 0, 0)
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Observe blocked on a stuck sink")
	}
	if got, want := c.Dropped(), uint64(burst-queue); got != want {
		t.Errorf("Dropped() = %d, want %d", got, want)
	}
	if got := c.Summary().Dropped; got != burst-queue {
		t.Errorf("Summary.Dropped = %d", got)
	}
	m := scrape(t, c)
	wantLines(t, m,
		fmt.Sprintf(`telemetry_dropped_total{reason="queue_full"} %d`, burst-queue),
		fmt.Sprintf(`telemetry_queue_length %d`, queue),
		fmt.Sprintf(`telemetry_records_total{reason="decision"} %d`, queue),
		`edge_requests_total{zone="a.test",status_class="4xx",cache="none"} 100`, // metrics never drop
	)

	close(release)
	c.Close()
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 1+queue {
		t.Errorf("delivered %d records, want %d (queued ones drain on Close)", len(delivered), 1+queue)
	}
}

func TestCollectorClose(t *testing.T) {
	c, s := newTestCollector(t, Options{SampleRate: 1})
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	c.Close()
	c.Close() // idempotent
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	if len(s.records()) != 1 {
		t.Errorf("records after close: %d", len(s.records()))
	}
	m := scrape(t, c)
	wantLines(t, m,
		`telemetry_dropped_total{reason="closed"} 1`,
		`edge_requests_total{zone="a.test",status_class="2xx",cache="none"} 2`,
	)
	if c.Summary().Requests != 2 {
		t.Error("summaries keep working after Close")
	}
}

func TestCollectorSinkPanic(t *testing.T) {
	logs := &syncBuffer{}
	var n atomic.Int32
	s := &sink{}
	panicky := func(r Record) {
		if n.Add(1) <= 2 {
			panic("sink exploded")
		}
		s.put(r)
	}
	c, _ := newTestCollector(t, Options{SampleRate: 1, LogSink: panicky, Logger: slog.New(slog.NewTextHandler(logs, nil))})
	for i := 0; i < 5; i++ {
		c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	}
	c.Close()
	if len(s.records()) != 3 {
		t.Errorf("delivered %d after panics, want 3", len(s.records()))
	}
	wantLines(t, scrape(t, c), `telemetry_dropped_total{reason="sink_panic"} 2`)
	if got := strings.Count(logs.String(), "telemetry fault recovered"); got != 1 {
		t.Errorf("fault logged %d times, want once:\n%s", got, logs.String())
	}
}

func TestCollectorRecoversInternalFaults(t *testing.T) {
	logs := &syncBuffer{}
	c, s := newTestCollector(t, Options{
		SampleRate: 0.5,
		Rand:       func() float64 { panic("bad rand") },
		Logger:     slog.New(slog.NewTextHandler(logs, nil)),
	})
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0) // must not panic
	c.Observe(req("z", "a.test", "a.test"), 200, 0, 0)
	c.Close()
	if len(s.records()) != 0 {
		t.Error("no record expected")
	}
	wantLines(t, scrape(t, c),
		`telemetry_dropped_total{reason="internal_error"} 2`,
		`edge_requests_total{zone="a.test",status_class="2xx",cache="none"} 2`,
	)
	if got := strings.Count(logs.String(), "telemetry fault recovered"); got != 1 {
		t.Errorf("fault logged %d times, want once", got)
	}
}

func TestNilCollectorAndNilInfo(t *testing.T) {
	var c *Collector
	c.Observe(nil, 200, 0, 0)
	c.ObserveRequest(nil, nil, 200, 0, 0)
	c.ObserveDNS("x", 0, 0)
	c.Reset()
	c.Close()
	if s := c.Summary(); s.Schema != SummarySchema || s.Requests != 0 {
		t.Errorf("nil Summary = %+v", s)
	}
	if s := c.Rotate(); s.Schema != SummarySchema {
		t.Errorf("nil Rotate = %+v", s)
	}
	if c.Registry() != nil || c.Dropped() != 0 || c.SampleRate() != 0 {
		t.Error("nil accessors")
	}

	live, _ := newTestCollector(t, Options{})
	live.Observe(nil, 0, 0, 0)
	if s := live.Summary(); s.Requests != 1 || len(s.Zones) != 1 || s.Zones[0].Status["other"] != 1 {
		t.Errorf("nil info summary: %+v", s)
	}
}

func TestDefaultSlogSink(t *testing.T) {
	logs := &syncBuffer{}
	c := NewCollector(Options{
		SampleRate: -1,
		Logger:     slog.New(slog.NewJSONHandler(logs, nil)),
		Now:        newClock().Now,
	})
	info := withDecision(req("z9", "example.com", "www.example.com"), "firewall", "block", false)
	info.EdgeError = "x"
	c.ObserveRequest(httptest.NewRequest("GET", "/admin", nil), info, 403, 5, time.Millisecond)
	c.Close()
	var line map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(logs.String())), &line); err != nil {
		t.Fatalf("not one JSON line: %v\n%s", err, logs.String())
	}
	for k, want := range map[string]any{
		"msg": "request_record", "component": "telemetry", "request_id": "req-www.example.com",
		"zone_id": "z9", "path": "/admin", "status": 403.0, "sample_rate": 1.0, "rev": 42.0, "edge_error": "x",
	} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v", k, line[k], want)
		}
	}
	ds, _ := line["decisions"].([]any)
	if len(ds) != 1 || ds[0].(map[string]any)["rule_id"] != "rule-block" {
		t.Errorf("decisions = %v", line["decisions"])
	}
}

func TestLabelHelpers(t *testing.T) {
	for status, want := range map[int]string{100: "1xx", 199: "1xx", 200: "2xx", 304: "3xx", 499: "4xx", 599: "5xx", 600: "other", 0: "other", -1: "other", 99: "other"} {
		if got := statusClassNames[statusClass(status)]; got != want {
			t.Errorf("statusClass(%d) = %s, want %s", status, got, want)
		}
	}
	for rc, want := range map[int]string{0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 10: "NOTZONE", 16: "BADVERS", 11: "other", 99: "other", -1: "other"} {
		if got := rcodeNames[rcodeIndex(rc)]; got != want {
			t.Errorf("rcode %d = %s, want %s", rc, got, want)
		}
	}
	for s, want := range map[string]string{"HIT": "hit", "MISS": "miss", "EXPIRED": "expired", "STALE": "stale", "REVALIDATED": "revalidated", "BYPASS": "bypass", "": "none", "hit": "other", "X": "other"} {
		if got := cacheNames[cacheIndex(s)]; got != want {
			t.Errorf("cache %q = %s, want %s", s, got, want)
		}
	}
	for a, want := range map[string]string{"block": "block", "rate_limit": "rate_limit", "cache": "cache", "": "other", "BLOCK": "other"} {
		if got := actionNames[actionIndex(a)]; got != want {
			t.Errorf("action %q = %s, want %s", a, got, want)
		}
	}
}

func TestCollectorConcurrency(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{SampleRate: 0.1, QueueSize: 16, Now: clk.Now, Rand: func() float64 { return 0.05 }})
	const workers, iters = 8, 1500
	stop := make(chan struct{})
	var bg sync.WaitGroup
	var rotated atomic.Uint64
	bg.Add(1)
	go func() {
		defer bg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = c.Summary()
				rotated.Add(c.Rotate().Requests)
				var b bytes.Buffer
				_ = c.Registry().WritePrometheus(&b)
				clk.Advance(time.Second)
			}
		}
	}()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				info := req(fmt.Sprint("z", i%7), fmt.Sprint("zone", i%7, ".test"), fmt.Sprint("h", i%13, ".test"))
				info.ClientIP = netip.AddrFrom4([4]byte{10, byte(w), byte(i >> 8), byte(i)})
				if i%50 == 0 {
					withDecision(info, "firewall", "block", false)
				}
				c.ObserveRequest(httptest.NewRequest("GET", fmt.Sprint("/p", i%5), nil), info, 200+i%4*100, int64(i), time.Duration(i)*time.Microsecond)
				c.ObserveDNS("zone.test", i%4, time.Microsecond)
			}
		}()
	}
	wg.Wait()
	close(stop)
	bg.Wait()
	total := rotated.Load() + c.Summary().Requests
	if total != workers*iters {
		t.Errorf("summaries counted %d requests, want exactly the %d observed", total, workers*iters)
	}
	var sum uint64
	for z := 0; z < 7; z++ {
		for _, class := range []string{"2xx", "3xx", "4xx", "5xx"} {
			sum += c.requests.With(fmt.Sprint("zone", z, ".test"), class, "none").Value()
		}
	}
	if sum != workers*iters {
		t.Errorf("metrics counted %d requests, want exactly %d", sum, workers*iters)
	}
}

// TestRotateCountsEveryObservation: under concurrent traffic every
// observation counts in exactly one rotated summary, in its totals and in
// its zone. An observation that loaded the interval just before a
// rotation and wrote its counts after the summary was taken was lost:
// about one zone count per rotation here (eight observers, a rotation
// every few hundred observations), at every rotation under traffic in
// production, silently (the summary was not marked).
func TestRotateCountsEveryObservation(t *testing.T) {
	clk := newClock()
	c, _ := newTestCollector(t, Options{SampleRate: -1, Now: clk.Now})
	const workers, iters = 8, 5000
	var requests, zoneRequests, dns, rotations atomic.Uint64
	add := func(s Summary) {
		requests.Add(s.Requests)
		for _, z := range s.Zones {
			zoneRequests.Add(z.Requests)
		}
		dns.Add(s.DNS.Queries)
		if s.Truncated {
			t.Errorf("summary %d marked truncated", rotations.Load())
		}
		rotations.Add(1)
	}
	stop := make(chan struct{})
	var bg sync.WaitGroup
	bg.Add(1)
	go func() {
		defer bg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				add(c.Rotate())
				clk.Advance(time.Millisecond)
			}
		}
	}()
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range iters {
				info := req(fmt.Sprint("z", (w+i)%7), "", "h.test")
				c.Observe(info, 200, 1, time.Microsecond)
				c.ObserveDNS("zone.test", 0, time.Microsecond)
			}
		}()
	}
	wg.Wait()
	close(stop)
	bg.Wait()
	add(c.Rotate())
	const want = workers * iters
	if requests.Load() != want || zoneRequests.Load() != want || dns.Load() != want {
		t.Fatalf("over %d rotations the summaries counted %d requests, %d in zones, %d DNS queries; want %d of each",
			rotations.Load(), requests.Load(), zoneRequests.Load(), dns.Load(), want)
	}
}

// TestRotateWaitsForObservationInProgress: Rotate does not summarise the
// interval it ends while an observation registered on it is still adding
// its counts; the counts land in the summary, not in the next interval.
func TestRotateWaitsForObservationInProgress(t *testing.T) {
	c, _ := newTestCollector(t, Options{SampleRate: -1})
	old := c.acquire() // an observation in progress
	got := make(chan Summary, 1)
	go func() { got <- c.Rotate() }()
	for c.cur.Load() == old { // the rotation has begun
		runtime.Gosched()
	}
	old.observeHTTP(req("z1", "a.test", "www.a.test"), 1, 0, 10, nil, "/") // after the swap
	select {
	case s := <-got:
		t.Fatalf("Rotate returned with an observation in progress: %+v", s)
	case <-time.After(20 * time.Millisecond):
	}
	old.release()
	s := <-got
	if s.Requests != 1 || len(s.Zones) != 1 || s.Zones[0].Requests != 1 || s.Truncated {
		t.Fatalf("summary %+v; want the observation in it", s)
	}
	if next := c.Summary(); next.Requests != 0 {
		t.Fatalf("the next interval holds %d requests", next.Requests)
	}
	// An observation that registers after the rotation takes the new
	// interval.
	c.Observe(req("z1", "a.test", "www.a.test"), 200, 1, time.Microsecond)
	if old.requests.Load() != 1 || c.Summary().Requests != 1 {
		t.Fatalf("old interval %d requests, current %d", old.requests.Load(), c.Summary().Requests)
	}
}

// TestRotateGivesUpOnAStuckObservation: Rotate waits for an observation
// in progress at most rotateSettleTimeout, then marks the summary
// truncated (the control plane shows its minute partial).
func TestRotateGivesUpOnAStuckObservation(t *testing.T) {
	c, _ := newTestCollector(t, Options{SampleRate: -1})
	c.Observe(req("z1", "a.test", "www.a.test"), 200, 1, time.Microsecond)
	stuck := c.acquire()
	defer stuck.release()
	start := time.Now()
	s := c.Rotate()
	if waited := time.Since(start); waited < rotateSettleTimeout || waited > 20*rotateSettleTimeout {
		t.Fatalf("Rotate waited %s, want about %s", waited, rotateSettleTimeout)
	}
	if !s.Truncated || s.Requests != 1 {
		t.Fatalf("summary %+v; want it truncated with the request", s)
	}
}

func BenchmarkObserve(b *testing.B) {
	c := NewCollector(Options{SampleRate: -1, LogSink: func(Record) {}})
	defer c.Close()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		info := req("z1", "example.com", "www.example.com")
		info.CacheStatus = "HIT"
		for pb.Next() {
			c.Observe(info, 200, 1024, time.Millisecond)
		}
	})
}
