package control

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Analytics queries over the rolling window (analytics.go). A query selects
// whole minutes relative to now: [now-Since, now-Until), where "now" is the
// end of the current minute, so Until 0 includes the minute in progress.
// Each summary counts in the minute of its End, so traffic can appear up to
// one edge reporting interval (about 15s) later than it happened; that End
// is on the control plane's clock for an edge that stamps its send times,
// on the edge's own clock otherwise (placement, analytics.go).

// Default and allowed values of the query parameters.
const defaultAnalyticsSince = 15 * time.Minute

// What one query keeps (topAcc): zones and keys per top list. Ranges with
// fewer distinct zones or keys are summed exactly; past that, counts are
// upper bounds (PlatformAnalytics.TopZonesApproximate). Bounds a query's
// work and memory whatever the number of distinct zone IDs in the window.
const (
	maxQueryZones = 2 * maxBucketZones
	maxQueryItems = 4096
)

var analyticsSteps = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute}

// Visitor estimate methods and scope (VisitorEstimate).
const (
	VisitorsHLL        = "hll"
	VisitorsUpperBound = "approximate_upper_bound"
	ScopePlatform      = "platform"
)

// AnalyticsQuery selects a range of the analytics window.
type AnalyticsQuery struct {
	// Since is how long before now the range starts: whole minutes, at most
	// the window (Options.AnalyticsWindow). 0 means 15m, or the window if it
	// is shorter.
	Since time.Duration
	// Until is how long before now the range ends: whole minutes, less than
	// Since. 0 (the default) includes the current minute.
	Until time.Duration
	// Step is the resolution of the series: 1m (0 means 1m), 5m or 15m.
	// Since-Until must be a multiple of it.
	Step time.Duration
}

// AnalyticsParamError reports an invalid analytics query parameter. The API
// answers 400 with a field error.
type AnalyticsParamError struct {
	Field   string
	Message string
}

func (e *AnalyticsParamError) Error() string { return e.Field + ": " + e.Message }

// ParseAnalyticsQuery parses the since, until and step query parameters:
// Go durations in whole minutes ("15m", "1h"); "" takes the default.
// Errors are *AnalyticsParamError. Service.Analytics and ZoneAnalytics check
// the rest (since within the window, the step, the multiple).
func ParseAnalyticsQuery(since, until, step string) (AnalyticsQuery, error) {
	var q AnalyticsQuery
	var err error
	if q.Since, err = parseMinutes("since", since, false); err != nil {
		return q, err
	}
	if q.Until, err = parseMinutes("until", until, true); err != nil {
		return q, err
	}
	if q.Step, err = parseMinutes("step", step, false); err != nil {
		return q, err
	}
	return q, nil
}

func parseMinutes(field, v string, zeroOK bool) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		return 0, &AnalyticsParamError{field, `must be a duration in whole minutes, such as "15m"`}
	case d < 0:
		return 0, &AnalyticsParamError{field, "must not be negative"}
	case d%time.Minute != 0:
		return 0, &AnalyticsParamError{field, "must be a whole number of minutes"}
	case d == 0 && !zeroOK:
		return 0, &AnalyticsParamError{field, "must be at least 1m"}
	}
	return d, nil
}

// ---- results ----------------------------------------------------------------------

// Traffic is HTTP traffic with its breakdowns, as the edges counted it.
type Traffic struct {
	Requests uint64 `json:"requests"`
	Bytes    uint64 `json:"bytes"`
	// Status counts responses by class: 1xx..5xx, other.
	Status map[string]uint64 `json:"status"`
	// Cache counts cache statuses: hit, miss, expired, stale, revalidated,
	// bypass, none (the cache was not involved), other.
	Cache map[string]uint64 `json:"cache"`
	// CacheHitRatio is (hit+stale+revalidated) / (hit+stale+revalidated+
	// miss+expired): the share of cache lookups served from the cache. null
	// without lookups.
	CacheHitRatio *float64 `json:"cache_hit_ratio"`
	// Decisions counts enforced policy decisions by action; Simulated those
	// of rules in simulate mode.
	Decisions map[string]uint64 `json:"decisions"`
	Simulated map[string]uint64 `json:"simulated"`
}

// VisitorEstimate estimates the distinct client IPs of a range.
type VisitorEstimate struct {
	Estimate uint64 `json:"estimate"`
	// Method is VisitorsHLL when every summary carried its sketch (merged
	// exactly: the estimate of the union), VisitorsUpperBound when some did
	// not (their own estimates were added: an approximate upper bound).
	Method string `json:"method"`
	// Scope is ScopePlatform: edge summaries (schema 1) do not attribute
	// client IPs to zones.
	Scope string `json:"scope"`
}

// AnalyticsPoint is one step of a series.
type AnalyticsPoint struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	Traffic
	// UniqueVisitors (platform series only).
	UniqueVisitors *VisitorEstimate `json:"unique_visitors,omitempty"`
	// EdgesReporting is the number of edges whose summaries count here (for
	// a zone: that reported traffic of the zone).
	EdgesReporting int `json:"edges_reporting"`
	// Partial: a summary in this step was truncated by its edge, a minute
	// of it is still open, or ingestion dropped or folded data of it.
	Partial bool `json:"partial"`
}

// TopItem is a top-list entry. Count sums the edges' estimates, each an
// upper bound; keys an edge did not list are missing from its share, so
// the lists are approximate.
type TopItem struct {
	Key   string `json:"key"`
	Count uint64 `json:"count"`
}

// ZoneTraffic is one zone's share of the platform's traffic. ZoneID
// "__other__" aggregates zones not listed individually; "" counts requests
// that matched no zone.
type ZoneTraffic struct {
	ZoneID   string `json:"zone_id"`
	Name     string `json:"name,omitempty"`
	Requests uint64 `json:"requests"`
	Bytes    uint64 `json:"bytes"`
}

// AnalyticsRange describes what a result covers.
type AnalyticsRange struct {
	// Window is the retention of the rolling window, e.g. "60m".
	Window string    `json:"window"`
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
	Step   string    `json:"step"`
	// Partial is true when any step is partial (AnalyticsPoint.Partial).
	Partial bool `json:"partial"`
	// EdgesReporting is the number of distinct edges whose summaries count
	// in the range (for a zone: that reported traffic of the zone).
	EdgesReporting int `json:"edges_reporting"`
	// ZonesOmitted counts zone entries edges folded into "__other__" (an
	// edge lists at most 100 zones per summary) and ZonesFolded those the
	// control plane folded (at most 10,000 zones per minute, at most 512 of
	// them added by any one edge). While either is not 0, per-zone figures
	// may be lower than the zone's traffic.
	ZonesOmitted uint64 `json:"zones_omitted"`
	ZonesFolded  uint64 `json:"zones_folded"`
}

// DNSTotals counts authoritative DNS queries.
type DNSTotals struct {
	Queries uint64            `json:"queries"`
	RCodes  map[string]uint64 `json:"rcodes"`
}

// PlatformTotals are the platform's totals over a range.
type PlatformTotals struct {
	Traffic
	UniqueVisitors VisitorEstimate `json:"unique_visitors"`
	// Errors counts edge-generated responses by error code.
	Errors map[string]uint64 `json:"errors"`
	DNS    DNSTotals         `json:"dns"`
	// Summaries is the number of edge summaries in the range.
	Summaries uint64 `json:"summaries"`
	// RecordsDropped counts request log records the edges dropped (log
	// records only: the counts above are complete).
	RecordsDropped uint64 `json:"records_dropped"`
}

// PlatformAnalytics is the result of Service.Analytics.
type PlatformAnalytics struct {
	AnalyticsRange
	Totals       PlatformTotals   `json:"totals"`
	Series       []AnalyticsPoint `json:"series"`
	TopZones     []ZoneTraffic    `json:"top_zones"`
	TopHosts     []TopItem        `json:"top_hosts"`
	TopPaths     []TopItem        `json:"top_paths"` // keyed "host/path"
	TopClientIPs []TopItem        `json:"top_client_ips"`
	// TopZonesApproximate is true when the range held more distinct zones
	// than a query sums one by one (20,000): TopZones counts are then upper
	// bounds, Requests exceeding the zone's by at most 1/20,000 of the
	// range's requests.
	TopZonesApproximate bool               `json:"top_zones_approximate,omitempty"`
	Ingestion           AnalyticsIngestion `json:"ingestion"`
}

// ZoneAnalytics is the result of Service.ZoneAnalytics.
type ZoneAnalytics struct {
	ZoneID string `json:"zone_id"`
	Name   string `json:"name"`
	AnalyticsRange
	Totals Traffic          `json:"totals"`
	Series []AnalyticsPoint `json:"series"`
	// TopHosts and TopPaths are the platform's top lists restricted to the
	// zone's names (the zone's name and the names under it, except those
	// of more specific zones).
	TopHosts []TopItem `json:"top_hosts"`
	TopPaths []TopItem `json:"top_paths"`
	// TopClientIPs and UniqueVisitors cover the whole platform
	// (TopClientIPsScope, UniqueVisitors.Scope): edge summaries do not
	// attribute client IPs to zones.
	TopClientIPs      []TopItem       `json:"top_client_ips"`
	TopClientIPsScope string          `json:"top_client_ips_scope"`
	UniqueVisitors    VisitorEstimate `json:"unique_visitors"`
}

// ---- service ------------------------------------------------------------------------

// Analytics returns the platform's totals, series and top lists over the
// range q selects. Invalid parameters are *AnalyticsParamError. While the
// collector is disabled (a negative Options.AnalyticsInterval) and nothing
// was collected, it fails with an error wrapping ErrNotConfigured: there
// are no figures, not zeros.
func (s *Service) Analytics(ctx context.Context, q AnalyticsQuery) (*PlatformAnalytics, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.analytics.platform(q, s.now())
}

// ZoneAnalytics returns zone zoneID's totals, series and top lists over the
// range q selects: store.ErrNotFound for an unknown zone,
// *AnalyticsParamError for invalid parameters, and, like Analytics, an
// error wrapping ErrNotConfigured while the collector is disabled and
// nothing was collected.
func (s *Service) ZoneAnalytics(ctx context.Context, zoneID string, q AnalyticsQuery) (*ZoneAnalytics, error) {
	now := s.now()
	if _, err := s.analytics.resolve(q, now); err != nil {
		return nil, err
	}
	z, err := s.GetZone(ctx, zoneID)
	if err != nil {
		return nil, err
	}
	zones, err := s.ListZones(ctx)
	if err != nil {
		return nil, err
	}
	var inner []string // zones under z: their hosts are not z's
	for _, o := range zones {
		if o.ID != z.ID && strings.HasSuffix(o.Name, "."+z.Name) {
			inner = append(inner, o.Name)
		}
	}
	return s.analytics.zone(z.ID, z.Name, inner, q, now)
}

// ---- evaluation -------------------------------------------------------------------

// anRange is a resolved query: minutes [start, end) in steps of step.
type anRange struct {
	start, end, step int64
	q                AnalyticsQuery // with defaults applied
}

// resolve applies q's defaults and checks it against the window at now.
func (a *analytics) resolve(q AnalyticsQuery, now time.Time) (anRange, error) {
	win := time.Duration(a.window) * time.Minute
	if q.Since == 0 {
		q.Since = min(defaultAnalyticsSince, win)
	}
	if q.Step == 0 {
		q.Step = time.Minute
	}
	switch {
	case q.Since < 0 || q.Since%time.Minute != 0:
		return anRange{}, &AnalyticsParamError{"since", "must be a positive whole number of minutes"}
	case q.Since > win:
		return anRange{}, &AnalyticsParamError{"since", "must be at most the analytics window (" + fmtMinutes(win) + ")"}
	case q.Until < 0 || q.Until%time.Minute != 0:
		return anRange{}, &AnalyticsParamError{"until", "must be a whole number of minutes, 0 or more"}
	case q.Until >= q.Since:
		return anRange{}, &AnalyticsParamError{"until", "must be less than since"}
	}
	okStep := false
	for _, s := range analyticsSteps {
		okStep = okStep || q.Step == s
	}
	if !okStep {
		return anRange{}, &AnalyticsParamError{"step", "must be 1m, 5m or 15m"}
	}
	if (q.Since-q.Until)%q.Step != 0 {
		return anRange{}, &AnalyticsParamError{"step", fmt.Sprintf("the range (since %s minus until %s) must be a multiple of step %s",
			fmtMinutes(q.Since), fmtMinutes(q.Until), fmtMinutes(q.Step))}
	}
	next := minuteOf(now) + 1
	return anRange{
		start: next - int64(q.Since/time.Minute),
		end:   next - int64(q.Until/time.Minute),
		step:  int64(q.Step / time.Minute),
		q:     q,
	}, nil
}

// rangeInfo returns the AnalyticsRange header of rg.
func (a *analytics) rangeInfo(rg anRange) AnalyticsRange {
	return AnalyticsRange{
		Window: fmtMinutes(time.Duration(a.window) * time.Minute),
		Since:  minuteTime(rg.start),
		Until:  minuteTime(rg.end),
		Step:   fmtMinutes(rg.q.Step),
	}
}

// walk calls f for each step of rg with its start minute, the buckets in it
// and whether it is partial (a bucket truncated or lossy, or a minute still
// open at now). a.mu held (read).
//
// Minute m is open until a.grace after it ends (summaries ending in it may
// still be on their way to the Hub) and until a pass has run since then
// (LastPass), so a minute that no pass has covered is never complete.
func (a *analytics) walk(rg anRange, now time.Time, f func(start int64, bs []*anBucket, partial bool)) {
	bs := make([]*anBucket, 0, rg.step)
	for p := rg.start; p < rg.end; p += rg.step {
		bs = bs[:0]
		partial := false
		for m := p; m < p+rg.step; m++ {
			if closes := minuteTime(m + 1).Add(a.grace); now.Before(closes) || a.stats.LastPass.Before(closes) {
				partial = true // summaries of this minute may still arrive
			}
			if b := a.buckets[m]; b != nil {
				bs = append(bs, b)
				partial = partial || b.truncated || b.lossy
			}
		}
		f(p, bs, partial)
	}
}

// visitorAcc merges visitor sketches.
type visitorAcc struct {
	reg      []uint8 // nil until a sketch is merged
	noSketch uint64
}

func (v *visitorAcc) addBucket(b *anBucket) {
	if b.hll != nil {
		if v.reg == nil {
			v.reg = make([]uint8, hllM)
		}
		mergeHLL(v.reg, b.hll)
	}
	v.noSketch = satAdd(v.noSketch, b.noSketch)
}

func (v *visitorAcc) estimate() VisitorEstimate {
	e := VisitorEstimate{Method: VisitorsHLL, Scope: ScopePlatform}
	if v.reg != nil {
		e.Estimate = estimateHLL(v.reg)
	}
	if v.noSketch > 0 {
		e.Estimate = satAdd(e.Estimate, v.noSketch)
		e.Method = VisitorsUpperBound
	}
	return e
}

// platform evaluates a platform query.
func (a *analytics) platform(q AnalyticsQuery, now time.Time) (*PlatformAnalytics, error) {
	rg, err := a.resolve(q, now)
	if err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if err := a.notCollectedLocked(); err != nil {
		return nil, err
	}
	out := &PlatformAnalytics{AnalyticsRange: a.rangeInfo(rg), Ingestion: a.stats}
	var (
		total             counters
		allEdges          []uint64
		allVisitors       visitorAcc
		errs              = map[string]uint64{}
		rcodes            [nRcodes]uint64
		dns, summ, rdrops uint64
		hosts             = newTopAcc(a.queryItems)
		paths             = newTopAcc(a.queryItems)
		ips               = newTopAcc(a.queryItems)
		zones             = newTopAcc(a.queryZones)
	)
	a.walk(rg, now, func(start int64, bs []*anBucket, partial bool) {
		var c counters
		var edges []uint64
		var vis visitorAcc
		for _, b := range bs {
			c.add(&b.total)
			edges = orBits(edges, b.edges)
			vis.addBucket(b)
			allVisitors.addBucket(b)
			for k, v := range b.errors {
				errs[k] = satAdd(errs[k], v)
			}
			addArray(rcodes[:], b.rcodes[:])
			dns = satAdd(dns, b.dnsQueries)
			summ = satAdd(summ, b.summaries)
			rdrops = satAdd(rdrops, b.recordsDropped)
			out.ZonesOmitted = satAdd(out.ZonesOmitted, b.zonesOmitted)
			out.ZonesFolded = satAdd(out.ZonesFolded, b.zonesFolded)
			hosts.addAll(b.hosts, nil)
			paths.addAll(b.paths, nil)
			ips.addAll(b.ips, nil)
			for id, za := range b.zones {
				zones.add(id, za.name, za.requests, za.bytes)
			}
		}
		total.add(&c)
		allEdges = orBits(allEdges, edges)
		v := vis.estimate()
		out.Series = append(out.Series, AnalyticsPoint{
			Start: minuteTime(start), End: minuteTime(start + rg.step),
			Traffic: c.traffic(), UniqueVisitors: &v,
			EdgesReporting: countBits(edges), Partial: partial,
		})
		out.Partial = out.Partial || partial
	})
	out.EdgesReporting = countBits(allEdges)
	out.Totals = PlatformTotals{
		Traffic:        total.traffic(),
		UniqueVisitors: allVisitors.estimate(),
		Errors:         errs,
		DNS:            DNSTotals{Queries: dns, RCodes: namedCounts(rcodeNames[:], rcodes[:])},
		Summaries:      summ,
		RecordsDropped: rdrops,
	}
	out.TopZones = zones.zones(analyticsTopK)
	out.TopZonesApproximate = zones.approx
	out.TopHosts = hosts.items(analyticsTopK)
	out.TopPaths = paths.items(analyticsTopK)
	out.TopClientIPs = ips.items(analyticsTopK)
	return out, nil
}

// zone evaluates a query for zone id named name; inner are the names of
// more specific zones under it.
func (a *analytics) zone(id, name string, inner []string, q AnalyticsQuery, now time.Time) (*ZoneAnalytics, error) {
	rg, err := a.resolve(q, now)
	if err != nil {
		return nil, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if err := a.notCollectedLocked(); err != nil {
		return nil, err
	}
	out := &ZoneAnalytics{ZoneID: id, Name: name, AnalyticsRange: a.rangeInfo(rg), TopClientIPsScope: ScopePlatform}
	inZone := func(host string) bool {
		if !underName(host, name) {
			return false
		}
		for _, n := range inner {
			if underName(host, n) {
				return false
			}
		}
		return true
	}
	pathInZone := func(key string) bool {
		host, _, _ := strings.Cut(key, "/")
		return inZone(host)
	}
	var (
		total       counters
		allEdges    []uint64
		allVisitors visitorAcc
		hosts       = newTopAcc(a.queryItems)
		paths       = newTopAcc(a.queryItems)
		ips         = newTopAcc(a.queryItems)
	)
	a.walk(rg, now, func(start int64, bs []*anBucket, partial bool) {
		var c counters
		var edges []uint64
		for _, b := range bs {
			allVisitors.addBucket(b)
			out.ZonesOmitted = satAdd(out.ZonesOmitted, b.zonesOmitted)
			out.ZonesFolded = satAdd(out.ZonesFolded, b.zonesFolded)
			hosts.addAll(b.hosts, inZone)
			paths.addAll(b.paths, pathInZone)
			ips.addAll(b.ips, nil)
			za := b.zones[id]
			if za == nil {
				continue
			}
			c.add(&za.counters)
			for _, e := range za.edges {
				edges = setBit(edges, e)
			}
		}
		total.add(&c)
		allEdges = orBits(allEdges, edges)
		out.Series = append(out.Series, AnalyticsPoint{
			Start: minuteTime(start), End: minuteTime(start + rg.step),
			Traffic: c.traffic(), EdgesReporting: countBits(edges), Partial: partial,
		})
		out.Partial = out.Partial || partial
	})
	out.EdgesReporting = countBits(allEdges)
	out.Totals = total.traffic()
	out.TopHosts = hosts.items(analyticsTopK)
	out.TopPaths = paths.items(analyticsTopK)
	out.TopClientIPs = ips.items(analyticsTopK)
	out.UniqueVisitors = allVisitors.estimate()
	return out, nil
}

// traffic converts counters to the API form.
func (c *counters) traffic() Traffic {
	t := Traffic{
		Requests:  c.requests,
		Bytes:     c.bytes,
		Status:    namedCounts(statusClassNames[:], c.status[:]),
		Cache:     namedCounts(cacheStatusNames[:], c.cache[:]),
		Decisions: namedCounts(actionNames[:], c.decisions[:]),
		Simulated: namedCounts(actionNames[:], c.simulated[:]),
	}
	var hits, lookups uint64
	for _, i := range cacheHitStatuses {
		hits = satAdd(hits, c.cache[i])
	}
	lookups = hits
	for _, i := range cacheMissStatuses {
		lookups = satAdd(lookups, c.cache[i])
	}
	if lookups > 0 {
		r := float64(hits) / float64(lookups)
		t.CacheHitRatio = &r
	}
	return t
}

// namedCounts returns the non-zero counts by name (never nil).
func namedCounts(names []string, counts []uint64) map[string]uint64 {
	m := make(map[string]uint64)
	for i, v := range counts {
		if v > 0 {
			m[names[i]] = v
		}
	}
	return m
}

// topAcc sums counts (and bytes) per key over a query range in at most
// limit entries, by weighted space-saving (Metwally et al., "Efficient
// computation of frequent and top-k elements in data streams", 2005):
// while the range holds at most limit distinct keys the sums are exact;
// past that, a new key replaces the entry with the smallest count and
// inherits its counts, so counts become upper bounds (approx) and every key
// with more than total/limit of the count is kept. A query's work and
// memory are thus bounded by limit whatever the number of distinct keys in
// the window.
type topAcc struct {
	limit  int
	pos    map[string]*accEntry
	heap   []*accEntry // the entries; once full, a heap whose root ranks last
	approx bool        // an entry was replaced
}

type accEntry struct {
	key, name    string
	count, bytes uint64
	i            int // index in heap
}

func newTopAcc(limit int) *topAcc {
	return &topAcc{limit: max(limit, 1), pos: make(map[string]*accEntry)}
}

// add adds count and bytes to key; name names it if it has no name yet.
func (t *topAcc) add(key, name string, count, bytes uint64) {
	if e := t.pos[key]; e != nil {
		e.count = satAdd(e.count, count)
		e.bytes = satAdd(e.bytes, bytes)
		if e.name == "" {
			e.name = name
		}
		if len(t.heap) == t.limit {
			t.down(e.i) // it ranks earlier now
		}
		return
	}
	if len(t.heap) < t.limit {
		e := &accEntry{key: key, name: name, count: count, bytes: bytes, i: len(t.heap)}
		t.pos[key] = e
		t.heap = append(t.heap, e)
		if len(t.heap) == t.limit {
			for i := len(t.heap)/2 - 1; i >= 0; i-- {
				t.down(i)
			}
		}
		return
	}
	// Replace the entry that ranks last (reusing it).
	e := t.heap[0]
	delete(t.pos, e.key)
	e.key, e.name = key, name
	e.count, e.bytes = satAdd(e.count, count), satAdd(e.bytes, bytes)
	t.pos[key] = e
	t.approx = true
	t.down(0)
}

// addAll adds the counts of m whose keys pass keep (nil keeps all).
func (t *topAcc) addAll(m map[string]uint64, keep func(string) bool) {
	for k, v := range m {
		if keep == nil || keep(k) {
			t.add(k, "", v, 0)
		}
	}
}

// ranksAfter reports whether x ranks after y (a smaller count, then the
// larger key).
func ranksAfter(x, y *accEntry) bool {
	return x.count < y.count || (x.count == y.count && x.key > y.key)
}

// down restores the heap below i (the root ranks last).
func (t *topAcc) down(i int) {
	h := t.heap
	for {
		l, last := 2*i+1, i
		if l < len(h) && ranksAfter(h[l], h[last]) {
			last = l
		}
		if r := l + 1; r < len(h) && ranksAfter(h[r], h[last]) {
			last = r
		}
		if last == i {
			return
		}
		h[i], h[last] = h[last], h[i]
		h[i].i, h[last].i = i, last
		i = last
	}
}

// items returns the n first entries as top-list items.
func (t *topAcc) items(n int) []TopItem {
	b := newBestN(n, compareItems)
	for _, e := range t.heap {
		b.push(TopItem{Key: e.key, Count: e.count})
	}
	return b.sorted()
}

// zones returns the n first entries as zones (most requests first, ties by
// ID).
func (t *topAcc) zones(n int) []ZoneTraffic {
	b := newBestN(n, func(x, y ZoneTraffic) int {
		return compareItems(TopItem{Key: x.ZoneID, Count: x.Requests}, TopItem{Key: y.ZoneID, Count: y.Requests})
	})
	for _, e := range t.heap {
		b.push(ZoneTraffic{ZoneID: e.key, Name: e.name, Requests: e.count, Bytes: e.bytes})
	}
	return b.sorted()
}

// underName reports whether host is name or a name under it.
func underName(host, name string) bool {
	return host == name || strings.HasSuffix(host, "."+name)
}

// minuteTime returns the start of Unix minute m.
func minuteTime(m int64) time.Time { return time.Unix(m*60, 0).UTC() }

// fmtMinutes formats d in whole minutes ("15m").
func fmtMinutes(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
}
