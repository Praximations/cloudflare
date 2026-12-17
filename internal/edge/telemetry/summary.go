package telemetry

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

const (
	// SummarySchema is the version of the Summary encoding.
	SummarySchema = 1
	// MaxSummaryBytes bounds the JSON encoding of a Summary (the edge status
	// report carries it, contract C2/C5).
	MaxSummaryBytes = 64 << 10
	// SummaryTopK is the number of entries in each top list.
	SummaryTopK = 10
	// OtherZoneID is the ID of the summary entry that aggregates zones beyond
	// the per-interval and per-summary limits.
	OtherZoneID = "__other__"

	maxTrackedZones  = 10000 // zones tracked per interval; more fold into OtherZoneID
	maxSummaryZones  = 100   // zones listed in a summary; more fold into OtherZoneID
	maxErrorCodes    = 32    // distinct edge error codes per interval
	maxSummaryKeyLen = 256   // bytes of a host, path or zone key
	nShards          = 8     // sketch shards per interval (lock spreading)
	shardTopK        = 64    // space-saving counters per shard and list
)

// Summary is the telemetry of one interval, for the edge status report. It is
// plain JSON-encodable data; its encoding is at most MaxSummaryBytes, and
// Truncated reports that detail was folded or dropped to stay within it.
type Summary struct {
	Schema int       `json:"schema"`
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	// Boot identifies the Collector that produced the summary: random,
	// new for every Collector (every edge process, and an edge restarted
	// within one). Seq numbers that Collector's intervals 1, 2, … in the
	// order they ended (Rotate; Reset ends one without a summary and
	// uses its number too). A receiver that sees Seq skip within a Boot
	// knows how many summaries never reached it, and one that sees a new
	// Boot knows the edge restarted. Rotate sets both; a snapshot of the
	// current interval (Collector.Summary) has neither. Older edges send
	// neither.
	Boot string `json:"boot,omitempty"`
	Seq  uint64 `json:"seq,omitempty"`
	// Final marks the last summary of a Boot: the edge sets it on the
	// report it sends at shutdown. A receiver holding a Boot's final
	// summary knows that Boot ended cleanly; one whose last summary of a
	// Boot is not final when a new Boot appears knows the old Boot's last
	// interval is lost (the final report was not delivered, or the edge
	// crashed).
	Final      bool    `json:"final,omitempty"`
	SampleRate float64 `json:"sample_rate"`
	Requests   uint64  `json:"requests"`
	Bytes      uint64  `json:"bytes"`
	// Dropped counts telemetry records dropped in this interval.
	Dropped uint64 `json:"dropped"`
	// Errors counts edge-generated responses by error code.
	Errors map[string]uint64 `json:"errors,omitempty"`
	// Zones are sorted by requests (descending), then ID; an entry with ID
	// OtherZoneID, last, aggregates the rest.
	Zones []ZoneSummary `json:"zones,omitempty"`
	// ZonesOmitted is the number of listed zones folded into OtherZoneID.
	ZonesOmitted int `json:"zones_omitted,omitempty"`
	// Top lists (space-saving estimates, merged across shards). Paths are
	// keyed "host/path" without the query.
	TopHosts     []Item `json:"top_hosts,omitempty"`
	TopPaths     []Item `json:"top_paths,omitempty"`
	TopClientIPs []Item `json:"top_client_ips,omitempty"`
	// UniqueVisitors estimates distinct client IPs; Visitors is the
	// mergeable sketch behind it (omitted when empty or for size).
	UniqueVisitors uint64       `json:"unique_visitors"`
	Visitors       *HyperLogLog `json:"visitors,omitempty"`
	DNS            DNSSummary   `json:"dns"`
	// Truncated: detail was folded or dropped to fit MaxSummaryBytes, or
	// an observation was still in progress when Rotate gave up waiting
	// for it (rotateSettleTimeout), so its counts may be missing.
	Truncated bool `json:"truncated,omitempty"`
}

// ZoneSummary is one zone's HTTP traffic in an interval. Maps omit zero
// counts.
type ZoneSummary struct {
	ID       string `json:"id"`
	Name     string `json:"name,omitempty"`
	Requests uint64 `json:"requests"`
	Bytes    uint64 `json:"bytes"`
	// Status counts responses by class: 1xx..5xx, other.
	Status map[string]uint64 `json:"status,omitempty"`
	// Cache counts cache statuses: hit, miss, expired, stale, revalidated,
	// bypass, none (cache not involved), other.
	Cache map[string]uint64 `json:"cache,omitempty"`
	// Decisions counts enforced policy decisions by action; Simulated those
	// only logged by rules in simulate mode.
	Decisions map[string]uint64 `json:"decisions,omitempty"`
	Simulated map[string]uint64 `json:"simulated,omitempty"`
}

// DNSSummary is the authoritative DNS traffic of an interval.
type DNSSummary struct {
	Queries  uint64            `json:"queries"`
	RCodes   map[string]uint64 `json:"rcodes,omitempty"`
	TopZones []Item            `json:"top_zones,omitempty"`
}

// ---- interval state -------------------------------------------------------------

// interval accumulates one summary interval. Counters are atomics; sketches
// live in shards chosen round-robin, each behind its own mutex, and are
// merged when the summary is taken.
type interval struct {
	start time.Time
	// writers counts the observations in progress on the interval
	// (Collector.acquire): Rotate waits for them before summarising it.
	writers atomic.Int64

	requests, bytes, dropped atomic.Uint64

	zmu       sync.RWMutex
	zones     map[string]*zoneStats
	zoneOther *zoneStats

	emu    sync.Mutex
	errors map[string]uint64

	dnsQueries atomic.Uint64
	dnsRCodes  [nRcodes]atomic.Uint64

	rr     atomic.Uint32
	shards [nShards]shard
}

type zoneStats struct {
	id, name  string
	requests  atomic.Uint64
	bytes     atomic.Uint64
	status    [nStatusClasses]atomic.Uint64
	cache     [nCacheStatuses]atomic.Uint64
	decisions [nActions]atomic.Uint64
	simulated [nActions]atomic.Uint64
}

type shard struct {
	mu       sync.Mutex
	hosts    *TopK
	paths    *TopK
	ips      *TopK
	dnsZones *TopK
	visitors HyperLogLog // registers allocated on first Add
	_        [64]byte    // keep shard mutexes on separate cache lines
}

func newInterval(start time.Time) *interval {
	return &interval{
		start:     start,
		zones:     make(map[string]*zoneStats),
		zoneOther: &zoneStats{id: OtherZoneID},
		errors:    make(map[string]uint64),
	}
}

func (iv *interval) zone(id, name string) *zoneStats {
	id = truncateUTF8(id, maxSummaryKeyLen)
	iv.zmu.RLock()
	z, n := iv.zones[id], len(iv.zones)
	iv.zmu.RUnlock()
	if z != nil {
		return z
	}
	if n >= maxTrackedZones {
		return iv.zoneOther
	}
	iv.zmu.Lock()
	defer iv.zmu.Unlock()
	if z := iv.zones[id]; z != nil {
		return z
	}
	if len(iv.zones) >= maxTrackedZones {
		return iv.zoneOther
	}
	z = &zoneStats{id: strings.Clone(id), name: strings.Clone(truncateUTF8(name, maxSummaryKeyLen))}
	iv.zones[z.id] = z
	return z
}

func (iv *interval) shard() *shard {
	return &iv.shards[iv.rr.Add(1)%nShards]
}

func (iv *interval) observeHTTP(info *reqctx.Info, class, cache int, bytes uint64, decisions []reqctx.Decision, path string) {
	iv.requests.Add(1)
	iv.bytes.Add(bytes)
	z := iv.zone(info.ZoneID, info.ZoneName)
	z.requests.Add(1)
	z.bytes.Add(bytes)
	z.status[class].Add(1)
	z.cache[cache].Add(1)
	for _, d := range decisions {
		if d.Simulated {
			z.simulated[actionIndex(d.Action)].Add(1)
		} else {
			z.decisions[actionIndex(d.Action)].Add(1)
		}
	}
	if info.EdgeError != "" {
		iv.addError(info.EdgeError)
	}

	host := truncateUTF8(info.Host, maxSummaryKeyLen)
	var pathKey string
	if path != "" {
		if len(path) > maxSummaryKeyLen {
			path = path[:maxSummaryKeyLen]
		}
		pathKey = truncateUTF8(host+path, maxSummaryKeyLen)
	}
	var ipKey string
	var ip16 [16]byte
	if info.ClientIP.IsValid() {
		ipKey = info.ClientIP.String()
		ip16 = info.ClientIP.As16()
	}

	s := iv.shard()
	s.mu.Lock()
	defer s.mu.Unlock()
	if host != "" {
		s.hosts = addTop(s.hosts, host)
	}
	if pathKey != "" {
		s.paths = addTop(s.paths, pathKey)
	}
	if ipKey != "" {
		s.ips = addTop(s.ips, ipKey)
		s.visitors.AddBytes(ip16[:])
	}
}

func (iv *interval) observeDNS(zone string, rcode int) {
	iv.dnsQueries.Add(1)
	iv.dnsRCodes[rcode].Add(1)
	if zone == "" {
		return
	}
	s := iv.shard()
	s.mu.Lock()
	s.dnsZones = addTop(s.dnsZones, zone)
	s.mu.Unlock()
}

func addTop(t *TopK, key string) *TopK {
	if t == nil {
		t = NewTopK(shardTopK)
	}
	t.Add(key, 1)
	return t
}

func (iv *interval) addError(code string) {
	code = truncateUTF8(code, 64)
	iv.emu.Lock()
	defer iv.emu.Unlock()
	if _, ok := iv.errors[code]; !ok && len(iv.errors) >= maxErrorCodes {
		code = OtherLabelValue
	}
	iv.errors[code]++
}

// ---- summarising ------------------------------------------------------------------

func (iv *interval) scalarSummary(end time.Time, rate float64) Summary {
	return Summary{
		Schema:     SummarySchema,
		Start:      iv.start,
		End:        end,
		SampleRate: rate,
		Requests:   iv.requests.Load(),
		Bytes:      iv.bytes.Load(),
		Dropped:    iv.dropped.Load(),
		DNS:        DNSSummary{Queries: iv.dnsQueries.Load()},
	}
}

func (iv *interval) summarize(end time.Time, rate float64) Summary {
	s := iv.scalarSummary(end, rate)

	iv.emu.Lock()
	if len(iv.errors) > 0 {
		s.Errors = make(map[string]uint64, len(iv.errors))
		for k, v := range iv.errors {
			s.Errors[k] = v
		}
	}
	iv.emu.Unlock()

	iv.zmu.RLock()
	zones := make([]ZoneSummary, 0, len(iv.zones)+1)
	for _, z := range iv.zones {
		zones = append(zones, z.summary())
	}
	iv.zmu.RUnlock()
	slices.SortFunc(zones, compareZones)
	other := iv.zoneOther.summary()
	if len(zones) > maxSummaryZones {
		s.ZonesOmitted = len(zones) - maxSummaryZones
		for _, z := range zones[maxSummaryZones:] {
			other.add(z)
		}
		zones = zones[:maxSummaryZones]
	}
	if other.Requests > 0 {
		zones = append(zones, other)
	}
	if len(zones) > 0 {
		s.Zones = zones
	}

	hosts, paths, ips, dnsZones := NewTopK(shardTopK), NewTopK(shardTopK), NewTopK(shardTopK), NewTopK(shardTopK)
	visitors := NewHyperLogLog()
	for i := range iv.shards {
		sh := &iv.shards[i]
		sh.mu.Lock()
		_ = hosts.Merge(sh.hosts)
		_ = paths.Merge(sh.paths)
		_ = ips.Merge(sh.ips)
		_ = dnsZones.Merge(sh.dnsZones)
		_ = visitors.Merge(&sh.visitors)
		sh.mu.Unlock()
	}
	s.TopHosts = topItems(hosts)
	s.TopPaths = topItems(paths)
	s.TopClientIPs = topItems(ips)
	s.UniqueVisitors = visitors.Estimate()
	if s.UniqueVisitors > 0 {
		s.Visitors = visitors
	}

	s.DNS.TopZones = topItems(dnsZones)
	for i := range iv.dnsRCodes {
		if n := iv.dnsRCodes[i].Load(); n > 0 {
			if s.DNS.RCodes == nil {
				s.DNS.RCodes = make(map[string]uint64)
			}
			s.DNS.RCodes[rcodeNames[i]] = n
		}
	}
	return fitSummary(s)
}

func topItems(t *TopK) []Item {
	items := t.Top()
	if len(items) > SummaryTopK {
		items = items[:SummaryTopK]
	}
	if len(items) == 0 {
		return nil
	}
	return items
}

func compareZones(a, b ZoneSummary) int {
	if c := cmp.Compare(b.Requests, a.Requests); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

func (z *zoneStats) summary() ZoneSummary {
	zs := ZoneSummary{ID: z.id, Name: z.name, Requests: z.requests.Load(), Bytes: z.bytes.Load()}
	zs.Status = countMap(z.status[:], statusClassNames[:])
	zs.Cache = countMap(z.cache[:], cacheNames[:])
	zs.Decisions = countMap(z.decisions[:], actionNames[:])
	zs.Simulated = countMap(z.simulated[:], actionNames[:])
	return zs
}

func countMap(counts []atomic.Uint64, names []string) map[string]uint64 {
	var m map[string]uint64
	for i := range counts {
		if n := counts[i].Load(); n > 0 {
			if m == nil {
				m = make(map[string]uint64)
			}
			m[names[i]] = n
		}
	}
	return m
}

// add folds o's counts into z.
func (z *ZoneSummary) add(o ZoneSummary) {
	z.Requests += o.Requests
	z.Bytes += o.Bytes
	z.Status = addCounts(z.Status, o.Status)
	z.Cache = addCounts(z.Cache, o.Cache)
	z.Decisions = addCounts(z.Decisions, o.Decisions)
	z.Simulated = addCounts(z.Simulated, o.Simulated)
}

func addCounts(dst, src map[string]uint64) map[string]uint64 {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]uint64, len(src))
	}
	for k, v := range src {
		dst[k] += v
	}
	return dst
}

// fitSummary sheds detail until the JSON encoding fits MaxSummaryBytes: the
// visitors sketch first (its estimate stays), then the smaller half of the
// zones (folded into OtherZoneID), then the top lists, then error codes.
func fitSummary(s Summary) Summary {
	for {
		b, err := json.Marshal(s)
		if err == nil && len(b) <= MaxSummaryBytes {
			return s
		}
		s.Truncated = true
		switch {
		case s.Visitors != nil:
			s.Visitors = nil
		case listedZones(s.Zones) > 1:
			s.Zones, s.ZonesOmitted = foldZones(s.Zones, listedZones(s.Zones)/2, s.ZonesOmitted)
		case len(s.TopHosts)+len(s.TopPaths)+len(s.TopClientIPs)+len(s.DNS.TopZones) > 0:
			s.TopHosts = s.TopHosts[:len(s.TopHosts)/2]
			s.TopPaths = s.TopPaths[:len(s.TopPaths)/2]
			s.TopClientIPs = s.TopClientIPs[:len(s.TopClientIPs)/2]
			s.DNS.TopZones = s.DNS.TopZones[:len(s.DNS.TopZones)/2]
		case len(s.Errors) > 0 || len(s.Zones) > 0 || len(s.DNS.RCodes) > 0:
			s.Errors, s.Zones, s.DNS.RCodes = nil, nil, nil
		default:
			return s // scalars only: always far below the limit
		}
	}
}

// listedZones is the number of zones other than the OtherZoneID entry.
func listedZones(zs []ZoneSummary) int {
	if n := len(zs); n > 0 && zs[n-1].ID == OtherZoneID {
		return n - 1
	}
	return len(zs)
}

// foldZones keeps the first keep listed zones and folds the rest into the
// OtherZoneID entry.
func foldZones(zs []ZoneSummary, keep, omitted int) ([]ZoneSummary, int) {
	n := listedZones(zs)
	other := ZoneSummary{ID: OtherZoneID}
	if n < len(zs) {
		other = zs[n]
	}
	for _, z := range zs[keep:n] {
		other.add(z)
	}
	omitted += n - keep
	out := append(zs[:keep:keep], other)
	return out, omitted
}
