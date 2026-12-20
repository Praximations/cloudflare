package control

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"log/slog"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// Network analytics aggregation (capability map row 21, contract C5;
// docs/research/compute-storage-queues.md §3).
//
// Every edge sends the telemetry summary of its last reporting interval
// (about 15s) in configsync.Status.Summary; the Hub keeps each edge's latest
// status, and queues every summary it receives for analytics
// (Hub.SummariesSince, bounded: configsync/summaries.go) from the moment
// New declares the collector the Hub's reader (Hub.QueueSummaries), so the
// first pass gets every summary received since, not only each edge's
// last. Every AnalyticsInterval a collector pass folds every summary the
// Hub received since the previous pass into one-minute buckets, keyed by
// the minute of the summary's End: on the Hub's clock when the edge
// stamps its requests with their send time, on the edge's own clock
// otherwise (placement, below). The control plane keeps
// AnalyticsWindow of buckets (a bounded rolling window, deliberately not a
// time-series database) and answers queries over it (analytics_query.go).
//
//   - A summary is identified by (edge ID, Start, End): an edge re-sends the
//     summary of its last interval with every state report, so a repeated
//     summary is never counted twice.
//   - Placement. An edge that stamps every request with its send time
//     (configsync.EdgeSummary.Sent, the edge's clock as it sent the
//     request that first brought the summary) shows its clock offset with
//     each summary (carrierOffset): Sent - Received, the offset less that
//     one request's transit; or Reported - Received when that is larger
//     (the edge's clock went back between building the status and sending
//     it: Reported is on the clock the summary's times were written on).
//     The summary's minute, and the minutes of the gaps it shows, are
//     taken at its times less that offset: on the Hub's clock, late by
//     that request's transit at most and (the summary ended before its
//     request was sent) never after it arrived. A skewed edge's traffic
//     lands in the minute it was served, and before that minute closes
//     as a prompt edge's does (analyticsDeliveryGrace): placed on its own
//     clock, a summary of an edge 90s behind reached the Hub after the
//     minute of its End had closed, and a minute the queries had answered
//     as complete changed; one 3m30s ahead was dropped (Future). Each
//     summary is placed with its own carrier's offset, never with the
//     boot's best estimate (the largest, below): that one is stale once
//     the edge's clock steps back and would file every later summary that
//     much too early, into minutes already answered. A summary is placed
//     once, when a pass folds it: no count moves afterwards. An offset of
//     at most analyticsSkewTolerance is not corrected (the clocks agree as
//     far as a request's transit lets them tell), and edges that do not
//     stamp their requests (older builds), or whose send time is ignored
//     (more than analyticsMaxClockOffset off), are placed on their own
//     clock, as before.
//   - An edge starts each interval where the previous one ended, so a
//     summary starting later than the edge's last End reveals summaries
//     that never reached analytics: an edge or its transport may drop one,
//     and the Hub drops the oldest unread ones of an edge when its backlog
//     bounds are reached (counted: HubEvicted). The gap is counted (Gaps)
//     and its minutes are partial. (Before the Hub queued summaries, two
//     arriving between two passes lost the first.) (An edge restart also
//     shows as a gap: the control plane cannot tell it from a lost
//     summary.) A summary the Hub hands out after dropping some of the
//     edge's (configsync.EdgeSummary.Dropped) is a gap too, also when
//     analytics has not seen the edge before (no End to measure from:
//     the gap reaches back to EdgeSummary.DroppedSince, before which none
//     of the dropped intervals ended, and at least Dropped intervals as
//     long as this one; when this one is a duplicate or cannot be
//     decoded, from DroppedSince to the current minute).
//     (Until the collector declared itself the Hub's reader when it was
//     created, the Hub kept only each edge's newest summary until the
//     first pass: every summary an edge sent before it but the last was
//     lost and nothing counted it, PD-1.)
//   - Edges number their summaries (telemetry Summary.Boot, random per
//     edge start, and Seq, 1, 2, … per interval) and mark the last one
//     of a boot, sent at a graceful stop, Final. For such an edge the
//     numbers decide, not the times: a Seq that skips is a gap of that
//     many summaries (MissingSummaries), placed between the edge's last
//     End of that boot and the Start of the summary that shows it (when
//     the edge's clock went back between the two the gap cannot be
//     placed: UnplacedGaps, and the minute the summary counts in is
//     partial instead); a Seq that does not skip is no gap, whatever the
//     times say (a clock step). A boot that stops reporting without its
//     Final summary lost its last interval (its final report was not
//     delivered, or it crashed): a gap from its last End on (its number
//     is unknown: not in MissingSummaries). A boot has stopped when a
//     newer boot of the edge began after its last End (a restart: the
//     gap reaches to the new boot's Start), when the Hub no longer counts
//     the edge as live (configsync.HubOptions.LiveWindow: it stopped for
//     good, or is cut off; the gap is its last End's minute and the next
//     interval's), or when a newer boot of the edge reports and the Hub
//     received none of its summaries for LiveWindow and its longest
//     interval (the newer boot began before its last End: a restart
//     across which the edge's clock went back, or two processes under
//     one edge ID, the older of which stopped). A boot that reports again
//     after that (a partition that healed) adds the numbers it skipped to
//     that gap. A new boot is a restart: no gap when the previous boot's
//     last summary was Final and the new one starts at 1; otherwise the
//     new boot's earlier summaries (Seq above 1) are missing too. An edge
//     analytics has not seen yet whose first summary has Seq above 1 lost
//     the summaries before it that ended after analytics started (PD-1c:
//     lost in transport, e.g. the first after a control-plane start): a
//     gap back to that start, on the edge's clock. The edge's clock
//     offset is estimated from the send time it stamps on every request
//     (configsync.EdgeSummary.Sent - Received: lower than the offset by
//     that request's transit only; a send time more than
//     analyticsMaxClockOffset off is absurd, ignored and counted,
//     SendTimesIgnored), or from Reported - Received (lower by however
//     long the status waited to be sent, e.g. for a poll after a failed
//     report-only request) when that is larger or there is no usable send
//     time (an edge that does not stamp it): the largest over the boot's
//     summaries, the minimum-delay estimate. The
//     judgement waits for the boot's next summary, or
//     analyticsDeliveryGrace, because the first one's estimate may be
//     short by its wait or by a slow new connection. Summaries that ended
//     before analytics started are not counted: the previous control
//     plane may have folded them, and this one never had them. An edge
//     analytics
//     forgot (not live, no data left in the window) keeps its boots, so
//     its numbers continue when it reports again. Edges that do not
//     number their summaries (older builds) are chained by time only, as
//     above.
//   - A summary whose End (as placed) lies before the window is dropped
//     (Late), one more than analyticsFutureMinutes ahead of the control
//     plane's clock too (Future); both are counted and make the current
//     minute partial (the edge's clock is off, or, placed with its
//     offset, the summary claims to have ended that long before its
//     request was sent; its traffic is of now).
//   - A bucket lists at most 10,000 zones, and at most 512 added by any one
//     edge; the traffic of further zones is folded into the "__other__" zone
//     and counted (ZonesFolded).
//   - Top lists are merged by summing each key's counts (the edge's counts
//     are space-saving upper bounds) and pruned to the bucketTopKeep largest
//     keys whenever a bucket's list exceeds bucketTopPrune keys; queries
//     report the 20 largest. They are approximate.
//   - Unique visitors merge the edges' HyperLogLog sketches register-wise
//     (exact union); a summary without a sketch adds its own estimate, and
//     the result is then labelled an approximate upper bound.
//
// Memory is bounded by construction: at most AnalyticsWindow/1m +
// analyticsFutureMinutes + 1 buckets (the window is at most 3h); per bucket
// at most maxBucketZones zones, maxBucketEdgePairs (zone, edge) pairs, one
// zone counter per edge, maxBucketErrors error codes, bucketTopPrune keys
// per top list (keys at most 256 bytes) and one 16 KiB sketch; at most
// configsync.MaxEdges edges with a 4-entry de-duplication ring and two
// boots (IDs of at most 64 bytes) each, and the two boots of at most
// configsync.MaxEdges edges it forgot (a few hundred bytes each). A
// bucket holding the most zones costs a few MB; a typical one (hundreds of
// zones) a few tens of KB. A pass decodes and folds one summary at a time:
// a decoded summary is at most a few tens of KB (analytics_wire.go), and
// decoding a hostile 64 KiB one allocates at most a few MB before it is
// rejected. A query keeps at most maxQueryZones zones and maxQueryItems
// keys per top list (analytics_query.go). (The summaries a pass reads,
// Hub.SummariesSince, are the Hub's copies of those it received since the
// previous pass.)
//
// Analytics is T3-like (D6): the collector runs on its own goroutine under
// its own locks, never holds the Hub's lock (the Hub returns copies), and
// a failure of any kind (an undecodable summary, a recovered panic) is
// counted and never affects publishing, polling or the request path.
// Decoding is bounded and panic-free by construction (analytics_wire.go);
// panics are still recovered at each summary and at each pass.

// Defaults and limits of the analytics window.
const (
	// The Hub keeps the summaries a pass has not read, within bounds
	// (configsync/summaries.go: four per edge besides its newest), so a
	// pass need not look at every edge between two of its reports; the
	// interval sets how soon a minute closes (analytics_query.go walk).
	// The default is a third of the edges' default report interval (15s),
	// the maximum that interval. Summaries missed anyway are detected
	// (AnalyticsIngestion.Gaps).
	defaultAnalyticsInterval = 5 * time.Second
	maxAnalyticsInterval     = 15 * time.Second
	defaultAnalyticsWindow   = 60 * time.Minute
	maxAnalyticsWindow       = 3 * time.Hour

	// analyticsFutureMinutes is how many minutes past the control plane's
	// current minute a summary's End may lie (edge clocks running ahead).
	analyticsFutureMinutes = 2
	// analyticsDeliveryGrace is how long after its End a summary may take to
	// reach the Hub: a report request (5s timeout) normally, the edge's
	// next long poll (30s wait) when the report request failed or the
	// server lacks it. A minute is open (partial) until this long after it
	// ends and until a pass has run since (analytics_query.go walk).
	analyticsDeliveryGrace = 45 * time.Second
	// analyticsGapTolerance is how much later than the edge's last End a
	// summary may start before it counts as a gap (edges chain intervals
	// exactly; this absorbs encodings that round times).
	analyticsGapTolerance = time.Second
	// analyticsLiveWindow stands in for the Hub's LiveWindow without a Hub
	// (configsync's default).
	analyticsLiveWindow = 90 * time.Second
	// analyticsMaxClockOffset bounds the clock offset a send time may show
	// (configsync.EdgeSummary.Sent - Received): one further off is absurd
	// (a clock a day or more off is broken, not skewed; a stamp that far
	// is more likely made up), ignored and counted (SendTimesIgnored).
	// It also keeps every sum of times and durations far from overflow.
	analyticsMaxClockOffset = 24 * time.Hour
	// analyticsSkewTolerance: a clock offset a summary's carrier shows
	// (carrierOffset) of at most this is not corrected when the summary
	// is placed: within it the edge's clock and the Hub's agree as far as
	// a request's transit lets them tell (NTP keeps clocks within
	// milliseconds), and the summary keeps the minute of its End on the
	// edge's clock.
	analyticsSkewTolerance = time.Second

	maxBucketZones     = 10000 // zones listed per bucket; more fold into "__other__"
	maxBucketEdgeZones = 512   // zones one edge may add to a bucket's table (4 summaries of 101 fit)
	maxBucketEdgePairs = 100000
	maxBucketErrors    = 64 // edge error codes per bucket; more fold into "__other__"
	bucketTopKeep      = 128
	bucketTopPrune     = 512
	analyticsTopK      = 20 // entries of each top list in query results
	analyticsDedupRing = 4  // recent summary keys remembered per edge
)

// AnalyticsIngestion counts what the analytics collector did since the
// control plane started.
type AnalyticsIngestion struct {
	// Passes is the number of collector passes.
	Passes uint64 `json:"passes"`
	// Summaries is the number of summaries folded into the window.
	Summaries uint64 `json:"summaries"`
	// Duplicates were seen before (same edge, Start and End, or the same
	// bytes) and not counted again.
	Duplicates uint64 `json:"duplicates"`
	// Late summaries ended before the window and were dropped; Future ones
	// ended too far ahead of the control plane's clock. (Where a summary
	// ended is where it is placed: on the Hub's clock for an edge that
	// stamps its send times, on the edge's own otherwise.)
	Late   uint64 `json:"late"`
	Future uint64 `json:"future"`
	// SchemaRejected summaries had a schema this build does not decode;
	// Malformed ones did not decode; Oversize ones exceeded 64 KiB.
	SchemaRejected uint64 `json:"schema_rejected"`
	Malformed      uint64 `json:"malformed"`
	Oversize       uint64 `json:"oversize"`
	// SketchErrors counts unique-visitor sketches that did not decode (the
	// summary's own estimate was used instead).
	SketchErrors uint64 `json:"sketch_errors"`
	// Gaps counts summaries that started later than their edge's previous
	// one ended, or that the Hub handed out after dropping some of the
	// edge's before them: the summaries in between never reached
	// analytics (lost in transport, dropped by the Hub (HubEvicted),
	// rejected, or the edge restarted). For edges that number their
	// summaries (MissingSummaries) the numbers decide instead: a gap is
	// a Seq that skips, an edge first seen with Seq above 1 whose earlier
	// summaries ended after analytics started, a restart whose new boot
	// starts above Seq 1, or a boot that stopped reporting without its
	// final summary (a restart, the edge no longer live, or an older
	// boot silent while a newer one reports: see the package comment).
	// The minutes of each gap are partial.
	Gaps uint64 `json:"gaps"`
	// MissingSummaries counts the summaries that the numbering of their
	// edge (telemetry Summary.Boot and Seq) shows never reached analytics:
	// the numbers a Seq skips within a boot, and the numbers below the
	// first Seq of a new boot. For an edge analytics had not seen, only
	// those that ended after analytics started count, estimated from the
	// length of the summary that shows them. An edge analytics forgot
	// (not live, no data left in the window) and that reports again
	// continues its numbers. A summary the Hub dropped (HubEvicted) or
	// that was rejected (Malformed, SchemaRejected, Oversize) is missing
	// too and counts here as well. The last interval of a boot whose
	// final summary never arrived is a gap but not counted here (a
	// crashed edge sends none). Edges of older builds do not number their
	// summaries: their losses show in Gaps only.
	MissingSummaries uint64 `json:"missing_summaries"`
	// UnplacedGaps counts the gaps (each also in Gaps) that analytics could
	// not place in time: the edge's clock went back between the last
	// summary it had and the one that shows the gap. The minute the
	// latter counts in is partial instead.
	UnplacedGaps uint64 `json:"unplaced_gaps"`
	// SendTimesIgnored counts the summaries whose send time (the edge's
	// clock when it sent the request that brought the summary,
	// configsync.EdgeSummary.Sent) lay more than 24 hours from when the
	// Hub received them: absurd, so ignored. The edge's clock offset is
	// then estimated without it, as for an edge that does not stamp its
	// requests (from Reported), and the summary is placed on the edge's
	// own clock.
	SendTimesIgnored uint64 `json:"send_times_ignored"`
	// HubEvicted counts the summaries the Hub received and dropped before
	// a pass read them (an edge's backlog, or every edge's, was full; or,
	// with the collector disabled, a newer one replaced it before a
	// CollectAnalytics call read it: configsync.SummaryBatch.Evicted).
	// Each also shows as a gap, unless the Hub forgot the edge (MaxEdges)
	// and it never reported again.
	HubEvicted uint64 `json:"hub_evicted"`
	// ZonesFolded counts zone entries folded into "__other__" because a
	// bucket was full, or held as many zones added by the reporting edge as
	// one edge may add.
	ZonesFolded uint64 `json:"zones_folded"`
	// EdgePairsDropped counts (zone, edge) pairs not recorded because a
	// bucket's budget was spent: per-zone edge counts are then lower bounds.
	EdgePairsDropped uint64 `json:"edge_pairs_dropped"`
	// EdgesOverflow counts summaries dropped because the edge table was
	// full of edges whose data is still in the window.
	EdgesOverflow uint64 `json:"edges_overflow"`
	// Panics counts recovered panics (each also drops what it was doing).
	Panics uint64 `json:"panics"`
	// LastPass is when the last pass ran (zero before the first).
	LastPass time.Time `json:"last_pass"`
}

// analytics is the rolling window and its collector state.
type analytics struct {
	interval   time.Duration // < 0: no collector loop
	window     int64         // minutes kept, the current one included
	grace      time.Duration // a bucket stays open this long after its minute ends
	started    time.Time     // when analytics was created (the control plane's clock)
	liveWindow time.Duration // the Hub's LiveWindow: a boot silent this long (and an interval) has stopped
	log        *slog.Logger

	// Limits (fields so tests can lower them).
	maxZones, maxEdgeZones, maxEdgePairs, maxEdges, maxErrors int
	queryZones, queryItems                                    int

	// decode decodes one summary (safeDecode; tests wrap it).
	decode func([]byte) (*summaryData, decodeFailure)

	faultLogged atomic.Bool

	passMu  sync.Mutex // one pass at a time; guards edges, gone, free, nextIdx and cursor
	edges   map[string]*anEdge
	gone    map[string][2]anBoot // the boots of forgotten edges (at most maxEdges), restored when one reports again
	free    []uint16             // released edge indices
	nextIdx int
	cursor  uint64 // Hub.SummariesSince cursor: the last summary read

	mu      sync.RWMutex // guards buckets and stats
	buckets map[int64]*anBucket
	stats   AnalyticsIngestion
}

// anEdge is the collector's state of one edge.
type anEdge struct {
	idx        uint16 // index in the buckets' edge sets
	recent     [analyticsDedupRing]sumKey
	nRecent    int       // valid entries in recent
	next       int       // ring slot written next
	lastMinute int64     // latest bucket minute holding this edge's data
	lastEnd    time.Time // latest End of its decoded summaries (zero: none yet)
	// boots are the edge's latest numbered boots (telemetry Summary.Boot),
	// the newest first; two, so that two processes reporting under one
	// edge ID (an upgrade overlap) do not read as restarts.
	boots [2]anBoot
}

// anBoot is the collector's state of one boot of an edge: the summaries it
// numbered.
type anBoot struct {
	id      string        // "": unused
	lastSeq uint64        // highest Seq seen
	lastEnd time.Time     // latest End of the boot's summaries
	span    time.Duration // the longest of its summaries (End - Start), at most gapLimit
	seen    time.Time     // when the Hub received its latest summary (configsync.EdgeSummary.Received)
	final   bool          // the summary with lastSeq was the boot's final one
	// tailGap: the boot was taken to have stopped without its final
	// summary, and the interval after lastEnd was counted as a gap
	// (endBootLocked); a later summary of the boot that skips numbers
	// adds them to that gap instead of counting another.
	tailGap bool
	offOK   bool // off is known
	// pend numbers below the boot's first Seq wait to be judged
	// (firstSeenLocked, judgeFirstLocked): the boot's first summary, of
	// analytics' first sight of the edge, started at pendStart and lasted
	// pendLen. 0: none.
	pend      uint64
	pendStart time.Time
	pendLen   time.Duration
	// off estimates the edge's clock offset (its clock minus the Hub's)
	// over the boot's summaries (observeLocked): the largest of their
	// carriers' offsets (carrierOffset: Sent - Received, with
	// configsync.EdgeSummary.Sent the edge's clock when it sent the
	// request that brought the summary, below the offset by that
	// request's transit alone; or Reported - Received when larger, or
	// for a carrier without a usable send time (an older edge), below it
	// by however long the status took to reach the Hub, including a wait
	// for a poll after a failed report-only request). Each is a lower
	// bound, so the largest is the tightest (a minimum-delay estimate).
	// It judges the boot's first sight (firstMissing) only; summaries are
	// placed with their own carrier's offset (ingestJob.adj).
	off time.Duration
	// adj is the placement offset (ingestJob.adj) of the summary with
	// lastSeq: the minutes of the gaps judged later (judgeFirstLocked,
	// endBootLocked) are taken with it, as that summary's were.
	adj time.Duration
}

// sumKey identifies a summary: (Start, End) once decoded, and the hash of
// its encoding (which also identifies summaries that did not decode).
type sumKey struct {
	start, end time.Time
	hash       uint64
}

// anBucket is one minute of the window.
type anBucket struct {
	minute    int64 // Unix minute
	summaries uint64
	// total: requests and bytes from the summaries' totals; the
	// breakdowns (status, cache, decisions) from their zones.
	total          counters
	recordsDropped uint64 // telemetry records the edges dropped (not traffic)
	zonesOmitted   uint64 // zones the edges folded into "__other__"
	zonesFolded    uint64 // zones this bucket folded into "__other__"
	errors         map[string]uint64
	dnsQueries     uint64
	rcodes         [nRcodes]uint64
	hosts          map[string]uint64
	paths          map[string]uint64
	ips            map[string]uint64
	hll            []uint8 // merged visitor sketch; nil until one arrives
	noSketch       uint64  // summed estimates of summaries without a sketch
	edges          []uint64
	zones          map[string]*zoneAgg
	listed         int               // zones other than "__other__"
	added          map[uint16]uint16 // zones listed, by the edge (index) that added them
	pairs          int               // (zone, edge) pairs recorded
	truncated      bool
	lossy          bool // ingestion dropped or folded data of this minute
}

// zoneAgg is one zone's traffic in a bucket.
type zoneAgg struct {
	counters
	name  string
	edges []uint16 // sorted edge indices
}

// counters are traffic counts with their breakdowns.
type counters struct {
	requests  uint64
	bytes     uint64
	status    [nStatusClasses]uint64
	cache     [nCacheStatuses]uint64
	decisions [nActions]uint64
	simulated [nActions]uint64
}

// addBreakdown adds o's status, cache and decision counts.
func (c *counters) addBreakdown(o *counters) {
	addArray(c.status[:], o.status[:])
	addArray(c.cache[:], o.cache[:])
	addArray(c.decisions[:], o.decisions[:])
	addArray(c.simulated[:], o.simulated[:])
}

// add adds all of o.
func (c *counters) add(o *counters) {
	c.requests = satAdd(c.requests, o.requests)
	c.bytes = satAdd(c.bytes, o.bytes)
	c.addBreakdown(o)
}

func addArray(dst, src []uint64) {
	for i, v := range src {
		dst[i] = satAdd(dst[i], v)
	}
}

// newAnalytics applies the defaults of o's analytics options.
func newAnalytics(o Options) (*analytics, error) {
	iv := o.AnalyticsInterval
	switch {
	case iv == 0:
		iv = defaultAnalyticsInterval
	case iv > maxAnalyticsInterval:
		return nil, fmt.Errorf("control: AnalyticsInterval must be at most %s", maxAnalyticsInterval)
	}
	w := o.AnalyticsWindow
	switch {
	case w == 0:
		w = defaultAnalyticsWindow
	case w < time.Minute || w > maxAnalyticsWindow || w%time.Minute != 0:
		return nil, fmt.Errorf("control: AnalyticsWindow must be a whole number of minutes from 1m to %s", maxAnalyticsWindow)
	}
	log := o.Logger
	if log == nil {
		log = slog.Default()
	}
	clock := o.Now
	if clock == nil {
		clock = time.Now
	}
	if iv > 0 && o.Hub != nil {
		// The collector is the Hub's summary reader from now: the Hub
		// queues every summary until a pass reads it, also those that
		// arrive before the first pass (one interval after Run starts),
		// where it would otherwise keep only each edge's newest. (Should
		// New fail after this, the Hub's backlog stays within its bounds.)
		o.Hub.QueueSummaries()
	}
	liveWindow := analyticsLiveWindow
	if o.Hub != nil {
		liveWindow = o.Hub.LiveWindow()
	}
	if iv < 0 {
		log.Info("analytics collector disabled (negative analytics interval): edge telemetry summaries are not collected and analytics queries answer that analytics is not configured",
			"component", "analytics")
	}
	return &analytics{
		interval:     iv,
		window:       int64(w / time.Minute),
		grace:        analyticsDeliveryGrace,
		started:      clock().UTC(),
		liveWindow:   liveWindow,
		log:          log.With("component", "analytics"),
		maxZones:     maxBucketZones,
		maxEdgeZones: maxBucketEdgeZones,
		maxEdgePairs: maxBucketEdgePairs,
		maxEdges:     configsync.MaxEdges,
		maxErrors:    maxBucketErrors,
		queryZones:   maxQueryZones,
		queryItems:   maxQueryItems,
		decode:       safeDecode,
		edges:        make(map[string]*anEdge),
		gone:         make(map[string][2]anBoot),
		buckets:      make(map[int64]*anBucket),
	}, nil
}

// errAnalyticsNotCollected is what analytics queries return while the
// collector is disabled and no pass has run (nothing was collected): the
// API answers it like any feature that is not set up (404
// not_configured), never with a window of zeros that reads as no traffic
// and no gaps.
var errAnalyticsNotCollected = fmt.Errorf("%w: analytics is not collected (the collector is disabled: negative -analytics-interval); there are no traffic figures and no gap counts", ErrNotConfigured)

// notCollectedLocked returns errAnalyticsNotCollected when the collector
// is disabled (a negative AnalyticsInterval: nothing runs a pass, nothing
// declares the Hub's reader) and no pass has run, so the window holds
// nothing collected: its zeros would read as no traffic, its zero gaps as
// none lost. A pass run by hand (CollectAnalytics; nothing in the product
// calls it) collects what the Hub holds, and queries answer from then on.
// a.mu held (read).
func (a *analytics) notCollectedLocked() error {
	if a.interval < 0 && a.stats.Passes == 0 {
		return errAnalyticsNotCollected
	}
	return nil
}

// runAnalytics runs the collector every AnalyticsInterval until ctx ends.
// A pass in progress stops between two summaries when ctx ends.
func (s *Service) runAnalytics(ctx context.Context) {
	if s.analytics.interval < 0 {
		return
	}
	tick := time.NewTicker(s.analytics.interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.collectAnalytics(ctx)
		}
	}
}

// CollectAnalytics runs one collector pass now: every telemetry summary the
// Hub received since the last pass is folded into the analytics window. Run calls it every Options.AnalyticsInterval; tests
// and tools may call it directly (passes are serialised). It never fails
// and never affects anything but analytics: rejected summaries and
// recovered panics are counted (AnalyticsIngestion).
func (s *Service) CollectAnalytics() { s.collectAnalytics(context.Background()) }

// collectAnalytics runs one pass; it stops between two summaries when ctx
// ends (the rest waits for the next pass).
func (s *Service) collectAnalytics(ctx context.Context) {
	a := s.analytics
	defer func() {
		if p := recover(); p != nil {
			a.recovered("collect", p, s.now())
		}
	}()
	a.passMu.Lock()
	defer a.passMu.Unlock()
	// The time of the pass is taken before the Hub is read: every summary
	// the Hub had received then is in the batch (closing minutes relies on
	// that).
	now := s.now()
	batch := s.hub.SummariesSince(a.cursor)
	edges := s.hub.EdgesWithoutSummary()
	live := make(map[string]bool, len(edges))
	for i := range edges {
		if edges[i].Live {
			live[edges[i].EdgeID] = true
		}
	}
	a.cursor = a.passLocked(ctx, live, batch, now, a.cursor)
}

// recovered counts a panic recovered outside a.mu and logs the first one.
func (a *analytics) recovered(where string, p any, now time.Time) {
	a.mu.Lock()
	a.stats.Panics++
	a.markLossyLocked(minuteOf(now))
	a.mu.Unlock()
	a.fault(where, p)
}

// fault logs the first recovered panic; later ones are only counted.
func (a *analytics) fault(where string, p any) {
	if a.faultLogged.CompareAndSwap(false, true) {
		a.log.Error("analytics: recovered a panic; further ones are only counted", "where", where, "panic", fmt.Sprint(p))
	}
}

// ingestJob is one summary a pass looks at.
type ingestJob struct {
	edgeID   string
	hash     uint64
	dup      bool      // its encoding matches a summary seen before
	dropped  uint64    // the edge's summaries the Hub dropped just before it
	since    time.Time // when dropped > 0: none of them ended before (configsync.EdgeSummary.DroppedSince)
	reported time.Time // configsync.EdgeSummary.Reported (the edge's clock)
	received time.Time // configsync.EdgeSummary.Received (the Hub's clock; zero if unknown)
	sent     time.Time // configsync.EdgeSummary.Sent (the edge's clock; zero if not stamped, or ignored: checkSentLocked)
	// adj is the edge's clock offset that the carrier shows
	// (carrierOffset) when it has a usable send time and the offset is
	// more than analyticsSkewTolerance, 0 otherwise: the summary's times,
	// and those of the gaps it shows, less adj are on the Hub's clock;
	// their minutes are taken there (placement, see the package comment).
	adj  time.Duration
	seen time.Time // received, or the pass's time if unknown
	sd   *summaryData
	fail decodeFailure
}

// passLocked runs one pass at now over batch (Hub.SummariesSince: every
// summary received since the previous pass, in the order received); live
// names the edges the Hub counts as live (the boots of edges that are not
// have stopped; such edges with no data left in the window are forgotten:
// sweepEdgesLocked). Each summary is decoded without a.mu held, so
// queries are not blocked by decoding, and folded at once: a pass holds
// one decoded summary at a time. It returns the cursor to read
// from next: batch.Cursor, or, when ctx ended and the pass stopped between
// two summaries, the Seq of the last one it folded (cursor if none), so
// that the next pass takes the rest; such a pass does not count
// (LastPass). a.passMu held.
func (a *analytics) passLocked(ctx context.Context, live map[string]bool, batch configsync.SummaryBatch, now time.Time, cursor uint64) uint64 {
	cur := minuteOf(now)
	a.locked(func() {
		a.evictBucketsLocked(cur)
		a.stats.HubEvicted = max(a.stats.HubEvicted, batch.Evicted)
	})
	for i := range batch.Summaries {
		sum := &batch.Summaries[i]
		if ctx.Err() != nil {
			return cursor
		}
		if len(sum.Summary) > 0 {
			j := ingestJob{edgeID: sum.EdgeID, hash: hashBytes(sum.Summary), dropped: sum.Dropped, since: sum.DroppedSince,
				reported: sum.Reported, received: sum.Received, sent: sum.Sent, seen: sum.Received}
			if j.seen.IsZero() {
				j.seen = now
			}
			if ent := a.edges[sum.EdgeID]; ent != nil && ent.seenHash(j.hash) {
				j.dup = true
			} else {
				j.sd, j.fail = a.decode(sum.Summary)
			}
			a.locked(func() { a.ingestLocked(&j, cur) })
		}
		cursor = max(cursor, sum.Seq)
	}
	a.locked(func() {
		a.sweepEdgesLocked(live, now, cur)
		a.stats.Passes++
		a.stats.LastPass = now
	})
	return max(cursor, batch.Cursor)
}

// locked runs f with a.mu held (released even if f panics).
func (a *analytics) locked(f func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f()
}

// safeDecode is decodeSummary with a recover boundary.
func safeDecode(raw []byte) (sd *summaryData, fail decodeFailure) {
	defer func() {
		if p := recover(); p != nil {
			sd, fail = nil, decodePanic
		}
	}()
	return decodeSummary(raw)
}

// ingestLocked folds one job into the window (cur is the current minute).
// A panic drops the summary and is counted. a.mu held.
func (a *analytics) ingestLocked(j *ingestJob, cur int64) {
	defer func() {
		if p := recover(); p != nil {
			a.stats.Panics++
			a.markLossyLocked(cur)
			a.fault("ingest", p)
		}
	}()
	a.checkSentLocked(j)
	j.adj = placementOffset(j)
	ent := a.edges[j.edgeID]
	if ent == nil {
		if ent = a.newEdgeLocked(j.edgeID, cur); ent == nil {
			a.stats.EdgesOverflow++
			a.markLossyLocked(cur)
			return
		}
	}
	if j.dup {
		a.stats.Duplicates++
		a.droppedUnchainedLocked(ent, j, cur)
		return
	}
	key := sumKey{hash: j.hash}
	if j.sd != nil {
		key.start, key.end = j.sd.start, j.sd.end
		if ent.seenInterval(key.start, key.end) {
			ent.remember(key)
			a.stats.Duplicates++
			a.droppedUnchainedLocked(ent, j, cur)
			return
		}
	}
	ent.remember(key)
	switch j.fail {
	case decodeOK:
	case decodeOversize:
		a.stats.Oversize++
	case decodeSchema:
		a.stats.SchemaRejected++
	case decodePanic:
		a.stats.Panics++
	default:
		a.stats.Malformed++
	}
	if j.fail != decodeOK {
		a.markLossyLocked(cur) // most likely data of the last minute
		a.droppedUnchainedLocked(ent, j, cur)
		return
	}
	a.chainLocked(ent, j, cur)
	minute := minuteOf(j.sd.end.Add(-j.adj)) // placed: on the Hub's clock when the carrier shows the offset
	switch {
	case minute < cur-a.window+1:
		a.stats.Late++
		a.markLossyLocked(cur) // the edge's clock is behind (or the summary claims it waited that long): its traffic is of now
		return
	case minute > cur+analyticsFutureMinutes:
		a.stats.Future++
		a.markLossyLocked(cur) // the edge's clock is ahead (or the summary claims it ended after it was sent): its traffic is of now
		return
	}
	a.mergeLocked(a.bucketLocked(minute), ent.idx, j.sd)
	ent.lastMinute = max(ent.lastMinute, minute)
	a.stats.Summaries++
}

// chainLocked checks that j's summary continues ent's chain of summaries,
// by its number (chainSeqLocked) when the edge numbers its summaries, by
// its times otherwise (chainTimesLocked), and records its End.
func (a *analytics) chainLocked(ent *anEdge, j *ingestJob, cur int64) {
	sd := j.sd
	if sd.seq > 0 && sd.boot != "" {
		a.chainSeqLocked(ent, j, cur)
	} else {
		a.chainTimesLocked(ent, sd, j.dropped, j.since, j.adj, cur)
	}
	if sd.end.After(ent.lastEnd) {
		ent.lastEnd = sd.end
	}
}

// chainTimesLocked checks that sd continues ent's chain by its times: an
// edge starts each interval where the previous one ended, so a Start later
// than the edge's last End means the summaries of [last End, Start) never
// reached analytics. Such a gap is counted and the minutes their Ends fall
// in (within the window) are marked lossy. Before analytics has an End of
// the edge, dropped (the edge's summaries the Hub dropped just before sd)
// tells of a gap ending at sd's Start, reaching back to since (none of
// them ended before it, configsync.EdgeSummary.DroppedSince), and at least
// dropped intervals as long as sd's. (Once there is an End, the chain
// shows every gap the Hub's drops make.) The gap's minutes are taken at
// its times less adj (sd's placement offset, ingestJob.adj), as sd's is.
func (a *analytics) chainTimesLocked(ent *anEdge, sd *summaryData, dropped uint64, since time.Time, adj time.Duration, cur int64) {
	gap, from := false, time.Time{} // from: where the gap starts
	switch {
	case !ent.lastEnd.IsZero():
		gap, from = sd.start.Sub(ent.lastEnd) > analyticsGapTolerance, ent.lastEnd
	case dropped > 0:
		gap, from = true, sd.start.Add(-droppedSpan(sd.end.Sub(sd.start), dropped, a.gapLimit()))
		if !since.IsZero() && since.Before(from) {
			from = since
		}
	}
	if gap {
		a.stats.Gaps++
		a.markLossyRangeLocked(minuteOf(from.Add(-adj)), minuteOf(sd.start.Add(-adj)), cur)
	}
}

// chainSeqLocked checks that j's summary, numbered (Boot, Seq), continues
// its boot's numbers (see the package comment): within a known boot a Seq
// that skips is a gap of the numbers skipped, from the boot's last End; a
// new boot is a restart (or the edge's first summary analytics sees,
// firstSeenLocked). The Hub's drops (j.dropped) are among the numbers
// missing. a.mu held.
func (a *analytics) chainSeqLocked(ent *anEdge, j *ingestJob, cur int64) {
	sd := j.sd
	if b := ent.boot(sd.boot); b != nil {
		a.observeLocked(b, j)
		if sd.seq <= b.lastSeq {
			return // sent again, or overtaken by a later one: nothing more is missing
		}
		// A second carrier of the edge's clock offset: judge the numbers
		// below the boot's first Seq, if they wait.
		a.judgeFirstLocked(b, cur)
		missing, from := sd.seq-b.lastSeq-1, b.lastEnd
		// The boot reports again after it was taken to have stopped (a
		// partition longer than the Hub's LiveWindow): the numbers it
		// skips are the gap counted then.
		counted := b.tailGap
		b.lastSeq, b.final, b.tailGap, b.adj = sd.seq, sd.final, false, j.adj
		if sd.end.After(b.lastEnd) {
			b.lastEnd = sd.end
		}
		if missing > 0 {
			a.gapLocked(missing, from, sd.start, sd.end, j.adj, cur, counted)
		}
		return
	}
	prev := ent.boots[0]
	b := a.addBootLocked(ent, j, cur)
	missing := sd.seq - 1 // the new boot's summaries before this one
	// They ended after the new boot began, which was after the edge's
	// last End (unless two processes report under one edge ID: then as
	// many intervals as long as sd's before it), and by sd's Start.
	from := sd.start.Add(-droppedSpan(sd.end.Sub(sd.start), missing, a.gapLimit()))
	switch {
	case prev.id != "": // a restart of an edge that numbers its summaries
		if !prev.lastEnd.After(sd.start) {
			from = prev.lastEnd
		}
		// Without the previous boot's final summary, what it served after
		// its last End is lost (its final report was not delivered, or it
		// crashed). When the new boot began before that End, the previous
		// one may still run (two processes under one edge ID), or the
		// edge's clock went back across the restart: its tail is judged
		// once it has stopped reporting (sweepEdgesLocked).
		tail := !prev.final && !sd.start.Before(prev.lastEnd.Add(-analyticsGapTolerance))
		if tail {
			a.judgeFirstLocked(&ent.boots[1], cur)
		}
		if tail || missing > 0 {
			// One gap from the previous boot's last End; already counted
			// if the previous boot was taken to have stopped before.
			a.gapLocked(missing, from, sd.start, sd.end, j.adj, cur, tail && prev.tailGap)
		}
		if tail {
			ent.boots[1].tailGap = true
		}
	case !ent.lastEnd.IsZero(): // a restart of an edge that did not number them (an upgrade): its times tell
		if !ent.lastEnd.After(sd.start) {
			from = ent.lastEnd
		}
		if sd.start.Sub(ent.lastEnd) > analyticsGapTolerance || missing > 0 {
			a.gapLocked(missing, from, sd.start, sd.end, j.adj, cur, false)
		}
	default:
		a.firstSeenLocked(b, j, missing, cur)
	}
}

// firstSeenLocked handles the first summary analytics sees of an edge that
// numbers its summaries, b's first: the missing numbers before it are a
// gap as far as they ended after analytics started (the others were the
// previous control plane's, or no one's), reaching back to that start
// (firstMissing). They are judged with a second carrier of the edge's
// clock offset (judgeFirstLocked: the boot's next summary, normally
// delivered at once), because the first may underestimate the offset: by
// its poll's wait when it waited for a poll after a failed report-only
// request and the edge does not stamp its send time (Reported - Received),
// by its request's transit when it does (Sent - Received: a new
// connection's set-up, seconds at worst, as when every edge reconnects to
// a restarted control plane). Either would count summaries that ended
// just before analytics started. Without a second carrier (the edge
// stops reporting, analyticsDeliveryGrace) the first is judged alone:
// with its send time, its estimate is short by that transit at most,
// not by the wait. When the Hub dropped some of the edge's
// summaries just before this one (j.dropped), there is a gap for certain:
// it is counted at once, at least those, reaching back to
// configsync.EdgeSummary.DroppedSince. a.mu held.
func (a *analytics) firstSeenLocked(b *anBoot, j *ingestJob, missing uint64, cur int64) {
	sd := j.sd
	length := sd.end.Sub(sd.start)
	b.pend, b.pendStart, b.pendLen = missing, sd.start, length
	if j.dropped == 0 {
		return
	}
	n, from := a.firstMissing(b)
	b.pend = 0
	n = max(n, j.dropped)
	f := sd.start.Add(-droppedSpan(length, j.dropped, a.gapLimit()))
	if !j.since.IsZero() && j.since.Before(f) {
		f = j.since
	}
	if f.Before(from) {
		from = f
	}
	a.gapLocked(n, from, sd.start, sd.end, j.adj, cur, false)
}

// judgeFirstLocked counts the numbers below b's first Seq that wait to be
// judged (b.pend), as far as firstMissing finds they ended after analytics
// started: a gap from there to the first summary's Start, its minutes
// taken as that summary's were (b.adj: it is still the boot's latest
// while numbers wait). a.mu held.
func (a *analytics) judgeFirstLocked(b *anBoot, cur int64) {
	if b.pend == 0 {
		return
	}
	n, from := a.firstMissing(b)
	b.pend = 0
	if n > 0 {
		a.gapLocked(n, from, b.pendStart, b.pendStart.Add(b.pendLen), b.adj, cur, false)
	}
}

// firstMissing returns how many of the b.pend numbers below b's first Seq
// ended after analytics started, and where the first of them began. The
// start of analytics on the edge's clock is a.started plus the edge's
// clock offset as b.off estimates it (a lower bound: below the offset by
// the transit of the best carrier's request when the edge stamps its send
// time, by the time its status took to reach the Hub otherwise; the gap
// may reach back that much further than it did). How many ended since is
// estimated from the first summary's length (at least one, at most all).
func (a *analytics) firstMissing(b *anBoot) (uint64, time.Time) {
	if b.pend == 0 {
		return 0, b.pendStart
	}
	start := a.started
	if b.offOK {
		start = start.Add(b.off)
	}
	after := b.pendStart.Sub(start)
	if after <= analyticsGapTolerance {
		return 0, b.pendStart
	}
	n := b.pend
	if b.pendLen > 0 {
		n = min(n, uint64((after+b.pendLen-1)/b.pendLen))
	}
	return n, start
}

// observeLocked records what j's summary, of boot b, tells besides its
// number: when the Hub received it, its length and its carrier's clock
// offset (carrierOffset), of which b.off keeps the largest. a.mu held.
func (a *analytics) observeLocked(b *anBoot, j *ingestJob) {
	if j.seen.After(b.seen) {
		b.seen = j.seen
	}
	b.span = max(b.span, min(j.sd.end.Sub(j.sd.start), a.gapLimit()))
	if off, _, ok := carrierOffset(j); ok && (!b.offOK || off > b.off) {
		b.off, b.offOK = off, true
	}
}

// carrierOffset returns the edge's clock offset (its clock minus the
// Hub's) that j's carrier shows, a lower bound (ok: one is known; a
// receive time is needed). Two bounds may be known: its send time's,
// Sent - Received (stamped: a usable send time, checkSentLocked), below
// the offset by that request's transit; and Reported's, Reported -
// Received, below it by however long the status took to reach the Hub
// (a wait for a poll included). Both are lower bounds, so the larger is
// taken. Reported's is the larger only when the edge's clock went back
// between building the status and sending it: it is then the bound on
// the clock the summary's times were written on, where the send time's
// bounds the clock after the step, lower by the step (taken alone, it
// would make the first sight count summaries that ended before analytics
// started, and place the summary that much late). With a send time, a
// Reported more than analyticsMaxClockOffset off is not used (absurd);
// without one, Reported's is used as it is, as before send times.
func carrierOffset(j *ingestJob) (off time.Duration, stamped, ok bool) {
	if j.received.IsZero() {
		return 0, false, false
	}
	var rep time.Duration
	repOK := !j.reported.IsZero()
	if repOK {
		rep = j.reported.Sub(j.received)
	}
	if j.sent.IsZero() {
		return rep, false, repOK
	}
	off = j.sent.Sub(j.received) // within analyticsMaxClockOffset (checkSentLocked)
	if repOK && rep > off && rep <= analyticsMaxClockOffset {
		off = rep
	}
	return off, true, true
}

// placementOffset returns j's placement offset (ingestJob.adj): its
// carrier's offset (carrierOffset) when it has a usable send time and
// the offset is more than analyticsSkewTolerance either way, 0 otherwise
// (the summary is placed on the edge's clock, as before send times). The
// summary's End less it is on the Hub's clock, late by that request's
// transit at most, and, for an honest edge (the summary ended before its
// request was sent), never after the Hub received it.
func placementOffset(j *ingestJob) time.Duration {
	off, stamped, _ := carrierOffset(j)
	if !stamped || (off <= analyticsSkewTolerance && off >= -analyticsSkewTolerance) {
		return 0
	}
	return off
}

// checkSentLocked bounds j's send time: one more than
// analyticsMaxClockOffset from the Hub's receive time is absurd, ignored
// (j.sent is cleared) and counted (SendTimesIgnored). The difference is
// taken with time.Time.Sub, which saturates, so no stamp overflows. a.mu
// held.
func (a *analytics) checkSentLocked(j *ingestJob) {
	if j.sent.IsZero() {
		return
	}
	if j.received.IsZero() {
		j.sent = time.Time{} // nothing to measure it against
		return
	}
	if d := j.sent.Sub(j.received); d > analyticsMaxClockOffset || d < -analyticsMaxClockOffset {
		a.stats.SendTimesIgnored++
		j.sent = time.Time{}
	}
}

// endBootLocked handles boot b once it has stopped reporting: the numbers
// below its first Seq still waiting are judged, and without its final
// summary the interval after its last End is lost (its final report was
// not delivered, or it crashed): a gap (Gaps; its number is unknown, so
// not in MissingSummaries), counted once, its minutes those from its last
// End to one interval (its longest) later, on its own clock less the
// placement offset of its last summary (b.adj; lossy). a.mu held.
func (a *analytics) endBootLocked(b *anBoot, cur int64) {
	a.judgeFirstLocked(b, cur)
	if b.final || b.tailGap {
		return
	}
	b.tailGap = true
	a.stats.Gaps++
	end := b.lastEnd.Add(-b.adj)
	a.markLossyRangeLocked(minuteOf(end), minuteOf(end.Add(b.span)), cur)
}

// gapLocked counts a gap of missing summaries (Gaps, MissingSummaries)
// that ended between from and start (the Start of the summary that shows
// them, which ends at end), on the edge's clock, and marks the minutes
// from from's to start's lossy (within the window), taken at those times
// less adj (the placement offset of the summary that shows them,
// ingestJob.adj, so that they line up with its data). When from lies after
// start (beyond analyticsGapTolerance: the edge's clock went back between
// them) the gap has no place in time: it is counted in UnplacedGaps, and
// the minute end falls in (the current one if that is outside the window)
// is marked instead. With counted, the gap was counted before (Gaps,
// UnplacedGaps; endBootLocked): only its missing summaries and minutes
// are added. a.mu held.
func (a *analytics) gapLocked(missing uint64, from, start, end time.Time, adj time.Duration, cur int64, counted bool) {
	if !counted {
		a.stats.Gaps++
	}
	a.stats.MissingSummaries = satAdd(a.stats.MissingSummaries, missing)
	if from.After(start.Add(analyticsGapTolerance)) {
		if !counted {
			a.stats.UnplacedGaps++
		}
		m := minuteOf(end.Add(-adj))
		if m < cur-a.window+1 || m > cur+analyticsFutureMinutes {
			m = cur
		}
		a.markLossyLocked(m)
		return
	}
	if from.After(start) {
		from = start
	}
	a.markLossyRangeLocked(minuteOf(from.Add(-adj)), minuteOf(start.Add(-adj)), cur)
}

// gapLimit bounds how far before a summary's Start an estimated gap
// reaches: the window and a minute.
func (a *analytics) gapLimit() time.Duration {
	return time.Duration(a.window+1) * time.Minute
}

// droppedUnchainedLocked handles the summaries the Hub dropped just before
// j when j cannot continue ent's chain (it is a duplicate or could not be
// decoded, so it has no interval to measure from). With an End of the
// edge there is nothing to do: the edge's next summary shows the gap. With
// none, they are a gap of their own, counted now, its minutes those from
// j.since (configsync.EdgeSummary.DroppedSince, on the edge's clock, less
// j.adj) to the current one (lossy). a.mu held.
func (a *analytics) droppedUnchainedLocked(ent *anEdge, j *ingestJob, cur int64) {
	if j.dropped == 0 || !ent.lastEnd.IsZero() {
		return
	}
	a.stats.Gaps++
	lo := cur
	if !j.since.IsZero() {
		lo = minuteOf(j.since.Add(-j.adj))
	}
	a.markLossyRangeLocked(lo, max(lo, cur), cur)
}

// markLossyRangeLocked marks the minutes lo to hi lossy, those within the
// window and at most analyticsFutureMinutes ahead (cur is the current
// minute). a.mu held.
func (a *analytics) markLossyRangeLocked(lo, hi, cur int64) {
	lo = max(lo, cur-a.window+1)
	hi = min(hi, cur+analyticsFutureMinutes)
	for m := lo; m <= hi; m++ {
		a.markLossyLocked(m)
	}
}

// droppedSpan returns how long n intervals of length iv last, at most
// limit.
func droppedSpan(iv time.Duration, n uint64, limit time.Duration) time.Duration {
	if iv <= 0 {
		return 0
	}
	if n > uint64(limit/iv) {
		return limit
	}
	return time.Duration(n) * iv
}

// mergeLocked adds sd, reported by the edge with index idx, to b.
func (a *analytics) mergeLocked(b *anBucket, idx uint16, sd *summaryData) {
	b.summaries++
	b.total.requests = satAdd(b.total.requests, sd.requests)
	b.total.bytes = satAdd(b.total.bytes, sd.bytes)
	b.recordsDropped = satAdd(b.recordsDropped, sd.dropped)
	b.zonesOmitted = satAdd(b.zonesOmitted, sd.zonesOmitted)
	b.truncated = b.truncated || sd.truncated
	for k, v := range sd.errors {
		if _, ok := b.errors[k]; !ok && len(b.errors) >= a.maxErrors {
			k = otherZoneID
		}
		if b.errors == nil {
			b.errors = make(map[string]uint64)
		}
		b.errors[k] = satAdd(b.errors[k], v)
	}
	b.dnsQueries = satAdd(b.dnsQueries, sd.dnsQueries)
	addArray(b.rcodes[:], sd.rcodes[:])
	b.edges = setBit(b.edges, idx)
	for i := range sd.zones {
		a.mergeZoneLocked(b, idx, &sd.zones[i])
	}
	b.hosts = addTop(b.hosts, sd.hosts)
	b.paths = addTop(b.paths, sd.paths)
	b.ips = addTop(b.ips, sd.ips)
	switch {
	case sd.visitors != nil:
		if b.hll == nil {
			b.hll = make([]uint8, hllM)
		}
		sd.visitors.mergeInto(b.hll)
	case sd.uniqueVisitors > 0:
		b.noSketch = satAdd(b.noSketch, sd.uniqueVisitors)
	}
	if sd.sketchErr {
		a.stats.SketchErrors++
	}
}

// mergeZoneLocked adds one zone of a summary to b, folding it into
// "__other__" when b already lists maxZones zones, or maxEdgeZones zones
// added by edge idx (so that one edge cannot crowd out the others' zones).
func (a *analytics) mergeZoneLocked(b *anBucket, idx uint16, z *zoneCounts) {
	id := z.id
	za := b.zones[id]
	if za == nil && id != otherZoneID && (b.listed >= a.maxZones || int(b.added[idx]) >= a.maxEdgeZones) {
		id = otherZoneID
		za = b.zones[id]
		b.zonesFolded++
		b.lossy = true
		a.stats.ZonesFolded++
	}
	if za == nil {
		if b.zones == nil {
			b.zones = make(map[string]*zoneAgg)
		}
		za = &zoneAgg{}
		b.zones[id] = za
		if id != otherZoneID {
			b.listed++
			if b.added == nil {
				b.added = make(map[uint16]uint16)
			}
			b.added[idx]++
		}
	}
	if za.name == "" && id == z.id {
		za.name = z.name
	}
	za.add(&z.counters)
	b.total.addBreakdown(&z.counters)
	if i, found := slices.BinarySearch(za.edges, idx); !found {
		if b.pairs >= a.maxEdgePairs {
			b.lossy = true
			a.stats.EdgePairsDropped++
			return
		}
		za.edges = slices.Insert(za.edges, i, idx)
		b.pairs++
	}
}

// bucketLocked returns the bucket of minute, creating it.
func (a *analytics) bucketLocked(minute int64) *anBucket {
	b := a.buckets[minute]
	if b == nil {
		b = &anBucket{minute: minute}
		a.buckets[minute] = b
	}
	return b
}

// markLossyLocked flags the bucket of minute: ingestion lost data there.
func (a *analytics) markLossyLocked(minute int64) {
	a.bucketLocked(minute).lossy = true
}

// evictBucketsLocked drops the buckets outside [cur-window+1,
// cur+analyticsFutureMinutes] (also after the clock stepped back).
func (a *analytics) evictBucketsLocked(cur int64) {
	for m := range a.buckets {
		if m < cur-a.window+1 || m > cur+analyticsFutureMinutes {
			delete(a.buckets, m)
		}
	}
}

// newEdgeLocked adds edge id to the table, with its boots if analytics
// forgot it before (buryLocked), or returns nil when every index is in use
// by edges whose data is still in the window.
func (a *analytics) newEdgeLocked(id string, cur int64) *anEdge {
	var idx uint16
	switch {
	case len(a.free) > 0:
		idx = a.free[len(a.free)-1]
		a.free = a.free[:len(a.free)-1]
	case a.nextIdx < a.maxEdges && a.nextIdx <= 0xffff:
		idx = uint16(a.nextIdx)
		a.nextIdx++
	default:
		return nil
	}
	e := &anEdge{idx: idx, lastMinute: cur - a.window} // nothing in the window yet
	if boots, ok := a.gone[id]; ok {
		e.boots = boots
		delete(a.gone, id)
	}
	a.edges[strings.Clone(id)] = e
	return e
}

// sweepEdgesLocked ends a pass (now; cur is its minute). A boot has
// stopped reporting when its edge is not live (live: the Hub has not heard
// from it for its LiveWindow), and an older boot of a live edge when the
// Hub has received none of its summaries for LiveWindow and its longest
// interval (another process reports under the edge ID: a restart across
// which the edge's clock went back, or two processes); endBootLocked
// handles it (without its final summary, its last interval is a gap).
// Numbers below a boot's first Seq that still wait to be judged are
// judged once the Hub received its summary analyticsDeliveryGrace ago.
// Edges that are not live and have no data left in the window are then
// forgotten, releasing their indices (no bucket refers to them); their
// boots are kept (buryLocked). a.mu held.
func (a *analytics) sweepEdgesLocked(live map[string]bool, now time.Time, cur int64) {
	for id, e := range a.edges {
		for i := range e.boots {
			b := &e.boots[i]
			if b.id == "" {
				continue
			}
			quiet := now.Sub(b.seen)
			switch {
			case !live[id] || (i > 0 && quiet > a.liveWindow+b.span):
				a.endBootLocked(b, cur)
			case quiet > analyticsDeliveryGrace:
				a.judgeFirstLocked(b, cur)
			}
		}
		if !live[id] && e.lastMinute < cur-a.window+1 {
			delete(a.edges, id)
			a.free = append(a.free, e.idx)
			a.buryLocked(id, e)
		}
	}
}

// buryLocked keeps the boots of edge id, which analytics forgets, so that
// when it reports again under one of them its numbers continue where they
// were: without them, the numbers it delivered before would count as
// missing again (judged as a first sight). At most maxEdges edges' boots
// are kept; past that an arbitrary one is dropped (that edge, should it
// report again, is judged as a first sight). a.mu held.
func (a *analytics) buryLocked(id string, e *anEdge) {
	if e.boots[0].id == "" {
		return
	}
	if len(a.gone) >= a.maxEdges {
		for k := range a.gone {
			delete(a.gone, k)
			break
		}
	}
	a.gone[id] = e.boots
}

// boot returns e's state of boot id (not ""), or nil if e has none.
func (e *anEdge) boot(id string) *anBoot {
	for i := range e.boots {
		if e.boots[i].id == id {
			return &e.boots[i]
		}
	}
	return nil
}

// addBootLocked records the boot of j's summary (not "") as ent's newest,
// with that summary its first, and returns it. The oldest boot remembered
// is forgotten: a boot two restarts old has stopped (endBootLocked). a.mu
// held.
func (a *analytics) addBootLocked(ent *anEdge, j *ingestJob, cur int64) *anBoot {
	if old := &ent.boots[1]; old.id != "" {
		a.endBootLocked(old, cur)
	}
	ent.boots[1] = ent.boots[0]
	sd := j.sd
	ent.boots[0] = anBoot{id: strings.Clone(sd.boot), lastSeq: sd.seq, lastEnd: sd.end, final: sd.final, adj: j.adj}
	b := &ent.boots[0]
	a.observeLocked(b, j)
	return b
}

func (e *anEdge) seenHash(h uint64) bool {
	for _, k := range e.recent[:e.nRecent] {
		if k.hash == h {
			return true
		}
	}
	return false
}

func (e *anEdge) seenInterval(start, end time.Time) bool {
	for _, k := range e.recent[:e.nRecent] {
		if !k.end.IsZero() && k.start.Equal(start) && k.end.Equal(end) {
			return true
		}
	}
	return false
}

func (e *anEdge) remember(k sumKey) {
	e.recent[e.next] = k
	e.next = (e.next + 1) % len(e.recent)
	e.nRecent = min(e.nRecent+1, len(e.recent))
}

// addTop adds items to a bucket top list, pruning it to bucketTopKeep keys
// when it exceeds bucketTopPrune.
func addTop(m map[string]uint64, items []wireItem) map[string]uint64 {
	if len(items) == 0 {
		return m
	}
	if m == nil {
		m = make(map[string]uint64, len(items))
	}
	for _, it := range items {
		m[it.Key] = satAdd(m[it.Key], it.Count)
	}
	if len(m) > bucketTopPrune {
		keep := topItems(m, bucketTopKeep)
		clear(m)
		for _, it := range keep {
			m[it.Key] = it.Count
		}
	}
	return m
}

// topItems returns the n largest entries of m by count (ties by key), in
// O(len(m) log n).
func topItems(m map[string]uint64, n int) []TopItem {
	b := newBestN(n, compareItems)
	for k, v := range m {
		b.push(TopItem{Key: k, Count: v})
	}
	return b.sorted()
}

// compareItems ranks larger counts first, then keys in order.
func compareItems(x, y TopItem) int {
	if c := cmp.Compare(y.Count, x.Count); c != 0 {
		return c
	}
	return strings.Compare(x.Key, y.Key)
}

// bestN keeps the n entries of a stream that rank first under cmp
// (negative: x ranks before y) in a heap whose root ranks last.
type bestN[T any] struct {
	n   int
	cmp func(x, y T) int
	h   []T
}

func newBestN[T any](n int, cmp func(x, y T) int) *bestN[T] {
	n = max(n, 0)
	return &bestN[T]{n: n, cmp: cmp, h: make([]T, 0, min(n, 64))}
}

func (b *bestN[T]) push(x T) {
	switch {
	case len(b.h) < b.n:
		b.h = append(b.h, x)
		for i := len(b.h) - 1; i > 0; {
			p := (i - 1) / 2
			if b.cmp(b.h[i], b.h[p]) <= 0 { // h[i] ranks before its parent
				break
			}
			b.h[i], b.h[p] = b.h[p], b.h[i]
			i = p
		}
	case b.n > 0 && b.cmp(x, b.h[0]) < 0:
		b.h[0] = x
		for i := 0; ; {
			l, worst := 2*i+1, i
			if l < len(b.h) && b.cmp(b.h[l], b.h[worst]) > 0 {
				worst = l
			}
			if r := l + 1; r < len(b.h) && b.cmp(b.h[r], b.h[worst]) > 0 {
				worst = r
			}
			if worst == i {
				break
			}
			b.h[i], b.h[worst] = b.h[worst], b.h[i]
			i = worst
		}
	}
}

// sorted returns the kept entries in rank order (never nil).
func (b *bestN[T]) sorted() []T {
	slices.SortFunc(b.h, b.cmp)
	return b.h
}

// setBit sets bit i of the bitset bs, growing it.
func setBit(bs []uint64, i uint16) []uint64 {
	w := int(i) / 64
	if w >= len(bs) {
		bs = append(bs, make([]uint64, w+1-len(bs))...)
	}
	bs[w] |= 1 << (i % 64)
	return bs
}

// orBits ORs src into dst, growing it.
func orBits(dst, src []uint64) []uint64 {
	if len(src) > len(dst) {
		dst = append(dst, make([]uint64, len(src)-len(dst))...)
	}
	for i, w := range src {
		dst[i] |= w
	}
	return dst
}

// countBits returns the number of set bits.
func countBits(bs []uint64) int {
	n := 0
	for _, w := range bs {
		n += bits.OnesCount64(w)
	}
	return n
}

// minuteOf returns the Unix minute of t.
func minuteOf(t time.Time) int64 {
	s := t.Unix()
	if s < 0 && s%60 != 0 {
		return s/60 - 1
	}
	return s / 60
}

// hashBytes is FNV-1a (64-bit) of b.
func hashBytes(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}
