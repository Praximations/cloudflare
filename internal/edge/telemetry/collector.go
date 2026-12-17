package telemetry

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

const (
	// DefaultSampleRate is the default request-log sampling rate.
	DefaultSampleRate = 0.01
	// DefaultQueueSize is the default capacity of the record queue.
	DefaultQueueSize = 4096

	maxQueueSize       = 1 << 16
	closeTimeout       = 5 * time.Second // Close waits at most this long for the sink
	maxRecordDecisions = 32
	maxRecordPathLen   = 1024
	maxRecordMethodLen = 32
	maxRecordFieldLen  = 256
)

// rotateSettleTimeout bounds how long Rotate waits for the observations in
// progress on the interval it ends (each takes microseconds; this only
// binds for a goroutine descheduled that long). Past it the summary is
// marked Truncated.
const rotateSettleTimeout = 250 * time.Millisecond

// Options configures a Collector.
type Options struct {
	// Registry receives the collector's metrics. nil = a new registry
	// (see Collector.Registry).
	Registry *Registry
	// Logger is used by the default sink and for internal faults.
	// nil = slog.Default().
	Logger *slog.Logger
	// SampleRate is the request-log sampling rate in [0, 1]. 0 means the
	// default (0.01); a negative value disables sampled logging (requests
	// that are always logged still are); values above 1 mean 1.
	SampleRate float64
	// LogSink receives records on the collector's goroutine, one at a time.
	// nil = one slog line per record. A panicking sink is recovered and the
	// record counted as dropped.
	LogSink func(Record)
	// QueueSize bounds the records waiting for LogSink (default 4096, max
	// 65536). When the queue is full new records are dropped and counted.
	QueueSize int
	// Now is the clock (default time.Now).
	Now func() time.Time
	// Rand returns a uniform value in [0, 1) for sampling; it must be safe
	// for concurrent use. Default: math/rand/v2.Float64.
	Rand func() float64
}

// Record is one request log entry (contract C5). SampleRate is the
// probability with which this record was kept: 1 for requests that are always
// logged, Options.SampleRate for sampled ones, so an aggregator estimates
// totals as the sum of 1/SampleRate.
type Record struct {
	Time        time.Time         `json:"time"`
	RequestID   string            `json:"request_id"`
	ZoneID      string            `json:"zone_id,omitempty"`
	Host        string            `json:"host,omitempty"`
	Method      string            `json:"method,omitempty"`
	Path        string            `json:"path,omitempty"`
	Status      int               `json:"status"`
	Bytes       int64             `json:"bytes"`
	Duration    time.Duration     `json:"duration_ns"`
	ClientIP    string            `json:"client_ip,omitempty"`
	ConfigRev   uint64            `json:"config_rev"`
	Route       string            `json:"route,omitempty"`
	Pool        string            `json:"pool,omitempty"`
	Origin      string            `json:"origin,omitempty"`
	CacheStatus string            `json:"cache_status,omitempty"`
	EdgeError   string            `json:"edge_error,omitempty"`
	Decisions   []reqctx.Decision `json:"decisions,omitempty"`
	SampleRate  float64           `json:"sample_rate"`
}

// Drop reasons (telemetry_dropped_total{reason}).
const (
	dropQueueFull = iota // the record queue was full
	dropClosed           // the collector was closed
	dropSinkPanic        // the log sink panicked on the record
	dropInternal         // a telemetry fault was recovered
	nDropReasons
)

var dropReasonNames = [nDropReasons]string{"queue_full", "closed", "sink_panic", "internal_error"}

// Record reasons (telemetry_records_total{reason}).
const (
	recordSampled  = iota // chosen by sampling
	recordDecision        // a terminating policy decision: always logged
	recordError           // an edge error: always logged
	nRecordReasons
)

var recordReasonNames = [nRecordReasons]string{"sampled", "decision", "error"}

// terminatingActions are the actions whose requests are always logged, so
// every block is attributable (rule ID + config revision).
var terminatingActions = map[string]bool{"block": true, "challenge": true, "rate_limit": true}

// routineEdgeErrors are edge-generated responses that are not failures; they
// are sampled like ordinary requests instead of always logged.
var routineEdgeErrors = map[string]bool{"https_redirect": true, "client_closed": true}

var (
	durationBuckets = []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}
	dnsBuckets      = []float64{.0001, .00025, .0005, .001, .0025, .005, .01, .025, .05, .1}
)

// Collector turns finished requests and DNS queries into metrics, interval
// summaries and sampled records. All methods are safe for concurrent use and
// never block on the log sink; methods on a nil *Collector are no-ops.
type Collector struct {
	reg  *Registry
	log  *slog.Logger
	rate float64
	now  func() time.Time
	rnd  func() float64
	sink func(Record)

	cur atomic.Pointer[interval]

	// Summary numbering (Summary.Boot, Summary.Seq): boot is fixed at
	// creation; seq is the number of the last interval ended (Rotate,
	// Reset), guarded by rotMu, which also makes ending an interval and
	// numbering it one step.
	boot  string
	rotMu sync.Mutex
	seq   uint64

	requests    *CounterVec
	duration    *Histogram
	respBytes   *CounterVec
	decisions   *CounterVec
	edgeErrors  *CounterVec
	dnsQueries  *CounterVec
	dnsDuration *Histogram
	dropped     [nDropReasons]*Counter
	records     [nRecordReasons]*Counter
	dropTotal   atomic.Uint64
	faultLogged atomic.Bool

	qmu       sync.RWMutex // write-locked only by Close
	closed    bool
	queue     chan Record
	done      chan struct{}
	exited    chan struct{}
	closeOnce sync.Once
}

// NewCollector applies defaults to o, registers the metrics and starts the
// sink goroutine. Call Close to stop it.
func NewCollector(o Options) *Collector {
	if o.Registry == nil {
		o.Registry = NewRegistry()
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Float64
	}
	if o.QueueSize <= 0 {
		o.QueueSize = DefaultQueueSize
	}
	o.QueueSize = min(o.QueueSize, maxQueueSize)

	c := &Collector{
		reg:    o.Registry,
		log:    o.Logger.With("component", "telemetry"),
		rate:   normalizeRate(o.SampleRate),
		now:    o.Now,
		rnd:    o.Rand,
		boot:   newBootID(),
		sink:   o.LogSink,
		queue:  make(chan Record, o.QueueSize),
		done:   make(chan struct{}),
		exited: make(chan struct{}),
	}
	if c.sink == nil {
		c.sink = c.logRecord
	}
	r := c.reg
	c.requests = r.Counter("edge_requests_total", "HTTP requests served by the edge.", "zone", "status_class", "cache")
	c.duration = r.Histogram("edge_request_duration_seconds", "HTTP request duration at the edge in seconds.", durationBuckets).With()
	c.respBytes = r.Counter("edge_response_bytes_total", "Response body bytes sent to clients.", "zone")
	c.decisions = r.Counter("edge_policy_decisions_total", "Policy decisions, enforced and simulated.", "zone", "phase", "action", "simulated")
	c.edgeErrors = r.Counter("edge_errors_total", "Edge-generated responses by error code.", "code").SetMaxSeries(256)
	c.dnsQueries = r.Counter("edge_dns_queries_total", "Authoritative DNS queries by response code.", "rcode")
	c.dnsDuration = r.Histogram("edge_dns_query_duration_seconds", "Authoritative DNS query duration in seconds.", dnsBuckets).With()
	dropped := r.Counter("telemetry_dropped_total", "Telemetry records dropped (telemetry drops records, never traffic).", "reason")
	for i := range c.dropped {
		c.dropped[i] = dropped.With(dropReasonNames[i])
	}
	records := r.Counter("telemetry_records_total", "Request records queued for the log sink, by reason.", "reason")
	for i := range c.records {
		c.records[i] = records.With(recordReasonNames[i])
	}
	r.GaugeFunc("telemetry_queue_length", "Records waiting for the log sink.", func() float64 { return float64(len(c.queue)) })

	c.cur.Store(newInterval(c.now()))
	go c.run()
	return c
}

// newBootID returns a random Summary.Boot: 64 bits, 16 hex digits.
func newBootID() string {
	var b [8]byte
	_, _ = crand.Read(b[:]) // crypto/rand.Read does not fail
	return hex.EncodeToString(b[:])
}

func normalizeRate(r float64) float64 {
	switch {
	case math.IsNaN(r) || r == 0:
		return DefaultSampleRate
	case r < 0:
		return 0
	case r > 1:
		return 1
	}
	return r
}

// Registry returns the registry holding the collector's metrics.
func (c *Collector) Registry() *Registry {
	if c == nil {
		return nil
	}
	return c.reg
}

// SampleRate returns the effective request-log sampling rate.
func (c *Collector) SampleRate() float64 {
	if c == nil {
		return 0
	}
	return c.rate
}

// Boot returns the collector's Summary.Boot ("" for a nil collector).
func (c *Collector) Boot() string {
	if c == nil {
		return ""
	}
	return c.boot
}

// Dropped returns the number of records this collector dropped since it was
// created.
func (c *Collector) Dropped() uint64 {
	if c == nil {
		return 0
	}
	return c.dropTotal.Load()
}

// Observe records one finished HTTP request. The ingress stage calls it
// once per request with the final status, response body bytes and duration.
// The method and path of records and of the top-paths summary come from
// info.Method and info.Path (set by ingress); use ObserveRequest when the
// request is at hand.
func (c *Collector) Observe(info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	c.ObserveRequest(nil, info, status, bytes, dur)
}

// ObserveRequest is Observe with the request, which supplies the method and
// path for records and the top-paths summary. r may be nil: info.Method and
// info.Path are used instead.
func (c *Collector) ObserveRequest(r *http.Request, info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	if c == nil {
		return
	}
	defer c.recoverFault("observe")
	if info == nil {
		info = &reqctx.Info{}
	}
	bytes, dur = max(bytes, 0), max(dur, 0)
	decisions := info.Decisions()
	zone := zoneLabel(info)
	class := statusClass(status)
	cache := cacheIndex(info.CacheStatus)

	c.requests.With(zone, statusClassNames[class], cacheNames[cache]).Inc()
	c.respBytes.With(zone).Add(uint64(bytes))
	c.duration.Observe(dur.Seconds())
	for _, d := range decisions {
		c.decisions.With(zone, d.Phase, actionNames[actionIndex(d.Action)], strconv.FormatBool(d.Simulated)).Inc()
	}
	if info.EdgeError != "" {
		c.edgeErrors.With(info.EdgeError).Inc()
	}

	method, path := info.Method, info.Path
	if r != nil {
		method, path = r.Method, ""
		if r.URL != nil {
			path = r.URL.Path
		}
	}
	c.observeHTTP(info, class, cache, uint64(bytes), decisions, path)

	reason := c.recordReason(info, decisions)
	if reason < 0 {
		return
	}
	rate := 1.0
	if reason == recordSampled {
		rate = c.rate
	}
	start := info.Start
	if start.IsZero() {
		start = c.now().Add(-dur)
	}
	if len(decisions) > maxRecordDecisions {
		decisions = decisions[:maxRecordDecisions]
	}
	c.enqueue(Record{
		Time:        start,
		RequestID:   truncateUTF8(info.ID, maxRecordFieldLen),
		ZoneID:      truncateUTF8(info.ZoneID, maxRecordFieldLen),
		Host:        truncateUTF8(info.Host, maxRecordFieldLen),
		Method:      truncateUTF8(method, maxRecordMethodLen),
		Path:        truncateUTF8(path, maxRecordPathLen),
		Status:      status,
		Bytes:       bytes,
		Duration:    dur,
		ClientIP:    ipString(info.ClientIP),
		ConfigRev:   info.ConfigRev,
		Route:       truncateUTF8(info.RouteID, maxRecordFieldLen),
		Pool:        truncateUTF8(info.PoolID, maxRecordFieldLen),
		Origin:      truncateUTF8(info.OriginKey, maxRecordFieldLen),
		CacheStatus: truncateUTF8(info.CacheStatus, maxRecordFieldLen),
		EdgeError:   truncateUTF8(info.EdgeError, maxRecordFieldLen),
		Decisions:   decisions,
		SampleRate:  rate,
	}, reason)
}

// recordReason decides whether a request is logged: always for terminating
// decisions and edge errors (no randomness consumed), otherwise sampled. It
// returns -1 for "not logged".
func (c *Collector) recordReason(info *reqctx.Info, decisions []reqctx.Decision) int {
	for _, d := range decisions {
		if !d.Simulated && terminatingActions[d.Action] {
			return recordDecision
		}
	}
	if info.EdgeError != "" && !routineEdgeErrors[info.EdgeError] {
		return recordError
	}
	switch {
	case c.rate <= 0:
		return -1
	case c.rate >= 1 || c.rnd() < c.rate:
		return recordSampled
	}
	return -1
}

// ObserveDNS records one authoritative DNS answer. zone is the matched zone
// name ("" when none matched, e.g. REFUSED).
func (c *Collector) ObserveDNS(zone string, rcode int, dur time.Duration) {
	if c == nil {
		return
	}
	defer c.recoverFault("observe_dns")
	idx := rcodeIndex(rcode)
	c.dnsQueries.With(rcodeNames[idx]).Inc()
	c.dnsDuration.Observe(max(dur, 0).Seconds())
	c.observeDNS(truncateUTF8(zone, maxSummaryKeyLen), idx)
}

// acquire returns the current interval with an observation registered on
// it; the caller adds its counts and then calls release. Rotate waits for
// the observations registered on the interval it ends before summarising
// it: an observation that loaded the interval just before the rotation
// and wrote its counts just after the summary was taken was lost (or
// torn: counted in the totals but not in its zone), silently, at every
// rotation under traffic. One that registers after the rotation finds the
// interval no longer current and takes the new one.
func (c *Collector) acquire() *interval {
	for {
		iv := c.cur.Load()
		iv.writers.Add(1)
		if c.cur.Load() == iv {
			return iv
		}
		iv.writers.Add(-1) // rotated meanwhile
	}
}

// release ends an observation acquire registered.
func (iv *interval) release() { iv.writers.Add(-1) }

// settle waits until no observation is in progress on iv, which is no
// longer current (so none can start), for at most timeout (real time, not
// the collector's clock); it reports whether none is.
func (iv *interval) settle(timeout time.Duration) bool {
	if iv.writers.Load() == 0 {
		return true
	}
	deadline := time.Now().Add(timeout)
	for spin := 0; iv.writers.Load() != 0; spin++ {
		if spin < 64 {
			runtime.Gosched()
			continue
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Microsecond)
	}
	return true
}

func (c *Collector) observeHTTP(info *reqctx.Info, class, cache int, bytes uint64, decisions []reqctx.Decision, path string) {
	iv := c.acquire()
	defer iv.release()
	iv.observeHTTP(info, class, cache, bytes, decisions, path)
}

func (c *Collector) observeDNS(zone string, rcode int) {
	iv := c.acquire()
	defer iv.release()
	iv.observeDNS(zone, rcode)
}

// Summary returns the telemetry summary of the current interval (since the
// collector started or the last Reset/Rotate). Its JSON encoding is at most
// MaxSummaryBytes.
func (c *Collector) Summary() Summary {
	if c == nil {
		return Summary{Schema: SummarySchema}
	}
	return c.summarize(c.cur.Load(), c.now())
}

// Reset starts a new summary interval, discarding the current one. Metrics
// are cumulative and unaffected. The discarded interval uses up its
// Summary.Seq, so a receiver sees its summary missing.
func (c *Collector) Reset() {
	if c == nil {
		return
	}
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	c.cur.Store(newInterval(c.now()))
	c.seq++
}

// Rotate starts a new summary interval and returns the summary of the one
// it ends, so no observation falls between a Summary and a Reset: every
// observation counts in exactly one interval. It waits for the
// observations in progress on the interval it ends (at most
// rotateSettleTimeout; past it the summary is marked Truncated). The
// summary carries the collector's Boot and the interval's Seq (one more
// than the last interval ended).
func (c *Collector) Rotate() Summary {
	if c == nil {
		return Summary{Schema: SummarySchema}
	}
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	now := c.now()
	old := c.cur.Swap(newInterval(now))
	c.seq++
	settled := old.settle(rotateSettleTimeout)
	s := c.summarize(old, now)
	s.Boot, s.Seq = c.boot, c.seq
	if !settled {
		s.Truncated = true
		c.log.Warn("telemetry interval ended with an observation still in progress; its summary is marked truncated", "waited", rotateSettleTimeout)
	}
	return s
}

func (c *Collector) summarize(iv *interval, now time.Time) (s Summary) {
	defer func() {
		if p := recover(); p != nil {
			c.fault("summary", p)
			s = iv.scalarSummary(now, c.rate)
			s.Truncated = true
		}
	}()
	return iv.summarize(now, c.rate)
}

// Close stops the sink goroutine after it has delivered the queued records
// (waiting at most 5s for a slow sink). Later records are dropped and
// counted; metrics and summaries keep working. Close is idempotent.
func (c *Collector) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.qmu.Lock()
		c.closed = true
		c.qmu.Unlock()
		close(c.done)
		t := time.NewTimer(closeTimeout)
		defer t.Stop()
		select {
		case <-c.exited:
		case <-t.C:
			c.log.Warn("telemetry sink did not drain before close timeout", "queued", len(c.queue))
		}
	})
}

// ---- record queue -------------------------------------------------------------

func (c *Collector) enqueue(rec Record, reason int) {
	c.qmu.RLock()
	if c.closed {
		c.qmu.RUnlock()
		c.drop(dropClosed)
		return
	}
	queued := false
	select {
	case c.queue <- rec:
		queued = true
	default:
	}
	c.qmu.RUnlock()
	if !queued {
		c.drop(dropQueueFull)
		return
	}
	c.records[reason].Inc()
}

func (c *Collector) drop(reason int) {
	c.dropped[reason].Inc()
	c.dropTotal.Add(1)
	if c.cur.Load() != nil {
		iv := c.acquire()
		iv.dropped.Add(1)
		iv.release()
	}
}

func (c *Collector) run() {
	defer close(c.exited)
	for {
		select {
		case rec := <-c.queue:
			c.deliver(rec)
		case <-c.done:
			for { // enqueue stops before done closes: drain what is left
				select {
				case rec := <-c.queue:
					c.deliver(rec)
				default:
					return
				}
			}
		}
	}
}

func (c *Collector) deliver(rec Record) {
	defer func() {
		if p := recover(); p != nil {
			c.drop(dropSinkPanic)
			c.fault("log_sink", p)
		}
	}()
	c.sink(rec)
}

// logRecord is the default sink: one structured slog line per record.
func (c *Collector) logRecord(r Record) {
	attrs := make([]slog.Attr, 0, 20)
	attrs = append(attrs,
		slog.String("request_id", r.RequestID),
		slog.Time("start", r.Time),
		slog.Uint64("rev", r.ConfigRev),
		slog.String("zone_id", r.ZoneID),
		slog.String("host", r.Host),
		slog.String("method", r.Method),
		slog.String("path", r.Path),
		slog.Int("status", r.Status),
		slog.Int64("bytes", r.Bytes),
		slog.Duration("duration", r.Duration),
		slog.String("client_ip", r.ClientIP),
		slog.Float64("sample_rate", r.SampleRate),
	)
	for _, kv := range [...][2]string{
		{"route", r.Route}, {"pool", r.Pool}, {"origin", r.Origin},
		{"cache", r.CacheStatus}, {"edge_error", r.EdgeError},
	} {
		if kv[1] != "" {
			attrs = append(attrs, slog.String(kv[0], kv[1]))
		}
	}
	if len(r.Decisions) > 0 {
		attrs = append(attrs, slog.Any("decisions", r.Decisions))
	}
	c.log.LogAttrs(context.Background(), slog.LevelInfo, "request_record", attrs...)
}

// ---- faults -------------------------------------------------------------------

// recoverFault is deferred at every entry point: a telemetry fault costs a
// dropped record, never the request.
func (c *Collector) recoverFault(where string) {
	if p := recover(); p != nil {
		c.drop(dropInternal)
		c.fault(where, p)
	}
}

// fault logs the first recovered fault with its stack; later ones are only
// counted, so a persistent fault cannot flood the log.
func (c *Collector) fault(where string, p any) {
	if c.faultLogged.CompareAndSwap(false, true) {
		c.log.Error("telemetry fault recovered; further faults are only counted",
			"where", where, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
	}
}

// ---- label normalisation ------------------------------------------------------

func zoneLabel(info *reqctx.Info) string {
	if info.ZoneName != "" {
		return info.ZoneName
	}
	return info.ZoneID
}

func ipString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

const (
	nStatusClasses = 6
	classOther     = 5
)

var statusClassNames = [nStatusClasses]string{"1xx", "2xx", "3xx", "4xx", "5xx", "other"}

func statusClass(status int) int {
	if status >= 100 && status <= 599 {
		return status/100 - 1
	}
	return classOther
}

const (
	nCacheStatuses = 8
	cacheNone      = 6
	cacheOther     = 7
)

// cacheNames are the label values of reqctx.Info.CacheStatus (HIT, MISS, …),
// lowercased; "none" when the cache stage did not run.
var cacheNames = [nCacheStatuses]string{"hit", "miss", "expired", "stale", "revalidated", "bypass", "none", "other"}

func cacheIndex(s string) int {
	switch s {
	case "HIT":
		return 0
	case "MISS":
		return 1
	case "EXPIRED":
		return 2
	case "STALE":
		return 3
	case "REVALIDATED":
		return 4
	case "BYPASS":
		return 5
	case "":
		return cacheNone
	}
	return cacheOther
}

const (
	nActions    = 9
	actionOther = 8
)

// actionNames are the policy actions (internal/policy catalog) plus "other".
var actionNames = [nActions]string{"allow", "block", "challenge", "log", "skip", "rate_limit", "execute", "cache", "other"}

func actionIndex(a string) int {
	for i := 0; i < actionOther; i++ {
		if actionNames[i] == a {
			return i
		}
	}
	return actionOther
}

const (
	nRcodes     = 13
	rcodeBadVer = 11
	rcodeOther  = 12
)

var rcodeNames = [nRcodes]string{
	"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED",
	"YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "BADVERS", "other",
}

func rcodeIndex(rcode int) int {
	switch {
	case rcode >= 0 && rcode <= 10:
		return rcode
	case rcode == 16:
		return rcodeBadVer
	}
	return rcodeOther
}
