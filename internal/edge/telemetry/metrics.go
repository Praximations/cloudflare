package telemetry

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

const (
	// DefaultMaxSeries is the default series limit of a labelled metric.
	DefaultMaxSeries = 10000
	// OtherLabelValue is the label value of the series that collects label
	// combinations beyond a metric's MaxSeries.
	OtherLabelValue = "__other__"

	maxLabelValueLen    = 128  // longer label values are truncated (UTF-8 safe)
	maxHelpLen          = 1024 // longer help strings are truncated
	maxLabels           = 16   // label names per metric
	maxHistogramBuckets = 64   // finite bucket bounds per histogram
	maxRegistryErrors   = 32   // registration errors kept for Err

	foldedMetricName = "telemetry_series_folded_total"

	// ContentType is the Content-Type of the Prometheus text exposition.
	ContentType = "text/plain; version=0.0.4; charset=utf-8"
)

// DefBuckets are the default histogram buckets (seconds), matching the
// Prometheus client default.
var DefBuckets = []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// Registry holds metric families and renders them in the Prometheus text
// format. It is safe for concurrent use.
//
// Registering never panics: an invalid or conflicting registration is
// recorded (see Err) and returns a working metric that is not exported, so
// instrumentation code never has to check for nil.
type Registry struct {
	mu       sync.Mutex
	families map[string]family
	errs     []error
	folded   *CounterVec // telemetry_series_folded_total{metric}
}

// family is one registered metric family.
type family interface {
	desc() *desc
	write(b *bytes.Buffer)
}

type desc struct {
	name    string
	help    string
	kind    string // counter | gauge | histogram
	labels  []string
	buckets []float64 // histogram upper bounds, finite, strictly increasing
}

// sameShape reports whether d and o describe the same metric (help aside).
func (d *desc) sameShape(o *desc) bool {
	return d.kind == o.kind && slices.Equal(d.labels, o.labels) && slices.Equal(d.buckets, o.buckets)
}

// NewRegistry returns an empty registry. It contains one metric of its own,
// telemetry_series_folded_total{metric}, counting observations routed to a
// metric's "__other__" series.
func NewRegistry() *Registry {
	r := &Registry{families: make(map[string]family)}
	r.folded = r.Counter(foldedMetricName,
		"Observations routed to a metric's __other__ series because it reached its series limit.", "metric")
	return r
}

// Err returns the registration errors seen so far (invalid names,
// conflicting re-registrations), or nil.
func (r *Registry) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return errors.Join(r.errs...)
}

func (r *Registry) fail(err error) {
	if len(r.errs) < maxRegistryErrors {
		r.errs = append(r.errs, err)
	}
}

// register adds f unless a family with the same name exists. It returns the
// family to use: the existing one when the shapes match, f itself when it
// was registered, or nil when f must stay detached (invalid or conflicting).
func (r *Registry) register(d *desc, f family) family {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := validateDesc(d); err != nil {
		r.fail(err)
		return nil
	}
	if old, ok := r.families[d.name]; ok {
		if old.desc().sameShape(d) {
			return old
		}
		r.fail(fmt.Errorf("telemetry: metric %q re-registered with a different type, labels or buckets", d.name))
		return nil
	}
	r.families[d.name] = f
	return f
}

// Counter registers (or returns the existing) counter family name with the
// given label names.
func (r *Registry) Counter(name, help string, labels ...string) *CounterVec {
	d := newDesc(name, help, "counter", labels, nil)
	cv := &CounterVec{v: newVec(d, func() *Counter { return new(Counter) }, writeCounter)}
	cv.v.onFold = r.foldHook(name) // set before the vec is shared
	got := r.register(d, cv)
	if old, ok := got.(*CounterVec); ok && old != cv {
		return old
	}
	if got == nil {
		cv.v.onFold = nil // detached: not exported, so not counted either
	}
	return cv
}

// Gauge registers (or returns the existing) gauge family name.
func (r *Registry) Gauge(name, help string, labels ...string) *GaugeVec {
	d := newDesc(name, help, "gauge", labels, nil)
	gv := &GaugeVec{v: newVec(d, func() *Gauge { return new(Gauge) }, writeGauge)}
	gv.v.onFold = r.foldHook(name) // set before the vec is shared
	got := r.register(d, gv)
	if old, ok := got.(*GaugeVec); ok && old != gv {
		return old
	}
	if got == nil {
		gv.v.onFold = nil // detached: not exported, so not counted either
	}
	return gv
}

// Histogram registers (or returns the existing) histogram family name.
// Buckets are upper bounds; they are sorted and de-duplicated, NaN and ±Inf
// are dropped (+Inf is implicit), at most 64 are kept, and an empty list
// means DefBuckets.
func (r *Registry) Histogram(name, help string, buckets []float64, labels ...string) *HistogramVec {
	b := normalizeBuckets(buckets)
	d := newDesc(name, help, "histogram", labels, b)
	hv := &HistogramVec{v: newVec(d, func() *Histogram { return newHistogram(b) }, writeHistogram)}
	hv.v.onFold = r.foldHook(name) // set before the vec is shared
	got := r.register(d, hv)
	if old, ok := got.(*HistogramVec); ok && old != hv {
		return old
	}
	if got == nil {
		hv.v.onFold = nil // detached: not exported, so not counted either
	}
	return hv
}

// GaugeFunc registers a gauge whose value is fn() at exposition time.
// Registering the same name again replaces fn. fn must be fast and safe for
// concurrent use; a panicking fn is recovered and its sample omitted.
func (r *Registry) GaugeFunc(name, help string, fn func() float64) {
	r.funcMetric(name, help, "gauge", fn)
}

// CounterFunc registers a counter whose value is fn() at exposition time,
// for counters kept elsewhere (a module's own statistics). fn must be
// monotonic, fast and safe for concurrent use. Registering the same name
// again replaces fn; a panicking fn is recovered and its sample omitted.
func (r *Registry) CounterFunc(name, help string, fn func() float64) {
	r.funcMetric(name, help, "counter", fn)
}

func (r *Registry) funcMetric(name, help, kind string, fn func() float64) {
	d := newDesc(name, help, kind, nil, nil)
	gf := &gaugeFunc{d: d}
	gf.fn.Store(&fn)
	got := r.register(d, gf)
	if old, ok := got.(*gaugeFunc); ok && old != gf {
		old.fn.Store(&fn)
	}
}

func (r *Registry) foldHook(name string) func() {
	if name == foldedMetricName || r.folded == nil {
		return nil
	}
	var c atomic.Pointer[Counter]
	return func() {
		ctr := c.Load()
		if ctr == nil {
			ctr = r.folded.With(name)
			c.Store(ctr)
		}
		ctr.Inc()
	}
}

// WritePrometheus writes every family, sorted by name, in the Prometheus
// text exposition format 0.0.4.
func (r *Registry) WritePrometheus(w io.Writer) error {
	r.mu.Lock()
	fams := make([]family, 0, len(r.families))
	for _, f := range r.families {
		fams = append(fams, f)
	}
	r.mu.Unlock()
	slices.SortFunc(fams, func(a, b family) int { return strings.Compare(a.desc().name, b.desc().name) })

	var b bytes.Buffer
	for _, f := range fams {
		f.write(&b)
	}
	_, err := w.Write(b.Bytes())
	return err
}

// Handler serves the registry for GET and HEAD.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var b bytes.Buffer
		_ = r.WritePrometheus(&b) // a bytes.Buffer never fails
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if req.Method != http.MethodHead {
			_, _ = w.Write(b.Bytes())
		}
	})
}

// ---- metric values ----------------------------------------------------------

// Counter is a monotonically increasing count. A nil *Counter is a no-op.
type Counter struct{ v atomic.Uint64 }

// Add adds n.
func (c *Counter) Add(n uint64) {
	if c != nil {
		c.v.Add(n)
	}
}

// Inc adds 1.
func (c *Counter) Inc() { c.Add(1) }

// Value returns the current count.
func (c *Counter) Value() uint64 {
	if c == nil {
		return 0
	}
	return c.v.Load()
}

// Gauge is a value that can go up and down. A nil *Gauge is a no-op.
type Gauge struct{ bits atomic.Uint64 }

// Set sets the gauge to v.
func (g *Gauge) Set(v float64) {
	if g != nil {
		g.bits.Store(math.Float64bits(v))
	}
}

// Add adds d (which may be negative).
func (g *Gauge) Add(d float64) {
	if g != nil {
		addFloat(&g.bits, d)
	}
}

// Inc adds 1.
func (g *Gauge) Inc() { g.Add(1) }

// Dec subtracts 1.
func (g *Gauge) Dec() { g.Add(-1) }

// Value returns the current value.
func (g *Gauge) Value() float64 {
	if g == nil {
		return 0
	}
	return math.Float64frombits(g.bits.Load())
}

func addFloat(bits *atomic.Uint64, d float64) {
	for {
		old := bits.Load()
		nv := math.Float64bits(math.Float64frombits(old) + d)
		if bits.CompareAndSwap(old, nv) {
			return
		}
	}
}

// Histogram counts observations into buckets. A nil *Histogram is a no-op.
type Histogram struct {
	bounds []float64       // shared, immutable
	counts []atomic.Uint64 // len(bounds)+1; last is +Inf; not cumulative
	sum    atomic.Uint64   // float64 bits
}

func newHistogram(bounds []float64) *Histogram {
	return &Histogram{bounds: bounds, counts: make([]atomic.Uint64, len(bounds)+1)}
}

// Observe records v. NaN is ignored.
func (h *Histogram) Observe(v float64) {
	if h == nil || math.IsNaN(v) {
		return
	}
	i, _ := slices.BinarySearch(h.bounds, v) // first bound >= v: buckets are "le"
	h.counts[i].Add(1)
	addFloat(&h.sum, v)
}

// Count returns the number of observations.
func (h *Histogram) Count() uint64 {
	if h == nil {
		return 0
	}
	var n uint64
	for i := range h.counts {
		n += h.counts[i].Load()
	}
	return n
}

// Sum returns the sum of observations.
func (h *Histogram) Sum() float64 {
	if h == nil {
		return 0
	}
	return math.Float64frombits(h.sum.Load())
}

// ---- vectors ----------------------------------------------------------------

// CounterVec is a counter family partitioned by label values.
type CounterVec struct{ v *vec[Counter] }

// With returns the counter for the label values (in label-name order).
// Missing values are "", extra values are ignored.
func (cv *CounterVec) With(values ...string) *Counter { return cv.v.with(values) }

// SetMaxSeries sets the series limit (n <= 0 restores DefaultMaxSeries).
func (cv *CounterVec) SetMaxSeries(n int) *CounterVec { cv.v.setMax(n); return cv }

// Folded returns how many observations were routed to the "__other__" series.
func (cv *CounterVec) Folded() uint64 { return cv.v.folded.Load() }

func (cv *CounterVec) desc() *desc           { return cv.v.d }
func (cv *CounterVec) write(b *bytes.Buffer) { cv.v.write(b) }

// GaugeVec is a gauge family partitioned by label values.
type GaugeVec struct{ v *vec[Gauge] }

// With returns the gauge for the label values.
func (gv *GaugeVec) With(values ...string) *Gauge { return gv.v.with(values) }

// SetMaxSeries sets the series limit (n <= 0 restores DefaultMaxSeries).
func (gv *GaugeVec) SetMaxSeries(n int) *GaugeVec { gv.v.setMax(n); return gv }

// Folded returns how many observations were routed to the "__other__" series.
func (gv *GaugeVec) Folded() uint64 { return gv.v.folded.Load() }

func (gv *GaugeVec) desc() *desc           { return gv.v.d }
func (gv *GaugeVec) write(b *bytes.Buffer) { gv.v.write(b) }

// HistogramVec is a histogram family partitioned by label values.
type HistogramVec struct{ v *vec[Histogram] }

// With returns the histogram for the label values.
func (hv *HistogramVec) With(values ...string) *Histogram { return hv.v.with(values) }

// SetMaxSeries sets the series limit (n <= 0 restores DefaultMaxSeries).
func (hv *HistogramVec) SetMaxSeries(n int) *HistogramVec { hv.v.setMax(n); return hv }

// Folded returns how many observations were routed to the "__other__" series.
func (hv *HistogramVec) Folded() uint64 { return hv.v.folded.Load() }

func (hv *HistogramVec) desc() *desc           { return hv.v.d }
func (hv *HistogramVec) write(b *bytes.Buffer) { hv.v.write(b) }

// gaugeFunc is a GaugeFunc or CounterFunc (desc.kind tells which).
type gaugeFunc struct {
	d  *desc
	fn atomic.Pointer[func() float64]
}

func (g *gaugeFunc) desc() *desc { return g.d }

func (g *gaugeFunc) write(b *bytes.Buffer) {
	writeHeader(b, g.d)
	v, ok := g.call()
	if !ok {
		return
	}
	writeSample(b, g.d.name, "", nil, nil, "", "")
	appendFloat(b, v)
	b.WriteByte('\n')
}

func (g *gaugeFunc) call() (v float64, ok bool) {
	defer func() {
		if recover() != nil {
			v, ok = 0, false
		}
	}()
	fn := g.fn.Load()
	if fn == nil || *fn == nil {
		return 0, false
	}
	return (*fn)(), true
}

// vec maps normalised label values to series of type S.
type vec[S any] struct {
	d      *desc
	newS   func() *S
	writeS func(b *bytes.Buffer, d *desc, values []string, s *S)
	onFold func() // nil for detached vecs and the fold counter itself

	max       atomic.Int64
	folded    atomic.Uint64
	other     *entry[S]   // all label values "__other__"; exported once used
	otherUsed atomic.Bool // an explicit "__other__" label set was requested

	mu sync.RWMutex
	m  map[string]*entry[S]
}

type entry[S any] struct {
	values []string
	s      *S
}

func newVec[S any](d *desc, newS func() *S, writeS func(*bytes.Buffer, *desc, []string, *S)) *vec[S] {
	v := &vec[S]{d: d, newS: newS, writeS: writeS, m: make(map[string]*entry[S])}
	v.max.Store(DefaultMaxSeries)
	others := make([]string, len(d.labels))
	for i := range others {
		others[i] = OtherLabelValue
	}
	v.other = &entry[S]{values: others, s: newS()}
	return v
}

func (v *vec[S]) setMax(n int) {
	if n <= 0 {
		n = DefaultMaxSeries
	}
	v.max.Store(int64(n))
}

func (v *vec[S]) with(values []string) *S {
	var buf [256]byte
	key := buf[:0]
	for i := range v.d.labels {
		key = append(key, cleanLabelValue(valueAt(values, i))...)
		key = append(key, 0xff) // never part of valid UTF-8, so the join is unambiguous
	}
	v.mu.RLock()
	e := v.m[string(key)]
	full := int64(len(v.m)) >= v.max.Load()
	v.mu.RUnlock()
	if e != nil {
		return e.s
	}
	if full {
		return v.fold()
	}

	v.mu.Lock()
	if e := v.m[string(key)]; e != nil {
		v.mu.Unlock()
		return e.s
	}
	if int64(len(v.m)) >= v.max.Load() {
		v.mu.Unlock()
		return v.fold()
	}
	vals := make([]string, len(v.d.labels))
	allOther := len(vals) > 0
	for i := range vals {
		vals[i] = strings.Clone(cleanLabelValue(valueAt(values, i)))
		allOther = allOther && vals[i] == OtherLabelValue
	}
	if allOther { // an explicit "__other__" label set is the fold series
		v.mu.Unlock()
		v.otherUsed.Store(true)
		return v.other.s
	}
	e = &entry[S]{values: vals, s: v.newS()}
	v.m[string(key)] = e
	v.mu.Unlock()
	return e.s
}

func (v *vec[S]) fold() *S {
	v.folded.Add(1)
	if v.onFold != nil {
		v.onFold()
	}
	return v.other.s
}

func (v *vec[S]) write(b *bytes.Buffer) {
	v.mu.RLock()
	es := make([]*entry[S], 0, len(v.m)+1)
	for _, e := range v.m {
		es = append(es, e)
	}
	v.mu.RUnlock()
	if v.folded.Load() > 0 || v.otherUsed.Load() {
		es = append(es, v.other)
	}
	slices.SortFunc(es, func(a, b *entry[S]) int { return slices.Compare(a.values, b.values) })
	writeHeader(b, v.d)
	for _, e := range es {
		v.writeS(b, v.d, e.values, e.s)
	}
}

func valueAt(values []string, i int) string {
	if i < len(values) {
		return values[i]
	}
	return ""
}

// cleanLabelValue bounds a label value to maxLabelValueLen bytes (cut at a
// rune boundary) and replaces invalid UTF-8. It does not allocate for valid,
// short values.
func cleanLabelValue(s string) string {
	return truncateUTF8(s, maxLabelValueLen)
}

// truncateUTF8 returns s cut to at most n bytes at a rune boundary, with
// invalid UTF-8 sequences replaced by U+FFFD (the result can then exceed n
// by a few bytes per replacement, so callers bound n accordingly).
func truncateUTF8(s string, n int) string {
	if len(s) > n {
		i := n
		for i > 0 && !utf8.RuneStart(s[i]) {
			i--
		}
		s = s[:i]
	}
	return strings.ToValidUTF8(s, "�")
}

// ---- validation -------------------------------------------------------------

func newDesc(name, help, kind string, labels []string, buckets []float64) *desc {
	return &desc{
		name:    name,
		help:    truncateUTF8(help, maxHelpLen),
		kind:    kind,
		labels:  slices.Clone(labels),
		buckets: buckets,
	}
}

func validateDesc(d *desc) error {
	if !validMetricName(d.name) {
		return fmt.Errorf("telemetry: invalid metric name %q", d.name)
	}
	if len(d.labels) > maxLabels {
		return fmt.Errorf("telemetry: metric %q has %d labels (max %d)", d.name, len(d.labels), maxLabels)
	}
	seen := make(map[string]bool, len(d.labels))
	for _, l := range d.labels {
		if !validLabelName(l) {
			return fmt.Errorf("telemetry: metric %q: invalid label name %q", d.name, l)
		}
		if d.kind == "histogram" && l == "le" {
			return fmt.Errorf("telemetry: histogram %q must not use the label \"le\"", d.name)
		}
		if seen[l] {
			return fmt.Errorf("telemetry: metric %q: duplicate label %q", d.name, l)
		}
		seen[l] = true
	}
	return nil
}

func validMetricName(s string) bool {
	if s == "" || len(s) > 200 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c == '_' || c == ':' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || (i > 0 && '0' <= c && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func validLabelName(s string) bool {
	if s == "" || len(s) > 100 || strings.HasPrefix(s, "__") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || (i > 0 && '0' <= c && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

func normalizeBuckets(in []float64) []float64 {
	out := make([]float64, 0, len(in))
	for _, b := range in {
		if !math.IsNaN(b) && !math.IsInf(b, 0) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxHistogramBuckets {
		out = out[:maxHistogramBuckets]
	}
	if len(out) == 0 {
		out = slices.Clone(DefBuckets)
	}
	return slices.Clip(out)
}

// ---- exposition -------------------------------------------------------------

func writeHeader(b *bytes.Buffer, d *desc) {
	b.WriteString("# HELP ")
	b.WriteString(d.name)
	b.WriteByte(' ')
	escapeHelp(b, d.help)
	b.WriteString("\n# TYPE ")
	b.WriteString(d.name)
	b.WriteByte(' ')
	b.WriteString(d.kind)
	b.WriteByte('\n')
}

// writeSample writes "name<suffix>{labels...,extraName="extraValue"} " (the
// value follows).
func writeSample(b *bytes.Buffer, name, suffix string, labels, values []string, extraName, extraValue string) {
	b.WriteString(name)
	b.WriteString(suffix)
	if len(labels) > 0 || extraName != "" {
		b.WriteByte('{')
		for i, l := range labels {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(l)
			b.WriteString(`="`)
			escapeLabelValue(b, values[i])
			b.WriteByte('"')
		}
		if extraName != "" {
			if len(labels) > 0 {
				b.WriteByte(',')
			}
			b.WriteString(extraName)
			b.WriteString(`="`)
			b.WriteString(extraValue)
			b.WriteByte('"')
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
}

func writeCounter(b *bytes.Buffer, d *desc, values []string, c *Counter) {
	writeSample(b, d.name, "", d.labels, values, "", "")
	b.WriteString(strconv.FormatUint(c.Value(), 10))
	b.WriteByte('\n')
}

func writeGauge(b *bytes.Buffer, d *desc, values []string, g *Gauge) {
	writeSample(b, d.name, "", d.labels, values, "", "")
	appendFloat(b, g.Value())
	b.WriteByte('\n')
}

func writeHistogram(b *bytes.Buffer, d *desc, values []string, h *Histogram) {
	var cum uint64
	for i := range h.counts {
		cum += h.counts[i].Load()
		le := "+Inf"
		if i < len(h.bounds) {
			le = formatFloat(h.bounds[i])
		}
		writeSample(b, d.name, "_bucket", d.labels, values, "le", le)
		b.WriteString(strconv.FormatUint(cum, 10))
		b.WriteByte('\n')
	}
	// _count is the +Inf bucket, so the two always agree even while
	// observations race with the exposition.
	writeSample(b, d.name, "_sum", d.labels, values, "", "")
	appendFloat(b, h.Sum())
	b.WriteByte('\n')
	writeSample(b, d.name, "_count", d.labels, values, "", "")
	b.WriteString(strconv.FormatUint(cum, 10))
	b.WriteByte('\n')
}

func appendFloat(b *bytes.Buffer, f float64) { b.WriteString(formatFloat(f)) }

func formatFloat(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

func escapeHelp(b *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(c)
		}
	}
}

func escapeLabelValue(b *bytes.Buffer, s string) {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteByte(c)
		}
	}
}
