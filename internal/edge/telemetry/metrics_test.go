package telemetry

import (
	"bufio"
	"bytes"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func exposition(t *testing.T, r *Registry) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.WritePrometheus(&b); err != nil {
		t.Fatalf("WritePrometheus: %v", err)
	}
	checkExposition(t, b.String())
	return b.String()
}

// checkExposition validates the text format 0.0.4 structurally: HELP/TYPE
// lines, sample lines "name{l="v",...} value" with a declared family,
// properly escaped label values, parseable values and no duplicate series.
func checkExposition(t *testing.T, text string) {
	t.Helper()
	types := map[string]string{}
	seen := map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if rest, ok := strings.CutPrefix(line, "# HELP "); ok {
			if name, _, _ := strings.Cut(rest, " "); !validMetricName(name) {
				t.Errorf("line %d: bad HELP name: %q", n, line)
			}
			continue
		}
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, typ, _ := strings.Cut(rest, " ")
			if typ != "counter" && typ != "gauge" && typ != "histogram" {
				t.Errorf("line %d: bad TYPE: %q", n, line)
			}
			types[name] = typ
			continue
		}
		series, value, ok := cutLast(line, ' ')
		if !ok {
			t.Errorf("line %d: no value: %q", n, line)
			continue
		}
		if _, err := strconv.ParseFloat(value, 64); err != nil {
			t.Errorf("line %d: bad value %q", n, value)
		}
		name, labels, _ := strings.Cut(series, "{")
		if labels != "" {
			if !strings.HasSuffix(labels, "}") || !validLabels(strings.TrimSuffix(labels, "}")) {
				t.Errorf("line %d: bad labels: %q", n, line)
			}
		}
		fam := name
		for _, suf := range []string{"_bucket", "_sum", "_count"} {
			if b, ok := strings.CutSuffix(name, suf); ok && types[b] == "histogram" {
				fam = b
			}
		}
		if types[fam] == "" {
			t.Errorf("line %d: sample of undeclared family %q", n, fam)
		}
		if seen[series] {
			t.Errorf("line %d: duplicate series %q", n, series)
		}
		seen[series] = true
	}
}

func cutLast(s string, sep byte) (string, string, bool) {
	i := strings.LastIndexByte(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+1:], true
}

// validLabels checks `a="x",b="y"` with escapes \\ \" \n only.
func validLabels(s string) bool {
	for s != "" {
		name, rest, ok := strings.Cut(s, `="`)
		if !ok || !validLabelName(name) && name != "le" {
			return false
		}
		i := 0
		for ; i < len(rest); i++ {
			if rest[i] == '\\' {
				if i+1 >= len(rest) || !strings.ContainsRune(`\"n`, rune(rest[i+1])) {
					return false
				}
				i++
				continue
			}
			if rest[i] == '\n' {
				return false
			}
			if rest[i] == '"' {
				break
			}
		}
		if i >= len(rest) {
			return false
		}
		s = rest[i+1:]
		if s != "" {
			if s[0] != ',' {
				return false
			}
			s = s[1:]
		}
	}
	return true
}

func TestExpositionGolden(t *testing.T) {
	r := NewRegistry()
	c := r.Counter("http_requests_total", "Requests.\nSecond line with \\ backslash.", "code", "method")
	c.With("200", "GET").Add(3)
	c.With("500", `PO"ST`).Inc()
	c.With("404", "a\nb\\c").Inc()
	r.Gauge("temperature_celsius", "Temp.").With().Set(-1.5)
	gl := r.Gauge("queue_depth", "Depth.", "queue")
	gl.With("a").Set(math.Inf(1))
	gl.With("b").Set(math.NaN())
	gl.With("c").Add(2)
	gl.With("c").Dec()
	h := r.Histogram("latency_seconds", "Latency.", []float64{1, 0.5, 0.5, math.NaN(), math.Inf(1), 2}, "route")
	h.With("r1").Observe(0.5) // on a bound: counted in le="0.5"
	h.With("r1").Observe(1.5)
	h.With("r1").Observe(3)
	h.With("r1").Observe(math.NaN()) // ignored
	r.GaugeFunc("uptime_seconds", "Uptime.", func() float64 { return 42 })
	r.Counter("empty_total", "No samples yet.", "x")

	const want = `# HELP empty_total No samples yet.
# TYPE empty_total counter
# HELP http_requests_total Requests.\nSecond line with \\ backslash.
# TYPE http_requests_total counter
http_requests_total{code="200",method="GET"} 3
http_requests_total{code="404",method="a\nb\\c"} 1
http_requests_total{code="500",method="PO\"ST"} 1
# HELP latency_seconds Latency.
# TYPE latency_seconds histogram
latency_seconds_bucket{route="r1",le="0.5"} 1
latency_seconds_bucket{route="r1",le="1"} 1
latency_seconds_bucket{route="r1",le="2"} 2
latency_seconds_bucket{route="r1",le="+Inf"} 3
latency_seconds_sum{route="r1"} 5
latency_seconds_count{route="r1"} 3
# HELP queue_depth Depth.
# TYPE queue_depth gauge
queue_depth{queue="a"} +Inf
queue_depth{queue="b"} NaN
queue_depth{queue="c"} 1
# HELP telemetry_series_folded_total Observations routed to a metric's __other__ series because it reached its series limit.
# TYPE telemetry_series_folded_total counter
# HELP temperature_celsius Temp.
# TYPE temperature_celsius gauge
temperature_celsius -1.5
# HELP uptime_seconds Uptime.
# TYPE uptime_seconds gauge
uptime_seconds 42
`
	if got := exposition(t, r); got != want {
		t.Errorf("exposition mismatch\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
	if err := r.Err(); err != nil {
		t.Errorf("Err() = %v", err)
	}
}

func TestLabelFolding(t *testing.T) {
	r := NewRegistry()
	cv := r.Counter("x_total", "X.", "k").SetMaxSeries(3)
	for i := 0; i < 5; i++ {
		cv.With(fmt.Sprint("v", i)).Add(uint64(i + 1))
	}
	cv.With("v0").Inc() // existing series keep working at the limit
	cv.With("v4").Inc() // still folded
	if got := cv.Folded(); got != 3 {
		t.Errorf("Folded() = %d, want 3", got)
	}
	got := exposition(t, r)
	for _, line := range []string{
		`x_total{k="__other__"} 10`, // 4 + 5 + 1
		`x_total{k="v0"} 2`,
		`x_total{k="v1"} 2`,
		`x_total{k="v2"} 3`,
		`telemetry_series_folded_total{metric="x_total"} 3`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
	if strings.Contains(got, `k="v3"`) || strings.Contains(got, `k="v4"`) {
		t.Errorf("folded series exported:\n%s", got)
	}

	// Raising the limit admits new series again.
	cv.SetMaxSeries(10)
	cv.With("v3").Inc()
	if !strings.Contains(exposition(t, r), `x_total{k="v3"} 1`) {
		t.Error("series not admitted after raising MaxSeries")
	}
}

func TestFoldingAllVecKinds(t *testing.T) {
	r := NewRegistry()
	g := r.Gauge("g", "G.", "a", "b").SetMaxSeries(1)
	g.With("1", "1").Set(1)
	g.With("2", "2").Set(5)
	h := r.Histogram("h", "H.", []float64{1}, "a").SetMaxSeries(1)
	h.With("1").Observe(0.5)
	h.With("2").Observe(2)
	got := exposition(t, r)
	for _, line := range []string{
		`g{a="__other__",b="__other__"} 5`,
		`h_bucket{a="__other__",le="+Inf"} 1`,
		`telemetry_series_folded_total{metric="g"} 1`,
		`telemetry_series_folded_total{metric="h"} 1`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
	if g.Folded() != 1 || h.Folded() != 1 {
		t.Errorf("Folded = %d, %d", g.Folded(), h.Folded())
	}
}

func TestExplicitOtherLabelIsFoldSeries(t *testing.T) {
	r := NewRegistry()
	cv := r.Counter("x_total", "X.", "k")
	cv.With(OtherLabelValue).Inc()
	got := exposition(t, r) // checkExposition rejects duplicate series
	if !strings.Contains(got, `x_total{k="__other__"} 1`) {
		t.Errorf("explicit __other__ not exported:\n%s", got)
	}
	cv.SetMaxSeries(1)
	cv.With("a").Inc()
	cv.With("b").Inc() // folds into the same series
	if got := exposition(t, r); !strings.Contains(got, `x_total{k="__other__"} 2`) {
		t.Errorf("fold series not shared:\n%s", got)
	}
}

func TestLabelValueNormalisation(t *testing.T) {
	r := NewRegistry()
	cv := r.Counter("x_total", "X.", "a", "b")
	cv.With("only").Inc()                   // missing value is ""
	cv.With("only", "", "extra").Inc()      // extra ignored: same series
	cv.With(strings.Repeat("é", 100)).Inc() // 200 bytes: cut at a rune boundary
	cv.With("bad\xffutf8", "x").Inc()
	cv.With("bad\xfeutf8", "x").Inc() // same after replacement: one series
	got := exposition(t, r)
	for _, line := range []string{
		`x_total{a="only",b=""} 2`,
		`x_total{a="` + strings.Repeat("é", 64) + `",b=""} 1`,
		`x_total{a="bad` + "�" + `utf8",b="x"} 2`,
	} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
}

func TestRegistration(t *testing.T) {
	r := NewRegistry()
	a := r.Counter("a_total", "A.", "x")
	if b := r.Counter("a_total", "other help is fine", "x"); b != a {
		t.Error("identical re-registration should return the existing vec")
	}
	h1 := r.Histogram("h", "H.", []float64{2, 1})
	if h2 := r.Histogram("h", "H.", []float64{1, 2, 2}); h2 != h1 {
		t.Error("histogram with equivalent buckets should be shared")
	}
	if r.Err() != nil {
		t.Fatalf("unexpected error: %v", r.Err())
	}

	bad := []struct {
		name string
		reg  func()
	}{
		{"conflicting labels", func() { r.Counter("a_total", "A.", "y").With("1").Inc() }},
		{"conflicting type", func() { r.Gauge("a_total", "A.", "x").With("1").Set(1) }},
		{"conflicting buckets", func() { r.Histogram("h", "H.", []float64{5}).With().Observe(1) }},
		{"bad metric name", func() { r.Counter("1bad", "B.").With().Inc() }},
		{"bad metric name chars", func() { r.Counter("bad-name", "B.").With().Inc() }},
		{"empty metric name", func() { r.Gauge("", "B.").With().Inc() }},
		{"bad label name", func() { r.Counter("ok_total", "B.", "bad-label").With("1").Inc() }},
		{"reserved label", func() { r.Counter("ok2_total", "B.", "__x").With("1").Inc() }},
		{"duplicate label", func() { r.Counter("ok3_total", "B.", "a", "a").With("1", "2").Inc() }},
		{"histogram le", func() { r.Histogram("ok4", "B.", nil, "le").With("1").Observe(1) }},
		{"too many labels", func() {
			ls := make([]string, maxLabels+1)
			for i := range ls {
				ls[i] = fmt.Sprint("l", i)
			}
			r.Counter("ok5_total", "B.", ls...).With().Inc()
		}},
		{"bad gauge func", func() { r.GaugeFunc("bad name", "B.", func() float64 { return 1 }) }},
	}
	for i, tc := range bad {
		tc.reg() // must not panic; detached metrics still work
		if err := r.Err(); err == nil || strings.Count(err.Error(), "\n")+1 != i+1 {
			t.Errorf("%s: Err() = %v, want %d errors", tc.name, err, i+1)
		}
	}
	got := exposition(t, r)
	for _, s := range []string{`a_total{y=`, "1bad", "bad-name", "ok_total", "ok2_total", "ok3_total", "ok4", "ok5_total", "bad name"} {
		if strings.Contains(got, s) {
			t.Errorf("detached metric %q exported:\n%s", s, got)
		}
	}
	if strings.Contains(got, "gauge\na_total") {
		t.Error("conflicting type exported")
	}
}

func TestNormalizeBuckets(t *testing.T) {
	tests := []struct {
		in, want []float64
	}{
		{nil, DefBuckets},
		{[]float64{math.NaN(), math.Inf(1), math.Inf(-1)}, DefBuckets},
		{[]float64{3, 1, 2, 1}, []float64{1, 2, 3}},
		{[]float64{-1, 0}, []float64{-1, 0}},
	}
	for _, tc := range tests {
		if got := normalizeBuckets(tc.in); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("normalizeBuckets(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
	many := make([]float64, 200)
	for i := range many {
		many[i] = float64(i)
	}
	if got := normalizeBuckets(many); len(got) != maxHistogramBuckets {
		t.Errorf("len = %d, want %d", len(got), maxHistogramBuckets)
	}
}

func TestGaugeFunc(t *testing.T) {
	r := NewRegistry()
	r.GaugeFunc("f", "F.", func() float64 { return 1 })
	r.GaugeFunc("f", "F.", func() float64 { return 2 }) // replaces
	r.GaugeFunc("p", "P.", func() float64 { panic("boom") })
	r.GaugeFunc("n", "N.", nil)
	got := exposition(t, r)
	if !strings.Contains(got, "\nf 2\n") {
		t.Errorf("replaced GaugeFunc not used:\n%s", got)
	}
	if !strings.Contains(got, "# TYPE p gauge\n") || strings.Contains(got, "\np ") {
		t.Errorf("panicking GaugeFunc should keep its header and omit its sample:\n%s", got)
	}
	if strings.Contains(got, "\nn ") {
		t.Errorf("nil GaugeFunc sample exported:\n%s", got)
	}
}

func TestCounterFunc(t *testing.T) {
	r := NewRegistry()
	r.CounterFunc("c_total", "C.", func() float64 { return 1 })
	r.CounterFunc("c_total", "C.", func() float64 { return 3 }) // replaces
	r.CounterFunc("p_total", "P.", func() float64 { panic("boom") })
	r.GaugeFunc("c_total", "C.", func() float64 { return 9 }) // conflicting kind: rejected
	got := exposition(t, r)
	if !strings.Contains(got, "# TYPE c_total counter\nc_total 3\n") {
		t.Errorf("CounterFunc not exported as a counter with the replaced fn:\n%s", got)
	}
	if !strings.Contains(got, "# TYPE p_total counter\n") || strings.Contains(got, "\np_total ") {
		t.Errorf("panicking CounterFunc should keep its header and omit its sample:\n%s", got)
	}
	if r.Err() == nil {
		t.Error("re-registering a CounterFunc as a GaugeFunc should be recorded as an error")
	}
}

func TestNilMetricsAreNoops(t *testing.T) {
	var c *Counter
	var g *Gauge
	var h *Histogram
	c.Inc()
	c.Add(2)
	g.Set(1)
	g.Add(1)
	g.Inc()
	g.Dec()
	h.Observe(1)
	if c.Value() != 0 || g.Value() != 0 || h.Count() != 0 || h.Sum() != 0 {
		t.Error("nil metrics should read as zero")
	}
}

func TestHandler(t *testing.T) {
	r := NewRegistry()
	r.Counter("hits_total", "Hits.").With().Add(7)
	h := r.Handler()

	tests := []struct {
		method     string
		wantStatus int
		wantBody   bool
	}{
		{http.MethodGet, http.StatusOK, true},
		{http.MethodHead, http.StatusOK, false},
		{http.MethodPost, http.StatusMethodNotAllowed, false},
		{http.MethodDelete, http.StatusMethodNotAllowed, false},
	}
	for _, tc := range tests {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, "/metrics", nil))
		if rec.Code != tc.wantStatus {
			t.Errorf("%s: status %d, want %d", tc.method, rec.Code, tc.wantStatus)
			continue
		}
		if tc.wantStatus != http.StatusOK {
			if rec.Header().Get("Allow") == "" {
				t.Errorf("%s: no Allow header", tc.method)
			}
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != ContentType {
			t.Errorf("%s: Content-Type %q", tc.method, ct)
		}
		body := rec.Body.String()
		if tc.wantBody != strings.Contains(body, "hits_total 7\n") {
			t.Errorf("%s: body %q", tc.method, body)
		}
		if tc.wantBody {
			checkExposition(t, body)
			if cl := rec.Header().Get("Content-Length"); cl != strconv.Itoa(len(body)) {
				t.Errorf("Content-Length %s, body %d", cl, len(body))
			}
		}
	}
}

func TestRegistryConcurrency(t *testing.T) {
	r := NewRegistry()
	cv := r.Counter("c_total", "C.", "k").SetMaxSeries(8)
	gv := r.Gauge("g", "G.", "k")
	hv := r.Histogram("h_seconds", "H.", []float64{0.5, 1}, "k")

	const workers, iters = 16, 2000
	stop := make(chan struct{})
	var scrapes sync.WaitGroup
	scrapes.Add(1)
	go func() { // scrape continuously while writers run
		defer scrapes.Done()
		for {
			select {
			case <-stop:
				return
			default:
				var b bytes.Buffer
				_ = r.WritePrometheus(&b)
			}
		}
	}()
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				k := strconv.Itoa(i % 12) // 12 keys, limit 8: some fold
				cv.With(k).Inc()
				gv.With(k).Add(1)
				hv.With(k).Observe(float64(i%3) * 0.5)
				_ = r.Counter("c_total", "C.", "k") // concurrent re-registration
			}
		}()
	}
	wg.Wait()
	close(stop)
	scrapes.Wait()

	var total uint64
	cv.v.mu.RLock()
	for _, e := range cv.v.m {
		total += e.s.Value()
	}
	cv.v.mu.RUnlock()
	total += cv.v.other.s.Value()
	if total != workers*iters {
		t.Errorf("counter total %d, want %d", total, workers*iters)
	}
	if cv.Folded() == 0 {
		t.Error("expected folds with 12 keys over a limit of 8")
	}
	var hcount uint64
	var gsum float64
	for i := 0; i < 12; i++ {
		hcount += hv.With(strconv.Itoa(i)).Count()
		gsum += gv.With(strconv.Itoa(i)).Value()
	}
	if hcount != workers*iters || gsum != workers*iters {
		t.Errorf("histogram count %d, gauge sum %v, want %d", hcount, gsum, workers*iters)
	}
	checkExposition(t, exposition(t, r))
}

func TestHistogramSumAndCountConsistent(t *testing.T) {
	r := NewRegistry()
	h := r.Histogram("h", "H.", []float64{1}).With()
	for i := 0; i < 10; i++ {
		h.Observe(0.25)
	}
	h.Observe(math.Inf(1))
	if h.Count() != 11 {
		t.Errorf("Count = %d", h.Count())
	}
	got := exposition(t, r)
	for _, line := range []string{`h_bucket{le="1"} 10`, `h_bucket{le="+Inf"} 11`, `h_sum +Inf`, `h_count 11`} {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("missing %q in\n%s", line, got)
		}
	}
}

func BenchmarkCounterWith(b *testing.B) {
	r := NewRegistry()
	cv := r.Counter("c_total", "C.", "zone", "class", "cache")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			cv.With("example.com", "2xx", "hit").Inc()
		}
	})
}
