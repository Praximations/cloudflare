package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
)

// lockedBuffer is a bytes.Buffer safe for the edge's goroutines to log to
// while the test reads it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// slogTime is how slog's text handler writes a time.
const slogTime = "2006-01-02T15:04:05.000Z07:00"

func decodeSummary(t *testing.T, raw json.RawMessage) telemetry.Summary {
	t.Helper()
	var s telemetry.Summary
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("summary %q: %v", raw, err)
	}
	return s
}

// Every summary an edge reports carries its boot and its number (one more
// than the summary before it), and the one it sends at shutdown is marked
// final: the control plane tells a skipped number, a restart and a clean
// stop apart by them (analytics, PD-1c).
func TestReportedSummariesAreNumberedAndTheLastIsFinal(t *testing.T) {
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour})
	stop := runEdge(t, e)
	// Not once it serves: the sync loop reports once when it starts.
	waitFor(t, 5*time.Second, "the first report", func() bool { return src.nReports() > 0 })
	e.reportOnce(context.Background(), time.Second) // a periodic report: ends interval 1
	e.reportState(context.Background())             // carries interval 1 again
	e.reportOnce(context.Background(), time.Second) // interval 2
	if err := stop(); err != nil {                  // the final report: interval 3
		t.Fatalf("Run: %v", err)
	}
	src.mu.Lock()
	reports := append([]configsync.Status(nil), src.reports...)
	src.mu.Unlock()
	var seqs []uint64
	var boot string
	for _, st := range reports {
		if len(st.Summary) == 0 {
			continue
		}
		s := decodeSummary(t, st.Summary)
		if boot == "" {
			boot = s.Boot
		}
		if s.Boot != boot || !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(s.Boot) {
			t.Fatalf("summary %d has boot %q, the first had %q (want 16 hex digits, the same for every summary)", s.Seq, s.Boot, boot)
		}
		if s.Final != (s.Seq == 3) {
			t.Fatalf("summary %d: final %v", s.Seq, s.Final)
		}
		seqs = append(seqs, s.Seq)
	}
	if want := []uint64{1, 1, 2, 3}; !equalSeqs(seqs, want) {
		t.Fatalf("reported summaries numbered %v, want %v", seqs, want)
	}
	if b := e.collector.Boot(); b != boot {
		t.Fatalf("collector boot %q, summaries %q", b, boot)
	}
	// Another edge (another collector) has another boot.
	if other := newTestEdge(t, Options{}).collector.Boot(); other == boot {
		t.Fatalf("two edges share boot %q", boot)
	}
}

func equalSeqs(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// failingFlusher is a fakeSource and a configsync.Flusher whose first
// fail Flush calls fail at once.
type failingFlusher struct {
	fakeSource
	fail    int64
	flushes atomic.Int64
}

func (s *failingFlusher) Flush(context.Context) error {
	if s.flushes.Add(1) <= s.fail {
		return errors.New("control plane unreachable")
	}
	return nil
}

// The final report's delivery is retried until it succeeds (it used to
// be tried once: an undelivered final report lost the edge's last
// interval).
func TestFinalReportDeliveryIsRetried(t *testing.T) {
	t.Run("flush", func(t *testing.T) {
		var logs lockedBuffer
		src := &failingFlusher{fail: 2}
		e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		stop := runEdge(t, e)
		waitFor(t, 5*time.Second, "serving", e.serving.Load)
		if err := stop(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if n := src.flushes.Load(); n != 3 {
			t.Fatalf("%d flushes, want 3 (two failed, the third delivered)", n)
		}
		if strings.Contains(logs.String(), "final status report not delivered") {
			t.Fatalf("delivered, yet logged as lost:\n%s", logs.String())
		}
	})
	t.Run("report", func(t *testing.T) {
		src := &failingReporter{fail: 2}
		e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour})
		stop := runEdge(t, e)
		waitFor(t, 5*time.Second, "serving", e.serving.Load)
		if err := stop(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if n := src.finals.Load(); n != 3 {
			t.Fatalf("the final report was handed to the source %d times, want 3 (two failed, the third delivered)", n)
		}
	})
}

// failingReporter is a fakeSource (no Flusher) whose first fail Report
// calls with a final summary fail.
type failingReporter struct {
	fakeSource
	fail   int64
	finals atomic.Int64
}

func (s *failingReporter) Report(ctx context.Context, st configsync.Status) error {
	if len(st.Summary) > 0 && strings.Contains(string(st.Summary), `"final":true`) {
		if s.finals.Add(1) <= s.fail {
			return errors.New("control plane unreachable")
		}
	}
	return s.fakeSource.Report(ctx, st)
}

// A final report that cannot be delivered within finalReportTimeout is
// retried until then, never longer, and logged at Warn with the interval
// it lost and that interval's request count, so an operator knows what is
// missing from the control plane's analytics.
func TestFinalReportNotDeliveredIsLoggedWithItsInterval(t *testing.T) {
	origin := newOrigin(t, "a")
	var logs lockedBuffer
	src := &failingFlusher{fail: 1 << 30}
	e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	e.finalReportTimeout = 400 * time.Millisecond
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	const n = 3
	for range n {
		if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
			t.Fatalf("request: %d", rec.Code)
		}
	}
	begin := time.Now()
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d := time.Since(begin); d > e.finalReportTimeout+2*time.Second {
		t.Fatalf("shutdown took %v with a final report bounded by %v", d, e.finalReportTimeout)
	}
	if got := src.flushes.Load(); got < 3 {
		t.Fatalf("%d delivery attempts in %v, want retries", got, e.finalReportTimeout)
	}
	line := ""
	for l := range strings.Lines(logs.String()) {
		if strings.Contains(l, "final status report not delivered") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no Warn for the undelivered final report:\n%s", logs.String())
	}
	final, ok := src.lastReport()
	if !ok || len(final.Summary) == 0 {
		t.Fatal("no final report")
	}
	s := decodeSummary(t, final.Summary)
	for _, want := range []string{
		"level=WARN", "requests=3", "seq=1", "boot=" + s.Boot,
		"interval_start=" + s.Start.Format(slogTime), "interval_end=" + s.End.Format(slogTime),
		"err=\"control plane unreachable\"",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the Warn lacks %q: %s", want, line)
		}
	}
	if !s.Final || s.Requests != n {
		t.Fatalf("final summary %+v; want final, %d requests", s, n)
	}
}

// A report in flight when the report loop stops (shutdown) gets
// inFlightReportGrace (2s) to finish before the servers drain, not the
// final report's longer bound: raising finalReportTimeout to 3s had made
// every stop with a report in flight wait 3s there, before the drain and
// the final report, beyond the 2s the stop was documented to take.
func TestInFlightReportGraceIsNotTheFinalReportBound(t *testing.T) {
	src := &heldSource{started: make(chan struct{}, 16), release: make(chan struct{}), finished: make(chan error, 16)}
	e := newTestEdge(t, Options{Source: src, ReportInterval: 10 * time.Millisecond})
	if e.finalReportTimeout != 3*time.Second {
		t.Fatalf("finalReportTimeout %v, want the default 3s", e.finalReportTimeout)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.reportLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	select {
	case <-src.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no periodic report")
	}
	stopped := time.Now()
	cancel()
	err := <-src.finished
	d := time.Since(stopped)
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the held report ended with %v, want its context cut off", err)
	}
	if d < 1800*time.Millisecond || d > 2700*time.Millisecond {
		t.Fatalf("the report in flight was cut off %v after the loop stopped, want about 2s", d)
	}
	<-done
}
