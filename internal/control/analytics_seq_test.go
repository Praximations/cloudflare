package control

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// Analytics of edges that number their summaries (telemetry Summary.Boot,
// Seq and Final): every lost summary is a gap, also those the times cannot
// show (PD-1c). The tests build summaries with a local type and read the
// new ingestion counters through their JSON names, so that they also
// compile, and fail, against a build without numbering.

// numbered is a schema-1 summary with the edge's numbering.
type numbered struct {
	wireSummary
	Boot  string `json:"boot,omitempty"`
	Seq   uint64 `json:"seq,omitempty"`
	Final bool   `json:"final,omitempty"`
}

// nsum encodes summary seq of boot over [start, end) with requests 2xx
// requests of zone z1.
func nsum(t *testing.T, boot string, seq uint64, start, end time.Time, requests uint64) []byte {
	t.Helper()
	b, err := json.Marshal(numbered{wireSummary: sum(start, end, zn("z1", map[string]uint64{"2xx": requests})), Boot: boot, Seq: seq})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// final is nsum marked as its boot's last summary.
func final(t *testing.T, boot string, seq uint64, start, end time.Time, requests uint64) []byte {
	t.Helper()
	b, err := json.Marshal(numbered{wireSummary: sum(start, end, zn("z1", map[string]uint64{"2xx": requests})), Boot: boot, Seq: seq, Final: true})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// counter returns the ingestion counter of JSON name key (failing the test,
// and returning 0, if the build has none).
func counter(t *testing.T, in AnalyticsIngestion, key string) uint64 {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	v, ok := m[key].(float64)
	if !ok {
		t.Errorf("ingestion has no counter %q", key)
	}
	return uint64(v)
}

// seqEnv is a control plane started at base (10:00:00) with a Hub on the
// same fake clock.
type seqEnv struct {
	t   *testing.T
	clk *fakeClock
	svc *Service
	hub *configsync.Hub
}

func newSeqEnv(t *testing.T, mod func(*Options)) *seqEnv {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, mod)
	return &seqEnv{t: t, clk: clk, svc: svc, hub: hub}
}

// report has edge e1 report raw at base+at on the Hub's clock, the status
// built at reported on the edge's clock (its clock offset is reported -
// (base+at)).
func (e *seqEnv) report(at time.Duration, reported time.Time, raw []byte) {
	e.t.Helper()
	setClock(e.clk, at)
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "e1", Reported: reported, Summary: raw}); err != nil {
		e.t.Fatal(err)
	}
}

// at reports raw with an edge clock that agrees with the Hub's.
func (e *seqEnv) at(at time.Duration, raw []byte) {
	e.t.Helper()
	e.report(at, base.Add(at), raw)
}

// result runs a pass, lets every minute up to 10:09 close, and returns the
// minutes 10:00 to 10:09. Edge e1 is still running then: it polls (a
// status without a summary) at 10:11, so it is live, and its boots that
// were last heard of more than the Hub's LiveWindow before stopped.
func (e *seqEnv) result() *PlatformAnalytics {
	e.t.Helper()
	e.svc.CollectAnalytics()
	setClock(e.clk, 11*time.Minute)
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "e1", Reported: base.Add(11 * time.Minute)}); err != nil {
		e.t.Fatal(err)
	}
	e.svc.CollectAnalytics()
	res, err := e.svc.Analytics(context.Background(), AnalyticsQuery{Since: 12 * time.Minute, Until: 2 * time.Minute})
	if err != nil {
		e.t.Fatal(err)
	}
	if n := len(res.Series); n != 10 || !res.Series[0].Start.Equal(base) {
		e.t.Fatalf("%d minutes from %v, want 10:00 to 10:09", n, res.Series[0].Start)
	}
	return res
}

// partial returns the minutes (offsets from 10:00) that read partial.
func partial(res *PlatformAnalytics) []int {
	var out []int
	for _, p := range res.Series {
		if p.Partial {
			out = append(out, int(p.Start.Sub(base)/time.Minute))
		}
	}
	return out
}

func sameInts(a, b []int) bool {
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

// check fails unless res shows gaps gaps, missing missing summaries,
// unplaced unplaced gaps and exactly the partial minutes wantPartial
// (offsets from 10:00).
func check(t *testing.T, res *PlatformAnalytics, requests, gaps, missing, unplaced uint64, wantPartial ...int) {
	t.Helper()
	in := res.Ingestion
	got := []uint64{res.Totals.Requests, in.Gaps, counter(t, in, "missing_summaries"), counter(t, in, "unplaced_gaps")}
	want := []uint64{requests, gaps, missing, unplaced}
	if got[0] != want[0] || got[1] != want[1] || got[2] != want[2] || got[3] != want[3] {
		t.Errorf("requests, gaps, missing_summaries, unplaced_gaps = %v, want %v (ingestion %+v)", got, want, in)
	}
	if p := partial(res); !sameInts(p, wantPartial) {
		t.Errorf("partial minutes %v (from 10:00), want %v", p, wantPartial)
	}
}

// PD-1c (TestZZReviewFirstSummaryLostIsSilent, with numbering): the
// control plane starts at 10:00:00; an edge running since before loses
// its summary [10:00:15, 10:00:30) in transport (HTTPSource replaced it),
// and [10:00:30, 10:00:45), number 41, arrives. The summaries it lost
// ended after the control plane started: a gap back to 10:00, minute 10:00
// partial. It was counted nowhere: gaps 0, hub_evicted 0, 10:00 complete.
func TestAnalyticsFirstSummaryLostAfterStartIsAGap(t *testing.T) {
	e := newSeqEnv(t, nil)
	e.at(45*time.Second, nsum(t, "b1", 41, base.Add(30*time.Second), base.Add(45*time.Second), 5))
	// Two of its 15s intervals ended since the start, at 10:00:15 and 10:00:30.
	check(t, e.result(), 5, 1, 2, 0, 0)

	// The reviewer's scenario as such: the edge's first summary, ending
	// 10:00:30, is lost; its second arrives first.
	e = newSeqEnv(t, nil)
	e.at(45*time.Second, nsum(t, "b1", 2, base.Add(30*time.Second), base.Add(45*time.Second), 5))
	check(t, e.result(), 5, 1, 1, 0, 0)
}

// Summaries an edge numbered before the control plane started are not
// counted: the previous control plane had them (or no one could). The
// control plane's start is placed on the edge's clock with the edge's
// offset (Reported - Received): edges whose clocks run ahead or behind
// are judged as one whose clock agrees.
func TestAnalyticsFirstSummaryAfterARestart(t *testing.T) {
	for _, c := range []struct {
		name     string
		offset   time.Duration // the edge's clock minus the control plane's
		start    time.Duration // the summary's Start, on the control plane's clock, from 10:00
		at       time.Duration // when the Hub receives it
		gaps     uint64
		missing  uint64
		partials []int
	}{
		// [09:59:50, 10:00:05): the one before it ended before the start.
		{name: "in step", start: -10 * time.Second, at: 5 * time.Second, partials: nil},
		{name: "ahead", offset: 2 * time.Minute, start: -10 * time.Second, at: 5 * time.Second, partials: nil},
		{name: "behind", offset: -8 * time.Minute, start: -10 * time.Second, at: 5 * time.Second, partials: nil},
		// [10:00:20, 10:00:35): the one before it ended at 10:00:20, after the start.
		{name: "in step, lost", start: 20 * time.Second, at: 35 * time.Second, gaps: 1, missing: 2, partials: []int{0}},
		{name: "ahead, lost", offset: 2 * time.Minute, start: 20 * time.Second, at: 35 * time.Second, gaps: 1, missing: 2, partials: []int{2}},
		{name: "behind, lost", offset: -8 * time.Minute, start: 20 * time.Second, at: 35 * time.Second, gaps: 1, missing: 2, partials: nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newSeqEnv(t, nil)
			s, end := base.Add(c.start+c.offset), base.Add(c.start+15*time.Second+c.offset)
			e.report(c.at, end, nsum(t, "b1", 500, s, end, 3))
			res := e.result()
			// An edge clock more than a minute off files its data (and
			// its gap) under its own minutes: ahead 2 minutes, 10:02;
			// behind 8, 09:52, before the minutes queried.
			if c.offset == 0 {
				check(t, res, 3, c.gaps, c.missing, 0, c.partials...)
				return
			}
			in := res.Ingestion
			if in.Gaps != c.gaps || counter(t, in, "missing_summaries") != c.missing {
				t.Errorf("ingestion %+v; want gaps %d, missing_summaries %d", in, c.gaps, c.missing)
			}
			if p := partial(res); !sameInts(p, c.partials) {
				t.Errorf("partial minutes %v, want %v", p, c.partials)
			}
		})
	}
}

// Within a boot a Seq that skips is a gap of the numbers skipped, placed
// between the boot's last End and the Start that shows it, also when the
// lost summaries are too short for the times to show (a final report 0.4s
// after a periodic one, ReportInterval below a second); and a Seq that
// does not skip is no gap, whatever the times say (the edge's clock
// stepped forward).
func TestAnalyticsSeqSkipIsAGap(t *testing.T) {
	t.Run("skip", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "b1", 1, base, base.Add(15*time.Second), 1))
		e.at(2*time.Minute+15*time.Second, nsum(t, "b1", 9, base.Add(2*time.Minute), base.Add(2*time.Minute+15*time.Second), 1))
		check(t, e.result(), 2, 1, 7, 0, 0, 1, 2)
	})
	t.Run("too short for the times", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "b1", 1, base, base.Add(15*time.Second), 1))
		// Number 2, [10:00:15, 10:00:15.4), was lost.
		mid := base.Add(15*time.Second + 400*time.Millisecond)
		e.at(30*time.Second, nsum(t, "b1", 3, mid, base.Add(30*time.Second), 1))
		check(t, e.result(), 2, 1, 1, 0, 0)
	})
	t.Run("clock step without a skip", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "b1", 1, base, base.Add(15*time.Second), 1))
		// The edge's clock stepped 2 minutes forward: no summary is missing.
		e.at(30*time.Second, nsum(t, "b1", 2, base.Add(2*time.Minute+15*time.Second), base.Add(2*time.Minute+30*time.Second), 1))
		check(t, e.result(), 2, 0, 0, 0)
	})
	t.Run("sent again", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		s1 := nsum(t, "b1", 1, base, base.Add(15*time.Second), 1)
		e.at(15*time.Second, s1)
		e.at(16*time.Second, nsum(t, "b1", 2, base.Add(15*time.Second), base.Add(30*time.Second), 1))
		e.svc.CollectAnalytics()
		e.at(31*time.Second, s1) // an old status, late (a poll that left before the report)
		e.at(45*time.Second, nsum(t, "b1", 3, base.Add(30*time.Second), base.Add(45*time.Second), 1))
		check(t, e.result(), 3, 0, 0, 0)
	})
}

// When the edge's clock went back between the last summary of a boot and
// the one that shows a skip, the lost summaries have no place in time:
// counted as unplaced (and as a gap), and the minute the summary showing
// them counts in is partial. Before, nothing was counted (its Start was
// not after the last End).
func TestAnalyticsUnplacedGap(t *testing.T) {
	e := newSeqEnv(t, nil)
	e.at(5*time.Minute+15*time.Second, nsum(t, "b1", 1, base.Add(5*time.Minute), base.Add(5*time.Minute+15*time.Second), 1))
	// The clock went back 3 minutes; number 2 was lost.
	e.at(5*time.Minute+45*time.Second, nsum(t, "b1", 3, base.Add(2*time.Minute+30*time.Second), base.Add(2*time.Minute+45*time.Second), 1))
	check(t, e.result(), 2, 1, 1, 1, 2)
}

// A restart (a new boot) is no gap when the previous boot's final summary
// arrived and the new boot starts at number 1: the time between was the
// edge being down, not lost data. It was counted as a gap, its minutes
// partial.
func TestAnalyticsCleanRestartIsNoGap(t *testing.T) {
	e := newSeqEnv(t, nil)
	e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
	e.at(20*time.Second, final(t, "a", 2, base.Add(15*time.Second), base.Add(20*time.Second), 1))
	e.at(3*time.Minute+15*time.Second, nsum(t, "b", 1, base.Add(3*time.Minute), base.Add(3*time.Minute+15*time.Second), 1))
	check(t, e.result(), 3, 0, 0, 0)
}

// A final report that was not delivered shows as a gap once the edge
// restarts: the previous boot's last summary is not final, so what it
// served after its last End is lost, from there to the new boot's first
// Start, however short. Before, a restart within the gap tolerance (here
// 0.9s: the final interval was 0.4s) showed nothing.
func TestAnalyticsLostFinalReportIsAGapAtRestart(t *testing.T) {
	t.Run("quick restart", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
		e.at(30*time.Second, nsum(t, "a", 2, base.Add(15*time.Second), base.Add(30*time.Second), 1))
		// Final number 3, [10:00:30, 10:00:30.4), was not delivered.
		bStart := base.Add(30*time.Second + 900*time.Millisecond)
		e.at(46*time.Second, nsum(t, "b", 1, bStart, bStart.Add(15*time.Second), 1))
		check(t, e.result(), 3, 1, 0, 0, 0)
	})
	t.Run("long down", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
		e.at(3*time.Minute+15*time.Second, nsum(t, "b", 1, base.Add(3*time.Minute), base.Add(3*time.Minute+15*time.Second), 1))
		check(t, e.result(), 2, 1, 0, 0, 0, 1, 2, 3)
	})
	t.Run("new boot above 1", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, final(t, "a", 1, base, base.Add(15*time.Second), 1))
		// b's numbers 1 and 2 were lost: it began after a's last End.
		e.at(time.Minute+45*time.Second, nsum(t, "b", 3, base.Add(time.Minute+30*time.Second), base.Add(time.Minute+45*time.Second), 1))
		check(t, e.result(), 2, 1, 2, 0, 0, 1)
	})
}

// Two processes reporting under one edge ID (an upgrade overlap) are two
// boots whose numbers each run on: no gap (both stop cleanly here: one
// that stops without its final summary lost its last interval,
// TestAnalyticsBootThatStopsWithoutItsFinalSummary). An edge upgraded from
// a build that did not number its summaries is chained by its times
// across the upgrade.
func TestAnalyticsBootsInterleavedAndUpgraded(t *testing.T) {
	t.Run("interleaved", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		for i := range 4 {
			d := time.Duration(i) * 15 * time.Second
			mk := nsum
			if i == 3 {
				mk = final
			}
			e.at(d+15*time.Second, mk(t, "a", uint64(10+i), base.Add(d), base.Add(d+15*time.Second), 1))
			e.at(d+20*time.Second, mk(t, "b", uint64(1+i), base.Add(d+5*time.Second), base.Add(d+20*time.Second), 1))
			e.svc.CollectAnalytics()
		}
		check(t, e.result(), 8, 0, 0, 0)
	})
	t.Run("upgraded in step", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))))
		e.at(30*time.Second, nsum(t, "b", 1, base.Add(15*time.Second+500*time.Millisecond), base.Add(30*time.Second), 1))
		check(t, e.result(), 2, 0, 0, 0)
	})
	t.Run("upgraded after a while", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))))
		e.at(2*time.Minute+15*time.Second, nsum(t, "b", 2, base.Add(2*time.Minute), base.Add(2*time.Minute+15*time.Second), 1))
		check(t, e.result(), 2, 1, 1, 0, 0, 1, 2)
	})
}

// Edges that do not number their summaries (older builds) keep the
// chaining by time: a summary starting later than the last End is a gap,
// and a first summary lost after the control plane started stays
// undetectable for them (the reviewer's unnumbered scenario). The new
// counters stay 0.
func TestAnalyticsUnnumberedSummariesKeepTheTimeChain(t *testing.T) {
	t.Run("first lost", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(45*time.Second, encode(t, sum(base.Add(30*time.Second), base.Add(45*time.Second), zn("z1", map[string]uint64{"2xx": 5}))))
		check(t, e.result(), 5, 0, 0, 0)
	})
	t.Run("later start", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))))
		e.at(time.Minute+15*time.Second, encode(t, sum(base.Add(time.Minute), base.Add(time.Minute+15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))))
		check(t, e.result(), 2, 1, 0, 0, 0, 1)
	})
}

// Summaries the Hub dropped of a numbered edge are missing numbers too,
// counted once: as hub_evicted, as missing summaries and as one gap; for
// an edge analytics has not seen (the collector is disabled, so the Hub
// kept only the newest until the first pass) as for one it has (more than
// its backlog arrived between two passes).
func TestAnalyticsHubDropsOfANumberedEdge(t *testing.T) {
	t.Run("before the first pass", func(t *testing.T) {
		e := newSeqEnv(t, func(o *Options) { o.AnalyticsInterval = -1 })
		for i := range 4 { // numbers 1 to 4 over [10:00:00, 10:01:00); 1 to 3 dropped
			d := time.Duration(i) * 15 * time.Second
			e.at(d+15*time.Second, nsum(t, "b1", uint64(1+i), base.Add(d), base.Add(d+15*time.Second), 1))
		}
		res := e.result()
		if res.Ingestion.HubEvicted != 3 {
			t.Fatalf("ingestion %+v; want 3 evicted", res.Ingestion)
		}
		check(t, res, 1, 1, 3, 0, 0)
	})
	t.Run("backlog full", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "b1", 1, base, base.Add(15*time.Second), 1))
		e.svc.CollectAnalytics()
		for i := 1; i < 8; i++ { // numbers 2 to 8; the Hub keeps 4 to 8
			d := time.Duration(i) * 15 * time.Second
			e.at(d+15*time.Second, nsum(t, "b1", uint64(1+i), base.Add(d), base.Add(d+15*time.Second), 1))
		}
		res := e.result()
		if res.Ingestion.HubEvicted != 2 {
			t.Fatalf("ingestion %+v; want 2 evicted", res.Ingestion)
		}
		check(t, res, 6, 1, 2, 0, 0)
	})
}
