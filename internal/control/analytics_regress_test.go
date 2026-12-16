package control

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/store"
)

// Regression tests for review findings on the analytics collector and its
// queries.

// newHubService returns a service whose Hub and clock tests drive by hand
// (no loops run).
func newHubService(t *testing.T, clk *fakeClock, mod func(*Options)) (*Service, *configsync.Hub) {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	o := Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now}
	if mod != nil {
		mod(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return svc, hub
}

// setClock moves clk to base+d.
func setClock(clk *fakeClock, d time.Duration) { clk.Advance(base.Add(d).Sub(clk.Now())) }

// Two summaries reaching the Hub between two passes both count: the Hub
// queues every summary for analytics (Hub.SummariesSince), where it used
// to keep only the latest, so the first was lost (the minute was then
// reported partial, with a gap, and 40 of the 60 requests the edge served).
func TestAnalyticsSummariesBetweenPassesAllCount(t *testing.T) {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, nil)
	ctx := context.Background()
	report := func(at time.Duration, i int, requests uint64) {
		t.Helper()
		setClock(clk, at)
		s := sum(base.Add(time.Duration(i)*15*time.Second), base.Add(time.Duration(i+1)*15*time.Second), zn("z1", map[string]uint64{"2xx": requests}))
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: encode(t, s)}); err != nil {
			t.Fatal(err)
		}
	}
	pass := func(at time.Duration) {
		setClock(clk, at)
		svc.CollectAnalytics()
	}
	report(15*time.Second, 0, 10)
	pass(15*time.Second + 10*time.Millisecond)
	report(30*time.Second+20*time.Millisecond, 1, 20) // replaced at the Hub before the next pass
	report(45*time.Second, 2, 30)
	// A state report and a poll re-send the latest summary: still once.
	report(45*time.Second+5*time.Millisecond, 2, 30)
	pass(45*time.Second + 10*time.Millisecond)
	pass(time.Minute + 50*time.Second) // the minute has closed

	res, err := svc.Analytics(ctx, AnalyticsQuery{Since: 2 * time.Minute, Until: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Totals.Requests != 60 || res.Partial || res.Series[0].Partial || res.Ingestion.Gaps != 0 ||
		res.Ingestion.Summaries != 3 || res.Ingestion.Duplicates != 0 || res.Ingestion.HubEvicted != 0 {
		t.Fatalf("requests %d (edge served 60), partial %v, ingestion %+v", res.Totals.Requests, res.Partial, res.Ingestion)
	}
}

// Summaries the Hub could not keep for analytics (more than its per-edge
// backlog arrived between two passes) are counted and show as a gap: the
// minutes they covered are partial, not silently low.
func TestAnalyticsHubEvictionIsAGap(t *testing.T) {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, nil)
	ctx := context.Background()
	const n = 8            // summaries of 5s between two passes; the Hub keeps the newest 5
	svc.CollectAnalytics() // the first pass: the Hub starts queueing
	for i := range n {
		setClock(clk, time.Duration(i+1)*5*time.Second)
		s := sum(base.Add(time.Duration(i)*5*time.Second), base.Add(time.Duration(i+1)*5*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: encode(t, s)}); err != nil {
			t.Fatal(err)
		}
	}
	setClock(clk, time.Duration(n)*5*time.Second+time.Millisecond)
	svc.CollectAnalytics()
	setClock(clk, time.Minute+50*time.Second) // the minute has closed
	svc.CollectAnalytics()
	res, err := svc.Analytics(ctx, AnalyticsQuery{Since: 2 * time.Minute, Until: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	kept := uint64(n - 3)
	if res.Ingestion.Summaries != kept || res.Ingestion.HubEvicted != 3 || res.Totals.Requests != kept {
		t.Fatalf("requests %d, ingestion %+v; want %d summaries and 3 evicted", res.Totals.Requests, res.Ingestion, kept)
	}
	// Analytics never saw the edge before its first kept summary, so
	// there is no End to see a gap from: the Hub tells how many of the
	// edge's summaries it dropped before it (EdgeSummary.Dropped), so the
	// loss is a gap all the same and the minute is partial.
	if res.Ingestion.Gaps != 1 || !res.Partial || !res.Series[0].Partial {
		t.Fatalf("partial %v, ingestion %+v; want the evicted summaries as a gap", res.Partial, res.Ingestion)
	}
	// A later loss is a gap too, seen from the edge's last End.
	for i := n; i < n+7; i++ {
		setClock(clk, 2*time.Minute+time.Duration(i-n+1)*time.Second)
		s := sum(base.Add(time.Duration(i)*5*time.Second), base.Add(time.Duration(i+1)*5*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: encode(t, s)}); err != nil {
			t.Fatal(err)
		}
	}
	setClock(clk, 3*time.Minute)
	svc.CollectAnalytics()
	setClock(clk, 5*time.Minute)
	svc.CollectAnalytics()
	res, err = svc.Analytics(ctx, AnalyticsQuery{Since: 5 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Ingestion.HubEvicted != 5 || res.Ingestion.Gaps != 2 || !res.Partial {
		t.Fatalf("after a second overflow: partial %v, ingestion %+v; want 5 evicted, a second gap and partial minutes", res.Partial, res.Ingestion)
	}
}

// PD-1: summaries reaching the Hub before the collector's first pass all
// count. The Hub kept only each edge's newest summary until the first
// pass called Hub.SummariesSince, so an edge that reported before it
// (the first pass runs one AnalyticsInterval after Run, 5s by default)
// and again before it (its final report at a graceful stop, or a short
// report interval) lost every summary but the last, and nothing counted
// the loss: no gap (analytics had no End of the edge yet), no
// hub_evicted, the minutes complete. End-to-end tests that stop their
// edges and then run one pass (flushAnalytics) lost a whole interval of
// traffic whenever an edge's first periodic report (at a random phase of
// its 15s interval) fell between their first requests and the stop.
func TestAnalyticsSummariesBeforeTheFirstPassAllCount(t *testing.T) {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, nil) // the default interval: the loop would run
	ctx := context.Background()
	interval := func(i int, requests uint64) []byte {
		s := sum(base.Add(time.Duration(i)*15*time.Second), base.Add(time.Duration(i+1)*15*time.Second), zn("z1", map[string]uint64{"2xx": requests}))
		return encode(t, s)
	}
	report := func(at time.Duration, raw []byte) {
		t.Helper()
		setClock(clk, at)
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: raw}); err != nil {
			t.Fatal(err)
		}
	}
	const served = 14 + 13
	first, final := interval(0, 14), interval(1, 13)
	report(15*time.Second, first)                      // a periodic report
	report(15*time.Second+time.Millisecond, first)     // a state report re-sends it
	report(15*time.Second+300*time.Millisecond, final) // the final report at a graceful stop
	setClock(clk, 15*time.Second+400*time.Millisecond)
	svc.CollectAnalytics() // the first pass
	setClock(clk, time.Minute+50*time.Second)
	svc.CollectAnalytics() // the minute has closed

	res, err := svc.Analytics(ctx, AnalyticsQuery{Since: 2 * time.Minute, Until: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Totals.Requests != served || res.Partial || res.Ingestion.Summaries != 2 || res.Ingestion.Duplicates != 0 ||
		res.Ingestion.Gaps != 0 || res.Ingestion.HubEvicted != 0 {
		t.Fatalf("requests %d (the edge served %d), partial %v, ingestion %+v", res.Totals.Requests, served, res.Partial, res.Ingestion)
	}
}

// With the collector disabled (a negative AnalyticsInterval) nothing
// declares the Hub's reader, so a CollectAnalytics call gets only each
// edge's newest summary from before it: the ones it replaced are lost,
// but never silently: counted (hub_evicted) and shown as a gap reaching
// back as many intervals as were dropped (its minutes partial), though
// analytics never saw the edge before.
func TestAnalyticsDroppedBeforeAnyReaderIsAGap(t *testing.T) {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, func(o *Options) { o.AnalyticsInterval = -1 })
	ctx := context.Background()
	for i := range 6 { // [base+50s, base+80s): 30s of 5s intervals
		start := base.Add(50*time.Second + time.Duration(i)*5*time.Second)
		setClock(clk, start.Sub(base)+5*time.Second)
		s := sum(start, start.Add(5*time.Second), zn("z1", map[string]uint64{"2xx": 1}))
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: encode(t, s)}); err != nil {
			t.Fatal(err)
		}
	}
	svc.CollectAnalytics()
	setClock(clk, 3*time.Minute)
	svc.CollectAnalytics() // both minutes have closed
	res, err := svc.Analytics(ctx, AnalyticsQuery{Since: 3 * time.Minute, Until: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Totals.Requests != 1 || res.Ingestion.HubEvicted != 5 || res.Ingestion.Gaps != 1 {
		t.Fatalf("requests %d, ingestion %+v; want the newest summary, 5 evicted and a gap", res.Totals.Requests, res.Ingestion)
	}
	// The five dropped intervals [base+50s, base+75s) end in both minutes.
	if len(res.Series) != 2 || !res.Series[0].Partial || !res.Series[1].Partial {
		t.Fatalf("series %+v; want both minutes partial", res.Series)
	}
}

// Summaries the Hub dropped before a short one (the final report of a
// graceful stop) of an edge analytics never saw keep their minutes
// partial: the gap reaches back to EdgeSummary.DroppedSince, not only
// as many intervals as long as the short one. It reached back 8 × 0.2s,
// so the minute three dropped 15s intervals ended in read complete, with
// none of their 30 requests.
func TestAnalyticsDroppedBeforeAShortSummaryKeepTheirMinutes(t *testing.T) {
	clk := &fakeClock{t: base}
	svc, hub := newHubService(t, clk, func(o *Options) { o.AnalyticsInterval = -1 }) // no reader: the Hub keeps each edge's newest
	ctx := context.Background()
	report := func(start, end time.Time, requests uint64) {
		t.Helper()
		setClock(clk, end.Sub(base)) // a periodic report reads the clock as it ends the interval
		s := sum(start, end, zn("z1", map[string]uint64{"2xx": requests}))
		if err := hub.Report(ctx, configsync.Status{EdgeID: "e1", Reported: clk.Now(), Summary: encode(t, s)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 8 { // [10:00:00, 10:02:00): 8 intervals of 15s, 10 requests each
		report(base.Add(time.Duration(i)*15*time.Second), base.Add(time.Duration(i+1)*15*time.Second), 10)
	}
	report(base.Add(2*time.Minute), base.Add(2*time.Minute+200*time.Millisecond), 1) // the final report
	svc.CollectAnalytics()
	setClock(clk, 6*time.Minute)
	svc.CollectAnalytics() // the minutes have closed
	// 10:00 to 10:02.
	res, err := svc.Analytics(ctx, AnalyticsQuery{Since: 7 * time.Minute, Until: 4 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if res.Totals.Requests != 1 || res.Ingestion.HubEvicted != 8 || res.Ingestion.Gaps != 1 {
		t.Fatalf("requests %d, ingestion %+v; want the final summary, 8 evicted and a gap", res.Totals.Requests, res.Ingestion)
	}
	if len(res.Series) != 3 {
		t.Fatalf("series %+v; want 10:00 to 10:02", res.Series)
	}
	for _, p := range res.Series { // the dropped intervals end in 10:00 and 10:01, the final one in 10:02
		if !p.Partial {
			t.Fatalf("minute %s (requests %d) reads complete; dropped summaries end in it or the gap covers it (ingestion %+v)",
				p.Start.Format("15:04"), p.Requests, res.Ingestion)
		}
	}
}

// Summaries the Hub dropped before one analytics cannot chain (it does not
// decode, or it is a duplicate) of an edge analytics never saw are a gap
// all the same, their minutes partial from EdgeSummary.DroppedSince. The
// count the Hub passed along was ignored: no gap, the minutes complete.
func TestAnalyticsDroppedBeforeAnUnusableSummaryIsAGap(t *testing.T) {
	pass := func(a *analytics, now time.Time, sums ...configsync.EdgeSummary) {
		t.Helper()
		var b configsync.SummaryBatch
		for i := range sums {
			b.Summaries = append(b.Summaries, sums[i])
			b.Cursor = sums[i].Seq
			b.Evicted += sums[i].Dropped
		}
		a.passMu.Lock()
		defer a.passMu.Unlock()
		a.passLocked(bg, map[string]bool{"e1": true}, b, now, 0)
	}
	unknown := []byte(`{"schema":99}`) // from an edge of a later build
	check := func(t *testing.T, a *analytics, want []bool, schema uint64) {
		t.Helper()
		later := base.Add(10 * time.Minute)
		pass(a, later)
		// 10:00 to 10:03.
		res := mustPlatform(t, a, AnalyticsQuery{Since: 11 * time.Minute, Until: 7 * time.Minute}, later)
		if res.Ingestion.Gaps != 1 || res.Ingestion.SchemaRejected != schema {
			t.Fatalf("ingestion %+v; want a gap", res.Ingestion)
		}
		if len(res.Series) != len(want) {
			t.Fatalf("series %+v", res.Series)
		}
		for i, p := range res.Series {
			if p.Partial != want[i] {
				t.Fatalf("minute %s: partial %v, want %v (ingestion %+v)", p.Start.Format("15:04"), p.Partial, want[i], res.Ingestion)
			}
		}
	}
	t.Run("does not decode", func(t *testing.T) {
		a := newTestAnalytics(t, 15*time.Minute)
		// Three 15s intervals from 10:00:15 dropped, then one that does
		// not decode, read at 10:01:30.
		pass(a, base.Add(90*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: unknown, Seq: 4, Dropped: 3, DroppedSince: base.Add(15 * time.Second)})
		check(t, a, []bool{true, true, false, false}, 1) // 10:00 to 10:03
	})
	t.Run("duplicate", func(t *testing.T) {
		a := newTestAnalytics(t, 15*time.Minute)
		pass(a, base.Add(10*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: unknown, Seq: 1})
		// The same bytes again, after two dropped since 10:01:10.
		pass(a, base.Add(2*time.Minute+30*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: unknown, Seq: 4, Dropped: 2, DroppedSince: base.Add(70 * time.Second)})
		check(t, a, []bool{true, true, true, false}, 1) // 10:00 (the first, rejected), 10:01 to 10:02 (the gap)
	})
	t.Run("with an End", func(t *testing.T) {
		// With an End of the edge the next summary that continues the
		// chain shows the gap: counted once.
		a := newTestAnalytics(t, 15*time.Minute)
		good := func(from, to time.Duration) []byte {
			return encode(t, sum(base.Add(from), base.Add(to), zn("z1", map[string]uint64{"2xx": 1})))
		}
		pass(a, base.Add(15*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: good(0, 15*time.Second), Seq: 1})
		pass(a, base.Add(90*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: unknown, Seq: 4, Dropped: 2, DroppedSince: base.Add(15 * time.Second)})
		pass(a, base.Add(2*time.Minute+15*time.Second), configsync.EdgeSummary{EdgeID: "e1", Summary: good(2*time.Minute, 2*time.Minute+15*time.Second), Seq: 5})
		check(t, a, []bool{true, true, true, false}, 1)
	})
}

func TestAnalyticsGapMinutes(t *testing.T) {
	a := newTestAnalytics(t, 15*time.Minute)
	s := func(from, to time.Duration) []byte {
		return encode(t, sum(base.Add(from), base.Add(to), zn("z1", map[string]uint64{"2xx": 1})))
	}
	now := base.Add(5 * time.Minute)
	// A chain without holes (and a re-sent summary) is no gap.
	a.collect(bg, []configsync.EdgeState{edge("e1", now, s(-15*time.Second, 0))}, now)
	a.collect(bg, []configsync.EdgeState{edge("e1", now.Add(1), s(0, 15*time.Second))}, now)
	a.collect(bg, []configsync.EdgeState{edge("e1", now.Add(2), s(0, 15*time.Second))}, now)
	a.collect(bg, []configsync.EdgeState{edge("e1", now.Add(3), s(15*time.Second, 30*time.Second))}, now)
	// Lost: [30s, 2m10s). The minutes the lost summaries ended in are
	// partial: base, base+1m and base+2m; base-1m and base+3m are not.
	a.collect(bg, []configsync.EdgeState{edge("e1", now.Add(4), s(2*time.Minute+10*time.Second, 2*time.Minute+25*time.Second))}, now)
	later := base.Add(10 * time.Minute)
	a.collect(bg, nil, later)
	res := mustPlatform(t, a, AnalyticsQuery{Since: 12 * time.Minute, Until: 7 * time.Minute}, later)
	want := []bool{false, true, true, true, false} // base-1m .. base+3m
	if len(res.Series) != len(want) || !res.Series[0].Start.Equal(base.Add(-time.Minute)) {
		t.Fatalf("series = %+v", res.Series)
	}
	for i, p := range res.Series {
		if p.Partial != want[i] {
			t.Fatalf("minute %s: partial %v, want %v (ingestion %+v)", p.Start.Format("15:04"), p.Partial, want[i], res.Ingestion)
		}
	}
	if res.Ingestion.Gaps != 1 || res.Ingestion.Duplicates != 1 || res.Totals.Requests != 4 {
		t.Fatalf("ingestion %+v, requests %d", res.Ingestion, res.Totals.Requests)
	}
	// A gap reaching back beyond the window marks only the minutes in it.
	much := base.Add(40 * time.Minute)
	a.collect(bg, []configsync.EdgeState{edge("e1", much, s(39*time.Minute, 39*time.Minute+15*time.Second))}, much)
	res = mustPlatform(t, a, AnalyticsQuery{Since: 15 * time.Minute, Until: 2 * time.Minute}, much)
	a.mu.RLock()
	nb := len(a.buckets)
	a.mu.RUnlock()
	if res.Ingestion.Gaps != 2 || nb > int(a.window)+analyticsFutureMinutes+1 {
		t.Fatalf("long gap: ingestion %+v, %d buckets", res.Ingestion, nb)
	}
	for _, p := range res.Series {
		if !p.Partial {
			t.Fatalf("minute %s in the gap is not partial", p.Start.Format("15:04"))
		}
	}
}

func TestAnalyticsDefaultIntervalBelowEdgeReports(t *testing.T) {
	a, err := newAnalytics(Options{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	// Edges report every 15s by default (edge.DefaultReportInterval); the
	// Hub keeps only the latest summary, so a pass must run well within it.
	if a.interval > 15*time.Second/2 {
		t.Fatalf("default AnalyticsInterval %s: a pass can miss summaries reported every 15s", a.interval)
	}
	if _, err := newAnalytics(Options{AnalyticsInterval: 30 * time.Second}); err == nil {
		t.Fatal("an AnalyticsInterval above the edges' report interval was accepted")
	}
}

// Summaries dropped because the edge's clock is off make the minute partial,
// as every other drop does.
func TestAnalyticsClockSkewDropsArePartial(t *testing.T) {
	for _, c := range []struct {
		name       string
		start, end time.Duration
	}{
		{"future", 3 * time.Minute, 3*time.Minute + 15*time.Second},
		{"late", -2 * time.Hour, -2*time.Hour + 15*time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newTestAnalytics(t, 10*time.Minute)
			now := base.Add(50 * time.Second)
			good := sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 5}))
			skewed := sum(base.Add(c.start), base.Add(c.end), zn("z1", map[string]uint64{"2xx": 7}))
			a.collect(bg, []configsync.EdgeState{edge("good", now, encode(t, good)), edge("skewed", now, encode(t, skewed))}, now)
			later := now.Add(2 * time.Minute)
			a.collect(bg, nil, later)
			res := mustPlatform(t, a, AnalyticsQuery{Since: 3 * time.Minute, Until: time.Minute}, later)
			if res.Totals.Requests != 5 || res.Ingestion.Future+res.Ingestion.Late != 1 || !res.Partial || !res.Series[0].Partial {
				t.Fatalf("requests %d, partial %v, ingestion %+v", res.Totals.Requests, res.Partial, res.Ingestion)
			}
		})
	}
}

// A minute is complete only once summaries ending in it have had time to
// reach the Hub and a pass has run since.
func TestAnalyticsMinuteClosure(t *testing.T) {
	a, err := newAnalytics(Options{AnalyticsInterval: time.Second, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	q := AnalyticsQuery{Since: 2 * time.Minute, Until: time.Minute} // minute base
	at := func(d time.Duration) time.Time { return base.Add(d) }
	s1 := encode(t, sum(at(29*time.Second), at(44*time.Second), zn("z1", map[string]uint64{"2xx": 5})))
	a.collect(bg, []configsync.EdgeState{edge("e1", at(45*time.Second), s1)}, at(45*time.Second))
	a.collect(bg, nil, at(62*time.Second))
	if res := mustPlatform(t, a, q, at(62500*time.Millisecond)); !res.Partial || res.Totals.Requests != 5 {
		t.Fatalf("2.5s after the minute: partial %v, requests %d", res.Partial, res.Totals.Requests)
	}
	// The minute's last summary arrives 4.5s after it ended.
	s2 := encode(t, sum(at(44*time.Second), at(59*time.Second), zn("z1", map[string]uint64{"2xx": 7})))
	a.collect(bg, []configsync.EdgeState{edge("e1", at(63500*time.Millisecond), s2)}, at(63500*time.Millisecond))
	// Long after, but no pass has run since the grace ended: still open.
	if res := mustPlatform(t, a, AnalyticsQuery{Since: 4 * time.Minute, Until: 3 * time.Minute}, at(3*time.Minute)); !res.Partial {
		t.Fatal("a minute no pass covered after its grace is reported complete")
	}
	closes := time.Minute + analyticsDeliveryGrace
	a.collect(bg, nil, at(closes))
	if res := mustPlatform(t, a, q, at(closes)); res.Partial || res.Totals.Requests != 12 {
		t.Fatalf("closed minute: partial %v, requests %d", res.Partial, res.Totals.Requests)
	}
}

// ---- bounded decoding and passes ----------------------------------------------------------

func TestDecodeSummaryLimits(t *testing.T) {
	withZones := func(n int) []byte {
		zs := make([]wireZone, n)
		for i := range zs {
			zs[i] = wireZone{ID: fmt.Sprintf("z%d", i), Requests: 1}
		}
		return encode(t, sum(base, base.Add(15*time.Second), zs...))
	}
	withErrors := func(n int) []byte {
		s := sum(base, base.Add(15*time.Second))
		s.Errors = map[string]uint64{}
		for i := 0; i < n; i++ {
			s.Errors[fmt.Sprintf("e%d", i)] = 1
		}
		return encode(t, s)
	}
	withRcodes := func(n int) []byte {
		s := sum(base, base.Add(15*time.Second))
		s.DNS.RCodes = map[string]uint64{}
		for i := 0; i < n; i++ {
			s.DNS.RCodes[fmt.Sprintf("R%d", i)] = 1
		}
		return encode(t, s)
	}
	// An edge lists at most 100 zones plus "__other__", 32 error codes plus
	// "__other__" and one entry per rcode name.
	hostile := []byte(`{"schema":1,"start":"2026-12-07T10:00:00Z","end":"2026-12-07T10:00:15Z","zones":[` +
		strings.TrimSuffix(strings.Repeat("{},", 20000), ",") + `]}`)
	cases := []struct {
		name string
		raw  []byte
		want decodeFailure
	}{
		{"101 zones", withZones(maxWireZones), decodeOK},
		{"102 zones", withZones(maxWireZones + 1), decodeMalformed},
		{"20000 empty zones", hostile, decodeMalformed},
		{"33 errors", withErrors(maxWireErrors), decodeOK},
		{"34 errors", withErrors(maxWireErrors + 1), decodeMalformed},
		{"13 rcodes", withRcodes(nRcodes), decodeOK},
		{"14 rcodes", withRcodes(nRcodes + 1), decodeMalformed},
	}
	for _, c := range cases {
		if len(c.raw) > maxSummaryBytes {
			t.Fatalf("%s: test summary of %d bytes", c.name, len(c.raw))
		}
		if _, fail := decodeSummary(c.raw); fail != c.want {
			t.Errorf("%s: decode = %d, want %d", c.name, fail, c.want)
		}
	}
}

// A pass folds each summary before decoding the next, so it holds one
// decoded summary at a time, not one per edge.
func TestAnalyticsPassFoldsEachSummary(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	var states []configsync.EdgeState
	for i := 0; i < 20; i++ {
		states = append(states, edge(fmt.Sprintf("e%02d", i), now, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1})))))
	}
	var seen []uint64 // summaries folded when each decode starts
	a.decode = func(raw []byte) (*summaryData, decodeFailure) {
		a.mu.RLock()
		seen = append(seen, a.stats.Summaries)
		a.mu.RUnlock()
		return safeDecode(raw)
	}
	a.collect(bg, states, now)
	if len(seen) != len(states) {
		t.Fatalf("%d decodes for %d summaries", len(seen), len(states))
	}
	for i, n := range seen {
		if n != uint64(i) {
			t.Fatalf("decode %d started with %d summaries folded: the pass holds decoded summaries (%v)", i, n, seen)
		}
	}
}

// One edge cannot fill a bucket's zone table: a summary listing more zones
// than an edge lists is rejected, and one edge adds at most maxEdgeZones
// zones to a bucket, so other edges' zones are still listed.
func TestAnalyticsOneEdgeCannotFillZoneTable(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	future := base.Add(2*time.Minute + 30*time.Second) // a minute no other edge reported yet
	report := func(i int, zones int) {
		zs := make([]wireZone, zones)
		for j := range zs {
			zs[j] = wireZone{ID: fmt.Sprintf("evil-%d-%d", i, j), Requests: 1}
		}
		s := sum(future.Add(time.Duration(i-1)*time.Second), future.Add(time.Duration(i)*time.Second), zs...)
		a.collect(bg, []configsync.EdgeState{edge("evil", now.Add(time.Duration(i)), encode(t, s))}, now)
	}
	for i := 0; i < 3; i++ { // oversize: rejected
		report(i, 300)
	}
	if st := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now).Ingestion; st.Malformed != 3 || st.ZonesFolded != 0 {
		t.Fatalf("oversize summaries: %+v", st)
	}
	a.maxZones = 700 // more than one edge may add, fewer than 7 summaries of 101
	for i := 3; i < 10; i++ {
		report(i, maxWireZones)
	}
	good := sum(future.Add(-10*time.Second), future.Add(10*time.Second), zn("z1", map[string]uint64{"2xx": 100}))
	a.collect(bg, []configsync.EdgeState{edge("good", now.Add(time.Second), encode(t, good))}, now)
	at := future.Add(20 * time.Second)
	if z := mustZone(t, a, "z1", AnalyticsQuery{Since: time.Minute}, at); z.Totals.Requests != 100 {
		t.Fatalf("z1 = %d requests (folded %d)", z.Totals.Requests, z.ZonesFolded)
	}
	a.mu.RLock()
	b := a.buckets[minuteOf(future)]
	evil := int(b.added[a.edges["evil"].idx])
	a.mu.RUnlock()
	if evil != maxBucketEdgeZones {
		t.Fatalf("one edge added %d zones to a bucket, limit %d", evil, maxBucketEdgeZones)
	}
	if res := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, at); res.Totals.Requests != 7*maxWireZones+100 || res.ZonesFolded != 7*maxWireZones-maxBucketEdgeZones {
		t.Fatalf("totals %d, folded %d", res.Totals.Requests, res.ZonesFolded)
	}
}

// A platform query over a window full of distinct zone IDs keeps at most
// queryZones zones: bounded memory, the heavy zones still on top.
func TestAnalyticsPlatformQueryBounded(t *testing.T) {
	a := newTestAnalytics(t, 0)
	a.queryZones = 100
	now := base.Add(50 * time.Second)
	a.locked(func() {
		for m := int64(0); m < 60; m++ {
			b := a.bucketLocked(minuteOf(base) - m)
			heavy := zoneCounts{id: "heavy", name: "heavy.test"}
			heavy.requests, heavy.bytes = 100, 1000
			a.mergeZoneLocked(b, 0, &heavy)
			for i := 0; i < 2000; i++ {
				zc := zoneCounts{id: fmt.Sprintf("churn-%d-%d", m, i)}
				zc.requests = 1
				a.mergeZoneLocked(b, uint16(i%50), &zc)
			}
		}
	})
	q := AnalyticsQuery{Since: time.Hour, Step: 15 * time.Minute}
	mustPlatform(t, a, q, now) // warm up
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	res := mustPlatform(t, a, q, now)
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 4<<20 {
		t.Fatalf("a query over 120,000 distinct zones allocated %d bytes", n)
	}
	top := res.TopZones[0]
	// Space-saving may overstate a count by at most total/queryZones.
	if top.ZoneID != "heavy" || top.Name != "heavy.test" || top.Requests < 6000 || top.Requests > 6000+126000/100 || !res.TopZonesApproximate {
		t.Fatalf("top zone %+v, approximate %v", top, res.TopZonesApproximate)
	}
	if len(res.TopZones) != analyticsTopK {
		t.Fatalf("%d top zones", len(res.TopZones))
	}
}

func TestTopAccExact(t *testing.T) {
	// Below its limit the accumulator sums exactly; at the limit it stays
	// exact for the keys it holds until one is replaced.
	acc := newTopAcc(3)
	acc.add("a", "", 1, 10)
	acc.add("b", "B", 5, 50)
	acc.add("a", "A", 2, 20)
	acc.add("c", "", 4, 40)
	acc.add("a", "", 4, 40)
	if acc.approx {
		t.Fatal("approximate without a replacement")
	}
	if zs := acc.zones(2); len(zs) != 2 || zs[0] != (ZoneTraffic{ZoneID: "a", Name: "A", Requests: 7, Bytes: 70}) || zs[1].ZoneID != "b" {
		t.Fatalf("zones = %+v", zs)
	}
	acc.add("d", "", 1, 1) // replaces c (4): counts 5
	if items := acc.items(10); !acc.approx || len(items) != 3 || items[2] != (TopItem{Key: "d", Count: 5}) {
		t.Fatalf("items = %+v, approx %v", items, acc.approx)
	}
	if items := newTopAcc(5).items(20); items == nil || len(items) != 0 {
		t.Fatalf("empty items = %#v", items)
	}
}

// ---- cancellation ---------------------------------------------------------------------------

// A pass stops between two summaries when its context ends; the edges it
// did not reach are taken by the next pass.
func TestAnalyticsPassStopsWhenCancelled(t *testing.T) {
	a := newTestAnalytics(t, 0)
	now := base.Add(50 * time.Second)
	var states []configsync.EdgeState
	for i := 0; i < 20; i++ {
		states = append(states, edge(fmt.Sprintf("e%02d", i), now, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1})))))
	}
	ctx, cancel := context.WithCancel(bg)
	calls := 0
	a.decode = func(raw []byte) (*summaryData, decodeFailure) {
		calls++
		cancel()
		return safeDecode(raw)
	}
	a.collect(ctx, states, now)
	st := mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now).Ingestion
	if calls != 1 || st.Summaries != 1 || st.Passes != 0 || !st.LastPass.IsZero() {
		t.Fatalf("cancelled pass: %d decodes, ingestion %+v", calls, st)
	}
	a.decode = safeDecode
	a.collect(bg, states, now)
	if st = mustPlatform(t, a, AnalyticsQuery{Since: time.Minute}, now).Ingestion; st.Summaries != 20 || st.Passes != 1 {
		t.Fatalf("next pass: ingestion %+v", st)
	}
}

// Run's collector loop hands its context to the pass, so shutdown does not
// wait for a whole pass.
func TestRunAnalyticsStopsMidPass(t *testing.T) {
	clk := &fakeClock{t: base.Add(50 * time.Second)}
	svc, hub := newHubService(t, clk, func(o *Options) { o.AnalyticsInterval = time.Millisecond })
	raw := encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1})))
	for i := 0; i < 20; i++ {
		if err := hub.Report(bg, configsync.Status{EdgeID: fmt.Sprintf("e%02d", i), Reported: clk.Now(), Summary: raw}); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(bg)
	defer cancel()
	var calls atomic.Int32
	svc.analytics.decode = func(raw []byte) (*summaryData, decodeFailure) {
		calls.Add(1)
		cancel() // shutdown begins during the pass
		return safeDecode(raw)
	}
	done := make(chan struct{})
	go func() {
		svc.runAnalytics(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runAnalytics did not return")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the pass decoded %d summaries after shutdown began", n)
	}
}
