package control

import (
	"context"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// How a numbered boot's end is judged: a boot that stops reporting without
// its final summary lost its last interval, also when no newer boot of the
// edge ever reports (the edge is gone) or when the newer one began before
// the old one's last End (the edge's clock went back across the restart);
// the first sight of an edge is judged with a carrier that was not held
// back; and an edge analytics forgot keeps its numbers.

// query returns the minutes from since to until before now.
func (e *seqEnv) query(since, until time.Duration) *PlatformAnalytics {
	e.t.Helper()
	res, err := e.svc.Analytics(context.Background(), AnalyticsQuery{Since: since, Until: until})
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// An edge that stops for good (scale-down, decommission) and whose final
// report was not delivered lost its last interval: once the Hub no longer
// counts it as live, that is a gap, its minute partial. It was counted
// nowhere (only the edge's own Warn showed it). A clean stop is no gap; a
// boot that comes back (a partition longer than the live window) adds the
// numbers it skipped to that gap, and a restart after it continues it.
func TestAnalyticsBootThatStopsWithoutItsFinalSummary(t *testing.T) {
	twoThenGone := func(t *testing.T, last func(*testing.T, string, uint64, time.Time, time.Time, uint64) []byte) *seqEnv {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
		e.at(30*time.Second, last(t, "a", 2, base.Add(15*time.Second), base.Add(30*time.Second), 1))
		e.svc.CollectAnalytics()
		setClock(e.clk, 5*time.Minute) // e1 has not been heard from for 4.5 minutes: not live
		e.svc.CollectAnalytics()
		return e
	}
	t.Run("gone", func(t *testing.T) {
		// Number 3, a's final [10:00:30, 10:00:31), was not delivered.
		e := twoThenGone(t, nsum)
		if in := e.query(6*time.Minute, 0).Ingestion; in.Gaps != 1 {
			t.Errorf("gaps %d once the edge is no longer live, want 1", in.Gaps)
		}
		check(t, e.result(), 2, 1, 0, 0, 0)
	})
	t.Run("gone cleanly", func(t *testing.T) {
		e := twoThenGone(t, final)
		check(t, e.result(), 2, 0, 0, 0)
	})
	t.Run("back from a partition", func(t *testing.T) {
		e := twoThenGone(t, nsum)
		// Numbers 3 to 22 were lost while it was cut off.
		e.at(6*time.Minute, nsum(t, "a", 23, base.Add(5*time.Minute+45*time.Second), base.Add(6*time.Minute), 1))
		check(t, e.result(), 3, 1, 20, 0, 0, 1, 2, 3, 4, 5)
	})
	t.Run("restarted later", func(t *testing.T) {
		e := twoThenGone(t, nsum)
		e.at(6*time.Minute, nsum(t, "b", 1, base.Add(5*time.Minute+45*time.Second), base.Add(6*time.Minute), 1))
		// As if no pass had run while it was down (TestAnalyticsLostFinalReportIsAGapAtRestart).
		check(t, e.result(), 3, 1, 0, 0, 0, 1, 2, 3, 4, 5)
	})
	t.Run("unnumbered", func(t *testing.T) {
		// Older edges do not say which summary is their last: nothing to judge.
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, encode(t, sum(base, base.Add(15*time.Second), zn("z1", map[string]uint64{"2xx": 1}))))
		e.svc.CollectAnalytics()
		setClock(e.clk, 5*time.Minute)
		e.svc.CollectAnalytics()
		check(t, e.result(), 1, 0, 0, 0)
	})
}

// A restart whose final report was lost, across which the edge's clock
// went back (the new boot's first Start lies before the old boot's last
// End: a reboot before NTP corrected the clock): the old boot's last
// interval is a gap once the old boot has stopped reporting for the Hub's
// LiveWindow (until then it may be a second process under the edge ID),
// on the old boot's clock, where its data are filed. It was silent: the
// overlap rule skipped it for good. An older boot that stops reporting
// while a newer one does is judged the same way.
func TestAnalyticsOlderBootThatStopsReporting(t *testing.T) {
	t.Run("clock back across a restart", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
		e.at(30*time.Second, nsum(t, "a", 2, base.Add(15*time.Second), base.Add(30*time.Second), 1))
		// a's final number 3 was not delivered; the edge restarted at
		// 10:00:33, its clock reading 10:00:28.
		bStart := base.Add(28 * time.Second)
		e.report(48*time.Second, bStart.Add(15*time.Second), nsum(t, "b", 1, bStart, bStart.Add(15*time.Second), 1))
		e.svc.CollectAnalytics()
		setClock(e.clk, time.Minute)
		e.svc.CollectAnalytics()
		if in := e.query(2*time.Minute, 0).Ingestion; in.Gaps != 0 {
			t.Errorf("gaps %d 30s after a's last summary, want 0 (a may still run)", in.Gaps)
		}
		check(t, e.result(), 3, 1, 0, 0, 0)
	})
	t.Run("one of two processes stops", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		for i := range 2 {
			d := time.Duration(i) * 15 * time.Second
			e.at(d+15*time.Second, nsum(t, "a", uint64(10+i), base.Add(d), base.Add(d+15*time.Second), 1))
			e.at(d+20*time.Second, nsum(t, "b", uint64(1+i), base.Add(d+5*time.Second), base.Add(d+20*time.Second), 1))
			e.svc.CollectAnalytics()
		}
		// a stopped after 10:00:30 without its final summary; b reports on.
		for i := 2; i < 12; i++ {
			d := time.Duration(i) * 15 * time.Second
			e.at(d+20*time.Second, nsum(t, "b", uint64(1+i), base.Add(d+5*time.Second), base.Add(d+20*time.Second), 1))
			e.svc.CollectAnalytics()
		}
		check(t, e.result(), 14, 1, 0, 0, 0)
	})
}

// The first summary analytics sees of an edge may come in a status that
// waited for a poll (its report-only request failed): Reported - Received
// then underestimates the edge's clock offset by that wait, and summaries
// that ended before the control plane started were counted missing, a
// minute before the start partial. The judgement waits for the edge's next
// summary, delivered at once, and takes the better estimate.
func TestAnalyticsFirstSightWaitsForAPromptCarrier(t *testing.T) {
	t.Run("nothing missing", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		// Number 50, [09:59:58, 10:00:13), reached the Hub with a poll at
		// 10:00:25; number 49 ended at 09:59:58, before the start.
		e.report(25*time.Second, base.Add(13*time.Second), nsum(t, "b1", 50, base.Add(-2*time.Second), base.Add(13*time.Second), 1))
		e.svc.CollectAnalytics()
		e.at(28*time.Second, nsum(t, "b1", 51, base.Add(13*time.Second), base.Add(28*time.Second), 1))
		e.svc.CollectAnalytics()
		setClock(e.clk, 11*time.Minute)
		if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "e1", Reported: base.Add(11 * time.Minute)}); err != nil {
			t.Fatal(err)
		}
		e.svc.CollectAnalytics()
		res := e.query(13*time.Minute, 2*time.Minute) // 09:58 to 10:09
		if in := res.Ingestion; in.Gaps != 0 || in.MissingSummaries != 0 {
			t.Errorf("gaps %d, missing_summaries %d; want none: number 49 ended before the control plane started", in.Gaps, in.MissingSummaries)
		}
		for _, p := range res.Series {
			if p.Partial {
				t.Errorf("minute %s partial", p.Start.Format("15:04"))
			}
		}
	})
	t.Run("lost after the start", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		// Number 50, [10:00:13, 10:00:28), reached the Hub with a poll at
		// 10:00:40; number 49, which ended at 10:00:13, was lost.
		e.report(40*time.Second, base.Add(28*time.Second), nsum(t, "b1", 50, base.Add(13*time.Second), base.Add(28*time.Second), 1))
		e.svc.CollectAnalytics()
		e.at(43*time.Second, nsum(t, "b1", 51, base.Add(28*time.Second), base.Add(43*time.Second), 1))
		e.svc.CollectAnalytics()
		if in := e.query(2*time.Minute, 0).Ingestion; in.Gaps != 1 {
			t.Errorf("gaps %d once the next summary arrived, want 1", in.Gaps)
		}
		// One summary (49) ended after the start, not two from 09:59:48.
		check(t, e.result(), 2, 1, 1, 0, 0)
	})
}

// An edge that analytics forgot (not live and no data left in the window:
// a partition longer than the window) and that reports again under the
// same boot continues its numbers: the summaries it delivered before are
// not counted missing again. They were (judged as a first sight, every
// number since the control plane started).
func TestAnalyticsForgottenEdgeKeepsItsNumbers(t *testing.T) {
	t.Run("same boot", func(t *testing.T) {
		e := newSeqEnv(t, func(o *Options) { o.AnalyticsWindow = 10 * time.Minute })
		for i := range 8 {
			d := time.Duration(i) * 15 * time.Second
			e.at(d+15*time.Second, nsum(t, "b1", uint64(1+i), base.Add(d), base.Add(d+15*time.Second), 1))
			e.svc.CollectAnalytics()
		}
		setClock(e.clk, 75*time.Minute)
		e.svc.CollectAnalytics()
		if _, ok := e.svc.analytics.edges["e1"]; ok {
			t.Fatal("edge e1 not forgotten")
		}
		s := base.Add(74*time.Minute + 45*time.Second)
		e.at(75*time.Minute, nsum(t, "b1", 300, s, s.Add(15*time.Second), 1))
		e.svc.CollectAnalytics()
		in := e.query(9*time.Minute, 0).Ingestion
		if in.Gaps != 1 || in.MissingSummaries != 291 {
			t.Errorf("gaps %d, missing_summaries %d; want 1 and 291 (numbers 9 to 299; 1 to 8 were folded)", in.Gaps, in.MissingSummaries)
		}
	})
	t.Run("clean restart", func(t *testing.T) {
		e := newSeqEnv(t, func(o *Options) { o.AnalyticsWindow = 10 * time.Minute })
		e.at(15*time.Second, nsum(t, "a", 1, base, base.Add(15*time.Second), 1))
		e.at(20*time.Second, final(t, "a", 2, base.Add(15*time.Second), base.Add(20*time.Second), 1))
		e.svc.CollectAnalytics()
		setClock(e.clk, 75*time.Minute)
		e.svc.CollectAnalytics()
		s := base.Add(74*time.Minute + 45*time.Second)
		e.at(75*time.Minute, nsum(t, "b", 1, s, s.Add(15*time.Second), 1))
		e.svc.CollectAnalytics()
		if in := e.query(9*time.Minute, 0).Ingestion; in.Gaps != 0 || in.MissingSummaries != 0 {
			t.Errorf("gaps %d, missing_summaries %d; want none", in.Gaps, in.MissingSummaries)
		}
	})
}
