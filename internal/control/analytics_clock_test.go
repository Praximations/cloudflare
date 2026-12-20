package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/store"
)

// An edge's clock offset from its send times. Edges stamp every poll and
// report-only request with their clock as they send it
// (configsync.EdgeSummary.Sent): Sent - Received is the offset less that
// one request's transit, where Reported - Received is the offset less
// however long the status waited to be sent. With one carrier, the latter
// cannot tell an edge clock 18s behind from a status 18s late
// (PD-analytics-carrier-send-time): analytics invented a gap and a partial
// minute before its start. The tests reach the Hub through its HTTP
// handler, as edges do; they compile, and fail, against a build without
// send times (the stamp is then an unknown JSON field).

// carry has edge e1's status, built at reported on its clock with summary
// raw, reach the Hub at base+at in a request to path (configsync.PollPath
// or ReportPath) stamped sent on the edge's clock (zero: not stamped, as
// by older edges).
func (e *seqEnv) carry(path string, at time.Duration, reported, sent time.Time, raw []byte) {
	e.t.Helper()
	setClock(e.clk, at)
	body := map[string]any{"edge_id": "e1", "status": configsync.Status{EdgeID: "e1", Reported: reported, Summary: raw}}
	if !sent.IsZero() {
		body["sent"] = sent
	}
	e.post(path, body)
}

// carryRaw is carry with a send time written as raw JSON.
func (e *seqEnv) carryRaw(path string, at time.Duration, reported time.Time, sent string, raw []byte) {
	e.t.Helper()
	setClock(e.clk, at)
	e.post(path, map[string]any{"edge_id": "e1", "status": configsync.Status{EdgeID: "e1", Reported: reported, Summary: raw},
		"sent": json.RawMessage(sent)})
}

func (e *seqEnv) post(path string, body any) {
	e.t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		e.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	e.hub.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
	if rec.Code != http.StatusNoContent && rec.Code != http.StatusOK {
		e.t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
	}
}

// closeAt runs a pass, moves the clock to base+at, keeps edge e1 live
// with a poll (a status without a summary) unless gone, runs a pass and
// returns the minutes 09:59 to 10:01.
func (e *seqEnv) closeAt(at time.Duration, gone bool) *PlatformAnalytics {
	e.t.Helper()
	e.svc.CollectAnalytics()
	setClock(e.clk, at)
	if !gone {
		e.post(configsync.PollPath, map[string]any{"edge_id": "e1", "status": configsync.Status{EdgeID: "e1", Reported: base.Add(at)},
			"sent": base.Add(at)})
	}
	e.svc.CollectAnalytics()
	return e.query(at+2*time.Minute, at-time.Minute) // 09:59 to 10:01 at 10:11
}

// TestAnalyticsSendTimeTellsAWaitFromAClockOffset: summary 50 of boot b1,
// [09:59:55, 10:00:10) on the edge's clock, built at 10:00:10 on it,
// reaches a control plane that started at 10:00:00 at 10:00:28, the first
// summary it sees of the edge. Either the status waited 18s (its
// report-only request failed while the control plane's listener came up;
// a poll carried it) and number 49 ended before the start: nothing is
// missing; or the edge's clock is 18s behind and its request was prompt:
// number 49 ended at 10:00:13 on the Hub's clock, after the start, and
// was lost. Reported - Received is -18s either way; the send time tells.
func TestAnalyticsSendTimeTellsAWaitFromAClockOffset(t *testing.T) {
	s50 := func(t *testing.T) []byte {
		return nsum(t, "b1", 50, base.Add(-5*time.Second), base.Add(10*time.Second), 3)
	}
	built := base.Add(10 * time.Second)
	t.Run("status waited 18s", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.carry(configsync.PollPath, 28*time.Second, built, base.Add(28*time.Second), s50(t))
		res := e.closeAt(11*time.Minute, false)
		in := res.Ingestion
		if in.Gaps != 0 || in.MissingSummaries != 0 || len(partial(res)) != 0 || res.Totals.Requests != 3 {
			t.Errorf("gaps %d, missing_summaries %d, partial minutes %v, requests %d; want no gap and no partial minute: number 49 ended before the control plane started",
				in.Gaps, in.MissingSummaries, partial(res), res.Totals.Requests)
		}
	})
	t.Run("clock 18s behind", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.carry(configsync.ReportPath, 28*time.Second, built, built, s50(t))
		res := e.closeAt(11*time.Minute, false)
		in := res.Ingestion
		// The gap reaches from the control-plane start (09:59:42 on the
		// edge's clock) to number 50's Start (09:59:55 on it): placed
		// with the offset the send time shows, 10:00:00 to 10:00:13 on
		// the Hub's clock, minute 10:00, where number 50 counts too.
		if in.Gaps != 1 || in.MissingSummaries != 1 || !sameInts(partial(res), []int{0}) || res.Series[1].Requests != 3 {
			t.Errorf("gaps %d, missing_summaries %d, partial minutes %v, minute 10:00 %d requests; want 1, 1, [0] and 3: number 49 ended after the start, number 50 at 10:00:28",
				in.Gaps, in.MissingSummaries, partial(res), res.Series[1].Requests)
		}
	})
	// The W7 reproduction (TestZZReviewDelayedFirstDeliveryInventsAGap):
	// the status waited, and the edge was never heard from again.
	t.Run("status waited, then the edge stopped", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.carry(configsync.PollPath, 28*time.Second, built, base.Add(28*time.Second), s50(t))
		res := e.closeAt(11*time.Minute, true)
		in := res.Ingestion
		// One gap is right: the boot stopped without its final summary
		// (its minute, 10:00, is partial). Nothing before the start is.
		if in.Gaps != 1 || in.MissingSummaries != 0 || !sameInts(partial(res), []int{0}) {
			t.Errorf("gaps %d, missing_summaries %d, partial minutes %v; want 1 (the lost final interval), 0 and [0]",
				in.Gaps, in.MissingSummaries, partial(res))
		}
	})
	// An edge that does not stamp its requests keeps the behaviour of
	// before: Reported - Received alone, which takes the wait for an offset
	// (the limitation the send time removes).
	t.Run("not stamped", func(t *testing.T) {
		e := newSeqEnv(t, nil)
		e.carry(configsync.PollPath, 28*time.Second, built, time.Time{}, s50(t))
		res := e.closeAt(11*time.Minute, false)
		if in := res.Ingestion; in.Gaps != 1 || in.MissingSummaries != 1 || counter(t, in, "send_times_ignored") != 0 {
			t.Errorf("ingestion %+v; want the estimate from Reported: 1 gap, 1 missing, no send time ignored", in)
		}
	})
}

// A stamped first carrier can still be short of the edge's clock offset by
// its request's transit: a new connection's set-up, seconds when every
// edge reconnects to a restarted control plane. The judgement still waits
// for the boot's next summary and takes the best estimate, so a summary
// that ended just before the start is not counted missing.
func TestAnalyticsSendTimeOfASlowFirstRequest(t *testing.T) {
	e := newSeqEnv(t, nil)
	// Number 50, [09:59:58.5, 10:00:13.5): its report-only request, sent
	// at 10:00:13.5, took 3s; number 49 ended 1.5s before the start.
	start := base.Add(-1500 * time.Millisecond)
	sent := start.Add(15 * time.Second)
	e.carry(configsync.ReportPath, sent.Add(3*time.Second).Sub(base), sent, sent, nsum(t, "b1", 50, start, sent, 1))
	e.svc.CollectAnalytics()
	if in := e.query(2*time.Minute, 0).Ingestion; in.Gaps != 0 {
		t.Fatalf("gaps %d on the first carrier alone, want 0 until the next one", in.Gaps)
	}
	// Number 51 arrives at once over the warm connection.
	end := sent.Add(15 * time.Second)
	e.carry(configsync.ReportPath, end.Sub(base), end, end, nsum(t, "b1", 51, sent, end, 1))
	res := e.closeAt(11*time.Minute, false)
	if in := res.Ingestion; in.Gaps != 0 || in.MissingSummaries != 0 || len(partial(res)) != 0 {
		t.Errorf("gaps %d, missing_summaries %d, partial minutes %v; want none", in.Gaps, in.MissingSummaries, partial(res))
	}
}

// Send times are what the edge claims. One more than a day from the Hub's
// receive time is absurd: ignored (the offset is estimated from Reported,
// and the summary placed on the edge's clock, as for an edge that does not
// stamp its requests) and counted (send_times_ignored). A day or less is a
// clock that far off, used. A stamp costs at most the edge's own summary
// (one that, by its send time, ended a day before it was sent is Late,
// counted): another edge's traffic and judgement are its own.
func TestAnalyticsAbsurdSendTimes(t *testing.T) {
	// The edge's clock is 18s behind and its request prompt: number 49
	// ended after the start (TestAnalyticsSendTimeTellsAWaitFromAClockOffset).
	built := base.Add(10 * time.Second)
	recv := base.Add(28 * time.Second)
	stamp := func(d time.Duration) string { return `"` + recv.Add(d).Format(time.RFC3339Nano) + `"` }
	for _, c := range []struct {
		name          string
		sent          string
		ignored       bool
		gaps, missing uint64
		late          bool // e1's summary is Late: only e2's counts
	}{
		// Ignored: number 49 is judged from Reported (-18s), as without a
		// stamp: it ended after the start.
		{"far future", stamp(48 * time.Hour), true, 1, 1, false},
		{"far past", stamp(-25 * time.Hour), true, 1, 1, false},
		{"year 0", `"0000-01-01T00:00:00Z"`, true, 1, 1, false},
		{"year 9999", `"9999-12-31T23:59:59Z"`, true, 1, 1, false},
		{"a day and a second ahead", stamp(24*time.Hour + time.Second), true, 1, 1, false},
		// Used: a clock a day ahead put every earlier number before the
		// start; and number 50, which ended at 10:00:10 on that clock,
		// ended a day before its request was sent: placed a day back, it
		// is Late. A stamp a day behind is below Reported's bound (-18s),
		// which is taken (carrierOffset): a low stamp cannot make more
		// numbers missing than Reported does (it made 49 before).
		{"a day ahead", stamp(24 * time.Hour), false, 0, 0, true},
		{"a day behind", stamp(-24 * time.Hour), false, 1, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newSeqEnv(t, nil)
			e.carryRaw(configsync.ReportPath, recv.Sub(base), built, c.sent, nsum(t, "b1", 50, base.Add(-5*time.Second), built, 3))
			// Another edge, honest: its first and final summary is number 1.
			e.post(configsync.ReportPath, map[string]any{"edge_id": "e2", "sent": recv,
				"status": configsync.Status{EdgeID: "e2", Reported: recv, Summary: final(t, "c1", 1, base.Add(13*time.Second), recv, 4)}})
			res := e.closeAt(11*time.Minute, false)
			in := res.Ingestion
			want := uint64(0)
			if c.ignored {
				want = 1
			}
			if got := counter(t, in, "send_times_ignored"); got != want {
				t.Errorf("send_times_ignored %d, want %d", got, want)
			}
			sums, reqs, late := uint64(2), uint64(7), uint64(0)
			if c.late {
				sums, reqs, late = 1, 4, 1
			}
			if in.Gaps != c.gaps || in.MissingSummaries != c.missing || in.Summaries != sums || res.Totals.Requests != reqs || in.Late != late {
				t.Errorf("gaps %d, missing %d, summaries %d, requests %d, late %d; want %d, %d, %d, %d and %d",
					in.Gaps, in.MissingSummaries, in.Summaries, res.Totals.Requests, in.Late, c.gaps, c.missing, sums, reqs, late)
			}
		})
	}
}

// With the collector disabled (a negative AnalyticsInterval) nothing is
// collected: queries say so (an error wrapping ErrNotConfigured, the API's
// 404 not_configured), where they answered a window of zeros, every
// minute partial, with zero gaps, as if there were no traffic and nothing
// lost. Invalid parameters and unknown zones are still reported as such.
// A pass run by hand (CollectAnalytics) collects, and queries answer from
// then on; an enabled collector answers before its first pass too.
func TestAnalyticsDisabledCollectorSaysNotCollected(t *testing.T) {
	ctx := context.Background()
	e := newSeqEnv(t, func(o *Options) { o.AnalyticsInterval = -1 })
	e.at(15*time.Second, nsum(t, "b1", 1, base, base.Add(15*time.Second), 5))
	setClock(e.clk, 2*time.Minute)
	res, err := e.svc.Analytics(ctx, AnalyticsQuery{})
	if !errors.Is(err, ErrNotConfigured) || res != nil {
		t.Fatalf("Analytics with the collector disabled: %+v, %v; want ErrNotConfigured", res, err)
	}
	var pe *AnalyticsParamError
	if _, err := e.svc.Analytics(ctx, AnalyticsQuery{Since: 2 * time.Hour}); !errors.As(err, &pe) {
		t.Fatalf("an invalid query: %v; want *AnalyticsParamError", err)
	}
	if _, err := e.svc.ZoneAnalytics(ctx, "nope", AnalyticsQuery{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unknown zone: %v; want store.ErrNotFound", err)
	}
	z, _, err := e.svc.CreateZone(ctx, "a.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if zr, err := e.svc.ZoneAnalytics(ctx, z.ID, AnalyticsQuery{}); !errors.Is(err, ErrNotConfigured) || zr != nil {
		t.Fatalf("ZoneAnalytics with the collector disabled: %+v, %v; want ErrNotConfigured", zr, err)
	}
	e.svc.CollectAnalytics()
	if res, err := e.svc.Analytics(ctx, AnalyticsQuery{}); err != nil || res.Totals.Requests != 5 || res.Ingestion.Passes != 1 {
		t.Fatalf("after a pass by hand: %v, %+v", err, res)
	}

	on := newSeqEnv(t, nil)
	if res, err := on.svc.Analytics(ctx, AnalyticsQuery{}); err != nil || res.Ingestion.Passes != 0 || !res.Partial {
		t.Fatalf("an enabled collector before its first pass: %v, %+v; want the open window", err, res)
	}
}

// placeRun has edge e1 serve one request in each 15s interval and report
// it at the interval's end over a report-only request the Hub receives at
// once, from the interval ending at 10:00:15 on the Hub's clock to the one
// ending at 10:07:00; a pass runs after each. clock gives the edge's clock
// at a time on the Hub's; with stamped the requests carry their send time.
// The summary numbered skip (0: none) is never delivered. It returns the
// minutes 10:01 to 10:05 as queries answered them at 10:05:00 and at
// 10:07:00.
func placeRun(t *testing.T, clock func(hub time.Time) time.Time, stamped bool, skip uint64) (early, late *PlatformAnalytics) {
	t.Helper()
	e := newSeqEnv(t, nil)
	var seq uint64
	for at := 15 * time.Second; at <= 7*time.Minute; at += 15 * time.Second {
		seq++
		end := clock(base.Add(at))
		if seq != skip {
			var sent time.Time
			if stamped {
				sent = end
			}
			// The interval lasted 15s on the edge's clock: one the clock
			// stepped back at the start of starts on the clock after the
			// step, before the previous one's End (no gap: the numbers
			// tell).
			e.carry(configsync.ReportPath, at, end, sent, nsum(t, "b1", seq, end.Add(-15*time.Second), end, 1))
		}
		e.svc.CollectAnalytics()
		if at == 5*time.Minute {
			early = e.query(5*time.Minute, 0)
		}
	}
	return early, e.query(7*time.Minute, 2*time.Minute)
}

// requestsPerMinute returns each minute's requests.
func requestsPerMinute(res *PlatformAnalytics) []uint64 {
	out := make([]uint64, len(res.Series))
	for i, p := range res.Series {
		out[i] = p.Requests
	}
	return out
}

// sameAnswers fails t when a minute that early answered as complete (not
// partial) answers otherwise in late: what a query said was complete is
// final.
func sameAnswers(t *testing.T, early, late *PlatformAnalytics) {
	t.Helper()
	for i, p := range early.Series {
		if q := late.Series[i]; !p.Partial && (q.Requests != p.Requests || q.Partial) {
			t.Errorf("minute %s answered complete with %d requests at 10:05:00, %d (partial %v) at 10:07:00",
				p.Start.Format("15:04"), p.Requests, q.Requests, q.Partial)
		}
	}
}

// An edge whose clock is off and that stamps its send times is placed on
// the Hub's clock: its summaries were filed in the minute of their End on
// its own clock, so the traffic of an edge 90s behind landed 90s early,
// and a summary reached the Hub after the minute of its End had closed:
// a minute the API answered as complete gained a request afterwards. One
// 3m30s ahead had every summary dropped as Future. The offset was known
// to the millisecond. The minutes of a gap are placed with the summary
// that shows it. Edges that do not stamp keep their own clock.
func TestAnalyticsSkewedEdgeIsPlacedOnTheHubsClock(t *testing.T) {
	skewed := func(d time.Duration) func(time.Time) time.Time {
		return func(hub time.Time) time.Time { return hub.Add(d) }
	}
	// Each minute holds the four intervals ending at its :00 to :45.
	onHub := []uint64{4, 4, 4, 4, 4}
	for _, c := range []struct {
		name string
		skew time.Duration
	}{
		{"90s behind", -90 * time.Second},
		{"3m30s ahead", 210 * time.Second},
		{"in step", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			early, late := placeRun(t, skewed(c.skew), true, 0)
			sameAnswers(t, early, late)
			in := late.Ingestion
			if got := requestsPerMinute(late); !slices.Equal(got, onHub) || in.Late != 0 || in.Future != 0 || in.Gaps != 0 || len(partial(late)) != 0 {
				t.Errorf("minutes 10:01 to 10:05: %v requests, partial %v; late %d, future %d, gaps %d; want %v on the Hub's clock, complete",
					got, partial(late), in.Late, in.Future, in.Gaps, onHub)
			}
		})
	}
	t.Run("a lost summary", func(t *testing.T) {
		// Number 10, [10:02:15, 10:02:30) on the Hub's clock, is lost: its
		// minute is partial, the Hub's 10:02, not the edge's (10:00 and
		// 10:01 of its clock, 90s behind).
		early, late := placeRun(t, skewed(-90*time.Second), true, 10)
		sameAnswers(t, early, late)
		in := late.Ingestion
		if got := requestsPerMinute(late); !slices.Equal(got, []uint64{4, 3, 4, 4, 4}) || !sameInts(partial(late), []int{2}) ||
			in.Gaps != 1 || in.MissingSummaries != 1 {
			t.Errorf("minutes 10:01 to 10:05: %v requests, partial %v; gaps %d, missing %d; want [4 3 4 4 4], [2], 1 and 1",
				got, partial(late), in.Gaps, in.MissingSummaries)
		}
	})
	t.Run("not stamped", func(t *testing.T) {
		// As before send times: the minutes of the edge's clock. Its
		// 10:05 (10:06:30 to 10:07:30 on the Hub's) closed at 10:06:45
		// without the interval ending at its 10:05:45: the limitation
		// send times remove.
		_, late := placeRun(t, skewed(-90*time.Second), false, 0)
		if got := requestsPerMinute(late); !slices.Equal(got, []uint64{4, 4, 4, 4, 3}) {
			t.Errorf("minutes 10:01 to 10:05: %v requests; want [4 4 4 4 3], on the edge's own clock", got)
		}
	})
}

// Each summary is placed with its own carrier's offset, not with the
// boot's best (largest) estimate, which a clock that steps back leaves
// stale: an edge 50s ahead whose clock is stepped back at 10:02:00 (NTP)
// would have every later summary placed 50s early, in the wrong minute
// (10:01 would hold 7 requests, 10:02 5), and with a larger step in
// minutes already answered as complete (or before the window: Late).
// (50s, not a multiple of the 15s interval, so that no interval after the
// step has the times of one before it: a summary is identified by its
// edge, Start and End.)
func TestAnalyticsPlacementFollowsAClockStep(t *testing.T) {
	step := base.Add(2 * time.Minute)
	clock := func(hub time.Time) time.Time {
		if hub.After(step) {
			return hub
		}
		return hub.Add(50 * time.Second)
	}
	early, late := placeRun(t, clock, true, 0)
	sameAnswers(t, early, late)
	in := late.Ingestion
	if got := requestsPerMinute(late); !slices.Equal(got, []uint64{4, 4, 4, 4, 4}) || in.Late != 0 || in.Gaps != 0 || len(partial(late)) != 0 {
		t.Errorf("minutes 10:01 to 10:05: %v requests, partial %v; late %d, gaps %d; want [4 4 4 4 4] on the Hub's clock, complete",
			got, partial(late), in.Late, in.Gaps)
	}
}

// A carrier shows two lower bounds of the edge's clock offset, its send
// time's and Reported's; the larger is taken. Reported's is the larger
// when the clock went back between building the status and sending it,
// and it bounds the clock the summary's times were written on. Status 50
// was built on a clock 60s ahead ([10:00:55, 10:01:10) on it, [09:59:55,
// 10:00:10) on the Hub's, Reported 10:01:10); its report-only request
// failed (the control plane restarting), NTP stepped the clock back 60s,
// and a poll at 10:00:28 carried it stamped on the corrected clock; then
// the edge stopped. Number 49 ended at 09:59:55, before the start. The
// send time alone (an offset of 0) counted 4 missing, partial minutes
// 10:00 and 10:01; Reported's bound (+42s, short of 60s by the status's
// 18s wait) counts 1, as without a send time, and places number 50, its
// lost final interval and the gap in 10:00. (0 would be right: no
// carrier shows the wait.)
func TestAnalyticsClockStepBackBeforeTheSendTime(t *testing.T) {
	e := newSeqEnv(t, nil)
	e.carry(configsync.PollPath, 28*time.Second, base.Add(70*time.Second), base.Add(28*time.Second),
		nsum(t, "b1", 50, base.Add(55*time.Second), base.Add(70*time.Second), 3))
	res := e.closeAt(11*time.Minute, true)
	in := res.Ingestion
	if in.Gaps != 2 || in.MissingSummaries != 1 || !sameInts(partial(res), []int{0}) || res.Series[1].Requests != 3 {
		t.Errorf("gaps %d, missing_summaries %d, partial minutes %v, minute 10:00 %d requests; want 2 (number 49 and the final interval), 1, [0] and 3",
			in.Gaps, in.MissingSummaries, partial(res), res.Series[1].Requests)
	}
}
