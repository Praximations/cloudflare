package replay

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/edge"
)

var scR7 = Scenario{
	ID:         "R7",
	Name:       "reconnect herd",
	FaultClass: "every edge reconnects at once after the control plane's API restarts",
	Incident:   "2025-09-12 (dashboard/API outage amplified by a retry herd)",
	Protection: "jittered exponential reconnect backoff spreads the edges' polls",
	Hypotheses: "O8's approach (edges reconnect with jittered exponential backoff); H8 itself (writes within 5 min of losing a provider, CP p99 under a 10x reconnect) is not measured",
}

// testR7: 20 edges long-poll the control plane (5s polls). The API is
// stopped (cutting every long-poll at the same moment) and started again
// on the same address. The first poll of each edge after the restart is
// bucketed in 100ms buckets: no bucket may hold more than half of the
// edges, and every edge must be back within the backoff bound.
func testR7(t *testing.T, res *Result) {
	const (
		edges  = 20
		bucket = 100 * time.Millisecond
		bound  = 5 * time.Second // backoff 1s, then 2s, 4s: a quick restart is seen by the first or second retry
	)
	f := StartFleet(t, FleetOptions{
		Edges:    edges,
		PollWait: 5 * time.Second,
		Edge: func(_ int, cfg *assemble.EdgeConfig) {
			cfg.Tune = func(o *edge.Options) { o.Watchdog.Window = FleetWatchdogWindow }
		},
	})
	origin := f.Origin(okHandler("origin"))
	_, rev := Site(f, "herd.test", origin, nil)
	f.WaitApplied(rev, 10*time.Second)
	// Let every edge settle into its long-poll.
	Eventually(t, 10*time.Second, "every edge long-polls", func() error {
		since := time.Now().Add(-6 * time.Second)
		if n := len(f.Polls.FirstSince(since)); n < edges {
			return fmt.Errorf("%d of %d edges polled in the last 6s", n, edges)
		}
		return nil
	})

	stopAt := time.Now()
	f.StopControl()
	restartAt := time.Now()
	f.StartControl(nil)
	listening := time.Now()
	back, backAt := WaitUntil(20*time.Second, func() bool { return len(f.Polls.FirstSince(restartAt)) == edges })
	first := f.Polls.FirstSince(restartAt)
	var times []time.Time
	for _, at := range first {
		times = append(times, at)
	}
	hist := Histogram(times, restartAt, bucket)
	maxBucket := 0
	if len(hist) > 0 {
		maxBucket = slices.Max(hist)
	}
	var spread time.Duration
	if len(times) > 1 {
		slices.SortFunc(times, func(a, b time.Time) int { return a.Compare(b) })
		spread = times[len(times)-1].Sub(times[0])
	}
	reconverge := time.Duration(0)
	if back {
		reconverge = backAt.Sub(restartAt)
	}
	f.WaitLive()

	res.KeyMetric("largest 100 ms bucket of first polls after the restart", "%d of %d edges (%s)", maxBucket, edges, pct(float64(maxBucket), edges))
	res.KeyMetric("restart -> every edge polled", "%s", msIf(back, reconverge))
	res.Metric("first-poll histogram (100 ms buckets from the restart)", "%v", hist)
	res.Metric("spread of the first polls", "%s", ms(spread))
	res.Metric("API down", "%s (stop %s, start %s)", ms(listening.Sub(stopAt)), ms(restartAt.Sub(stopAt)), ms(listening.Sub(restartAt)))
	res.Check("no herd: largest 100 ms bucket", "<= 50% of the edges", maxBucket*2 <= edges, "%d of %d", maxBucket, edges)
	res.Check("every edge reconnects", "within "+bound.String(), back && reconverge <= bound, "%s", msIf(back, reconverge))
	res.GapCause("internal/edge/run.go:618-629 Edge.backoff: the delay before retry n is max(d/2 + jitter(d/2+1), backoffMin) with d = backoffMin * 2^(n-1); for the first retry d = backoffMin, so d/2 + jitter <= backoffMin and the max clamps it to exactly backoffMin (1 s) on every edge: the first retry after a shared disconnect is not jittered.")
}
