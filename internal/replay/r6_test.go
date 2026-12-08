package replay

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

var scR6 = Scenario{
	ID:         "R6",
	Name:       "loss of the control plane",
	FaultClass: "the control plane (API, store, distribution) is down, then comes back",
	Incident:   "2023-11-02 (control-plane data center power loss; 2025-06-12 KV dependency outage)",
	Protection: "fail static (edges serve their config), 'stale' alarm after MaxStale, reconvergence after restart",
	Hypotheses: "H7 (100% served with the control plane down)",
}

// r6Edge tunes the Fleet edges of R6: short watchdog, MaxStale and report
// interval.
func r6Edge(maxStale time.Duration) func(int, *assemble.EdgeConfig) {
	return func(i int, cfg *assemble.EdgeConfig) {
		if i == 0 {
			cfg.Cohort = "canary"
		}
		cfg.Tune = func(o *edge.Options) {
			o.Watchdog.Window = FleetWatchdogWindow
			o.MaxStale = maxStale
			o.ReportInterval = 500 * time.Millisecond
		}
	}
}

// testR6: three HTTP-polling edges on the normal lane serve steady
// traffic; the control plane stops. Every request must still be answered,
// every edge must raise "stale" once MaxStale passed; after the control
// plane restarts (same store and rollout state file) every edge must
// reconnect and a new change must reach all of them.
func testR6(t *testing.T, res *Result) {
	const maxStale = 2 * time.Second
	f := StartFleet(t, FleetOptions{
		Edges: 3,
		Control: func(o *control.Options) {
			o.RolloutLane = rollout.LaneNormal
			o.RolloutPlans = canaryPlan(200 * time.Millisecond)
			o.RolloutSeedWait = 300 * time.Millisecond
		},
		Edge:     r6Edge(maxStale),
		PollWait: time.Second,
	})
	origin := f.Origin(okHandler("origin"))
	zone, rev := Site(f, "static.test", origin, nil)
	f.WaitApplied(rev, 10*time.Second)
	cs := fleetClients(t, f)
	warm := time.Now()
	tr := steady(t, cs, []string{"static.test"}, 20*time.Millisecond)
	waitTraffic(t, tr, 3, warm, 5)
	applied := make([]uint64, 3)
	for i := range 3 {
		applied[i] = f.Edge(i).Status().Applied.Rev
	}

	stopAt := time.Now()
	f.StopControl()
	stopped := time.Since(stopAt)
	staleAt := make([]time.Duration, 3)
	allStale, _ := WaitUntil(10*time.Second, func() bool {
		n := 0
		for i := range 3 {
			if staleAt[i] == 0 && slices.Contains(f.Edge(i).Status().Alarms, edge.AlarmStale) {
				staleAt[i] = time.Since(stopAt)
			}
			if staleAt[i] > 0 {
				n++
			}
		}
		return n == 3
	})
	// Stay down a little longer than the alarm, then restart.
	time.Sleep(500 * time.Millisecond)
	restartAt := time.Now()
	f.StartControl(nil)
	down := Summarize(tr.Samples(stopAt, restartAt))
	live, liveAt := WaitUntil(15*time.Second, func() bool {
		ctl := f.Control()
		n := 0
		for _, st := range ctl.Hub.Edges() {
			if st.Live && st.LastSeen.After(restartAt) {
				n++
			}
		}
		return n == 3
	})
	// A change made after the restart must reach every edge.
	changeAt := time.Now()
	newRev := f.Call("POST", "/api/v1/zones/"+zone+"/dns_records", model.Record{Name: "after", Type: "A", Content: "192.0.2.99"}, nil)
	convErr := f.TryWaitApplied(newRev, 15*time.Second)
	convergedAt := time.Now()
	converged := convergedAt.Sub(changeAt)
	cleared, _ := WaitUntil(10*time.Second, func() bool {
		for i := range 3 {
			if slices.Contains(f.Edge(i).Status().Alarms, edge.AlarmStale) {
				return false
			}
		}
		return true
	})
	st := f.Rollout()
	var regressed []string
	for i := range 3 {
		if got := f.Edge(i).Status().Applied.Rev; got < applied[i] {
			regressed = append(regressed, fmt.Sprintf("edge-%d %d -> %d", i, applied[i], got))
		}
	}
	slowest := slices.Max(staleAt)
	res.KeyMetric("requests answered with the control plane down", "%d of %d (%.2f%%)", down.OK, down.Total, down.OKPercent())
	res.KeyMetric("control plane stopped -> 'stale' on every edge", "%s (MaxStale %s)", msIf(allStale, slowest), maxStale)
	res.KeyMetric("restart -> change applied by every edge", "%s", msIf(convErr == nil, convergedAt.Sub(restartAt)))
	res.Metric("control plane down for", "%s (stop took %s)", ms(restartAt.Sub(stopAt)), ms(stopped))
	res.Metric("'stale' per edge after the stop", "%v", staleAt)
	res.Metric("restart -> every edge polled again", "%s", msIf(live, liveAt.Sub(restartAt)))
	res.Metric("change after restart -> every edge", "%s (error %v)", ms(converged), convErr)
	res.Metric("rollout after restart", "restored %q, phase %s, stable %d", st.Restored, st.Phase, st.Stable)
	res.Check("fail static: requests answered while the control plane is down", "100%", down.Total > 0 && down.OK == down.Total, "%d of %d", down.OK, down.Total)
	res.Check("'stale' alarm on every edge", "<= MaxStale + poll wait + 1 s", allStale && slowest <= maxStale+2*time.Second, "%s", msIf(allStale, slowest))
	res.Check("edges reconnect after the restart", "every edge polls within 10 s", live && liveAt.Sub(restartAt) <= 10*time.Second, "%s", msIf(live, liveAt.Sub(restartAt)))
	res.Check("a change after the restart reaches every edge", "within 10 s", convErr == nil && converged <= 10*time.Second, "%s (%v)", ms(converged), convErr)
	res.Check("'stale' cleared after reconnecting", "cleared", cleared, "%t", cleared)
	res.Check("no edge went back to an older revision", "none", len(regressed) == 0, "%v", regressed)
}
