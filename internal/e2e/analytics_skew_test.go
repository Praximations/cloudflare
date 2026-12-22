package e2e

import (
	"net/http"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestAnalyticsSkewedEdgeWholeClock runs two edges that sync over HTTP;
// edge 0's whole clock (edge.Options.Now: its telemetry summaries, its
// status reports and the send times its config source stamps on every
// poll and report-only request) runs two minutes behind the control
// plane's. The control plane measures that offset from the send times and
// files edge 0's traffic in the minute it was served on the control
// plane's clock (internal/control/analytics.go placementOffset; unit test
// TestAnalyticsSkewedEdgeIsPlacedOnTheHubsClock), with edge 1's, not two
// minutes earlier as edge 0's own clock gives. (In TestFeatureAnalytics
// only the summaries' clock is off, and the edges use the in-process Hub
// source, which stamps no send time at all (Hub.Report): no offset is
// measured and the traffic is filed on the edge's own clock.)
//
// Edge 0 serves only 2xx answers and edge 1 only 4xx, so the series'
// status classes tell whose traffic a minute holds.
func TestAnalyticsSkewedEdgeWholeClock(t *testing.T) {
	// Summaries rotate only at the final report when an edge stops
	// (flushAnalytics), so the counts are exact.
	const lag = 2 * time.Minute
	edge0Clock := &offsetClock{}
	edge0Clock.Advance(-lag)
	// Every summary the edges send (the final ones, and a periodic one
	// should its random phase fall within the test) ends after start on
	// the control plane's clock.
	start := time.Now()
	env := testenv.Start(t, testenv.Options{Edges: 2, HTTPSync: true, Edge: tuneEdges(func(i int, o *edge.Options) {
		o.ReportInterval = time.Hour
		if i == 0 {
			o.Now = edge0Clock.Now
		}
	})})
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	zone := webSite(t, env, "skew.test", nil, origin)

	served := [2]uint64{}
	hit := func(via int, path string, status int) {
		t.Helper()
		r := send(t, env.HTTPClient(via), visit{url: "http://www.skew.test" + path})
		if r.status != status {
			t.Fatalf("GET www.skew.test%s via edge %d: %s; want %d", path, via, r.describe(), status)
		}
		served[via]++
	}
	for range 5 {
		hit(0, "/", 200)
	}
	for range 3 {
		hit(1, "/missing", 404)
	}
	before := time.Now()
	flushAnalytics(t, env)
	after := time.Now()

	// Edge 0 did report on its own clock, two minutes behind: its final
	// status was built while it stopped.
	st, ok := env.HubEdge(0)
	if !ok {
		t.Fatal("the control plane does not know edge 0")
	}
	if r := st.Reported; r.Before(before.Add(-lag-time.Second)) || r.After(after.Add(-lag+time.Second)) {
		t.Fatalf("edge 0 reported its final status at %s; want its clock, %s behind: between %s and %s",
			r.Format(time.TimeOnly), lag, before.Add(-lag).Format(time.TimeOnly), after.Add(-lag).Format(time.TimeOnly))
	}

	za := zoneAnalytics(t, env, zone.ID)
	if got := za.Totals; got.Requests != served[0]+served[1] || got.Status["2xx"] != served[0] || got.Status["4xx"] != served[1] {
		t.Errorf("totals: %d requests, status %v; want %d: %d 2xx (edge 0) and %d 4xx (edge 1)",
			got.Requests, got.Status, served[0]+served[1], served[0], served[1])
	}
	// Every request is in the minutes of the test on the control plane's
	// clock (from the edges' start to the end of the flush), edge 0's
	// included; every other minute is empty. Placed on its own clock, edge
	// 0's traffic would be filed two minutes earlier, before the first of
	// them (the test runs well within a minute).
	first, last := start.Truncate(time.Minute), after.Truncate(time.Minute)
	var in, in2xx, in4xx uint64
	for _, p := range za.Series {
		if p.Start.Before(first) || p.Start.After(last) {
			if p.Requests != 0 || len(p.Status) != 0 || p.EdgesReporting != 0 {
				t.Errorf("series point %s: %d requests, status %v, %d edges; want an empty minute: the test ran from %s to %s on the control plane's clock",
					p.Start.Format(time.TimeOnly), p.Requests, p.Status, p.EdgesReporting, start.Format(time.TimeOnly), after.Format(time.TimeOnly))
			}
			continue
		}
		in += p.Requests
		in2xx += p.Status["2xx"]
		in4xx += p.Status["4xx"]
	}
	if in != served[0]+served[1] || in2xx != served[0] || in4xx != served[1] {
		t.Errorf("minutes %s to %s hold %d requests, %d 2xx (edge 0's) and %d 4xx (edge 1's); want %d, %d and %d",
			first.Format(time.TimeOnly), last.Format(time.TimeOnly), in, in2xx, in4xx, served[0]+served[1], served[0], served[1])
	}
	// When the whole test ran within one minute, that minute holds both
	// edges' traffic.
	if first.Equal(last) {
		found := false
		for _, p := range za.Series {
			if p.Start.Equal(last) {
				found = true
				if p.EdgesReporting != 2 || p.Status["2xx"] != served[0] || p.Status["4xx"] != served[1] {
					t.Errorf("series point %s: %d edges, status %v; want both edges' traffic, %d 2xx and %d 4xx",
						p.Start.Format(time.TimeOnly), p.EdgesReporting, p.Status, served[0], served[1])
				}
			}
		}
		if !found {
			t.Errorf("the series has no point for minute %s", last.Format(time.TimeOnly))
		}
	}
	if t.Failed() {
		t.Logf("analytics: %+v", za)
	}
}
