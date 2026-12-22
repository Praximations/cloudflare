package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestStaleAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	src := &contactSource{}
	src.setContact(clock.Now())
	e := newTestEdge(t, Options{Source: src, Now: clock.Now, MaxStale: time.Minute})
	mustLoad(t, e, testConfig(t, 1, origin.URL))

	stale := func() bool { return slices.Contains(e.Status().Alarms, AlarmStale) }
	if stale() {
		t.Fatal("stale right after contact")
	}
	clock.Advance(time.Minute)
	if stale() {
		t.Fatal("stale at exactly MaxStale")
	}
	clock.Advance(time.Second)
	if !stale() {
		t.Fatal("not stale after MaxStale without contact")
	}
	src.setContact(clock.Now())
	if stale() {
		t.Fatal("still stale after a fresh contact")
	}

	// The config's own MaxStale takes precedence.
	mustLoad(t, e, testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.MaxStale = edgeconfig.Duration(10 * time.Minute) }))
	clock.Advance(5 * time.Minute)
	if stale() {
		t.Fatal("stale before the config's MaxStale")
	}
	clock.Advance(6 * time.Minute)
	if !stale() {
		t.Fatal("not stale after the config's MaxStale")
	}

	// Before any contact, the age counts from when Run started.
	src.setContact(time.Time{})
	e.mu.Lock()
	e.started = clock.Now()
	e.mu.Unlock()
	if stale() {
		t.Fatal("stale right after start without contact")
	}
	clock.Advance(11 * time.Minute)
	if !stale() {
		t.Fatal("not stale long after start without contact")
	}
}

func TestSourceWithoutContactReporterIsNeverStale(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now, MaxStale: time.Minute})
	e.started = clock.Now()
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	clock.Advance(48 * time.Hour)
	if st := e.Status(); slices.Contains(st.Alarms, AlarmStale) {
		t.Fatalf("alarms = %v", st.Alarms)
	}
}

func TestCertificateAlarms(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "edge-ca")
	clock := newClock()
	now := clock.Now()
	day := 24 * time.Hour
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Certs = []edgeconfig.Cert{
			ca.edgeCert(t, "c-dead", []string{"dead.example.com"}, now.Add(-90*day), now.Add(-time.Hour)),
			ca.edgeCert(t, "c-ok", []string{testHost}, now.Add(-day), now.Add(30*day)),
			// Renewed: the old certificate of www is superseded by c-ok.
			ca.edgeCert(t, "c-old", []string{testHost}, now.Add(-90*day), now.Add(-day)),
			ca.edgeCert(t, "c-soon", []string{"soon.example.com"}, now.Add(-90*day), now.Add(2*day)),
		}
	})
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, cfg)

	certAlarms := func() []string {
		var out []string
		for _, a := range e.Status().Alarms {
			if strings.HasPrefix(a, "cert_") {
				out = append(out, a)
			}
		}
		return out
	}
	want := []string{"cert_expired:c-dead", "cert_expiring:c-soon"}
	if got := certAlarms(); !slices.Equal(got, want) {
		t.Fatalf("cert alarms = %v, want %v", got, want)
	}
	clock.Advance(3 * day)
	want = []string{"cert_expired:c-dead", "cert_expired:c-soon"}
	if got := certAlarms(); !slices.Equal(got, want) {
		t.Fatalf("cert alarms after 3 days = %v, want %v", got, want)
	}
	clock.Advance(25 * day)
	want = []string{"cert_expired:c-dead", "cert_expired:c-soon", "cert_expiring:c-ok"}
	if got := certAlarms(); !slices.Equal(got, want) {
		t.Fatalf("cert alarms after 28 days = %v, want %v", got, want)
	}
}

func TestAlarmsAreBoundedAndSorted(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "edge-ca")
	clock := newClock()
	now := clock.Now()
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		for i := range 100 {
			name := fmt.Sprintf("h%03d.example.com", i)
			c.Certs = append(c.Certs, ca.edgeCert(t, fmt.Sprintf("c%03d", i), []string{name}, now.Add(-48*time.Hour), now.Add(time.Hour)))
		}
		c.Zones[0].Records = append(c.Zones[0].Records, "broken record line")
	})
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, cfg)
	alarms := e.Status().Alarms
	if len(alarms) != maxAlarms {
		t.Fatalf("%d alarms, want %d", len(alarms), maxAlarms)
	}
	if !slices.IsSorted(alarms) {
		t.Fatalf("alarms not sorted: %v", alarms)
	}
	if !slices.Contains(alarms, AlarmLoadWarnings) {
		t.Fatal("an edge-wide alarm was crowded out by certificate alarms")
	}
}

func TestLoadWarningsAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	if st := e.Status(); slices.Contains(st.Alarms, AlarmLoadWarnings) {
		t.Fatalf("alarms = %v", st.Alarms)
	}
	mustLoad(t, e, testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) {
		c.Zones[0].Records = append(c.Zones[0].Records, "broken record line")
	}))
	if st := e.Status(); !slices.Contains(st.Alarms, AlarmLoadWarnings) || st.Applied.Rev != 2 {
		t.Fatalf("applied %+v alarms %v", st.Applied, st.Alarms)
	}
	as := e.adminStatus()
	if len(as.Warnings) != 1 || !strings.HasPrefix(as.Warnings[0], "dns: zone example.com: record") {
		t.Fatalf("warnings = %q", as.Warnings)
	}
	// Degraded modules keep serving.
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestGateCountsSinceApply(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	for range 3 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	if g := e.Status().Gate; g.Requests != 3 || !g.Since.Equal(t0) || g.Errors5xx != 0 {
		t.Fatalf("gate rev 1 = %+v", g)
	}

	clock.Advance(time.Minute)
	mustLoad(t, e, testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) {
		// /down goes to an origin nobody listens on: an origin 5xx, not
		// an edge error.
		c.Zones[0].Hosts[0].Routes = append([]edgeconfig.Route{{ID: "r-down", PathPrefix: "/down", Pools: []string{"p2"}}}, c.Zones[0].Hosts[0].Routes...)
		c.Pools = append(c.Pools, testPool("p2", "127.0.0.1", 1))
	}))
	if g := e.Status().Gate; g.Requests != 0 || !g.Since.Equal(t0.Add(time.Minute)) {
		t.Fatalf("gate right after rev 2 = %+v", g)
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/down"); rec.Code < 500 {
		t.Fatalf("/down answered %d", rec.Code)
	}
	if g := e.Status().Gate; g.Requests != 2 || g.Errors5xx != 1 || g.EdgeErrors != 0 || g.Panics != 0 {
		t.Fatalf("gate rev 2 = %+v", g)
	}
}

func TestReportLoopReportsOnSwap(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.reportLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	mustLoad(t, e, testConfig(t, 1, origin.URL))
	waitFor(t, 5*time.Second, "a report after the swap", func() bool { return src.nReports() == 1 })
	st, _ := src.lastReport()
	if st.Applied.Rev != 1 || st.AppliedDigest != testConfig(t, 1, origin.URL).Digest || st.AppliedDigest == "" || st.EdgeID != "edge-1" {
		t.Fatalf("report = %+v", st)
	}
	_ = e.Load(testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) }))
	waitFor(t, 5*time.Second, "a report after the rejection", func() bool { return src.nReports() == 2 })
	if st, _ := src.lastReport(); st.Rejected == nil || st.Rejected.Rev != 2 || st.Error == "" {
		t.Fatalf("report = %+v", st)
	}
}

func TestReportSummaryAndBounds(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	for range 4 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	// Summaries are updated synchronously by Observe.
	if s := e.Status(); len(s.Summary) == 0 {
		t.Fatal("Status has no summary")
	}
	e.reportOnce(context.Background(), time.Second)
	st, ok := src.lastReport()
	if !ok || len(st.Summary) == 0 || st.SummaryDropped != 0 {
		t.Fatalf("report without summary: %+v", st)
	}
	var sum telemetry.Summary
	if err := json.Unmarshal(st.Summary, &sum); err != nil || sum.Requests != 4 {
		t.Fatalf("summary = %+v, %v", sum, err)
	}
	// The report ended the interval.
	e.reportOnce(context.Background(), time.Second)
	st, _ = src.lastReport()
	if err := json.Unmarshal(st.Summary, &sum); err != nil || sum.Requests != 0 {
		t.Fatalf("second summary = %+v, %v", sum, err)
	}

	// An oversized summary is dropped and counted; the status still goes.
	e.maxSummary = 16
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.reportOnce(context.Background(), time.Second)
	st, _ = src.lastReport()
	if st.Summary != nil || st.Applied.Rev != 1 {
		t.Fatalf("report with an oversized summary: %+v", st)
	}
	if e.summaryDrops.Value() != 1 {
		t.Fatalf("summary drops = %d", e.summaryDrops.Value())
	}
	// The control plane learns of the drop from the report that lost it.
	if st.SummaryDropped != 1 {
		t.Fatalf("report SummaryDropped = %d, want 1", st.SummaryDropped)
	}
	if s := e.Status(); s.Summary != nil || s.SummaryDropped != 1 {
		t.Fatalf("Status: summary %q, SummaryDropped %d", s.Summary, s.SummaryDropped)
	}

	// Report errors are counted, not fatal.
	src.mu.Lock()
	src.reportErr = errors.New("control plane down")
	src.mu.Unlock()
	e.reportOnce(context.Background(), time.Second)
	if e.reportErrors.Value() != 1 {
		t.Fatalf("report errors = %d", e.reportErrors.Value())
	}
}

func TestStatusIsBounded(t *testing.T) {
	e := newTestEdge(t, Options{})
	v := configsync.Version{Epoch: "e", Rev: 9}
	e.reject(v, errors.New(strings.Repeat("x", 3*maxStatusError)))
	if st := e.Status(); len(st.Error) > maxStatusError {
		t.Fatalf("error of %d bytes", len(st.Error))
	}
}

func TestGateEdgeErrorsCountModuleFaultsOnce(t *testing.T) {
	origin := newOrigin(t, "a")
	failOpen := func(c *edgeconfig.Config) {
		failClosedPolicy(c)
		c.Zones[0].Policy.FailMode = "" // default: open
	}
	for _, tc := range []struct {
		name   string
		mod    func(*edgeconfig.Config)
		status int
	}{
		{"fail open: served, counted as an edge fault", failOpen, http.StatusOK},
		{"fail closed: 503 policy_unavailable, counted once", failClosedPolicy, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEdge(t, Options{})
			mustLoad(t, e, testConfig(t, 1, origin.URL, tc.mod))
			for range 3 {
				if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != tc.status {
					t.Fatalf("status %d, want %d", rec.Code, tc.status)
				}
			}
			if g := e.Status().Gate; g.Requests != 3 || g.EdgeErrors != 3 {
				t.Fatalf("gate = %+v", g)
			}
			if s := e.rts.sec.Stats(); s.PhaseFailures != 3 {
				t.Fatalf("security stats = %+v", s)
			}
		})
	}
}

// TestZoneThrottledAlarm: a zone its policy CPU share keeps failing for
// ZoneThrottledAlarmAfter is named by an alarm, which clears once the zone
// goes security.ThrottleStreakGap without a throttled phase.
func TestZoneThrottledAlarm(t *testing.T) {
	e, clk := throttlingEdge(t)
	alarm := AlarmZoneThrottledPrefix + testZoneID
	raised := func() bool { return slices.Contains(e.Status().Alarms, alarm) }
	throttleOnce(t, e)
	if raised() {
		t.Fatal("alarm on the first throttled phase")
	}
	// Throttled every 9 s: the alarm after a minute.
	for range 6 {
		clk.Advance(security.ThrottleStreakGap - time.Second)
		throttleOnce(t, e)
	}
	if raised() {
		t.Fatal("alarm before ZoneThrottledAlarmAfter")
	}
	clk.Advance(security.ThrottleStreakGap - time.Second)
	throttleOnce(t, e)
	if !raised() {
		t.Fatalf("no alarm after %s of throttling: %v (zones %+v)", 63*time.Second, e.Status().Alarms, e.rts.sec.ThrottledZones(0))
	}
	clk.Advance(security.ThrottleStreakGap + time.Second)
	if raised() {
		t.Fatalf("alarm after the zone stopped being throttled: %v", e.Status().Alarms)
	}
}

func TestZoneThrottledAlarmsAreBounded(t *testing.T) {
	var zones []security.ThrottledZone
	for i := range 40 {
		zones = append(zones, security.ThrottledZone{ZoneID: fmt.Sprintf("z%02d", i)})
	}
	zones = append(zones, security.ThrottledZone{ZoneID: strings.Repeat("x", 300)})
	for _, tc := range []struct{ zones, room, want int }{{3, 16, 3}, {41, 16, 16}, {41, 0, 0}, {41, -2, 0}} {
		got := zoneThrottledAlarms(zones[:tc.zones], tc.room)
		if len(got) != tc.want {
			t.Errorf("%d zones, room %d: %d alarms, want %d", tc.zones, tc.room, len(got), tc.want)
		}
		for _, a := range got {
			if !strings.HasPrefix(a, AlarmZoneThrottledPrefix) || len(a) > len(AlarmZoneThrottledPrefix)+maxAlarmIDLen {
				t.Errorf("alarm %q", a)
			}
		}
	}
	if got := zoneThrottledAlarms(zones[40:], 1); len(got) != 1 || len(got[0]) != len(AlarmZoneThrottledPrefix)+maxAlarmIDLen {
		t.Errorf("long zone ID: %q", got)
	}
}

// heldSource is a Source whose Report blocks until released or until its
// context ends; it records how each call ended.
type heldSource struct {
	fakeSource
	started  chan struct{} // receives once per Report call
	release  chan struct{} // closed to let Report calls return
	finished chan error    // the outcome of each Report call
}

func (s *heldSource) Report(ctx context.Context, st configsync.Status) error {
	s.started <- struct{}{}
	var err error
	select {
	case <-s.release:
		err = s.fakeSource.Report(ctx, st)
	case <-ctx.Done():
		err = ctx.Err()
	}
	s.finished <- err
	return err
}

// A periodic report in flight when the report loop stops (shutdown) is not
// aborted at once: it may finish within the final report's timeout. Before,
// it was cancelled with the loop, and the final report then replaced its
// unsent status in configsync.HTTPSource, losing the summary of that
// interval (TestEveryIntervalSummaryReachesTheHub failed so under load).
func TestReportInFlightSurvivesShutdown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		release bool // the control plane answers within the grace
	}{
		{"answered within the grace", true},
		{"cut off after the grace", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &heldSource{started: make(chan struct{}, 16), release: make(chan struct{}), finished: make(chan error, 16)}
			e := newTestEdge(t, Options{Source: src, ReportInterval: 10 * time.Millisecond})
			const grace = 300 * time.Millisecond
			e.finalReportTimeout = grace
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
			cancel() // shutdown stops the loops
			select {
			case err := <-src.finished:
				t.Fatalf("the report in flight ended %v after the loop stopped (%v): aborted, its summary lost", time.Since(stopped), err)
			case <-time.After(grace / 3):
			}
			if tc.release {
				close(src.release)
				if err := <-src.finished; err != nil {
					t.Fatalf("the released report failed: %v", err)
				}
				if src.nReports() != 1 {
					t.Fatalf("%d reports delivered, want the one in flight", src.nReports())
				}
			} else {
				err := <-src.finished
				if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("the held report ended with %v, want its context cut off", err)
				}
				if d := time.Since(stopped); d < grace*9/10 || d > grace+2*time.Second {
					t.Fatalf("the held report was cut off %v after the loop stopped, want about %v", d, grace)
				}
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the report loop did not return")
			}
			// Once stopped, the loop starts no other report.
			if n := len(src.started); n != 0 {
				t.Errorf("%d reports started after the loop stopped", n)
			}
		})
	}
}
