package security

import (
	"fmt"
	"log/slog"
	"testing"
	"time"
)

// overShare pushes zone a far over its share at the runtime's time, so
// that its next phase is throttled.
func overShare(rt *Runtime, a *zoneCPU) {
	rt.cpu.charge(a, rt.cpu.clock(), time.Hour)
}

// TestThrottledZones: a zone whose phases the CPU share keeps failing is
// reported once its streak (throttled phases at most ThrottleStreakGap
// apart) has lasted the asked duration, and no longer once it goes
// ThrottleStreakGap without one; a pause longer than that starts a new
// streak.
func TestThrottledZones(t *testing.T) {
	clk := newClock()
	cfg := config(pol(phase("firewall", rule("b", `http.path == "/x"`, "block"))))
	te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: 0.5, ZoneCPUBurst: 100 * time.Millisecond}, cfg)
	acct := te.view.zones[testZoneID].cpu
	throttle := func() {
		t.Helper()
		overShare(te.rt, acct)
		before := te.rt.Stats().ZoneThrottled
		te.do(req("GET", "/x", ""))
		if te.rt.Stats().ZoneThrottled != before+1 {
			t.Fatalf("the request was not throttled (stats %+v)", te.rt.Stats())
		}
	}
	zones := func(minFor time.Duration) []ThrottledZone { return te.rt.ThrottledZones(minFor) }

	if z := zones(0); len(z) != 0 {
		t.Fatalf("before any throttling: %+v", z)
	}
	throttle()
	if z := zones(0); len(z) != 1 || z[0].ZoneID != testZoneID || z[0].For != 0 || z[0].Throttled != 1 {
		t.Fatalf("after one throttled phase: %+v", z)
	}
	// Throttled every 9 s for 63 s: one streak.
	for range 7 {
		clk.Advance(ThrottleStreakGap - time.Second)
		throttle()
	}
	if z := zones(time.Minute); len(z) != 1 || z[0].ZoneID != testZoneID || z[0].For != 63*time.Second || z[0].Throttled != 8 {
		t.Fatalf("after 63 s of throttling: %+v", z)
	}
	if z := zones(64 * time.Second); len(z) != 0 {
		t.Errorf("streak shorter than asked: %+v", z)
	}
	// The streak lasts while the last throttled phase is at most the gap
	// old, and ends after.
	clk.Advance(ThrottleStreakGap)
	if z := zones(time.Minute); len(z) != 1 {
		t.Errorf("at the gap: %+v", z)
	}
	clk.Advance(time.Nanosecond)
	if z := zones(0); len(z) != 0 {
		t.Errorf("after the gap: %+v", z)
	}
	// A new throttled phase starts a new streak.
	throttle()
	if z := zones(0); len(z) != 1 || z[0].For != 0 || z[0].Throttled != 9 {
		t.Errorf("new streak: %+v", z)
	}
}

// TestThrottledZonesAreBounded: at most maxThrottledZones streaks are
// tracked; ended ones make room for new ones.
func TestThrottledZonesAreBounded(t *testing.T) {
	clk := newClock()
	rt := NewRuntime(Options{Logger: slog.New(slog.DiscardHandler), Now: clk.Now, ZoneCPUShare: 0.5})
	throttle := func(id string) {
		a := rt.cpu.account(id, 1)
		rt.cpu.throttledAt(a, a.throttled.Add(1), rt.cpu.clock())
	}
	for i := range maxThrottledZones + 10 {
		throttle(fmt.Sprintf("z%05d", i))
	}
	if z := rt.ThrottledZones(0); len(z) != maxThrottledZones || z[0].ZoneID != "z00000" {
		t.Fatalf("%d zones reported (first %+v), want the first %d", len(z), z[0], maxThrottledZones)
	}
	clk.Advance(ThrottleStreakGap + time.Second)
	throttle("late")
	if z := rt.ThrottledZones(0); len(z) != 1 || z[0].ZoneID != "late" {
		t.Errorf("after the others ended: %+v", z)
	}
}

// TestZoneCPUTotal: the total is the sum of the zones' accounts.
func TestZoneCPUTotal(t *testing.T) {
	clk := &stepClock{t: t0, step: time.Millisecond}
	cfg := config(pol(phase("firewall", rule("l", `http.path == "/x"`, "log"))))
	te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: -1}, cfg)
	for range 5 {
		te.do(req("GET", "/", ""))
	}
	z, ok := te.rt.ZoneCPU(testZoneID)
	if !ok || z.Used <= 0 || te.rt.ZoneCPUTotal() != z.Used {
		t.Errorf("total %v, zone %+v (%v); want the zone's time", te.rt.ZoneCPUTotal(), z, ok)
	}
}
