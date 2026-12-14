package security

import (
	"fmt"
	"runtime"
	"testing"
	"time"
)

// poolCap is the size of the zone's current slot pool (0: unbounded).
func poolCap(a *zoneCPU) int {
	if s := a.slots.Load(); s != nil {
		return cap(s.c)
	}
	return 0
}

// setProcs sets GOMAXPROCS to n for the rest of the test, as the runtime
// does by itself since Go 1.25 (updatemaxprocs) when the container's CPU
// limit or the CPU affinity changes.
func setProcs(t *testing.T, n int) {
	t.Helper()
	old := runtime.GOMAXPROCS(n)
	t.Cleanup(func() { runtime.GOMAXPROCS(old) })
}

// TestZoneCPUFollowsGOMAXPROCS is the regression test of review finding
// tc-behaviour-1: the share and the slots were computed from GOMAXPROCS
// once, at NewRuntime. Since Go 1.25 the runtime changes GOMAXPROCS while
// the edge runs, so after a downsize from 16 to 4 CPUs a zone kept 4
// slots and a quarter of 16 CPUs (the whole edge), and after an upsize
// a busy zone stayed held to its old, smaller share. A Build re-reads
// GOMAXPROCS.
func TestZoneCPUFollowsGOMAXPROCS(t *testing.T) {
	setProcs(t, 16)
	te := newTestEnv(t, Options{}, config(pol(phase("firewall", rule("r", "true", "log")))))
	check := func(when string, slots int, scale float64) {
		t.Helper()
		p := te.rt.cpu.params.Load()
		if p.slots != slots || p.scale != scale {
			t.Errorf("%s: %d slots, scale %v; want %d and %v", when, p.slots, p.scale, slots, scale)
		}
		if got := poolCap(te.view.zones[testZoneID].cpu); got != slots {
			t.Errorf("%s: account with %d slots, want %d", when, got, slots)
		}
	}
	check("16 CPUs", 4, 0.25) // a quarter of 16 CPUs: 4 CPU-s per s
	for _, tc := range []struct {
		procs, slots int
		scale        float64
	}{
		{4, 1, 1}, // a quarter of 4 CPUs, not all of them
		{2, 1, 2}, // half a CPU
		{16, 4, 0.25},
	} {
		runtime.GOMAXPROCS(tc.procs)
		te.build(config(pol(phase("firewall", rule("r", "true", "log")))))
		check(fmt.Sprintf("%d CPUs after a Build", tc.procs), tc.slots, tc.scale)
	}
}

// TestZoneCPUFollowsGOMAXPROCSWhileRunning: without a Build, a running
// phase re-reads GOMAXPROCS at most once a second; a phase holding a slot
// of the old pool gives it back there, and the zone's new phases share a
// pool of the new size.
func TestZoneCPUFollowsGOMAXPROCSWhileRunning(t *testing.T) {
	setProcs(t, 16)
	te := newTestEnv(t, Options{ZoneCPUBurst: 20 * time.Millisecond},
		config(pol(phase("firewall", rule("b", `http.path == "/x"`, "block")))))
	acct := te.view.zones[testZoneID].cpu
	if got := poolCap(acct); got != 4 {
		t.Fatalf("16 CPUs: %d slots, want 4", got)
	}

	// Downsize to 4 CPUs: one slot. Within the second, nothing changes.
	runtime.GOMAXPROCS(4)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if got := te.rt.cpu.params.Load().slots; got != 4 {
		t.Errorf("re-read within the second: %d slots", got)
	}
	te.clock.Advance(2 * time.Second)
	if rec, _ := te.do(req("GET", "/", "")); rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	if p := te.rt.cpu.params.Load(); p.slots != 1 || p.scale != 1 || poolCap(acct) != 1 {
		t.Fatalf("4 CPUs: %d slots (pool %d), scale %v; want 1 slot, scale 1", p.slots, poolCap(acct), p.scale)
	}
	// Another phase holds the zone's only slot: the next one waits past
	// the burst and fails closed (with the 4 slots of 16 CPUs it ran).
	old, _, ok := te.rt.cpu.acquire(acct)
	if !ok {
		t.Fatal("no slot")
	}
	if rec, info := te.do(req("GET", "/x", "")); rec.Code != 503 || info.EdgeError != ErrPolicyLimited {
		t.Errorf("only slot taken: %d %q, want 503 %s", rec.Code, info.EdgeError, ErrPolicyLimited)
	}

	// Upsize to 16 CPUs while that slot is held: the zone's new phases get
	// a pool of 4, and the old slot goes back to its own pool.
	runtime.GOMAXPROCS(16)
	te.clock.Advance(2 * time.Second)
	if rec, _ := te.do(req("GET", "/x", "")); rec.Code != 403 {
		t.Errorf("after the upsize: status %d, want 403 (evaluated)", rec.Code)
	}
	if p := te.rt.cpu.params.Load(); p.slots != 4 || p.scale != 0.25 || poolCap(acct) != 4 {
		t.Errorf("16 CPUs: %d slots (pool %d), scale %v; want 4, scale 0.25", p.slots, poolCap(acct), p.scale)
	}
	te.rt.cpu.release(old)
	if len(old.c) != 0 {
		t.Errorf("old pool still holds %d slots", len(old.c))
	}
	if a, _ := te.rt.ZoneCPU(testZoneID); a.Evaluating != 0 {
		t.Errorf("evaluating %d after every phase ended", a.Evaluating)
	}
}
