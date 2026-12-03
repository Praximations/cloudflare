package health

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

type fakeClock struct{ ns atomic.Int64 }

func newFakeClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func outlierCfg(n int, base time.Duration, pct int) edgeconfig.Outlier {
	return edgeconfig.Outlier{ConsecutiveFailures: n, BaseEjection: edgeconfig.Duration(base), MaxEjectedPercent: pct}
}

func fail(o *Outliers, size int, key string, cfg edgeconfig.Outlier, n int) {
	for i := 0; i < n; i++ {
		o.Record(size, key, cfg, false)
	}
}

func TestOutlierConsecutiveFailures(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	cfg := outlierCfg(3, 10*time.Second, 100)

	fail(o, 4, "p/a", cfg, 2)
	if o.Ejected("p/a") {
		t.Fatal("ejected before the threshold")
	}
	o.Record(4, "p/a", cfg, true) // resets the streak
	fail(o, 4, "p/a", cfg, 2)
	if o.Ejected("p/a") {
		t.Fatal("a success did not reset the failure streak")
	}
	o.Record(4, "p/a", cfg, false)
	if !o.Ejected("p/a") {
		t.Fatal("not ejected after 3 consecutive failures")
	}
	clk.Advance(10*time.Second - time.Nanosecond)
	if !o.Ejected("p/a") {
		t.Fatal("ejection ended early")
	}
	clk.Advance(time.Nanosecond)
	if o.Ejected("p/a") {
		t.Fatal("still ejected after BaseEjection")
	}
	if o.Ejected("p/unknown") {
		t.Fatal("unknown key ejected")
	}
}

func TestOutlierBackoff(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	base := time.Second
	cfg := outlierCfg(1, base, 100)
	// Factors: 1, 2, 4, 8, then capped at 10.
	for i, factor := range []int{1, 2, 4, 8, 10, 10} {
		o.Record(2, "p/a", cfg, false)
		if !o.Ejected("p/a") {
			t.Fatalf("ejection %d did not happen", i+1)
		}
		d := time.Duration(factor) * base
		clk.Advance(d - time.Millisecond)
		if !o.Ejected("p/a") {
			t.Fatalf("ejection %d shorter than %v", i+1, d)
		}
		clk.Advance(time.Millisecond)
		if o.Ejected("p/a") {
			t.Fatalf("ejection %d longer than %v", i+1, d)
		}
	}
}

func TestOutlierBackoffResetsAfterGoodPeriod(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	base := time.Second
	cfg := outlierCfg(1, base, 100)
	o.Record(2, "p/a", cfg, false) // 1x
	clk.Advance(base)
	o.Record(2, "p/a", cfg, false) // 2x
	clk.Advance(2 * base)
	// Healthy traffic for 10x base resets the multiplier.
	clk.Advance(10 * base)
	o.Record(2, "p/a", cfg, true)
	o.Record(2, "p/a", cfg, false)
	clk.Advance(base)
	if o.Ejected("p/a") {
		t.Fatal("multiplier was not reset after a long healthy period")
	}

	// A success shortly after an ejection does not reset it.
	o.Record(2, "p/b", cfg, false) // 1x
	clk.Advance(base)
	o.Record(2, "p/b", cfg, true)
	o.Record(2, "p/b", cfg, false) // 2x
	clk.Advance(base)
	if !o.Ejected("p/b") {
		t.Fatal("multiplier reset too early")
	}
}

func TestOutlierMaxEjectedPercent(t *testing.T) {
	tests := []struct {
		name    string
		size    int
		pct     int
		failing int
		ejected int
	}{
		{"half of two", 2, 50, 2, 1},
		{"half of four", 4, 50, 4, 2},
		{"all allowed", 3, 100, 3, 3},
		{"zero percent never ejects", 4, 0, 4, 0},
		{"single origin pool at 50%", 1, 50, 1, 0},
		{"single origin pool at 100%", 1, 100, 1, 1},
		{"a third of ten", 10, 34, 10, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clk := newFakeClock()
			o := NewOutliers(clk.Now)
			cfg := outlierCfg(2, time.Minute, tt.pct)
			for i := 0; i < tt.failing; i++ {
				fail(o, tt.size, fmt.Sprintf("pool/o%d", i), cfg, 2)
			}
			n := 0
			for i := 0; i < tt.size; i++ {
				if o.Ejected(fmt.Sprintf("pool/o%d", i)) {
					n++
				}
			}
			if n != tt.ejected {
				t.Fatalf("%d ejected, want %d", n, tt.ejected)
			}
		})
	}
}

func TestOutlierCapReleasesWhenEjectionEnds(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	cfg := outlierCfg(2, 10*time.Second, 50)
	fail(o, 2, "p/a", cfg, 2)
	fail(o, 2, "p/b", cfg, 2)
	if !o.Ejected("p/a") || o.Ejected("p/b") {
		t.Fatalf("a=%v b=%v, want only a ejected", o.Ejected("p/a"), o.Ejected("p/b"))
	}
	// Other pools are counted separately.
	fail(o, 2, "q/a", cfg, 2)
	if !o.Ejected("q/a") {
		t.Fatal("cap leaked across pools")
	}
	clk.Advance(10 * time.Second)
	// b kept its streak: its next failure ejects it now that a is back.
	o.Record(2, "p/b", cfg, false)
	if !o.Ejected("p/b") {
		t.Fatal("b not ejected once the cap allowed it")
	}
	if o.Ejected("p/a") {
		t.Fatal("a still ejected")
	}
}

func TestOutlierPoolPrefix(t *testing.T) {
	for in, want := range map[string]string{"pool/a": "pool", "dns:www.example.com/1": "dns:www.example.com", "a/b/c": "a/b", "noslash": "noslash"} {
		if got := poolPrefix(in); got != want {
			t.Errorf("poolPrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOutlierDisabled(t *testing.T) {
	o := NewOutliers(nil)
	fail(o, 2, "p/a", outlierCfg(0, time.Minute, 100), 100)
	if o.Ejected("p/a") {
		t.Fatal("ejected with ConsecutiveFailures=0")
	}
	fail(o, 2, "", outlierCfg(1, time.Minute, 100), 10)
	if o.Ejected("") {
		t.Fatal("empty key ejected")
	}
}

func TestOutlierDefaultBaseEjection(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	fail(o, 1, "p/a", outlierCfg(1, 0, 100), 1)
	clk.Advance(defaultBaseEjection - time.Second)
	if !o.Ejected("p/a") {
		t.Fatal("zero BaseEjection should default to 30s")
	}
	clk.Advance(time.Second)
	if o.Ejected("p/a") {
		t.Fatal("still ejected after the default base ejection")
	}
}

func TestOutlierPrune(t *testing.T) {
	clk := newFakeClock()
	o := NewOutliers(clk.Now)
	cfg := outlierCfg(5, time.Second, 100)
	o.Record(2, "old/a", cfg, false)
	clk.Advance(2 * outlierIdleTTL)
	for i := 0; i < outlierPruneCheckIn; i++ {
		o.Record(2, "new/a", cfg, true)
	}
	if _, ok := o.states.Load("old/a"); ok {
		t.Fatal("idle state was not pruned")
	}
	if _, ok := o.states.Load("new/a"); !ok {
		t.Fatal("active state was pruned")
	}
}

func TestOutlierConcurrent(t *testing.T) {
	o := NewOutliers(nil)
	cfg := outlierCfg(3, time.Minute, 50)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				key := fmt.Sprintf("p/o%d", i%4)
				o.Record(4, key, cfg, (i+g)%5 == 0)
				_ = o.Ejected(key)
			}
		}(g)
	}
	wg.Wait()
	n := 0
	for i := 0; i < 4; i++ {
		if o.Ejected(fmt.Sprintf("p/o%d", i)) {
			n++
		}
	}
	if n > 2 {
		t.Fatalf("%d of 4 ejected, cap is 50%%", n)
	}
}
