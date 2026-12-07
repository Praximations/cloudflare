package edge

import (
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

func TestWatchdogDefaults(t *testing.T) {
	w := NewWatchdog(WatchdogOptions{MaxEdgeErrorRatio: -1}, nil)
	want := WatchdogOptions{Window: 60 * time.Second, MaxPanics: 1, MinRequests: 50, MaxEdgeErrorRatio: 0.05, MaxWindow: 10 * time.Minute}
	if got := w.Options(); got != want {
		t.Fatalf("defaults = %+v, want %+v", got, want)
	}
	// A MaxWindow shorter than the Window means the Window.
	w = NewWatchdog(WatchdogOptions{Window: time.Minute, MaxWindow: time.Second}, nil)
	if got := w.Options().MaxWindow; got != time.Minute {
		t.Fatalf("MaxWindow = %v, want the Window", got)
	}
}

func TestWatchdogVerdicts(t *testing.T) {
	v := configsync.Version{Epoch: "e", Rev: 7}
	opts := WatchdogOptions{Window: time.Minute, MaxPanics: 2, MinRequests: 50, MaxEdgeErrorRatio: 0.05, MaxWindow: 5 * time.Minute}
	tests := []struct {
		name    string
		elapsed time.Duration
		g       configsync.GateMetrics
		want    Verdict
		reason  string // substring
	}{
		{name: "quiet window in progress", elapsed: 10 * time.Second, want: VerdictWatching},
		{name: "panics below the limit", elapsed: 10 * time.Second, g: configsync.GateMetrics{Panics: 1, Requests: 1}, want: VerdictWatching},
		{name: "panics at the limit", elapsed: 10 * time.Second, g: configsync.GateMetrics{Panics: 2, Requests: 2}, want: VerdictRevert, reason: "2 recovered panic(s)"},
		{name: "panics need no minimum of requests", elapsed: 0, g: configsync.GateMetrics{Panics: 5}, want: VerdictRevert, reason: "panic"},
		{name: "error ratio above the limit", elapsed: 10 * time.Second, g: configsync.GateMetrics{Requests: 100, EdgeErrors: 6}, want: VerdictRevert, reason: "6 edge errors in 100 requests"},
		{name: "error ratio at the limit", elapsed: 10 * time.Second, g: configsync.GateMetrics{Requests: 100, EdgeErrors: 5}, want: VerdictWatching},
		{name: "error ratio without MinRequests", elapsed: 10 * time.Second, g: configsync.GateMetrics{Requests: 49, EdgeErrors: 49}, want: VerdictWatching},
		{name: "error ratio at MinRequests", elapsed: 10 * time.Second, g: configsync.GateMetrics{Requests: 50, EdgeErrors: 3}, want: VerdictRevert, reason: "ratio 0.060"},
		{name: "origin 5xx are not edge errors", elapsed: 10 * time.Second, g: configsync.GateMetrics{Requests: 100, Errors5xx: 100}, want: VerdictWatching},
		{name: "clean window", elapsed: time.Minute, g: configsync.GateMetrics{Requests: 1000, EdgeErrors: 10}, want: VerdictGood},
		{name: "quiet window without faults", elapsed: time.Minute, g: configsync.GateMetrics{Requests: 3}, want: VerdictGood},
		{name: "idle window", elapsed: time.Minute, want: VerdictGood},
		// Edge errors (or panics below the limit) on fewer than MinRequests
		// requests: not clean, not enough to judge. The window goes on.
		{name: "errors on too few requests extend the window", elapsed: time.Minute, g: configsync.GateMetrics{Requests: 49, Errors5xx: 49, EdgeErrors: 49}, want: VerdictWatching},
		{name: "a panic below the limit on too few requests extends the window", elapsed: time.Minute, g: configsync.GateMetrics{Requests: 10, Panics: 1}, want: VerdictWatching},
		{name: "extended window judged at MinRequests: revert", elapsed: 3 * time.Minute, g: configsync.GateMetrics{Requests: 50, EdgeErrors: 50}, want: VerdictRevert, reason: "50 edge errors in 50 requests"},
		{name: "extended window judged at MinRequests: good", elapsed: 3 * time.Minute, g: configsync.GateMetrics{Requests: 50, EdgeErrors: 2}, want: VerdictGood},
		{name: "extended window ends inconclusive", elapsed: 5 * time.Minute, g: configsync.GateMetrics{Requests: 10, EdgeErrors: 10}, want: VerdictInconclusive, reason: "10 edge errors and 0 panics in only 10 requests"},
		{name: "fault at the end of the window still reverts", elapsed: 2 * time.Minute, g: configsync.GateMetrics{Panics: 2}, want: VerdictRevert},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			w := NewWatchdog(opts, clock.Now)
			w.Watch(v)
			clock.Advance(tc.elapsed)
			got, reason := w.Check(tc.g)
			if got != tc.want {
				t.Fatalf("verdict = %v (%q), want %v", got, reason, tc.want)
			}
			if !strings.Contains(reason, tc.reason) {
				t.Errorf("reason = %q, want it to contain %q", reason, tc.reason)
			}
			_, _, watching := w.Watching()
			if watching != (got == VerdictWatching) {
				t.Errorf("Watching = %v after verdict %v", watching, got)
			}
			// A verdict alone never marks the revision reverted: the Edge
			// does, once it has reverted away from it.
			if w.Reverted(v) {
				t.Errorf("Reverted = true after verdict %v", got)
			}
			// A decided window stays decided.
			if got != VerdictWatching {
				if again, _ := w.Check(tc.g); again != VerdictIdle {
					t.Errorf("second check = %v, want idle", again)
				}
			}
		})
	}
}

func TestWatchdogIdleAndStop(t *testing.T) {
	clock := newClock()
	w := NewWatchdog(WatchdogOptions{}, clock.Now)
	if got, _ := w.Check(configsync.GateMetrics{Panics: 10}); got != VerdictIdle {
		t.Fatalf("unwatched check = %v, want idle", got)
	}
	v := configsync.Version{Epoch: "e", Rev: 1}
	w.Watch(v)
	clock.Advance(time.Second)
	if got, since, ok := w.Watching(); !ok || got != v || !since.Equal(t0) {
		t.Fatalf("Watching = %v %v %v", got, since, ok)
	}
	w.Stop()
	if got, _ := w.Check(configsync.GateMetrics{Panics: 10}); got != VerdictIdle {
		t.Fatalf("check after Stop = %v, want idle", got)
	}
	if w.Reverted(v) {
		t.Fatal("a stopped window must not count as reverted")
	}
}

func TestWatchdogRememberedRevertsAreBounded(t *testing.T) {
	w := NewWatchdog(WatchdogOptions{}, newClock().Now)
	for i := range maxRevertedVersions + 10 {
		w.MarkReverted(configsync.Version{Epoch: "e", Rev: uint64(i + 1)})
		w.MarkReverted(configsync.Version{Epoch: "e", Rev: uint64(i + 1)}) // once only
	}
	if len(w.reverted) != maxRevertedVersions {
		t.Fatalf("remembered %d reverts, want %d", len(w.reverted), maxRevertedVersions)
	}
	if w.Reverted(configsync.Version{Epoch: "e", Rev: 1}) {
		t.Error("the oldest revert should have been forgotten")
	}
	if !w.Reverted(configsync.Version{Epoch: "e", Rev: maxRevertedVersions + 10}) {
		t.Error("the newest revert must be remembered")
	}
	// Same revision of another epoch is a different config.
	if w.Reverted(configsync.Version{Epoch: "other", Rev: maxRevertedVersions + 10}) {
		t.Error("another epoch's revision is not reverted")
	}
	vs := w.RevertedVersions()
	if len(vs) != maxRevertedVersions || vs[0].Rev != 11 || vs[len(vs)-1].Rev != maxRevertedVersions+10 {
		t.Errorf("RevertedVersions = %v", vs)
	}
}

func TestVerdictString(t *testing.T) {
	for v, want := range map[Verdict]string{VerdictIdle: "idle", VerdictWatching: "watching", VerdictGood: "good", VerdictRevert: "revert", VerdictInconclusive: "inconclusive", Verdict(9): "verdict(9)"} {
		if got := v.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", int(v), got, want)
		}
	}
}
