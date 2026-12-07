package edge

import (
	"fmt"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// WatchdogOptions configure the local watchdog (D3, O3). Zero values select
// the defaults.
type WatchdogOptions struct {
	// Window is how long a newly applied revision is watched. Default 60s.
	Window time.Duration
	// MaxPanics reverts once the watched generation has recovered this many
	// panics. Default 1.
	MaxPanics uint64
	// MinRequests is the number of requests needed before the edge-error
	// ratio is judged. Default 50.
	MinRequests uint64
	// MaxEdgeErrorRatio reverts when edge_errors/requests exceeds it (with
	// at least MinRequests requests). Default 0.05.
	MaxEdgeErrorRatio float64
}

// Watchdog defaults.
const (
	DefaultWatchdogWindow      = 60 * time.Second
	DefaultWatchdogMaxPanics   = 1
	DefaultWatchdogMinRequests = 50
	DefaultMaxEdgeErrorRatio   = 0.05

	// maxRevertedVersions bounds the revisions the watchdog remembers as
	// reverted (never re-applied automatically).
	maxRevertedVersions = 64
)

func (o WatchdogOptions) withDefaults() WatchdogOptions {
	if o.Window <= 0 {
		o.Window = DefaultWatchdogWindow
	}
	if o.MaxPanics == 0 {
		o.MaxPanics = DefaultWatchdogMaxPanics
	}
	if o.MinRequests == 0 {
		o.MinRequests = DefaultWatchdogMinRequests
	}
	if !(o.MaxEdgeErrorRatio > 0) { // also NaN
		o.MaxEdgeErrorRatio = DefaultMaxEdgeErrorRatio
	}
	return o
}

// Verdict is the outcome of a watchdog check.
type Verdict int

const (
	// VerdictIdle: no revision is being watched.
	VerdictIdle Verdict = iota
	// VerdictWatching: the window is open and no limit was crossed.
	VerdictWatching
	// VerdictGood: the window ended clean; the revision is good. The
	// watchdog stops watching it.
	VerdictGood
	// VerdictRevert: a limit was crossed; the revision must be reverted. The
	// watchdog stops watching it and remembers it as reverted.
	VerdictRevert
)

func (v Verdict) String() string {
	switch v {
	case VerdictIdle:
		return "idle"
	case VerdictWatching:
		return "watching"
	case VerdictGood:
		return "good"
	case VerdictRevert:
		return "revert"
	}
	return fmt.Sprintf("verdict(%d)", int(v))
}

// Watchdog decides whether a newly applied revision is healthy. It is a
// pure state machine over the counters it is given and an injected clock;
// the Edge owns the counters and acts on the verdicts. It is not safe for
// concurrent use (the Edge serialises it).
type Watchdog struct {
	o   WatchdogOptions
	now func() time.Time

	active bool
	ver    configsync.Version
	start  time.Time

	reverted []configsync.Version // FIFO, bounded by maxRevertedVersions
}

// NewWatchdog returns an idle watchdog with defaults applied to o. now nil
// means time.Now.
func NewWatchdog(o WatchdogOptions, now func() time.Time) *Watchdog {
	if now == nil {
		now = time.Now
	}
	return &Watchdog{o: o.withDefaults(), now: now}
}

// Options returns the effective options (defaults applied).
func (w *Watchdog) Options() WatchdogOptions { return w.o }

// Watch starts a window for v now, replacing any window in progress.
func (w *Watchdog) Watch(v configsync.Version) {
	w.active, w.ver, w.start = true, v, w.now()
}

// Stop ends the window in progress without a verdict.
func (w *Watchdog) Stop() { w.active = false }

// Watching returns the revision being watched and when its window started.
func (w *Watchdog) Watching() (v configsync.Version, since time.Time, ok bool) {
	return w.ver, w.start, w.active
}

// Check judges the watched revision from g, its counters since it was
// applied. Limits are checked before the window's end, so a fault seen at
// the last moment still reverts. VerdictGood and VerdictRevert end the
// window; VerdictRevert also remembers the revision (see Reverted). The
// reason is set for VerdictRevert.
func (w *Watchdog) Check(g configsync.GateMetrics) (Verdict, string) {
	if !w.active {
		return VerdictIdle, ""
	}
	reason := ""
	switch {
	case g.Panics >= w.o.MaxPanics:
		reason = fmt.Sprintf("watchdog: %d recovered panic(s) within %s of applying revision %d (limit %d)",
			g.Panics, w.o.Window, w.ver.Rev, w.o.MaxPanics)
	case g.Requests >= w.o.MinRequests && float64(g.EdgeErrors) > w.o.MaxEdgeErrorRatio*float64(g.Requests):
		reason = fmt.Sprintf("watchdog: %d edge errors in %d requests (ratio %.3f > %.3f) within %s of applying revision %d",
			g.EdgeErrors, g.Requests, float64(g.EdgeErrors)/float64(g.Requests), w.o.MaxEdgeErrorRatio, w.o.Window, w.ver.Rev)
	}
	if reason != "" {
		w.active = false
		w.remember(w.ver)
		return VerdictRevert, reason
	}
	if w.now().Sub(w.start) >= w.o.Window {
		w.active = false
		return VerdictGood, ""
	}
	return VerdictWatching, ""
}

// Reverted reports whether v was reverted by this watchdog; such a revision
// is never re-applied automatically (another revision or epoch is).
func (w *Watchdog) Reverted(v configsync.Version) bool {
	for _, r := range w.reverted {
		if r == v {
			return true
		}
	}
	return false
}

func (w *Watchdog) remember(v configsync.Version) {
	if w.Reverted(v) {
		return
	}
	if len(w.reverted) >= maxRevertedVersions {
		w.reverted = append(w.reverted[:0], w.reverted[1:]...)
	}
	w.reverted = append(w.reverted, v)
}
