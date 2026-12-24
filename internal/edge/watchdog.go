package edge

import (
	"fmt"
	"slices"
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
	// MaxWindow bounds how long a window is extended past Window when it
	// saw edge errors or panics but fewer than MinRequests requests: too
	// little evidence to judge the ratio, and too much to call the window
	// clean. The window goes on until MinRequests is reached (then the
	// ratio decides) or MaxWindow has passed (then the verdict is
	// inconclusive: the revision is neither reverted nor marked good).
	// Default 10*Window; values below Window mean Window.
	MaxWindow time.Duration
}

// Watchdog defaults.
const (
	DefaultWatchdogWindow      = 60 * time.Second
	DefaultWatchdogMaxPanics   = 1
	DefaultWatchdogMinRequests = 50
	DefaultMaxEdgeErrorRatio   = 0.05
	// DefaultWatchdogMaxWindowFactor: MaxWindow defaults to this many
	// Windows.
	DefaultWatchdogMaxWindowFactor = 10

	// maxRevertedVersions bounds the revisions the watchdog remembers as
	// reverted (see Watchdog.Reverted).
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
	if o.MaxWindow <= 0 {
		o.MaxWindow = DefaultWatchdogMaxWindowFactor * o.Window
	}
	o.MaxWindow = max(o.MaxWindow, o.Window)
	return o
}

// Verdict is the outcome of a watchdog check.
type Verdict int

const (
	// VerdictIdle: no revision is being watched.
	VerdictIdle Verdict = iota
	// VerdictWatching: the window is open and no limit was crossed.
	VerdictWatching
	// VerdictGood: the window ended clean (no edge error and no panic, or
	// at least MinRequests requests within the limits); the revision is
	// good. The watchdog stops watching it.
	VerdictGood
	// VerdictRevert: a limit was crossed; the revision must be reverted if
	// there is something to revert to. The watchdog stops watching it. It
	// does not remember the revision as reverted: the Edge does, with
	// MarkReverted, once it has actually reverted away from it.
	VerdictRevert
	// VerdictInconclusive: MaxWindow passed with edge errors or panics on
	// fewer than MinRequests requests. The revision is neither reverted nor
	// good; the watchdog stops watching it.
	VerdictInconclusive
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
	case VerdictInconclusive:
		return "inconclusive"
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
// applied. Limits are checked first, so a fault seen at the last moment
// still reverts. At the end of Window the revision is good if the window
// was clean: no edge error and no panic, or at least MinRequests requests
// (whose ratio was within the limit). Edge errors or panics on fewer
// requests are too little evidence either way: the window is extended
// until MinRequests is reached or MaxWindow has passed (inconclusive).
// VerdictGood, VerdictRevert and VerdictInconclusive end the window. The
// reason is set for VerdictRevert and VerdictInconclusive.
func (w *Watchdog) Check(g configsync.GateMetrics) (Verdict, string) {
	if !w.active {
		return VerdictIdle, ""
	}
	elapsed := w.now().Sub(w.start)
	switch {
	case g.Panics >= w.o.MaxPanics:
		w.active = false
		return VerdictRevert, fmt.Sprintf("watchdog: %d recovered panic(s) within %s of applying revision %d (limit %d)",
			g.Panics, elapsed.Round(time.Millisecond), w.ver.Rev, w.o.MaxPanics)
	case g.Requests >= w.o.MinRequests && float64(g.EdgeErrors) > w.o.MaxEdgeErrorRatio*float64(g.Requests):
		w.active = false
		return VerdictRevert, fmt.Sprintf("watchdog: %d edge errors in %d requests (ratio %.3f > %.3f) within %s of applying revision %d",
			g.EdgeErrors, g.Requests, float64(g.EdgeErrors)/float64(g.Requests), w.o.MaxEdgeErrorRatio, elapsed.Round(time.Millisecond), w.ver.Rev)
	case elapsed < w.o.Window:
		return VerdictWatching, ""
	case (g.EdgeErrors == 0 && g.Panics == 0) || g.Requests >= w.o.MinRequests:
		w.active = false
		return VerdictGood, ""
	case elapsed < w.o.MaxWindow:
		return VerdictWatching, ""
	}
	w.active = false
	return VerdictInconclusive, fmt.Sprintf("watchdog: %d edge errors and %d panics in only %d requests (fewer than %d) within %s of applying revision %d: not judged, not marked good",
		g.EdgeErrors, g.Panics, g.Requests, w.o.MinRequests, elapsed.Round(time.Millisecond), w.ver.Rev)
}

// Reverted reports whether v was marked reverted; such a revision is not
// re-applied automatically (another revision or epoch is) while the edge
// runs a config.
func (w *Watchdog) Reverted(v configsync.Version) bool {
	return slices.Contains(w.reverted, v)
}

// MarkReverted remembers v as reverted: the Edge calls it once it has
// reverted away from v (not for a verdict it could not act on), and to
// restore the revisions reverted before a restart. At most the last
// maxRevertedVersions revisions are remembered.
func (w *Watchdog) MarkReverted(v configsync.Version) {
	if w.Reverted(v) {
		return
	}
	if len(w.reverted) >= maxRevertedVersions {
		w.reverted = append(w.reverted[:0], w.reverted[1:]...)
	}
	w.reverted = append(w.reverted, v)
}

// Forget undoes MarkReverted(v): the Edge calls it when it runs v again.
func (w *Watchdog) Forget(v configsync.Version) {
	w.reverted = slices.DeleteFunc(w.reverted, func(r configsync.Version) bool { return r == v })
}

// RevertedVersions returns the remembered reverted revisions, oldest first.
func (w *Watchdog) RevertedVersions() []configsync.Version {
	return slices.Clone(w.reverted)
}
