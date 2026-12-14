package connguard

import (
	"sync"
	"time"
)

// Bounds of the refusal tracking behind the conn_limited alarm.
const (
	// LimitedAfter: a listener counts as limited once it has refused
	// connections continuously for this long.
	LimitedAfter = time.Minute
	// LimitedClear: a limited listener stops counting as limited after
	// this long without a refusal.
	LimitedClear = time.Minute
	// LimitedGap: two refusals at most this far apart are continuous
	// ("a refusal in every second", with room for timer jitter).
	LimitedGap = 2 * time.Second
)

// Refusals tracks one listener's refusals: it is limited once refusals
// have come at most LimitedGap apart for LimitedAfter, and stays limited
// until LimitedClear passes without one. A wait for a global slot
// (BeginWait to EndWait) counts as refusing throughout. Times come from
// the caller's clock; a clock going backwards is tolerated. The zero value
// is ready to use; it is safe for concurrent use.
type Refusals struct {
	mu      sync.Mutex
	first   time.Time // start of the current run of refusals
	last    time.Time // the last refusal, or the end of the last wait
	waiting int       // waits in progress
	limited bool
}

// Refuse records a refusal at now.
func (r *Refusals) Refuse(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mark(now)
}

// BeginWait records that the listener started holding a connection until
// a slot frees (a refusal that lasts until EndWait).
func (r *Refusals) BeginWait(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mark(now)
	r.waiting++
}

// EndWait records the end of a wait begun by BeginWait.
func (r *Refusals) EndWait(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting == 0 {
		return
	}
	r.update(now)
	r.waiting--
	if now.After(r.last) {
		r.last = now
	}
}

// Limited reports whether the listener counts as limited at now.
func (r *Refusals) Limited(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.update(now)
	return r.limited
}

// lastAt is the last refusal as of now: now itself during a wait.
func (r *Refusals) lastAt(now time.Time) time.Time {
	if r.waiting > 0 {
		return now
	}
	return r.last
}

// update clears a limited state after LimitedClear without refusals, and
// sets it once the run (through a wait in progress) is long enough.
func (r *Refusals) update(now time.Time) {
	last := r.lastAt(now)
	if last.IsZero() {
		return
	}
	since := max(now.Sub(last), 0)
	if r.limited && since >= LimitedClear {
		r.limited = false
	}
	if !r.limited && since <= LimitedGap && last.Sub(r.first) >= LimitedAfter {
		r.limited = true
	}
}

// mark records a refusal at now: it extends the current run, or starts a
// new one after a gap longer than LimitedGap.
func (r *Refusals) mark(now time.Time) {
	r.update(now)
	if r.last.IsZero() || (r.waiting == 0 && now.Sub(r.last) > LimitedGap) {
		r.first = now
	}
	if now.After(r.last) {
		r.last = now
	}
	r.update(now)
}
