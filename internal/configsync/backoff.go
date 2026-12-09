package configsync

import "time"

// BackoffFloorDiv sets the floor of Backoff's jitter: retry n waits at
// least d/BackoffFloorDiv, where d is its exponential bound.
//
// The floor keeps a fleet that lost its control plane from retrying in the
// same instant it failed (a retry at 0 is a retry storm against a control
// plane that fails fast, e.g. while restarting), while still spreading the
// first retry over 90% of its bound: with backoffMin 1s, the first retry
// after a shared disconnect lands uniformly in [100ms, 1s], ten 100ms
// buckets, instead of every edge at exactly 1s (finding F1, replay R7:
// 20 of 20 edges in one bucket).
const BackoffFloorDiv = 10

// Backoff returns the delay before retry number attempt (1-based) against
// the control plane, with "full jitter" over [d/BackoffFloorDiv, d]:
// d = lo * 2^(attempt-1), capped at hi, is the bound, and jitter(n) must
// return a value in [0, n) (math/rand/v2.Int64N; tests inject a seeded or
// fixed source, which makes the delay deterministic).
//
// The bound d is the same as an un-jittered exponential backoff's, so
// spreading the retries never makes one later than d: a control plane that
// is back within the first k bounds is reached by every client within
// lo*(2^k - 1) (lo + 2lo + ... capped at hi). Every retry is jittered,
// the first one included: clients that failed together (a control-plane
// restart cuts every long-poll at once) do not come back together. A nil
// jitter, attempt < 1 or a non-positive lo or hi are treated as no jitter,
// attempt 1 and no delay respectively; a jitter value out of range is
// clamped.
func Backoff(attempt int, lo, hi time.Duration, jitter func(n int64) int64) time.Duration {
	if lo <= 0 || hi <= 0 {
		return 0
	}
	d := min(lo, hi)
	for i := 1; i < attempt && d < hi; i++ {
		if d > hi/2 {
			d = hi
			break
		}
		d *= 2
	}
	floor := d / BackoffFloorDiv
	span := int64(d - floor)
	if span <= 0 || jitter == nil {
		return d
	}
	j := jitter(span + 1)
	j = min(max(j, 0), span)
	return floor + time.Duration(j)
}
