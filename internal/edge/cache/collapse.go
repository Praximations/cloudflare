package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// outcome is how a flight's origin fetch ended, as seen by its waiters.
type outcome int

const (
	outcomeNone        outcome = iota // nothing stored (aborted, incomplete, not storable this time)
	outcomeStored                     // an entry was stored: waiters serve it
	outcomeUncacheable                // the response is not cacheable: stop collapsing the key for a while
	outcomeFailed                     // the origin failed: waiters may serve stale-if-error
)

// flight is one origin fetch that concurrent requests for the same key wait
// on instead of each going to the origin.
type flight struct {
	done     chan struct{}
	deadline time.Time    // real time after which nobody waits on this flight
	outcome  outcome      // set before done is closed
	waiters  atomic.Int32 // requests currently waiting (observability, tests)
}

// flightGroup tracks in-flight fetches per key (singleflight-style) and keys
// recently found uncacheable, for which collapsing would only serialise
// requests ("hit-for-pass").
type flightGroup struct {
	mu         sync.Mutex
	m          map[string]*flight
	noCollapse map[string]time.Time // key -> until
}

// join returns the flight for key. leader reports that the caller must
// fetch and then finish the flight; otherwise the caller waits on it. A nil
// flight means collapsing is off for key right now. now is the cache clock
// (for the no-collapse memo); waiting is bounded in real time: a flight is
// joinable for timeout after its leader started, and a later request
// replaces an overdue flight and leads a new one, so a stuck origin fetch
// never makes every request wait.
func (g *flightGroup) join(key string, now time.Time, timeout time.Duration) (f *flight, leader bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if until, ok := g.noCollapse[key]; ok {
		if now.Before(until) {
			return nil, false
		}
		delete(g.noCollapse, key)
	}
	real := time.Now()
	if f := g.m[key]; f != nil && real.Before(f.deadline) {
		f.waiters.Add(1)
		return f, false
	}
	if g.m == nil {
		g.m = make(map[string]*flight)
	}
	f = &flight{done: make(chan struct{}), deadline: real.Add(timeout)}
	g.m[key] = f
	return f, true
}

// finish ends f with outcome o and wakes its waiters. outcomeUncacheable
// also records that the key's response is not cacheable, so the next
// concurrent requests do not wait on each other. Finishing a flight twice,
// or one that was replaced after its deadline, is a no-op (its waiters gave
// up at the deadline).
func (g *flightGroup) finish(key string, f *flight, o outcome, now time.Time) {
	g.mu.Lock()
	if g.m[key] != f {
		g.mu.Unlock()
		return
	}
	delete(g.m, key)
	if o == outcomeUncacheable {
		if g.noCollapse == nil || len(g.noCollapse) >= maxNoCollapse {
			g.noCollapse = make(map[string]time.Time) // bounded: start over
		}
		g.noCollapse[key] = now.Add(noCollapseTTL)
	} else if g.noCollapse != nil {
		delete(g.noCollapse, key)
	}
	f.outcome = o
	g.mu.Unlock()
	close(f.done)
}

// wait blocks until f finishes, its deadline passes or ctx ends. It reports
// whether f finished.
func (f *flight) wait(ctx context.Context) bool {
	defer f.waiters.Add(-1)
	t := time.NewTimer(time.Until(f.deadline))
	defer t.Stop()
	select {
	case <-f.done:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}
