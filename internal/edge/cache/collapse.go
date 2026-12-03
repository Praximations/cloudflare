package cache

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// flight is one origin fetch that concurrent requests for the same key wait
// on instead of each going to the origin.
type flight struct {
	done    chan struct{}
	stored  bool         // set before done is closed: the leader stored an entry
	waiters atomic.Int32 // requests currently waiting (observability, tests)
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
// flight means collapsing is off for key right now.
func (g *flightGroup) join(key string, now time.Time) (f *flight, leader bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if until, ok := g.noCollapse[key]; ok {
		if now.Before(until) {
			return nil, false
		}
		delete(g.noCollapse, key)
	}
	if f := g.m[key]; f != nil {
		f.waiters.Add(1)
		return f, false
	}
	if g.m == nil {
		g.m = make(map[string]*flight)
	}
	f = &flight{done: make(chan struct{})}
	g.m[key] = f
	return f, true
}

// finish ends f and wakes its waiters. noCollapse records that the key's
// response is not cacheable, so the next concurrent requests do not wait.
// Finishing a flight twice is a no-op.
func (g *flightGroup) finish(key string, f *flight, stored, noCollapse bool, now time.Time) {
	g.mu.Lock()
	if g.m[key] != f {
		g.mu.Unlock()
		return
	}
	delete(g.m, key)
	if noCollapse {
		if g.noCollapse == nil || len(g.noCollapse) >= maxNoCollapse {
			g.noCollapse = make(map[string]time.Time) // bounded: start over
		}
		g.noCollapse[key] = now.Add(noCollapseTTL)
	} else if g.noCollapse != nil {
		delete(g.noCollapse, key)
	}
	f.stored = stored
	g.mu.Unlock()
	close(f.done)
}

// wait blocks until f finishes, the timeout passes or ctx ends. It reports
// whether f finished.
func (f *flight) wait(ctx context.Context, timeout time.Duration) bool {
	defer f.waiters.Add(-1)
	t := time.NewTimer(timeout)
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
