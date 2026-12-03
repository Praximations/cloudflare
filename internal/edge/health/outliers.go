package health

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const (
	defaultBaseEjection = 30 * time.Second
	maxEjectionFactor   = 10
	// Idle per-origin state is forgotten after outlierIdleTTL (checked at most
	// every outlierPruneEvery), so state for origins removed from the config
	// does not accumulate for the life of the process.
	outlierIdleTTL      = time.Hour
	outlierPruneEvery   = 10 * time.Minute
	outlierPruneCheckIn = 4096 // records between prune-time checks
)

// Outliers is passive health checking ("outlier detection") for one edge
// process. Proxied requests report their outcome with Record; after
// ConsecutiveFailures failures in a row an origin is ejected for
//
//	BaseEjection * min(2^(ejections-1), 10)
//
// unless that would eject more than MaxEjectedPercent of its pool. The
// ejection counter resets once the origin has stayed un-ejected (and
// succeeded) for 10*BaseEjection.
//
// Ejected and the success path of Record are lock-free; a mutex is taken
// only when a failure streak reaches the threshold.
type Outliers struct {
	now func() time.Time

	states sync.Map // origin key -> *outlierState

	mu    sync.Mutex
	pools map[string]map[string]int64 // pool prefix -> origin key -> ejected-until (unix ns)

	records   atomic.Uint64
	lastPrune atomic.Int64 // unix ns
}

type outlierState struct {
	fails        atomic.Int64
	ejections    atomic.Int64
	ejectedUntil atomic.Int64 // unix ns; 0 = never ejected
	lastSeen     atomic.Int64 // unix ns of the last Record
}

// NewOutliers returns an empty tracker. now == nil means time.Now.
func NewOutliers(now func() time.Time) *Outliers {
	if now == nil {
		now = time.Now
	}
	o := &Outliers{now: now, pools: make(map[string]map[string]int64)}
	o.lastPrune.Store(now().UnixNano())
	return o
}

// Ejected reports whether key is currently ejected.
func (o *Outliers) Ejected(key string) bool {
	v, ok := o.states.Load(key)
	if !ok {
		return false
	}
	until := v.(*outlierState).ejectedUntil.Load()
	if until == 0 {
		return false
	}
	return o.now().UnixNano() < until
}

// Record reports the outcome of one request to key, an origin of a pool with
// poolSize origins. ok resets the failure streak. cfg.ConsecutiveFailures <= 0
// disables passive health for the pool.
func (o *Outliers) Record(poolSize int, key string, cfg edgeconfig.Outlier, ok bool) {
	if cfg.ConsecutiveFailures <= 0 || key == "" {
		return
	}
	now := o.now()
	nowNS := now.UnixNano()
	s := o.state(key)
	if s.lastSeen.Load()/int64(time.Second) != nowNS/int64(time.Second) {
		s.lastSeen.Store(nowNS)
	}
	if o.records.Add(1)%outlierPruneCheckIn == 0 {
		o.maybePrune(nowNS)
	}

	if ok {
		if s.fails.Load() != 0 {
			s.fails.Store(0)
		}
		if s.ejections.Load() > 0 {
			until := s.ejectedUntil.Load()
			if nowNS >= until && nowNS-until >= int64(maxEjectionFactor)*int64(baseEjection(cfg)) {
				s.ejections.Store(0)
			}
		}
		return
	}

	if s.fails.Add(1) < int64(cfg.ConsecutiveFailures) {
		return
	}
	if nowNS < s.ejectedUntil.Load() {
		return // already ejected; stragglers that were in flight still fail
	}
	o.tryEject(poolSize, key, cfg, s, nowNS)
}

func (o *Outliers) state(key string) *outlierState {
	if v, ok := o.states.Load(key); ok {
		return v.(*outlierState)
	}
	v, _ := o.states.LoadOrStore(key, &outlierState{})
	return v.(*outlierState)
}

func (o *Outliers) tryEject(poolSize int, key string, cfg edgeconfig.Outlier, s *outlierState, nowNS int64) {
	if poolSize < 1 {
		poolSize = 1
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if nowNS < s.ejectedUntil.Load() {
		return // lost a race with a concurrent ejection of the same origin
	}
	prefix := poolPrefix(key)
	m := o.pools[prefix]
	if m == nil {
		m = make(map[string]int64)
		o.pools[prefix] = m
	}
	others := 0
	for k, until := range m {
		if until <= nowNS {
			delete(m, k)
		} else if k != key {
			others++
		}
	}
	// Cap: never let more than MaxEjectedPercent of the pool be ejected. The
	// failure streak is kept, so the origin is ejected as soon as the cap
	// allows.
	if (others+1)*100 > cfg.MaxEjectedPercent*poolSize {
		return
	}
	n := s.ejections.Add(1)
	factor := int64(maxEjectionFactor)
	if n-1 < 4 { // 2^(n-1) <= 8 < 10
		factor = int64(1) << (n - 1)
	}
	until := nowNS + factor*int64(baseEjection(cfg))
	s.ejectedUntil.Store(until)
	s.fails.Store(0)
	m[key] = until
}

// maybePrune forgets idle, un-ejected origins (e.g. removed from the config).
func (o *Outliers) maybePrune(nowNS int64) {
	last := o.lastPrune.Load()
	if nowNS-last < int64(outlierPruneEvery) || !o.lastPrune.CompareAndSwap(last, nowNS) {
		return
	}
	o.states.Range(func(k, v any) bool {
		s := v.(*outlierState)
		if nowNS-s.lastSeen.Load() > int64(outlierIdleTTL) && nowNS >= s.ejectedUntil.Load() {
			o.states.Delete(k)
		}
		return true
	})
	o.mu.Lock()
	for prefix, m := range o.pools {
		for k, until := range m {
			if until <= nowNS {
				delete(m, k)
			}
		}
		if len(m) == 0 {
			delete(o.pools, prefix)
		}
	}
	o.mu.Unlock()
}

func baseEjection(cfg edgeconfig.Outlier) time.Duration {
	if d := cfg.BaseEjection.D(); d > 0 {
		return d
	}
	return defaultBaseEjection
}

// poolPrefix returns key up to (not including) the last '/'.
func poolPrefix(key string) string {
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		return key[:i]
	}
	return key
}
