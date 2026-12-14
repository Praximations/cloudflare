package security

import (
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Per-zone policy CPU accounting (Options.ZoneCPUShare).
//
// Each zone has a lock-free GCRA account over the time its phases spend
// evaluating: charging d of CPU moves the zone's theoretical arrival time
// (tat) d / (share * GOMAXPROCS) ahead of max(tat, now), and a phase may
// start only while tat is at most the burst ahead of now. A zone using its
// share on average never waits; a zone using more is held back until its
// average is back under the share.
//
// GOMAXPROCS is not fixed: since Go 1.25 (updatemaxprocs) the runtime
// lowers or raises it about once a second when the container's CPU limit
// or the process's CPU affinity changes (an in-place resize, a startup CPU
// boost ending). The limiter re-reads it at every Build and at most once a
// second while phases run (refresh), and resizes the share and the slots
// to it, so a zone keeps its share of the CPUs the edge has now.
//
// The average alone does not bound a zone's CPU at a given moment: it is
// checked before a phase and charged after it, so concurrent long phases
// of one zone could occupy every CPU before the first is charged. Each
// zone therefore also has ceil(share * GOMAXPROCS) evaluation slots (a
// buffered channel): a phase evaluates only while it holds one, waits at
// most the burst for one, and gives it up while it reads the body, calls
// Options.Country or writes a response (a slow client must not hold it). So one zone's rules
// never run on more than its share of the CPUs at once, whatever they
// cost, and the zones of other tenants keep the rest.
//
// The hot path is a few atomic loads and an uncontended channel send
// before a phase, and one compare-and-swap and a channel receive after it;
// the accounts map is touched only by Build and ZoneCPU.

// maxZoneAccounts bounds the accounts carried over between Builds. A
// config with more zones still gives each zone an account, but the extra
// ones start afresh at every Build.
const maxZoneAccounts = 1 << 20

// Persistent throttling (ThrottledZones). A zone's throttled phases at
// most ThrottleStreakGap apart form one streak; a streak ends when the
// zone goes ThrottleStreakGap without one. The gap is ten times the
// default burst: a zone over its share is held back until its average is
// back under it, so under a steady overload it is throttled every few
// hundred milliseconds of its traffic, while a zone that only crosses its
// share in bursts goes seconds between throttled phases. At most
// maxThrottledZones streaks are tracked at once (the oldest-ended are
// dropped first; more zones throttled at once than that still count in
// Stats.ZoneThrottled and ZoneCPU, but are not reported by
// ThrottledZones).
const (
	ThrottleStreakGap = 10 * time.Second
	maxThrottledZones = 1024
)

// zoneCPU is one zone's account.
type zoneCPU struct {
	id        string
	tat       atomic.Int64  // theoretical arrival time, ns since the limiter's epoch
	used      atomic.Int64  // ns of evaluation charged, ever
	throttled atomic.Uint64 // phases failed because the zone was over its share
	// streak and lastThrottle are the limiter times (ns since its epoch)
	// at which the zone's current throttling streak began and of its
	// latest throttled phase (valid once throttled > 0).
	streak, lastThrottle atomic.Int64
	gen                  uint64 // last Build that used the account (limiter.mu)
	// slots is the zone's current slot pool (nil: unbounded, the limit is
	// disabled). When GOMAXPROCS changes, the next phase replaces it with
	// a pool of the new size (slotPool); phases holding a slot of the old
	// one give it back there.
	slots atomic.Pointer[slotPool]
}

// slotPool holds a token per phase of a zone evaluating now; its capacity
// is the limiter's slots when it was made.
type slotPool struct{ c chan struct{} }

// cpuParams are the parameters of the limit for one GOMAXPROCS.
type cpuParams struct {
	procs int // GOMAXPROCS they were computed for
	// scale is the debt, in wall ns, of one ns of evaluation: 1 / (share *
	// GOMAXPROCS). 0 when the limit is disabled (time is still measured).
	scale float64
	// slots is the number of phases of one zone that may evaluate at once:
	// ceil(share * GOMAXPROCS), at least 1 (0: unbounded, the limit is
	// disabled).
	slots int
}

// procsCheckEvery is how often a running limiter re-reads GOMAXPROCS (the
// runtime updates it at most once a second).
const procsCheckEvery = time.Second

// cpuLimiter holds the accounts and the shared parameters.
type cpuLimiter struct {
	now   func() time.Time
	epoch time.Time
	share float64 // the share of the CPUs (not positive: disabled)
	burst int64   // ns
	// wait is the longest a phase waits for a slot (the burst).
	wait time.Duration
	// procs reads GOMAXPROCS (runtime.GOMAXPROCS(0), from NewRuntime).
	procs func() int
	// params are the parameters for the GOMAXPROCS last read; nextCheck
	// is the limiter time (ns since its epoch) of the next read by a
	// running phase (refresh).
	params    atomic.Pointer[cpuParams]
	nextCheck atomic.Int64

	// used is the evaluation time charged to every zone, ever (ns).
	used atomic.Int64

	mu       sync.Mutex
	accounts map[string]*zoneCPU
	// streaks holds the accounts whose throttling streak began recently
	// (at most maxThrottledZones; see ThrottledZones).
	streaks map[*zoneCPU]struct{}
}

// init sets the parameters: share of the CPUs procs reports (disabled
// when not positive) and burst.
func (l *cpuLimiter) init(now func() time.Time, share float64, burst time.Duration, procs func() int) {
	l.now, l.epoch, l.burst, l.accounts, l.streaks = now, now(), int64(burst), map[string]*zoneCPU{}, map[*zoneCPU]struct{}{}
	l.share, l.procs = share, procs
	if share > 0 {
		l.wait = burst
	}
	l.resize()
	l.nextCheck.Store(int64(procsCheckEvery))
}

// resize computes the parameters for the current GOMAXPROCS, if it
// changed. A zone's debt (tat) is kept: it is wall time, paid back at the
// same rate whatever the share; new charges use the new scale.
func (l *cpuLimiter) resize() {
	procs := max(l.procs(), 1)
	if p := l.params.Load(); p != nil && p.procs == procs {
		return
	}
	p := &cpuParams{procs: procs}
	if l.share > 0 {
		p.scale = 1 / (l.share * float64(procs))
		p.slots = max(1, int(math.Ceil(l.share*float64(procs))))
	}
	l.params.Store(p)
}

// refresh re-reads GOMAXPROCS at most once per procsCheckEvery of
// limiter time now (one atomic load otherwise).
func (l *cpuLimiter) refresh(now int64) {
	next := l.nextCheck.Load()
	if now < next || !l.nextCheck.CompareAndSwap(next, now+int64(procsCheckEvery)) {
		return
	}
	l.resize()
}

// clock returns the limiter's time: ns since its epoch (monotonic when
// Options.Now is time.Now).
func (l *cpuLimiter) clock() int64 { return int64(l.now().Sub(l.epoch)) }

// account returns zoneID's account for Build generation gen, carrying it
// over from earlier Builds.
func (l *cpuLimiter) account(zoneID string, gen uint64) *zoneCPU {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.accounts[zoneID]
	if a == nil {
		a = &zoneCPU{id: zoneID}
		if len(l.accounts) < maxZoneAccounts {
			l.accounts[zoneID] = a
		}
	}
	l.pool(a)
	a.gen = gen
	return a
}

// pool returns the zone's slot pool for the current parameters (nil:
// unbounded), replacing a pool of another size: phases holding a slot of
// the old pool give it back there, and the zone's new phases share the
// new one.
func (l *cpuLimiter) pool(a *zoneCPU) *slotPool {
	n := l.params.Load().slots
	if n == 0 {
		return nil
	}
	for {
		s := a.slots.Load()
		if s != nil && cap(s.c) == n {
			return s
		}
		ns := &slotPool{c: make(chan struct{}, n)}
		if a.slots.CompareAndSwap(s, ns) {
			return ns
		}
	}
}

// prune forgets the accounts that neither Build gen nor the one before it
// used (views of both may still serve requests).
func (l *cpuLimiter) prune(gen uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for id, a := range l.accounts {
		if a.gen+1 < gen {
			delete(l.accounts, id)
		}
	}
}

// allow reports whether the zone may start a phase at time now.
func (l *cpuLimiter) allow(a *zoneCPU, now int64) bool {
	return l.params.Load().scale == 0 || a.tat.Load()-now <= l.burst
}

// acquire takes one of the zone's evaluation slots, waiting at most
// l.wait for one to be given back. It returns the pool the slot belongs
// to (nil: unbounded), for release, and reports whether it had to wait
// and whether it got a slot; a phase that got none is not evaluated. The
// wait is real time (a timer), whatever Options.Now.
func (l *cpuLimiter) acquire(a *zoneCPU) (s *slotPool, waited, ok bool) {
	s = l.pool(a)
	if s == nil {
		return nil, false, true
	}
	select {
	case s.c <- struct{}{}:
		return s, false, true
	default:
	}
	t := time.NewTimer(l.wait)
	defer t.Stop()
	select {
	case s.c <- struct{}{}:
		return s, true, true
	case <-t.C:
		return nil, true, false
	}
}

// release gives back a slot of pool s taken by acquire.
func (l *cpuLimiter) release(s *slotPool) {
	if s != nil {
		<-s.c
	}
}

// charge records d of evaluation at time now.
func (l *cpuLimiter) charge(a *zoneCPU, now int64, d time.Duration) {
	if d <= 0 {
		return
	}
	a.used.Add(int64(d))
	l.used.Add(int64(d))
	scale := l.params.Load().scale
	if scale == 0 {
		return
	}
	debt := int64(float64(d) * scale)
	for {
		old := a.tat.Load()
		if a.tat.CompareAndSwap(old, max(old, now)+debt) {
			return
		}
	}
}

// throttledAt records the zone's n-th throttled phase at time now, for
// ThrottledZones: it extends the zone's streak, or begins one (the only
// case that takes the limiter's lock).
func (l *cpuLimiter) throttledAt(a *zoneCPU, n uint64, now int64) {
	for {
		last := a.lastThrottle.Load()
		if n > 1 && now <= last {
			return // a concurrent phase recorded a later time
		}
		if a.lastThrottle.CompareAndSwap(last, now) {
			if n > 1 && now-last <= int64(ThrottleStreakGap) {
				return
			}
			break
		}
	}
	a.streak.Store(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.streaks) >= maxThrottledZones {
		l.dropEndedLocked(now)
	}
	if len(l.streaks) < maxThrottledZones {
		l.streaks[a] = struct{}{}
	}
}

// dropEndedLocked forgets the streaks that ended (no throttled phase for
// ThrottleStreakGap) before now. l.mu held.
func (l *cpuLimiter) dropEndedLocked(now int64) {
	for a := range l.streaks {
		if now-a.lastThrottle.Load() > int64(ThrottleStreakGap) {
			delete(l.streaks, a)
		}
	}
}

// ThrottledZone is a zone whose phases its policy CPU share keeps failing.
type ThrottledZone struct {
	ZoneID string
	// For is how long the current streak has lasted: the time since its
	// first throttled phase (the zone's throttled phases since then were
	// at most ThrottleStreakGap apart, and the latest is at most that
	// old).
	For time.Duration
	// Throttled counts the zone's throttled phases, ever (ZoneCPUStats).
	Throttled uint64
}

// ThrottledZones returns the zones of the latest configs being throttled
// now (a throttled phase within ThrottleStreakGap) for at least minFor,
// sorted by zone ID (at most maxThrottledZones; see ThrottleStreakGap).
// A zone throttled for a while is over its share persistently: its
// traffic (an attack on it, or its own growth) costs more policy CPU than
// its share pays for, and its mitigating phases answer 503 policy_limited
// meanwhile.
func (rt *Runtime) ThrottledZones(minFor time.Duration) []ThrottledZone {
	l := &rt.cpu
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropEndedLocked(now)
	var out []ThrottledZone
	for a := range l.streaks {
		if d := time.Duration(now - a.streak.Load()); d >= minFor && l.accounts[a.id] == a {
			out = append(out, ThrottledZone{ZoneID: a.id, For: d, Throttled: a.throttled.Load()})
		}
	}
	slices.SortFunc(out, func(x, y ThrottledZone) int { return strings.Compare(x.ZoneID, y.ZoneID) })
	return out
}

// ZoneCPUTotal returns the evaluation time charged to all zones since the
// runtime started (the sum of ZoneCPUStats.Used, zones no longer in a
// config included).
func (rt *Runtime) ZoneCPUTotal() time.Duration { return time.Duration(rt.cpu.used.Load()) }

// ZoneCPUStats is the policy CPU account of one zone.
type ZoneCPUStats struct {
	// Used is the time the zone's phases spent evaluating since the zone
	// first appeared in a config (body reads, response writes, Country
	// lookups and waits for a slot excluded).
	Used time.Duration
	// Throttled counts the zone's phases failed without (complete)
	// evaluation because it was over its share or its evaluation slots
	// stayed busy for ZoneCPUBurst.
	Throttled uint64
	// Evaluating is the number of the zone's phases evaluating now with a
	// slot of its current pool (at most its slots, ceil(ZoneCPUShare *
	// GOMAXPROCS); phases that took theirs before GOMAXPROCS changed are
	// not counted).
	Evaluating int
	// Ahead is how far the zone runs ahead of its share now (0 when it is
	// within it); phases fail while it exceeds ZoneCPUBurst.
	Ahead time.Duration
}

// ZoneCPU returns the policy CPU account of a zone of the latest configs,
// and false for a zone the runtime does not track.
func (rt *Runtime) ZoneCPU(zoneID string) (ZoneCPUStats, bool) {
	l := &rt.cpu
	l.mu.Lock()
	a := l.accounts[zoneID]
	l.mu.Unlock()
	if a == nil {
		return ZoneCPUStats{}, false
	}
	st := ZoneCPUStats{
		Used:      time.Duration(a.used.Load()),
		Throttled: a.throttled.Load(),
		Ahead:     time.Duration(max(a.tat.Load()-l.clock(), 0)),
	}
	if s := a.slots.Load(); s != nil {
		st.Evaluating = len(s.c)
	}
	return st, true
}
