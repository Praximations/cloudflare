// Package ratelimit implements the edge's local rate-limit counters: one
// bounded table of sliding-window counters per rate-limit rule.
//
// A counter estimates the request rate of one key with two fixed windows of
// the rule's period: the current window's count plus the previous window's
// count weighted by how much of the previous window still overlaps the
// sliding window ending now. A request is limited when the estimate,
// including the request itself, exceeds the rule's limit. A limited key
// stays mitigated until the rule's timeout has passed (or, without a
// timeout, until the sliding window allows a request again); limited
// requests are not counted, so the estimate decays while a key is mitigated.
//
// Tables are bounded: each holds at most MaxKeys keys and all tables of a
// Registry share MaxTotalKeys. Room is made, in this order, by
//
//   - expiring idle keys: a key whose both windows have slid out and that is
//     not mitigated is equivalent to an absent key, so dropping it loses
//     nothing (checked at the least recently used end of the shard on every
//     insert);
//   - evicting the least recently used key of the table itself when the
//     table is full, or when the registry is full and the table holds at
//     least its fair share (MaxTotalKeys divided by the registered tables);
//   - when the registry is full and the table is under its share, evicting
//     a key of the largest table.
//
// So every table is guaranteed its share and one tenant flooding its own
// tables cannot make another tenant's limits fail open; at worst it churns
// its own keys. A key is untracked (not limited, counted in Stats.Untracked)
// only if no victim shard could be locked without waiting and the small
// overshoot allowance of the total bound is used up.
//
// Windows are aligned to the Unix epoch, so every edge and every config
// revision agree on window boundaries, and keys are hashes of the rule's
// characteristic values, so a table can be shared by snapshot revisions N
// and N-1 as long as the rule's parameters are unchanged.
package ratelimit

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults.
const (
	DefaultMaxKeys      = 100_000   // keys per table
	DefaultMaxTotalKeys = 1_000_000 // keys across all tables of a registry
	nShards             = 16
	maxExpirePerInsert  = 2 // idle keys dropped per insert
	maxExpireScan       = 4 // entries examined per insert
)

// Key identifies one counter: a SHA-256 over the characteristic values (see
// KeyBuilder).
type Key [32]byte

// KeyBuilder hashes characteristic values into a Key. Each value is
// length-prefixed and an unknown value hashes as a distinct marker, so no two
// different value sequences share a key. The zero value is not usable; call
// NewKeyBuilder.
type KeyBuilder struct {
	h hash.Hash
}

// NewKeyBuilder returns an empty KeyBuilder.
func NewKeyBuilder() *KeyBuilder {
	b := &KeyBuilder{h: sha256.New()}
	b.h.Write([]byte("edge-ratelimit-key-v1\x00"))
	return b
}

// Add appends a known value.
func (b *KeyBuilder) Add(v string) {
	var hdr [5]byte
	hdr[0] = 1
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(v)))
	b.h.Write(hdr[:])
	b.h.Write([]byte(v))
}

// AddUnknown appends the marker of an unknown value.
func (b *KeyBuilder) AddUnknown() { b.h.Write([]byte{0}) }

// Sum returns the key.
func (b *KeyBuilder) Sum() Key {
	var k Key
	copy(k[:], b.h.Sum(nil))
	return k
}

// Config parameterises a table.
type Config struct {
	Period   time.Duration // counting window; > 0
	Requests int           // allowed per Period per key; >= 1
	Timeout  time.Duration // mitigation duration; 0 = until the window allows again
}

func (c Config) valid() bool { return c.Period > 0 && c.Requests >= 1 && c.Timeout >= 0 }

// Options configures a Registry. Zero values select the defaults.
type Options struct {
	MaxKeys      int // per table
	MaxTotalKeys int // across all tables
}

// Stats are registry-wide counters.
type Stats struct {
	Tables    int    // tables currently registered
	Keys      int64  // keys tracked by registered tables
	Evictions uint64 // keys evicted to make room
	Expired   uint64 // idle keys dropped
	Untracked uint64 // hits that could not be tracked (fail open)
	Limited   uint64 // hits answered as limited
}

// overshootSlack is how far beyond MaxTotalKeys inserts may go when no
// victim could be locked without waiting.
func overshootSlack(maxTotal int) int64 { return int64(max(nShards, maxTotal/64)) }

// Registry owns the tables of a process. Tables outlive config snapshots:
// a build acquires the tables of its rules by stable ID, and Prune forgets
// the tables no recent build acquired.
//
// Lock order: Registry.mu is never held while a shard lock is taken; a
// shard lock is held while another table's shard is only ever TryLocked.
type Registry struct {
	opts Options

	mu     sync.Mutex
	tables map[string]*Table
	gen    uint64

	list   atomic.Pointer[[]*Table] // registered tables (copy on write under mu)
	victim atomic.Pointer[Table]    // hint: a table over its share
	cursor atomic.Uint32            // rotates the first shard tried on a victim

	total     atomic.Int64 // keys in registered tables
	evictions atomic.Uint64
	expired   atomic.Uint64
	untracked atomic.Uint64
	limited   atomic.Uint64
}

// NewRegistry returns an empty registry.
func NewRegistry(o Options) *Registry {
	if o.MaxKeys <= 0 {
		o.MaxKeys = DefaultMaxKeys
	}
	if o.MaxTotalKeys <= 0 {
		o.MaxTotalKeys = DefaultMaxTotalKeys
	}
	g := &Registry{opts: o, tables: make(map[string]*Table)}
	g.list.Store(&[]*Table{})
	return g
}

// NextGen starts a new build generation and returns it.
func (g *Registry) NextGen() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gen++
	return g.gen
}

// Acquire returns the table registered under id, creating it if needed, and
// marks it as used by generation gen. ok is false when c is invalid.
//
// id must identify the rule and every parameter that changes how it
// counts, so that a changed rule gets a fresh table.
func (g *Registry) Acquire(gen uint64, id string, c Config) (t *Table, ok bool) {
	if !c.valid() {
		return nil, false
	}
	var old *Table
	g.mu.Lock()
	t = g.tables[id]
	if t == nil || t.cfg != c {
		old = t
		t = newTable(g, c)
		g.tables[id] = t
		g.publishLocked()
	}
	if gen > t.gen {
		t.gen = gen
	}
	g.mu.Unlock()
	if old != nil {
		old.detach()
	}
	return t, true
}

// Prune forgets the tables that were not acquired by generation gen or the
// generation before it, so tables of revision N-1 survive one more build.
// Views that still hold a pruned table keep using it; its keys no longer
// count against MaxTotalKeys.
func (g *Registry) Prune(gen uint64) {
	var gone []*Table
	g.mu.Lock()
	for id, t := range g.tables {
		if t.gen+1 < gen {
			gone = append(gone, t)
			delete(g.tables, id)
		}
	}
	if len(gone) > 0 {
		g.publishLocked()
	}
	g.mu.Unlock()
	for _, t := range gone {
		t.detach()
	}
}

// publishLocked republishes the list of registered tables (g.mu held).
func (g *Registry) publishLocked() {
	l := make([]*Table, 0, len(g.tables))
	for _, t := range g.tables {
		l = append(l, t)
	}
	g.list.Store(&l)
}

// Stats returns the registry counters.
func (g *Registry) Stats() Stats {
	return Stats{
		Tables:    len(*g.list.Load()),
		Keys:      g.total.Load(),
		Evictions: g.evictions.Load(),
		Expired:   g.expired.Load(),
		Untracked: g.untracked.Load(),
		Limited:   g.limited.Load(),
	}
}

// share is a registered table's fair share of MaxTotalKeys.
func (g *Registry) share() int64 {
	n := max(1, len(*g.list.Load()))
	return max(1, int64(g.opts.MaxTotalKeys/n))
}

// largest returns a registered table holding more than share keys (the
// largest one, found by a scan when the cached hint no longer qualifies),
// or nil if there is none.
func (g *Registry) largest(share int64) *Table {
	if h := g.victim.Load(); h != nil && !h.gone.Load() && h.n.Load() > share {
		return h
	}
	var best *Table
	for _, t := range *g.list.Load() {
		if !t.gone.Load() && (best == nil || t.n.Load() > best.n.Load()) {
			best = t
		}
	}
	if best == nil || best.n.Load() <= share {
		return nil
	}
	g.victim.Store(best)
	return best
}

// reserve takes one slot of MaxTotalKeys; false when the registry is full.
func (g *Registry) reserve() bool {
	for {
		cur := g.total.Load()
		if cur >= int64(g.opts.MaxTotalKeys) {
			return false
		}
		if g.total.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// Table is the counter table of one rule.
type Table struct {
	reg      *Registry
	cfg      Config
	gen      uint64 // guarded by reg.mu
	perShard int
	n        atomic.Int64 // keys held
	gone     atomic.Bool  // detached from the registry
	shards   [nShards]shard
}

type shard struct {
	mu       sync.Mutex
	m        map[Key]*entry
	head     *entry // most recently used
	tail     *entry // least recently used
	detached bool   // the table left the registry: keys are not in reg.total
}

type entry struct {
	key          Key
	idx          int64 // window index (unix nanos / period)
	cur, prev    float64
	blockedUntil int64 // unix nanos; 0 = not mitigated
	newer, older *entry
}

func newTable(reg *Registry, c Config) *Table {
	t := &Table{reg: reg, cfg: c, perShard: max(1, (reg.opts.MaxKeys+nShards-1)/nShards)}
	for i := range t.shards {
		t.shards[i].m = make(map[Key]*entry)
	}
	return t
}

// Config returns the table's parameters.
func (t *Table) Config() Config { return t.cfg }

// Len returns the number of keys tracked.
func (t *Table) Len() int {
	n := 0
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// detach removes the table's keys from the registry total; later inserts
// are not accounted there either.
func (t *Table) detach() {
	t.gone.Store(true)
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		if !s.detached {
			s.detached = true
			t.reg.total.Add(-int64(len(s.m)))
		}
		s.mu.Unlock()
	}
}

// Result is the outcome of one Hit.
type Result struct {
	// Limited reports that the request is over the limit (or the key is
	// mitigated) and must be mitigated.
	Limited bool
	// RetryAfter is how long the key stays limited if it sends nothing
	// more (when Limited).
	RetryAfter time.Duration
	// Count is the estimated number of requests in the sliding window,
	// including this one when it was counted.
	Count float64
	// Tracked is false when the key could not be stored; the request is
	// then not limited (fail open).
	Tracked bool
}

// Hit counts one request of key at time now and reports whether it is over
// the limit.
func (t *Table) Hit(k Key, now time.Time) Result {
	s := &t.shards[k[0]%nShards]
	nowN := now.UnixNano()
	period := int64(t.cfg.Period)
	idx := floorDiv(nowN, period)

	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[k]
	if e == nil {
		e = t.insert(s, k, idx, nowN)
		if e == nil {
			t.reg.untracked.Add(1)
			return Result{}
		}
	} else {
		s.touch(e)
	}
	e.roll(idx)

	if e.blockedUntil > nowN {
		t.reg.limited.Add(1)
		return Result{Limited: true, RetryAfter: time.Duration(e.blockedUntil - nowN), Count: e.estimate(nowN, period), Tracked: true}
	}
	e.blockedUntil = 0
	est := e.estimate(nowN, period)
	limit := float64(t.cfg.Requests)
	if est+1 > limit+1e-9 {
		t.reg.limited.Add(1)
		var retry time.Duration
		if t.cfg.Timeout > 0 {
			e.blockedUntil = nowN + int64(t.cfg.Timeout)
			retry = t.cfg.Timeout
		} else {
			retry = e.untilAllowed(nowN, period, limit)
		}
		return Result{Limited: true, RetryAfter: retry, Count: est, Tracked: true}
	}
	e.cur++
	return Result{Count: est + 1, Tracked: true}
}

// insert adds a new entry for k to shard s (locked). See the package
// documentation for how room is made. It returns nil when the key cannot be
// tracked.
func (t *Table) insert(s *shard, k Key, idx, nowN int64) *entry {
	g := t.reg
	t.expire(s, idx, nowN)
	switch {
	case len(s.m) >= t.perShard:
		s.evict(t) // the slot in the totals is reused
	case s.detached || g.reserve():
	case g.makeRoom(t, s):
		// A registered key was evicted: its slot in the totals is reused.
	case g.total.Load() < int64(g.opts.MaxTotalKeys)+overshootSlack(g.opts.MaxTotalKeys):
		g.total.Add(1)
	default:
		return nil
	}
	e := &entry{key: k, idx: idx}
	s.m[k] = e
	s.pushFront(e)
	t.n.Add(1)
	return e
}

// expire drops idle entries at the least recently used end of shard s
// (locked): both windows slid out and not mitigated. A mitigated entry
// found there is moved to the front so idle entries behind it are reached.
func (t *Table) expire(s *shard, idx, nowN int64) {
	dropped := 0
	for range maxExpireScan {
		e := s.tail
		if e == nil || e.idx >= idx-1 {
			return
		}
		if e.blockedUntil > nowN {
			s.touch(e)
			continue
		}
		s.remove(t, e)
		t.reg.expired.Add(1)
		if !s.detached {
			t.reg.total.Add(-1)
		}
		if dropped++; dropped == maxExpirePerInsert {
			return
		}
	}
}

// makeRoom frees one slot of the registry's total for table t, whose shard
// held is locked, by evicting a least recently used key: of t itself when t
// holds at least its share, else of the largest table. It reports whether a
// registered (accounted) key was evicted.
func (g *Registry) makeRoom(t *Table, held *shard) bool {
	share := g.share()
	victim := t
	if t.n.Load() < share {
		if l := g.largest(share); l != nil {
			victim = l
		}
	}
	if victim == t && held.tail != nil {
		held.evict(t)
		return true // held is not detached (checked by the caller)
	}
	start := int(g.cursor.Add(1))
	for pass := 0; pass < 2; pass++ {
		for i := range nShards {
			vs := &victim.shards[(start+i)%nShards]
			if vs == held {
				continue
			}
			if !vs.mu.TryLock() {
				continue
			}
			ok := vs.tail != nil && !vs.detached
			if ok {
				vs.evict(victim)
			}
			vs.mu.Unlock()
			if ok {
				return true
			}
		}
	}
	return false
}

// evict drops the least recently used entry of shard s (locked, non-empty)
// of table t.
func (s *shard) evict(t *Table) {
	s.remove(t, s.tail)
	t.reg.evictions.Add(1)
}

func (s *shard) remove(t *Table, e *entry) {
	s.unlink(e)
	delete(s.m, e.key)
	t.n.Add(-1)
}

func (s *shard) pushFront(e *entry) {
	e.older, e.newer = s.head, nil
	if s.head != nil {
		s.head.newer = e
	}
	s.head = e
	if s.tail == nil {
		s.tail = e
	}
}

func (s *shard) unlink(e *entry) {
	if e.newer != nil {
		e.newer.older = e.older
	} else {
		s.head = e.older
	}
	if e.older != nil {
		e.older.newer = e.newer
	} else {
		s.tail = e.newer
	}
	e.newer, e.older = nil, nil
}

func (s *shard) touch(e *entry) {
	if s.head == e {
		return
	}
	s.unlink(e)
	s.pushFront(e)
}

// roll advances the entry to window idx.
func (e *entry) roll(idx int64) {
	switch {
	case idx == e.idx:
	case idx == e.idx+1:
		e.prev, e.cur, e.idx = e.cur, 0, idx
	case idx > e.idx:
		e.prev, e.cur, e.idx = 0, 0, idx
	default:
		// The clock went backwards: keep counting in the newer window.
	}
}

// weight is the share of the previous window still inside the sliding
// window ending at nowN.
func (e *entry) weight(nowN, period int64) float64 {
	elapsed := nowN - e.idx*period
	if elapsed < 0 {
		elapsed = 0
	}
	w := 1 - float64(elapsed)/float64(period)
	return math.Max(0, math.Min(1, w))
}

func (e *entry) estimate(nowN, period int64) float64 {
	return e.prev*e.weight(nowN, period) + e.cur
}

// untilAllowed is how long, without further requests, until one more
// request fits: the smallest wait after which the estimate plus one is
// within limit.
func (e *entry) untilAllowed(nowN, period int64, limit float64) time.Duration {
	ws := e.idx * period
	room := limit - 1 // the estimate must drop to room
	p := float64(period)
	var at float64 // nanoseconds since ws
	switch {
	case e.cur <= room && e.prev > 0:
		// Within the current window, as the previous window slides out.
		at = p * (1 - (room-e.cur)/e.prev)
	case e.cur <= room:
		at = float64(nowN - ws)
	default:
		// After the rollover the current count becomes the previous one.
		at = p + p*(1-room/e.cur)
	}
	wait := time.Duration(math.Ceil(at)) - time.Duration(nowN-ws)
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return wait
}

// floorDiv is a/b rounded towards negative infinity (b > 0).
func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && a < 0 {
		q--
	}
	return q
}

// RetryAfterSeconds renders d as a Retry-After value: whole seconds,
// rounded up, at least 1.
func RetryAfterSeconds(d time.Duration) int64 {
	s := int64(math.Ceil(d.Seconds()))
	if s < 1 {
		s = 1
	}
	return s
}
