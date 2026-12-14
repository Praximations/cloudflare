package dnsserver

import (
	"hash/maphash"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Response rate limiting (RRL) of UDP answers.
//
// Attack: a spoofed-source query makes the server send a large answer to
// the victim whose address was forged (reflection and amplification), and
// random-subdomain floods make it do work for names that do not exist.
// Defense: each client prefix (IPv4 /24, IPv6 /56) gets a token bucket per
// response class and one for all its responses together; a response over
// either budget is dropped, or replaced by a minimal truncated reply (TC=1)
// every Slip-th time, so that a real resolver retries over TCP, which is
// never limited (a spoofed source cannot complete a TCP handshake). It
// does not stop a flood that saturates the link; that needs upstream
// capacity.
//
// The budgets are per client prefix, not per victim network: a spoofer
// that spreads its forged sources over many /24s (or /56s) of one network
// gets every prefix's budget, so the reflected volume is capped per /24 or
// /56, not per network (TestRRLBudgetIsPerPrefix: 2048 queries spread over
// the 256 /24s of a /16 are amplified 26.7x, as with RRL off; from one
// source, 0.76x).

// RRL defaults and bounds.
const (
	// DefaultRRLIPv4Prefix and DefaultRRLIPv6Prefix are the client prefix
	// lengths that share budgets.
	DefaultRRLIPv4Prefix = 24
	DefaultRRLIPv6Prefix = 56
	// DefaultRRLTableSize is the number of buckets kept (per-key and
	// per-prefix buckets together).
	DefaultRRLTableSize = 65536
	// MaxRRLTableSize bounds RRLOptions.TableSize.
	MaxRRLTableSize = 1 << 20
	// MaxRRLRate bounds RRLOptions.Rate (responses per second per key).
	MaxRRLRate = 10000
	// MaxRRLExempt bounds RRLOptions.Exempt; further prefixes are ignored
	// (and logged).
	MaxRRLExempt = 1024
	// RRLPrefixFactor sizes the per-prefix budget: every response to a
	// client prefix, whatever its key, draws on a bucket of
	// RRLPrefixFactor x Rate per second (burst the same).
	RRLPrefixFactor = 10

	// RRLActiveAfter, RRLActiveGap and RRLActiveClear define RRLActive: the
	// limiter has been limiting responses for at least RRLActiveAfter, with
	// no pause longer than RRLActiveGap; it stays active until
	// RRLActiveClear passes without a limited response.
	RRLActiveAfter = time.Minute
	RRLActiveGap   = 10 * time.Second
	RRLActiveClear = time.Minute

	rrlShards = 64
	// rrlMinPerShard keeps two entries per shard, so that the two buckets
	// of one query never evict each other.
	rrlMinPerShard = 2
	// rrlActivityStep is the resolution of the RRLActive tracking: limited
	// responses closer together than this are recorded once.
	rrlActivityStep = int64(time.Second)
	nanosPerSecond  = int64(time.Second)
	// rrlClockBase offsets the limiter's clock (nanoseconds since the
	// limiter was created), so that its readings are positive: 0 means
	// "never" in rrlActivity.
	rrlClockBase = int64(24 * time.Hour)
)

// RRLOptions configures response rate limiting. It applies to UDP only;
// TCP is never limited. The zero value disables it.
type RRLOptions struct {
	// Rate is the number of responses per second each key may receive,
	// with a burst of the same size; each client prefix may also receive
	// at most RRLPrefixFactor x Rate per second over all its keys. 0 (or
	// negative) disables RRL. At most MaxRRLRate.
	Rate int
	// Slip: every Slip-th limited response is sent as a minimal truncated
	// reply (TC=1) instead of being dropped. It is counted per key when
	// the key's own bucket is empty, and per client prefix when only the
	// prefix budget is (so a resolver over its prefix budget, asking a
	// new name each time, still gets every Slip-th reply). 0 never slips
	// (every limited response is dropped); 1 slips every one.
	Slip int
	// Exempt lists client prefixes that are never limited (at most
	// MaxRRLExempt).
	Exempt []netip.Prefix
	// IPv4Prefix and IPv6Prefix are the lengths of the client prefixes
	// that share budgets. Defaults DefaultRRLIPv4Prefix and
	// DefaultRRLIPv6Prefix.
	IPv4Prefix, IPv6Prefix int
	// TableSize bounds the buckets kept, rounded down to a multiple of 64
	// (at least 128, at most MaxRRLTableSize). When the table is full the
	// least recently used bucket is evicted. Default DefaultRRLTableSize.
	TableSize int
	// Now is the clock of the buckets and of RRLActive. Default time.Now.
	Now func() time.Time
}

// Response classes of the RRL key.
const (
	rrlClassAnswer   uint8 = 1 // positive answer or NODATA: qname, qtype
	rrlClassNX       uint8 = 2 // NXDOMAIN: zone apex
	rrlClassReferral uint8 = 3 // referral: delegation point
	rrlClassError    uint8 = 4 // SERVFAIL, REFUSED, FORMERR, NOTIMP, ...: per-prefix error budget
	rrlClassPrefix   uint8 = 5 // the per-prefix total budget
)

// rrlVerdict is what the limiter decides for one response.
type rrlVerdict uint8

const (
	rrlPass rrlVerdict = iota
	rrlDrop
	rrlSlip
)

// rrl is the response rate limiter of a Server.
type rrl struct {
	rate       int64 // tokens per second per key (burst the same)
	slip       uint32
	v4, v6     int
	now        func() time.Time
	epoch      time.Time // now() at creation: the origin of clock()
	seed       maphash.Seed
	exempt     prefixSet
	table      *rrlTable
	activity   rrlActivity
	prefixRate int64
}

// newRRL returns the limiter o describes, or nil when RRL is disabled.
func newRRL(o RRLOptions, log *slog.Logger) *rrl {
	if o.Rate <= 0 {
		return nil
	}
	if o.Rate > MaxRRLRate {
		log.Error("dnsserver: RRL rate above the maximum; capped", "rate", o.Rate, "max", MaxRRLRate)
		o.Rate = MaxRRLRate
	}
	if o.IPv4Prefix <= 0 || o.IPv4Prefix > 32 {
		o.IPv4Prefix = DefaultRRLIPv4Prefix
	}
	if o.IPv6Prefix <= 0 || o.IPv6Prefix > 128 {
		o.IPv6Prefix = DefaultRRLIPv6Prefix
	}
	if o.TableSize <= 0 {
		o.TableSize = DefaultRRLTableSize
	}
	o.TableSize = min(max(o.TableSize, rrlShards*rrlMinPerShard), MaxRRLTableSize)
	if o.Now == nil {
		o.Now = time.Now
	}
	exempt := o.Exempt
	if len(exempt) > MaxRRLExempt {
		log.Error("dnsserver: too many RRL exempt prefixes; the rest are ignored", "prefixes", len(exempt), "max", MaxRRLExempt)
		exempt = exempt[:MaxRRLExempt]
	}
	return &rrl{
		rate:       int64(o.Rate),
		prefixRate: int64(o.Rate) * RRLPrefixFactor,
		slip:       uint32(max(o.Slip, 0)),
		v4:         o.IPv4Prefix,
		v6:         o.IPv6Prefix,
		now:        o.Now,
		epoch:      o.Now(),
		seed:       maphash.MakeSeed(),
		exempt:     newPrefixSet(exempt),
		table:      newRRLTable(o.TableSize),
	}
}

// decide charges a response to client and returns whether to send it,
// drop it or send a truncated reply instead. req is the query, resp the
// response it would get and rep the resolver's report. An invalid client
// address (unknown source) is never limited.
func (l *rrl) decide(client netip.Addr, req, resp *dns.Msg, rep *Report) rrlVerdict {
	if !client.IsValid() || l.exempt.contains(client) {
		return rrlPass
	}
	pfx := l.prefixKey(client)
	class, name, qtype := rrlClassify(req, resp, rep)
	kh := rrlHash(l.seed, &pfx, class, qtype, name)
	ph := rrlHash(l.seed, &pfx, rrlClassPrefix, 0, "")
	now := l.clock()
	ok, n := l.table.take(kh, ph, now, l.rate, l.prefixRate)
	if ok {
		return rrlPass
	}
	l.activity.record(now)
	if l.slip > 0 && n%l.slip == 0 {
		return rrlSlip
	}
	return rrlDrop
}

// active reports whether the limiter has been limiting for a while (see
// RRLActiveAfter).
func (l *rrl) active() bool {
	return l.activity.active(l.clock())
}

// clock reads the limiter's clock in nanoseconds: the time since the
// limiter was created (monotonic with time.Now, so that a wall clock step
// neither refills nor freezes the buckets), plus rrlClockBase.
func (l *rrl) clock() int64 {
	return int64(l.now().Sub(l.epoch)) + rrlClockBase
}

// prefixKey returns the client's prefix as 16 address bytes (IPv4
// v4-mapped) and the family, the part of every key that names the client.
func (l *rrl) prefixKey(a netip.Addr) [17]byte {
	var k [17]byte
	a = a.Unmap()
	bits, fam := l.v6, byte(6)
	if a.Is4() {
		bits, fam = l.v4, 4
	}
	p, err := a.WithZone("").Prefix(bits)
	if err != nil {
		p = netip.PrefixFrom(a, bits) // cannot happen: bits is within the family
	}
	b := p.Addr().As16()
	copy(k[:16], b[:])
	k[16] = fam
	return k
}

// rrlClassify returns the class of resp and the name and type that key it.
func rrlClassify(req, resp *dns.Msg, rep *Report) (class uint8, name string, qtype uint16) {
	switch resp.Rcode {
	case dns.RcodeSuccess:
		if !resp.Authoritative && len(resp.Ns) > 0 {
			if ns, ok := resp.Ns[0].(*dns.NS); ok {
				return rrlClassReferral, ns.Hdr.Name, 0
			}
		}
		if req != nil && len(req.Question) > 0 {
			q := req.Question[0]
			return rrlClassAnswer, q.Name, q.Qtype
		}
		return rrlClassError, "", 0
	case dns.RcodeNameError:
		return rrlClassNX, rep.Zone, 0
	}
	return rrlClassError, "", 0
}

// rrlHashBuf bounds the bytes of a key hashed in one call: the client
// prefix (17), class (1), type (2) and the name (DNS names are at most 255
// octets; longer presentation forms are folded in with a second hash).
const rrlHashBuf = 20 + 256

// rrlHash hashes a key: client prefix, class, type and name (ASCII
// lower-cased, so names differing only in case share a key). It does not
// allocate.
func rrlHash(seed maphash.Seed, pfx *[17]byte, class uint8, qtype uint16, name string) uint64 {
	var buf [rrlHashBuf]byte
	n := copy(buf[:], pfx[:])
	buf[n] = class
	buf[n+1] = byte(qtype >> 8)
	buf[n+2] = byte(qtype)
	n += 3
	i := 0
	for ; i < len(name) && n < len(buf); i++ {
		c := name[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[n] = c
		n++
	}
	h := maphash.Bytes(seed, buf[:n])
	if i < len(name) {
		h = h*0x9e3779b97f4a7c15 ^ maphash.String(seed, name[i:])
	}
	return h
}

// ---- exempt prefixes -------------------------------------------------------------

// prefixSet answers "is this address in one of these prefixes" with one
// map lookup per distinct prefix length.
type prefixSet struct {
	set        map[netip.Prefix]struct{}
	lens4      []int
	lens6      []int
	hasEntries bool
}

func newPrefixSet(ps []netip.Prefix) prefixSet {
	s := prefixSet{set: make(map[netip.Prefix]struct{}, len(ps))}
	seen4, seen6 := map[int]bool{}, map[int]bool{}
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			if bits < 96 {
				continue // spans more than the v4-mapped range: not a client prefix
			}
			a, bits = a.Unmap(), bits-96
		}
		a = a.WithZone("")
		p = netip.PrefixFrom(a, bits).Masked()
		s.set[p] = struct{}{}
		if a.Is4() {
			if !seen4[bits] {
				seen4[bits] = true
				s.lens4 = append(s.lens4, bits)
			}
		} else if !seen6[bits] {
			seen6[bits] = true
			s.lens6 = append(s.lens6, bits)
		}
	}
	s.hasEntries = len(s.set) > 0
	return s
}

func (s *prefixSet) contains(a netip.Addr) bool {
	if !s.hasEntries {
		return false
	}
	a = a.Unmap().WithZone("")
	lens := s.lens6
	if a.Is4() {
		lens = s.lens4
	}
	for _, bits := range lens {
		p, err := a.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := s.set[p]; ok {
			return true
		}
	}
	return false
}

// ---- bucket table ----------------------------------------------------------------

// rrlTable holds token buckets by key hash in rrlShards shards, each a
// fixed-size LRU (an open-addressing index with linear probing and
// backward-shift deletion, so it never allocates after construction and
// never degrades with churn).
type rrlTable struct {
	shards [rrlShards]rrlShard
}

type rrlShard struct {
	mu   sync.Mutex
	idx  []int32 // entry index + 1; 0 is an empty slot. Length a power of two >= 2 x cap.
	ents []rrlEntry
	mask uint64
	n    int32
	head int32 // most recently used; -1 when empty
	tail int32 // least recently used; -1 when empty
	_    [64]byte
}

// rrlEntry is one token bucket. Tokens are counted in token-nanoseconds
// (one token is 1e9), so that refilling at r tokens per second adds
// exactly r per elapsed nanosecond: integer arithmetic with no drift.
type rrlEntry struct {
	key        uint64
	tokens     int64
	last       int64 // rrl.clock() of the last refill
	limited    uint32
	prev, next int32
}

func newRRLTable(size int) *rrlTable {
	per := max(size/rrlShards, rrlMinPerShard)
	slots := 1
	for slots < 2*per {
		slots <<= 1
	}
	t := &rrlTable{}
	for i := range t.shards {
		s := &t.shards[i]
		s.idx = make([]int32, slots)
		s.ents = make([]rrlEntry, per)
		s.mask = uint64(slots - 1)
		s.head, s.tail = -1, -1
	}
	return t
}

func (t *rrlTable) shardOf(h uint64) int { return int(h >> 58) }

// take charges one response to the key bucket kh (rate tokens per second,
// burst rate) and the prefix bucket ph (prefixRate, burst prefixRate). It
// takes a token from both when both have one; otherwise neither is
// charged, the response is limited and n (for slip) is the count of
// limited responses of the bucket that refused: the key's when its own
// bucket is empty, else the prefix's.
func (t *rrlTable) take(kh, ph uint64, now, rate, prefixRate int64) (ok bool, n uint32) {
	ik, ip := t.shardOf(kh), t.shardOf(ph)
	sk, sp := &t.shards[ik], &t.shards[ip]
	switch {
	case ik == ip:
		sk.mu.Lock()
	case ik < ip:
		sk.mu.Lock()
		sp.mu.Lock()
	default:
		sp.mu.Lock()
		sk.mu.Lock()
	}
	ek := sk.get(kh, now, rate)
	ep := sp.get(ph, now, prefixRate)
	switch {
	case ek.tokens >= nanosPerSecond && ep.tokens >= nanosPerSecond:
		ek.tokens -= nanosPerSecond
		ep.tokens -= nanosPerSecond
		ok = true
	case ek.tokens >= nanosPerSecond:
		// Only the prefix budget refused: count on the prefix. The key is
		// usually fresh (a resolver's cache misses, each a new name), so
		// its own count would stay at 1 and never slip.
		ep.limited++
		n = ep.limited
	default:
		ek.limited++
		n = ek.limited
	}
	sk.mu.Unlock()
	if ik != ip {
		sp.mu.Unlock()
	}
	return ok, n
}

// len returns the number of buckets held.
func (t *rrlTable) len() int {
	n := 0
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		n += int(s.n)
		s.mu.Unlock()
	}
	return n
}

// get returns the bucket of key h, refilled at now, creating it full (and
// evicting the least recently used bucket when the shard is full). It
// makes the bucket the most recently used. s.mu is held.
func (s *rrlShard) get(h uint64, now, rate int64) *rrlEntry {
	if pos, ok := s.find(h); ok {
		i := s.idx[pos] - 1
		e := &s.ents[i]
		refill(e, now, rate)
		s.touch(i)
		return e
	}
	var i int32
	if int(s.n) < len(s.ents) {
		i = s.n
		s.n++
	} else {
		i = s.tail
		if pos, ok := s.find(s.ents[i].key); ok {
			s.remove(pos)
		}
		s.unlink(i)
	}
	pos, _ := s.find(h)
	s.idx[pos] = i + 1
	s.ents[i] = rrlEntry{key: h, tokens: rate * nanosPerSecond, last: now, prev: -1, next: -1}
	s.pushFront(i)
	return &s.ents[i]
}

// refill adds the tokens earned since the last refill, up to the burst
// (rate tokens). A clock that went backwards earns nothing.
func refill(e *rrlEntry, now, rate int64) {
	burst := rate * nanosPerSecond
	el := now - e.last
	switch {
	case el <= 0:
		// A reading taken before the last refill (queries are decided
		// concurrently, each with the time it read before taking the
		// lock): that time was already credited. Moving last back would
		// credit it again.
		return
	case el >= nanosPerSecond:
		e.tokens = burst // a full second refills any bucket (burst = one second of rate)
	default:
		e.tokens = min(e.tokens+el*rate, burst)
	}
	e.last = now
}

// find returns the index slot holding key h (ok) or the empty slot where
// it would go.
func (s *rrlShard) find(h uint64) (int, bool) {
	pos := h & s.mask
	for {
		v := s.idx[pos]
		if v == 0 {
			return int(pos), false
		}
		if s.ents[v-1].key == h {
			return int(pos), true
		}
		pos = (pos + 1) & s.mask
	}
}

// remove empties index slot pos, shifting later entries of its probe run
// back so that every lookup still finds them (no tombstones).
func (s *rrlShard) remove(pos int) {
	i := uint64(pos)
	j := i
	for {
		j = (j + 1) & s.mask
		v := s.idx[j]
		if v == 0 {
			break
		}
		home := s.ents[v-1].key & s.mask
		// The entry at j may move to i unless its home lies cyclically
		// in (i, j].
		if (j > i && (home <= i || home > j)) || (j < i && home <= i && home > j) {
			s.idx[i] = v
			i = j
		}
	}
	s.idx[i] = 0
}

func (s *rrlShard) touch(i int32) {
	if s.head == i {
		return
	}
	s.unlink(i)
	s.pushFront(i)
}

func (s *rrlShard) unlink(i int32) {
	e := &s.ents[i]
	if e.prev >= 0 {
		s.ents[e.prev].next = e.next
	} else {
		s.head = e.next
	}
	if e.next >= 0 {
		s.ents[e.next].prev = e.prev
	} else {
		s.tail = e.prev
	}
	e.prev, e.next = -1, -1
}

func (s *rrlShard) pushFront(i int32) {
	e := &s.ents[i]
	e.prev, e.next = -1, s.head
	if s.head >= 0 {
		s.ents[s.head].prev = i
	}
	s.head = i
	if s.tail < 0 {
		s.tail = i
	}
}

// ---- activity (RRLActive) ----------------------------------------------------------

// rrlActivity tracks runs of limited responses: a run continues while the
// gaps between limited responses stay within RRLActiveGap. It latches
// once a run lasts RRLActiveAfter and unlatches after RRLActiveClear
// without a limited response. Limited responses within rrlActivityStep of
// the last recorded one are not recorded again, so a flood of them costs
// one atomic load each.
type rrlActivity struct {
	last     atomic.Int64 // rrl.clock() of the last recorded limited response; 0: none
	mu       sync.Mutex
	runStart int64
	latched  bool
}

func (a *rrlActivity) record(now int64) {
	// Within a step of the last record, or older than it (decided
	// concurrently): nothing to record.
	if last := a.last.Load(); last != 0 && now-last < rrlActivityStep {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	last := a.last.Load()
	if last != 0 && now-last < rrlActivityStep {
		return
	}
	if last == 0 || now-last > int64(RRLActiveGap) {
		a.runStart = now
	}
	if last == 0 || now-last >= int64(RRLActiveClear) {
		a.latched = false
	}
	a.last.Store(now)
	if now-a.runStart >= int64(RRLActiveAfter) {
		a.latched = true
	}
}

func (a *rrlActivity) active(now int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	last := a.last.Load()
	return a.latched && last != 0 && now-last < int64(RRLActiveClear)
}
