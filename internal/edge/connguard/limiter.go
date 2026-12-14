// Package connguard bounds what one client, and all clients together, can
// hold on the edge's visitor listeners.
//
// A Limiter wraps the visitor listeners (HTTP and HTTPS share one) and
// counts their open connections, globally and per client key (an IPv4
// address, or an IPv6 /64: Key):
//
//   - A connection whose key already holds MaxPerKey connections is closed
//     at once after Accept, with no response bytes (a reset), and Accept
//     goes on with the next one. Other keys are unaffected. Keys inside
//     Options.Exempt (CGNAT ranges, a load balancer) skip this cap.
//   - The keys of one IPv6 /48 (Aggregate) share MaxPerPrefix, by default
//     PrefixFactor (4) times MaxPerKey: one subscriber is usually given a
//     /56 or a /48 (256 or 65536 /64 keys), and tunnel brokers hand out
//     /48s for free, so without it one subscriber could take all of
//     MaxConns (64 keys of 512). A connection over it is closed the same
//     way. Exempt keys skip it too.
//   - At MaxConns open connections, Accept holds the connection it just
//     accepted until a slot frees and does not accept more: new
//     connections wait in the kernel's listen backlog, and time out on the
//     client side if no slot frees. The edge keeps serving the connections
//     it has instead of running out of memory or file descriptors.
//   - From HighWater (90%) of MaxConns until the count falls below
//     HighWater-0.1 (80%), OnPressure(true) asks the servers to stop
//     keeping connections alive, so idle keep-alive connections free their
//     slots.
//
// The caps are fixed numbers, not derived from RLIMIT_NOFILE: Go raises
// the soft limit to the hard limit at process start, so a derived cap
// would cap nothing.
//
// WriteIdle bounds how long one write of a response may stall (slow-read
// and HTTP/2 zero-window clients), and HTTP2Config holds the visitor
// servers' HTTP/2 settings. Refusals tracks a listener's refusals for the
// conn_limited alarm.
//
// Nothing here panics; a callback that panics is recovered (D6).
package connguard

import (
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Defaults and bounds of Options.
const (
	// DefaultMaxConns is the default global cap on open connections.
	DefaultMaxConns = 32768
	// DefaultMaxPerKey is the default cap per client key.
	DefaultMaxPerKey = 512
	// DefaultHighWater is the default fraction of MaxConns at which
	// OnPressure(true) is called.
	DefaultHighWater = 0.9
	// LowWaterGap: pressure ends once the open connections fall below
	// (HighWater-LowWaterGap) of MaxConns.
	LowWaterGap = 0.1
	// MaxExempt bounds Options.Exempt; entries past it are ignored
	// (callers refuse longer lists: the edge does).
	MaxExempt = 1000
	// PrefixFactor: by default the keys of one IPv6 /48 may hold
	// PrefixFactor times MaxPerKey connections together.
	PrefixFactor = 4
	// AggregateBits is the IPv6 prefix length whose keys share
	// MaxPerPrefix (Aggregate).
	AggregateBits = 48
)

// Refusal reasons passed to Options.OnRefuse.
const (
	// RefusedPerIP: the client key held MaxPerKey connections; the new one
	// was closed.
	RefusedPerIP = "per_ip"
	// RefusedGlobal: MaxConns connections were open; the listener held the
	// new one and stopped accepting until a slot freed.
	RefusedGlobal = "global"
	// RefusedPerPrefix: the client's IPv6 /48 held MaxPerPrefix
	// connections; the new one was closed.
	RefusedPerPrefix = "per_prefix"
)

// Options configures a Limiter.
type Options struct {
	// MaxConns caps the open connections of every listener of the Limiter
	// together. 0 means DefaultMaxConns; negative means no cap (tests).
	MaxConns int
	// MaxPerKey caps the open connections of one client key (Key). 0
	// means DefaultMaxPerKey; negative means no cap.
	MaxPerKey int
	// MaxPerPrefix caps the open connections of all keys inside one IPv6
	// /48 (Aggregate) together. 0 means PrefixFactor times MaxPerKey;
	// negative means no cap. Without a per-key cap there is none either.
	MaxPerPrefix int
	// Exempt lists client prefixes that skip the per-key and per-prefix
	// caps (never the global one). At most MaxExempt entries are used;
	// invalid ones are ignored. IPv4-mapped IPv6 prefixes match IPv4
	// clients.
	Exempt []netip.Prefix
	// HighWater is the fraction of MaxConns at which OnPressure(true) is
	// called; OnPressure(false) follows once the open connections fall
	// below HighWater-LowWaterGap. 0 (or outside (0, 1]) means
	// DefaultHighWater. Without a global cap there is no pressure.
	HighWater float64
	// OnPressure, if set, is told when the open connections cross high
	// water (true) and fall back below low water (false). It is called
	// from a goroutine of the Limiter, one call at a time and in order,
	// never from Accept or Close; it must not block for long.
	OnPressure func(high bool)
	// OnRefuse, if set, is called from Accept for each refusal: reason
	// RefusedPerIP or RefusedPerPrefix for a connection closed at once,
	// RefusedGlobal for one that had to wait for a slot. key is what was
	// over its cap: the client's key (Key), its /48 for RefusedPerPrefix;
	// for RefusedGlobal, the waiting client's key. It must not block.
	OnRefuse func(listener, reason string, key netip.Prefix)
	// Now is the clock of the refusal tracking (Limited). Default
	// time.Now.
	Now func() time.Time
}

// Stats are a Limiter's counters.
type Stats struct {
	Open int // connections open now (wrapped and not closed)
	Peak int // the most connections open at once
	// RefusedPerIP counts connections closed at Accept for their key.
	RefusedPerIP uint64
	// RefusedPerPrefix counts connections closed at Accept for their
	// key's /48.
	RefusedPerPrefix uint64
	// RefusedGlobal counts connections that had to wait for a global slot.
	RefusedGlobal uint64
	// Waiting is the number of listeners holding a connection that waits
	// for a global slot.
	Waiting int
	// Keys is the size of the per-key table (at most Open).
	Keys int
	// Prefixes is the size of the per-/48 table (at most Open).
	Prefixes int
	// Pressure reports whether the Limiter is above high water (the last
	// state handed to OnPressure, or about to be).
	Pressure bool
}

// Limiter counts the open connections of the listeners it wraps. One
// Limiter covers the visitor listeners of an edge; it is safe for
// concurrent use.
type Limiter struct {
	maxConns     int // <0: no global cap
	maxPerKey    int // <0: no per-key cap
	maxPerPrefix int // <0: no per-/48 cap
	exempt       PrefixSet
	high, low    int64 // pressure thresholds in open connections; high 0: no pressure
	onPressure   func(bool)
	onRefuse     func(string, string, netip.Prefix)
	now          func() time.Time

	slots chan struct{} // the global semaphore; nil without a global cap

	open, peak                                    atomic.Int64
	refusedPerIP, refusedPerPrefix, refusedGlobal atomic.Uint64
	waiting                                       atomic.Int64

	mu        sync.Mutex
	perKey    map[netip.Prefix]int32
	perPrefix map[netip.Prefix]int32 // IPv6 /48s (Aggregate)

	pressure atomic.Bool // desired pressure state
	applying atomic.Bool // an applier goroutine runs
	applied  bool        // the state last handed to OnPressure (applier only)

	rmu      sync.Mutex
	refusals map[string]*Refusals // per listener name
}

// NewLimiter returns a Limiter with defaults applied to o.
func NewLimiter(o Options) *Limiter {
	if o.MaxConns == 0 {
		o.MaxConns = DefaultMaxConns
	}
	if o.MaxPerKey == 0 {
		o.MaxPerKey = DefaultMaxPerKey
	}
	switch {
	case o.MaxPerKey < 0:
		o.MaxPerPrefix = -1
	case o.MaxPerPrefix == 0:
		o.MaxPerPrefix = PrefixFactor * o.MaxPerKey
	}
	if h := o.HighWater; h != h || h <= 0 || h > 1 { // NaN or out of range
		o.HighWater = DefaultHighWater
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	l := &Limiter{
		maxConns:     o.MaxConns,
		maxPerKey:    o.MaxPerKey,
		maxPerPrefix: o.MaxPerPrefix,
		exempt:       NewPrefixSet(o.Exempt),
		onPressure:   o.OnPressure,
		onRefuse:     o.OnRefuse,
		now:          o.Now,
		perKey:       make(map[netip.Prefix]int32),
		perPrefix:    make(map[netip.Prefix]int32),
		refusals:     make(map[string]*Refusals),
	}
	if o.MaxConns > 0 {
		// Zero-size elements: the buffer costs no memory, whatever its size.
		l.slots = make(chan struct{}, o.MaxConns)
		l.high = max(ceilFrac(o.HighWater, o.MaxConns), 1)
		l.low = max(ceilFrac(o.HighWater-LowWaterGap, o.MaxConns), 1)
	}
	return l
}

// ceilFrac returns ceil(f*n), robust to the float error of f (0.9*10 is
// 9, not 10).
func ceilFrac(f float64, n int) int64 {
	return int64(math.Ceil(f*float64(n) - 1e-9))
}

// Listener wraps ln: its connections are counted and capped. name labels
// the listener in OnRefuse and Limited ("http", "https"); listeners that
// share a name share their refusal tracking. Closing the returned listener
// closes ln and ends an Accept waiting for a slot.
func (l *Limiter) Listener(name string, ln net.Listener) net.Listener {
	return &listener{Listener: ln, l: l, name: name, refusals: l.refusalsOf(name), closed: make(chan struct{})}
}

func (l *Limiter) refusalsOf(name string) *Refusals {
	l.rmu.Lock()
	defer l.rmu.Unlock()
	r := l.refusals[name]
	if r == nil {
		r = &Refusals{}
		l.refusals[name] = r
	}
	return r
}

// Open returns the number of open connections.
func (l *Limiter) Open() int { return int(l.open.Load()) }

// Caps returns the caps in effect (defaults applied; negative: no cap).
func (l *Limiter) Caps() (maxConns, maxPerKey, maxPerPrefix int) {
	return l.maxConns, l.maxPerKey, l.maxPerPrefix
}

// Stats returns the Limiter's counters.
func (l *Limiter) Stats() Stats {
	l.mu.Lock()
	keys, prefixes := len(l.perKey), len(l.perPrefix)
	l.mu.Unlock()
	return Stats{
		Open:             int(l.open.Load()),
		Peak:             int(l.peak.Load()),
		RefusedPerIP:     l.refusedPerIP.Load(),
		RefusedPerPrefix: l.refusedPerPrefix.Load(),
		RefusedGlobal:    l.refusedGlobal.Load(),
		Waiting:          int(l.waiting.Load()),
		Keys:             keys,
		Prefixes:         prefixes,
		Pressure:         l.pressure.Load(),
	}
}

// Limited reports whether the listener named has refused connections
// continuously (see Refusals) at now: in every second of the last
// LimitedAfter, a wait for a global slot counting as refusing throughout.
func (l *Limiter) Limited(listener string, now time.Time) bool {
	l.rmu.Lock()
	r := l.refusals[listener]
	l.rmu.Unlock()
	return r != nil && r.Limited(now)
}

// Key returns the client key of a: an IPv4 address as a /32, an IPv6
// address as its /64 (one subscriber's usual allocation). IPv4-mapped IPv6
// addresses count as IPv4; zones are dropped. An invalid address gives
// the invalid (zero) prefix, which all such clients share.
func Key(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	switch {
	case !a.IsValid():
		return netip.Prefix{}
	case a.Is4():
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// Aggregate returns the IPv6 /48 that holds key (a Key), whose keys share
// a cap; the invalid prefix for an IPv4 or invalid key.
func Aggregate(key netip.Prefix) netip.Prefix {
	a := key.Addr()
	if !key.IsValid() || !a.Is6() || key.Bits() < AggregateBits {
		return netip.Prefix{}
	}
	p, _ := a.Prefix(AggregateBits)
	return p
}

// AddrOf returns the IP address of a connection's remote address (invalid
// if it has none: a Unix socket, a pipe), unmapped and without a zone.
func AddrOf(a net.Addr) netip.Addr {
	var ip netip.Addr
	switch a := a.(type) {
	case *net.TCPAddr:
		ip = a.AddrPort().Addr()
	case nil:
	default:
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			ip = ap.Addr()
		}
	}
	return ip.Unmap().WithZone("")
}

// Reject closes c at once. A TCP connection is reset (SO_LINGER 0), so a
// flood of refused connections leaves no TIME_WAIT sockets on the edge.
func Reject(c net.Conn) {
	if lc, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = lc.SetLinger(0)
	}
	_ = c.Close()
}

// addKey counts a new connection of key (address a) unless its key, or
// its key's /48, is at its cap; then it returns the refusal reason and
// what was over. counted reports whether the tables hold it (not for an
// exempt address or without a per-key cap).
func (l *Limiter) addKey(key netip.Prefix, a netip.Addr) (counted bool, reason string, over netip.Prefix) {
	if l.maxPerKey < 0 || l.exempt.Contains(a) {
		return false, "", netip.Prefix{}
	}
	agg := netip.Prefix{}
	if l.maxPerPrefix >= 0 {
		agg = Aggregate(key)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := l.perKey[key]
	if int(n) >= l.maxPerKey {
		return false, RefusedPerIP, key
	}
	if agg.IsValid() {
		m := l.perPrefix[agg]
		if int(m) >= l.maxPerPrefix {
			return false, RefusedPerPrefix, agg
		}
		l.perPrefix[agg] = m + 1
	}
	l.perKey[key] = n + 1
	return true, "", netip.Prefix{}
}

// removeKey undoes addKey; an entry is deleted at zero, so each table
// holds at most the open connections.
func (l *Limiter) removeKey(key netip.Prefix, counted bool) {
	if !counted {
		return
	}
	agg := netip.Prefix{}
	if l.maxPerPrefix >= 0 {
		agg = Aggregate(key)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	decrement(l.perKey, key)
	if agg.IsValid() {
		decrement(l.perPrefix, agg)
	}
}

// decrement counts one less for k in m, deleting the entry at zero.
func decrement(m map[netip.Prefix]int32, k netip.Prefix) {
	if n := m[k]; n > 1 {
		m[k] = n - 1
	} else {
		delete(m, k)
	}
}

// opened counts a connection that holds its slot.
func (l *Limiter) opened() {
	n := l.open.Add(1)
	for {
		p := l.peak.Load()
		if n <= p || l.peak.CompareAndSwap(p, n) {
			break
		}
	}
	l.checkPressure()
}

// release returns a connection's key count and slot.
func (l *Limiter) release(key netip.Prefix, counted bool) {
	l.removeKey(key, counted)
	l.open.Add(-1)
	if l.slots != nil {
		<-l.slots
	}
	l.checkPressure()
}

// checkPressure moves the pressure state with the open count: on at high
// water, off below low water. It loops on the latest count, so racing
// callers leave the state matching the final count.
func (l *Limiter) checkPressure() {
	if l.onPressure == nil || l.high == 0 {
		return
	}
	for {
		n, p := l.open.Load(), l.pressure.Load()
		var want bool
		switch {
		case !p && n >= l.high:
			want = true
		case p && n < l.low:
			want = false
		default:
			return
		}
		if l.pressure.CompareAndSwap(p, want) {
			l.deliver()
		}
	}
}

// deliver starts the applier unless it runs: it hands the latest pressure
// state to OnPressure outside Accept and Close (OnPressure may close idle
// connections, whose Close comes back here).
func (l *Limiter) deliver() {
	if l.applying.CompareAndSwap(false, true) {
		go l.apply()
	}
}

// apply runs while it holds applying; only it touches l.applied.
func (l *Limiter) apply() {
	for {
		if want := l.pressure.Load(); want != l.applied {
			l.applied = want
			safe(func() { l.onPressure(want) })
		}
		applied := l.applied
		l.applying.Store(false)
		// A change made while OnPressure ran found the applier running and
		// left it to us; a new applier may have started meanwhile (and
		// owns l.applied from then on).
		if l.pressure.Load() == applied || !l.applying.CompareAndSwap(false, true) {
			return
		}
	}
}

func (l *Limiter) refused(name, reason string, key netip.Prefix) {
	if l.onRefuse != nil {
		safe(func() { l.onRefuse(name, reason, key) })
	}
}

// safe runs f, recovering a panic (a callback must not take down a serve
// loop).
func safe(f func()) {
	defer func() { _ = recover() }()
	f()
}

// listener is a Limiter's wrapper of one listener.
type listener struct {
	net.Listener
	l         *Limiter
	name      string
	refusals  *Refusals
	closed    chan struct{}
	closeOnce sync.Once
}

// Accept returns the next connection within the caps. Connections over
// their key's (or their /48's) cap are rejected (Reject) and skipped; at
// the global cap it
// holds the connection it accepted until a slot frees, or returns
// net.ErrClosed if the listener is closed meanwhile.
func (ln *listener) Accept() (net.Conn, error) {
	l := ln.l
	for {
		c, err := ln.Listener.Accept()
		if err != nil {
			return nil, err
		}
		a := AddrOf(c.RemoteAddr())
		key := Key(a)
		counted, reason, over := l.addKey(key, a)
		if reason != "" {
			if reason == RefusedPerPrefix {
				l.refusedPerPrefix.Add(1)
			} else {
				l.refusedPerIP.Add(1)
			}
			Reject(c)
			ln.refusals.Refuse(l.now())
			l.refused(ln.name, reason, over)
			continue
		}
		if !ln.acquire(key) {
			l.removeKey(key, counted)
			Reject(c)
			return nil, net.ErrClosed
		}
		l.opened()
		return wrap(c, l, key, counted), nil
	}
}

// acquire takes a global slot for a connection of key, waiting for one at
// the cap; false if the listener was closed first.
func (ln *listener) acquire(key netip.Prefix) bool {
	l := ln.l
	if l.slots == nil {
		return true
	}
	select {
	case l.slots <- struct{}{}:
		return true
	default:
	}
	l.refusedGlobal.Add(1)
	l.waiting.Add(1)
	ln.refusals.BeginWait(l.now())
	l.refused(ln.name, RefusedGlobal, key)
	defer func() {
		l.waiting.Add(-1)
		ln.refusals.EndWait(l.now())
	}()
	select {
	case l.slots <- struct{}{}:
	case <-ln.closed:
		return false
	}
	select {
	case <-ln.closed: // closed while the slot freed: do not hand out a connection
		<-l.slots
		return false
	default:
		return true
	}
}

func (ln *listener) Close() error {
	ln.closeOnce.Do(func() { close(ln.closed) })
	return ln.Listener.Close()
}

// wrap returns c counted: Close releases its key count and slot, once.
// The wrapper forwards ReadFrom (sendfile, splice) and, when c has it,
// CloseWrite (net/http half-closes plain HTTP connections); the deadline
// methods are c's own.
func wrap(c net.Conn, l *Limiter, key netip.Prefix, counted bool) net.Conn {
	gc := &conn{Conn: c, l: l, key: key, counted: counted}
	if _, ok := c.(closeWriter); ok {
		return &closeWriteConn{gc}
	}
	return gc
}

type closeWriter interface{ CloseWrite() error }

// conn is a counted connection.
type conn struct {
	net.Conn
	l       *Limiter
	key     netip.Prefix
	counted bool
	once    sync.Once
}

// Close closes the connection and, the first time, releases its count.
func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c.key, c.counted) })
	return err
}

// ReadFrom forwards to the connection's io.ReaderFrom (sendfile, splice)
// when it has one.
func (c *conn) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := c.Conn.(io.ReaderFrom); ok {
		return rf.ReadFrom(r)
	}
	return io.Copy(writerOnly{c.Conn}, r)
}

// writerOnly hides every method of w but Write.
type writerOnly struct{ io.Writer }

// closeWriteConn is a counted connection whose inner connection can
// half-close.
type closeWriteConn struct{ *conn }

// CloseWrite half-closes the connection (net/http uses it to let a plain
// HTTP client read the last response before the close).
func (c *closeWriteConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

// PrefixSet matches addresses against a list of prefixes (the exempt
// list): one set of masked addresses per prefix length, so a lookup costs
// one map probe per distinct length, not one comparison per prefix. The
// zero value matches nothing.
type PrefixSet struct {
	v4, v6 []exemptLen
}

type exemptLen struct {
	bits int
	set  map[netip.Addr]struct{}
}

// NewPrefixSet returns the set of the first MaxExempt prefixes of ps;
// invalid ones are ignored, IPv4-mapped IPv6 prefixes match IPv4
// addresses.
func NewPrefixSet(ps []netip.Prefix) PrefixSet {
	var s PrefixSet
	for i, p := range ps {
		if i >= MaxExempt {
			break
		}
		if !p.IsValid() {
			continue
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		lens := &s.v6
		if p.Addr().Is4() {
			lens = &s.v4
		}
		found := false
		for _, e := range *lens {
			if e.bits == p.Bits() {
				e.set[p.Addr()] = struct{}{}
				found = true
				break
			}
		}
		if !found {
			*lens = append(*lens, exemptLen{bits: p.Bits(), set: map[netip.Addr]struct{}{p.Addr(): {}}})
		}
	}
	return s
}

// Contains reports whether a (unmapped, without its zone) is inside one
// of the prefixes.
func (s *PrefixSet) Contains(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() {
		return false
	}
	lens := s.v6
	if a.Is4() {
		lens = s.v4
	}
	for _, e := range lens {
		p, err := a.Prefix(e.bits)
		if err != nil {
			continue
		}
		if _, ok := e.set[p.Addr()]; ok {
			return true
		}
	}
	return false
}
