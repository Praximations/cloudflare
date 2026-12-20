package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"slices"

	"github.com/Praximations/cloudflare/internal/edge/connguard"
)

// Pre-auth slots (see "Before authentication" in the package doc).
//
// Every connection that is not yet authenticated holds one of PreAuthMax
// slots. Its client is counted against PreAuthPerIP (its key: IPv4 /32,
// IPv6 /64) and, for IPv6, its /48 against PreAuthPerIP*PrefixFactor,
// unless its address is in PreAuthExempt (or is not IP at all).
//
// Fair eviction: when every slot is taken, a new connection whose client
// group (IPv4 /32, IPv6 /48) holds n slots takes the oldest slot of the
// group holding the most, if that group holds at least n+2; otherwise it
// is refused. So a few addresses holding many idle connections cannot keep
// a connector out (it takes one of their slots at once), while clients that
// each hold one slot (a reconnect storm after an edge restart) are never
// evicted: a storm cannot evict every handshake before it completes.
// Exempt addresses are grouped the same way: they skip only the per-address
// and per-/48 bounds, so one exempt address (in a CGNAT range, say) holding
// every slot loses its oldest to each newcomer like any other group. The
// bound left: PreAuthMax groups holding one idle slot each (redialled within
// PreAuthTimeout) still keep new connectors out.

// preAuth is one connection's pre-auth slot.
type preAuth struct {
	nc     net.Conn
	key    netip.Prefix // client key counted against PreAuthPerIP; invalid when exempt or not IP
	prefix netip.Prefix // IPv6 /48 counted against PreAuthPerIP*PrefixFactor; invalid otherwise
	gid    netip.Prefix // fair-eviction group (groupOf), exempt or not; invalid when not IP
	group  *preGroup    // the group of gid; nil when not IP
	gone   bool         // the slot was given back or taken by eviction (preMu)
}

// preGroup holds the pre-auth slots of one client group (an IPv4 address
// or an IPv6 /48), oldest first.
type preGroup struct {
	id    netip.Prefix
	slots []*preAuth
}

// errEvicted: the connection's pre-auth slot went to a new connection
// (fair eviction) while it was being authenticated.
var errEvicted = errors.New("tunnel: pre-auth slot evicted")

// groupOf returns the fair-eviction group of a client address, exempt or
// not: its /48 for IPv6, the address (/32) for IPv4; invalid when a is.
func groupOf(a netip.Addr) netip.Prefix {
	k := connguard.Key(a)
	if p := connguard.Aggregate(k); p.IsValid() {
		return p
	}
	return k
}

// newPreAuth returns the slot of a connection from a: counted against the
// per-address and per-/48 bounds unless exempt, in its group either way.
func (r *Registry) newPreAuth(nc net.Conn, a netip.Addr) *preAuth {
	pa := &preAuth{nc: nc, gid: groupOf(a)}
	if !r.preExempt.Contains(a) {
		pa.key = connguard.Key(a)
		pa.prefix = connguard.Aggregate(pa.key)
	}
	return pa
}

// admit takes a pre-auth slot for nc: one of its client address's
// PreAuthPerIP, one of its /48's PreAuthPerIP*connguard.PrefixFactor
// (unless exempt), then one of PreAuthMax, taken from another client group
// (exempt or not) by fair eviction when none is free. Without one, nc is
// reset at once and OnRefuse told (before the reset); admit returns false.
// An evicted connection is reported to OnRefuse (RefusedPreAuthEvicted,
// its group), then reset.
func (r *Registry) admit(nc net.Conn) (*preAuth, bool) {
	a := connguard.AddrOf(nc.RemoteAddr())
	pa := r.newPreAuth(nc, a)
	var victim *preAuth
	reason, over := "", pa.key
	r.preMu.Lock()
	switch {
	case pa.key.IsValid() && r.preByKey[pa.key] >= r.o.PreAuthPerIP:
		reason = RefusedPreAuthPerIP
	case pa.prefix.IsValid() && r.preByPrefix[pa.prefix] >= r.o.PreAuthPerIP*connguard.PrefixFactor:
		reason, over = RefusedPreAuthPerPrefix, pa.prefix
	case r.takeSlotLocked():
		r.addLocked(pa)
	default:
		if victim = r.victimLocked(pa); victim == nil {
			reason, over = RefusedPreAuthGlobal, connguard.Key(a)
			break
		}
		over = victim.group.id
		r.dropLocked(victim) // its slot passes to pa
		r.addLocked(pa)
	}
	r.preMu.Unlock()
	if victim != nil {
		r.refuse(RefusedPreAuthEvicted, over)
		connguard.Reject(victim.nc) // its handshake fails; leave is a no-op for it
		return pa, true
	}
	if reason == "" {
		return pa, true
	}
	r.refuse(reason, over)
	connguard.Reject(nc)
	return nil, false
}

// refuse calls OnRefuse, recovering a panic: a metrics hook must not stop
// Serve.
func (r *Registry) refuse(reason string, key netip.Prefix) {
	f := r.o.OnRefuse
	if f == nil {
		return
	}
	defer func() { _ = recover() }()
	f(reason, key)
}

// takeSlotLocked takes a free slot of PreAuthMax, if any.
func (r *Registry) takeSlotLocked() bool {
	select {
	case r.hsSem <- struct{}{}:
		return true
	default:
		return false
	}
}

// victimLocked returns the oldest slot of the group holding the most
// slots, if it holds at least two more than pa's group; else nil.
func (r *Registry) victimLocked(pa *preAuth) *preAuth {
	n := 0
	if g := r.preGroups[pa.gid]; g != nil {
		n = len(g.slots)
	}
	if r.preTop < n+2 {
		return nil
	}
	for g := range r.preLevels[r.preTop] { // any of them
		return g.slots[0]
	}
	return nil
}

// leave gives back pa's slot and reports whether it still held one: false
// once it was given back or evicted. It may be called more than once.
func (r *Registry) leave(pa *preAuth) bool {
	r.preMu.Lock()
	defer r.preMu.Unlock()
	if pa == nil || pa.gone {
		return false
	}
	r.dropLocked(pa)
	<-r.hsSem
	return true
}

// addLocked counts pa (its slot of PreAuthMax is already taken).
func (r *Registry) addLocked(pa *preAuth) {
	if pa.key.IsValid() {
		r.preByKey[pa.key]++
	}
	if pa.prefix.IsValid() {
		r.preByPrefix[pa.prefix]++
	}
	if !pa.gid.IsValid() {
		return
	}
	g := r.preGroups[pa.gid]
	if g == nil {
		g = &preGroup{id: pa.gid}
		r.preGroups[pa.gid] = g
	}
	g.slots = append(g.slots, pa)
	pa.group = g
	r.levelLocked(g, len(g.slots)-1)
}

// dropLocked uncounts pa and marks it gone (its slot of PreAuthMax is
// given back, or passed on, by the caller).
func (r *Registry) dropLocked(pa *preAuth) {
	pa.gone = true
	uncount(r.preByKey, pa.key)
	uncount(r.preByPrefix, pa.prefix)
	g := pa.group
	if g == nil {
		return
	}
	if i := slices.Index(g.slots, pa); i >= 0 {
		g.slots = slices.Delete(g.slots, i, i+1)
	}
	r.levelLocked(g, len(g.slots)+1)
	if len(g.slots) == 0 {
		delete(r.preGroups, g.id)
	}
}

// levelLocked moves g, which held from slots, to the level of the slots
// it holds now, and keeps preTop the highest level in use.
func (r *Registry) levelLocked(g *preGroup, from int) {
	if from > 0 {
		delete(r.preLevels[from], g)
	}
	if to := len(g.slots); to > 0 {
		for len(r.preLevels) <= to {
			r.preLevels = append(r.preLevels, nil)
		}
		if r.preLevels[to] == nil {
			r.preLevels[to] = map[*preGroup]struct{}{}
		}
		r.preLevels[to][g] = struct{}{}
		r.preTop = max(r.preTop, to)
	}
	for r.preTop > 0 && len(r.preLevels[r.preTop]) == 0 {
		r.preTop--
	}
}

// uncount counts one less for k (if valid) in m, deleting it at zero.
func uncount(m map[netip.Prefix]int, k netip.Prefix) {
	if !k.IsValid() {
		return
	}
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}
