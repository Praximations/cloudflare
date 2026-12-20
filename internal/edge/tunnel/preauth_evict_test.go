package tunnel

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/connguard"
)

// Fair eviction of pre-auth slots (preauth.go), driven through admit and
// leave on pipes that report a given client address.

// slotTester admits pipe connections to a registry that serves none.
type slotTester struct {
	t   *testing.T
	r   *Registry
	log *refusalLog
}

func newSlotTester(t *testing.T, o Options) *slotTester {
	t.Helper()
	log := &refusalLog{}
	o.Logger, o.OnRefuse = quietLogger(), log.add
	r := NewRegistry(o)
	t.Cleanup(func() { _ = r.Close() })
	return &slotTester{t: t, r: r, log: log}
}

// admit offers a connection from addr ("ip:port") and returns its client
// end and slot (nil when refused); it checks the tables after.
func (s *slotTester) admit(addr string) (net.Conn, *preAuth) {
	s.t.Helper()
	server, client := net.Pipe()
	s.t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	pa, ok := s.r.admit(addrConn{Conn: server, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))})
	if ok != (pa != nil) {
		s.t.Fatalf("admit %s: ok %v with slot %v", addr, ok, pa)
	}
	checkPreAuth(s.t, s.r)
	return client, pa
}

// expectOpen fails the test unless exactly the connections in want are
// open (the others closed).
func (s *slotTester) expectOpen(conns map[string]net.Conn, want ...string) {
	s.t.Helper()
	for name, c := range conns {
		if open := !closedPipe(c); open != slices.Contains(want, name) {
			s.t.Errorf("connection %s open %v, want %v", name, open, !open)
		}
	}
}

// expectRefusals fails the test unless OnRefuse got exactly these
// reason/key pairs (key "" matches any).
func (s *slotTester) expectRefusals(want ...string) {
	s.t.Helper()
	reasons, keys := s.log.get(), s.log.getKeys()
	var got []string
	for i, r := range reasons {
		got = append(got, r+" "+keys[i].String())
	}
	if len(got) != len(want) {
		s.t.Fatalf("refusals %q, want %q", got, want)
	}
	for i, w := range want {
		if got[i] != w && w != reasons[i]+" " {
			s.t.Fatalf("refusals %q, want %q", got, want)
		}
	}
}

// checkPreAuth checks the pre-auth tables against each other and the
// bounds, and returns the slots in use.
func checkPreAuth(t *testing.T, r *Registry) int {
	t.Helper()
	r.preMu.Lock()
	defer r.preMu.Unlock()
	n := len(r.hsSem)
	if n > r.o.PreAuthMax {
		t.Fatalf("%d slots in use, PreAuthMax %d", n, r.o.PreAuthMax)
	}
	for k, v := range r.preByKey {
		if v < 1 || v > r.o.PreAuthPerIP {
			t.Fatalf("%s counts %d slots, PreAuthPerIP %d", k, v, r.o.PreAuthPerIP)
		}
	}
	for k, v := range r.preByPrefix {
		if v < 1 || v > r.o.PreAuthPerIP*connguard.PrefixFactor {
			t.Fatalf("/48 %s counts %d slots", k, v)
		}
	}
	counted, top, leveled := 0, 0, 0
	for id, g := range r.preGroups {
		if g.id != id || len(g.slots) == 0 {
			t.Fatalf("group %s: id %s, %d slots", id, g.id, len(g.slots))
		}
		bounded := 0 // the group's slots counted against the per-address bounds (not exempt)
		for _, pa := range g.slots {
			if pa.gone || pa.group != g || pa.gid != id {
				t.Fatalf("group %s holds a slot gone %v of group %v (%s)", id, pa.gone, pa.group, pa.gid)
			}
			if pa.key.IsValid() {
				bounded++
			}
		}
		want := r.preByKey[id]
		if id.Addr().Is6() {
			want = r.preByPrefix[id]
		}
		if bounded != want {
			t.Fatalf("group %s holds %d slots not exempt, counted %d", id, bounded, want)
		}
		if _, ok := r.preLevels[len(g.slots)][g]; !ok {
			t.Fatalf("group %s (%d slots) is not on its level", id, len(g.slots))
		}
		counted += len(g.slots)
		top = max(top, len(g.slots))
	}
	for lvl, gs := range r.preLevels {
		for g := range gs {
			if len(g.slots) != lvl || r.preGroups[g.id] != g {
				t.Fatalf("level %d holds group %s with %d slots", lvl, g.id, len(g.slots))
			}
		}
		leveled += len(gs)
	}
	if counted > n || top != r.preTop || leveled != len(r.preGroups) {
		t.Fatalf("counted %d of %d slots, top %d (preTop %d), %d groups on levels of %d", counted, n, top, r.preTop, leveled, len(r.preGroups))
	}
	return n
}

// TestPreAuthFairEviction: with every slot taken, a connection from a new
// address takes the oldest slot of the address holding the most, as long
// as that holds at least two more than its own; addresses holding one
// slot each are never evicted (a reconnect storm still completes), and a
// refused or evicted client's retry does not evict in turn.
func TestPreAuthFairEviction(t *testing.T) {
	s := newSlotTester(t, Options{PreAuthMax: 6, PreAuthPerIP: 4})
	conns := map[string]net.Conn{}
	slots := map[string]*preAuth{}
	add := func(name, addr string) bool {
		c, pa := s.admit(addr)
		conns[name], slots[name] = c, pa
		return pa != nil
	}
	for i := range 4 {
		add(fmt.Sprintf("a%d", i), fmt.Sprintf("192.0.2.1:%d", 1000+i))
	}
	add("b0", "192.0.2.2:1000")
	add("b1", "192.0.2.2:1001")
	s.expectOpen(conns, "a0", "a1", "a2", "a3", "b0", "b1")
	s.expectRefusals()

	// Full: c takes a's oldest slot (a holds 4 >= 0+2).
	if !add("c", "192.0.2.3:1000") {
		t.Fatal("a connection from a new address was refused while one address held 4 slots")
	}
	s.expectOpen(conns, "a1", "a2", "a3", "b0", "b1", "c")
	s.expectRefusals(RefusedPreAuthEvicted + " 192.0.2.1/32")
	// b (2) may not evict a (3): refused.
	if add("b2", "192.0.2.2:1002") {
		t.Fatal("an address holding 2 slots evicted one holding 3")
	}
	// Neither may a's retry (a holds 3, no one more than 4).
	if add("a4", "192.0.2.1:1004") {
		t.Fatal("an evicted address's retry evicted in turn")
	}
	s.expectRefusals(RefusedPreAuthEvicted+" 192.0.2.1/32", RefusedPreAuthGlobal+" 192.0.2.2/32", RefusedPreAuthGlobal+" 192.0.2.1/32")
	add("d", "192.0.2.4:1000") // takes a1: a 2, b 2, c 1, d 1
	s.expectOpen(conns, "a2", "a3", "b0", "b1", "c", "d")
	add("e", "192.0.2.5:1000") // takes the oldest of a or b (both hold 2)
	add("f", "192.0.2.6:1000") // and then of the other one
	s.expectOpen(conns, "a3", "b1", "c", "d", "e", "f")
	// Six addresses holding one slot each: no eviction.
	if add("g", "192.0.2.7:1000") {
		t.Fatal("a connection evicted an address holding one slot")
	}
	s.expectOpen(conns, "a3", "b1", "c", "d", "e", "f")
	s.expectRefusals(RefusedPreAuthEvicted+" 192.0.2.1/32", RefusedPreAuthGlobal+" 192.0.2.2/32", RefusedPreAuthGlobal+" 192.0.2.1/32",
		RefusedPreAuthEvicted+" 192.0.2.1/32", RefusedPreAuthEvicted+" ", RefusedPreAuthEvicted+" ", RefusedPreAuthGlobal+" 192.0.2.7/32")

	// An evicted slot is gone: leave does not give it back twice.
	if s.r.leave(slots["a0"]) || !s.r.leave(slots["c"]) || s.r.leave(slots["c"]) {
		t.Fatal("leave of an evicted or left slot")
	}
	if n := checkPreAuth(t, s.r); n != 5 {
		t.Fatalf("%d slots in use, want 5", n)
	}
	for _, name := range []string{"a3", "b1", "d", "e", "f"} {
		s.r.leave(slots[name])
	}
	if n := checkPreAuth(t, s.r); n != 0 || len(s.r.preGroups) != 0 || len(s.r.preByKey) != 0 || s.r.preTop != 0 {
		t.Fatalf("after every slot left: %d slots, %d groups, %d keys, top %d", n, len(s.r.preGroups), len(s.r.preByKey), s.r.preTop)
	}
}

// TestPreAuthEvictionIPv6: the addresses of one IPv6 /48 are one group:
// its slots are evicted first however many /64s it spreads them over, the
// key reported is the /48, and a group never evicts its own slots.
func TestPreAuthEvictionIPv6(t *testing.T) {
	s := newSlotTester(t, Options{PreAuthMax: 8, PreAuthPerIP: 2}) // a /48 holds at most 8
	conns := map[string]net.Conn{}
	for sub := range 3 {
		for i := range 2 {
			conns[fmt.Sprintf("p%d.%d", sub, i)], _ = s.admit(fmt.Sprintf("[2001:db8:1:%x::1]:%d", sub, 1000+i))
		}
	}
	conns["q0"], _ = s.admit("[2001:db8:2::1]:1000")
	conns["q1"], _ = s.admit("[2001:db8:2::1]:1001")
	// q's /48 holds 2, p's 6 >= 2+2: evicted.
	if c, pa := s.admit("[2001:db8:2:1::1]:1000"); pa == nil {
		t.Fatal("refused while another /48 held 6 slots")
	} else {
		conns["q2"] = c
	}
	s.expectRefusals(RefusedPreAuthEvicted + " 2001:db8:1::/48")
	// A new /64 of p's /48 (5) may not evict q (3), nor p itself.
	if _, pa := s.admit("[2001:db8:1:9::1]:1000"); pa != nil {
		t.Fatal("a /48 evicted a smaller one or itself")
	}
	s.expectOpen(conns, "p0.1", "p1.0", "p1.1", "p2.0", "p2.1", "q0", "q1", "q2")
	s.expectRefusals(RefusedPreAuthEvicted+" 2001:db8:1::/48", RefusedPreAuthGlobal+" 2001:db8:1:9::/64")
}

// TestPreAuthExemptEvicted: exempt addresses skip the per-address and
// per-/48 bounds, not fair eviction. They are grouped like the others
// (IPv4 address, IPv6 /48, also mixed with addresses of the /48 that are
// not exempt): an exempt address holding the most slots loses its oldest
// to a newcomer, exempt or not, and exempt addresses holding one slot each
// are not evicted (tunnel-preauth-exempt-unevictable).
func TestPreAuthExemptEvicted(t *testing.T) {
	exempt := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:5:1::/64")}
	s := newSlotTester(t, Options{PreAuthMax: 4, PreAuthPerIP: 1, PreAuthExempt: exempt})
	conns := map[string]net.Conn{}
	for i := range 3 { // over PreAuthPerIP: exempt
		conns[fmt.Sprintf("x%d", i)], _ = s.admit(fmt.Sprintf("198.51.100.1:%d", 1000+i))
	}
	conns["a0"], _ = s.admit("192.0.2.1:1000")
	// Full: x holds 3 >= 0+2, so a new address takes x's oldest slot.
	if c, pa := s.admit("192.0.2.2:1000"); pa == nil {
		t.Fatal("refused while one exempt address held 3 of 4 slots")
	} else {
		conns["b0"] = c
	}
	// So does a new exempt address (x holds 2 >= 0+2).
	if c, pa := s.admit("198.51.100.2:1000"); pa == nil {
		t.Fatal("an exempt newcomer was refused while an exempt address held 2 of 4 slots")
	} else {
		conns["y0"] = c
	}
	// Four groups of one slot each: neither x's retry nor a new address
	// evicts.
	if _, pa := s.admit("198.51.100.1:1003"); pa != nil {
		t.Fatal("an exempt address holding one slot evicted another holding one")
	}
	if _, pa := s.admit("192.0.2.9:1000"); pa != nil {
		t.Fatal("a connection evicted an exempt address holding one slot")
	}
	s.expectOpen(conns, "x2", "a0", "b0", "y0")
	s.expectRefusals(RefusedPreAuthEvicted+" 198.51.100.1/32", RefusedPreAuthEvicted+" 198.51.100.1/32",
		RefusedPreAuthGlobal+" 198.51.100.1/32", RefusedPreAuthGlobal+" 192.0.2.9/32")

	// IPv6: an exempt /64 shares its /48's group with the /48's other
	// /64s; the group's oldest (exempt) slot goes first.
	s = newSlotTester(t, Options{PreAuthMax: 5, PreAuthPerIP: 1, PreAuthExempt: exempt})
	conns = map[string]net.Conn{}
	for i := range 3 {
		conns[fmt.Sprintf("e%d", i)], _ = s.admit(fmt.Sprintf("[2001:db8:5:1::1]:%d", 1000+i))
	}
	conns["n0"], _ = s.admit("[2001:db8:5:2::1]:1000")
	conns["a0"], _ = s.admit("192.0.2.1:1000")
	if c, pa := s.admit("192.0.2.2:1000"); pa == nil {
		t.Fatal("refused while one /48 held 4 of 5 slots, 3 of them exempt")
	} else {
		conns["b0"] = c
	}
	s.expectOpen(conns, "e1", "e2", "n0", "a0", "b0")
	s.expectRefusals(RefusedPreAuthEvicted + " 2001:db8:5::/48")
}

// TestPreAuthEvictionBounds: under a random churn of admissions and
// departures from IPv4 addresses, IPv6 /64s of a few /48s and exempt
// addresses, the tables stay consistent and within the bounds, every
// eviction takes the oldest slot of a group holding the most and at least
// two more than the newcomer's, and nothing is left once every slot is
// given back.
func TestPreAuthEvictionBounds(t *testing.T) {
	const max, perIP = 16, 2
	exempt := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:3:3::/64")}
	s := newSlotTester(t, Options{PreAuthMax: max, PreAuthPerIP: perIP, PreAuthExempt: exempt})
	rng := rand.New(rand.NewPCG(1, 2))
	var addrs []string
	for i := range 40 {
		addrs = append(addrs, fmt.Sprintf("192.0.2.%d:1", i+1))
		addrs = append(addrs, fmt.Sprintf("[2001:db8:%x:%x::1]:1", i%5, i))
	}
	for i := range 5 {
		addrs = append(addrs, fmt.Sprintf("198.51.100.%d:1", i+1))
	}
	var live []*preAuth
	evictions := 0
	for step := range 5000 {
		if len(live) > 0 && rng.IntN(3) == 0 {
			i := rng.IntN(len(live))
			s.r.leave(live[i])
			live = slices.Delete(live, i, i+1)
			checkPreAuth(t, s.r)
			continue
		}
		addr := addrs[rng.IntN(len(addrs))]
		gid := groupOf(netip.MustParseAddrPort(addr).Addr())
		s.r.preMu.Lock()
		full, top, own := len(s.r.hsSem) == max, s.r.preTop, 0
		if g := s.r.preGroups[gid]; g != nil {
			own = len(g.slots)
		}
		oldest := map[*preAuth]bool{}
		if top > 0 {
			for g := range s.r.preLevels[top] {
				oldest[g.slots[0]] = true
			}
		}
		s.r.preMu.Unlock()
		before := len(s.log.get())
		_, got := s.admit(addr)
		if got != nil {
			live = append(live, got)
		}
		if len(s.log.get()) > before && s.log.get()[before] == RefusedPreAuthEvicted {
			evictions++
			if !full || top < own+2 {
				t.Fatalf("step %d: evicted with full %v, top %d, newcomer's group %d", step, full, top, own)
			}
			i := slices.IndexFunc(live, func(p *preAuth) bool { return p.gone })
			if i < 0 || !oldest[live[i]] {
				t.Fatalf("step %d: the victim was not the oldest slot of a group holding the most", step)
			}
			live = slices.Delete(live, i, i+1)
		}
	}
	if evictions == 0 {
		t.Fatal("the churn never evicted")
	}
	s.r.preMu.Lock()
	levels := len(s.r.preLevels)
	s.r.preMu.Unlock()
	if levels > max+1 { // an exempt group may hold every slot
		t.Fatalf("%d levels for groups of at most %d slots", levels, max)
	}
	for _, pa := range live {
		if !s.r.leave(pa) {
			t.Fatal("a live slot was already gone")
		}
	}
	if n := checkPreAuth(t, s.r); n != 0 || len(s.r.preGroups) != 0 || len(s.r.preByKey) != 0 || len(s.r.preByPrefix) != 0 || s.r.preTop != 0 {
		t.Fatalf("after every slot left: %d slots, %d groups, %d keys, %d /48s, top %d", n, len(s.r.preGroups), len(s.r.preByKey), len(s.r.preByPrefix), s.r.preTop)
	}
	t.Logf("%d evictions", evictions)
}
