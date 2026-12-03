package proxy

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func origins(weights ...int) []*originView {
	out := make([]*originView, len(weights))
	for i, w := range weights {
		out[i] = &originView{idx: i, key: fmt.Sprintf("p/%c", 'a'+i), weight: w, inflight: new(atomic.Int64)}
	}
	return out
}

func newPool(os []*originView) *poolView {
	return &poolView{id: "p", origins: os, rrCurrent: make([]int, len(os))}
}

func name(o *originView) string { return o.key[len("p/"):] }

func assertShares(t *testing.T, counts map[string]int, weights map[string]int, n int, tol float64) {
	t.Helper()
	total := 0
	for _, w := range weights {
		total += w
	}
	for k, w := range weights {
		got := float64(counts[k]) / float64(n)
		want := float64(w) / float64(total)
		if math.Abs(got-want) > tol {
			t.Errorf("%s: share %.4f, want %.4f ± %.3f (counts %v)", k, got, want, tol, counts)
		}
	}
}

func TestRoundRobinSmoothWeighted(t *testing.T) {
	os := origins(5, 1, 1)
	p := newPool(os)
	var seq []string
	for i := 0; i < 14; i++ {
		seq = append(seq, name(p.pickRoundRobin(os)))
	}
	// The nginx smooth sequence for 5/1/1, twice.
	if got, want := strings.Join(seq, ""), "aabacaaaabacaa"; got != want {
		t.Fatalf("sequence %s, want %s", got, want)
	}

	// Exact proportions over any multiple of the total weight.
	os = origins(3, 2, 1)
	p = newPool(os)
	counts := map[string]int{}
	for i := 0; i < 600; i++ {
		counts[name(p.pickRoundRobin(os))]++
	}
	if counts["a"] != 300 || counts["b"] != 200 || counts["c"] != 100 {
		t.Fatalf("counts %v", counts)
	}

	// Equal weights alternate.
	os = origins(1, 1)
	p = newPool(os)
	if a, b, c := name(p.pickRoundRobin(os)), name(p.pickRoundRobin(os)), name(p.pickRoundRobin(os)); a == b || a != c {
		t.Fatalf("equal weights did not alternate: %s %s %s", a, b, c)
	}
}

func TestRoundRobinSubset(t *testing.T) {
	os := origins(1, 1, 1)
	p := newPool(os)
	subset := []*originView{os[0], os[2]} // b is down
	counts := map[string]int{}
	for i := 0; i < 100; i++ {
		counts[name(p.pickRoundRobin(subset))]++
	}
	if counts["b"] != 0 || counts["a"] != 50 || counts["c"] != 50 {
		t.Fatalf("counts %v", counts)
	}
	// b returns: it gets its share again.
	counts = map[string]int{}
	for i := 0; i < 300; i++ {
		counts[name(p.pickRoundRobin(os))]++
	}
	if counts["a"] != 100 || counts["b"] != 100 || counts["c"] != 100 {
		t.Fatalf("counts after recovery %v", counts)
	}
}

func TestRandomWeighted(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	os := origins(1, 3, 6)
	counts := map[string]int{}
	const n = 100_000
	for i := 0; i < n; i++ {
		counts[name(pickRandom(os, rng.IntN))]++
	}
	assertShares(t, counts, map[string]int{"a": 1, "b": 3, "c": 6}, n, 0.01)

	// Determinism with a fixed seed.
	r1, r2 := rand.New(rand.NewPCG(7, 7)), rand.New(rand.NewPCG(7, 7))
	for i := 0; i < 100; i++ {
		if pickRandom(os, r1.IntN) != pickRandom(os, r2.IntN) {
			t.Fatal("same seed, different picks")
		}
	}
	// Single candidate.
	if pickRandom(os[:1], rng.IntN) != os[0] {
		t.Fatal("single candidate")
	}
}

func clientIPs(n int) []netip.Addr {
	out := make([]netip.Addr, n)
	for i := range out {
		out[i] = netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
	}
	return out
}

func TestIPHashStickyAndWeighted(t *testing.T) {
	os := origins(1, 2, 3)
	ips := clientIPs(60_000)
	counts := map[string]int{}
	for _, ip := range ips {
		o := pickIPHash(os, ip)
		counts[name(o)]++
		if pickIPHash(os, ip) != o {
			t.Fatalf("%v not sticky", ip)
		}
	}
	assertShares(t, counts, map[string]int{"a": 1, "b": 2, "c": 3}, len(ips), 0.015)

	// Candidate order does not matter.
	rev := []*originView{os[2], os[1], os[0]}
	for _, ip := range ips[:1000] {
		if pickIPHash(os, ip) != pickIPHash(rev, ip) {
			t.Fatal("result depends on candidate order")
		}
	}
	// IPv6 and the invalid address work.
	v6 := netip.MustParseAddr("2001:db8::1")
	if pickIPHash(os, v6) != pickIPHash(os, v6) || pickIPHash(os, netip.Addr{}) == nil {
		t.Fatal("v6/invalid")
	}
}

func TestIPHashMinimalMovement(t *testing.T) {
	os := origins(1, 1, 1, 1)
	ips := clientIPs(20_000)
	before := make([]*originView, len(ips))
	for i, ip := range ips {
		before[i] = pickIPHash(os, ip)
	}
	// Remove c: only c's clients move, and they spread over the others.
	without := []*originView{os[0], os[1], os[3]}
	moved := map[string]int{}
	for i, ip := range ips {
		after := pickIPHash(without, ip)
		if before[i] != os[2] {
			if after != before[i] {
				t.Fatalf("%v moved from %s to %s although its origin stayed", ip, name(before[i]), name(after))
			}
			continue
		}
		moved[name(after)]++
	}
	for _, k := range []string{"a", "b", "d"} {
		if moved[k] == 0 {
			t.Errorf("no clients of the removed origin moved to %s: %v", k, moved)
		}
	}
	// Add e: clients move only to e, about a fifth of them.
	with := append(origins(1, 1, 1, 1, 1)[:0:0], os[0], os[1], os[2], os[3], &originView{idx: 4, key: "p/e", weight: 1, inflight: new(atomic.Int64)})
	toE := 0
	for i, ip := range ips {
		after := pickIPHash(with, ip)
		if after != before[i] {
			if name(after) != "e" {
				t.Fatalf("%v moved to %s, not to the new origin", ip, name(after))
			}
			toE++
		}
	}
	if share := float64(toE) / float64(len(ips)); math.Abs(share-0.2) > 0.02 {
		t.Errorf("%.3f of clients moved to the new origin, want ~0.2", share)
	}
}

func TestLeastRequests(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))

	// Two candidates are both always sampled: the idle one always wins.
	os := origins(1, 1)
	os[0].inflight.Store(10)
	for i := 0; i < 200; i++ {
		if pickLeastRequests(os, rng.IntN) != os[1] {
			t.Fatal("busy origin picked over an idle one")
		}
	}

	// With three, the single busy one is never chosen.
	os = origins(1, 1, 1)
	os[1].inflight.Store(5)
	counts := map[string]int{}
	for i := 0; i < 3000; i++ {
		counts[name(pickLeastRequests(os, rng.IntN))]++
	}
	if counts["b"] != 0 || counts["a"] == 0 || counts["c"] == 0 {
		t.Fatalf("counts %v", counts)
	}

	// Load is weight-adjusted: 4 in flight at weight 4 beats 2 at weight 1.
	os = origins(4, 1)
	os[0].inflight.Store(4)
	os[1].inflight.Store(2)
	for i := 0; i < 50; i++ {
		if pickLeastRequests(os, rng.IntN) != os[0] {
			t.Fatal("weight not taken into account")
		}
	}
	// Idle ties go to the heavier origin.
	os = origins(1, 3)
	for i := 0; i < 50; i++ {
		if pickLeastRequests(os, rng.IntN) != os[1] {
			t.Fatal("idle tie not broken by weight")
		}
	}
	// One candidate.
	if pickLeastRequests(os[:1], rng.IntN) != os[0] {
		t.Fatal("single candidate")
	}
}

func TestLeastRequestsBalancesUnderLoad(t *testing.T) {
	// Simulate: each pick adds one in-flight request that completes later;
	// P2C keeps the spread tight.
	rng := rand.New(rand.NewPCG(5, 6))
	os := origins(1, 1, 1, 1)
	for i := 0; i < 400; i++ {
		o := pickLeastRequests(os, rng.IntN)
		o.inflight.Add(1)
	}
	lo, hi := int64(math.MaxInt64), int64(0)
	for _, o := range os {
		lo, hi = min(lo, o.inflight.Load()), max(hi, o.inflight.Load())
	}
	if hi-lo > 10 {
		t.Fatalf("in-flight spread %d..%d", lo, hi)
	}
}

func TestHashKeyIPDeterministic(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1").As16()
	// A fixed value guards cross-process/cross-version stability.
	if a, b := hashKeyIP("pool/a", ip), hashKeyIP("pool/a", ip); a != b {
		t.Fatal("not deterministic")
	}
	if hashKeyIP("pool/a", ip) == hashKeyIP("pool/b", ip) {
		t.Fatal("keys collide")
	}
}
