package proxy

import (
	"math"
	"net/netip"
)

// Balancers pick one origin among candidates (a non-empty subset of a pool's
// origins), honouring weights. They are pure functions of their inputs plus
// the pool's round-robin state, so they can be tested deterministically.

// pickRoundRobin is smooth weighted round robin (the nginx algorithm): every
// candidate's current weight grows by its weight, the largest wins and is
// reduced by the total. Over any window of sum(weights) picks each candidate
// is chosen exactly weight times, evenly interleaved.
func (p *poolView) pickRoundRobin(cands []*originView) *originView {
	p.rrMu.Lock()
	defer p.rrMu.Unlock()
	total := 0
	var best *originView
	for _, o := range cands {
		p.rrCurrent[o.idx] += o.weight
		total += o.weight
		if best == nil || p.rrCurrent[o.idx] > p.rrCurrent[best.idx] {
			best = o
		}
	}
	p.rrCurrent[best.idx] -= total
	return best
}

// pickRandom is weighted random. intN must return a uniform int in [0, n).
func pickRandom(cands []*originView, intN func(int) int) *originView {
	total := 0
	for _, o := range cands {
		total += o.weight
	}
	r := intN(total)
	for _, o := range cands {
		r -= o.weight
		if r < 0 {
			return o
		}
	}
	return cands[len(cands)-1]
}

// pickIPHash is weighted rendezvous (highest random weight) hashing of the
// client IP: each candidate scores weight / -ln(u), u = hash(origin key, ip)
// mapped to (0,1), and the highest score wins. A client sticks to its origin
// as long as that origin is a candidate, and removing an origin only moves
// the clients that were on it.
func pickIPHash(cands []*originView, ip netip.Addr) *originView {
	ipb := ip.As16()
	var best *originView
	bestScore := math.Inf(-1)
	for _, o := range cands {
		h := hashKeyIP(o.key, ipb)
		u := (float64(h>>11) + 0.5) / (1 << 53) // (0,1)
		score := float64(o.weight) / -math.Log(u)
		if score > bestScore {
			best, bestScore = o, score
		}
	}
	return best
}

// hashKeyIP is FNV-1a over key and ip followed by a splitmix64 finaliser. It
// is deterministic across processes so every edge maps a client the same way.
func hashKeyIP(key string, ip [16]byte) uint64 {
	const (
		offset = 14695981039346656037
		prime  = 1099511628211
	)
	h := uint64(offset)
	for i := 0; i < len(key); i++ {
		h ^= uint64(key[i])
		h *= prime
	}
	h ^= 0xff // separator
	h *= prime
	for _, b := range ip {
		h ^= uint64(b)
		h *= prime
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

// pickLeastRequests is power-of-two-choices: sample two distinct candidates
// and take the one with fewer in-flight requests per unit of weight,
// comparing (inflight+1)/weight so that idle heavier origins win ties.
func pickLeastRequests(cands []*originView, intN func(int) int) *originView {
	n := len(cands)
	if n == 1 {
		return cands[0]
	}
	i := intN(n)
	j := intN(n - 1)
	if j >= i {
		j++
	}
	a, b := cands[i], cands[j]
	la := (a.inflight.Load() + 1) * int64(b.weight)
	lb := (b.inflight.Load() + 1) * int64(a.weight)
	if lb < la {
		return b
	}
	return a
}
