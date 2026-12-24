package dnsserver

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// Steering defaults (docs/DECISIONS.md D7: answer sets have floors).
const (
	DefaultMinAnswers        = 2
	DefaultMaxRemovedPercent = 50
	DefaultMaxAnswers        = 8
	// DefaultFeedMaxStale applies to a feed that carries no MaxStale.
	DefaultFeedMaxStale = 5 * time.Minute
	// maxFeedMaxStale caps the MaxStale a feed may claim (unless the
	// edge's own default is longer): a feed that claimed to stay fresh for
	// days would defeat fail-open on a control plane that died.
	maxFeedMaxStale = time.Hour
)

// SteeringOptions bound what the health feed (contract C4, Server.SetFeed)
// can do to the A and AAAA answers of proxied names, so that a wrong or
// stale feed can never withdraw more than a bounded share of capacity.
// Zero or negative values select the defaults.
type SteeringOptions struct {
	// MinAnswers: the feed never leaves fewer than min(MinAnswers, total)
	// addresses of a family. Default 2.
	MinAnswers int
	// MaxRemovedPercent: the feed removes at most this share (rounded
	// down) of a family's addresses. Default 50; values above 100 mean 100.
	MaxRemovedPercent int
	// MaxAnswers caps the addresses in one answer. When more remain after
	// the feed, a stable per-name subset is chosen by rendezvous hashing,
	// so each name keeps its subset and names spread over all addresses.
	// It applies with or without a feed. Default 8.
	MaxAnswers int
	// MaxStale is how old a feed without its own MaxStale may get before it
	// is ignored (fail open to the full set). Default 5m. A feed's own
	// MaxStale is capped at max(1h, MaxStale).
	MaxStale time.Duration
	// Now is the clock for feed freshness. Default time.Now.
	Now func() time.Time
}

func (o SteeringOptions) withDefaults() SteeringOptions {
	if o.MinAnswers <= 0 {
		o.MinAnswers = DefaultMinAnswers
	}
	if o.MaxRemovedPercent <= 0 {
		o.MaxRemovedPercent = DefaultMaxRemovedPercent
	}
	o.MaxRemovedPercent = min(o.MaxRemovedPercent, 100)
	if o.MaxAnswers <= 0 {
		o.MaxAnswers = DefaultMaxAnswers
	}
	if o.MaxStale <= 0 {
		o.MaxStale = DefaultFeedMaxStale
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

// Steer is the steering input of a query: the floors and caps, and the node
// IDs that a fresh feed marks down. It is immutable once built and may be
// shared by concurrent queries. Build one with NewSteer.
type Steer struct {
	down              map[string]struct{}
	minAnswers        int
	maxRemovedPercent int
	maxAnswers        int
}

// NewSteer returns the Steer for o (defaults applied) and the Down list of a
// fresh feed (nil: no node is down). Empty IDs are ignored: an address
// without a NodeID is never removed.
func NewSteer(o SteeringOptions, down []string) *Steer {
	o = o.withDefaults()
	s := &Steer{minAnswers: o.MinAnswers, maxRemovedPercent: o.MaxRemovedPercent, maxAnswers: o.MaxAnswers}
	for _, id := range down {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		if s.down == nil {
			s.down = make(map[string]struct{}, len(down))
		}
		s.down[id] = struct{}{}
	}
	return s
}

func (s *Steer) isDown(nodeID string) bool {
	if nodeID == "" || len(s.down) == 0 {
		return false
	}
	_, ok := s.down[nodeID]
	return ok
}

// Report describes one answer of ResolveSteered.
type Report struct {
	// Zone is the name (without the trailing dot) of the zone that
	// answered (also REFUSED, for a zone that needs what this build does not
	// have), "" when none did (REFUSED for a name in no zone, FORMERR, …).
	Zone string
	// Steered is set when the answer holds the edge addresses of a
	// proxied name (steering applied).
	Steered bool
	// Removed counts the addresses withheld because the feed marks their
	// node down.
	Removed int
	// FloorHit is set when a floor (MaxRemovedPercent, MinAnswers, or every
	// address being down) kept addresses that the feed marks down.
	FloorHit bool
}

// pick selects the addresses of one family to answer with for name (a
// lowercase FQDN). It returns their indices in addrs, ascending, or nil to
// answer with all of them. It is pure and deterministic, so every edge
// with the same config and feed gives the same answers:
//
//  1. Addresses whose NodeID the feed marks down are removed, but if every
//     address is marked down none is (fail open), and at most
//     min(len*MaxRemovedPercent/100, len-min(MinAnswers, len)) are: the
//     first ones in (NodeID, IP) order. Addresses without a NodeID are
//     never removed.
//  2. If more than MaxAnswers remain, the MaxAnswers with the highest
//     rendezvous score for (name, IP) are kept.
func (s *Steer) pick(addrs []edgeAddr, name string, rep *Report) []int {
	n := len(addrs)
	var down []int
	if len(s.down) > 0 {
		for i := range addrs {
			if s.isDown(addrs[i].nodeID) {
				down = append(down, i)
			}
		}
	}
	if len(down) == 0 && n <= s.maxAnswers {
		return nil // the common case: everything, no allocation
	}

	removed := make([]bool, n)
	switch {
	case len(down) == 0:
	case len(down) == n:
		rep.FloorHit = true // the feed marks everything down: ignore it
	default:
		limit := min(n*s.maxRemovedPercent/100, n-min(s.minAnswers, n))
		k := min(len(down), limit)
		if k < len(down) {
			rep.FloorHit = true
			slices.SortFunc(down, func(a, b int) int {
				return cmp.Or(strings.Compare(addrs[a].nodeID, addrs[b].nodeID), addrs[a].addr.Compare(addrs[b].addr))
			})
		}
		for _, i := range down[:k] {
			removed[i] = true
		}
		rep.Removed += k
	}

	keep := make([]int, 0, n)
	for i := range addrs {
		if !removed[i] {
			keep = append(keep, i)
		}
	}
	if len(keep) <= s.maxAnswers {
		return keep
	}
	type scored struct {
		i     int
		score uint64
	}
	nh := nameHash(name)
	sc := make([]scored, len(keep))
	for j, i := range keep {
		sc[j] = scored{i, rendezvousScore(nh, addrs[i])}
	}
	slices.SortFunc(sc, func(a, b scored) int {
		return cmp.Or(cmp.Compare(b.score, a.score), cmp.Compare(a.i, b.i))
	})
	keep = keep[:0]
	for _, x := range sc[:s.maxAnswers] {
		keep = append(keep, x.i)
	}
	slices.Sort(keep)
	return keep
}

// FNV-1a and a murmur3 finaliser: a fixed, portable hash (all edges must
// agree), mixed well enough for rendezvous scores of similar inputs.
const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func nameHash(name string) uint64 {
	h := uint64(fnvOffset)
	for i := 0; i < len(name); i++ {
		h ^= uint64(name[i])
		h *= fnvPrime
	}
	return h
}

func rendezvousScore(nh uint64, e edgeAddr) uint64 {
	h := nh
	b := e.addr.As16()
	for _, c := range b {
		h ^= uint64(c)
		h *= fnvPrime
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}
