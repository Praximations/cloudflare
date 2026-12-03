package policy

import (
	"fmt"
	"net/netip"
	"slices"
)

// ipSet holds disjoint, non-adjacent address ranges sorted by start, so a
// lookup is one binary search. IPv4 ranges sort before IPv6 ranges.
type ipSet struct {
	lo, hi []netip.Addr
}

// NewIPSet builds a Set of IP addresses and CIDR prefixes (IPv4 and IPv6).
// IPv4-mapped IPv6 addresses are treated as IPv4; prefixes with host bits
// set are masked. At most MaxListItems items.
func NewIPSet(items []string) (Set, error) {
	if len(items) > MaxListItems {
		return nil, fmt.Errorf("policy: ip list has %d items, limit %d", len(items), MaxListItems)
	}
	pfxs := make([]netip.Prefix, 0, len(items))
	for i, s := range items {
		p, err := parseIPItem(s)
		if err != nil {
			return nil, fmt.Errorf("policy: ip list item %d: invalid address or prefix %q", i, s)
		}
		pfxs = append(pfxs, p)
	}
	return newIPSet(pfxs), nil
}

func parseIPItem(s string) (netip.Prefix, error) {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return parsePrefix(s)
		}
	}
	a, err := parseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func newIPSet(pfxs []netip.Prefix) *ipSet {
	type rng struct{ lo, hi netip.Addr }
	rs := make([]rng, 0, len(pfxs))
	for _, p := range pfxs {
		p = p.Masked()
		rs = append(rs, rng{p.Addr(), lastAddr(p)})
	}
	slices.SortFunc(rs, func(a, b rng) int { return a.lo.Compare(b.lo) })
	s := &ipSet{}
	for _, r := range rs {
		if n := len(s.lo); n > 0 {
			last := s.hi[n-1]
			if r.lo.BitLen() == last.BitLen() {
				if nx := last.Next(); r.lo.Compare(last) <= 0 || (nx.IsValid() && r.lo == nx) {
					if r.hi.Compare(last) > 0 {
						s.hi[n-1] = r.hi
					}
					continue
				}
			}
		}
		s.lo = append(s.lo, r.lo)
		s.hi = append(s.hi, r.hi)
	}
	return s
}

// lastAddr returns the highest address in p (p masked).
func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Addr()
	bits := p.Bits()
	if a.Is4() {
		b := a.As4()
		for i := bits; i < 32; i++ {
			b[i/8] |= 1 << (7 - i%8)
		}
		return netip.AddrFrom4(b)
	}
	b := a.As16()
	for i := bits; i < 128; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom16(b)
}

// ContainsIP implements Set.
func (s *ipSet) ContainsIP(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	// Find the first range starting after a; the candidate is the one before.
	lo, hi := 0, len(s.lo)
	for lo < hi {
		m := int(uint(lo+hi) >> 1)
		if s.lo[m].Compare(a) <= 0 {
			lo = m + 1
		} else {
			hi = m
		}
	}
	return lo > 0 && a.Compare(s.hi[lo-1]) <= 0
}

// ContainsString implements Set; an IP set contains no strings.
func (s *ipSet) ContainsString(string) bool { return false }

// ranges returns the number of disjoint ranges (for the cost model).
func (s *ipSet) ranges() int { return len(s.lo) }

type stringSet map[string]struct{}

// NewStringSet builds a Set of strings (exact, case-sensitive). At most
// MaxListItems items.
func NewStringSet(items []string) (Set, error) {
	if len(items) > MaxListItems {
		return nil, fmt.Errorf("policy: string list has %d items, limit %d", len(items), MaxListItems)
	}
	return newStringSet(items), nil
}

func newStringSet(items []string) stringSet {
	s := make(stringSet, len(items))
	for _, it := range items {
		s[it] = struct{}{}
	}
	return s
}

// ContainsString implements Set.
func (s stringSet) ContainsString(v string) bool {
	_, ok := s[v]
	return ok
}

// ContainsIP implements Set; a string set contains no IPs.
func (s stringSet) ContainsIP(netip.Addr) bool { return false }

// NewSet builds a Set for a list of the given kind (ListIP or ListString),
// e.g. from an edgeconfig.List.
func NewSet(kind string, items []string) (Set, error) {
	switch kind {
	case ListIP:
		return NewIPSet(items)
	case ListString:
		return NewStringSet(items)
	}
	return nil, fmt.Errorf("policy: unknown list kind %q", kind)
}
