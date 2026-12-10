// Package originaddr classifies origin IP addresses as the edge's origin
// dial policy (internal/edge/egress) judges them. The edge enforces the
// policy at connect time; the control plane uses the same classification
// at save time, to refuse an origin no edge will ever dial and to warn
// about one the edges refuse unless an option allows it. It is shared by
// both sides (which may not import each other) and imports only the
// standard library.
//
// The classes, for an address no operator CIDR covers:
//
//   - Forbidden: refused whatever the policy's options: unspecified
//     (0.0.0.0/8, ::), link-local unicast (169.254.0.0/16, which holds the
//     metadata service of most clouds, and fe80::/10), the cloud metadata
//     and host-agent addresses outside link-local ranges (168.63.129.16,
//     100.100.100.200, 192.0.0.192, fd00:ec2::/32, fd20:ce::254,
//     fd00:c1::a9fe:a9fe), multicast (224.0.0.0/4, ff00::/8), the IPv4
//     broadcast address, the deprecated IPv4-compatible IPv6 addresses
//     (::/96) and the local-use NAT64 prefix (64:ff9b:1::/48). Only an
//     operator allow CIDR opens them.
//   - Loopback (127.0.0.0/8, ::1): refused unless the policy allows
//     loopback origins.
//   - Private: RFC 1918, unique local IPv6 (fc00::/7), carrier-grade NAT
//     (100.64.0.0/10) and the special-purpose ranges that are not globally
//     reachable (192.0.0.0/24, 198.18.0.0/15, 240.0.0.0/4, fec0::/10):
//     refused unless the policy allows private origins. The metadata
//     addresses inside these ranges are Forbidden, not Private.
//   - Public: everything else.
//
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) and addresses of the NAT64
// well-known prefix (64:ff9b::/96) are judged as the IPv4 address they
// embed (Judged). Hostnames are not addresses: the edge judges what they
// resolve to when it connects.
package originaddr

import "net/netip"

// Class is how the origin dial policy treats an address that no operator
// CIDR covers.
type Class uint8

// Classes, from the most to the least permissive.
const (
	Public    Class = iota // dialed under every policy
	Private                // refused unless private origins are allowed
	Loopback               // refused unless loopback origins are allowed
	Forbidden              // refused whatever the options; only an allow CIDR opens it
)

func (c Class) String() string {
	switch c {
	case Public:
		return "public"
	case Private:
		return "private"
	case Loopback:
		return "loopback"
	case Forbidden:
		return "forbidden"
	}
	return "unknown"
}

// Well-known ranges the classes cover that netip's helpers do not.
var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	broadcast   = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	// ipv4Compatible holds the deprecated IPv4-compatible IPv6 addresses
	// (::a.b.c.d), which an automatic tunnel (sit) may carry to IPv4.
	ipv4Compatible = netip.MustParsePrefix("::/96")
	// localNAT64 is the local-use NAT64 prefix (RFC 8215): where it embeds
	// the IPv4 address depends on the operator's translator, so the
	// destination cannot be judged.
	localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	// metadata holds the cloud metadata and host-agent addresses outside
	// link-local ranges. They are Forbidden like link-local addresses:
	// only an allow CIDR opens them, never allowing private origins.
	metadata = []netip.Prefix{
		netip.MustParsePrefix("168.63.129.16/32"),       // Azure WireServer and HostGAPlugin
		netip.MustParsePrefix("100.100.100.200/32"),     // Alibaba Cloud metadata
		netip.MustParsePrefix("192.0.0.192/32"),         // Oracle Cloud metadata (legacy)
		netip.MustParsePrefix("fd00:ec2::/32"),          // AWS: IPv6 metadata (::254), DNS (::253), time (::123)
		netip.MustParsePrefix("fd20:ce::254/128"),       // Google Cloud IPv6 metadata
		netip.MustParsePrefix("fd00:c1::a9fe:a9fe/128"), // Oracle Cloud IPv6 metadata
	}
	// nonGlobal holds special-purpose ranges that are not globally
	// reachable and that netip's IsPrivate does not cover: Private.
	nonGlobal = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),   // reserved (used for pods by some clusters)
		netip.MustParsePrefix("fec0::/10"),     // deprecated site-local
	}
)

// Judged returns the address a is judged as: IPv4-mapped and NAT64
// (64:ff9b::/96) addresses as the IPv4 address they embed, others as they
// are, without an IPv6 zone.
func Judged(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

// Classify returns the class of ip (judged first: see Judged) and, unless
// it is Public, why the policy refuses it, e.g. "loopback address". An
// invalid address is Forbidden.
func Classify(ip netip.Addr) (Class, string) {
	if !ip.IsValid() {
		return Forbidden, "invalid address"
	}
	a := Judged(ip)
	switch {
	case a.IsUnspecified() || thisNetwork.Contains(a):
		return Forbidden, "unspecified address"
	case a.IsLoopback():
		return Loopback, "loopback address"
	case a.IsLinkLocalUnicast():
		return Forbidden, "link-local address (cloud metadata services live there)"
	case inAny(metadata, a):
		return Forbidden, "cloud metadata or host-agent address"
	case a.IsMulticast():
		return Forbidden, "multicast address"
	case a == broadcast:
		return Forbidden, "broadcast address"
	case ipv4Compatible.Contains(a):
		return Forbidden, "deprecated IPv4-compatible address"
	case localNAT64.Contains(a):
		return Forbidden, "local-use NAT64 address (its IPv4 destination cannot be judged)"
	case a.IsPrivate() || cgnat.Contains(a):
		return Private, "private address; reach private origins through a tunnel"
	case inAny(nonGlobal, a):
		return Private, "non-global special-purpose address, treated as private; reach private origins through a tunnel"
	}
	return Public, ""
}

// NormalizePrefix masks p and turns an IPv4-mapped prefix into the IPv4
// prefix it covers, as operator CIDRs are matched against judged
// addresses. ok is false for an invalid prefix, or an IPv4-mapped one
// shorter than /96 (it would mix IPv4-mapped and other IPv6 addresses).
func NormalizePrefix(p netip.Prefix) (_ netip.Prefix, ok bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func inAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
