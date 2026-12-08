// Package egress is the edge's origin dial policy: which network addresses
// the data plane may connect to on behalf of tenants, for origin requests
// and for active health probes.
//
// Tenants choose origin addresses (IP literals or hostnames). Without a
// policy a tenant could point a pool at 127.0.0.1:<admin port>, at a cloud
// metadata service (169.254.169.254 and the others listed below) or at
// private addresses of the provider network the edge runs in, and the edge
// would connect there for them (server-side request forgery). A Guard
// judges every connection attempt at connect time, after DNS resolution:
// dial origins with the function Guard.DialFunc returns (or, at the least,
// install Guard.Control as a net.Dialer's Control function). Hostnames,
// several addresses per name and DNS rebinding therefore cannot get around
// it. Tunnel origins (tunnel:<id>) are not dialed and are not affected.
//
// The policy is operator configuration (process flags), never tenant
// configuration. Its zero value is the production default:
//
//   - Always refused, unless AllowCIDRs (or AllowLoopback, for loopback)
//     covers the address: unspecified (0.0.0.0/8, ::), loopback
//     (127.0.0.0/8, ::1), link-local unicast (169.254.0.0/16, which holds
//     the metadata service of most clouds, and fe80::/10), the cloud
//     metadata and host-agent addresses outside link-local ranges
//     (168.63.129.16, Azure's WireServer; 100.100.100.200, Alibaba Cloud;
//     192.0.0.192, Oracle Cloud; fd00:ec2::/32, AWS's IPv6 metadata, DNS
//     and time services; fd20:ce::254, Google Cloud; fd00:c1::a9fe:a9fe,
//     Oracle Cloud), multicast (224.0.0.0/4 and ff00::/8, link-local
//     multicast included), the IPv4 broadcast address, the deprecated
//     IPv4-compatible IPv6 addresses (::/96) and the local-use NAT64 prefix
//     (64:ff9b:1::/48, whose IPv4 destination cannot be judged), and the
//     addresses of the edge itself (Guard.SetLocal): those its listeners
//     are bound to and, for a wildcard bind, the host's addresses and every
//     address of a prefix assigned to a loopback interface (AnyIP).
//   - Refused unless AllowPrivate is set (or AllowCIDRs covers the
//     address): private ranges, that is RFC 1918 (10/8, 172.16/12,
//     192.168/16), unique local IPv6 (fc00::/7) and carrier-grade NAT
//     (100.64.0.0/10), and the special-purpose ranges that are not
//     globally reachable either: 192.0.0.0/24 (IETF protocol
//     assignments), 198.18.0.0/15 (benchmarking), 240.0.0.0/4 (reserved;
//     some clusters use it for pods) and fec0::/10 (deprecated site-local).
//     Private origins are meant to be reached through tunnels, whose
//     connectors dial out from the private network; opening private ranges
//     exposes the edge's own provider network to tenants (but never the
//     metadata addresses above).
//   - DenyCIDRs refuse an address whatever else says.
//
// IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) and addresses of the NAT64
// well-known prefix (64:ff9b::/96) are judged as the IPv4 address they
// embed; AllowCIDRs are matched against that IPv4 address, DenyCIDRs
// against both forms.
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
)

// MaxCIDRs bounds AllowCIDRs and DenyCIDRs together.
const MaxCIDRs = 1024

// MaxLocal bounds the edge's own addresses and prefixes given to SetLocal;
// extra ones are ignored.
const MaxLocal = 4096

// Policy is the operator's origin dial policy. The zero value is the
// secure production default (see the package documentation).
type Policy struct {
	// AllowPrivate permits private ranges (RFC 1918, fc00::/7, 100.64/10)
	// and the other special-purpose ranges that are not globally reachable
	// (see the package documentation). It never permits the cloud metadata
	// addresses, even those inside private ranges.
	AllowPrivate bool
	// AllowLoopback permits loopback addresses (127.0.0.0/8, ::1), the
	// edge's own loopback listeners included. For development and tests:
	// with it, tenant origins reach every loopback service of the host.
	AllowLoopback bool
	// AllowCIDRs permit the addresses they cover, including addresses that
	// are otherwise always refused (an operator-run sidecar on loopback, a
	// link-local service, the edge's own addresses).
	AllowCIDRs []netip.Prefix
	// DenyCIDRs refuse the addresses they cover; they win over everything.
	DenyCIDRs []netip.Prefix
}

// Guard enforces a Policy. It is safe for concurrent use; a nil *Guard
// permits everything.
type Guard struct {
	allowPrivate  bool
	allowLoopback bool
	allow, deny   []netip.Prefix
	local         atomic.Pointer[localSet]
}

// localSet is what SetLocal recorded: single addresses and whole prefixes.
type localSet struct {
	addrs map[netip.Addr]struct{}
	nets  []netip.Prefix
}

func (l *localSet) contains(a, orig netip.Addr) bool {
	if _, ok := l.addrs[a]; ok {
		return true
	}
	for _, p := range l.nets {
		if p.Contains(a) || p.Contains(orig) {
			return true
		}
	}
	return false
}

// NewGuard validates p and returns its Guard.
func NewGuard(p Policy) (*Guard, error) {
	if n := len(p.AllowCIDRs) + len(p.DenyCIDRs); n > MaxCIDRs {
		return nil, fmt.Errorf("egress: %d CIDRs exceed the limit of %d", n, MaxCIDRs)
	}
	g := &Guard{allowPrivate: p.AllowPrivate, allowLoopback: p.AllowLoopback}
	var err error
	if g.allow, err = normalize(p.AllowCIDRs, "allow"); err != nil {
		return nil, err
	}
	if g.deny, err = normalize(p.DenyCIDRs, "deny"); err != nil {
		return nil, err
	}
	return g, nil
}

// normalize masks the prefixes and turns IPv4-mapped ones into IPv4.
func normalize(ps []netip.Prefix, what string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			return nil, fmt.Errorf("egress: invalid %s CIDR %q", what, p.String())
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("egress: %s CIDR %s mixes IPv4-mapped and other IPv6 addresses", what, p)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// SetLocal records the addresses of the edge itself; they are refused
// unless AllowCIDRs (or AllowLoopback) covers them. A single-address
// prefix (/32, /128) is one address, such as one a listener is bound to; a
// wider prefix refuses every address it covers, for a prefix the host
// accepts as its own as a whole (one assigned to a loopback interface:
// anycast or AnyIP), which reaches a wildcard-bound listener at any of
// its addresses. It replaces the previous set; at most MaxLocal entries
// are kept, and invalid ones are ignored.
func (g *Guard) SetLocal(local []netip.Prefix) {
	if g == nil {
		return
	}
	ls := &localSet{addrs: make(map[netip.Addr]struct{})}
	for _, p := range local {
		if len(ls.addrs)+len(ls.nets) == MaxLocal {
			break
		}
		if !p.IsValid() {
			continue
		}
		if p.IsSingleIP() {
			ls.addrs[judged(p.Addr())] = struct{}{}
			continue
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		ls.nets = append(ls.nets, p.Masked())
	}
	g.local.Store(ls)
}

// ForbiddenError reports a destination the policy refuses.
type ForbiddenError struct {
	Addr   netip.Addr // the address dialed ("" if it could not be parsed)
	Reason string     // why it is refused, e.g. "loopback address"
}

func (e *ForbiddenError) Error() string {
	return fmt.Sprintf("egress: origin address %s is forbidden by the origin dial policy (%s)", e.Addr, e.Reason)
}

// IsForbidden reports whether err (or an error it wraps) is a
// *ForbiddenError.
func IsForbidden(err error) bool {
	var fe *ForbiddenError
	return errors.As(err, &fe)
}

// Control is a net.Dialer Control function: it refuses the connection
// before it is made unless the policy permits the resolved address. The
// dialer reports the refusal as a *net.OpError with Op "dial" wrapping a
// *ForbiddenError. Prefer DialFunc: with Control alone, a dial of several
// addresses reports the error of the first address it tried, so a refusal
// of a later one can be reported as an ordinary connection failure.
func (g *Guard) Control(_, address string, _ syscall.RawConn) error {
	if g == nil {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return &ForbiddenError{Reason: "unparsable address"}
	}
	return g.Check(ap.Addr())
}

// refusalsKey carries a dial's *refusals in the context the dialer passes
// to ControlContext.
type refusalsKey struct{}

// refusals keeps the first refusal of one dial (whose addresses may be
// tried concurrently: Happy Eyeballs).
type refusals struct {
	mu    sync.Mutex
	first *ForbiddenError
}

func (r *refusals) add(fe *ForbiddenError) {
	r.mu.Lock()
	if r.first == nil {
		r.first = fe
	}
	r.mu.Unlock()
}

func (r *refusals) get() *ForbiddenError {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.first
}

// refusedDialError is the error of a dial that failed after the policy
// refused at least one of its addresses: it is a refusal (it wraps the
// *ForbiddenError) and keeps, for the logs, the error the dialer reported.
type refusedDialError struct {
	refused *ForbiddenError
	other   error
}

func (e *refusedDialError) Error() string {
	return e.refused.Error() + "; other addresses: " + e.other.Error()
}

func (e *refusedDialError) Unwrap() error { return e.refused }

// DialFunc returns a DialContext function that dials like d with the
// policy installed: every connection attempt is judged at connect time,
// after DNS resolution, and d's own Control or ControlContext, if any, runs
// after the policy permitted the address. A refusal is never hidden by
// another address of the same dial: when a name resolves to several
// addresses (or the dialer races two address families) and the dial fails,
// its error is a refusal (IsForbidden; a *net.OpError with Op "dial") if
// the policy refused any address it tried, whichever error the dialer
// would report first. A dial that connects to a permitted address
// succeeds. d is not modified. A nil Guard returns d.DialContext.
func (g *Guard) DialFunc(d *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	if g == nil {
		return d.DialContext
	}
	dd := *d
	ctl, ctlCtx := d.Control, d.ControlContext
	dd.Control = nil
	dd.ControlContext = func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if err := g.Control(network, address, c); err != nil {
			var fe *ForbiddenError
			if r, ok := ctx.Value(refusalsKey{}).(*refusals); ok && errors.As(err, &fe) {
				r.add(fe)
			}
			return err
		}
		switch {
		case ctlCtx != nil:
			return ctlCtx(ctx, network, address, c)
		case ctl != nil:
			return ctl(network, address, c)
		}
		return nil
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		r := new(refusals)
		conn, err := dd.DialContext(context.WithValue(ctx, refusalsKey{}, r), network, address)
		if err == nil || IsForbidden(err) {
			return conn, err
		}
		if fe := r.get(); fe != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &refusedDialError{refused: fe, other: err}}
		}
		return nil, err
	}
}

// Well-known ranges the classes below do not cover with netip's helpers.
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
	// link-local ranges. They are refused like link-local addresses: only
	// AllowCIDRs open them, never AllowPrivate.
	metadata = []netip.Prefix{
		netip.MustParsePrefix("168.63.129.16/32"),       // Azure WireServer and HostGAPlugin
		netip.MustParsePrefix("100.100.100.200/32"),     // Alibaba Cloud metadata
		netip.MustParsePrefix("192.0.0.192/32"),         // Oracle Cloud metadata (legacy)
		netip.MustParsePrefix("fd00:ec2::/32"),          // AWS: IPv6 metadata (::254), DNS (::253), time (::123)
		netip.MustParsePrefix("fd20:ce::254/128"),       // Google Cloud IPv6 metadata
		netip.MustParsePrefix("fd00:c1::a9fe:a9fe/128"), // Oracle Cloud IPv6 metadata
	}
	// nonGlobal holds special-purpose ranges that are not globally
	// reachable and that netip's IsPrivate does not cover: treated as
	// private.
	nonGlobal = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
		netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
		netip.MustParsePrefix("240.0.0.0/4"),   // reserved (used for pods by some clusters)
		netip.MustParsePrefix("fec0::/10"),     // deprecated site-local
	}
)

// judged returns the address a is judged as: IPv4-mapped and NAT64
// addresses as the IPv4 address they embed, others as they are (without
// an IPv6 zone).
func judged(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte(b[12:]))
	}
	return a
}

// Check returns nil if the policy permits dialing ip, or a
// *ForbiddenError saying why not.
func (g *Guard) Check(ip netip.Addr) error {
	if g == nil {
		return nil
	}
	if !ip.IsValid() {
		return &ForbiddenError{Addr: ip, Reason: "invalid address"}
	}
	orig := ip.Unmap().WithZone("")
	a := judged(ip)
	for _, p := range g.deny {
		if p.Contains(a) || p.Contains(orig) {
			return &ForbiddenError{Addr: orig, Reason: "denied by the operator"}
		}
	}
	for _, p := range g.allow {
		if p.Contains(a) {
			return nil
		}
	}
	if g.allowLoopback && a.IsLoopback() {
		return nil
	}
	if ls := g.local.Load(); ls != nil && ls.contains(a, orig) {
		return &ForbiddenError{Addr: orig, Reason: "an address of this edge"}
	}
	if reason := alwaysDenied(a); reason != "" {
		return &ForbiddenError{Addr: orig, Reason: reason}
	}
	if !g.allowPrivate {
		if a.IsPrivate() || cgnat.Contains(a) {
			return &ForbiddenError{Addr: orig, Reason: "private address; reach private origins through a tunnel"}
		}
		if inAny(nonGlobal, a) {
			return &ForbiddenError{Addr: orig, Reason: "non-global special-purpose address, treated as private; reach private origins through a tunnel"}
		}
	}
	return nil
}

// alwaysDenied returns why a belongs to a class that is refused unless
// explicitly allowed, or "".
func alwaysDenied(a netip.Addr) string {
	switch {
	case a.IsUnspecified() || thisNetwork.Contains(a):
		return "unspecified address"
	case a.IsLoopback():
		return "loopback address"
	case a.IsLinkLocalUnicast():
		return "link-local address (cloud metadata services live there)"
	case inAny(metadata, a):
		return "cloud metadata or host-agent address"
	case a.IsMulticast():
		return "multicast address"
	case a == broadcast:
		return "broadcast address"
	case ipv4Compatible.Contains(a):
		return "deprecated IPv4-compatible address"
	case localNAT64.Contains(a):
		return "local-use NAT64 address (its IPv4 destination cannot be judged)"
	}
	return ""
}

func inAny(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
