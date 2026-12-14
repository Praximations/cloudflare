package control

import (
	"fmt"
	"net/netip"

	"github.com/Praximations/cloudflare/internal/edgeconfig/originaddr"
	"github.com/Praximations/cloudflare/internal/model"
)

// Pool origins are judged at save time as the edges will judge them at
// connect time (internal/edge/egress, which shares its address classes
// with this file through internal/edgeconfig/originaddr), so an operator
// learns at once, not from a 502 at request time:
//
//   - an IP literal no edge dials whatever its options (unspecified,
//     link-local including the cloud metadata addresses, multicast,
//     broadcast, …), or one Options.EdgeOrigins.DenyCIDRs covers, is
//     refused: a validation error (HTTP 422) naming origins[i].address;
//   - one the edges refuse unless an option allows it (loopback, private)
//     is saved, with a warning naming that edge option (PoolWarnings);
//   - Options.EdgeOrigins.AllowCIDRs open any address they cover, as the
//     edges' -origin-allow-cidr does.
//
// Hostnames are not resolved at save time (the edge judges what they
// resolve to when it connects) and tunnel origins are not dialed.

// EdgeOriginPolicy mirrors the origin dial policy the edges run with (the
// edge flags named by the EdgeOption* constants), for judging pool origins
// at save time. The zero value is the edges' production default.
type EdgeOriginPolicy struct {
	// AllowLoopback: the edges allow loopback origins.
	AllowLoopback bool
	// AllowPrivate: the edges allow private origins.
	AllowPrivate bool
	// AllowCIDRs are the edges' allow CIDRs: addresses they cover are
	// neither refused nor warned about.
	AllowCIDRs []netip.Prefix
	// DenyCIDRs are the edges' deny CIDRs: addresses they cover are refused,
	// whatever else says.
	DenyCIDRs []netip.Prefix
}

// The edge options (flags of `platform edge`) an origin warning names.
const (
	EdgeOptionAllowLoopback = "-origin-allow-loopback"
	EdgeOptionAllowPrivate  = "-origin-allow-private"
	EdgeOptionAllowCIDR     = "-origin-allow-cidr"
)

// Kinds of OriginWarning.
const (
	WarnOriginLoopback = "origin_loopback"
	WarnOriginPrivate  = "origin_private"
)

// maxEdgeOriginCIDRs bounds EdgeOriginPolicy's CIDRs together, as the edge
// bounds its own (egress.MaxCIDRs).
const maxEdgeOriginCIDRs = 1024

// OriginWarning is a pool origin that was saved but that edges refuse to
// dial unless their EdgeOption allows it: requests routed to it fail
// (502) on edges without that option. Kind WarnOriginCAUnused (origin_ca.go)
// is a pool-level warning: Field "origin_ca_pem", no Address or EdgeOption.
type OriginWarning struct {
	Kind       string `json:"kind"`                  // WarnOriginLoopback, WarnOriginPrivate or WarnOriginCAUnused
	Field      string `json:"field"`                 // e.g. "origins[0].address"
	Address    string `json:"address,omitempty"`     // the origin's address
	EdgeOption string `json:"edge_option,omitempty"` // the edge option that allows it
	Message    string `json:"message"`
}

// originPolicy is a checked EdgeOriginPolicy, CIDRs normalised.
type originPolicy struct {
	allowLoopback, allowPrivate bool
	allow, deny                 []netip.Prefix
}

func newOriginPolicy(p EdgeOriginPolicy) (originPolicy, error) {
	if n := len(p.AllowCIDRs) + len(p.DenyCIDRs); n > maxEdgeOriginCIDRs {
		return originPolicy{}, fmt.Errorf("control: EdgeOrigins has %d CIDRs, more than %d", n, maxEdgeOriginCIDRs)
	}
	op := originPolicy{allowLoopback: p.AllowLoopback, allowPrivate: p.AllowPrivate}
	for _, l := range []struct {
		in   []netip.Prefix
		out  *[]netip.Prefix
		what string
	}{{p.AllowCIDRs, &op.allow, "AllowCIDRs"}, {p.DenyCIDRs, &op.deny, "DenyCIDRs"}} {
		for _, c := range l.in {
			n, ok := originaddr.NormalizePrefix(c)
			if !ok {
				return originPolicy{}, fmt.Errorf("control: EdgeOrigins.%s: invalid CIDR %q (an IPv4-mapped prefix must be at least /96)", l.what, c.String())
			}
			*l.out = append(*l.out, n)
		}
	}
	return op, nil
}

// verdict is how the edges treat an origin's IP literal.
type verdict struct {
	refused string // why no edge dials it; "" if some may
	denied  bool   // refused by a deny CIDR, which no allow CIDR overrides
	warn    string // WarnOrigin* if edges dial it only with an option
	option  string // that option
	why     string // the address's class, for the warning
}

// judge returns how the edges treat ip, in the order the edge's
// egress.Guard.Check judges it (deny CIDRs, allow CIDRs, then the class).
func (op originPolicy) judge(ip netip.Addr) verdict {
	orig, a := ip.Unmap().WithZone(""), originaddr.Judged(ip)
	for _, p := range op.deny {
		if p.Contains(a) || p.Contains(orig) {
			return verdict{refused: "denied by the operator (edge -origin-deny-cidr)", denied: true}
		}
	}
	for _, p := range op.allow {
		if p.Contains(a) {
			return verdict{}
		}
	}
	switch class, why := originaddr.Classify(a); class {
	case originaddr.Forbidden:
		return verdict{refused: why}
	case originaddr.Loopback:
		if !op.allowLoopback {
			return verdict{warn: WarnOriginLoopback, option: EdgeOptionAllowLoopback, why: why}
		}
	case originaddr.Private:
		if !op.allowPrivate {
			return verdict{warn: WarnOriginPrivate, option: EdgeOptionAllowPrivate, why: why}
		}
	}
	return verdict{}
}

// originIP returns the IP literal of an origin address, if it is one.
func originIP(address string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(address)
	return a, err == nil
}

// checkPoolOrigins refuses p if an origin's IP literal is one no edge will
// dial: a *model.ValidationError naming origins[i].address.
func (s *Service) checkPoolOrigins(p *model.Pool) error {
	ve := &model.ValidationError{}
	for i, o := range p.Origins {
		a, ok := originIP(o.Address)
		if !ok {
			continue
		}
		v := s.origins.judge(a)
		switch {
		case v.denied:
			ve.Add(fmt.Sprintf("origins[%d].address", i), "edges never dial %s: %s", o.Address, v.refused)
		case v.refused != "":
			ve.Add(fmt.Sprintf("origins[%d].address", i),
				"edges never dial %s: %s; only an edge %s covering it (mirrored on the control plane) allows it", o.Address, v.refused, EdgeOptionAllowCIDR)
		}
	}
	return ve.Err()
}

// PoolWarnings returns p's origins that edges refuse unless an option
// allows them (loopback, private), per Options.EdgeOrigins. They do not
// stop a save: CreatePool and UpdatePool refuse only origins no edge will
// ever dial. Hostname and tunnel origins never warn. A pool whose origin
// CA bundle no zone in ssl_mode strict uses also gets WarnOriginCAUnused
// (origin_ca.go).
func (s *Service) PoolWarnings(p *model.Pool) []OriginWarning {
	if p == nil {
		return nil
	}
	var out []OriginWarning
	for i, o := range p.Origins {
		a, ok := originIP(o.Address)
		if !ok {
			continue
		}
		if v := s.origins.judge(a); v.warn != "" {
			out = append(out, OriginWarning{
				Kind: v.warn, Field: fmt.Sprintf("origins[%d].address", i), Address: o.Address, EdgeOption: v.option,
				Message: fmt.Sprintf("edges refuse to dial %s (%s) unless they run with %s; requests routed to it fail on edges without it",
					o.Address, v.why, v.option),
			})
		}
	}
	if w, ok := s.originCAUnused(p); ok { // origin_ca.go
		out = append(out, w)
	}
	return out
}
