package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Lists are named, global sets of IP addresses/prefixes or strings that
// rule expressions reference as $name.

const (
	KindList   = "lists"
	PrefixList = "ls"
)

// List kinds (edgeconfig.ListKind*).
const (
	ListKindIP     = "ip"
	ListKindString = "string"
)

// List limits.
const (
	MaxLists           = 1000
	MaxListItems       = 100_000 // policy.MaxListItems
	MaxListItemLen     = 1024    // bytes per string item
	MaxListBytes       = 8 << 20 // summed bytes of a list's items (the stored document stays far below the store's 16 MiB)
	MaxListDescription = 1024
	// MaxListItemsChange bounds the items added plus removed by one
	// incremental update.
	MaxListItemsChange = 10_000
)

var listNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// List is a named set referenced from expressions as $Name.
type List struct {
	Meta
	Name        string   `json:"name"`  // unique; ^[a-z][a-z0-9_]{0,63}$
	Kind        string   `json:"kind"`  // ip | string
	Zones       []string `json:"zones"` // shared with (sharing.go); after kind, so name, kind and zones are read without the items
	Description string   `json:"description,omitempty"`
	Items       []string `json:"items"` // normalised, de-duplicated, sorted
}

func (l *List) ScopeID() string { return "" }

// Normalize trims the name and description, sorts the zones (nil stays
// nil) and canonicalises the items (see NormalizeListItems). Invalid items
// are kept as they are so that Validate can report them.
func (l *List) Normalize() {
	l.Name = strings.TrimSpace(l.Name)
	l.Kind = strings.TrimSpace(l.Kind)
	l.Description = strings.TrimSpace(l.Description)
	l.Zones = NormalizeShareZones(l.Zones)
	if items, err := NormalizeListItems(l.Kind, l.Items); err == nil {
		l.Items = items
	}
	if l.Items == nil {
		l.Items = []string{}
	}
}

// Validate checks the name, kind, description, zones and every item.
func (l *List) Validate() error {
	ve := &ValidationError{}
	if !listNameRe.MatchString(l.Name) {
		ve.Add("name", "must be 1-64 characters of a-z, 0-9 and '_', starting with a letter")
	}
	if l.Kind != ListKindIP && l.Kind != ListKindString {
		ve.Add("kind", "must be \"ip\" or \"string\"")
		return ve.Err()
	}
	if len(l.Description) > MaxListDescription || !printableText(l.Description) {
		ve.Add("description", "must be at most %d bytes of printable text", MaxListDescription)
	}
	validateShareZones(ve, "zones", l.Zones)
	if _, err := NormalizeListItems(l.Kind, l.Items); err != nil {
		ve.Merge("", err)
	}
	return ve.Err()
}

// NormalizeListItems validates items of a list of kind and returns them
// canonical, de-duplicated and sorted:
//   - ip: addresses and CIDR prefixes, IPv4-mapped IPv6 converted to IPv4,
//     prefixes masked; a full-length prefix is written as the address.
//     Sorted by address family, address, then prefix length.
//   - string: non-empty, valid UTF-8, at most MaxListItemLen bytes; kept
//     exactly (case-sensitive), sorted byte-wise.
//
// Errors are a *ValidationError naming the first invalid items (by index).
func NormalizeListItems(kind string, items []string) ([]string, error) {
	if len(items) > MaxListItems {
		return nil, Invalid("items", "has %d items; the limit is %d", len(items), MaxListItems)
	}
	ve := &ValidationError{}
	bad := func(i int, format string, args ...any) {
		if len(ve.Errors) < 20 {
			ve.Add(fmt.Sprintf("items[%d]", i), format, args...)
		}
	}
	switch kind {
	case ListKindIP:
		pfxs := make([]netip.Prefix, 0, len(items))
		for i, it := range items {
			p, err := ParseListIP(it)
			if err != nil {
				bad(i, "%v", err)
				continue
			}
			pfxs = append(pfxs, p)
		}
		if err := ve.Err(); err != nil {
			return nil, err
		}
		slices.SortFunc(pfxs, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		pfxs = slices.Compact(pfxs)
		out := make([]string, len(pfxs))
		for i, p := range pfxs {
			if p.IsSingleIP() {
				out[i] = p.Addr().String()
			} else {
				out[i] = p.String()
			}
		}
		return out, nil
	case ListKindString:
		out := make([]string, 0, len(items))
		total := 0
		for i, it := range items {
			switch {
			case it == "":
				bad(i, "empty string")
			case len(it) > MaxListItemLen:
				bad(i, "longer than %d bytes", MaxListItemLen)
			case !utf8.ValidString(it):
				bad(i, "not valid UTF-8")
			default:
				out = append(out, it)
				total += len(it)
			}
		}
		if err := ve.Err(); err != nil {
			return nil, err
		}
		if total > MaxListBytes {
			return nil, Invalid("items", "hold %d bytes; the limit is %d", total, MaxListBytes)
		}
		slices.Sort(out)
		return slices.Compact(out), nil
	}
	return nil, Invalid("kind", "must be \"ip\" or \"string\"")
}

// ParseListIP parses an IP list item: an address or a CIDR prefix, IPv4 or
// IPv6, without a zone. IPv4-mapped IPv6 is converted to IPv4 and the
// prefix is masked. An address is returned as a full-length prefix.
func ParseListIP(s string) (netip.Prefix, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return netip.Prefix{}, fmt.Errorf("empty item")
	}
	if strings.Contains(t, "/") {
		p, err := netip.ParsePrefix(t)
		if err != nil || p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("%q is not a valid CIDR prefix", clip(s, 80))
		}
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			if bits < 96 {
				return netip.Prefix{}, fmt.Errorf("%q: an IPv4-mapped prefix needs at least /96", clip(s, 80))
			}
			a, bits = a.Unmap(), bits-96
		}
		return netip.PrefixFrom(a, bits).Masked(), nil
	}
	a, err := netip.ParseAddr(t)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q is not a valid IP address or CIDR prefix", clip(s, 80))
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
