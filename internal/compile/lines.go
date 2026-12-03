package compile

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

const (
	soaTTL       uint32 = 3600
	apexNSTTL    uint32 = 86400
	nsAddrTTL    uint32 = 3600
	challengeTTL uint32 = 60

	// SOA timers: refresh, retry, expire, minimum (negative-caching TTL).
	soaTimers = "10000 2400 604800 300"
)

// rrLine is one zone-file line: "<owner>. <ttl> IN <type> <content>".
type rrLine struct {
	owner   string // canonical, no trailing dot
	ttl     uint32
	rtype   string
	content string // RDATA in presentation format
}

func (l rrLine) String() string {
	return fmt.Sprintf("%s. %d IN %s %s", l.owner, l.ttl, l.rtype, l.content)
}

// check parses the line with miekg/dns, so every emitted line is known to
// load on the edge, and verifies it is exactly one RR of the intended type.
func (l rrLine) check() error {
	s := l.String()
	if strings.ContainsAny(s, "\n\r") {
		return fmt.Errorf("record %q contains a line break", s)
	}
	rr, err := dns.NewRR(s)
	if err != nil {
		return fmt.Errorf("record %q does not parse: %v", s, err)
	}
	if rr == nil || rr.Header().Rrtype != dns.StringToType[l.rtype] {
		return fmt.Errorf("record %q does not parse as %s", s, l.rtype)
	}
	return nil
}

// lineSet accumulates checked lines for one zone.
type lineSet struct {
	lines []rrLine
}

// add checks l and appends it; obj names the source object in errors.
func (s *lineSet) add(obj string, l rrLine) error {
	if err := l.check(); err != nil {
		return fmt.Errorf("%s: %w", obj, err)
	}
	s.lines = append(s.lines, l)
	return nil
}

// sorted returns the lines in canonical zone-file order without duplicates:
// owners in DNS canonical order (RFC 4034 §6.1, so the apex comes first),
// the SOA first at its owner, then by type, content and TTL.
func (s *lineSet) sorted() []string {
	slices.SortFunc(s.lines, compareLines)
	lines := slices.Compact(s.lines)
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.String()
	}
	return out
}

func compareLines(a, b rrLine) int {
	if c := compareNames(a.owner, b.owner); c != 0 {
		return c
	}
	if aSOA, bSOA := a.rtype == "SOA", b.rtype == "SOA"; aSOA != bSOA {
		if aSOA {
			return -1
		}
		return 1
	}
	if c := strings.Compare(a.rtype, b.rtype); c != 0 {
		return c
	}
	if c := strings.Compare(a.content, b.content); c != 0 {
		return c
	}
	return cmp.Compare(a.ttl, b.ttl)
}

// compareNames orders canonical names label by label from the right, as in
// DNS canonical ordering: "example.com" < "*.example.com" < "a.example.com".
func compareNames(a, b string) int {
	la, lb := strings.Split(a, "."), strings.Split(b, ".")
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := strings.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(la), len(lb))
}

// soaLine builds the synthesised apex SOA.
func soaLine(apex, mname, hostmaster string, serial uint32) rrLine {
	if serial == 0 {
		serial = 1
	}
	return rrLine{
		owner:   apex,
		ttl:     soaTTL,
		rtype:   "SOA",
		content: fmt.Sprintf("%s. %s. %d %s", mname, hostmaster, serial, soaTimers),
	}
}

// quoteTXT renders value as TXT RDATA: quoted, with '"' and '\' escaped,
// split into 255-byte character strings.
func quoteTXT(value string) string {
	const maxChunk = 255
	var parts []string
	for len(value) > 0 {
		n := min(len(value), maxChunk)
		chunk := strings.ReplaceAll(value[:n], `\`, `\\`)
		chunk = strings.ReplaceAll(chunk, `"`, `\"`)
		parts = append(parts, `"`+chunk+`"`)
		value = value[n:]
	}
	if len(parts) == 0 {
		return `""`
	}
	return strings.Join(parts, " ")
}
