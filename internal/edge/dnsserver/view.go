// Package dnsserver is the edge's authoritative DNS server.
//
// It follows the edge module pattern: Build turns one edgeconfig.Config into
// an immutable View (indexed zone tables), View.Resolve is a pure function
// from a query to a response over that View, and Server owns the long-lived
// UDP/TCP listeners and asks a callback for the current View on every query.
//
// Nothing in a View is mutated after Build returns, except its query
// counters (atomics; see ViewStats). Resolve shares the View's RRs with the
// responses it builds and copies any RR whose owner or TTL has to change
// (wildcard synthesis), so concurrent queries against one View are safe
// without locks.
//
// Proxied names answer with the platform edge addresses. The Server steers
// those answers (ResolveSteered): it withholds the addresses of nodes that
// the health feed (configsync.Feed, contract C4; Server.SetFeed) marks down,
// within floors that bound how much a wrong feed can withdraw, ignores a
// stale feed, and caps each answer with a stable per-name subset (D7).
package dnsserver

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const (
	// maxChase bounds the number of CNAME links followed inside a zone.
	maxChase = 8
	// ednsUDPSize is the EDNS0 UDP payload size advertised and enforced
	// (DNS flag day 2020 recommendation).
	ednsUDPSize = 1232
	// maxWarnings bounds View.Warnings; the rest are counted.
	maxWarnings = 256
	// maxRefusedWarnings bounds the refused zones that View.Warnings names.
	// There can be thousands, and other problems need room; the rest are
	// counted.
	maxRefusedWarnings = 8
	// maxRecordLen bounds one record line (record content is limited to 4 KiB
	// by the control plane; this is the defence-in-depth gate).
	maxRecordLen = 16 << 10
	// defaultRecordTTL applies to record lines without an explicit TTL.
	defaultRecordTTL = 3600
)

// View is the immutable DNS view of one config snapshot.
type View struct {
	zones    map[string]*zone // apex (lowercase FQDN) -> zone
	warnings []string

	// Counters of the queries a Server answered from this View (Stats).
	queries, panics atomic.Uint64

	// edge4 and edge6 are the usable platform edge addresses by family, in
	// config order. The A and AAAA RRsets of every proxied name hold one RR
	// per entry, in the same order, so steering selects RRs by index.
	edge4, edge6 []edgeAddr
}

// edgeAddr is one platform edge address and the node serving it ("" for a
// static address, which steering never removes).
type edgeAddr struct {
	addr   netip.Addr
	nodeID string
}

// zone is one indexed authoritative zone.
type zone struct {
	apex   string
	name   string // apex without the trailing dot, as reported to OnQuery
	negSOA dns.RR // apex SOA with TTL min(SOA TTL, MINIMUM), for negative answers

	// refused: the zone needs something this build does not implement
	// (edgeconfig.Unmet), so every query at or below its apex is answered
	// REFUSED. Only apex and name are set then.
	refused bool

	nodes map[string]*node     // owner -> RRsets (never empty)
	names map[string]struct{}  // every existing name, including empty non-terminals
	cuts  map[string]*referral // delegation points (NS owners other than the apex)
	// wild maps a closest encloser to its wildcard child "*.<encloser>". The
	// node is nil when the wildcard name is itself an empty non-terminal.
	wild map[string]*node
}

// node holds the RRsets at one owner name.
type node struct {
	sets map[uint16][]dns.RR
	// anyType is the RRset returned for qtype ANY (RFC 8482 minimal answer).
	anyType uint16
	// target is the lowercase CNAME target if the node has a CNAME.
	target string
	// ref is non-nil when the node is a delegation point.
	ref *referral
	// proxied marks a proxied name: its A and AAAA RRsets are the platform
	// edge addresses (View.edge4, View.edge6), subject to steering.
	proxied bool
}

// referral is the precomputed answer for a delegation point.
type referral struct {
	ns   []dns.RR // NS RRset at the cut
	glue []dns.RR // in-zone A/AAAA for the NS targets
}

// ViewStats are the counters of the queries a Server answered from one
// View, so that a config generation is judged by its own queries (the
// edge watchdog's gate metrics) rather than by process-wide deltas.
type ViewStats struct {
	Queries uint64 // queries answered from this View, SERVFAIL after a recovered panic included
	Panics  uint64 // panics recovered while answering from this View
}

// Stats returns the View's query counters (zero for a nil View).
func (v *View) Stats() ViewStats {
	if v == nil {
		return ViewStats{}
	}
	return ViewStats{Queries: v.queries.Load(), Panics: v.panics.Load()}
}

// Warnings returns the per-item problems Build skipped over (unparsable
// records, out-of-zone owners, proxied conflicts, …). The slice is a copy.
func (v *View) Warnings() []string {
	if v == nil {
		return nil
	}
	return slices.Clone(v.warnings)
}

// Build indexes cfg for DNS resolution. Per-item content problems are skipped
// and reported in Warnings; structural problems (invalid or duplicate zone
// names, a zone without exactly one apex SOA) are errors. The records of a
// refused zone are not read: a later build may write them in a way this one
// does not know.
func Build(cfg *edgeconfig.Config) (*View, error) {
	if cfg == nil {
		return nil, errors.New("dnsserver: nil config")
	}
	b := &builder{}
	v4, v6 := b.edgeAddrs(cfg.Platform.EdgeAddrs)
	v := &View{zones: make(map[string]*zone, len(cfg.Zones)), edge4: v4, edge6: v6}
	anyProxied := false
	refused := 0
	for i := range cfg.Zones {
		zc := &cfg.Zones[i]
		apex, err := zoneApex(zc.Name)
		if err != nil {
			return nil, err
		}
		if _, dup := v.zones[apex]; dup {
			return nil, fmt.Errorf("dnsserver: duplicate zone %q", zc.Name)
		}
		if _, needs := edgeconfig.Unmet(zc); len(needs) > 0 {
			v.zones[apex] = &zone{apex: apex, name: strings.TrimSuffix(apex, "."), refused: true}
			if refused++; refused <= maxRefusedWarnings {
				for i, n := range needs {
					needs[i] = strconv.Quote(n)
				}
				b.warnf("zone %s needs %s, which this edge does not have: its DNS queries are answered REFUSED; upgrade this edge",
					zc.Name, strings.Join(needs, ", "))
			}
			continue
		}
		z, err := b.buildZone(apex, zc, v4, v6, cfg.Platform.ProxiedTTL)
		if err != nil {
			return nil, err
		}
		v.zones[apex] = z
		anyProxied = anyProxied || len(zc.Proxied) > 0
	}
	if n := refused - maxRefusedWarnings; n > 0 {
		b.warnf("%d more zone(s) need something this edge does not have: their DNS queries are answered REFUSED; upgrade this edge", n)
	}
	if anyProxied && len(v4) == 0 && len(v6) == 0 {
		b.warnf("platform: no usable edge addresses; proxied names answer NODATA for A/AAAA")
	}
	v.warnings = b.result()
	return v, nil
}

func zoneApex(name string) (string, error) {
	n := strings.TrimSpace(name)
	if n == "" || n == "." {
		return "", fmt.Errorf("dnsserver: invalid zone name %q", name)
	}
	apex := dns.CanonicalName(n)
	if _, ok := dns.IsDomainName(apex); !ok {
		return "", fmt.Errorf("dnsserver: invalid zone name %q", name)
	}
	return apex, nil
}

// builder accumulates warnings across one Build.
type builder struct {
	warnings   []string
	suppressed int
}

func (b *builder) warnf(format string, args ...any) {
	if len(b.warnings) >= maxWarnings {
		b.suppressed++
		return
	}
	b.warnings = append(b.warnings, fmt.Sprintf(format, args...))
}

func (b *builder) result() []string {
	if b.suppressed > 0 {
		return append(b.warnings, fmt.Sprintf("%d more warnings suppressed", b.suppressed))
	}
	return b.warnings
}

// edgeAddrs splits the platform edge addresses into IPv4 and IPv6, skipping
// (and warning about) unusable entries and duplicates. Of duplicate IPs the
// first entry (and its NodeID) wins.
func (b *builder) edgeAddrs(addrs []edgeconfig.EdgeAddr) (v4, v6 []edgeAddr) {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	for i, ea := range addrs {
		a, err := netip.ParseAddr(strings.TrimSpace(ea.IP))
		if err != nil || a.Zone() != "" {
			b.warnf("platform: edge address %d (%q) is not a usable IP; skipped", i, clip(ea.IP, 64))
			continue
		}
		a = a.Unmap()
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		e := edgeAddr{addr: a, nodeID: strings.TrimSpace(ea.NodeID)}
		if a.Is4() {
			v4 = append(v4, e)
		} else {
			v6 = append(v6, e)
		}
	}
	return v4, v6
}

// parseRR parses one zone-file line holding exactly one absolute record.
// Unlike dns.NewRR it never honours $INCLUDE (which would read local files)
// or any other directive, and it never panics.
func parseRR(line string) (rr dns.RR, err error) {
	defer func() {
		if p := recover(); p != nil {
			rr, err = nil, fmt.Errorf("parser panic: %v", p)
		}
	}()
	t := strings.TrimSpace(line)
	if t == "" || t[0] == ';' {
		return nil, nil
	}
	if len(line) > maxRecordLen {
		return nil, fmt.Errorf("record line longer than %d bytes", maxRecordLen)
	}
	if t[0] == '$' {
		return nil, errors.New("zone file directives are not allowed")
	}
	zp := dns.NewZoneParser(strings.NewReader(line+"\n"), ".", "")
	zp.SetDefaultTTL(defaultRecordTTL)
	zp.SetIncludeAllowed(false)
	rr, ok := zp.Next()
	if err := zp.Err(); err != nil {
		return nil, err
	}
	if !ok || rr == nil {
		return nil, errors.New("line holds no record")
	}
	if _, more := zp.Next(); more || zp.Err() != nil {
		return nil, errors.New("line holds more than one record")
	}
	return rr, nil
}

// unservableType reports types that must never appear as zone data.
func unservableType(t uint16) bool {
	switch t {
	case dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY, dns.TypeAXFR, dns.TypeIXFR,
		dns.TypeANY, dns.TypeMAILA, dns.TypeMAILB, dns.TypeNone, dns.TypeReserved:
		return true
	}
	return false
}

func (b *builder) buildZone(apex string, zc *edgeconfig.Zone, v4, v6 []edgeAddr, proxiedTTL uint32) (*zone, error) {
	z := &zone{
		apex:  apex,
		name:  strings.TrimSuffix(apex, "."),
		nodes: make(map[string]*node),
		names: make(map[string]struct{}),
		cuts:  make(map[string]*referral),
		wild:  make(map[string]*node),
	}
	seen := make(map[string]struct{}, len(zc.Records)) // exact-duplicate suppression

	for i, line := range zc.Records {
		rr, err := parseRR(line)
		if err != nil {
			b.warnf("zone %s: record %d (%q): %v; skipped", zc.Name, i, clip(line, 80), err)
			continue
		}
		if rr == nil {
			continue // blank line or comment
		}
		h := rr.Header()
		h.Name = dns.CanonicalName(h.Name)
		switch {
		case h.Class != dns.ClassINET:
			b.warnf("zone %s: record %d (%q): class %s is not IN; skipped", zc.Name, i, clip(line, 80), dns.Class(h.Class))
			continue
		case unservableType(h.Rrtype):
			b.warnf("zone %s: record %d (%q): type %s cannot be zone data; skipped", zc.Name, i, clip(line, 80), dns.Type(h.Rrtype))
			continue
		case !inZone(h.Name, apex):
			b.warnf("zone %s: record %d (%q): owner %s is outside the zone; skipped", zc.Name, i, clip(line, 80), h.Name)
			continue
		case h.Rrtype == dns.TypeSOA && h.Name != apex:
			b.warnf("zone %s: record %d (%q): SOA not at the apex; skipped", zc.Name, i, clip(line, 80))
			continue
		}
		key := rrKey(rr)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		z.add(rr)
	}

	// Exactly one apex SOA.
	var soa *dns.SOA
	if n := z.nodes[apex]; n != nil {
		if set := n.sets[dns.TypeSOA]; len(set) == 1 {
			soa, _ = set[0].(*dns.SOA)
		} else if len(set) > 1 {
			return nil, fmt.Errorf("dnsserver: zone %s: %d SOA records at the apex, want exactly one", zc.Name, len(set))
		}
	}
	if soa == nil {
		return nil, fmt.Errorf("dnsserver: zone %s: no SOA record at the apex", zc.Name)
	}

	b.applyProxied(z, zc, v4, v6, proxiedTTL)
	b.checkCNAMEs(z, zc.Name)

	// Drop nodes emptied above, then record every name and its ancestors up
	// to the apex (empty non-terminals). Proxied names were added to names by
	// applyProxied so that a proxied name without edge addresses is NODATA,
	// not NXDOMAIN.
	for owner, n := range z.nodes {
		if len(n.sets) == 0 {
			delete(z.nodes, owner)
		}
	}
	for owner := range z.nodes {
		z.addName(owner)
	}

	for _, n := range z.nodes {
		normalizeTTLs(n)
	}
	for owner, n := range z.nodes {
		n.anyType = preferredANYType(n)
		if cn := n.sets[dns.TypeCNAME]; len(cn) > 0 {
			if c, ok := cn[0].(*dns.CNAME); ok {
				n.target = dns.CanonicalName(c.Target)
			}
		}
		if owner != apex && len(n.sets[dns.TypeNS]) > 0 {
			n.ref = z.buildReferral(n.sets[dns.TypeNS])
			z.cuts[owner] = n.ref
		}
	}
	for name := range z.names {
		if isWildcard(name) {
			if p, ok := parentName(name); ok {
				z.wild[p] = z.nodes[name] // nil for an empty non-terminal wildcard
			}
		}
	}

	neg := dns.Copy(soa)
	neg.Header().Ttl = min(soa.Hdr.Ttl, soa.Minttl)
	z.negSOA = neg
	return z, nil
}

// rrKey identifies an RR for exact-duplicate detection (TTL excluded).
func rrKey(rr dns.RR) string {
	h := rr.Header()
	s := rr.String()
	rdata := strings.TrimPrefix(s, h.String())
	return fmt.Sprintf("%s\x00%d\x00%s", h.Name, h.Rrtype, rdata)
}

func (z *zone) add(rr dns.RR) {
	h := rr.Header()
	n := z.nodes[h.Name]
	if n == nil {
		n = &node{sets: make(map[uint16][]dns.RR, 2)}
		z.nodes[h.Name] = n
	}
	n.sets[h.Rrtype] = append(n.sets[h.Rrtype], rr)
}

// addName records name and all its ancestors up to (and including) the apex.
func (z *zone) addName(name string) {
	for n := name; ; {
		if _, ok := z.names[n]; ok && n != name {
			return // ancestors already recorded
		}
		z.names[n] = struct{}{}
		if n == z.apex {
			return
		}
		p, ok := parentName(n)
		if !ok {
			return
		}
		n = p
	}
}

// applyProxied replaces A/AAAA/CNAME data at proxied names with the platform
// edge addresses (one RR per address, in the order of v4 and v6).
func (b *builder) applyProxied(z *zone, zc *edgeconfig.Zone, v4, v6 []edgeAddr, ttl uint32) {
	done := make(map[string]struct{}, len(zc.Proxied))
	for _, p := range zc.Proxied {
		raw := strings.TrimSpace(p.Name)
		if raw == "" {
			b.warnf("zone %s: empty proxied name; skipped", zc.Name)
			continue
		}
		owner := dns.CanonicalName(raw)
		if _, ok := dns.IsDomainName(owner); !ok {
			b.warnf("zone %s: proxied name %q is not a valid name; skipped", zc.Name, clip(p.Name, 80))
			continue
		}
		if !inZone(owner, z.apex) {
			b.warnf("zone %s: proxied name %s is outside the zone; skipped", zc.Name, owner)
			continue
		}
		if _, dup := done[owner]; dup {
			continue
		}
		done[owner] = struct{}{}

		n := z.nodes[owner]
		if n == nil {
			n = &node{sets: make(map[uint16][]dns.RR, 2)}
			z.nodes[owner] = n
		}
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
			if len(n.sets[t]) > 0 {
				b.warnf("zone %s: %s records at proxied name %s are ignored (proxied names answer with edge addresses)", zc.Name, dns.Type(t), owner)
				delete(n.sets, t)
			}
		}
		for _, e := range v4 {
			n.sets[dns.TypeA] = append(n.sets[dns.TypeA], &dns.A{
				Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IP(e.addr.AsSlice()),
			})
		}
		for _, e := range v6 {
			n.sets[dns.TypeAAAA] = append(n.sets[dns.TypeAAAA], &dns.AAAA{
				Hdr:  dns.RR_Header{Name: owner, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: net.IP(e.addr.AsSlice()),
			})
		}
		n.proxied = true
		z.addName(owner)
	}
}

// checkCNAMEs enforces the CNAME rules that resolution relies on: one CNAME
// per name and none at the apex. CNAME-and-other-data is reported but kept
// (an RRset of the queried type wins over the CNAME).
func (b *builder) checkCNAMEs(z *zone, zoneName string) {
	for _, owner := range slices.Sorted(maps.Keys(z.nodes)) {
		n := z.nodes[owner]
		cn := n.sets[dns.TypeCNAME]
		if len(cn) == 0 {
			continue
		}
		if owner == z.apex {
			b.warnf("zone %s: CNAME at the zone apex is not allowed; skipped", zoneName)
			delete(n.sets, dns.TypeCNAME)
			continue
		}
		if len(cn) > 1 {
			b.warnf("zone %s: %d CNAME records at %s; only the first is used", zoneName, len(cn), owner)
			n.sets[dns.TypeCNAME] = cn[:1:1]
		}
		for t := range n.sets {
			switch t {
			case dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC:
				continue
			}
			b.warnf("zone %s: CNAME and other data at %s", zoneName, owner)
			break
		}
	}
}

// normalizeTTLs gives every RR of an RRset the RRset's lowest TTL (RFC 2181
// §5.2). The RRs are freshly parsed and not yet shared.
func normalizeTTLs(n *node) {
	for _, set := range n.sets {
		if len(set) < 2 {
			continue
		}
		lo := set[0].Header().Ttl
		for _, rr := range set[1:] {
			lo = min(lo, rr.Header().Ttl)
		}
		for _, rr := range set {
			rr.Header().Ttl = lo
		}
	}
}

// preferredANYType picks the single RRset of a minimal ANY answer: A, then
// AAAA, then the lowest type number.
func preferredANYType(n *node) uint16 {
	if len(n.sets[dns.TypeA]) > 0 {
		return dns.TypeA
	}
	if len(n.sets[dns.TypeAAAA]) > 0 {
		return dns.TypeAAAA
	}
	var best uint16
	first := true
	for t := range n.sets {
		if first || t < best {
			best, first = t, false
		}
	}
	return best
}

// buildReferral precomputes the authority and glue of a delegation.
func (z *zone) buildReferral(ns []dns.RR) *referral {
	ref := &referral{ns: ns}
	seen := make(map[string]struct{}, len(ns))
	for _, rr := range ns {
		nsrr, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		target := dns.CanonicalName(nsrr.Ns)
		if _, dup := seen[target]; dup || !inZone(target, z.apex) {
			continue
		}
		seen[target] = struct{}{}
		if tn := z.nodes[target]; tn != nil {
			ref.glue = append(ref.glue, tn.sets[dns.TypeA]...)
			ref.glue = append(ref.glue, tn.sets[dns.TypeAAAA]...)
		}
	}
	return ref
}
