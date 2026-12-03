package dnsserver

import (
	"github.com/miekg/dns"
)

// Resolve answers req from the view. It is pure: it never mutates the view or
// req, and it shares the view's RRs only by reference in sections that are
// never modified in place (RRs whose owner must change are copied first).
//
// tcp selects the size limit: 65535 over TCP; over UDP 512 without EDNS0,
// otherwise the client's advertised size clamped to [512, 1232]. Oversized UDP
// responses are truncated with TC set.
//
// A nil View answers REFUSED to every well-formed query.
func (v *View) Resolve(req *dns.Msg, tcp bool) *dns.Msg {
	resp := new(dns.Msg)
	resp.Compress = true
	if req == nil {
		resp.Response = true
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	resp.SetReply(req)
	resp.RecursionAvailable = false
	resp.Authoritative = false

	limit := dns.MinMsgSize
	if tcp {
		limit = dns.MaxMsgSize
	}

	opt, nopt := requestOPT(req)
	var ropt *dns.OPT
	if nopt > 1 {
		// RFC 6891 §6.1.1: more than one OPT RR is a format error.
		resp.Rcode = dns.RcodeFormatError
	} else {
		if opt != nil {
			ropt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
			ropt.SetUDPSize(ednsUDPSize)
			if opt.Do() {
				ropt.SetDo() // RFC 3225 §3: copy DO into the response
			}
			if !tcp {
				limit = clampUDP(opt.UDPSize())
			}
		}
		switch {
		case opt != nil && opt.Version() != 0:
			resp.Rcode = dns.RcodeBadVers // carried in the OPT extended rcode
		case req.Opcode != dns.OpcodeQuery:
			resp.Rcode = dns.RcodeNotImplemented
		case len(req.Question) != 1:
			resp.Rcode = dns.RcodeFormatError
		case req.Question[0].Qclass != dns.ClassINET:
			resp.Rcode = dns.RcodeRefused
		case req.Question[0].Qtype == dns.TypeAXFR || req.Question[0].Qtype == dns.TypeIXFR:
			resp.Rcode = dns.RcodeRefused
		default:
			v.answer(resp, req.Question[0])
		}
	}

	if ropt != nil {
		resp.Extra = append(resp.Extra, ropt)
	}
	resp.Truncate(limit)
	resp.Compress = true // Truncate clears it when the message fits uncompressed
	return resp
}

// requestOPT returns the request's OPT RR (if any) and how many it carries.
func requestOPT(req *dns.Msg) (*dns.OPT, int) {
	var opt *dns.OPT
	n := 0
	for _, rr := range req.Extra {
		if o, ok := rr.(*dns.OPT); ok && o != nil {
			opt = o
			n++
		}
	}
	return opt, n
}

func clampUDP(size uint16) int {
	return min(max(int(size), dns.MinMsgSize), ednsUDPSize)
}

// answer fills resp for a validated IN-class question.
func (v *View) answer(resp *dns.Msg, q dns.Question) {
	if v == nil {
		resp.Rcode = dns.RcodeRefused
		return
	}
	qname := dns.CanonicalName(q.Name)
	z := v.zoneFor(qname)
	if z == nil {
		resp.Rcode = dns.RcodeRefused // not authoritative; no recursion, no root referral
		return
	}
	// DS lives on the parent side of a cut (RFC 4035 §3.1.4.1): when we also
	// serve the parent zone and it delegates this apex, answer from there.
	if q.Qtype == dns.TypeDS && qname == z.apex {
		if p, ok := parentName(qname); ok {
			if pz := v.zoneFor(p); pz != nil {
				if _, isCut := pz.cuts[qname]; isCut {
					z = pz
				}
			}
		}
	}

	cut, ref := z.cutFor(qname)
	if ref != nil {
		if cut == qname && q.Qtype == dns.TypeDS {
			z.answerDS(resp, qname)
			return
		}
		addReferral(resp, ref, "")
		return
	}
	z.answer(v, resp, qname, q.Qtype)
}

// zoneFor returns the zone with the longest apex that is a suffix of name.
func (v *View) zoneFor(name string) *zone {
	if len(v.zones) == 0 {
		return nil
	}
	for n := name; ; {
		if z, ok := v.zones[n]; ok {
			return z
		}
		p, ok := parentName(n)
		if !ok {
			return nil
		}
		n = p
	}
}

// cutFor returns the delegation point closest to the apex at or above name
// (strictly below the apex), if any.
func (z *zone) cutFor(name string) (string, *referral) {
	if len(z.cuts) == 0 {
		return "", nil
	}
	var (
		cut string
		ref *referral
	)
	for n := name; n != z.apex; {
		if r, ok := z.cuts[n]; ok {
			cut, ref = n, r // keep walking: a higher cut wins
		}
		p, ok := parentName(n)
		if !ok {
			break
		}
		n = p
	}
	return cut, ref
}

type lookupKind uint8

const (
	lookupExact    lookupKind = iota // name owns RRsets
	lookupENT                        // empty non-terminal
	lookupWildcard                   // synthesised from "*.<closest encloser>"
	lookupNX                         // name does not exist
)

// lookup classifies name, which must be in the zone and not at or below a
// delegation point. For lookupWildcard the node is the wildcard's node and may
// be nil (an empty non-terminal wildcard, which yields NODATA).
func (z *zone) lookup(name string) (*node, lookupKind) {
	if n, ok := z.nodes[name]; ok {
		return n, lookupExact
	}
	if _, ok := z.names[name]; ok {
		return nil, lookupENT
	}
	// RFC 4592: the closest encloser is the longest existing ancestor; a
	// wildcard applies only if "*.<closest encloser>" exists.
	for p, ok := parentName(name); ok; p, ok = parentName(p) {
		if _, exists := z.names[p]; exists {
			if w, ok := z.wild[p]; ok {
				return w, lookupWildcard
			}
			return nil, lookupNX
		}
		if p == z.apex {
			break
		}
	}
	return nil, lookupNX
}

// answer resolves qname (in zone, not delegated) per RFC 1034 §4.3.2,
// following in-zone CNAMEs, with RFC 2308 negative answers, RFC 4592
// wildcards and RFC 6604 rcodes for CNAME chains. v is the view z belongs to;
// a CNAME target is chased only if v selects z for it, so a chain never walks
// into a nested zone through the parent's (possibly missing) delegation.
func (z *zone) answer(v *View, resp *dns.Msg, qname string, qtype uint16) {
	resp.Authoritative = true
	var seen [maxChase + 1]string
	name := qname
	for hop := 0; ; hop++ {
		seen[hop] = name
		n, kind := z.lookup(name)
		switch kind {
		case lookupNX:
			resp.Rcode = dns.RcodeNameError
			resp.Ns = append(resp.Ns, z.negSOA)
			return
		case lookupENT:
			z.noData(resp)
			return
		}
		owner := "" // keep stored owners
		if kind == lookupWildcard {
			if n == nil {
				z.noData(resp)
				return
			}
			owner = name
			if n.ref != nil {
				// A wildcard owning NS: delegate the synthesised name, but
				// only as the direct answer; a CNAME chain simply ends here.
				if hop == 0 {
					addReferral(resp, n.ref, owner)
				}
				return
			}
		}

		if qtype == dns.TypeANY {
			// RFC 8482: one RRset is enough.
			appendSet(resp, n.sets[n.anyType], owner)
			return
		}
		if set, ok := n.sets[qtype]; ok && len(set) > 0 {
			appendSet(resp, set, owner)
			return
		}
		cname := n.sets[dns.TypeCNAME]
		if len(cname) == 0 || qtype == dns.TypeCNAME {
			z.noData(resp)
			return
		}
		appendSet(resp, cname, owner)

		target := n.target
		if hop+1 > maxChase || target == "" || v.zoneFor(target) != z || seenName(seen[:hop+1], target) {
			// Out-of-zone target (the resolver continues), hop limit or loop:
			// NOERROR with the chain so far.
			return
		}
		if _, ref := z.cutFor(target); ref != nil {
			return // target is delegated away
		}
		name = target
	}
}

func seenName(seen []string, name string) bool {
	for _, s := range seen {
		if s == name {
			return true
		}
	}
	return false
}

// noData completes a NOERROR/NODATA answer (RFC 2308 §2.2).
func (z *zone) noData(resp *dns.Msg) {
	resp.Ns = append(resp.Ns, z.negSOA)
}

// answerDS answers a DS query at a delegation point from the parent side.
func (z *zone) answerDS(resp *dns.Msg, name string) {
	resp.Authoritative = true
	if n := z.nodes[name]; n != nil {
		if set := n.sets[dns.TypeDS]; len(set) > 0 {
			appendSet(resp, set, "")
			return
		}
	}
	z.noData(resp)
}

// addReferral writes a non-authoritative referral. If owner is non-empty the
// NS RRset is synthesised at owner (wildcard delegation).
func addReferral(resp *dns.Msg, ref *referral, owner string) {
	resp.Authoritative = false
	resp.Rcode = dns.RcodeSuccess
	if owner == "" {
		resp.Ns = append(resp.Ns, ref.ns...)
	} else {
		for _, rr := range ref.ns {
			resp.Ns = append(resp.Ns, withOwner(rr, owner))
		}
	}
	resp.Extra = append(resp.Extra, ref.glue...)
}

// appendSet appends set to the answer section. With a non-empty owner each RR
// is copied and renamed (wildcard synthesis); shared RRs are never modified.
func appendSet(resp *dns.Msg, set []dns.RR, owner string) {
	if owner == "" {
		resp.Answer = append(resp.Answer, set...)
		return
	}
	for _, rr := range set {
		resp.Answer = append(resp.Answer, withOwner(rr, owner))
	}
}

func withOwner(rr dns.RR, owner string) dns.RR {
	c := dns.Copy(rr)
	c.Header().Name = owner
	return c
}
