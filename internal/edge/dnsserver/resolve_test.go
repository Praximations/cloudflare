package dnsserver

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestResolve(t *testing.T) {
	v := mustBuild(t, testConfig())

	hostA := "host.example.com. 300 IN A 192.0.2.10"
	hostAAAA := "host.example.com. 300 IN AAAA 2001:db8::10"
	neg := []string{negSOAExampl}
	subNS := []string{
		"sub.example.com. 3600 IN NS ns1.sub.example.com.",
		"sub.example.com. 3600 IN NS ns1.example.com.",
		"sub.example.com. 3600 IN NS ns.example.net.",
	}
	subGlue := []string{
		"ns1.sub.example.com. 3600 IN A 192.0.2.61",
		"ns1.sub.example.com. 3600 IN AAAA 2001:db8::61",
		"ns1.example.com. 3600 IN A 192.0.2.53",
	}

	chain := func(from, to int) []string {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("c%d.example.com. 300 IN CNAME c%d.example.com.", i, i+1))
		}
		return out
	}

	tests := []struct {
		name   string
		qname  string
		qtype  uint16
		rcode  int
		aa     bool
		answer []string
		ns     []string
		extra  []string
	}{
		// Positive answers, one per supported type.
		{name: "A", qname: "host.example.com.", qtype: dns.TypeA, aa: true, answer: []string{hostA}},
		{name: "AAAA", qname: "host.example.com.", qtype: dns.TypeAAAA, aa: true, answer: []string{hostAAAA}},
		{name: "MX at apex", qname: "example.com.", qtype: dns.TypeMX, aa: true,
			answer: []string{"example.com. 300 IN MX 10 mail.example.com."}},
		{name: "TXT at apex", qname: "example.com.", qtype: dns.TypeTXT, aa: true,
			answer: []string{`example.com. 300 IN TXT "v=spf1 -all"`}},
		{name: "SRV", qname: "_sip._tcp.example.com.", qtype: dns.TypeSRV, aa: true,
			answer: []string{"_sip._tcp.example.com. 300 IN SRV 10 60 5060 sip.example.com."}},
		{name: "CAA", qname: "example.com.", qtype: dns.TypeCAA, aa: true,
			answer: []string{`example.com. 300 IN CAA 0 issue "letsencrypt.org"`}},
		{name: "SOA", qname: "example.com.", qtype: dns.TypeSOA, aa: true, answer: []string{soaExample}},
		{name: "apex NS", qname: "example.com.", qtype: dns.TypeNS, aa: true, answer: []string{
			"example.com. 86400 IN NS ns1.example.com.", "example.com. 86400 IN NS ns2.example.com.",
		}},
		{name: "mixed case qname", qname: "HoSt.ExAmPlE.CoM.", qtype: dns.TypeA, aa: true, answer: []string{hostA}},

		// Negative answers.
		{name: "NODATA", qname: "host.example.com.", qtype: dns.TypeMX, aa: true, ns: neg},
		{name: "NXDOMAIN", qname: "nope.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true, ns: neg},
		{name: "NXDOMAIN below existing name", qname: "x.host.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true, ns: neg},
		{name: "empty non-terminal", qname: "ent.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "empty non-terminal two levels", qname: "c.example.com.", qtype: dns.TypeTXT, aa: true, ns: neg},
		{name: "empty non-terminal middle", qname: "b.c.example.com.", qtype: dns.TypeANY, aa: true, ns: neg},
		{name: "empty non-terminal _tcp", qname: "_tcp.example.com.", qtype: dns.TypeSRV, aa: true, ns: neg},
		{name: "below ENT is NXDOMAIN", qname: "zz.ent.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true, ns: neg},

		// Wildcards (RFC 4592).
		{name: "wildcard A", qname: "x.wild.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"x.wild.example.com. 300 IN A 192.0.2.40"}},
		{name: "wildcard multi-label", qname: "a.b.wild.example.com.", qtype: dns.TypeTXT, aa: true,
			answer: []string{`a.b.wild.example.com. 300 IN TXT "wild"`}},
		{name: "wildcard NODATA", qname: "x.wild.example.com.", qtype: dns.TypeMX, aa: true, ns: neg},
		{name: "wildcard does not override existing name", qname: "exists.wild.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "existing name under wildcard", qname: "exists.wild.example.com.", qtype: dns.TypeTXT, aa: true,
			answer: []string{`exists.wild.example.com. 300 IN TXT "exists"`}},
		{name: "wildcard parent is ENT", qname: "wild.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "literal wildcard query", qname: "*.wild.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"*.wild.example.com. 300 IN A 192.0.2.40"}},
		{name: "wildcard blocked by closer encloser", qname: "a.exists.wild.example.com.", qtype: dns.TypeA,
			rcode: dns.RcodeNameError, aa: true, ns: neg},
		{name: "wildcard CNAME synthesised and chased", qname: "x.cw.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"x.cw.example.com. 300 IN CNAME host.example.com.", hostA}},
		{name: "wildcard CNAME qtype CNAME", qname: "x.cw.example.com.", qtype: dns.TypeCNAME, aa: true,
			answer: []string{"x.cw.example.com. 300 IN CNAME host.example.com."}},
		{name: "wildcard ANY", qname: "q.wild.example.com.", qtype: dns.TypeANY, aa: true,
			answer: []string{"q.wild.example.com. 300 IN A 192.0.2.40"}},

		// CNAME chasing (RFC 1034 §4.3.2, RFC 6604).
		{name: "CNAME in zone", qname: "alias.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"alias.example.com. 300 IN CNAME host.example.com.", hostA}},
		{name: "CNAME two hops", qname: "alias2.example.com.", qtype: dns.TypeAAAA, aa: true,
			answer: []string{"alias2.example.com. 300 IN CNAME alias.example.com.", "alias.example.com. 300 IN CNAME host.example.com.", hostAAAA}},
		{name: "qtype CNAME not chased", qname: "alias.example.com.", qtype: dns.TypeCNAME, aa: true,
			answer: []string{"alias.example.com. 300 IN CNAME host.example.com."}},
		{name: "CNAME out of zone", qname: "ext.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"ext.example.com. 300 IN CNAME www.example.net."}},
		{name: "CNAME into nested zone is not chased", qname: "toinner.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"toinner.example.com. 300 IN CNAME www.inner.example.com."}},
		{name: "CNAME loop", qname: "loop1.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"loop1.example.com. 300 IN CNAME loop2.example.com.", "loop2.example.com. 300 IN CNAME loop1.example.com."}},
		{name: "CNAME to itself", qname: "self.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"self.example.com. 300 IN CNAME self.example.com."}},
		{name: "CNAME to NXDOMAIN", qname: "dangling.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError, aa: true,
			answer: []string{"dangling.example.com. 300 IN CNAME nothere.example.com."}, ns: neg},
		{name: "CNAME to NODATA", qname: "tonodata.example.com.", qtype: dns.TypeAAAA, aa: true,
			answer: []string{"tonodata.example.com. 300 IN CNAME mail.example.com."}, ns: neg},
		{name: "CNAME to ENT", qname: "toent.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"toent.example.com. 300 IN CNAME ent.example.com."}, ns: neg},
		{name: "CNAME to wildcard", qname: "towild.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"towild.example.com. 300 IN CNAME x.wild.example.com.", "x.wild.example.com. 300 IN A 192.0.2.40"}},
		{name: "CNAME into delegation stops", qname: "todeleg.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"todeleg.example.com. 300 IN CNAME host.sub.example.com."}},
		{name: "CNAME chain of 8 hops", qname: "c2.example.com.", qtype: dns.TypeA, aa: true,
			answer: append(chain(2, 10), "c10.example.com. 300 IN A 192.0.2.100")},
		{name: "CNAME chain longer than 8 hops", qname: "c0.example.com.", qtype: dns.TypeA, aa: true,
			answer: chain(0, 9)},

		// Delegation.
		{name: "referral at cut", qname: "sub.example.com.", qtype: dns.TypeA, aa: false, ns: subNS, extra: subGlue},
		{name: "referral below cut", qname: "a.b.sub.example.com.", qtype: dns.TypeMX, aa: false, ns: subNS, extra: subGlue},
		{name: "occluded data is not served", qname: "host.sub.example.com.", qtype: dns.TypeA, aa: false, ns: subNS, extra: subGlue},
		{name: "NS query at cut is a referral", qname: "sub.example.com.", qtype: dns.TypeNS, aa: false, ns: subNS, extra: subGlue},
		{name: "ANY at cut is a referral", qname: "sub.example.com.", qtype: dns.TypeANY, aa: false, ns: subNS, extra: subGlue},
		{name: "DS at cut answered by parent", qname: "sub.example.com.", qtype: dns.TypeDS, aa: true,
			answer: []string{"sub.example.com. 3600 IN DS 12345 13 1 " + dsDigest}},
		{name: "DS below cut is a referral", qname: "x.sub.example.com.", qtype: dns.TypeDS, aa: false, ns: subNS, extra: subGlue},
		{name: "DS at cut without DS is NODATA", qname: "nods.example.com.", qtype: dns.TypeDS, aa: true, ns: neg},
		{name: "referral without glue", qname: "www.nods.example.com.", qtype: dns.TypeA, aa: false,
			ns: []string{"nods.example.com. 3600 IN NS ns.example.net."}},

		// ANY (RFC 8482 minimal).
		{name: "ANY prefers A", qname: "host.example.com.", qtype: dns.TypeANY, aa: true, answer: []string{hostA}},
		{name: "ANY prefers AAAA over others", qname: "ns2.example.com.", qtype: dns.TypeANY, aa: true,
			answer: []string{"ns2.example.com. 3600 IN AAAA 2001:db8::53"}},
		{name: "ANY lowest type", qname: "example.com.", qtype: dns.TypeANY, aa: true, answer: []string{
			"example.com. 86400 IN NS ns1.example.com.", "example.com. 86400 IN NS ns2.example.com.",
		}},
		{name: "ANY at CNAME", qname: "alias.example.com.", qtype: dns.TypeANY, aa: true,
			answer: []string{"alias.example.com. 300 IN CNAME host.example.com."}},
		{name: "ANY NXDOMAIN", qname: "nope.example.com.", qtype: dns.TypeANY, rcode: dns.RcodeNameError, aa: true, ns: neg},

		// Zone selection.
		{name: "foreign zone refused", qname: "www.example.net.", qtype: dns.TypeA, rcode: dns.RcodeRefused},
		{name: "parent of zone refused", qname: "com.", qtype: dns.TypeNS, rcode: dns.RcodeRefused},
		{name: "root refused", qname: ".", qtype: dns.TypeNS, rcode: dns.RcodeRefused},
		{name: "suffix that is not a label boundary refused", qname: "notexample.com.", qtype: dns.TypeA, rcode: dns.RcodeRefused},
		{name: "nested zone wins", qname: "www.inner.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"www.inner.example.com. 300 IN A 192.0.2.80"}},
		{name: "nested zone apex NS is authoritative", qname: "inner.example.com.", qtype: dns.TypeNS, aa: true,
			answer: []string{"inner.example.com. 3600 IN NS ns1.example.com."}},
		{name: "nested zone NXDOMAIN uses its own SOA", qname: "nx.inner.example.com.", qtype: dns.TypeA,
			rcode: dns.RcodeNameError, aa: true, ns: []string{negSOAInner}},
		{name: "DS at nested apex answered by served parent", qname: "inner.example.com.", qtype: dns.TypeDS, aa: true,
			answer: []string{"inner.example.com. 3600 IN DS 54321 13 1 " + dsDigest}},
		{name: "second zone", qname: "example.org.", qtype: dns.TypeSOA, aa: true,
			answer: []string{"example.org. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 900"}},

		// Proxied names.
		{name: "proxied A from v4 edges", qname: "www.example.com.", qtype: dns.TypeA, aa: true, answer: []string{
			"www.example.com. 60 IN A 198.51.100.1", "www.example.com. 60 IN A 198.51.100.2",
		}},
		{name: "proxied AAAA from v6 edges", qname: "www.example.com.", qtype: dns.TypeAAAA, aa: true,
			answer: []string{"www.example.com. 60 IN AAAA 2001:db8:e::1"}},
		{name: "proxied keeps other types", qname: "www.example.com.", qtype: dns.TypeTXT, aa: true,
			answer: []string{`www.example.com. 300 IN TXT "proxied-but-txt"`}},
		{name: "proxied NODATA for other types", qname: "www.example.com.", qtype: dns.TypeMX, aa: true, ns: neg},
		{name: "proxied wildcard", qname: "x.p.example.com.", qtype: dns.TypeA, aa: true, answer: []string{
			"x.p.example.com. 60 IN A 198.51.100.1", "x.p.example.com. 60 IN A 198.51.100.2",
		}},
		{name: "proxied wildcard AAAA deep", qname: "a.b.p.example.com.", qtype: dns.TypeAAAA, aa: true,
			answer: []string{"a.b.p.example.com. 60 IN AAAA 2001:db8:e::1"}},
		{name: "proxied wildcard parent is ENT", qname: "p.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "proxied apex", qname: "example.org.", qtype: dns.TypeA, aa: true, answer: []string{
			"example.org. 60 IN A 198.51.100.1", "example.org. 60 IN A 198.51.100.2",
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := query(tt.qname, tt.qtype)
			resp := v.Resolve(req, false)
			checkResp(t, req, resp, tt.rcode, tt.aa, tt.answer, tt.ns, tt.extra)
			// Same over TCP, with EDNS: identical sections, plus OPT.
			reqE := queryEDNS(tt.qname, tt.qtype, 1232, false)
			respE := v.Resolve(reqE, true)
			checkResp(t, reqE, respE, tt.rcode, tt.aa, tt.answer, tt.ns, tt.extra)
			if respE.IsEdns0() == nil {
				t.Errorf("EDNS query: response lacks OPT")
			}
		})
	}
}

func checkResp(t *testing.T, req, resp *dns.Msg, rcode int, aa bool, answer, ns, extra []string) {
	t.Helper()
	if resp == nil {
		t.Fatal("nil response")
	}
	if resp.Id != req.Id || !resp.Response {
		t.Errorf("header: id %d (want %d) response=%v", resp.Id, req.Id, resp.Response)
	}
	if resp.Rcode != rcode {
		t.Errorf("rcode = %s, want %s", dns.RcodeToString[resp.Rcode], dns.RcodeToString[rcode])
	}
	if resp.Authoritative != aa {
		t.Errorf("AA = %v, want %v", resp.Authoritative, aa)
	}
	if resp.RecursionAvailable {
		t.Error("RA set")
	}
	if resp.Truncated {
		t.Error("TC set")
	}
	if len(resp.Question) != 1 || resp.Question[0] != req.Question[0] {
		t.Errorf("question = %v, want %v", resp.Question, req.Question)
	}
	if got := normAll(resp.Answer); !equalStrings(got, answer) {
		t.Errorf("answer:\n got  %q\n want %q", got, answer)
	}
	if got := normAll(resp.Ns); !equalStrings(got, ns) {
		t.Errorf("authority:\n got  %q\n want %q", got, ns)
	}
	if got := normAll(resp.Extra); !equalStrings(got, extra) {
		t.Errorf("additional:\n got  %q\n want %q", got, extra)
	}
	if _, err := resp.Pack(); err != nil {
		t.Errorf("pack: %v", err)
	}
}

func TestResolveProtocol(t *testing.T) {
	v := mustBuild(t, testConfig())

	t.Run("NOTIMP for non-QUERY opcodes", func(t *testing.T) {
		for _, op := range []int{dns.OpcodeNotify, dns.OpcodeUpdate, dns.OpcodeStatus, dns.OpcodeIQuery} {
			req := query("host.example.com.", dns.TypeA)
			req.Opcode = op
			resp := v.Resolve(req, false)
			if resp.Rcode != dns.RcodeNotImplemented || resp.Opcode != op || len(resp.Answer) != 0 {
				t.Errorf("opcode %d: rcode %s opcode %d answers %d", op, dns.RcodeToString[resp.Rcode], resp.Opcode, len(resp.Answer))
			}
		}
	})
	t.Run("FORMERR without question", func(t *testing.T) {
		req := new(dns.Msg)
		req.Id = 7
		resp := v.Resolve(req, false)
		if resp.Rcode != dns.RcodeFormatError || resp.Id != 7 || !resp.Response {
			t.Errorf("got %v", resp)
		}
	})
	t.Run("FORMERR with two questions", func(t *testing.T) {
		req := query("host.example.com.", dns.TypeA)
		req.Question = append(req.Question, dns.Question{Name: "mail.example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET})
		resp := v.Resolve(req, false)
		if resp.Rcode != dns.RcodeFormatError || len(resp.Answer) != 0 {
			t.Errorf("got %v", resp)
		}
	})
	t.Run("nil request", func(t *testing.T) {
		resp := v.Resolve(nil, false)
		if resp == nil || resp.Rcode != dns.RcodeFormatError {
			t.Errorf("got %v", resp)
		}
	})
	t.Run("REFUSED for non-IN classes", func(t *testing.T) {
		for _, class := range []uint16{dns.ClassCHAOS, dns.ClassHESIOD, dns.ClassANY, dns.ClassNONE} {
			req := query("host.example.com.", dns.TypeA)
			req.Question[0].Qclass = class
			resp := v.Resolve(req, false)
			if resp.Rcode != dns.RcodeRefused || len(resp.Answer) != 0 {
				t.Errorf("class %d: %v", class, resp)
			}
		}
	})
	t.Run("REFUSED for zone transfers", func(t *testing.T) {
		for _, qt := range []uint16{dns.TypeAXFR, dns.TypeIXFR} {
			resp := v.Resolve(query("example.com.", qt), true)
			if resp.Rcode != dns.RcodeRefused || len(resp.Answer) != 0 {
				t.Errorf("%s: %v", dns.TypeToString[qt], resp)
			}
		}
	})
	t.Run("header bits", func(t *testing.T) {
		req := query("host.example.com.", dns.TypeA)
		req.RecursionDesired = true
		req.CheckingDisabled = true
		resp := v.Resolve(req, false)
		if !resp.RecursionDesired || !resp.CheckingDisabled || resp.RecursionAvailable || resp.AuthenticatedData {
			t.Errorf("bits: rd=%v cd=%v ra=%v ad=%v", resp.RecursionDesired, resp.CheckingDisabled, resp.RecursionAvailable, resp.AuthenticatedData)
		}
		if !resp.Compress {
			t.Error("Compress not set")
		}
	})
	t.Run("nil view refuses", func(t *testing.T) {
		var nv *View
		resp := nv.Resolve(query("host.example.com.", dns.TypeA), false)
		if resp.Rcode != dns.RcodeRefused {
			t.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
		}
		if resp := nv.Resolve(queryEDNS("host.example.com.", dns.TypeA, 4096, false), false); resp.IsEdns0() == nil {
			t.Error("nil view: OPT not echoed")
		}
	})
	t.Run("empty view refuses", func(t *testing.T) {
		ev := mustBuild(t, edgeconfig.Empty())
		resp := ev.Resolve(query("host.example.com.", dns.TypeA), false)
		if resp.Rcode != dns.RcodeRefused {
			t.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
		}
	})
}

func TestResolveEDNS(t *testing.T) {
	v := mustBuild(t, testConfig())

	t.Run("no OPT in, no OPT out", func(t *testing.T) {
		resp := v.Resolve(query("host.example.com.", dns.TypeA), false)
		if resp.IsEdns0() != nil {
			t.Error("unexpected OPT")
		}
	})
	t.Run("OPT echoed with 1232 and DO copied", func(t *testing.T) {
		for _, do := range []bool{false, true} {
			resp := v.Resolve(queryEDNS("host.example.com.", dns.TypeA, 4096, do), false)
			opt := resp.IsEdns0()
			if opt == nil {
				t.Fatal("no OPT")
			}
			if opt.UDPSize() != 1232 || opt.Version() != 0 || opt.Do() != do {
				t.Errorf("OPT size=%d version=%d do=%v (want do=%v)", opt.UDPSize(), opt.Version(), opt.Do(), do)
			}
			if resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
				t.Errorf("rcode %s answers %d", dns.RcodeToString[resp.Rcode], len(resp.Answer))
			}
			// The OPT must be the last additional record.
			if last := resp.Extra[len(resp.Extra)-1]; last.Header().Rrtype != dns.TypeOPT {
				t.Errorf("OPT not last: %v", resp.Extra)
			}
		}
	})
	t.Run("OPT after glue", func(t *testing.T) {
		resp := v.Resolve(queryEDNS("sub.example.com.", dns.TypeA, 1232, false), false)
		if len(resp.Extra) != 4 || resp.Extra[3].Header().Rrtype != dns.TypeOPT {
			t.Errorf("extra = %v", resp.Extra)
		}
	})
	t.Run("BADVERS", func(t *testing.T) {
		req := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
		req.IsEdns0().SetVersion(1)
		resp := v.Resolve(req, false)
		if resp.Rcode != dns.RcodeBadVers {
			t.Fatalf("rcode = %d, want BADVERS", resp.Rcode)
		}
		if resp.IsEdns0() == nil || resp.IsEdns0().Version() != 0 {
			t.Fatalf("BADVERS without version-0 OPT: %v", resp)
		}
		if len(resp.Answer) != 0 {
			t.Error("BADVERS carries answers")
		}
		// Round trip: the extended rcode survives the wire.
		wire, err := resp.Pack()
		if err != nil {
			t.Fatalf("pack: %v", err)
		}
		back := new(dns.Msg)
		if err := back.Unpack(wire); err != nil {
			t.Fatalf("unpack: %v", err)
		}
		if back.Rcode != dns.RcodeBadVers {
			t.Errorf("wire rcode = %d, want %d", back.Rcode, dns.RcodeBadVers)
		}
	})
	t.Run("two OPT records is FORMERR", func(t *testing.T) {
		req := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
		req.SetEdns0(1232, false)
		req.Extra = append(req.Extra, &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}})
		resp := v.Resolve(req, false)
		if resp.Rcode != dns.RcodeFormatError || len(resp.Answer) != 0 {
			t.Errorf("got %v", resp)
		}
	})
}

func TestResolveTruncation(t *testing.T) {
	v := mustBuild(t, testConfig())

	tests := []struct {
		name    string
		edns    uint16 // 0 = no EDNS
		tcp     bool
		limit   int
		wantTC  bool
		wantAll bool
	}{
		{name: "UDP without EDNS", limit: 512, wantTC: true},
		{name: "UDP EDNS 4096 clamped to 1232", edns: 4096, limit: 1232, wantTC: true},
		{name: "UDP EDNS 800", edns: 800, limit: 800, wantTC: true},
		{name: "UDP EDNS below 512 raised to 512", edns: 100, limit: 512, wantTC: true},
		{name: "TCP", tcp: true, limit: dns.MaxMsgSize, wantAll: true},
		{name: "TCP with EDNS", edns: 512, tcp: true, limit: dns.MaxMsgSize, wantAll: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := query("big.example.com.", dns.TypeTXT)
			if tt.edns > 0 {
				req = queryEDNS("big.example.com.", dns.TypeTXT, tt.edns, false)
			}
			resp := v.Resolve(req, tt.tcp)
			wire, err := resp.Pack()
			if err != nil {
				t.Fatalf("pack: %v", err)
			}
			if len(wire) > tt.limit {
				t.Errorf("response is %d bytes, limit %d", len(wire), tt.limit)
			}
			if resp.Truncated != tt.wantTC {
				t.Errorf("TC = %v, want %v", resp.Truncated, tt.wantTC)
			}
			if tt.wantAll && len(resp.Answer) != bigTXTCount {
				t.Errorf("answers = %d, want %d", len(resp.Answer), bigTXTCount)
			}
			if !tt.wantAll && len(resp.Answer) >= bigTXTCount {
				t.Errorf("answers = %d, expected fewer", len(resp.Answer))
			}
			if tt.edns > 0 && resp.IsEdns0() == nil {
				t.Error("OPT dropped by truncation")
			}
			if !resp.Authoritative || resp.Rcode != dns.RcodeSuccess {
				t.Errorf("AA=%v rcode=%s", resp.Authoritative, dns.RcodeToString[resp.Rcode])
			}
		})
	}

	t.Run("small answers are not truncated", func(t *testing.T) {
		resp := v.Resolve(query("host.example.com.", dns.TypeA), false)
		if resp.Truncated || len(resp.Answer) != 1 {
			t.Errorf("TC=%v answers=%d", resp.Truncated, len(resp.Answer))
		}
	})
}

// TestResolvePure checks that Resolve never mutates the view or the request,
// including under concurrency (run with -race).
func TestResolvePure(t *testing.T) {
	v := mustBuild(t, testConfig())
	queries := []struct {
		name  string
		qtype uint16
	}{
		{"x.wild.example.com.", dns.TypeA},
		{"Y.Wild.Example.com.", dns.TypeTXT},
		{"x.cw.example.com.", dns.TypeA},
		{"towild.example.com.", dns.TypeA},
		{"x.p.example.com.", dns.TypeA},
		{"x.p.example.com.", dns.TypeAAAA},
		{"big.example.com.", dns.TypeTXT},
		{"sub.example.com.", dns.TypeA},
		{"nope.example.com.", dns.TypeA},
		{"alias2.example.com.", dns.TypeA},
		{"example.com.", dns.TypeANY},
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				q := queries[(g+i)%len(queries)]
				req := queryEDNS(q.name, q.qtype, 1232, i%2 == 0)
				before, _ := req.Pack()
				resp := v.Resolve(req, i%3 == 0)
				if _, err := resp.Pack(); err != nil {
					t.Errorf("pack: %v", err)
				}
				after, _ := req.Pack()
				if !bytes.Equal(before, after) {
					t.Errorf("request mutated for %s", q.name)
				}
			}
		}(g)
	}
	wg.Wait()

	// Stored wildcard RRs keep their owner names and TTLs.
	resp := v.Resolve(query("*.wild.example.com.", dns.TypeA), false)
	if got := normAll(resp.Answer); !equalStrings(got, []string{"*.wild.example.com. 300 IN A 192.0.2.40"}) {
		t.Errorf("wildcard RR mutated: %q", got)
	}
	resp = v.Resolve(query("*.p.example.com.", dns.TypeA), false)
	for _, rr := range resp.Answer {
		if rr.Header().Name != "*.p.example.com." {
			t.Errorf("proxied wildcard RR mutated: %v", rr)
		}
	}
	// Negative SOA is shared but must keep its TTL.
	resp = v.Resolve(query("nope.example.com.", dns.TypeA), false)
	if got := normAll(resp.Ns); !equalStrings(got, []string{negSOAExampl}) {
		t.Errorf("negative SOA mutated: %q", got)
	}
}

func TestResolveWireRoundTrip(t *testing.T) {
	// Everything Resolve emits must survive pack/unpack unchanged.
	v := mustBuild(t, testConfig())
	for _, name := range []string{"host.example.com.", "x.cw.example.com.", "sub.example.com.", "dangling.example.com."} {
		req := queryEDNS(name, dns.TypeA, 1232, false)
		resp := v.Resolve(req, false)
		wire, err := resp.Pack()
		if err != nil {
			t.Fatalf("%s: pack: %v", name, err)
		}
		back := new(dns.Msg)
		if err := back.Unpack(wire); err != nil {
			t.Fatalf("%s: unpack: %v", name, err)
		}
		if !equalStrings(normAll(back.Answer), normAll(resp.Answer)) || back.Rcode != resp.Rcode ||
			back.Authoritative != resp.Authoritative || !strings.EqualFold(back.Question[0].Name, name) {
			t.Errorf("%s: round trip differs:\n%v\n%v", name, resp, back)
		}
	}
}

// A nested zone we serve is never reached by chasing through the parent's
// data, even when the parent lacks the delegation (the parent would claim
// NXDOMAIN for names the child zone holds).
func TestResolveChaseStopsAtUndelegatedNestedZone(t *testing.T) {
	v := mustBuild(t, cfgWith(
		zoneCfg("example.com", soaLine("example.com"), "to.example.com. 300 IN CNAME www.inner.example.com."),
		zoneCfg("inner.example.com", soaLine("inner.example.com"), "www.inner.example.com. 300 IN A 192.0.2.80"),
	))
	req := query("to.example.com.", dns.TypeA)
	checkResp(t, req, v.Resolve(req, false), dns.RcodeSuccess, true,
		[]string{"to.example.com. 300 IN CNAME www.inner.example.com."}, nil, nil)
}

func BenchmarkResolve(b *testing.B) {
	v := mustBuild(b, testConfig())
	cases := []struct {
		name  string
		qname string
		qtype uint16
	}{
		{"exact", "host.example.com.", dns.TypeA},
		{"wildcard", "x.y.wild.example.com.", dns.TypeA},
		{"cname", "alias2.example.com.", dns.TypeA},
		{"nxdomain", "a.b.c.d.nope.example.com.", dns.TypeA},
		{"referral", "a.b.sub.example.com.", dns.TypeA},
		{"refused", "www.example.net.", dns.TypeA},
	}
	for _, c := range cases {
		req := queryEDNS(c.qname, c.qtype, 1232, false)
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = v.Resolve(req, false)
			}
		})
	}
}
