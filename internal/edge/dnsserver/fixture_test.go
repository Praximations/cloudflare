package dnsserver

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Shared fixture: a parent zone with every feature the resolver handles, a
// nested child zone, and an unrelated zone.

const (
	soaExample   = "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 42 7200 3600 1209600 300"
	negSOAExampl = "example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 42 7200 3600 1209600 300"
	negSOAInner  = "inner.example.com. 60 IN SOA ns1.example.com. hostmaster.example.com. 7 7200 3600 1209600 60"
	dsDigest     = "2BB183AF5F22588179A53B0A98631FAD1A292118"
	bigTXTCount  = 40
)

func bigTXT(i int) string {
	return fmt.Sprintf("big.example.com. 300 IN TXT \"%02d-%s\"", i, strings.Repeat("x", 97))
}

func exampleRecords() []string {
	recs := []string{
		soaExample,
		"example.com. 86400 IN NS ns1.example.com.",
		"example.com. 86400 IN NS ns2.example.com.",
		"ns1.example.com. 3600 IN A 192.0.2.53",
		"ns2.example.com. 3600 IN AAAA 2001:db8::53",
		"example.com. 300 IN MX 10 mail.example.com.",
		"example.com. 300 IN TXT \"v=spf1 -all\"",
		"example.com. 300 IN CAA 0 issue \"letsencrypt.org\"",
		"mail.example.com. 300 IN A 192.0.2.25",
		"_sip._tcp.example.com. 300 IN SRV 10 60 5060 sip.example.com.",
		"host.example.com. 300 IN A 192.0.2.10",
		"host.example.com. 300 IN AAAA 2001:db8::10",
		"deep.ent.example.com. 300 IN A 192.0.2.30",
		"a.b.c.example.com. 300 IN TXT \"deep\"",
		// Wildcards.
		"*.wild.example.com. 300 IN A 192.0.2.40",
		"*.wild.example.com. 300 IN TXT \"wild\"",
		"exists.wild.example.com. 300 IN TXT \"exists\"",
		"*.cw.example.com. 300 IN CNAME host.example.com.",
		// CNAMEs.
		"alias.example.com. 300 IN CNAME host.example.com.",
		"alias2.example.com. 300 IN CNAME alias.example.com.",
		"ext.example.com. 300 IN CNAME www.example.net.",
		"loop1.example.com. 300 IN CNAME loop2.example.com.",
		"loop2.example.com. 300 IN CNAME loop1.example.com.",
		"self.example.com. 300 IN CNAME self.example.com.",
		"dangling.example.com. 300 IN CNAME nothere.example.com.",
		"tonodata.example.com. 300 IN CNAME mail.example.com.",
		"toent.example.com. 300 IN CNAME ent.example.com.",
		"towild.example.com. 300 IN CNAME x.wild.example.com.",
		"todeleg.example.com. 300 IN CNAME host.sub.example.com.",
		"toinner.example.com. 300 IN CNAME www.inner.example.com.",
		// Delegations: sub (in-zone + in-bailiwick + external NS, with DS),
		// nods (no DS), inner (also served here as its own zone).
		"sub.example.com. 3600 IN NS ns1.sub.example.com.",
		"sub.example.com. 3600 IN NS ns1.example.com.",
		"sub.example.com. 3600 IN NS ns.example.net.",
		"sub.example.com. 3600 IN DS 12345 13 1 " + dsDigest,
		"ns1.sub.example.com. 3600 IN A 192.0.2.61",
		"ns1.sub.example.com. 3600 IN AAAA 2001:db8::61",
		"host.sub.example.com. 300 IN A 192.0.2.62",
		"nods.example.com. 3600 IN NS ns.example.net.",
		"inner.example.com. 3600 IN NS ns1.example.com.",
		"inner.example.com. 3600 IN DS 54321 13 1 " + dsDigest,
		// Proxied name keeps its non-address data.
		"www.example.com. 300 IN TXT \"proxied-but-txt\"",
	}
	// CNAME chain c0 -> c1 -> ... -> c10 (A).
	for i := 0; i < 10; i++ {
		recs = append(recs, fmt.Sprintf("c%d.example.com. 300 IN CNAME c%d.example.com.", i, i+1))
	}
	recs = append(recs, "c10.example.com. 300 IN A 192.0.2.100")
	for i := 0; i < bigTXTCount; i++ {
		recs = append(recs, bigTXT(i))
	}
	return recs
}

func testConfig() *edgeconfig.Config {
	return &edgeconfig.Config{
		Schema: edgeconfig.SchemaVersion,
		Platform: edgeconfig.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{
				{IP: "198.51.100.1"},
				{IP: "198.51.100.2"},
				{IP: "2001:db8:e::1"},
			},
			ProxiedTTL: 60,
		},
		Zones: []edgeconfig.Zone{
			{
				ID:      "z-example",
				Name:    "example.com",
				Records: exampleRecords(),
				Proxied: []edgeconfig.ProxiedName{{Name: "*.p.example.com"}, {Name: "www.example.com"}},
			},
			{
				ID:   "z-inner",
				Name: "inner.example.com",
				Records: []string{
					"inner.example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 7 7200 3600 1209600 60",
					"inner.example.com. 3600 IN NS ns1.example.com.",
					"www.inner.example.com. 300 IN A 192.0.2.80",
				},
			},
			{
				ID:   "z-org",
				Name: "example.org",
				Records: []string{
					"example.org. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 900",
					"example.org. 3600 IN NS ns1.example.com.",
				},
				Proxied: []edgeconfig.ProxiedName{{Name: "example.org"}},
			},
		},
	}
}

func mustBuild(t testing.TB, cfg *edgeconfig.Config) *View {
	t.Helper()
	v, err := Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return v
}

func query(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	m.RecursionDesired = false
	return m
}

func queryEDNS(name string, qtype uint16, size uint16, do bool) *dns.Msg {
	m := query(name, qtype)
	m.SetEdns0(size, do)
	return m
}

// norm renders an RR on one line with single spaces.
func norm(rr dns.RR) string {
	return strings.Join(strings.Fields(rr.String()), " ")
}

func normAll(rrs []dns.RR) []string {
	out := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		out = append(out, norm(rr))
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
