package dnsserver

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func soaLine(apex string) string {
	return apex + ". 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300"
}

func zoneCfg(name string, records ...string) edgeconfig.Zone {
	return edgeconfig.Zone{ID: "z-" + name, Name: name, Records: records}
}

func cfgWith(zones ...edgeconfig.Zone) *edgeconfig.Config {
	return &edgeconfig.Config{
		Schema: edgeconfig.SchemaVersion,
		Platform: edgeconfig.Platform{
			EdgeAddrs:  []edgeconfig.EdgeAddr{{IP: "198.51.100.1"}, {IP: "2001:db8:e::1"}},
			ProxiedTTL: 60,
		},
		Zones: zones,
	}
}

func TestBuildErrors(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *edgeconfig.Config
		wantErr string
	}{
		{name: "nil config", cfg: nil, wantErr: "nil config"},
		{name: "empty zone name", cfg: cfgWith(zoneCfg("", soaLine("example.com"))), wantErr: "invalid zone name"},
		{name: "root zone", cfg: cfgWith(zoneCfg(".", ". 3600 IN SOA a. b. 1 2 3 4 5")), wantErr: "invalid zone name"},
		{name: "label too long", cfg: cfgWith(zoneCfg(strings.Repeat("a", 64)+".com", soaLine("example.com"))), wantErr: "invalid zone name"},
		{name: "duplicate zone", cfg: cfgWith(
			zoneCfg("example.com", soaLine("example.com")),
			zoneCfg("example.com", soaLine("example.com")),
		), wantErr: "duplicate zone"},
		{name: "duplicate zone differing in case and dot", cfg: cfgWith(
			zoneCfg("example.com", soaLine("example.com")),
			zoneCfg("Example.COM.", soaLine("example.com")),
		), wantErr: "duplicate zone"},
		{name: "missing SOA", cfg: cfgWith(zoneCfg("example.com", "example.com. 300 IN NS ns1.example.com.")), wantErr: "no SOA"},
		{name: "no records", cfg: cfgWith(zoneCfg("example.com")), wantErr: "no SOA"},
		{name: "unparsable SOA", cfg: cfgWith(zoneCfg("example.com", "example.com. 3600 IN SOA garbage")), wantErr: "no SOA"},
		{name: "SOA only below apex", cfg: cfgWith(zoneCfg("example.com", soaLine("www.example.com"))), wantErr: "no SOA"},
		{name: "two SOAs", cfg: cfgWith(zoneCfg("example.com",
			soaLine("example.com"),
			"example.com. 3600 IN SOA ns2.example.com. hostmaster.example.com. 2 7200 3600 1209600 300",
		)), wantErr: "2 SOA records"},
		{name: "second zone broken", cfg: cfgWith(
			zoneCfg("example.com", soaLine("example.com")),
			zoneCfg("example.org"),
		), wantErr: "example.org"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := Build(tt.cfg)
			if err == nil {
				t.Fatalf("Build succeeded (%d zones), want error containing %q", len(v.zones), tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestBuildWarnings(t *testing.T) {
	base := []string{soaLine("example.com"), "example.com. 3600 IN NS ns1.example.com.", "ok.example.com. 300 IN A 192.0.2.1"}
	type probe struct {
		qname  string
		qtype  uint16
		rcode  int
		answer []string
	}
	okProbe := probe{qname: "ok.example.com.", qtype: dns.TypeA, answer: []string{"ok.example.com. 300 IN A 192.0.2.1"}}

	tests := []struct {
		name     string
		records  []string
		proxied  []string
		edges    []string // nil: the default edges
		warn     []string // substrings, each must match some warning
		probes   []probe
		noWarn   bool
		maxWarns int
	}{
		{name: "clean zone has no warnings", noWarn: true, probes: []probe{okProbe}},
		{name: "comments and blank lines are ignored", records: []string{"", "   ", "; a comment"}, noWarn: true, probes: []probe{okProbe}},
		{name: "unparsable record", records: []string{"bad.example.com. 300 IN A not-an-ip"},
			warn: []string{"record 3", "skipped"}, probes: []probe{okProbe, {qname: "bad.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError}}},
		{name: "unknown type", records: []string{"bad.example.com. 300 IN BOGUSTYPE x"}, warn: []string{"record 3"}, probes: []probe{okProbe}},
		{name: "owner outside zone", records: []string{"www.example.net. 300 IN A 192.0.2.9"}, warn: []string{"outside the zone"}, probes: []probe{okProbe}},
		{name: "escaped dot is not a subdomain", records: []string{`a\.example.com. 300 IN A 192.0.2.9`}, warn: []string{"outside the zone"}},
		{name: "relative owner", records: []string{"www 300 IN A 192.0.2.9"}, warn: []string{"outside the zone"}},
		{name: "SOA below apex", records: []string{soaLine("sub.example.com")}, warn: []string{"SOA not at the apex"}, probes: []probe{okProbe}},
		{name: "non-IN class", records: []string{`ch.example.com. 300 CH TXT "x"`}, warn: []string{"class CH"},
			probes: []probe{{qname: "ch.example.com.", qtype: dns.TypeTXT, rcode: dns.RcodeNameError}}},
		{name: "include directive", records: []string{"$INCLUDE /etc/passwd"}, warn: []string{"directives are not allowed"}, probes: []probe{okProbe}},
		{name: "origin directive", records: []string{"$ORIGIN evil.example.com."}, warn: []string{"directives are not allowed"}},
		{name: "two records in one line", records: []string{"a.example.com. 300 IN A 192.0.2.7\nb.example.com. 300 IN A 192.0.2.8"},
			warn: []string{"more than one record"}, probes: []probe{{qname: "a.example.com.", qtype: dns.TypeA, rcode: dns.RcodeNameError}}},
		{name: "oversized line", records: []string{`big.example.com. 300 IN TXT "` + strings.Repeat("a", maxRecordLen) + `"`}, warn: []string{"longer than"}},
		{name: "CNAME at apex", records: []string{"example.com. 300 IN CNAME other.example.net."}, warn: []string{"CNAME at the zone apex"},
			probes: []probe{{qname: "example.com.", qtype: dns.TypeMX}}},
		{name: "two CNAMEs", records: []string{"c.example.com. 300 IN CNAME a.example.net.", "c.example.com. 300 IN CNAME b.example.net."},
			warn:   []string{"2 CNAME records at c.example.com."},
			probes: []probe{{qname: "c.example.com.", qtype: dns.TypeA, answer: []string{"c.example.com. 300 IN CNAME a.example.net."}}}},
		{name: "CNAME and other data", records: []string{"c.example.com. 300 IN CNAME ok.example.com.", `c.example.com. 300 IN TXT "x"`},
			warn: []string{"CNAME and other data at c.example.com."},
			probes: []probe{
				{qname: "c.example.com.", qtype: dns.TypeTXT, answer: []string{`c.example.com. 300 IN TXT "x"`}},
				{qname: "c.example.com.", qtype: dns.TypeA, answer: []string{"c.example.com. 300 IN CNAME ok.example.com.", "ok.example.com. 300 IN A 192.0.2.1"}},
			}},
		{name: "proxied conflict", proxied: []string{"px.example.com"},
			records: []string{"px.example.com. 300 IN A 192.0.2.99", "px.example.com. 300 IN AAAA 2001:db8::99", `px.example.com. 300 IN TXT "keep"`},
			warn:    []string{"A records at proxied name px.example.com.", "AAAA records at proxied name px.example.com."},
			probes: []probe{
				{qname: "px.example.com.", qtype: dns.TypeA, answer: []string{"px.example.com. 60 IN A 198.51.100.1"}},
				{qname: "px.example.com.", qtype: dns.TypeAAAA, answer: []string{"px.example.com. 60 IN AAAA 2001:db8:e::1"}},
				{qname: "px.example.com.", qtype: dns.TypeTXT, answer: []string{`px.example.com. 300 IN TXT "keep"`}},
			}},
		{name: "proxied CNAME conflict", proxied: []string{"px.example.com"},
			records: []string{"px.example.com. 300 IN CNAME origin.example.net."},
			warn:    []string{"CNAME records at proxied name px.example.com."},
			probes:  []probe{{qname: "px.example.com.", qtype: dns.TypeA, answer: []string{"px.example.com. 60 IN A 198.51.100.1"}}}},
		{name: "proxied outside zone", proxied: []string{"www.example.net"}, warn: []string{"proxied name www.example.net. is outside the zone"}},
		{name: "proxied invalid name", proxied: []string{strings.Repeat("a", 70) + ".example.com"}, warn: []string{"not a valid name"}},
		{name: "proxied empty name", proxied: []string{""}, warn: []string{"empty proxied name"}},
		{name: "bad edge address", edges: []string{"198.51.100.1", "not-an-ip", "fe80::1%eth0"}, proxied: []string{"px.example.com"},
			warn:   []string{`edge address 1 ("not-an-ip")`, `edge address 2 ("fe80::1%eth0")`},
			probes: []probe{{qname: "px.example.com.", qtype: dns.TypeA, answer: []string{"px.example.com. 60 IN A 198.51.100.1"}}}},
		{name: "no edge addresses", edges: []string{}, proxied: []string{"px.example.com"},
			warn: []string{"no usable edge addresses"},
			// The name exists (NODATA), it is not NXDOMAIN.
			probes: []probe{{qname: "px.example.com.", qtype: dns.TypeA}}},
		{name: "warning cap", records: manyBadRecords(maxWarnings + 50), warn: []string{"50 more warnings suppressed"}, maxWarns: maxWarnings + 1,
			probes: []probe{okProbe}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			zc := zoneCfg("example.com", append(append([]string{}, base...), tt.records...)...)
			for _, p := range tt.proxied {
				zc.Proxied = append(zc.Proxied, edgeconfig.ProxiedName{Name: p})
			}
			cfg := cfgWith(zc)
			if tt.edges != nil {
				cfg.Platform.EdgeAddrs = nil
				for _, ip := range tt.edges {
					cfg.Platform.EdgeAddrs = append(cfg.Platform.EdgeAddrs, edgeconfig.EdgeAddr{IP: ip})
				}
			}
			v := mustBuild(t, cfg)
			warns := v.Warnings()
			if tt.noWarn && len(warns) > 0 {
				t.Errorf("unexpected warnings: %q", warns)
			}
			for _, w := range tt.warn {
				found := false
				for _, got := range warns {
					if strings.Contains(got, w) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("no warning containing %q in %q", w, warns)
				}
			}
			if tt.maxWarns > 0 && len(warns) != tt.maxWarns {
				t.Errorf("got %d warnings, want %d", len(warns), tt.maxWarns)
			}
			for _, p := range tt.probes {
				resp := v.Resolve(query(p.qname, p.qtype), true)
				if resp.Rcode != p.rcode {
					t.Errorf("%s %s: rcode %s, want %s", p.qname, dns.TypeToString[p.qtype], dns.RcodeToString[resp.Rcode], dns.RcodeToString[p.rcode])
				}
				if got := normAll(resp.Answer); !equalStrings(got, p.answer) {
					t.Errorf("%s %s: answer %q, want %q", p.qname, dns.TypeToString[p.qtype], got, p.answer)
				}
			}
		})
	}
}

func manyBadRecords(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("bad%d.example.com. 300 IN A nope", i)
	}
	return out
}

func TestBuildDetails(t *testing.T) {
	t.Run("warnings slice is a copy", func(t *testing.T) {
		v := mustBuild(t, cfgWith(zoneCfg("example.com", soaLine("example.com"), "x.example.net. 300 IN A 192.0.2.1")))
		w := v.Warnings()
		if len(w) != 1 {
			t.Fatalf("warnings = %q", w)
		}
		w[0] = "changed"
		if v.Warnings()[0] == "changed" {
			t.Error("Warnings exposes internal state")
		}
		var nv *View
		if nv.Warnings() != nil {
			t.Error("nil view warnings")
		}
	})

	v := mustBuild(t, cfgWith(zoneCfg("Example.COM.",
		soaLine("example.com"),
		"dup.example.com. 300 IN A 192.0.2.1",
		"dup.example.com. 300 IN A 192.0.2.1",
		"dup.example.com. 600 IN A 192.0.2.1",
		"ttl.example.com. 300 IN A 192.0.2.1",
		"ttl.example.com. 60 IN A 192.0.2.2",
		"nottl.example.com. IN A 192.0.2.3",
		"UPPER.Example.COM. 300 IN A 192.0.2.4",
		"a.*.wc-ent.example.com. 300 IN A 192.0.2.5",
		"*.deleg.example.com. 300 IN NS ns.deleg-target.example.com.",
		"ns.deleg-target.example.com. 300 IN A 192.0.2.6",
	)))
	if w := v.Warnings(); len(w) != 0 {
		t.Fatalf("unexpected warnings: %q", w)
	}
	neg := []string{"example.com. 300 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300"}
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
		{name: "exact duplicates collapse", qname: "dup.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"dup.example.com. 300 IN A 192.0.2.1"}},
		{name: "RRset TTLs normalised to minimum", qname: "ttl.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"ttl.example.com. 60 IN A 192.0.2.1", "ttl.example.com. 60 IN A 192.0.2.2"}},
		{name: "missing TTL defaults", qname: "nottl.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"nottl.example.com. 3600 IN A 192.0.2.3"}},
		{name: "owner lowercased", qname: "upper.example.com.", qtype: dns.TypeA, aa: true,
			answer: []string{"upper.example.com. 300 IN A 192.0.2.4"}},
		{name: "empty non-terminal wildcard gives NODATA", qname: "zz.wc-ent.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "literal ENT wildcard is NODATA", qname: "*.wc-ent.example.com.", qtype: dns.TypeA, aa: true, ns: neg},
		{name: "wildcard NS synthesises a referral", qname: "x.deleg.example.com.", qtype: dns.TypeA, aa: false,
			ns:    []string{"x.deleg.example.com. 300 IN NS ns.deleg-target.example.com."},
			extra: []string{"ns.deleg-target.example.com. 300 IN A 192.0.2.6"}},
		{name: "literal wildcard NS is a cut", qname: "*.deleg.example.com.", qtype: dns.TypeA, aa: false,
			ns:    []string{"*.deleg.example.com. 300 IN NS ns.deleg-target.example.com."},
			extra: []string{"ns.deleg-target.example.com. 300 IN A 192.0.2.6"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := query(tt.qname, tt.qtype)
			checkResp(t, req, v.Resolve(req, false), tt.rcode, tt.aa, tt.answer, tt.ns, tt.extra)
		})
	}

	t.Run("edge addresses deduplicated and unmapped", func(t *testing.T) {
		cfg := cfgWith(zoneCfg("example.com", soaLine("example.com")))
		cfg.Zones[0].Proxied = []edgeconfig.ProxiedName{{Name: "www.example.com"}, {Name: "www.example.com"}}
		cfg.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "198.51.100.1"}, {IP: "::ffff:198.51.100.1"}, {IP: " 198.51.100.2 "}}
		v := mustBuild(t, cfg)
		resp := v.Resolve(query("www.example.com.", dns.TypeA), false)
		want := []string{"www.example.com. 60 IN A 198.51.100.1", "www.example.com. 60 IN A 198.51.100.2"}
		if got := normAll(resp.Answer); !equalStrings(got, want) {
			t.Errorf("answer %q, want %q", got, want)
		}
		resp = v.Resolve(query("www.example.com.", dns.TypeAAAA), false)
		if len(resp.Answer) != 0 || len(resp.Ns) != 1 {
			t.Errorf("AAAA: %v", resp)
		}
	})
}

func TestNameHelpers(t *testing.T) {
	parents := []struct{ in, want string }{
		{"www.example.com.", "example.com."},
		{"com.", "."},
		{`a\.b.example.com.`, "example.com."},
		{`a\\.example.com.`, "example.com."},
		{"*.example.com.", "example.com."},
	}
	for _, p := range parents {
		got, ok := parentName(p.in)
		if !ok || got != p.want {
			t.Errorf("parentName(%q) = %q, %v; want %q", p.in, got, ok, p.want)
		}
	}
	for _, root := range []string{".", ""} {
		if _, ok := parentName(root); ok {
			t.Errorf("parentName(%q) reports a parent", root)
		}
	}

	in := []struct {
		name, apex string
		want       bool
	}{
		{"example.com.", "example.com.", true},
		{"www.example.com.", "example.com.", true},
		{"a.b.example.com.", "example.com.", true},
		{"notexample.com.", "example.com.", false},
		{"example.com.", "www.example.com.", false},
		{`a\.example.com.`, "example.com.", false},
		{`a\\.example.com.`, "example.com.", true},
		{"anything.", ".", true},
	}
	for _, c := range in {
		if got := inZone(c.name, c.apex); got != c.want {
			t.Errorf("inZone(%q, %q) = %v, want %v", c.name, c.apex, got, c.want)
		}
	}
}
