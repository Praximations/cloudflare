package dnsserver

import (
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// FuzzResolve feeds arbitrary wire messages to Resolve. Whatever parses as a
// DNS message must produce a packable response, within the size limit, with
// the request's ID, and without panicking.
func FuzzResolve(f *testing.F) {
	v := mustBuild(f, testConfig())

	seed := func(m *dns.Msg) {
		if b, err := m.Pack(); err == nil {
			f.Add(b, false)
			f.Add(b, true)
		}
	}
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"host.example.com.", dns.TypeA},
		{"x.wild.example.com.", dns.TypeTXT},
		{"x.cw.example.com.", dns.TypeA},
		{"c0.example.com.", dns.TypeA},
		{"loop1.example.com.", dns.TypeA},
		{"a.sub.example.com.", dns.TypeA},
		{"sub.example.com.", dns.TypeDS},
		{"inner.example.com.", dns.TypeDS},
		{"big.example.com.", dns.TypeTXT},
		{"example.com.", dns.TypeANY},
		{"x.p.example.com.", dns.TypeAAAA},
		{"nope.example.com.", dns.TypeMX},
		{"www.example.net.", dns.TypeA},
	} {
		seed(query(q.name, q.qtype))
		seed(queryEDNS(q.name, q.qtype, 4096, true))
	}
	bad := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
	bad.IsEdns0().SetVersion(3)
	seed(bad)
	notify := query("example.com.", dns.TypeSOA)
	notify.Opcode = dns.OpcodeNotify
	seed(notify)
	f.Add([]byte{}, false)
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, false)

	f.Fuzz(func(t *testing.T, wire []byte, tcp bool) {
		req := new(dns.Msg)
		if err := req.Unpack(wire); err != nil {
			return
		}
		resp := v.Resolve(req, tcp)
		if resp == nil {
			t.Fatal("nil response")
		}
		if resp.Id != req.Id || !resp.Response {
			t.Fatalf("bad header: id %d want %d, QR %v", resp.Id, req.Id, resp.Response)
		}
		out, err := resp.Pack()
		if err != nil {
			t.Fatalf("response does not pack: %v\n%v", err, resp)
		}
		limit := dns.MaxMsgSize
		if !tcp {
			limit = dns.MinMsgSize
			if opt, n := requestOPT(req); n == 1 {
				limit = clampUDP(opt.UDPSize())
			}
		}
		if len(out) > limit {
			t.Fatalf("response %d bytes exceeds limit %d", len(out), limit)
		}
	})
}

// FuzzBuild feeds arbitrary record lines and proxied names to Build: it may
// return an error or warnings, never panic, and a built view must resolve.
func FuzzBuild(f *testing.F) {
	f.Add("www.example.com. 300 IN A 192.0.2.1", "www.example.com")
	f.Add("*.example.com. 300 IN CNAME example.com.", "*.example.com")
	f.Add("$INCLUDE /etc/passwd", "")
	f.Add("x.example.com. 300 IN TXT \"a\" \"b\"\ny.example.com. 1 IN A 1.2.3.4", "x.example.com")
	f.Add("sub.example.com. 300 IN NS sub.example.com.", "sub.example.com")
	f.Add("example.com. 300 IN SOA a. b. 1 2 3 4 5", "")
	f.Fuzz(func(t *testing.T, records, proxied string) {
		lines := append([]string{
			"example.com. 3600 IN SOA ns1.example.com. h.example.com. 1 7200 3600 1209600 300",
		}, strings.Split(records, "\n")...)
		cfg := &edgeconfig.Config{
			Platform: edgeconfig.Platform{EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.1"}, {IP: proxied}}, ProxiedTTL: 60},
			Zones:    []edgeconfig.Zone{{Name: "example.com", Records: lines, Proxied: []edgeconfig.ProxiedName{{Name: proxied}}}},
		}
		v, err := Build(cfg)
		if err != nil {
			return
		}
		_ = v.Warnings()
		for _, name := range []string{"example.com.", "www.example.com.", "x.example.com.", "a.b.sub.example.com.", dns.Fqdn(proxied)} {
			for _, qt := range []uint16{dns.TypeA, dns.TypeANY, dns.TypeDS, dns.TypeTXT} {
				req := query(name, qt)
				resp := v.Resolve(req, false)
				if _, err := req.Pack(); err != nil {
					continue // not a valid query (it could never arrive on the wire)
				}
				if _, err := resp.Pack(); err != nil {
					t.Fatalf("%s %d: pack: %v\n%v", name, qt, err, resp)
				}
			}
		}
	})
}
