package dnsserver

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// refusing returns the fixture config in which zone i needs names for DNS and
// holds nothing this build could serve: it has no SOA record.
func refusing(i int, names ...string) *edgeconfig.Config {
	cfg := testConfig()
	cfg.Zones[i].Requires = names
	cfg.Zones[i].Records = []string{"a later build's record"}
	return cfg
}

var refusedTypes = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeTXT, dns.TypeSOA, dns.TypeNS, dns.TypeDS, dns.TypeDNSKEY, dns.TypeHTTPS, dns.TypeANY}

// wantRefused checks that every query for name is answered REFUSED and with
// nothing else, so that there is nothing to cache and nothing to amplify.
func wantRefused(t *testing.T, v *View, name, zone string) {
	t.Helper()
	for _, qtype := range refusedTypes {
		for _, q := range []*dns.Msg{query(name, qtype), queryEDNS(name, qtype, 4096, true)} {
			for _, tcp := range []bool{false, true} {
				resp, rep := v.ResolveSteered(q, tcp, nil)
				if resp.Rcode != dns.RcodeRefused || resp.Authoritative || len(resp.Answer)+len(resp.Ns) != 0 || len(resp.Extra) != len(q.Extra) || rep.Zone != zone {
					t.Fatalf("%s %s (tcp %v): zone %q\n%s", name, dns.Type(qtype), tcp, rep.Zone, resp)
				}
				if resp.Len() > q.Len() {
					t.Fatalf("%s %s: %d bytes answer a query of %d", name, dns.Type(qtype), resp.Len(), q.Len())
				}
			}
		}
	}
}

// A zone whose DNS needs something this build does not have is refused whole:
// the parent zone neither answers for it nor refers to it, and other zones
// are served.
func TestRefusedZone(t *testing.T) {
	cfg := refusing(1, "x-test-need", "dns:x-test-need", `dns:odd "name"`)
	v := mustBuild(t, cfg)
	want := []string{`zone inner.example.com needs "dns:x-test-need", "dns:odd \"name\"", which this edge does not have: its DNS queries are answered REFUSED; upgrade this edge`}
	if got := v.Warnings(); !slices.Equal(got, want) {
		t.Fatalf("warnings %q, want %q", got, want)
	}
	for _, name := range []string{"inner.example.com.", "WWW.inner.example.com.", "_acme-challenge.inner.example.com.", "no.such.name.inner.example.com."} {
		wantRefused(t, v, name, "inner.example.com")
	}
	served := mustBuild(t, testConfig())
	for _, name := range []string{"example.com.", "www.example.com.", "toinner.example.com.", "host.sub.example.com.", "sub.example.com.", "nope.example.com.", "example.org."} {
		for _, qtype := range refusedTypes {
			got, want := v.Resolve(query(name, qtype), false), served.Resolve(query(name, qtype), false)
			got.Id = want.Id
			if got.String() != want.String() {
				t.Fatalf("%s %s changed:\n%s\nwant\n%s", name, dns.Type(qtype), got, want)
			}
		}
	}

	// The other way round: the child zone is served, but not its DS records,
	// which are the parent's.
	v = mustBuild(t, refusing(0, "dns:x-test-need"))
	for _, name := range []string{"example.com.", "www.example.com.", "sub.example.com.", "host.sub.example.com.", "inner2.example.com."} {
		wantRefused(t, v, name, "example.com")
	}
	if resp, rep := v.ResolveSteered(query("inner.example.com.", dns.TypeDS), false, nil); resp.Rcode != dns.RcodeRefused || len(resp.Ns) != 0 || rep.Zone != "example.com" {
		t.Fatalf("DS of the child zone, from %q:\n%s", rep.Zone, resp)
	}
	if resp := v.Resolve(query("www.inner.example.com.", dns.TypeA), false); resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("the child zone:\n%s", resp)
	}

	// Names that concern HTTP leave DNS alone.
	cfg = testConfig()
	cfg.Zones[0].Requires = []string{"x-test-need"}
	if v := mustBuild(t, cfg); len(v.Warnings()) != 0 || len(v.Resolve(query("host.example.com.", dns.TypeA), false).Answer) != 1 {
		t.Fatalf("a zone that needs something for HTTP: warnings %q", v.Warnings())
	}
}

// The warnings name eight refused zones and count the others, so that they
// leave room for other problems.
func TestRefusedZonesWarnings(t *testing.T) {
	cfg := cfgWith()
	for i := range 1000 {
		z := zoneCfg(fmt.Sprintf("z%04d.test", i))
		z.Requires = []string{"dns:x-test-need"}
		cfg.Zones = append(cfg.Zones, z)
	}
	cfg.Zones = append(cfg.Zones, zoneCfg("zz.test", soaLine("zz.test"), "bad record"))
	ws := mustBuild(t, cfg).Warnings()
	if len(ws) != 10 || !strings.HasPrefix(ws[8], "zone zz.test: record 1 ") ||
		ws[9] != "992 more zone(s) need something this edge does not have: their DNS queries are answered REFUSED; upgrade this edge" {
		t.Fatalf("warnings %q", ws)
	}
}

// Over the network a refused zone is refused by both transports. The answers
// count as queries of the zone, never as faults, and share the client's error
// budget of the rate limiter whatever the name.
func TestRefusedZoneServer(t *testing.T) {
	v := mustBuild(t, refusing(0, "dns:x-test-need"))
	seen := make(chan string, 200)
	clk := newFakeClock(rt0)
	s := NewServer(func() *View { return v }, Options{
		Logger: quietLogger(),
		RRL:    RRLOptions{Rate: 5, Slip: 0, Now: clk.Now},
		OnQuery: func(zone string, _ uint16, rcode int, _ time.Duration) {
			seen <- fmt.Sprint(zone, " ", rcode)
		},
	})
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatal(err)
	}
	for _, a := range []net.Addr{pc.LocalAddr(), ln.Addr()} {
		c := &dns.Client{Net: a.Network(), Timeout: 5 * time.Second}
		r, _, err := c.Exchange(query("www.example.com.", dns.TypeA), a.String())
		if err != nil || r.Rcode != dns.RcodeRefused {
			t.Fatalf("%s: %v %v", a.Network(), r, err)
		}
	}
	shutdown(t, s)
	for range 2 {
		if got, want := <-seen, fmt.Sprint("example.com ", dns.RcodeRefused); got != want {
			t.Fatalf("OnQuery got %q, want %q", got, want)
		}
	}
	if n := count(s, "192.0.2.1", names("n%d.example.com.", 100), dns.TypeA); n != 5 {
		t.Fatalf("%d of 100 answered over UDP, want the rate limit's 5", n)
	}
	if st := v.Stats(); st.Queries != 7 || st.Panics != 0 {
		t.Fatalf("view stats %+v", st)
	}
}
