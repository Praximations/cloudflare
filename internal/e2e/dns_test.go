package e2e

import (
	"fmt"
	"net/http"
	"slices"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestZoneLifecycleDNS creates and activates a zone, then records, through
// the API and checks the edge's authoritative answers as they are created,
// changed and deleted: A, AAAA, CNAME (chased in zone), TXT, MX, NS and
// SOA, NODATA, NXDOMAIN, and REFUSED outside the platform's zones and after
// the zone is deleted (a change the rollout guard holds for approval).
func TestZoneLifecycleDNS(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ns := env.DNS(0)

	// Before the zone exists the edge is authoritative for nothing.
	if m := ns.Query("www.example.test", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Fatalf("before the zone: rcode %s, want REFUSED", dns.RcodeToString[m.Rcode])
	}

	zone, _ := env.CreateZone("Example.TEST.", nil)
	if zone.Name != "example.test" || zone.Status != model.ZonePending {
		t.Fatalf("zone %q status %q; want example.test, pending", zone.Name, zone.Status)
	}
	// Two of the platform's nameservers, in rendezvous-hash order.
	if nss := slices.Sorted(slices.Values(zone.Nameservers)); !slices.Equal(nss, []string{testenv.NS1, testenv.NS2}) {
		t.Fatalf("nameservers %v", zone.Nameservers)
	}
	// Dev mode activates without the delegation check.
	var active model.Zone
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, &active)
	if active.Status != model.ZoneActive || active.ActivatedAt == nil {
		t.Fatalf("activated zone: status %q activated_at %v", active.Status, active.ActivatedAt)
	}

	var rev uint64
	add := func(name, typ, content string) *model.Record {
		t.Helper()
		r, wrev := env.CreateRecord(zone.ID, model.Record{Name: name, Type: model.RecordType(typ), Content: content})
		rev = wrev
		return r
	}
	www := add("www", "A", "192.0.2.10")
	add("www", "AAAA", "2001:db8::10")
	add("alias", "CNAME", "www.example.test")
	add("@", "TXT", "v=spf1 -all")
	add("@", "MX", "10 mail.example.test")
	mail := add("mail", "A", "192.0.2.25")
	env.WaitApplied(rev)

	for _, tc := range []struct {
		name  string
		qtype uint16
		want  []string
	}{
		{"www.example.test", dns.TypeA, []string{"192.0.2.10"}},
		{"WWW.Example.Test", dns.TypeA, []string{"192.0.2.10"}},
		{"www.example.test", dns.TypeAAAA, []string{"2001:db8::10"}},
		{"alias.example.test", dns.TypeA, []string{"www.example.test.", "192.0.2.10"}},
		{"example.test", dns.TypeTXT, []string{`"v=spf1 -all"`}},
		{"example.test", dns.TypeMX, []string{"10 mail.example.test."}},
		{"mail.example.test", dns.TypeA, []string{"192.0.2.25"}},
		{"example.test", dns.TypeNS, []string{testenv.NS1 + ".", testenv.NS2 + "."}},
	} {
		m := ns.Query(tc.name, tc.qtype)
		got := answers(m)
		slices.Sort(got)
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if m.Rcode != dns.RcodeSuccess || !m.Authoritative || !slices.Equal(got, want) {
			t.Errorf("%s %s: rcode %s aa %v answer %q; want NOERROR, aa, %q",
				tc.name, dns.TypeToString[tc.qtype], dns.RcodeToString[m.Rcode], m.Authoritative, got, want)
		}
	}

	// SOA: the first assigned nameserver, serial = the zone's content
	// revision.
	var z model.Zone
	env.Call("GET", "/api/v1/zones/"+zone.ID, nil, &z)
	soa := soaOf(t, ns.Query("example.test", dns.TypeSOA).Answer)
	if soa.Ns != z.Nameservers[0]+"." || soa.Serial != uint32(z.ContentRev) || soa.Mbox != "hostmaster."+testenv.PlatformZone+"." {
		t.Fatalf("SOA %v; want mname %s, serial %d", soa, z.Nameservers[0], z.ContentRev)
	}

	// NODATA: the name exists without that type; NXDOMAIN: it does not
	// exist. Both carry the SOA in the authority section.
	for _, tc := range []struct {
		name  string
		rcode int
	}{
		{"www.example.test", dns.RcodeSuccess},
		{"nope.example.test", dns.RcodeNameError},
	} {
		m := ns.Query(tc.name, dns.TypeMX)
		if m.Rcode != tc.rcode || len(m.Answer) != 0 || len(m.Ns) != 1 || m.Ns[0].Header().Rrtype != dns.TypeSOA {
			t.Errorf("%s MX: rcode %s answer %v authority %v; want %s, no answer, the SOA",
				tc.name, dns.RcodeToString[m.Rcode], m.Answer, m.Ns, dns.RcodeToString[tc.rcode])
		}
	}
	// No recursion for names outside the platform's zones.
	if m := ns.Query("example.org", dns.TypeA); m.Rcode != dns.RcodeRefused || m.RecursionAvailable {
		t.Errorf("example.org: rcode %s ra %v; want REFUSED without recursion", dns.RcodeToString[m.Rcode], m.RecursionAvailable)
	}
	// TCP answers the same.
	if got := answers(ns.QueryTCP("www.example.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.10"}) {
		t.Errorf("www A over TCP: %q", got)
	}

	// Change a record: the new answer and a higher SOA serial.
	rev = env.Call("PATCH", "/api/v1/zones/"+zone.ID+"/dns_records/"+www.ID, map[string]any{"content": "192.0.2.11", "ttl": 120}, nil)
	env.WaitApplied(rev)
	m := ns.Query("www.example.test", dns.TypeA)
	if got := answers(m); !slices.Equal(got, []string{"192.0.2.11"}) || m.Answer[0].Header().Ttl != 120 {
		t.Fatalf("www A after the change: %v", m.Answer)
	}
	if s := soaOf(t, ns.Query("example.test", dns.TypeSOA).Answer); s.Serial <= soa.Serial {
		t.Fatalf("SOA serial %d after a change, was %d", s.Serial, soa.Serial)
	}

	// Delete a record: NXDOMAIN.
	if r := env.Do("DELETE", "/api/v1/zones/"+zone.ID+"/dns_records/"+mail.ID, nil); r.Status != http.StatusNoContent {
		t.Fatalf("delete record: %d %s", r.Status, r.Body)
	} else {
		env.WaitApplied(r.Rev)
	}
	if m := ns.Query("mail.example.test", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Fatalf("deleted record: rcode %s, want NXDOMAIN", dns.RcodeToString[m.Rcode])
	}

	// Delete the zone. Emptying most of the config is past the rollout
	// guard's limits: the revision is held until an operator approves it.
	r := env.Do("DELETE", "/api/v1/zones/"+zone.ID, nil)
	if r.Status != http.StatusNoContent {
		t.Fatalf("delete zone: %d %s", r.Status, r.Body)
	}
	env.Eventually("the zone deletion is held for approval", func() error {
		var st struct {
			Phase     string `json:"phase"`
			Candidate uint64 `json:"candidate"`
		}
		env.Call("GET", "/api/v1/config/rollout", nil, &st)
		if st.Phase != "held" || st.Candidate != r.Rev {
			return fmt.Errorf("rollout phase %q candidate %d", st.Phase, st.Candidate)
		}
		return nil
	})
	if m := ns.Query("www.example.test", dns.TypeA); m.Rcode != dns.RcodeSuccess {
		t.Fatalf("held deletion already applied: rcode %s", dns.RcodeToString[m.Rcode])
	}
	env.Call("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": r.Rev}, nil)
	env.WaitApplied(r.Rev)
	if m := ns.Query("www.example.test", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Fatalf("deleted zone: rcode %s, want REFUSED", dns.RcodeToString[m.Rcode])
	}
}

// TestProxiedRecordAnswersEdgeAddresses checks that proxied names answer
// with the platform's edge addresses, never the origin's, for A and AAAA
// alike, also through a proxied CNAME, while unproxied names keep theirs.
func TestProxiedRecordAnswersEdgeAddresses(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Edges: 2})
	zone, _ := env.CreateZone("proxied.test", nil)
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "198.51.100.7", Proxied: true})
	env.CreateRecord(zone.ID, model.Record{Name: "app", Type: "CNAME", Content: "origin.elsewhere.test", Proxied: true})
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "direct", Type: "A", Content: "198.51.100.8"})
	env.WaitApplied(rev)

	for i := range env.Edges() {
		ns := env.DNS(i)
		for _, tc := range []struct {
			name  string
			qtype uint16
			want  []string
		}{
			{"www.proxied.test", dns.TypeA, []string{testenv.EdgeIPv4}},
			{"www.proxied.test", dns.TypeAAAA, []string{testenv.EdgeIPv6}},
			{"app.proxied.test", dns.TypeA, []string{testenv.EdgeIPv4}},
			{"app.proxied.test", dns.TypeAAAA, []string{testenv.EdgeIPv6}},
			{"direct.proxied.test", dns.TypeA, []string{"198.51.100.8"}},
		} {
			m := ns.Query(tc.name, tc.qtype)
			if got := answers(m); m.Rcode != dns.RcodeSuccess || !slices.Equal(got, tc.want) {
				t.Errorf("edge %d: %s %s: %s %q; want %q", i, tc.name, dns.TypeToString[tc.qtype], dns.RcodeToString[m.Rcode], got, tc.want)
			}
		}
		// The origin's name never appears: a proxied CNAME is flattened.
		if m := ns.Query("app.proxied.test", dns.TypeCNAME); len(m.Answer) != 0 {
			t.Errorf("edge %d: app CNAME exposes %v", i, m.Answer)
		}
	}
}

func soaOf(t *testing.T, rrs []dns.RR) *dns.SOA {
	t.Helper()
	if len(rrs) != 1 {
		t.Fatalf("want one SOA, got %v", rrs)
	}
	soa, ok := rrs[0].(*dns.SOA)
	if !ok {
		t.Fatalf("want a SOA, got %v", rrs[0])
	}
	return soa
}
