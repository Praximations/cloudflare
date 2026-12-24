package compile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// TestRecordsRoundTrip checks every emitted line parses with miekg/dns as the
// type it claims, and that the config survives the wire codec unchanged.
func TestRecordsRoundTrip(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Compile(tc.input(t))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			for _, z := range cfg.Zones {
				if len(z.Records) == 0 || !strings.Contains(z.Records[0], " IN SOA ") {
					t.Errorf("zone %s: first line is not the SOA: %q", z.Name, z.Records)
				}
				for _, line := range z.Records {
					rr, err := dns.NewRR(line)
					if err != nil || rr == nil {
						t.Fatalf("zone %s: line %q does not parse: %v", z.Name, line, err)
					}
					fields := strings.Fields(line)
					if got := dns.TypeToString[rr.Header().Rrtype]; got != fields[3] {
						t.Errorf("line %q parsed as %s", line, got)
					}
					if !strings.HasSuffix(fields[0], ".") || !model.InZone(strings.TrimSuffix(fields[0], "."), z.Name) {
						t.Errorf("line %q: owner is not absolute inside %s", line, z.Name)
					}
				}
			}
			if cfg.Digest != edgeconfig.ComputeDigest(cfg) {
				t.Fatal("digest does not match content")
			}
			var buf bytes.Buffer
			if err := edgeconfig.Encode(&buf, cfg); err != nil {
				t.Fatal(err)
			}
			dec, err := edgeconfig.Decode(&buf)
			if err != nil {
				t.Fatalf("Decode: %v", err)
			}
			if dec.Digest != cfg.Digest || edgeconfig.ComputeDigest(dec) != cfg.Digest {
				t.Fatal("digest changed across the wire codec")
			}
		})
	}
}

// TestDeterminism compiles every case repeatedly with shuffled input order
// and expects byte-identical output.
func TestDeterminism(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			first, err := Compile(tc.input(t))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			want := marshalConfig(t, first)
			for i := 0; i < 20; i++ {
				in := tc.input(t)
				shuffleInput(rng, in)
				cfg, err := Compile(in)
				if err != nil {
					t.Fatalf("Compile (shuffle %d): %v", i, err)
				}
				if cfg.Digest != first.Digest {
					t.Fatalf("shuffle %d: digest %s, want %s", i, cfg.Digest, first.Digest)
				}
				if got := marshalConfig(t, cfg); !bytes.Equal(got, want) {
					t.Fatalf("shuffle %d: output differs:\n%s\nwant:\n%s", i, got, want)
				}
			}
		})
	}
}

func shuffleInput(rng *rand.Rand, in *Input) {
	shuffle(rng, in.Zones)
	shuffle(rng, in.Records)
	shuffle(rng, in.Routes)
	shuffle(rng, in.Pools)
	shuffle(rng, in.Certs)
	shuffle(rng, in.Challenges)
	shuffle(rng, in.Platform.EdgeAddrs)
}

func shuffle[T any](rng *rand.Rand, s []T) {
	rng.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
}

// TestDigestIgnoresRevAndTime checks that recompiling identical content at a
// new revision and time keeps the digest.
func TestDigestIgnoresRevAndTime(t *testing.T) {
	a, err := Compile(routesInput(t))
	if err != nil {
		t.Fatal(err)
	}
	in := routesInput(t)
	in.Rev = 99
	in.Now = now.Add(time.Minute) // nothing in routesInput expires
	b, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest {
		t.Fatalf("digest changed: %s vs %s", a.Digest, b.Digest)
	}
	if b.Rev != 99 || !b.Generated.Equal(in.Now) || b.Schema != edgeconfig.RequiredSchema(b) || b.Epoch != "ep-test" {
		t.Fatalf("header not copied: rev=%d generated=%s schema=%d epoch=%q", b.Rev, b.Generated, b.Schema, b.Epoch)
	}
}

// TestDoesNotMutateInput compares a deep snapshot of each input before and
// after compiling.
func TestDoesNotMutateInput(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.input(t)
			before, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Compile(in); err != nil {
				t.Fatal(err)
			}
			after, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatalf("input mutated:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
}

func TestPlatformWithDefaults(t *testing.T) {
	tests := []struct {
		name string
		in   Platform
		want Platform
	}{
		{
			name: "empty",
			in:   Platform{},
			want: Platform{Hostmaster: "hostmaster.invalid", ProxiedTTL: 300, CDNLoopToken: "platform"},
		},
		{
			name: "platform zone gives hostmaster",
			in:   Platform{Zone: "Platform.Test.", Nameservers: []Nameserver{{Host: "NS1.Platform.Test."}}},
			want: Platform{
				Zone: "platform.test", Hostmaster: "hostmaster.platform.test", ProxiedTTL: 300, CDNLoopToken: "platform",
				Nameservers: []Nameserver{{Host: "ns1.platform.test"}},
			},
		},
		{
			name: "explicit values kept",
			in:   Platform{Zone: "p.test", Hostmaster: "dns.p.test.", ProxiedTTL: 60, CDNLoopToken: "x"},
			want: Platform{Zone: "p.test", Hostmaster: "dns.p.test", ProxiedTTL: 60, CDNLoopToken: "x"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := fmt.Sprintf("%+v", tc.in)
			got := tc.in.WithDefaults()
			if g, w := fmt.Sprintf("%+v", got), fmt.Sprintf("%+v", tc.want); g != w {
				t.Errorf("got  %s\nwant %s", g, w)
			}
			if after := fmt.Sprintf("%+v", tc.in); after != before {
				t.Errorf("receiver mutated: %s -> %s", before, after)
			}
			if again := fmt.Sprintf("%+v", got.WithDefaults()); again != fmt.Sprintf("%+v", got) {
				t.Errorf("not idempotent: %s", again)
			}
		})
	}
}

// TestCompileZoneMatchesCompile checks that the dry run, given every zone's
// records, routes and challenges, yields exactly the zone and pools of the
// full compile.
func TestCompileZoneMatchesCompile(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.input(t)
			cfg, err := Compile(in)
			if err != nil {
				t.Fatal(err)
			}
			allPools := map[string]edgeconfig.Pool{}
			for _, p := range cfg.Pools {
				allPools[p.ID] = p
			}
			poolMap := map[string]*model.Pool{}
			for _, p := range in.Pools {
				poolMap[p.ID] = p
			}
			for _, z := range in.Zones {
				gotZone, gotPools, err := CompileZone(in.Platform, z, in.Records, in.Routes, poolMap, in.Challenges, in.Now)
				if err != nil {
					t.Fatalf("CompileZone(%s): %v", z.Name, err)
				}
				wantZone := findZone(t, cfg, z.Name)
				if g, w := mustJSON(t, gotZone), mustJSON(t, wantZone); g != w {
					t.Errorf("zone %s:\n got %s\nwant %s", z.Name, g, w)
				}
				for i, p := range gotPools {
					if i > 0 && gotPools[i-1].ID >= p.ID {
						t.Errorf("pools not sorted: %s before %s", gotPools[i-1].ID, p.ID)
					}
					if g, w := mustJSON(t, p), mustJSON(t, allPools[p.ID]); g != w {
						t.Errorf("pool %s:\n got %s\nwant %s", p.ID, g, w)
					}
				}
			}
		})
	}
}

func TestCompileZoneDryRun(t *testing.T) {
	z := newZone("zn_com", "example.com", 9)
	recs := []*model.Record{
		proxied(rec(t, "rr_1", "zn_com", "shop.example.com", model.TypeCNAME, "store.example.org.")),
		proxied(rec(t, "rr_2", "zn_com", "www.example.com", model.TypeA, "192.0.2.1")),
	}
	other := []*model.Record{rec(t, "rr_o", "zn_org", "store.example.org", model.TypeA, "198.51.100.7")}
	routes := []*model.Route{route("rt_1", "zn_com", "www.example.com", "/api", 0, now, "pl_api")}
	pools := map[string]*model.Pool{
		"pl_api":   pool("pl_api", model.Origin{Name: "a", Address: "10.0.0.1"}),
		"pl_other": pool("pl_other", model.Origin{Name: "o", Address: "10.0.0.2"}),
	}
	shopOrigin := func(t *testing.T, pools []edgeconfig.Pool) string {
		t.Helper()
		for _, p := range pools {
			if p.ID == "dns:shop.example.com" {
				return p.Origins[0].Address
			}
		}
		t.Fatal("no pool dns:shop.example.com")
		return ""
	}

	t.Run("own records keep cross-zone target as hostname", func(t *testing.T) {
		zone, got, err := CompileZone(testPlatform(), z, recs, routes, pools, nil, now)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, p := range got {
			ids = append(ids, p.ID)
		}
		if want := "dns:shop.example.com,dns:www.example.com,pl_api"; strings.Join(ids, ",") != want {
			t.Errorf("pools = %v, want %s", ids, want)
		}
		if a := shopOrigin(t, got); a != "store.example.org" {
			t.Errorf("cross-zone target = %q, want hostname", a)
		}
		if len(zone.Hosts) != 2 || zone.Hosts[1].Routes[0].ID != "rt_1" || zone.Hosts[1].Routes[1].ID != "dns:www.example.com" {
			t.Errorf("hosts = %+v", zone.Hosts)
		}
	})
	t.Run("other zones' records are followed but not compiled", func(t *testing.T) {
		otherRoute := route("rt_o", "zn_org", "www.example.org", "/", 0, now, "pl_missing")
		otherCh := challenge("ch_o", "zn_org", "dns-01", "_acme-challenge.example.org", "", "v", now.Add(time.Hour))
		zone, got, err := CompileZone(testPlatform(), z, append(slices.Clone(recs), other...),
			append(slices.Clone(routes), otherRoute), pools, []*model.Challenge{otherCh}, now)
		if err != nil {
			t.Fatal(err)
		}
		if a := shopOrigin(t, got); a != "198.51.100.7" {
			t.Errorf("cross-zone target = %q, want followed IP", a)
		}
		for _, l := range zone.Records {
			if strings.Contains(l, "example.org") && !strings.Contains(l, "IN CNAME") {
				t.Errorf("other zone's data compiled into zone: %q", l)
			}
		}
	})
	t.Run("cross-zone loop detected with all records", func(t *testing.T) {
		loop := append(slices.Clone(recs), proxied(rec(t, "rr_o", "zn_org", "store.example.org", model.TypeCNAME, "shop.example.com.")))
		_, _, err := CompileZone(testPlatform(), z, loop, routes, pools, nil, now)
		if err == nil || !strings.Contains(err.Error(), "proxied CNAME loop at shop.example.com") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing pool", func(t *testing.T) {
		_, _, err := CompileZone(testPlatform(), z, recs, routes, map[string]*model.Pool{}, nil, now)
		if err == nil || !strings.Contains(err.Error(), `route rt_1: unknown pool "pl_api"`) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("record limit counts own records only", func(t *testing.T) {
		many := manyRecords(MaxRecordsPerZone + 1)
		for _, r := range many[:10] {
			r.ZoneID = "zn_other"
		}
		if _, _, err := CompileZone(testPlatform(), z, many, nil, nil, nil, now); err != nil {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("nil zone", func(t *testing.T) {
		if _, _, err := CompileZone(testPlatform(), nil, nil, nil, nil, nil, now); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("nil pools map without routes", func(t *testing.T) {
		if _, _, err := CompileZone(Platform{}, z, recs, nil, nil, nil, now); err != nil {
			t.Fatal(err)
		}
	})
}

func TestCompileErrors(t *testing.T) {
	zone := func() *Input { return newInput(newZone("zn_com", "example.com", 1)) }
	chain := func(t testing.TB, hops int) []*model.Record {
		// www -> c1 -> ... -> c<hops>, which holds an A record.
		recs := []*model.Record{proxied(rec(t, "rr_www", "zn_com", "www.example.com", model.TypeCNAME, "c1.example.com."))}
		for i := 1; i < hops; i++ {
			recs = append(recs, rec(t, fmt.Sprintf("rr_c%d", i), "zn_com", fmt.Sprintf("c%d.example.com", i), model.TypeCNAME, fmt.Sprintf("c%d.example.com.", i+1)))
		}
		return append(recs, rec(t, "rr_end", "zn_com", fmt.Sprintf("c%d.example.com", hops), model.TypeA, "192.0.2.1"))
	}
	tests := []struct {
		name    string
		input   func(t testing.TB) *Input
		wantErr string // "" = must succeed
	}{
		{"nil input", func(testing.TB) *Input { return nil }, "nil input"},
		{"records at limit", func(t testing.TB) *Input {
			in := zone()
			in.Records = manyRecords(MaxRecordsPerZone)
			return in
		}, ""},
		{"too many records", func(t testing.TB) *Input {
			in := zone()
			in.Records = manyRecords(MaxRecordsPerZone + 1)
			return in
		}, "zone example.com (zn_com): 3501 records exceed the limit of 3500"},
		{"record outside zone", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{rec(t, "rr_x", "zn_com", "www.example.net", model.TypeA, "192.0.2.1")}
			return in
		}, "record rr_x (www.example.net A): name is outside the zone"},
		{"invalid record content", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{{Meta: model.Meta{ID: "rr_bad"}, ZoneID: "zn_com", Name: "www.example.com", Type: model.TypeA, Content: "not-an-ip"}}
			return in
		}, "record rr_bad (www.example.com A): record"},
		{"invalid proxied record content", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{{Meta: model.Meta{ID: "rr_bad"}, ZoneID: "zn_com", Name: "www.example.com", Type: model.TypeA, Content: "origin.example.net", Proxied: true}}
			return in
		}, "record rr_bad (www.example.com A): record"},
		{"invalid SOA hostmaster", func(t testing.TB) *Input {
			in := zone()
			in.Platform.Hostmaster = "bad mailbox"
			return in
		}, "zone example.com (zn_com): SOA: record"},
		{"record content with line break", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{{Meta: model.Meta{ID: "rr_nl"}, ZoneID: "zn_com", Name: "www.example.com", Type: model.TypeTXT, Content: "\"a\"\nevil.example.com. 300 IN A 192.0.2.1"}}
			return in
		}, "rr_nl (www.example.com TXT): record"},
		{"unknown pool", func(t testing.TB) *Input {
			in := zone()
			in.Routes = []*model.Route{route("rt_1", "zn_com", "www.example.com", "/", 0, now, "pl_nope")}
			return in
		}, `route rt_1: unknown pool "pl_nope"`},
		{"route host outside zone", func(t testing.TB) *Input {
			in := zone()
			in.Routes = []*model.Route{route("rt_1", "zn_com", "www.example.net", "/", 0, now, "pl_1")}
			in.Pools = []*model.Pool{pool("pl_1", model.Origin{Name: "a", Address: "10.0.0.1"})}
			return in
		}, `route rt_1: host "www.example.net" is outside the zone`},
		{"self CNAME loop", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeCNAME, "www.example.com."))}
			return in
		}, "proxied CNAME loop at www.example.com"},
		{"two-hop CNAME loop", func(t testing.TB) *Input {
			in := zone()
			in.Records = []*model.Record{
				proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeCNAME, "a.example.com.")),
				rec(t, "rr_2", "zn_com", "a.example.com", model.TypeCNAME, "b.example.com."),
				rec(t, "rr_3", "zn_com", "b.example.com", model.TypeCNAME, "a.example.com."),
			}
			return in
		}, "proxied CNAME loop at www.example.com (www.example.com -> a.example.com -> b.example.com -> a.example.com)"},
		{"cross-zone CNAME loop", func(t testing.TB) *Input {
			in := newInput(newZone("zn_com", "example.com", 1), newZone("zn_org", "example.org", 1))
			in.Records = []*model.Record{
				proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeCNAME, "www.example.org.")),
				proxied(rec(t, "rr_2", "zn_org", "www.example.org", model.TypeCNAME, "www.example.com.")),
			}
			return in
		}, "proxied CNAME loop at www.example.com"},
		{"CNAME chain of 8 hops", func(t testing.TB) *Input {
			in := zone()
			in.Records = chain(t, 8)
			return in
		}, ""},
		{"CNAME chain of 9 hops", func(t testing.TB) *Input {
			in := zone()
			in.Records = chain(t, 9)
			return in
		}, "proxied CNAME chain at www.example.com exceeds 8 hops"},
		{"implicit pool too many origins", func(t testing.TB) *Input {
			in := zone()
			for i := 0; i <= model.MaxPoolOrigins; i++ {
				in.Records = append(in.Records, proxied(rec(t, fmt.Sprintf("rr_%d", i), "zn_com", "www.example.com", model.TypeA, fmt.Sprintf("192.0.2.%d", i))))
			}
			return in
		}, "proxied name www.example.com: 65 origins exceed the limit of 64"},
		{"bad expect status", func(t testing.TB) *Input {
			in := zone()
			p := pool("pl_1", model.Origin{Name: "a", Address: "10.0.0.1"})
			p.HealthCheck = &model.HealthCheck{Type: "http", ExpectStatus: "abc"}
			in.Pools = []*model.Pool{p}
			in.Routes = []*model.Route{route("rt_1", "zn_com", "www.example.com", "/", 0, now, "pl_1")}
			return in
		}, "route rt_1: pool pl_1: health check: invalid status"},
		{"dns-01 challenge outside zone", func(t testing.TB) *Input {
			in := zone()
			in.Challenges = []*model.Challenge{challenge("ch_1", "zn_com", "dns-01", "_acme-challenge.example.net", "", "v", now.Add(time.Hour))}
			return in
		}, "challenge ch_1 (_acme-challenge.example.net): name is outside the zone"},
		{"expired challenge outside zone is ignored", func(t testing.TB) *Input {
			in := zone()
			in.Challenges = []*model.Challenge{challenge("ch_1", "zn_com", "dns-01", "_acme-challenge.example.net", "", "v", now)}
			return in
		}, ""},
		{"duplicate zone name", func(t testing.TB) *Input {
			return newInput(newZone("zn_1", "example.com", 1), newZone("zn_2", "example.com", 1))
		}, "duplicate zone example.com (zn_1 and zn_2)"},
		{"zone named like platform zone", func(t testing.TB) *Input {
			in := newInput(newZone("zn_1", "platform.test", 1))
			in.Platform.Zone = "platform.test"
			return in
		}, "zone platform.test (zn_1) has the same name as the platform zone"},
		{"duplicate pool ID", func(t testing.TB) *Input {
			in := zone()
			in.Pools = []*model.Pool{pool("pl_1", model.Origin{Name: "a", Address: "10.0.0.1"}), pool("pl_1", model.Origin{Name: "b", Address: "10.0.0.2"})}
			return in
		}, `duplicate pool ID "pl_1"`},
		{"invalid edge address", func(t testing.TB) *Input {
			in := zone()
			in.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "edge.example"}}
			return in
		}, `platform edge address "edge.example" is not an IP address`},
		{"invalid nameserver host", func(t testing.TB) *Input {
			in := zone()
			in.Zones[0].Nameservers = []string{"ns1.platform.test", "bad host"}
			return in
		}, "nameserver bad host: record"},
		{"invalid platform nameserver address", func(t testing.TB) *Input {
			in := zone()
			in.Platform.Zone = "platform.test"
			in.Platform.Nameservers = []Nameserver{{Host: "ns1.platform.test", Addrs: []netip.Addr{{}}}}
			return in
		}, "platform zone platform.test: nameserver ns1.platform.test: invalid address"},
		{"nil entries are skipped", func(t testing.TB) *Input {
			in := zone()
			in.Zones = append(in.Zones, nil)
			in.Records = []*model.Record{nil}
			in.Routes = []*model.Route{nil}
			in.Pools = []*model.Pool{nil}
			in.Certs = []*model.Certificate{nil}
			in.Challenges = []*model.Challenge{nil}
			return in
		}, ""},
		{"disabled route with unknown pool is ignored", func(t testing.TB) *Input {
			in := zone()
			r := route("rt_1", "zn_com", "www.example.net", "/", 0, now, "pl_nope")
			r.Disabled = true
			in.Routes = []*model.Route{r}
			return in
		}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.input(t))
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.wantErr != "" && err == nil:
				t.Fatalf("want error containing %q, got nil", tc.wantErr)
			case tc.wantErr != "" && !strings.Contains(err.Error(), tc.wantErr):
				t.Fatalf("error %q does not contain %q", err, tc.wantErr)
			}
		})
	}
}

func manyRecords(n int) []*model.Record {
	recs := make([]*model.Record, n)
	for i := range recs {
		recs[i] = &model.Record{
			Meta:   model.Meta{ID: fmt.Sprintf("rr_%05d", i)},
			ZoneID: "zn_com", Name: fmt.Sprintf("h%d.example.com", i), Type: model.TypeA,
			Content: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255),
		}
	}
	return recs
}

func TestCompareNames(t *testing.T) {
	ordered := []string{
		"example.com",
		"*.example.com",
		"_acme-challenge.example.com",
		"a.example.com",
		"*.a.example.com",
		"z.a.example.com",
		"a-b.example.com",
		"b.example.com",
		"example.net",
	}
	for i := range ordered {
		for j := range ordered {
			got := compareNames(ordered[i], ordered[j])
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("compareNames(%q, %q) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
}

func TestQuoteTXT(t *testing.T) {
	long := strings.Repeat("x", 300)
	tests := []struct {
		in, want string
		chunks   int
	}{
		{"", `""`, 1},
		{"abc", `"abc"`, 1},
		{`a"b\c`, `"a\"b\\c"`, 1},
		{long, `"` + long[:255] + `" "` + long[255:] + `"`, 2},
	}
	for _, tc := range tests {
		got := quoteTXT(tc.in)
		if got != tc.want {
			t.Errorf("quoteTXT(%q) = %q, want %q", tc.in, got, tc.want)
			continue
		}
		rr, err := dns.NewRR("x.example. 60 IN TXT " + got)
		if err != nil {
			t.Fatalf("quoteTXT(%q) does not parse: %v", tc.in, err)
		}
		if n := len(rr.(*dns.TXT).Txt); n != tc.chunks {
			t.Errorf("quoteTXT(%q) parsed into %d strings, want %d", tc.in, n, tc.chunks)
		}
	}
}

func filterZone[T any](items []*T, zoneID string, id func(*T) string) []*T {
	var out []*T
	for _, it := range items {
		if it != nil && id(it) == zoneID {
			out = append(out, it)
		}
	}
	return out
}

func findZone(t testing.TB, cfg *edgeconfig.Config, name string) edgeconfig.Zone {
	t.Helper()
	for _, z := range cfg.Zones {
		if z.Name == name {
			return z
		}
	}
	t.Fatalf("zone %s not in config", name)
	return edgeconfig.Zone{}
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
