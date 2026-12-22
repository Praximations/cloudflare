package compile

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

var update = flag.Bool("update", false, "rewrite testdata/*.golden from the current output")

// now is the fixed compile time of every test.
var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// ---- fixtures ----------------------------------------------------------------

func testPlatform() Platform {
	return Platform{
		EdgeAddrs: []edgeconfig.EdgeAddr{
			{IP: "203.0.113.20"},
			{IP: "2001:db8:e::1", Region: "eu"},
			{IP: "203.0.113.3", NodeID: "edge-b"},
		},
		Nameservers: []Nameserver{
			{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")}},
			{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
		},
	}
}

func newInput(zones ...*model.Zone) *Input {
	return &Input{Epoch: "ep-test", Rev: 7, Now: now, Platform: testPlatform(), Zones: zones}
}

func newZone(id, name string, contentRev model.Rev) *model.Zone {
	return &model.Zone{
		Meta:        model.Meta{ID: id},
		Name:        name,
		Status:      model.ZoneActive,
		Nameservers: []string{"ns1.platform.test", "ns2.platform.test"},
		Settings:    model.DefaultZoneSettings(),
		ContentRev:  contentRev,
	}
}

// rec builds a record with canonical content, as the control plane stores it.
func rec(t testing.TB, id, zoneID, name string, typ model.RecordType, content string) *model.Record {
	t.Helper()
	c, err := model.CanonicalContent(typ, content)
	if err != nil {
		t.Fatalf("record %s: %v", id, err)
	}
	return &model.Record{Meta: model.Meta{ID: id}, ZoneID: zoneID, Name: name, Type: typ, Content: c}
}

func proxied(r *model.Record) *model.Record { r.Proxied = true; return r }

func withTTL(r *model.Record, ttl uint32) *model.Record { r.TTL = ttl; return r }

func route(id, zoneID, host, prefix string, priority int, created time.Time, pools ...string) *model.Route {
	return &model.Route{
		Meta:       model.Meta{ID: id, CreatedAt: created},
		ZoneID:     zoneID,
		Host:       host,
		PathPrefix: prefix,
		Priority:   priority,
		Pools:      pools,
	}
}

func pool(id string, origins ...model.Origin) *model.Pool {
	return &model.Pool{Meta: model.Meta{ID: id}, Name: id + "-name", Origins: origins, Strategy: model.LBRoundRobin, MinHealthy: 1}
}

func challenge(id, zoneID, typ, name, token, value string, expires time.Time) *model.Challenge {
	return &model.Challenge{Meta: model.Meta{ID: id}, ZoneID: zoneID, Type: typ, Name: name, Token: token, Value: value, ExpiresAt: expires}
}

func cert(id, zoneID string, src model.CertSource, status model.CertStatus, chain, key string) *model.Certificate {
	return &model.Certificate{
		Meta:      model.Meta{ID: id},
		ZoneID:    zoneID,
		Hostnames: []string{"example.com", "*.example.com"},
		Source:    src,
		Status:    status,
		ChainPEM:  chain,
		KeyPEM:    key,
		NotBefore: now.Add(-24 * time.Hour),
		NotAfter:  now.Add(30 * 24 * time.Hour),
	}
}

// ---- golden cases --------------------------------------------------------------

type goldenCase struct {
	name  string
	input func(t testing.TB) *Input
}

func goldenCases() []goldenCase {
	return []goldenCase{
		{"basic", basicInput},
		{"proxied_a_aaaa_txt", proxiedAInput},
		{"proxied_cname_external", proxiedCNAMEExternalInput},
		{"proxied_cname_internal", proxiedCNAMEInternalInput},
		{"wildcard_proxied", wildcardProxiedInput},
		{"routes", routesInput},
		{"challenges", challengesInput},
		{"certs", certsInput},
		{"platform_zone", platformZoneInput},
		{"hsts", hstsInput}, // hsts_test.go
	}
}

// basicInput: SOA/NS synthesis, sorting, TTLs, ignored apex NS, delegation,
// serial 0 -> 1, settings copy, canonicalised nameserver names.
func basicInput(t testing.TB) *Input {
	com := newZone("zn_com", "example.com", 42)
	org := newZone("zn_org", "example.org", 0)
	org.Status = model.ZonePending
	org.Nameservers = []string{"NS2.Platform.Test.", "ns1.platform.test"}
	org.Settings = model.ZoneSettings{SSLMode: model.SSLStrict, AlwaysUseHTTPS: true, MinTLSVersion: "1.3", WebSockets: false}
	in := newInput(org, com)
	in.Records = []*model.Record{
		rec(t, "rr_11", "zn_com", "alias.example.com", model.TypeCNAME, "www.example.com."),
		withTTL(rec(t, "rr_02", "zn_com", "www.example.com", model.TypeA, "192.0.2.11"), 120),
		rec(t, "rr_01", "zn_com", "www.example.com", model.TypeA, "192.0.2.10"),
		rec(t, "rr_03", "zn_com", "example.com", model.TypeMX, "10 mail.example.com."),
		withTTL(rec(t, "rr_04", "zn_com", "mail.example.com", model.TypeAAAA, "2001:db8::25"), 3600),
		rec(t, "rr_05", "zn_com", "example.com", model.TypeTXT, "v=spf1 -all"),
		rec(t, "rr_06", "zn_com", "example.com", model.TypeNS, "ns.other.net."),
		rec(t, "rr_07", "zn_com", "sub.example.com", model.TypeNS, "ns1.sub-provider.net."),
		rec(t, "rr_08", "zn_com", "*.example.com", model.TypeA, "192.0.2.99"),
		rec(t, "rr_09", "zn_com", "_sip._tcp.example.com", model.TypeSRV, "10 5 5060 sip.example.com."),
		rec(t, "rr_10", "zn_com", "example.com", model.TypeCAA, `0 issue "letsencrypt.org"`),
		rec(t, "rr_12", "zn_org", "example.org", model.TypeA, "198.51.100.1"),
		rec(t, "rr_orphan", "zn_gone", "x.gone.test", model.TypeA, "198.51.100.9"),
	}
	return in
}

// proxiedAInput: proxied A + AAAA become an implicit pool; the TXT at the
// same name stays a record line; the proxied TTL is ignored.
func proxiedAInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 3))
	in.Records = []*model.Record{
		proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeA, "192.0.2.2")),
		withTTL(proxied(rec(t, "rr_2", "zn_com", "www.example.com", model.TypeA, "192.0.2.1")), 60),
		proxied(rec(t, "rr_3", "zn_com", "www.example.com", model.TypeAAAA, "2001:db8::1")),
		rec(t, "rr_4", "zn_com", "www.example.com", model.TypeTXT, "hello world"),
		proxied(rec(t, "rr_5", "zn_com", "example.com", model.TypeA, "192.0.2.3")),
	}
	return in
}

// proxiedCNAMEExternalInput: a proxied CNAME to a host outside the platform
// keeps the hostname (without its trailing dot) as the origin address.
func proxiedCNAMEExternalInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 5))
	in.Records = []*model.Record{
		proxied(rec(t, "rr_1", "zn_com", "www.example.com", model.TypeCNAME, "origin.example.net.")),
		proxied(rec(t, "rr_2", "zn_com", "blog.example.com", model.TypeCNAME, "hosted.blogs.example.")),
	}
	return in
}

// proxiedCNAMEInternalInput: proxied CNAMEs into platform zones are followed
// through unproxied A, proxied names, unproxied CNAMEs, missing names, names
// without addresses, and into another zone.
func proxiedCNAMEInternalInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 9), newZone("zn_org", "example.org", 2))
	in.Records = []*model.Record{
		rec(t, "rr_01", "zn_com", "backend.example.com", model.TypeA, "192.0.2.10"),
		rec(t, "rr_02", "zn_com", "backend.example.com", model.TypeA, "192.0.2.11"),
		proxied(rec(t, "rr_03", "zn_com", "app.example.com", model.TypeCNAME, "backend.example.com.")),
		proxied(rec(t, "rr_04", "zn_com", "api.example.com", model.TypeCNAME, "app.example.com.")),
		rec(t, "rr_05", "zn_com", "alias.example.com", model.TypeCNAME, "backend.example.com."),
		proxied(rec(t, "rr_06", "zn_com", "cdn.example.com", model.TypeCNAME, "alias.example.com.")),
		proxied(rec(t, "rr_07", "zn_com", "edge.example.com", model.TypeA, "192.0.2.50")),
		proxied(rec(t, "rr_08", "zn_com", "edge2.example.com", model.TypeCNAME, "edge.example.com.")),
		proxied(rec(t, "rr_09", "zn_com", "ghost.example.com", model.TypeCNAME, "missing.example.com.")),
		rec(t, "rr_10", "zn_com", "txtonly.example.com", model.TypeTXT, "no addresses here"),
		proxied(rec(t, "rr_11", "zn_com", "viatxt.example.com", model.TypeCNAME, "txtonly.example.com.")),
		proxied(rec(t, "rr_12", "zn_com", "shop.example.com", model.TypeCNAME, "store.example.org.")),
		proxied(rec(t, "rr_13", "zn_org", "store.example.org", model.TypeAAAA, "2001:db8::77")),
	}
	return in
}

// wildcardProxiedInput: a proxied wildcard gets an implicit host, merged with
// an explicit route on the same wildcard host.
func wildcardProxiedInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 4))
	in.Records = []*model.Record{
		proxied(rec(t, "rr_1", "zn_com", "*.example.com", model.TypeA, "192.0.2.1")),
		rec(t, "rr_2", "zn_com", "www.example.com", model.TypeA, "192.0.2.2"),
	}
	in.Routes = []*model.Route{route("rt_api", "zn_com", "*.example.com", "/api", 0, now, "pl_api")}
	in.Pools = []*model.Pool{pool("pl_api", model.Origin{Name: "api1", Address: "10.0.0.1", Port: 8443})}
	return in
}

// routesInput: route ordering, merge with the implicit route, disabled
// routes and origins, unused pools, a pool shared between zones, health
// check and outlier defaults.
func routesInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 11), newZone("zn_net", "example.net", 1))
	in.Records = []*model.Record{proxied(rec(t, "rr_www", "zn_com", "www.example.com", model.TypeA, "192.0.2.80"))}
	web := pool("pl_web",
		model.Origin{Name: "web1", Address: "192.0.2.1", Port: 8080},
		model.Origin{Name: "web2", Address: "192.0.2.2", Weight: 3},
		model.Origin{Name: "web3", Address: "192.0.2.3", Disabled: true},
	)
	web.HealthCheck = &model.HealthCheck{Type: "http", Path: "/healthz", ExpectStatus: "200-399"}
	backup := pool("pl_backup", model.Origin{Name: "b1", Address: "backup.example.net", Port: 443})
	backup.Strategy = model.LBLeastRequests
	backup.HealthCheck = &model.HealthCheck{Type: "tcp", Interval: model.Duration(5 * time.Second)}
	backup.Outlier = &model.OutlierDetection{ConsecutiveFailures: 3, BaseEjection: model.Duration(10 * time.Second)}
	in.Pools = []*model.Pool{
		web, backup,
		pool("pl_unused", model.Origin{Name: "u", Address: "192.0.2.9"}),
		pool("pl_disabled_only", model.Origin{Name: "d", Address: "192.0.2.8"}),
	}
	older := now.Add(-time.Hour)
	disabled := route("rt_dis", "zn_com", "www.example.com", "/", 100, now, "pl_disabled_only", "pl_missing")
	disabled.Disabled = true
	hh := route("rt_hh", "zn_com", "api.example.com", "/", 0, now, "pl_backup")
	hh.HostHeader = "internal.example.net"
	in.Routes = []*model.Route{
		route("rt_a", "zn_com", "www.example.com", "/", 0, now, "pl_web", "pl_backup"),
		route("rt_b", "zn_com", "www.example.com", "/api", 0, now, "pl_backup"),
		route("rt_c", "zn_com", "www.example.com", "/", 10, now, "pl_web"),
		route("rt_e", "zn_com", "www.example.com", "/assets", 0, now, "pl_web"),
		route("rt_d", "zn_com", "www.example.com", "/static", 0, older, "pl_web"),
		route("rt_g", "zn_com", "www.example.com", "/v1", 0, now, "pl_web"),
		route("rt_f", "zn_com", "www.example.com", "/v1", 0, now, "pl_web"),
		disabled, hh,
		route("rt_n", "zn_net", "example.net", "/", 0, now, "pl_web"),
	}
	return in
}

// challengesInput: dns-01 TXT lines (merged with a user TXT, escaped),
// http-01 entries, expired and orphaned challenges dropped.
func challengesInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 6))
	in.Records = []*model.Record{rec(t, "rr_1", "zn_com", "_acme-challenge.example.com", model.TypeTXT, "user-owned")}
	in.Challenges = []*model.Challenge{
		challenge("ch_1", "zn_com", "dns-01", "_acme-challenge.example.com", "", "dnsvalue1", now.Add(time.Hour)),
		challenge("ch_2", "zn_com", "dns-01", "_acme-challenge.www.example.com", "", "expired", now.Add(-time.Second)),
		challenge("ch_3", "zn_com", "dns-01", "_acme-challenge.api.example.com", "", "expires-now", now),
		challenge("ch_4", "zn_com", "http-01", "www.example.com", "tok1", "tok1.thumb", now.Add(time.Hour)),
		challenge("ch_5", "zn_com", "http-01", "www.example.com", "tok0", "expired", now.Add(-time.Hour)),
		challenge("ch_6", "zn_com", "http-01", "api.example.com", "tokA", "tokA.thumb", now.Add(time.Minute)),
		challenge("ch_7", "zn_gone", "http-01", "x.gone.test", "tokX", "orphan", now.Add(time.Hour)),
		challenge("ch_8", "zn_com", "dns-01", "_acme-challenge.www.example.com", "", `quote"and\backslash`, now.Add(time.Hour)),
		challenge("ch_9", "zn_com", "http-01", "www.example.com", "tok0b", "tok0b.thumb", now.Add(time.Hour)),
	}
	return in
}

// certsInput: only active/expired certificates with chain and key of known
// zones are published; uploaded outranks managed.
func certsInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 1))
	in.Certs = []*model.Certificate{
		cert("ct_b", "zn_com", model.CertUploaded, model.CertActive, "CHAIN-B", "KEY-B"),
		cert("ct_a", "zn_com", model.CertManaged, model.CertActive, "CHAIN-A", "KEY-A"),
		cert("ct_c", "zn_com", model.CertManaged, model.CertExpired, "CHAIN-C", "KEY-C"),
		cert("ct_d", "zn_com", model.CertManaged, model.CertPending, "", ""),
		cert("ct_e", "zn_com", model.CertManaged, model.CertFailed, "CHAIN-E", "KEY-E"),
		cert("ct_f", "zn_com", model.CertUploaded, model.CertActive, "CHAIN-F", ""),
		cert("ct_g", "zn_gone", model.CertManaged, model.CertActive, "CHAIN-G", "KEY-G"),
	}
	return in
}

// platformZoneInput: the platform zone with SOA, NS and nameserver
// addresses (only for hosts inside it), next to a customer zone.
func platformZoneInput(t testing.TB) *Input {
	in := newInput(newZone("zn_com", "example.com", 2))
	in.Platform.Zone = "Platform.Test."
	in.Platform.Nameservers = append(in.Platform.Nameservers, Nameserver{
		Host:  "ns3.other-provider.net",
		Addrs: []netip.Addr{netip.MustParseAddr("198.51.100.53")},
	}, Nameserver{
		Host:  "ns4.platform.test",
		Addrs: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.55")},
	})
	in.Platform.ProxiedTTL = 60
	in.Platform.CDNLoopToken = "edge-test"
	return in
}

// ---- golden test ---------------------------------------------------------------

func marshalConfig(t testing.TB, cfg *edgeconfig.Config) []byte {
	t.Helper()
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return append(b, '\n')
}

func TestGolden(t *testing.T) {
	for _, tc := range goldenCases() {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Compile(tc.input(t))
			if err != nil {
				t.Fatalf("Compile: %v", err)
			}
			got := marshalConfig(t, cfg)
			path := filepath.Join("testdata", tc.name+".golden")
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (run with -update to create): %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("output differs from %s (run with -update to accept):\n--- got\n%s", path, got)
			}
		})
	}
}
