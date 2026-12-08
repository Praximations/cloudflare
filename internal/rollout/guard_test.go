package rollout

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func sampleConfig() *edgeconfig.Config {
	return &edgeconfig.Config{
		Schema: edgeconfig.SchemaVersion, Epoch: "ep", Rev: 7,
		Platform: edgeconfig.Platform{
			EdgeAddrs:  []edgeconfig.EdgeAddr{{IP: "192.0.2.1"}, {IP: "192.0.2.2", NodeID: "n2"}, {IP: "2001:db8::1"}},
			ProxiedTTL: 300, CDNLoopToken: "platform",
		},
		Zones: []edgeconfig.Zone{
			{
				ID: "z1", Name: "example.com",
				Records: []string{
					"example.com. 300 IN SOA ns1.platform.test. hostmaster.example.com. 1 7200 3600 1209600 300",
					"example.com. 300 IN NS ns1.platform.test.",
					`www.example.com. 300 IN TXT "hello"`,
				},
				Proxied: []edgeconfig.ProxiedName{{Name: "www.example.com"}, {Name: "*.example.com"}},
				Hosts: []edgeconfig.Host{
					{Name: "www.example.com", Routes: []edgeconfig.Route{
						{ID: "r1", PathPrefix: "/", Pools: []string{"p1"}},
						{ID: "r2", PathPrefix: "/api", Pools: []string{"p2", "p1"}},
					}},
					{Name: "*.example.com", Routes: []edgeconfig.Route{{ID: "r3", PathPrefix: "/", Pools: []string{"p1"}}}},
				},
				Policy: &edgeconfig.Policy{Phases: []edgeconfig.Phase{
					{Name: "firewall", Rules: []edgeconfig.Rule{
						{ID: "fw1", Expression: `ip.src in $bad_ips`, Action: "block"},
						{ID: "fw2", Expression: `http.request.uri.path eq "/admin"`, Action: "challenge"},
					}},
					{Name: "ratelimit", Rules: []edgeconfig.Rule{{ID: "rl1", Expression: "true", Action: "rate_limit"}}},
				}},
			},
			{ID: "z2", Name: "example.org", Records: []string{"example.org. 300 IN NS ns2.platform.test."}},
		},
		Pools: []edgeconfig.Pool{
			{ID: "p1", Name: "web", Strategy: "round_robin", MinHealthy: 1, Origins: []edgeconfig.Origin{
				{Key: "p1/a", Name: "a", Address: "192.0.2.10", Weight: 1},
				{Key: "p1/b", Name: "b", Address: "192.0.2.11", Weight: 1},
			}},
			{ID: "p2", Name: "api", Strategy: "random", MinHealthy: 1, Origins: []edgeconfig.Origin{
				{Key: "p2/a", Name: "a", Address: "tunnel:t1", Weight: 2},
			}},
		},
		Certs: []edgeconfig.Cert{{
			ID: "c1", ZoneID: "z1", Hostnames: []string{"example.com", "*.example.com"},
			ChainPEM: "-----BEGIN CERTIFICATE-----", KeyPEM: "-----BEGIN PRIVATE KEY-----",
			NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), Priority: 1,
		}},
		HTTPChallenges: []edgeconfig.HTTPChallenge{{Host: "www.example.com", Token: "tok", KeyAuth: "tok.key"}},
		Lists: []edgeconfig.List{
			{Name: "bad_ips", Kind: edgeconfig.ListKindIP, Items: []string{"192.0.2.0/24", "198.51.100.7"}},
			{Name: "agents", Kind: edgeconfig.ListKindString, Items: []string{"curl"}},
		},
		ManagedRulesets: []edgeconfig.ManagedRuleset{{ID: "owasp", Version: "1", Rules: []edgeconfig.ManagedRule{
			{ID: "m1", Expression: "true", Action: "block", Paranoia: 1},
			{ID: "m2", Expression: "true", Action: "log", Paranoia: 2},
			{ID: "m3", Expression: "true", Action: "block", Paranoia: 1},
			{ID: "m4", Expression: "true", Action: "block", Paranoia: 3, Tags: []string{"sqli"}},
		}}},
		Tunnels: []edgeconfig.Tunnel{{ID: "t1", Name: "office", SecretSHA256: "ab"}},
	}
}

func jsonLen(t *testing.T, v any) int64 {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(b))
}

func TestStatsCounts(t *testing.T) {
	c := sampleConfig()
	got := Stats(c)

	if len(got) != len(Sections()) {
		t.Fatalf("Stats returned %d sections, want %d", len(got), len(Sections()))
	}
	wantItems := map[string]int{
		"zones": 2, "records": 4, "proxied": 2, "hosts": 2, "routes": 3, "pools": 2, "origins": 3,
		"certs": 1, "http_challenges": 1, "rules": 3, "lists": 2, "list_items": 3, "managed_rules": 4,
		"tunnels": 1, "edge_addrs": 3, "total": 0,
	}
	for _, s := range Sections() {
		if got[s].Items != wantItems[s] {
			t.Errorf("%s: Items = %d, want %d", s, got[s].Items, wantItems[s])
		}
		if got[s].Bytes <= 0 {
			t.Errorf("%s: Bytes = %d, want > 0", s, got[s].Bytes)
		}
	}

	// String sections count string bytes.
	var recBytes int64
	for _, z := range c.Zones {
		for _, r := range z.Records {
			recBytes += int64(len(r))
		}
	}
	if got["records"].Bytes != recBytes {
		t.Errorf("records: Bytes = %d, want %d", got["records"].Bytes, recBytes)
	}
	if want := int64(len("www.example.com") + len("*.example.com")); got["proxied"].Bytes != want {
		t.Errorf("proxied: Bytes = %d, want %d", got["proxied"].Bytes, want)
	}
	if want := int64(len("192.0.2.0/24") + len("198.51.100.7") + len("curl")); got["list_items"].Bytes != want {
		t.Errorf("list_items: Bytes = %d, want %d", got["list_items"].Bytes, want)
	}
	// Object sections count their JSON encoding.
	if want := jsonLen(t, &c.Pools[0]) + jsonLen(t, &c.Pools[1]); got["pools"].Bytes != want {
		t.Errorf("pools: Bytes = %d, want %d", got["pools"].Bytes, want)
	}
	if want := jsonLen(t, &c.Zones[0]) + jsonLen(t, &c.Zones[1]); got["zones"].Bytes != want {
		t.Errorf("zones: Bytes = %d, want %d", got["zones"].Bytes, want)
	}
	// total is the size of the wire encoding.
	var buf bytes.Buffer
	if err := edgeconfig.Encode(&buf, c); err != nil {
		t.Fatal(err)
	}
	if want := int64(buf.Len() - 1); got["total"].Bytes != want {
		t.Errorf("total: Bytes = %d, want %d (encoding without newline)", got["total"].Bytes, want)
	}
}

func TestStatsEmptyAndNil(t *testing.T) {
	for name, c := range map[string]*edgeconfig.Config{"nil": nil, "empty": edgeconfig.Empty()} {
		t.Run(name, func(t *testing.T) {
			got := Stats(c)
			for _, s := range Sections() {
				st, ok := got[s]
				if !ok {
					t.Fatalf("section %q missing", s)
				}
				if st.Items != 0 {
					t.Errorf("%s: Items = %d, want 0", s, st.Items)
				}
				if s != "total" && st.Bytes != 0 {
					t.Errorf("%s: Bytes = %d, want 0", s, st.Bytes)
				}
			}
			if c == nil && got["total"].Bytes != 0 {
				t.Errorf("nil total Bytes = %d, want 0", got["total"].Bytes)
			}
			if c != nil && got["total"].Bytes <= 0 {
				t.Errorf("empty config total Bytes = %d, want > 0", got["total"].Bytes)
			}
		})
	}
}

func TestStatsUnencodable(t *testing.T) {
	c := sampleConfig()
	c.Certs[0].NotAfter = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) // outside JSON's year range
	got := Stats(c)
	if got["certs"].Items != 1 || got["certs"].Bytes != -1 {
		t.Errorf("certs = %+v, want 1 item with unknown (-1) bytes", got["certs"])
	}
	if got["total"].Bytes != -1 {
		t.Errorf("total Bytes = %d, want -1", got["total"].Bytes)
	}
	if got["zones"].Bytes <= 0 {
		t.Errorf("zones Bytes = %d, want known", got["zones"].Bytes)
	}
	// Unknown sizes never trigger (or crash) the grow rule.
	if vs := Check(sampleConfig(), c, DefaultLimits()); len(vs) != 0 {
		t.Errorf("Check = %v, want none", vs)
	}
	if vs := Check(c, sampleConfig(), DefaultLimits()); len(vs) != 0 {
		t.Errorf("Check from unencodable = %v, want none", vs)
	}
}

// ---- Check -----------------------------------------------------------------

func withZones(n int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	for i := range n {
		c.Zones = append(c.Zones, edgeconfig.Zone{ID: fmt.Sprintf("z%d", i), Name: fmt.Sprintf("z%d.example", i)})
	}
	return c
}

func withChallenges(n int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	for i := range n {
		c.HTTPChallenges = append(c.HTTPChallenges, edgeconfig.HTTPChallenge{Host: "h.example", Token: fmt.Sprint(i), KeyAuth: "k"})
	}
	return c
}

// withList returns a config with one string list of n items of size bytes each
// (no list at all when n is 0).
func withList(n, size int) *edgeconfig.Config {
	c := edgeconfig.Empty()
	if n == 0 {
		return c
	}
	l := edgeconfig.List{Name: "big", Kind: edgeconfig.ListKindString}
	for i := range n {
		s := fmt.Sprintf("%08d", i)
		l.Items = append(l.Items, s+strings.Repeat("a", size-len(s)))
	}
	c.Lists = []edgeconfig.List{l}
	return c
}

type hit struct{ section, rule string }

// hits names each violation by section, and "section/artifact" for a
// generated artifact's own.
func hits(vs []Violation) []hit {
	out := make([]hit, len(vs))
	for i, v := range vs {
		out[i] = hit{v.Section, v.Rule}
		if v.Artifact != "" {
			out[i].section += "/" + v.Artifact
		}
	}
	return out
}

func TestCheck(t *testing.T) {
	cases := []struct {
		name       string
		prev, next *edgeconfig.Config
		limits     *Limits // nil: run with both DefaultLimits() and Limits{}
		want       []hit
		msgs       []string // exact messages, when given
	}{
		{name: "prev nil", prev: nil, next: withZones(0)},
		{name: "prev nil next nil", prev: nil, next: nil},
		{name: "identical", prev: withZones(120), next: withZones(120)},
		{name: "growth in items is fine", prev: withZones(10), next: withZones(25)},
		{name: "shrink 120 to 3", prev: withZones(120), next: withZones(3),
			want: []hit{{"zones", RuleShrink}}, msgs: []string{"zones: 120 -> 3 (-97%)"}},
		{name: "shrink exactly at limit", prev: withZones(100), next: withZones(80)},
		{name: "shrink just past limit", prev: withZones(100), next: withZones(79),
			want: []hit{{"zones", RuleShrink}}, msgs: []string{"zones: 100 -> 79 (-21%)"}},
		{name: "below MinItems exempt from percentage", prev: withZones(9), next: withZones(1)},
		{name: "at MinItems", prev: withZones(10), next: withZones(1),
			want: []hit{{"zones", RuleShrink}}, msgs: []string{"zones: 10 -> 1 (-90%)"}},
		{name: "emptied below MinItems", prev: withZones(2), next: withZones(0),
			want: []hit{{"zones", RuleEmptied}}, msgs: []string{"zones: 2 -> 0 (emptied)"}},
		{name: "emptied large reports once", prev: withZones(500), next: withZones(0),
			want: []hit{{"zones", RuleEmptied}}, msgs: []string{"zones: 500 -> 0 (emptied)"}},
		{name: "empty stays empty", prev: withZones(0), next: withZones(0)},
		{name: "exempt by default", prev: withChallenges(50), next: withChallenges(0)},
		{name: "no exemptions", prev: withChallenges(50), next: withChallenges(0), limits: &Limits{Exempt: []string{}},
			want: []hit{{"http_challenges", RuleEmptied}}},
		{name: "custom exemption", prev: withZones(120), next: withZones(0), limits: &Limits{Exempt: []string{"zones"}}},
		{name: "shrink rule disabled", prev: withZones(120), next: withZones(3), limits: &Limits{MaxShrinkPercent: -1}},
		{name: "shrink rule disabled keeps emptied", prev: withZones(120), next: withZones(0), limits: &Limits{MaxShrinkPercent: -1},
			want: []hit{{"zones", RuleEmptied}}},
		{name: "MinItems negative means 0", prev: withZones(5), next: withZones(3), limits: &Limits{MinItems: -1},
			want: []hit{{"zones", RuleShrink}}, msgs: []string{"zones: 5 -> 3 (-40%)"}},
		{name: "custom shrink percent", prev: withZones(100), next: withZones(60), limits: &Limits{MaxShrinkPercent: 50}},
		{name: "growth below MinGrowBytes", prev: withList(100, 1000), next: withList(900, 1000),
			limits: &Limits{MinArtifactItems: -1, MinArtifactBytes: 1 << 30}},
		{name: "growth below both artifact floors", prev: withList(10, 100), next: withList(40, 100)},
		{name: "growth within factor", prev: withList(800, 1000), next: withList(1500, 1000)},
		{name: "growth past factor", prev: withList(500, 1000), next: withList(2000, 1000),
			want: []hit{{"lists", RuleGrow}, {"list_items", RuleGrow}, {"total", RuleGrow}, {"list_items/big", RuleGrow}}},
		{name: "new large section", prev: withList(0, 0), next: withList(2000, 1000),
			want: []hit{{"lists", RuleGrow}, {"list_items", RuleGrow}, {"total", RuleGrow}}},
		{name: "grow rule disabled", prev: withList(500, 1000), next: withList(2000, 1000), limits: &Limits{MaxGrowFactor: -1}},
		{name: "lower MinGrowBytes", prev: withList(10, 1000), next: withList(90, 1000), limits: &Limits{MinGrowBytes: 1},
			want: []hit{{"lists", RuleGrow}, {"list_items", RuleGrow}, {"total", RuleGrow}, {"list_items/big", RuleGrow}}},
		{name: "shrink of a large list", prev: withList(2000, 1000), next: withList(100, 1000),
			want: []hit{{"list_items", RuleShrink}, {"list_items/big", RuleShrink}},
			msgs: []string{"list_items: 2000 -> 100 (-95%)", "list big: 2000 -> 100 (-95%)"}},
		{name: "next nil empties everything not exempt", prev: sampleConfig(), next: nil,
			want: []hit{
				{"zones", RuleEmptied}, {"records", RuleEmptied}, {"proxied", RuleEmptied}, {"hosts", RuleEmptied},
				{"routes", RuleEmptied}, {"pools", RuleEmptied}, {"origins", RuleEmptied}, {"certs", RuleEmptied},
				{"rules", RuleEmptied}, {"lists", RuleEmptied}, {"list_items", RuleEmptied},
				{"managed_rules", RuleEmptied}, {"tunnels", RuleEmptied}, {"edge_addrs", RuleEmptied},
			}},
		{name: "one tunnel removed", prev: sampleConfig(), next: func() *edgeconfig.Config {
			c := sampleConfig()
			c.Tunnels = nil
			return c
		}(), want: []hit{{"tunnels", RuleEmptied}}, msgs: []string{"tunnels: 1 -> 0 (emptied)"}},
		{name: "sections reported in order", prev: sampleConfig(), next: func() *edgeconfig.Config {
			c := sampleConfig()
			c.Platform.EdgeAddrs = nil
			c.Pools[0].Origins, c.Pools[1].Origins = nil, nil
			return c
		}(), want: []hit{{"origins", RuleEmptied}, {"edge_addrs", RuleEmptied}}},
	}
	for _, tc := range cases {
		limits := []Limits{DefaultLimits(), {}}
		if tc.limits != nil {
			limits = []Limits{*tc.limits}
		}
		for i, l := range limits {
			t.Run(fmt.Sprintf("%s/%d", tc.name, i), func(t *testing.T) {
				vs := Check(tc.prev, tc.next, l)
				if got := hits(vs); !slices.Equal(got, tc.want) {
					t.Fatalf("violations = %v, want %v\n%v", got, tc.want, vs)
				}
				for j, m := range tc.msgs {
					if vs[j].Message != m {
						t.Errorf("message[%d] = %q, want %q", j, vs[j].Message, m)
					}
				}
			})
		}
	}
}

func TestCheckGrowMessages(t *testing.T) {
	vs := Check(withList(500, 1000), withList(2000, 1000), DefaultLimits())
	if len(vs) == 0 {
		t.Fatal("no violations")
	}
	v := vs[1] // list_items
	if v.Section != "list_items" || !strings.HasPrefix(v.Message, "list_items: 488.3 KiB -> 1.9 MiB (x4.00)") {
		t.Errorf("message = %q", v.Message)
	}
	vs = Check(withList(0, 0), withList(2000, 1000), DefaultLimits())
	if len(vs) == 0 || vs[0].Message != "lists: 0 B -> 1.9 MiB (new)" {
		t.Errorf("new-section violations = %v", vs)
	}
}

func TestLimitsDefaults(t *testing.T) {
	d := DefaultLimits()
	if got := (Limits{}).withDefaults(); !limitsEqual(got, d) {
		t.Errorf("Limits{}.withDefaults() = %+v, want %+v", got, d)
	}
	if got := (Limits{}).Effective(); !limitsEqual(got, d) {
		t.Errorf("Limits{}.Effective() = %+v, want %+v", got, d)
	}
	got := Limits{MaxShrinkPercent: -5, MinItems: -1, MaxGrowFactor: 0.5, MinGrowBytes: -1, MinArtifactItems: -1,
		MinArtifactBytes: -1, BudgetWindow: -1, Exempt: []string{}}.withDefaults()
	want := Limits{MaxShrinkPercent: -5, MinItems: 0, MaxGrowFactor: 1, MinGrowBytes: 0, MinArtifactItems: -1,
		MinArtifactBytes: 0, BudgetWindow: -1, Exempt: []string{}}
	if !limitsEqual(got, want) || got.Exempt == nil {
		t.Errorf("withDefaults = %+v, want %+v", got, want)
	}
	// DefaultLimits returns a fresh Exempt slice each time.
	a := DefaultLimits()
	a.Exempt[0] = "zones"
	if DefaultLimits().Exempt[0] != "http_challenges" {
		t.Error("DefaultLimits shares its Exempt slice")
	}
}

func limitsEqual(a, b Limits) bool {
	return a.MaxShrinkPercent == b.MaxShrinkPercent && a.MinItems == b.MinItems &&
		a.MaxGrowFactor == b.MaxGrowFactor && a.MinGrowBytes == b.MinGrowBytes && a.MinArtifactItems == b.MinArtifactItems &&
		a.MinArtifactBytes == b.MinArtifactBytes && a.BudgetWindow == b.BudgetWindow && slices.Equal(a.Exempt, b.Exempt)
}

func TestFormatBytes(t *testing.T) {
	for _, tc := range []struct {
		n    int64
		want string
	}{
		{0, "0 B"}, {1023, "1023 B"}, {1024, "1.0 KiB"}, {1536, "1.5 KiB"},
		{1 << 20, "1.0 MiB"}, {5 << 29, "2.5 GiB"},
	} {
		if got := formatBytes(tc.n); got != tc.want {
			t.Errorf("formatBytes(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

func TestSectionsIsACopy(t *testing.T) {
	s := Sections()
	s[0] = "mutated"
	if Sections()[0] != "zones" {
		t.Error("Sections exposes its backing array")
	}
	if Sections()[len(s)-1] != "total" {
		t.Error("total must be the last section")
	}
}

// Review finding guard-budget-churn-synth-records: records counts the apex
// SOA and NS lines the compiler synthesises for every zone, and the ACME
// dns-01 challenges, as Synthesized; the shrink rule does not count them.
func TestStatsSynthesizedRecords(t *testing.T) {
	if got := Stats(sampleConfig())["records"]; got.Items != 4 || got.Synthesized != 3 {
		t.Fatalf("records %+v, want 4 items of which 3 synthesised (two apex NS, one SOA)", got)
	}
	for line, want := range map[string]bool{
		"example.com. 3600 IN SOA ns1.test. hm.test. 1 7200 3600 1209600 300": true,
		"EXAMPLE.com. 86400 IN NS ns1.platform.test.":                         true,
		"_acme-challenge.www.example.com. 60 IN TXT \"tok\"":                  true,
		"_acme-challenge.example.com. 60 IN TXT \"tok\"":                      true,
		"sub.example.com. 300 IN NS ns.elsewhere.test.":                       false, // a delegation
		"www.example.com. 300 IN TXT \"hello\"":                               false,
		"example.com. 300 IN A 192.0.2.1":                                     false,
		"_acme-challenge.www.example.com. 300 IN CNAME x.example.net.":        false,
		"garbage": false,
	} {
		if got := synthesizedRecord("example.com", line); got != want {
			t.Errorf("synthesizedRecord(%q) = %t, want %t", line, got, want)
		}
	}
}

// Deleting empty zones, or finishing dns-01 challenges, is not a records
// shrink; deleting records is.
func TestShrinkIgnoresSynthesizedRecords(t *testing.T) {
	zone := func(name string, user, challenges int) edgeconfig.Zone {
		z := edgeconfig.Zone{ID: name, Name: name, Records: []string{
			name + ". 3600 IN SOA ns1.platform.test. hostmaster.platform.test. 1 7200 3600 1209600 300",
			name + ". 86400 IN NS ns1.platform.test.",
			name + ". 86400 IN NS ns2.platform.test.",
		}}
		for i := range user {
			z.Records = append(z.Records, fmt.Sprintf("h%d.%s. 300 IN A 192.0.2.%d", i, name, i+1))
		}
		for i := range challenges {
			z.Records = append(z.Records, fmt.Sprintf("_acme-challenge.h%d.%s. 60 IN TXT \"tok%d\"", i, name, i))
		}
		return z
	}
	cfg := func(zs ...edgeconfig.Zone) *edgeconfig.Config {
		c := edgeconfig.Empty()
		c.Epoch, c.Rev, c.Zones = "ep", 1, zs
		return c
	}
	site := zone("site.test", 20, 0)
	for _, tc := range []struct {
		name       string
		prev, next *edgeconfig.Config
		want       []hit
		msg        string
	}{
		{"three empty zones deleted (32 -> 23 lines)", cfg(site, zone("a.test", 0, 0), zone("b.test", 0, 0), zone("c.test", 0, 0)), cfg(site), nil, ""},
		{"eight challenges finished (31 -> 23 lines)", cfg(zone("site.test", 20, 8)), cfg(site), nil, ""},
		{"ten records deleted", cfg(site), cfg(zone("site.test", 10, 0)), []hit{{"records", RuleShrink}}, "records: 20 -> 10 (-50%)"},
	} {
		vs := Check(tc.prev, tc.next, Limits{})
		if got := hits(vs); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, vs, tc.want)
			continue
		}
		if tc.msg != "" && vs[0].Message != tc.msg {
			t.Errorf("%s: message %q, want %q", tc.name, vs[0].Message, tc.msg)
		}
	}
}
