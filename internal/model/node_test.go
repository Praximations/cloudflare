package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const testSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func validNode() *Node {
	return &Node{
		Meta:   Meta{ID: "nd_aaaaaaaaaaaaaaaaaaaa"},
		Name:   "edge-1",
		Region: "eu-west", Provider: "hetzner", Cell: "c1",
		Labels:      map[string]string{"rack": "r1", "topology.kubernetes.io/zone": "a"},
		Addrs:       []string{"192.0.2.1", "2001:db8::1"},
		State:       NodeActive,
		Weight:      1,
		TokenSHA256: testSHA,
	}
}

func TestNodeValidate(t *testing.T) {
	manyLabels := map[string]string{}
	for i := range MaxNodeLabels + 1 {
		manyLabels[strings.Repeat("k", 1)+string(rune('a'+i%26))+strings.Repeat("x", i/26)] = "v"
	}
	manyAddrs := make([]string, MaxNodeAddrs+1)
	for i := range manyAddrs {
		manyAddrs[i] = "192.0.2." + string(rune('1'+i%9)) + strings.Repeat("0", i/9)
	}
	tests := []struct {
		name string
		mod  func(n *Node)
		want []string
	}{
		{"valid", func(*Node) {}, nil},
		{"no addrs", func(n *Node) { n.Addrs = nil }, nil},
		{"draining", func(n *Node) { n.State = NodeDraining }, nil},
		{"canary", func(n *Node) { n.Cohort = CohortCanary }, nil},
		{"no token", func(n *Node) { n.TokenSHA256 = "" }, nil},
		{"missing name", func(n *Node) { n.Name = "" }, []string{"name"}},
		{"upper name", func(n *Node) { n.Name = "Edge" }, []string{"name"}},
		{"dotted name", func(n *Node) { n.Name = "edge.one" }, []string{"name"}},
		{"long name", func(n *Node) { n.Name = strings.Repeat("a", 64) }, []string{"name"}},
		{"bad region", func(n *Node) { n.Region = "eu west" }, []string{"region"}},
		{"bad provider", func(n *Node) { n.Provider = "-aws" }, []string{"provider"}},
		{"bad cell", func(n *Node) { n.Cell = "c_1" }, []string{"cell"}},
		{"bad cohort", func(n *Node) { n.Cohort = "beta" }, []string{"cohort"}},
		{"too many labels", func(n *Node) { n.Labels = manyLabels }, []string{"labels"}},
		{"bad label key", func(n *Node) { n.Labels = map[string]string{"-x": "v"} }, []string{"labels"}},
		{"long label key", func(n *Node) { n.Labels = map[string]string{strings.Repeat("k", 64): "v"} }, []string{"labels"}},
		{"long label value", func(n *Node) { n.Labels = map[string]string{"k": strings.Repeat("v", 256)} }, []string{"labels.k"}},
		{"control char label", func(n *Node) { n.Labels = map[string]string{"k": "a\nb"} }, []string{"labels.k"}},
		{"bad addr", func(n *Node) { n.Addrs = []string{"example.com"} }, []string{"addrs[0]"}},
		{"zoned addr", func(n *Node) { n.Addrs = []string{"fe80::1%eth0"} }, []string{"addrs[0]"}},
		{"mapped addr", func(n *Node) { n.Addrs = []string{"::ffff:192.0.2.1"} }, []string{"addrs[0]"}},
		{"unspecified addr", func(n *Node) { n.Addrs = []string{"0.0.0.0"} }, []string{"addrs[0]"}},
		{"multicast addr", func(n *Node) { n.Addrs = []string{"ff02::1"} }, []string{"addrs[0]"}},
		{"loopback v4 addr", func(n *Node) { n.Addrs = []string{"127.0.0.1"} }, []string{"addrs[0]"}},
		{"loopback v4 range addr", func(n *Node) { n.Addrs = []string{"127.8.9.10"} }, []string{"addrs[0]"}},
		{"loopback v6 addr", func(n *Node) { n.Addrs = []string{"::1"} }, []string{"addrs[0]"}},
		{"link-local v4 addr", func(n *Node) { n.Addrs = []string{"169.254.169.254"} }, []string{"addrs[0]"}},
		{"link-local v6 addr", func(n *Node) { n.Addrs = []string{"fe80::1"} }, []string{"addrs[0]"}},
		{"interface-local multicast addr", func(n *Node) { n.Addrs = []string{"ff01::1"} }, []string{"addrs[0]"}},
		{"broadcast addr", func(n *Node) { n.Addrs = []string{"255.255.255.255"} }, []string{"addrs[0]"}},
		{"private addr allowed", func(n *Node) { n.Addrs = []string{"10.0.0.1", "fd00::1"} }, nil},
		{"duplicate addr", func(n *Node) { n.Addrs = []string{"192.0.2.1", "192.0.2.1"} }, []string{"addrs[1]"}},
		{"too many addrs", func(n *Node) { n.Addrs = manyAddrs }, []string{"addrs"}},
		{"bad state", func(n *Node) { n.State = "gone" }, []string{"state"}},
		{"zero weight", func(n *Node) { n.Weight = 0 }, []string{"weight"}},
		{"big weight", func(n *Node) { n.Weight = MaxNodeWeight + 1 }, []string{"weight"}},
		{"bad token digest", func(n *Node) { n.TokenSHA256 = "xyz" }, []string{"token_sha256"}},
		{"upper token digest", func(n *Node) { n.TokenSHA256 = strings.ToUpper(testSHA) }, []string{"token_sha256"}},
		{"long agent version", func(n *Node) { n.AgentVersion = strings.Repeat("1", MaxNodeAgentVersion+1) }, []string{"agent_version"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := validNode()
			tt.mod(n)
			checkFields(t, n.Validate(), tt.want...)
		})
	}
}

func TestNodeNormalize(t *testing.T) {
	n := &Node{
		Name: "  Edge-1 ", Region: " EU-West ", Provider: "AWS", Cell: " C1", Cohort: " Canary ",
		Addrs:  []string{" 2001:DB8::1 ", "::ffff:192.0.2.9", "192.0.2.1", "192.0.2.1", "bogus"},
		Labels: map[string]string{},
	}
	n.Normalize()
	if n.Name != "edge-1" || n.Region != "eu-west" || n.Provider != "aws" || n.Cell != "c1" || n.Cohort != "canary" {
		t.Errorf("names not canonical: %+v", n)
	}
	if n.State != NodeActive || n.Weight != 1 || n.Labels != nil {
		t.Errorf("defaults not applied: state=%q weight=%d labels=%v", n.State, n.Weight, n.Labels)
	}
	want := []string{"192.0.2.1", "192.0.2.9", "2001:db8::1", "bogus"}
	if strings.Join(n.Addrs, ",") != strings.Join(want, ",") {
		t.Errorf("addrs = %v, want %v", n.Addrs, want)
	}
	checkFields(t, n.Validate(), "addrs[3]")
}

func TestNodeRedacted(t *testing.T) {
	n := validNode()
	r := n.Redacted()
	if r.TokenSHA256 != "" || n.TokenSHA256 == "" {
		t.Fatal("Redacted must clear the copy's digest only")
	}
	r.Labels["rack"] = "changed"
	r.Addrs[0] = "changed"
	if n.Labels["rack"] != "r1" || n.Addrs[0] != "192.0.2.1" {
		t.Fatal("Redacted shares memory with the original")
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "token_sha256") {
		t.Fatalf("redacted JSON carries the digest: %s", b)
	}
}

func validJoinToken() *JoinToken {
	return &JoinToken{
		Meta:         Meta{ID: "jt_aaaaaaaaaaaaaaaaaaaa"},
		Description:  "rack 7",
		SecretSHA256: testSHA,
		ExpiresAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		MaxUses:      3,
		Defaults:     NodeDefaults{Region: "eu-west", Cohort: CohortCanary, Labels: map[string]string{"a": "b"}},
	}
}

func TestJoinTokenValidate(t *testing.T) {
	tests := []struct {
		name string
		mod  func(j *JoinToken)
		want []string
	}{
		{"valid", func(*JoinToken) {}, nil},
		{"used up is still valid data", func(j *JoinToken) { j.Uses = 3 }, nil},
		{"no secret", func(j *JoinToken) { j.SecretSHA256 = "" }, []string{"secret_sha256"}},
		{"no expiry", func(j *JoinToken) { j.ExpiresAt = time.Time{} }, []string{"expires_at"}},
		{"zero uses", func(j *JoinToken) { j.MaxUses = 0 }, []string{"max_uses"}},
		{"too many uses", func(j *JoinToken) { j.MaxUses = MaxJoinTokenUses + 1 }, []string{"max_uses"}},
		{"overused", func(j *JoinToken) { j.Uses = 4 }, []string{"uses"}},
		{"negative uses", func(j *JoinToken) { j.Uses = -1 }, []string{"uses"}},
		{"long description", func(j *JoinToken) { j.Description = strings.Repeat("d", 1025) }, []string{"description"}},
		{"bad default region", func(j *JoinToken) { j.Defaults.Region = "EU WEST" }, []string{"defaults.region"}},
		{"bad default cohort", func(j *JoinToken) { j.Defaults.Cohort = "x" }, []string{"defaults.cohort"}},
		{"bad default label", func(j *JoinToken) { j.Defaults.Labels = map[string]string{"": "x"} }, []string{"defaults.labels"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			j := validJoinToken()
			tt.mod(j)
			checkFields(t, j.Validate(), tt.want...)
		})
	}
}

func TestJoinTokenUsableAndRedacted(t *testing.T) {
	j := validJoinToken()
	before := j.ExpiresAt.Add(-time.Second)
	if !j.Usable(before) || j.Usable(j.ExpiresAt) {
		t.Fatal("Usable must hold strictly before ExpiresAt")
	}
	j.Uses = j.MaxUses
	if j.Usable(before) {
		t.Fatal("a used-up token must not be usable")
	}
	r := j.Redacted()
	r.Defaults.Labels["a"] = "changed"
	if r.SecretSHA256 != "" || j.SecretSHA256 == "" || j.Defaults.Labels["a"] != "b" {
		t.Fatal("Redacted must clear the copy's digest and not share labels")
	}
}

func TestNewFleetIDs(t *testing.T) {
	for _, p := range []string{PrefixNode, PrefixJoinToken} {
		if id := NewID(p); !strings.HasPrefix(id, p+"_") || len(id) != len(p)+21 {
			t.Errorf("NewID(%q) = %q", p, id)
		}
	}
}
