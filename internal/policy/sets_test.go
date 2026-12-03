package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestIPSet(t *testing.T) {
	s, err := NewIPSet([]string{
		"10.0.0.0/8",
		"192.168.1.0/24",
		"192.168.2.0/24", // adjacent to the previous: merged
		"172.16.5.5",
		"10.20.0.0/16", // inside 10/8: merged
		"2001:db8::/32",
		"::1",
		"255.255.255.255",
		"::ffff:100.64.0.0/106", // IPv4-mapped prefix: 100.64.0.0/10
		"203.0.113.77/24",       // host bits masked
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		ip   string
		want bool
	}{
		{"9.255.255.255", false},
		{"10.0.0.0", true},
		{"10.255.255.255", true},
		{"11.0.0.0", false},
		{"192.168.0.255", false},
		{"192.168.1.0", true},
		{"192.168.2.255", true},
		{"192.168.3.0", false},
		{"172.16.5.4", false},
		{"172.16.5.5", true},
		{"172.16.5.6", false},
		{"255.255.255.255", true},
		{"255.255.255.254", false},
		{"0.0.0.0", false},
		{"100.64.0.0", true},
		{"100.127.255.255", true},
		{"100.128.0.0", false},
		{"203.0.113.0", true},
		{"203.0.114.0", false},
		{"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"2001:db8::", true},
		{"2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"2001:db9::", false},
		{"::1", true},
		{"::2", false},
		{"::", false},
		{"::ffff:10.1.1.1", true}, // mapped address matches the IPv4 range
		{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
	}
	for _, tc := range tests {
		if got := s.ContainsIP(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("ContainsIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	if s.ContainsIP(netip.Addr{}) {
		t.Error("invalid address matched")
	}
	if s.ContainsString("10.0.0.1") {
		t.Error("IP set matched a string")
	}
	if n := s.(*ipSet).ranges(); n != 8 {
		t.Errorf("ranges = %d, want 8 (merged)", n)
	}
}

func TestIPSetFamiliesAndZones(t *testing.T) {
	all4, _ := NewIPSet([]string{"0.0.0.0/0"})
	all6, _ := NewIPSet([]string{"::/0"})
	ll, _ := NewIPSet([]string{"fe80::/10"})
	for _, tc := range []struct {
		s    Set
		ip   string
		want bool
	}{
		{all4, "1.2.3.4", true},
		{all4, "255.255.255.255", true},
		{all4, "::1", false},
		{all4, "::ffff:1.2.3.4", true},
		{all6, "::", true},
		{all6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{all6, "1.2.3.4", false},
		{ll, "fe80::1%eth0", true},
		{ll, "fec0::1", false},
	} {
		if got := tc.s.ContainsIP(netip.MustParseAddr(tc.ip)); got != tc.want {
			t.Errorf("ContainsIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
	empty, err := NewIPSet(nil)
	if err != nil || empty.ContainsIP(netip.MustParseAddr("1.2.3.4")) {
		t.Errorf("empty set: %v", err)
	}
}

func TestIPSetErrors(t *testing.T) {
	for _, item := range []string{"", "abc", "10.0.0.0/33", "1.2.3", "fe80::1%eth0", " 1.2.3.4", "2001:db8::/129", "1.2.3.4/"} {
		if _, err := NewIPSet([]string{"1.1.1.1", item}); err == nil || !strings.Contains(err.Error(), "item 1") {
			t.Errorf("NewIPSet(%q) = %v", item, err)
		}
	}
	big := make([]string, MaxListItems+1)
	for i := range big {
		big[i] = fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
	}
	if _, err := NewIPSet(big); err == nil {
		t.Error("NewIPSet over the limit")
	}
	s, err := NewIPSet(big[:MaxListItems])
	if err != nil {
		t.Fatal(err)
	}
	if !s.ContainsIP(netip.MustParseAddr("10.1.134.159")) || s.ContainsIP(netip.MustParseAddr("10.1.134.160")) {
		t.Error("lookup in a 100k set")
	}
}

func TestStringSet(t *testing.T) {
	s, err := NewStringSet([]string{"a", "B", "", "a"})
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"a": true, "A": false, "B": true, "": true, "c": false} {
		if s.ContainsString(v) != want {
			t.Errorf("ContainsString(%q) != %v", v, want)
		}
	}
	if s.ContainsIP(netip.MustParseAddr("1.2.3.4")) {
		t.Error("string set matched an IP")
	}
	if _, err := NewStringSet(make([]string, MaxListItems+1)); err == nil {
		t.Error("NewStringSet over the limit")
	}
}

func TestNewSet(t *testing.T) {
	if s, err := NewSet(ListIP, []string{"10.0.0.0/8"}); err != nil || !s.ContainsIP(netip.MustParseAddr("10.0.0.1")) {
		t.Errorf("NewSet(ip): %v", err)
	}
	if s, err := NewSet(ListString, []string{"x"}); err != nil || !s.ContainsString("x") {
		t.Errorf("NewSet(string): %v", err)
	}
	if _, err := NewSet("blob", nil); err == nil {
		t.Error("NewSet of unknown kind")
	}
	if _, err := NewSet(ListIP, []string{"nope"}); err == nil {
		t.Error("NewSet(ip) with bad item")
	}
}

func TestSetLiteralBoundaries(t *testing.T) {
	expr := `ip.src in {10.0.0.0/8 2001:db8::/32 192.0.2.1 ::ffff:198.51.100.0/120}`
	p := mustCompile(t, expr)
	for ip, want := range map[string]bool{
		"9.255.255.255": false, "10.0.0.0": true, "10.255.255.255": true, "11.0.0.0": false,
		"192.0.2.1": true, "192.0.2.2": false, "2001:db8::": true, "2001:db9::": false,
		"198.51.100.0": true, "198.51.100.255": true, "198.51.101.0": false, "::ffff:10.9.9.9": true,
	} {
		env := StaticEnv{"ip.src": IPValue(netip.MustParseAddr(ip))}
		if ok, err := p.Eval(env, nil, nil); ok != want || err != nil {
			t.Errorf("%s with ip.src=%s: %v, %v", expr, ip, ok, err)
		}
	}
}
