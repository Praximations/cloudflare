package originaddr

import (
	"net/netip"
	"strings"
	"testing"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		addr   string
		class  Class
		reason string // substring; "" for Public
	}{
		// Forbidden whatever the options.
		{"0.0.0.0", Forbidden, "unspecified"},
		{"0.1.2.3", Forbidden, "unspecified"},
		{"::", Forbidden, "unspecified"},
		{"169.254.169.254", Forbidden, "link-local"},
		{"169.254.0.1", Forbidden, "link-local"},
		{"fe80::1", Forbidden, "link-local"},
		{"fe80::1%eth0", Forbidden, "link-local"},
		{"::ffff:169.254.169.254", Forbidden, "link-local"},
		{"64:ff9b::a9fe:a9fe", Forbidden, "link-local"}, // NAT64 of 169.254.169.254
		{"fd00:ec2::254", Forbidden, "metadata"},
		{"fd00:ec2::253", Forbidden, "metadata"},
		{"168.63.129.16", Forbidden, "metadata"},
		{"100.100.100.200", Forbidden, "metadata"}, // inside CGNAT, still forbidden
		{"192.0.0.192", Forbidden, "metadata"},
		{"fd20:ce::254", Forbidden, "metadata"},
		{"fd00:c1::a9fe:a9fe", Forbidden, "metadata"},
		{"224.0.0.1", Forbidden, "multicast"},
		{"239.255.255.250", Forbidden, "multicast"},
		{"ff02::1", Forbidden, "multicast"},
		{"255.255.255.255", Forbidden, "broadcast"},
		{"::1.2.3.4", Forbidden, "IPv4-compatible"},
		{"64:ff9b:1::1", Forbidden, "local-use NAT64"},
		// Loopback: refused unless allowed.
		{"127.0.0.1", Loopback, "loopback"},
		{"127.255.0.9", Loopback, "loopback"},
		{"::1", Loopback, "loopback"},
		{"::ffff:127.0.0.1", Loopback, "loopback"},
		// Private: refused unless allowed.
		{"10.0.0.1", Private, "private address"},
		{"172.16.5.4", Private, "private address"},
		{"192.168.1.1", Private, "private address"},
		{"100.64.0.1", Private, "private address"},
		{"fd12:3456::1", Private, "private address"},
		{"192.0.0.8", Private, "non-global"},
		{"198.18.0.1", Private, "non-global"},
		{"240.0.0.1", Private, "non-global"},
		{"fec0::1", Private, "non-global"},
		// Public.
		{"192.0.2.10", Public, ""}, // documentation range: globally routable as far as the edge knows
		{"8.8.8.8", Public, ""},
		{"2001:db8::1", Public, ""},
		{"64:ff9b::808:808", Public, ""}, // NAT64 of 8.8.8.8
	}
	for _, tc := range cases {
		a := netip.MustParseAddr(tc.addr)
		class, reason := Classify(a)
		if class != tc.class || !strings.Contains(reason, tc.reason) || (tc.class == Public) != (reason == "") {
			t.Errorf("Classify(%s) = %s %q, want %s with %q", tc.addr, class, reason, tc.class, tc.reason)
		}
	}
	if c, r := Classify(netip.Addr{}); c != Forbidden || r != "invalid address" {
		t.Errorf("Classify(invalid) = %s %q", c, r)
	}
}

func TestJudged(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.1.2.3":    "10.1.2.3",
		"64:ff9b::a01:203":   "10.1.2.3",
		"fe80::1%eth0":       "fe80::1",
		"2001:db8::1":        "2001:db8::1",
		"192.0.2.1":          "192.0.2.1",
		"64:ff9b:1::a01:203": "64:ff9b:1::a01:203", // local-use NAT64 is not unwrapped
	} {
		if got := Judged(netip.MustParseAddr(in)); got != netip.MustParseAddr(want) {
			t.Errorf("Judged(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestNormalizePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"10.1.2.3/8":             "10.0.0.0/8",
		"::ffff:169.254.0.0/112": "169.254.0.0/16",
		"2001:db8::1/32":         "2001:db8::/32",
	} {
		got, ok := NormalizePrefix(netip.MustParsePrefix(in))
		if !ok || got != netip.MustParsePrefix(want) {
			t.Errorf("NormalizePrefix(%s) = %s %v, want %s", in, got, ok, want)
		}
	}
	if _, ok := NormalizePrefix(netip.MustParsePrefix("::ffff:0:0/80")); ok {
		t.Error("an IPv4-mapped prefix shorter than /96 was accepted")
	}
	if _, ok := NormalizePrefix(netip.Prefix{}); ok {
		t.Error("an invalid prefix was accepted")
	}
}

func TestClassString(t *testing.T) {
	for c, want := range map[Class]string{Public: "public", Private: "private", Loopback: "loopback", Forbidden: "forbidden", Class(9): "unknown"} {
		if c.String() != want {
			t.Errorf("%d.String() = %q, want %q", c, c.String(), want)
		}
	}
}
