package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mustGuard(t *testing.T, p Policy) *Guard {
	t.Helper()
	g, err := NewGuard(p)
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	return g
}

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func TestCheck(t *testing.T) {
	def := Policy{}
	private := Policy{AllowPrivate: true}
	loopback := Policy{AllowLoopback: true}
	tests := []struct {
		name   string
		policy Policy
		addr   string
		reason string // "" = allowed
	}{
		// The production default.
		{"public v4", def, "203.0.113.10", ""},
		{"public v6", def, "2001:db8::10", ""},
		{"loopback", def, "127.0.0.1", "loopback"},
		{"loopback range", def, "127.8.9.10", "loopback"},
		{"loopback v6", def, "::1", "loopback"},
		{"mapped loopback", def, "::ffff:127.0.0.1", "loopback"},
		{"nat64 loopback", def, "64:ff9b::7f00:1", "loopback"},
		{"unspecified", def, "0.0.0.0", "unspecified"},
		{"this network", def, "0.1.2.3", "unspecified"},
		{"unspecified v6", def, "::", "unspecified"},
		{"metadata", def, "169.254.169.254", "link-local"},
		{"mapped metadata", def, "::ffff:169.254.169.254", "link-local"},
		{"link-local v6", def, "fe80::1", "link-local"},
		{"link-local v6 with zone", def, "fe80::1%eth0", "link-local"},
		{"multicast", def, "224.0.0.251", "multicast"},
		{"multicast v6", def, "ff02::1", "multicast"},
		{"broadcast", def, "255.255.255.255", "broadcast"},
		{"rfc1918 10", def, "10.1.2.3", "private"},
		{"rfc1918 172", def, "172.16.0.1", "private"},
		{"rfc1918 192", def, "192.168.1.1", "private"},
		{"mapped private", def, "::ffff:10.0.0.1", "private"},
		{"nat64 private", def, "64:ff9b::a00:1", "private"},
		{"ula", def, "fd00::1", "private"},
		{"cgnat", def, "100.64.0.1", "private"},
		{"not quite private", def, "172.32.0.1", ""},
		{"nat64 public", def, "64:ff9b::cb00:710a", ""},

		// Cloud metadata and host-agent addresses outside link-local
		// ranges are refused like link-local ones.
		{"azure wireserver", def, "168.63.129.16", "metadata"},
		{"mapped azure wireserver", def, "::ffff:168.63.129.16", "metadata"},
		{"nat64 azure wireserver", def, "64:ff9b::a83f:8110", "metadata"},
		{"alibaba metadata", def, "100.100.100.200", "metadata"},
		{"oracle legacy metadata", def, "192.0.0.192", "metadata"},
		{"aws ipv6 metadata", def, "fd00:ec2::254", "metadata"},
		{"aws ipv6 dns", def, "fd00:ec2::253", "metadata"},
		{"gcp ipv6 metadata", def, "fd20:ce::254", "metadata"},
		{"oracle ipv6 metadata", def, "fd00:c1::a9fe:a9fe", "metadata"},
		{"azure neighbour", def, "168.63.129.17", ""},

		// Other special-purpose ranges.
		{"ipv4-compatible", def, "::1.2.3.4", "IPv4-compatible"},
		{"local-use nat64", def, "64:ff9b:1::a00:1", "NAT64"},
		{"site-local", def, "fec0::1", "private"},
		{"class e", def, "240.0.0.1", "private"},
		{"benchmarking", def, "198.18.0.1", "private"},
		{"ietf protocol assignments", def, "192.0.0.8", "private"},
		{"broadcast is not class e", def, "255.255.255.255", "broadcast"},

		// AllowPrivate opens private ranges only.
		{"private allowed", private, "10.1.2.3", ""},
		{"ula allowed", private, "fd00::1", ""},
		{"cgnat allowed", private, "100.100.0.1", ""},
		{"loopback still refused", private, "127.0.0.1", "loopback"},
		{"metadata still refused", private, "169.254.169.254", "link-local"},
		{"azure wireserver still refused", private, "168.63.129.16", "metadata"},
		{"alibaba metadata still refused", private, "100.100.100.200", "metadata"},
		{"oracle legacy metadata still refused", private, "192.0.0.192", "metadata"},
		{"aws ipv6 metadata still refused", private, "fd00:ec2::254", "metadata"},
		{"gcp ipv6 metadata still refused", private, "fd20:ce::254", "metadata"},
		{"oracle ipv6 metadata still refused", private, "fd00:c1::a9fe:a9fe", "metadata"},
		{"ipv4-compatible still refused", private, "::10.0.0.1", "IPv4-compatible"},
		{"local-use nat64 still refused", private, "64:ff9b:1::a00:1", "NAT64"},
		{"site-local allowed", private, "fec0::1", ""},
		{"class e allowed", private, "240.0.0.1", ""},
		{"benchmarking allowed", private, "198.18.0.1", ""},
		{"ula next to aws allowed", private, "fd00:ec3::254", ""},

		// AllowLoopback opens loopback only.
		{"loopback allowed", loopback, "127.0.0.1", ""},
		{"loopback v6 allowed", loopback, "::1", ""},
		{"private still refused", loopback, "10.0.0.1", "private"},

		// AllowCIDRs open what they cover, even the always-refused classes.
		{"allow cidr metadata", Policy{AllowCIDRs: prefixes("169.254.169.254/32")}, "169.254.169.254", ""},
		{"allow cidr wireserver", Policy{AllowCIDRs: prefixes("168.63.129.16/32")}, "168.63.129.16", ""},
		{"allow cidr aws ipv6 metadata", Policy{AllowCIDRs: prefixes("fd00:ec2::254/128")}, "fd00:ec2::254", ""},
		{"allow cidr next to it", Policy{AllowCIDRs: prefixes("169.254.169.254/32")}, "169.254.169.253", "link-local"},
		{"allow cidr private", Policy{AllowCIDRs: prefixes("10.20.0.0/16")}, "10.20.1.1", ""},
		{"allow cidr private outside", Policy{AllowCIDRs: prefixes("10.20.0.0/16")}, "10.21.1.1", "private"},
		{"allow mapped cidr", Policy{AllowCIDRs: prefixes("::ffff:10.20.0.0/112")}, "10.20.1.1", ""},

		// DenyCIDRs win over everything.
		{"deny public", Policy{DenyCIDRs: prefixes("203.0.113.0/24")}, "203.0.113.10", "denied"},
		{"deny beats allow cidr", Policy{AllowCIDRs: prefixes("203.0.113.0/24"), DenyCIDRs: prefixes("203.0.113.10/32")}, "203.0.113.10", "denied"},
		{"deny beats allow private", Policy{AllowPrivate: true, DenyCIDRs: prefixes("10.0.0.0/8")}, "10.1.1.1", "denied"},
		{"deny beats allow loopback", Policy{AllowLoopback: true, DenyCIDRs: prefixes("127.0.0.1/32")}, "127.0.0.1", "denied"},
		{"deny v4 matches mapped", Policy{DenyCIDRs: prefixes("203.0.113.0/24")}, "::ffff:203.0.113.10", "denied"},
		{"deny nat64 prefix", Policy{DenyCIDRs: prefixes("64:ff9b::/96")}, "64:ff9b::cb00:710a", "denied"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := mustGuard(t, tt.policy)
			err := g.Check(netip.MustParseAddr(tt.addr))
			if tt.reason == "" {
				if err != nil {
					t.Fatalf("Check(%s) = %v, want allowed", tt.addr, err)
				}
				return
			}
			var fe *ForbiddenError
			if !errors.As(err, &fe) || !strings.Contains(fe.Reason, tt.reason) {
				t.Fatalf("Check(%s) = %v, want refused (%s)", tt.addr, err, tt.reason)
			}
			if !IsForbidden(err) {
				t.Fatal("IsForbidden is false")
			}
		})
	}
}

// single returns the single-address prefixes of addrs.
func single(addrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(addrs))
	for i, s := range addrs {
		a := netip.MustParseAddr(s)
		out[i] = netip.PrefixFrom(a, a.BitLen())
	}
	return out
}

func TestLocalAddresses(t *testing.T) {
	self := netip.MustParseAddr("203.0.113.5")
	g := mustGuard(t, Policy{AllowPrivate: true})
	g.SetLocal(append(single("203.0.113.5", "::ffff:10.0.0.7"), netip.Prefix{}))
	for _, a := range []string{"203.0.113.5", "::ffff:203.0.113.5", "10.0.0.7"} {
		if err := g.Check(netip.MustParseAddr(a)); err == nil || !strings.Contains(err.Error(), "an address of this edge") {
			t.Errorf("Check(%s) = %v, want refused as the edge's own address", a, err)
		}
	}
	if err := g.Check(netip.MustParseAddr("203.0.113.6")); err != nil {
		t.Errorf("neighbour refused: %v", err)
	}
	// An explicit allow CIDR covers the edge's own address; deny still wins.
	g = mustGuard(t, Policy{AllowCIDRs: prefixes("203.0.113.0/24"), DenyCIDRs: prefixes("203.0.113.9/32")})
	g.SetLocal(single("203.0.113.5", "203.0.113.9"))
	if err := g.Check(self); err != nil {
		t.Errorf("allowed own address refused: %v", err)
	}
	if err := g.Check(netip.MustParseAddr("203.0.113.9")); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("denied own address = %v", err)
	}
	// SetLocal replaces the set and is bounded, prefixes included.
	g.SetLocal(nil)
	many := make([]netip.Prefix, MaxLocal+10)
	for i := range many {
		many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)}), 32)
	}
	many[1] = netip.MustParsePrefix("192.0.2.0/24")
	g = mustGuard(t, Policy{})
	g.SetLocal(many)
	if ls := g.local.Load(); len(ls.addrs)+len(ls.nets) != MaxLocal || len(ls.nets) != 1 {
		t.Fatalf("%d local addresses and %d prefixes kept, want %d in all", len(ls.addrs), len(ls.nets), MaxLocal)
	}
}

// A prefix the host accepts as its own as a whole (assigned to a loopback
// interface: anycast, AnyIP) refuses every address it covers, not only the
// address assigned, and public ones too.
func TestLocalPrefixes(t *testing.T) {
	g := mustGuard(t, Policy{AllowPrivate: true})
	g.SetLocal([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/24"),     // unmasked, as interfaces list it
		netip.MustParsePrefix("2001:db8:1::1/64"), // IPv6
		netip.MustParsePrefix("::ffff:198.51.100.0/120"),
	})
	for _, a := range []string{"192.0.2.1", "192.0.2.77", "::ffff:192.0.2.200", "64:ff9b::c000:24d", "2001:db8:1::9", "198.51.100.7"} {
		if err := g.Check(netip.MustParseAddr(a)); err == nil || !strings.Contains(err.Error(), "an address of this edge") {
			t.Errorf("Check(%s) = %v, want refused as the edge's own address", a, err)
		}
	}
	for _, a := range []string{"192.0.3.1", "2001:db8:2::1", "198.51.101.7"} {
		if err := g.Check(netip.MustParseAddr(a)); err != nil {
			t.Errorf("Check(%s) outside the local prefixes = %v", a, err)
		}
	}
	// AllowCIDRs open part of a local prefix; DenyCIDRs still win.
	g = mustGuard(t, Policy{AllowCIDRs: prefixes("192.0.2.128/25"), DenyCIDRs: prefixes("192.0.2.200/32")})
	g.SetLocal([]netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")})
	if err := g.Check(netip.MustParseAddr("192.0.2.130")); err != nil {
		t.Errorf("allowed address of a local prefix refused: %v", err)
	}
	if err := g.Check(netip.MustParseAddr("192.0.2.200")); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Errorf("denied address of a local prefix = %v", err)
	}
	if err := g.Check(netip.MustParseAddr("192.0.2.7")); !IsForbidden(err) {
		t.Errorf("address of a local prefix outside the allow CIDR = %v", err)
	}
}

func TestNewGuardValidation(t *testing.T) {
	tooMany := make([]netip.Prefix, MaxCIDRs+1)
	for i := range tooMany {
		tooMany[i] = netip.MustParsePrefix("192.0.2.0/24")
	}
	for name, p := range map[string]Policy{
		"invalid allow":      {AllowCIDRs: []netip.Prefix{{}}},
		"invalid deny":       {DenyCIDRs: []netip.Prefix{{}}},
		"too many":           {AllowCIDRs: tooMany},
		"mixed mapped range": {DenyCIDRs: prefixes("::ffff:0:0/80")},
	} {
		if _, err := NewGuard(p); err == nil {
			t.Errorf("%s: NewGuard succeeded", name)
		}
	}
	// Unmasked prefixes are masked.
	g := mustGuard(t, Policy{DenyCIDRs: prefixes("203.0.113.77/24")})
	if err := g.Check(netip.MustParseAddr("203.0.113.1")); err == nil {
		t.Error("unmasked deny prefix not applied to its whole range")
	}
}

func TestNilGuardAndControl(t *testing.T) {
	var nilGuard *Guard
	if nilGuard.Check(netip.MustParseAddr("127.0.0.1")) != nil || nilGuard.Control("tcp", "127.0.0.1:80", nil) != nil {
		t.Fatal("a nil Guard refused something")
	}
	nilGuard.SetLocal(single("192.0.2.1")) // no panic

	g := mustGuard(t, Policy{})
	if err := g.Control("tcp4", "203.0.113.1:443", nil); err != nil {
		t.Fatalf("Control public = %v", err)
	}
	for _, addr := range []string{"127.0.0.1:80", "[::1]:80", "[fe80::1%lo]:80", "not-an-address", "example.com:80"} {
		if err := g.Control("tcp", addr, nil); !IsForbidden(err) {
			t.Errorf("Control(%q) = %v, want forbidden", addr, err)
		}
	}
	if (&ForbiddenError{Reason: "x"}).Error() == "" {
		t.Fatal("empty error text")
	}
}

// ---- connect-time enforcement through a real dialer --------------------------------

// fakeDNS serves A records from a map on 127.0.0.1; answers can be changed
// between lookups (DNS rebinding).
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string]string // fqdn -> IPv4 addresses, comma-separated, in answer order
	addr    string
}

func startDNS(t *testing.T, answers map[string]string) *fakeDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeDNS{answers: answers, addr: pc.LocalAddr().String()}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			f.mu.Lock()
			ips, ok := f.answers[r.Question[0].Name]
			f.mu.Unlock()
			if ok {
				for _, ip := range strings.Split(ips, ",") {
					m.Answer = append(m.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
						A:   net.ParseIP(ip),
					})
				}
			}
		}
		_ = w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return f
}

func (f *fakeDNS) set(name, ip string) {
	f.mu.Lock()
	f.answers[name] = ip
	f.mu.Unlock()
}

func (f *fakeDNS) dialer(g *Guard) *net.Dialer {
	d := f.netDialer()
	d.Control = g.Control
	return d
}

// netDialer returns a dialer that resolves names with f and has no Control.
func (f *fakeDNS) netDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: 2 * time.Second,
		Resolver: &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", f.addr)
		}},
	}
}

// Hostnames are judged by the addresses they resolve to, on every
// connection attempt, so neither names nor rebinding get around the policy.
func TestDialerRefusesResolvedTargets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	f := startDNS(t, map[string]string{
		"metadata.test.": "169.254.169.254",
		"private.test.":  "10.0.0.1",
		"loop.test.":     "127.0.0.1",
		"rebind.test.":   "127.0.0.1",
	})
	ctx := context.Background()

	def := f.dialer(mustGuard(t, Policy{}))
	for _, name := range []string{"metadata.test", "private.test", "loop.test", "localhost"} {
		_, err := def.DialContext(ctx, "tcp", net.JoinHostPort(name, port))
		var oe *net.OpError
		if !IsForbidden(err) || !errors.As(err, &oe) || oe.Op != "dial" {
			t.Errorf("default policy dialing %s = %v, want a forbidden dial error", name, err)
		}
	}

	// Allowed by policy: the connection is made.
	lb := f.dialer(mustGuard(t, Policy{AllowLoopback: true}))
	c, err := lb.DialContext(ctx, "tcp", net.JoinHostPort("rebind.test", port))
	if err != nil {
		t.Fatalf("dial to an allowed loopback target: %v", err)
	}
	_ = c.Close()
	// The name now resolves to the metadata service: refused at connect time.
	f.set("rebind.test.", "169.254.169.254")
	if _, err := lb.DialContext(ctx, "tcp", net.JoinHostPort("rebind.test", port)); !IsForbidden(err) {
		t.Fatalf("dial after rebinding = %v, want forbidden", err)
	}
}

// closedPort returns a TCP port nothing listens on (at 127.0.0.1 or
// elsewhere: the listener that held it is closed).
func closedPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	_ = ln.Close()
	return port
}

// A dial of several addresses reports a refusal even when another address
// failed first for another reason (the dialer reports the first address's
// error): the refusal stays attributable. A dial that reaches a permitted
// address still succeeds.
func TestDialFuncReportsEveryRefusal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// 127.0.0.2 is permitted but nothing listens there (connection
	// refused); 127.0.0.3 is denied; 127.0.0.1 is permitted and listens.
	f := startDNS(t, map[string]string{
		"closed-then-denied.test.": "127.0.0.2,127.0.0.3",
		"denied-then-closed.test.": "127.0.0.3,127.0.0.2",
		"denied-then-live.test.":   "127.0.0.3,127.0.0.1",
		"closed.test.":             "127.0.0.2",
	})
	g := mustGuard(t, Policy{AllowLoopback: true, DenyCIDRs: prefixes("127.0.0.3/32")})
	var inner atomic.Int64
	d := f.netDialer()
	d.Control = func(_, address string, _ syscall.RawConn) error {
		inner.Add(1)
		if address == "127.0.0.3:"+port {
			t.Errorf("the dialer's own Control ran for a refused address")
		}
		return nil
	}
	dial := g.DialFunc(d)
	if d.ControlContext != nil || d.Control == nil {
		t.Fatal("DialFunc modified the dialer")
	}
	ctx := context.Background()

	for _, name := range []string{"closed-then-denied.test", "denied-then-closed.test"} {
		_, err := dial(ctx, "tcp", net.JoinHostPort(name, port))
		var oe *net.OpError
		if !IsForbidden(err) || !errors.As(err, &oe) || oe.Op != "dial" {
			t.Errorf("dial %s = %v, want a forbidden dial error", name, err)
		}
	}
	if _, err := dial(ctx, "tcp", net.JoinHostPort("closed-then-denied.test", port)); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("the other address's error is lost: %v", err)
	}
	c, err := dial(ctx, "tcp", net.JoinHostPort("denied-then-live.test", port))
	if err != nil {
		t.Fatalf("dial with a permitted, live address = %v", err)
	}
	_ = c.Close()
	// Nothing refused: the dialer's error as it is.
	if _, err := dial(ctx, "tcp", net.JoinHostPort("closed.test", port)); err == nil || IsForbidden(err) {
		t.Errorf("dial of a closed, permitted address = %v", err)
	}
	if inner.Load() == 0 {
		t.Error("the dialer's own Control never ran")
	}

	// The same through Happy Eyeballs: "::" is dialed as [::, 0.0.0.0], the
	// IPv6 primary fails (no listener, or no IPv6 at all) and the IPv4
	// fallback is refused.
	g = mustGuard(t, Policy{AllowCIDRs: prefixes("::/128")})
	if _, err := g.DialFunc(&net.Dialer{Timeout: 2 * time.Second})(ctx, "tcp", net.JoinHostPort("::", closedPort(t))); !IsForbidden(err) {
		t.Errorf("dial [::] with 0.0.0.0 refused = %v, want forbidden", err)
	}

	// A nil Guard dials as the dialer does.
	var nilGuard *Guard
	c, err = nilGuard.DialFunc(&net.Dialer{})(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("nil Guard: %v", err)
	}
	_ = c.Close()
}
