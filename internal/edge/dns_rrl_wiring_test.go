package edge

import (
	"encoding/hex"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
)

// rrlWriter is a fakeDNSWriter with a chosen client address and transport.
type rrlWriter struct {
	fakeDNSWriter
	remote netip.AddrPort
	tcp    bool
}

func (w *rrlWriter) LocalAddr() net.Addr {
	if w.tcp {
		return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	}
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}

func (w *rrlWriter) RemoteAddr() net.Addr {
	if w.tcp {
		return net.TCPAddrFromAddrPort(w.remote)
	}
	return net.UDPAddrFromAddrPort(w.remote)
}

// dnsTally counts the outcomes of a run of queries.
type dnsTally struct{ full, slipped, dropped int }

// askEdge sends n identical queries for www.example.com/A from client and
// tallies full answers, slipped (TC=1, empty) replies and drops.
func askEdge(t *testing.T, e *Edge, client string, tcp bool, n int) dnsTally {
	t.Helper()
	var got dnsTally
	for range n {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(testHost), dns.TypeA)
		w := &rrlWriter{remote: netip.AddrPortFrom(netip.MustParseAddr(client), 40000), tcp: tcp}
		e.dns.ServeDNS(w, m)
		switch {
		case len(w.msgs) == 0:
			got.dropped++
		case len(w.msgs) > 1:
			t.Fatalf("%d replies to one query", len(w.msgs))
		case w.msgs[0].Truncated && len(w.msgs[0].Answer) == 0:
			got.slipped++
		case w.msgs[0].Rcode == dns.RcodeSuccess && len(w.msgs[0].Answer) > 0:
			got.full++
		default:
			t.Fatalf("unexpected reply %v", w.msgs[0])
		}
	}
	return got
}

// metricLine reports whether the /metrics exposition holds line.
func metricLine(t *testing.T, e *Edge, line string) bool {
	t.Helper()
	body := admin(e.AdminHandler(), "/metrics", "").Body.String()
	return strings.Contains(body, "\n"+line+"\n")
}

func TestDNSDefenseOptionsAreChecked(t *testing.T) {
	prefixes := func(n int) []netip.Prefix {
		out := make([]netip.Prefix, n)
		for i := range out {
			out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
		}
		return out
	}
	for _, tc := range []struct {
		name    string
		d       DNSDefenseOptions
		wantErr string
	}{
		{"zero value", DNSDefenseOptions{}, ""},
		{"maximum rate", DNSDefenseOptions{RRLRate: MaxDNSRRLRate}, ""},
		{"rate above the maximum", DNSDefenseOptions{RRLRate: MaxDNSRRLRate + 1}, "RRLRate 10001 above the maximum 10000"},
		{"negatives mean off", DNSDefenseOptions{RRLRate: -1, RRLSlip: -1, UDPInFlight: -1, CookiesOff: true}, ""},
		{"maximum exemptions", DNSDefenseOptions{RRLExempt: prefixes(MaxDNSRRLExempt)}, ""},
		{"too many exemptions", DNSDefenseOptions{RRLExempt: prefixes(MaxDNSRRLExempt + 1)}, "1001 prefixes, at most 1000"},
		{"invalid exemption", DNSDefenseOptions{RRLExempt: []netip.Prefix{{}}}, "invalid prefix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(Options{EdgeID: "edge-1", Logger: quietLogger(), Source: &fakeSource{}, DNSDefense: tc.d})
			if e != nil {
				t.Cleanup(func() { _ = e.Close() })
			}
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("New: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("New: %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestDNSDefenseDefaults(t *testing.T) {
	loop := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	resolver := netip.MustParsePrefix("203.0.113.0/24")
	for _, tc := range []struct {
		name        string
		d           DNSDefenseOptions
		rate, slip  int
		exempt      []netip.Prefix
		cookies     bool
		udpInFlight int
	}{
		{"zero value is the production default", DNSDefenseOptions{}, 20, 2, loop, true, 4096},
		{"negatives disable", DNSDefenseOptions{RRLRate: -1, RRLSlip: -1, UDPInFlight: -1, CookiesOff: true}, 0, 0, loop, false, 0},
		{"explicit values", DNSDefenseOptions{RRLRate: 7, RRLSlip: 3, UDPInFlight: 9, RRLExempt: []netip.Prefix{resolver}}, 7, 3, append(slices.Clone(loop), resolver), true, 9},
		{"loopback limited", DNSDefenseOptions{RRLLimitLoopback: true, RRLExempt: []netip.Prefix{resolver}}, 20, 2, []netip.Prefix{resolver}, true, 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			e := newTestEdge(t, Options{Now: clock.Now})
			got := e.dnsDefense(tc.d, clock.Now)
			if got.rrl.Rate != tc.rate || got.rrl.Slip != tc.slip || !slices.Equal(got.rrl.Exempt, tc.exempt) {
				t.Errorf("rrl = rate %d slip %d exempt %v, want %d %d %v", got.rrl.Rate, got.rrl.Slip, got.rrl.Exempt, tc.rate, tc.slip, tc.exempt)
			}
			if got.cookies.Enabled != tc.cookies || (got.cookies.OnResult != nil) != tc.cookies {
				t.Errorf("cookies enabled %v (hook %v), want %v", got.cookies.Enabled, got.cookies.OnResult != nil, tc.cookies)
			}
			if got.udpInFlight != tc.udpInFlight {
				t.Errorf("udpInFlight %d, want %d", got.udpInFlight, tc.udpInFlight)
			}
			// Options.Now is the default clock of every defense.
			clock.Advance(time.Hour)
			if got.rrl.Now == nil || got.cookies.Now == nil || !got.rrl.Now().Equal(clock.Now()) || !got.cookies.Now().Equal(clock.Now()) {
				t.Error("the defenses do not use Options.Now")
			}
		})
	}
}

// TestDNSRRLAtTheEdge: 30 identical queries at one instant from one client;
// with the defaults 20 are answered (the burst), the other 10 alternate
// between a slipped TC=1 reply and a drop. Loopback, exempted prefixes and
// TCP are never limited.
func TestDNSRRLAtTheEdge(t *testing.T) {
	for _, tc := range []struct {
		name   string
		d      DNSDefenseOptions
		client string
		tcp    bool
		want   dnsTally
	}{
		{"defaults limit a UDP client", DNSDefenseOptions{}, "198.51.100.7", false, dnsTally{20, 5, 5}},
		{"defaults limit an IPv6 client", DNSDefenseOptions{}, "2001:db8::7", false, dnsTally{20, 5, 5}},
		{"TCP is never limited", DNSDefenseOptions{}, "198.51.100.7", true, dnsTally{30, 0, 0}},
		{"loopback is exempt", DNSDefenseOptions{}, "127.0.0.1", false, dnsTally{30, 0, 0}},
		{"IPv6 loopback is exempt", DNSDefenseOptions{}, "::1", false, dnsTally{30, 0, 0}},
		{"loopback limited on request", DNSDefenseOptions{RRLLimitLoopback: true}, "127.0.0.1", false, dnsTally{20, 5, 5}},
		{"exempt prefix", DNSDefenseOptions{RRLExempt: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}, "198.51.100.7", false, dnsTally{30, 0, 0}},
		{"RRL off", DNSDefenseOptions{RRLRate: -1}, "198.51.100.7", false, dnsTally{30, 0, 0}},
		{"rate 5, never slip", DNSDefenseOptions{RRLRate: 5, RRLSlip: -1}, "198.51.100.7", false, dnsTally{5, 0, 25}},
		{"rate 5, slip every one", DNSDefenseOptions{RRLRate: 5, RRLSlip: 1}, "198.51.100.7", false, dnsTally{5, 25, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origin := newOrigin(t, "a")
			e := newTestEdge(t, Options{DNSDefense: tc.d})
			mustLoad(t, e, testConfig(t, 1, origin.URL))
			if got := askEdge(t, e, tc.client, tc.tcp, 30); got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if s := e.dns.Stats(); s.RRLDropped != uint64(tc.want.dropped) || s.RRLSlipped != uint64(tc.want.slipped) {
				t.Errorf("stats dropped %d slipped %d", s.RRLDropped, s.RRLSlipped)
			}
		})
	}
}

// TestDNSDefenseMetrics: the counters are exported; a dropped query is not
// a DNS query answered (edge_dns_queries_total, edge_dns_answered_total,
// the telemetry summary), a slipped one is.
func TestDNSDefenseMetrics(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	for _, l := range []string{
		"edge_dns_rrl_dropped_total 0",
		"edge_dns_rrl_slipped_total 0",
		"edge_dns_udp_shed_total 0",
		`edge_dns_cookies_total{result="valid"} 0`,
		`edge_dns_cookies_total{result="invalid"} 0`,
		`edge_dns_cookies_total{result="new"} 0`,
		`edge_dns_cookies_total{result="malformed"} 0`,
	} {
		if !metricLine(t, e, l) {
			t.Errorf("metrics lack %q before any query", l)
		}
	}
	if got := askEdge(t, e, "198.51.100.7", false, 30); got != (dnsTally{20, 5, 5}) {
		t.Fatalf("burst: %+v", got)
	}
	for _, l := range []string{
		"edge_dns_rrl_dropped_total 5",
		"edge_dns_rrl_slipped_total 5",
		`edge_dns_queries_total{rcode="NOERROR"} 25`,
		"edge_dns_answered_total 25",
	} {
		if !metricLine(t, e, l) {
			t.Errorf("metrics lack %q:\n%s", l, admin(e.AdminHandler(), "/metrics", "").Body.String())
		}
	}
	if s := e.collector.Summary(); s.DNS.Queries != 25 {
		t.Errorf("summary counts %d DNS queries, want 25", s.DNS.Queries)
	}
}

// TestDNSCookiesAtTheEdge: cookies are on by default and counted by result;
// CookiesOff ignores the option and exports no cookie counter.
func TestDNSCookiesAtTheEdge(t *testing.T) {
	client := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	ask := func(e *Edge, cookie []byte) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(testHost), dns.TypeA)
		m.SetEdns0(1232, false)
		opt := m.IsEdns0()
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(cookie)})
		w := &rrlWriter{remote: netip.MustParseAddrPort("198.51.100.7:40000")}
		e.dns.ServeDNS(w, m)
		if len(w.msgs) != 1 {
			t.Fatalf("%d replies", len(w.msgs))
		}
		return w.msgs[0]
	}
	cookieOf := func(m *dns.Msg) []byte {
		if opt := m.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if c, ok := o.(*dns.EDNS0_COOKIE); ok {
					b, err := hex.DecodeString(c.Cookie)
					if err != nil {
						t.Fatal(err)
					}
					return b
				}
			}
		}
		return nil
	}

	t.Run("on by default", func(t *testing.T) {
		origin := newOrigin(t, "a")
		e := newTestEdge(t, Options{})
		mustLoad(t, e, testConfig(t, 1, origin.URL))
		first := cookieOf(ask(e, client))
		if len(first) != 24 || string(first[:8]) != string(client) {
			t.Fatalf("server cookie %x", first)
		}
		if r := ask(e, first); r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
			t.Fatalf("with the server cookie: %v", r)
		}
		if r := ask(e, client[:5]); r.Rcode != dns.RcodeFormatError {
			t.Fatalf("malformed cookie: rcode %s", dns.RcodeToString[r.Rcode])
		}
		bad := append([]byte(nil), first...)
		bad[23] ^= 1
		_ = ask(e, bad)
		for _, l := range []string{
			`edge_dns_cookies_total{result="new"} 1`,
			`edge_dns_cookies_total{result="valid"} 1`,
			`edge_dns_cookies_total{result="malformed"} 1`,
			`edge_dns_cookies_total{result="invalid"} 1`,
		} {
			if !metricLine(t, e, l) {
				t.Errorf("metrics lack %q", l)
			}
		}
	})

	t.Run("off", func(t *testing.T) {
		origin := newOrigin(t, "a")
		e := newTestEdge(t, Options{DNSDefense: DNSDefenseOptions{CookiesOff: true}})
		mustLoad(t, e, testConfig(t, 1, origin.URL))
		if c := cookieOf(ask(e, client)); c != nil {
			t.Fatalf("cookie %x with cookies off", c)
		}
		if r := ask(e, client[:5]); r.Rcode != dns.RcodeSuccess {
			t.Fatalf("malformed cookie with cookies off: rcode %s", dns.RcodeToString[r.Rcode])
		}
		if body := admin(e.AdminHandler(), "/metrics", "").Body.String(); strings.Contains(body, "edge_dns_cookies_total{") {
			t.Error("cookie counter exported with cookies off")
		}
	})
}

// TestDNSRRLActiveAlarm: the alarm needs a minute of limiting without a
// pause over 10s, and clears after a minute without a limited response.
// The clock is Options.Now (the default DNSDefenseOptions.Now).
func TestDNSRRLActiveAlarm(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	alarmed := func() bool { return slices.Contains(e.Status().Alarms, AlarmDNSRRLActive) }
	for i := 0; i <= 12; i++ { // limiting at 0s, 5s, ..., 60s
		if got := askEdge(t, e, "198.51.100.7", false, 25); got.full != 20 || got.slipped+got.dropped != 5 {
			t.Fatalf("burst at %ds: %+v", 5*i, got)
		}
		if want := i == 12; alarmed() != want {
			t.Fatalf("alarm at %ds of limiting: %v, want %v", 5*i, alarmed(), want)
		}
		clock.Advance(5 * time.Second)
	}
	// Answers within the rate keep the alarm (no limited response, but
	// not yet a minute without one)...
	clock.Advance(50 * time.Second)
	if got := askEdge(t, e, "198.51.100.7", false, 10); got.full != 10 {
		t.Fatalf("within the rate: %+v", got)
	}
	if !alarmed() {
		t.Fatal("the alarm cleared before a minute without limiting")
	}
	// ... until a minute has passed since the last limited response.
	clock.Advance(10 * time.Second)
	if alarmed() {
		t.Fatalf("the alarm is still raised a minute after limiting stopped: %v", e.Status().Alarms)
	}
	// A pause over RRLActiveGap restarts the minute.
	for i := 0; i <= 12; i++ {
		_ = askEdge(t, e, "198.51.100.7", false, 25)
		if i == 6 {
			clock.Advance(dnsserver.RRLActiveGap + time.Second)
		} else {
			clock.Advance(5 * time.Second)
		}
	}
	if alarmed() {
		t.Fatal("the alarm was raised although limiting paused for more than RRLActiveGap")
	}
}
