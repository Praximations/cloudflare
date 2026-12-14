package dnsserver

import (
	"fmt"
	"hash/maphash"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// rt0 is the start of the fake clocks of the RRL and cookie tests.
var rt0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// udpFrom returns a UDP response writer for a query from ip.
func udpFrom(ip string) *fakeWriter {
	a := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 5353))
	return &fakeWriter{local: udpAddr, remote: a}
}

func tcpFrom(ip string) *fakeWriter {
	a := net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(ip), 5353))
	return &fakeWriter{local: tcpAddr, remote: a}
}

// outcome of one query through ServeDNS.
type outcome int

const (
	answered outcome = iota
	slippedReply
	droppedQuery
)

func (o outcome) String() string { return [...]string{"answered", "slipped", "dropped"}[o] }

func outcomeOf(w *fakeWriter) outcome {
	switch {
	case w.writes == 0:
		return droppedQuery
	case w.msg.Truncated && len(w.msg.Answer) == 0 && len(w.msg.Ns) == 0:
		return slippedReply
	}
	return answered
}

// rrlServer returns a server with RRL at rate and slip on clk.
func rrlServer(t testing.TB, rate, slip int, clk *fakeClock, mod ...func(*Options)) *Server {
	t.Helper()
	v := mustBuild(t, testConfig())
	o := Options{Logger: quietLogger(), RRL: RRLOptions{Rate: rate, Slip: slip, Now: clk.Now}}
	for _, m := range mod {
		m(&o)
	}
	return NewServer(func() *View { return v }, o)
}

// askFrom sends one query from ip over UDP and returns its outcome.
func askFrom(s *Server, ip, name string, qtype uint16) outcome {
	w := udpFrom(ip)
	s.ServeDNS(w, query(name, qtype))
	return outcomeOf(w)
}

// count sends the queries and counts the answered ones.
func count(s *Server, ip string, names []string, qtype uint16) int {
	n := 0
	for _, name := range names {
		if askFrom(s, ip, name, qtype) == answered {
			n++
		}
	}
	return n
}

func names(format string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(format, i)
	}
	return out
}

func repeat(name string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = name
	}
	return out
}

// TestRRLClasses: the key of a response is its class: NXDOMAIN by zone (a
// random-subdomain flood shares one budget), answers by name and type,
// referrals by delegation point, errors one per prefix; and each prefix
// has a total budget of 10x the rate.
func TestRRLClasses(t *testing.T) {
	const rate = 5
	tests := []struct {
		name string
		run  func(s *Server) int
		want int
	}{
		{"NXDOMAIN of random subdomains share the zone's key", func(s *Server) int {
			return count(s, "192.0.2.1", names("nx-%d.example.com.", 50), dns.TypeA)
		}, rate},
		{"NXDOMAIN keyed per zone", func(s *Server) int {
			return count(s, "192.0.2.1", names("nx-%d.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.1", names("nx-%d.example.org.", 20), dns.TypeA)
		}, 2 * rate},
		{"a prefix shares its budget", func(s *Server) int {
			return count(s, "192.0.2.1", names("nx-%d.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.200", names("nx-%d.example.com.", 20), dns.TypeA)
		}, rate},
		{"another prefix has its own", func(s *Server) int {
			return count(s, "192.0.2.1", names("nx-%d.example.com.", 20), dns.TypeA) +
				count(s, "192.0.3.1", names("nx-%d.example.com.", 20), dns.TypeA)
		}, 2 * rate},
		{"IPv6 clients share a /56", func(s *Server) int {
			return count(s, "2001:db8:0:100::1", names("nx-%d.example.com.", 20), dns.TypeA) +
				count(s, "2001:db8:0:1ff::2", names("nx-%d.example.com.", 20), dns.TypeA) +
				count(s, "2001:db8:0:200::1", names("nx-%d.example.com.", 20), dns.TypeA)
		}, 2 * rate},
		{"positive answers for different names have separate keys", func(s *Server) int {
			return count(s, "192.0.2.1", repeat("host.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.1", repeat("mail.example.com.", 20), dns.TypeA)
		}, 2 * rate},
		{"and per type", func(s *Server) int {
			return count(s, "192.0.2.1", repeat("host.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.1", repeat("host.example.com.", 20), dns.TypeAAAA)
		}, 2 * rate},
		{"case does not split a key", func(s *Server) int {
			return count(s, "192.0.2.1", repeat("host.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.1", repeat("HOST.Example.COM.", 20), dns.TypeA)
		}, rate},
		{"NODATA keyed by name and type", func(s *Server) int {
			return count(s, "192.0.2.1", repeat("mail.example.com.", 20), dns.TypeTXT)
		}, rate},
		{"the per-prefix budget caps the sum", func(s *Server) int {
			return count(s, "192.0.2.1", names("w%d.wild.example.com.", 200), dns.TypeA)
		}, RRLPrefixFactor * rate},
		{"referrals keyed by delegation point", func(s *Server) int {
			return count(s, "192.0.2.1", names("h%d.sub.example.com.", 20), dns.TypeA) +
				count(s, "192.0.2.1", names("h%d.nods.example.com.", 20), dns.TypeA)
		}, 2 * rate},
		{"errors share one budget per prefix", func(s *Server) int {
			return count(s, "192.0.2.1", names("x%d.example.net.", 10), dns.TypeA) +
				count(s, "192.0.2.1", names("y%d.other.test.", 10), dns.TypeMX)
		}, rate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := rrlServer(t, rate, 0, newFakeClock(rt0))
			if got := tt.run(s); got != tt.want {
				t.Errorf("answered %d, want %d", got, tt.want)
			}
		})
	}
}

// TestRRLSlip: limited responses are dropped, except every Slip-th, which
// is a minimal TC=1 reply carrying the ID, opcode, RD, question, RCODE and
// the OPT record.
func TestRRLSlip(t *testing.T) {
	for _, tt := range []struct {
		slip             int
		slipped, dropped int
	}{
		{0, 0, 18}, {1, 18, 0}, {2, 9, 9}, {3, 6, 12},
	} {
		t.Run(fmt.Sprintf("slip %d", tt.slip), func(t *testing.T) {
			s := rrlServer(t, 2, tt.slip, newFakeClock(rt0))
			var got [3]int
			var seq []outcome
			for range 20 {
				o := askFrom(s, "198.51.100.7", "host.example.com.", dns.TypeA)
				got[o]++
				seq = append(seq, o)
			}
			if got[answered] != 2 || got[slippedReply] != tt.slipped || got[droppedQuery] != tt.dropped {
				t.Fatalf("outcomes %v", seq)
			}
			st := s.Stats()
			if st.RRLSlipped != uint64(tt.slipped) || st.RRLDropped != uint64(tt.dropped) || st.Queries != uint64(20-tt.dropped) {
				t.Errorf("stats %+v", st)
			}
			if tt.slip == 2 && (seq[2] != droppedQuery || seq[3] != slippedReply) {
				t.Errorf("slip 2 sequence %v: want every 2nd limited response slipped", seq)
			}
		})
	}

	t.Run("reply format", func(t *testing.T) {
		s := rrlServer(t, 1, 1, newFakeClock(rt0))
		for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError, dns.RcodeRefused} {
			name := map[int]string{dns.RcodeSuccess: "big.example.com.", dns.RcodeNameError: "nope.example.com.", dns.RcodeRefused: "www.example.net."}[rcode]
			q := queryEDNS(name, dns.TypeTXT, 4096, true)
			q.RecursionDesired = true
			q.CheckingDisabled = true
			q.Id = 4242
			s.ServeDNS(udpFrom("203.0.113.9"), q) // the burst
			w := udpFrom("203.0.113.9")
			s.ServeDNS(w, q)
			m := w.msg
			if outcomeOf(w) != slippedReply {
				t.Fatalf("%s: second query not slipped: %v", name, m)
			}
			if m.Id != 4242 || !m.Response || m.Opcode != dns.OpcodeQuery || !m.RecursionDesired || !m.CheckingDisabled ||
				m.Authoritative || m.Rcode != rcode || len(m.Question) != 1 || m.Question[0] != q.Question[0] {
				t.Errorf("%s: slipped header/question wrong: %v", name, m)
			}
			opt := m.IsEdns0()
			if len(m.Extra) != 1 || opt == nil || opt.UDPSize() != ednsUDPSize || !opt.Do() {
				t.Errorf("%s: slipped reply must carry exactly the echoed OPT: %v", name, m.Extra)
			}
			wire, err := m.Pack()
			if err != nil || len(wire) > 12+len(name)+1+4+11+4 {
				t.Errorf("%s: slipped reply %d bytes, err %v", name, len(wire), err)
			}
		}
	})
}

// TestRRLSlipUnderPrefixBudget: when the per-prefix budget, not the key's
// own bucket, refuses a response, slip counts per prefix. A resolver whose
// /24 is over its budget (by its own cache misses, or by spoofed traffic
// drawing on it) asks mostly names it has not asked before, each a fresh
// key; it still gets a TC=1 reply on every Slip-th limited query, so it is
// never blackholed.
func TestRRLSlipUnderPrefixBudget(t *testing.T) {
	const rate, slip = 20, 2
	budget := RRLPrefixFactor * rate
	t.Run("distinct names over the budget", func(t *testing.T) {
		s := rrlServer(t, rate, slip, newFakeClock(rt0))
		hosts := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}
		var got [3]int
		for i := range 2 * budget {
			q := query(fmt.Sprintf("w%d.wild.example.com.", i), dns.TypeA)
			w := udpFrom(hosts[i%len(hosts)])
			s.ServeDNS(w, q)
			o := outcomeOf(w)
			got[o]++
			if o == slippedReply && (!w.msg.Truncated || w.msg.Id != q.Id || len(w.msg.Question) != 1 || w.msg.Question[0] != q.Question[0]) {
				t.Fatalf("query %d: slipped reply %v", i, w.msg)
			}
		}
		if want := [3]int{budget, budget / slip, budget - budget/slip}; got != want {
			t.Errorf("answered, slipped, dropped = %v, want %v", got, want)
		}
		if st := s.Stats(); st.RRLSlipped != uint64(budget/slip) || st.RRLDropped != uint64(budget-budget/slip) {
			t.Errorf("stats %+v", st)
		}
	})
	t.Run("a spoofed flood drains the victim's prefix", func(t *testing.T) {
		s := rrlServer(t, rate, slip, newFakeClock(rt0))
		// The spoofer keeps every key within its rate (11 names, rate
		// queries each) but goes over the /24's budget.
		const keys = 11
		for i := range keys * rate {
			askFrom(s, "8.8.8.200", fmt.Sprintf("w%d.wild.example.com.", i%keys), dns.TypeA)
		}
		var got [3]int
		for i := range 50 {
			got[askFrom(s, "8.8.8.8", fmt.Sprintf("r%d.wild.example.com.", i), dns.TypeA)]++
		}
		if want := [3]int{0, 25, 25}; got != want {
			t.Errorf("the real resolver's answered, slipped, dropped = %v, want %v", got, want)
		}
	})
	t.Run("the key's own bucket still counts per key", func(t *testing.T) {
		s := rrlServer(t, rate, slip, newFakeClock(rt0))
		var seq []outcome
		for range rate + 6 {
			seq = append(seq, askFrom(s, "198.51.100.1", "host.example.com.", dns.TypeA))
		}
		want := append(slices.Repeat([]outcome{answered}, rate), droppedQuery, slippedReply, droppedQuery, slippedReply, droppedQuery, slippedReply)
		if !slices.Equal(seq, want) {
			t.Errorf("outcomes %v, want %v", seq, want)
		}
	})
}

// TestRRLBudgetIsPerPrefix pins what RRL does not stop: the budgets are per
// client prefix (/24, /56), not per victim network. A spoofer that spreads
// its forged sources over many /24s of one network gets every /24's budget,
// so the reflected volume is that of no RRL at all; the same burst from one
// source is cut to about the request volume.
func TestRRLBudgetIsPerPrefix(t *testing.T) {
	const queries = 2048
	ratio := func(src func(i int) string) float64 {
		s := rrlServer(t, 20, 2, newFakeClock(rt0))
		q := queryEDNS("big.example.com.", dns.TypeTXT, 1232, false)
		in, _ := q.Pack()
		out := 0
		for i := range queries {
			w := udpFrom(src(i))
			s.ServeDNS(w, q)
			if w.writes > 0 {
				b, _ := w.msg.Pack()
				out += len(b)
			}
		}
		return float64(out) / float64(queries*len(in))
	}
	spread := ratio(func(i int) string { return fmt.Sprintf("203.0.%d.%d", i%256, 1+i/256) }) // 256 /24s of 203.0.0.0/16
	single := ratio(func(int) string { return "203.0.113.7" })
	if spread < 20 || single > 1.5 {
		t.Errorf("amplification: spread over a /16 %.2f (want the unlimited ~26), one source %.2f (want <= 1.5)", spread, single)
	}
	t.Logf("amplification of %d queries: spread over 256 /24s %.2f, one source %.2f", queries, spread, single)
}

// TestRRLBuckets: a bucket holds Rate tokens and refills at Rate per
// second, in integer nanoseconds.
func TestRRLBuckets(t *testing.T) {
	clk := newFakeClock(rt0)
	s := rrlServer(t, 20, 0, clk)
	q := func() outcome { return askFrom(s, "192.0.2.1", "host.example.com.", dns.TypeA) }
	for i := range 20 {
		if o := q(); o != answered {
			t.Fatalf("query %d of the burst: %v", i, o)
		}
	}
	if o := q(); o != droppedQuery {
		t.Fatalf("21st query %v, want dropped", o)
	}
	clk.Advance(49 * time.Millisecond) // 0.98 tokens
	if o := q(); o != droppedQuery {
		t.Fatalf("after 49ms: %v, want dropped", o)
	}
	clk.Advance(time.Millisecond) // 1.00 token
	if o := q(); o != answered {
		t.Fatalf("after 50ms: %v, want answered", o)
	}
	if o := q(); o != droppedQuery {
		t.Fatalf("token spent: %v, want dropped", o)
	}
	clk.Advance(time.Hour) // capped at the burst
	if got := count(s, "192.0.2.1", repeat("host.example.com.", 30), dns.TypeA); got != 20 {
		t.Errorf("after an hour: %d answered, want the burst of 20", got)
	}
	clk.Advance(-time.Minute) // a clock that steps back earns nothing
	if o := q(); o != droppedQuery {
		t.Errorf("clock stepped back: %v, want dropped", o)
	}

	// Over a long run at twice the rate, about Rate per second are answered.
	clk2 := newFakeClock(rt0)
	s2 := rrlServer(t, 20, 0, clk2)
	n := 0
	for range 4000 { // 100 s at 40 queries per second
		clk2.Advance(25 * time.Millisecond)
		if askFrom(s2, "192.0.2.1", "host.example.com.", dns.TypeA) == answered {
			n++
		}
	}
	if n < 20*100 || n > 20*100+20 {
		t.Errorf("%d answered over 100s at 40/s, want 20/s plus at most the burst", n)
	}
}

// TestRRLTransportsAndExemptions: TCP is never limited, nor are exempt
// prefixes or unknown sources; with RRL off nothing is limited.
func TestRRLTransportsAndExemptions(t *testing.T) {
	t.Run("TCP", func(t *testing.T) {
		s := rrlServer(t, 1, 2, newFakeClock(rt0))
		for i := range 100 {
			w := tcpFrom("192.0.2.1")
			s.ServeDNS(w, query("big.example.com.", dns.TypeTXT))
			if outcomeOf(w) != answered || len(w.msg.Answer) != bigTXTCount {
				t.Fatalf("TCP query %d: %v", i, outcomeOf(w))
			}
		}
	})
	t.Run("exempt prefixes", func(t *testing.T) {
		s := rrlServer(t, 1, 2, newFakeClock(rt0), func(o *Options) {
			o.RRL.Exempt = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("2001:db8::/32"),
				netip.MustParsePrefix("::ffff:198.51.100.0/120"), {}}
		})
		for _, ip := range []string{"192.0.2.1", "192.0.2.127", "2001:db8:1::5", "198.51.100.9", "::ffff:192.0.2.3"} {
			if got := count(s, ip, repeat("host.example.com.", 50), dns.TypeA); got != 50 {
				t.Errorf("exempt %s: %d of 50 answered", ip, got)
			}
		}
		if got := count(s, "192.0.2.128", repeat("host.example.com.", 50), dns.TypeA); got != 1 {
			t.Errorf("192.0.2.128 is not exempt: %d answered, want 1", got)
		}
	})
	t.Run("unknown source", func(t *testing.T) {
		s := rrlServer(t, 1, 2, newFakeClock(rt0))
		for range 10 {
			w := &fakeWriter{local: udpAddr}
			s.ServeDNS(w, query("host.example.com.", dns.TypeA))
			if outcomeOf(w) != answered {
				t.Fatal("a query without a source address was limited")
			}
		}
	})
	t.Run("off", func(t *testing.T) {
		s := rrlServer(t, 0, 2, newFakeClock(rt0))
		if got := count(s, "192.0.2.1", repeat("host.example.com.", 500), dns.TypeA); got != 500 {
			t.Errorf("rate 0: %d of 500 answered", got)
		}
		if s.RRLActive() {
			t.Error("RRLActive with RRL off")
		}
	})
}

// TestRRLOnQueryDropped: OnQuery sees RcodeDropped for a dropped response
// and the response's rcode otherwise; dropped queries are not counted as
// answered.
func TestRRLOnQueryDropped(t *testing.T) {
	var mu sync.Mutex
	got := map[int]int{}
	s := rrlServer(t, 1, 2, newFakeClock(rt0), func(o *Options) {
		o.OnQuery = func(_ string, _ uint16, rcode int, _ time.Duration) {
			mu.Lock()
			got[rcode]++
			mu.Unlock()
		}
	})
	for range 5 {
		askFrom(s, "192.0.2.1", "nope.example.com.", dns.TypeA)
	}
	// 1 answered, 4 limited: 2 slipped (NXDOMAIN reply), 2 dropped.
	if got[dns.RcodeNameError] != 3 || got[RcodeDropped] != 2 || len(got) != 2 {
		t.Errorf("OnQuery rcodes %v", got)
	}
	if st := s.Stats(); st.Queries != 3 || st.RRLDropped != 2 || st.RRLSlipped != 2 {
		t.Errorf("stats %+v", st)
	}
}

// TestRRLDisabledIdentical: with RRL off (rate 0), cookies off and no
// in-flight bound, ServeDNS writes exactly what Resolve returns, byte for
// byte, as before these defenses existed; cookies on change nothing for a
// query without a COOKIE option, and neither does RRL under its rate.
func TestRRLDisabledIdentical(t *testing.T) {
	v := mustBuild(t, testConfig())
	view := func() *View { return v }
	reqs := fixtureQueries()
	servers := map[string]*Server{
		"zero options":                     NewServer(view, Options{Logger: quietLogger()}),
		"rate 0":                           NewServer(view, Options{Logger: quietLogger(), RRL: RRLOptions{Rate: 0, Slip: 2, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}),
		"cookies on, no cookie in queries": NewServer(view, Options{Logger: quietLogger(), Cookies: CookieOptions{Enabled: true}}),
		"under the rate": NewServer(view, Options{Logger: quietLogger(), RRL: RRLOptions{Rate: MaxRRLRate, Slip: 2},
			Cookies: CookieOptions{Enabled: true}, UDPInFlight: 4096}),
	}
	for name, s := range servers {
		for i, req := range reqs {
			for _, tcp := range []bool{false, true} {
				want, err := v.Resolve(req, tcp).Pack()
				if err != nil {
					t.Fatalf("query %d: pack: %v", i, err)
				}
				w := udpFrom("192.0.2.1")
				if tcp {
					w = tcpFrom("192.0.2.1")
				}
				s.ServeDNS(w, req)
				if w.writes != 1 {
					t.Fatalf("%s: query %d tcp=%v: %d writes", name, i, tcp, w.writes)
				}
				got, err := w.msg.Pack()
				if err != nil || string(got) != string(want) {
					t.Errorf("%s: query %d (%v) tcp=%v differs from Resolve", name, i, req.Question, tcp)
				}
			}
		}
	}
}

// fixtureQueries are the fuzz seeds' queries plus a few error cases.
func fixtureQueries() []*dns.Msg {
	var out []*dns.Msg
	for _, q := range []struct {
		name  string
		qtype uint16
	}{
		{"host.example.com.", dns.TypeA}, {"x.wild.example.com.", dns.TypeTXT}, {"x.cw.example.com.", dns.TypeA},
		{"c0.example.com.", dns.TypeA}, {"loop1.example.com.", dns.TypeA}, {"a.sub.example.com.", dns.TypeA},
		{"sub.example.com.", dns.TypeDS}, {"inner.example.com.", dns.TypeDS}, {"big.example.com.", dns.TypeTXT},
		{"example.com.", dns.TypeANY}, {"x.p.example.com.", dns.TypeAAAA}, {"nope.example.com.", dns.TypeMX},
		{"www.example.net.", dns.TypeA}, {"example.com.", dns.TypeAXFR},
	} {
		out = append(out, query(q.name, q.qtype), queryEDNS(q.name, q.qtype, 4096, true), queryEDNS(q.name, q.qtype, 600, false))
	}
	bad := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
	bad.IsEdns0().SetVersion(3)
	notify := query("example.com.", dns.TypeSOA)
	notify.Opcode = dns.OpcodeNotify
	two := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
	two.Extra = append(two.Extra, two.Extra[0])
	return append(out, bad, notify, two)
}

// TestUDPInFlight: with UDPInFlight 1 and the first query held in the
// view callback, a second concurrent UDP query is shed unanswered and
// counted; TCP is not affected; the slot is released afterwards.
func TestUDPInFlight(t *testing.T) {
	v := mustBuild(t, testConfig())
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	view := func() *View {
		held := false
		once.Do(func() { held = true })
		if held {
			close(entered)
			<-release
		}
		return v
	}
	s := NewServer(view, Options{Logger: quietLogger(), UDPInFlight: 1})
	first := udpFrom("192.0.2.1")
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeDNS(first, query("host.example.com.", dns.TypeA))
	}()
	<-entered

	second := udpFrom("192.0.2.2")
	s.ServeDNS(second, query("host.example.com.", dns.TypeA))
	if second.writes != 0 {
		t.Fatal("the second concurrent UDP query was answered beyond the bound")
	}
	if st := s.Stats(); st.UDPShed != 1 || st.Queries != 0 {
		t.Fatalf("stats %+v, want 1 shed and none answered yet", st)
	}
	viaTCP := tcpFrom("192.0.2.3")
	s.ServeDNS(viaTCP, query("host.example.com.", dns.TypeA))
	if viaTCP.writes != 1 {
		t.Fatal("a TCP query was shed by the UDP bound")
	}

	close(release)
	<-done
	if first.writes != 1 || outcomeOf(first) != answered {
		t.Fatal("the held query was not answered")
	}
	third := udpFrom("192.0.2.4")
	s.ServeDNS(third, query("host.example.com.", dns.TypeA))
	if third.writes != 1 {
		t.Fatal("the slot was not released")
	}
	if st := s.Stats(); st.UDPShed != 1 || st.Queries != 3 {
		t.Errorf("stats %+v, want 1 shed and 3 answered", st)
	}
}

// ---- table --------------------------------------------------------------------------

// TestRRLTableBound: 200,000 client prefixes keep the table at TableSize
// buckets (per-key and per-prefix together); old prefixes are evicted.
func TestRRLTableBound(t *testing.T) {
	clk := newFakeClock(rt0)
	l := newRRL(RRLOptions{Rate: 20, Now: clk.Now}, quietLogger())
	req := query("host.example.com.", dns.TypeA)
	resp := mustBuild(t, testConfig()).Resolve(req, false)
	var rep Report
	for i := range 200_000 {
		a := netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 1})
		if l.decide(a, req, resp, &rep) != rrlPass {
			t.Fatalf("client %d limited on its first query", i)
		}
		if i%10_000 == 0 && l.table.len() > DefaultRRLTableSize {
			t.Fatalf("table holds %d buckets after %d prefixes", l.table.len(), i)
		}
	}
	if got := l.table.len(); got != DefaultRRLTableSize {
		t.Errorf("table holds %d buckets, want %d", got, DefaultRRLTableSize)
	}
	// The first prefixes were evicted: a new burst is answered in full
	// (fail open), the last ones are still tracked.
	first := netip.AddrFrom4([4]byte{0, 0, 0, 1})
	if got := passes(l, first, req, resp, 25); got != 20 {
		t.Errorf("evicted prefix: %d of 25 passed, want a fresh burst of 20", got)
	}
	const lastI = 199_999
	last := netip.AddrFrom4([4]byte{lastI >> 16, lastI >> 8 & 0xff, lastI & 0xff, 1})
	if got := passes(l, last, req, resp, 25); got != 19 {
		t.Errorf("tracked prefix: %d of 25 passed, want 19 (one token already spent)", got)
	}
}

func passes(l *rrl, a netip.Addr, req, resp *dns.Msg, n int) int {
	var rep Report
	k := 0
	for range n {
		if l.decide(a, req, resp, &rep) == rrlPass {
			k++
		}
	}
	return k
}

// TestRRLOutOfOrderReadings: queries are decided concurrently, each with
// the clock reading it took before it got the bucket's lock, so a bucket
// sees readings out of order. A reading older than the bucket's last
// refill credits nothing and does not move the refill time back (else the
// next reading would credit the same interval again).
func TestRRLOutOfOrderReadings(t *testing.T) {
	const rate, prefixRate = 20, 200
	tb := newRRLTable(rrlShards * rrlMinPerShard)
	const kh, ph = 1, 2 << 58 // in different shards
	t0 := rrlClockBase
	passes := func(now int64, n int) int {
		ok := 0
		for range n {
			if pass, _ := tb.take(kh, ph, now, rate, prefixRate); pass {
				ok++
			}
		}
		return ok
	}
	if got := passes(t0, 25); got != rate {
		t.Fatalf("burst: %d passed, want %d", got, rate)
	}
	half := t0 + nanosPerSecond/2
	if got := passes(half, 25); got != rate/2 {
		t.Fatalf("half a second later: %d passed, want %d", got, rate/2)
	}
	// 100 pairs of readings, 250ms apart, the older one second: no time
	// passes after half, so nothing more may pass.
	older := t0 + nanosPerSecond/4
	got := 0
	for range 100 {
		got += passes(older, 1) + passes(half, 1)
	}
	if got != 0 {
		t.Fatalf("%d responses passed on readings that add no time (each older reading re-credited 250ms)", got)
	}
	if got := passes(half+nanosPerSecond/2, 25); got != rate/2 {
		t.Errorf("half a second after that: %d passed, want %d", got, rate/2)
	}
}

// TestRRLTableEvictsOldest: a full shard evicts the least recently
// touched bucket first.
func TestRRLTableEvictsOldest(t *testing.T) {
	tb := newRRLTable(rrlShards * 8) // 8 buckets per shard
	s := &tb.shards[0]
	key := func(i int) uint64 { return uint64(i) } // top bits 0: shard 0
	for i := range 8 {
		s.get(key(i), 0, 1)
	}
	for i := range 4 {
		s.get(key(i), 1, 1) // touch 0..3: 4..7 are now the oldest
	}
	for i := 8; i < 12; i++ {
		s.get(key(i), 2, 1)
	}
	for i := range 12 {
		_, ok := s.find(key(i))
		if want := i < 4 || i >= 8; ok != want {
			t.Errorf("key %d present %v, want %v", i, ok, want)
		}
	}
	if s.n != 8 || tb.len() != 8 {
		t.Errorf("shard holds %d, table %d, want 8", s.n, tb.len())
	}
	// Eviction order continues: 0..3, then 8..11.
	for i := 12; i < 16; i++ {
		s.get(key(i), 3, 1)
	}
	for i := range 4 {
		if _, ok := s.find(key(i)); ok {
			t.Errorf("key %d survived; it was the oldest", i)
		}
	}
}

// TestRRLTableModel checks the open-addressing LRU against a simple model
// under random churn with heavy index collisions.
func TestRRLTableModel(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	tb := newRRLTable(rrlShards * 16)
	s := &tb.shards[0]
	var lru []uint64 // most recent first
	for step := range 200_000 {
		// Keys collide in the index: few distinct low bits.
		k := uint64(r.IntN(48))<<20 | uint64(r.IntN(4))
		e := s.get(k, int64(step), 1)
		if e.key != k {
			t.Fatalf("step %d: got bucket of %x for %x", step, e.key, k)
		}
		for i, m := range lru {
			if m == k {
				lru = append(lru[:i], lru[i+1:]...)
				break
			}
		}
		lru = append([]uint64{k}, lru...)
		if len(lru) > 16 {
			lru = lru[:16]
		}
		if int(s.n) != len(lru) {
			t.Fatalf("step %d: %d entries, model %d", step, s.n, len(lru))
		}
		j := 0
		for i := s.head; i >= 0; i = s.ents[i].next {
			if s.ents[i].key != lru[j] {
				t.Fatalf("step %d: LRU position %d holds %x, model %x", step, j, s.ents[i].key, lru[j])
			}
			if _, ok := s.find(s.ents[i].key); !ok {
				t.Fatalf("step %d: %x not found in the index", step, s.ents[i].key)
			}
			j++
		}
		used := 0
		for _, v := range s.idx {
			if v != 0 {
				used++
			}
		}
		if used != len(lru) {
			t.Fatalf("step %d: index holds %d, model %d", step, used, len(lru))
		}
	}
}

// TestRRLHitNoAlloc: the decision for a known client does not allocate.
func TestRRLHitNoAlloc(t *testing.T) {
	clk := newFakeClock(rt0)
	l := newRRL(RRLOptions{Rate: 20, Slip: 2, Now: clk.Now, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, quietLogger())
	v := mustBuild(t, testConfig())
	req := query("Host.Example.com.", dns.TypeA)
	resp := v.Resolve(req, false)
	var rep Report
	a := netip.MustParseAddr("192.0.2.1")
	l.decide(a, req, resp, &rep)
	if n := testing.AllocsPerRun(1000, func() { l.decide(a, req, resp, &rep) }); n != 0 {
		t.Errorf("%.1f allocations per decision, want 0", n)
	}
}

func BenchmarkRRLHit(b *testing.B) {
	l := newRRL(RRLOptions{Rate: MaxRRLRate, Slip: 2, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, quietLogger())
	v := mustBuild(b, testConfig())
	req := query("host.example.com.", dns.TypeA)
	resp := v.Resolve(req, false)
	var rep Report
	a := netip.MustParseAddr("192.0.2.1")
	l.decide(a, req, resp, &rep)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		l.decide(a, req, resp, &rep)
	}
}

// BenchmarkRRLChurnParallel: a new client prefix every query (spoofed
// sources), so every decision creates buckets and evicts old ones.
func BenchmarkRRLChurnParallel(b *testing.B) {
	l := newRRL(RRLOptions{Rate: MaxRRLRate, Slip: 2}, quietLogger())
	v := mustBuild(b, testConfig())
	req := query("host.example.com.", dns.TypeA)
	resp := v.Resolve(req, false)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		var rep Report
		i := uint32(rand.Uint32())
		for pb.Next() {
			i++
			a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), 1})
			l.decide(a, req, resp, &rep)
		}
	})
}

// TestRRLActivity: the dns_rrl_active state needs a minute of limiting
// without a pause longer than 10s, and clears after a minute without.
func TestRRLActivity(t *testing.T) {
	sec := func(s float64) int64 { return rt0.UnixNano() + int64(s*float64(time.Second)) }
	t.Run("a minute with short pauses raises it", func(t *testing.T) {
		var a rrlActivity
		for s := 0.0; s <= 55; s += 5 {
			a.record(sec(s))
			if a.active(sec(s)) {
				t.Fatalf("active after %vs", s)
			}
		}
		a.record(sec(60))
		if !a.active(sec(60)) {
			t.Fatal("not active after 60s of limiting")
		}
		if !a.active(sec(60+59)) || a.active(sec(60+60)) {
			t.Error("must stay active for 60s after the last limited response, then clear")
		}
		// A pause of 30s (more than the gap) keeps it raised.
		a.record(sec(90))
		if !a.active(sec(100)) {
			t.Error("cleared within a minute of the last limited response")
		}
	})
	t.Run("a pause longer than 10s restarts the run", func(t *testing.T) {
		var a rrlActivity
		for s := 0.0; s <= 40; s += 5 {
			a.record(sec(s))
		}
		for s := 51.0; s < 111; s += 5 {
			a.record(sec(s))
			if a.active(sec(s)) {
				t.Fatalf("active at %vs after an 11s pause at 40s", s)
			}
		}
		a.record(sec(111))
		if !a.active(sec(111)) {
			t.Error("not active 60s into the second run")
		}
	})
	t.Run("a cleared alarm needs a full minute again", func(t *testing.T) {
		var a rrlActivity
		for s := 0.0; s <= 60; s += 5 {
			a.record(sec(s))
		}
		a.record(sec(200)) // 140s later
		if a.active(sec(200)) {
			t.Error("still active after 140s without limiting")
		}
	})
	t.Run("an older reading does not move the last one back", func(t *testing.T) {
		// Queries are decided concurrently: a limited response decided
		// with a reading taken before the last recorded one.
		var a rrlActivity
		for s := 0.0; s <= 60; s += 5 {
			a.record(sec(s))
			a.record(sec(s - 4))
		}
		if !a.active(sec(60 + 59)) {
			t.Error("cleared within a minute of the last limited response (60s)")
		}
	})
	t.Run("through the server", func(t *testing.T) {
		clk := newFakeClock(rt0)
		s := rrlServer(t, 1, 2, clk)
		for range 13 {
			count(s, "192.0.2.1", repeat("host.example.com.", 3), dns.TypeA)
			if s.RRLActive() != (clk.Now().Sub(rt0) >= time.Minute) {
				t.Fatalf("RRLActive %v at %v", s.RRLActive(), clk.Now().Sub(rt0))
			}
			clk.Advance(5 * time.Second)
		}
		if !s.RRLActive() {
			t.Fatal("RRLActive false after a minute of limiting")
		}
		clk.Advance(time.Minute)
		if s.RRLActive() {
			t.Error("RRLActive true after a minute without limiting")
		}
	})
}

// TestRRLHash: keys differ by every component and not by case.
func TestRRLHash(t *testing.T) {
	seed := maphash.MakeSeed()
	l := &rrl{v4: 24, v6: 56}
	p1, p2 := l.prefixKey(netip.MustParseAddr("192.0.2.1")), l.prefixKey(netip.MustParseAddr("192.0.3.1"))
	base := rrlHash(seed, &p1, rrlClassAnswer, dns.TypeA, "www.example.com.")
	for name, h := range map[string]uint64{
		"prefix": rrlHash(seed, &p2, rrlClassAnswer, dns.TypeA, "www.example.com."),
		"class":  rrlHash(seed, &p1, rrlClassNX, dns.TypeA, "www.example.com."),
		"type":   rrlHash(seed, &p1, rrlClassAnswer, dns.TypeAAAA, "www.example.com."),
		"name":   rrlHash(seed, &p1, rrlClassAnswer, dns.TypeA, "ww.example.com."),
	} {
		if h == base {
			t.Errorf("keys differing by %s hash alike", name)
		}
	}
	if rrlHash(seed, &p1, rrlClassAnswer, dns.TypeA, "WWW.Example.COM.") != base {
		t.Error("case changes the key")
	}
	long := string(make([]byte, 600))
	if rrlHash(seed, &p1, rrlClassAnswer, dns.TypeA, long+"a") == rrlHash(seed, &p1, rrlClassAnswer, dns.TypeA, long+"b") {
		t.Error("the tail of a long name is ignored")
	}
	v4 := l.prefixKey(netip.MustParseAddr("192.0.2.1"))
	mapped := l.prefixKey(netip.MustParseAddr("::ffff:192.0.2.77"))
	if v4 != mapped {
		t.Error("a v4-mapped client has another prefix than its IPv4 address")
	}
}
