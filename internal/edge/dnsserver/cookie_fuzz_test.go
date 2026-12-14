package dnsserver

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"
)

// FuzzServeDefenses feeds arbitrary wire messages, random COOKIE options
// included, through ServeDNS with RRL, cookies and the UDP bound on.
// Nothing may panic (a recovered panic counts in Stats.Panics), and any
// response must pack within the transport's size limit with the query's
// ID; only FORMERR may answer a malformed cookie, never BADCOOKIE.
func FuzzServeDefenses(f *testing.F) {
	v := mustBuild(f, testConfig())
	clk := newFakeClock(rt0)
	s := NewServer(func() *View { return v }, Options{
		Logger:      quietLogger(),
		RRL:         RRLOptions{Rate: 3, Slip: 2, Now: clk.Now},
		Cookies:     CookieOptions{Enabled: true, Now: clk.Now, Rand: newSeqRand()},
		UDPInFlight: 8,
	})

	seed := func(m *dns.Msg) {
		if b, err := m.Pack(); err == nil {
			f.Add(b, false)
			f.Add(b, true)
		}
	}
	long := bytes.Repeat([]byte{0xab}, 64)
	for _, n := range []int{0, 1, 7, 8, 9, 15, 16, 23, 24, 32, 40, 41, 64} {
		seed(cookieQuery("host.example.com.", dns.TypeA, long[:n]))
		seed(cookieQuery("big.example.com.", dns.TypeTXT, long[:n]))
		seed(cookieQuery("nope.example.com.", dns.TypeA, long[:n]))
		seed(cookieOnlyQuery(long[:n]))
	}
	seed(cookieQuery("host.example.com.", dns.TypeA, testClientCookie, testClientCookie))
	seed(cookieQuery("sub.example.com.", dns.TypeNS, cat(testClientCookie, craft(0x11, testClientCookie, "192.0.2.1", rt0))))
	bad := cookieQuery("host.example.com.", dns.TypeA, testClientCookie)
	bad.IsEdns0().SetVersion(1)
	seed(bad)
	f.Add([]byte{}, false)

	f.Fuzz(func(t *testing.T, wire []byte, tcp bool) {
		req := new(dns.Msg)
		if err := req.Unpack(wire); err != nil {
			return
		}
		w := udpFrom("192.0.2.1")
		if tcp {
			w = tcpFrom("192.0.2.1")
		}
		before := s.Stats().Panics
		s.ServeDNS(w, req)
		if s.Stats().Panics != before {
			t.Fatalf("ServeDNS panicked on %v", req)
		}
		if w.writes == 0 {
			return // dropped by RRL
		}
		m := w.msg
		if m.Id != req.Id || !m.Response {
			t.Fatalf("bad header: id %d want %d", m.Id, req.Id)
		}
		if m.Rcode == dns.RcodeBadCookie {
			t.Fatal("BADCOOKIE sent")
		}
		m.Compress = true
		out, err := m.Pack()
		if err != nil {
			t.Fatalf("response does not pack: %v\n%v", err, m)
		}
		opt, n := requestOPT(req)
		if n != 1 {
			opt = nil
		}
		if limit := responseLimit(opt, tcp); len(out) > limit {
			t.Fatalf("response %d bytes exceeds limit %d", len(out), limit)
		}
	})
}
