package dnsserver

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// seqRand returns secrets filled with 0x11, then 0x22, 0x33, ... (one
// byte value per Read), or fails while failing is set.
type seqRand struct {
	mu      sync.Mutex
	next    byte
	failing bool
}

func newSeqRand() *seqRand { return &seqRand{next: 0x11} }

func (r *seqRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failing {
		return 0, errors.New("entropy exhausted")
	}
	for i := range p {
		p[i] = r.next
	}
	r.next += 0x11
	return len(p), nil
}

func (r *seqRand) setFailing(f bool) {
	r.mu.Lock()
	r.failing = f
	r.mu.Unlock()
}

var testClientCookie = []byte{1, 2, 3, 4, 5, 6, 7, 8}

// wantHash computes a server cookie's hash independently of cookie.go:
// HMAC-SHA256(secret, client cookie || client IP (16) || head)[:8].
func wantHash(secret byte, cc []byte, ip netip.Addr, head []byte) []byte {
	m := hmac.New(sha256.New, bytes.Repeat([]byte{secret}, cookieSecretLen))
	ip16 := ip.Unmap().As16()
	m.Write(cc)
	m.Write(ip16[:])
	m.Write(head)
	return m.Sum(nil)[:8]
}

// craft builds a server cookie stamped ts and signed with the secret
// filled with byte secret.
func craft(secret byte, cc []byte, ip string, ts time.Time) []byte {
	sc := make([]byte, 16)
	sc[0] = 1
	binary.BigEndian.PutUint32(sc[4:8], uint32(ts.Unix()))
	copy(sc[8:], wantHash(secret, cc, netip.MustParseAddr(ip), sc[:8]))
	return sc
}

// withCookies adds one COOKIE option per raw value to m (EDNS0 added if
// missing).
func withCookies(m *dns.Msg, raws ...[]byte) *dns.Msg {
	opt := m.IsEdns0()
	if opt == nil {
		m.SetEdns0(1232, false)
		opt = m.IsEdns0()
	}
	for _, raw := range raws {
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(raw)})
	}
	return m
}

func cookieQuery(name string, qtype uint16, raws ...[]byte) *dns.Msg {
	return withCookies(queryEDNS(name, qtype, 1232, false), raws...)
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// cookieOf returns the COOKIE option of a response (nil without one).
func cookieOf(t testing.TB, m *dns.Msg) []byte {
	t.Helper()
	if m == nil || m.IsEdns0() == nil {
		return nil
	}
	var out []byte
	n := 0
	for _, o := range m.IsEdns0().Option {
		if c, ok := o.(*dns.EDNS0_COOKIE); ok {
			b, err := hex.DecodeString(c.Cookie)
			if err != nil {
				t.Fatalf("response cookie %q: %v", c.Cookie, err)
			}
			out = b
			n++
		}
	}
	if n > 1 {
		t.Fatalf("%d COOKIE options in a response", n)
	}
	return out
}

func cookieServer(t testing.TB, clk *fakeClock, rnd *seqRand, mod ...func(*Options)) *Server {
	t.Helper()
	v := mustBuild(t, testConfig())
	o := Options{Logger: quietLogger(), Cookies: CookieOptions{Enabled: true, Now: clk.Now, Rand: rnd}}
	for _, m := range mod {
		m(&o)
	}
	return NewServer(func() *View { return v }, o)
}

func serve(s *Server, w *fakeWriter, q *dns.Msg) *dns.Msg {
	s.ServeDNS(w, q)
	return w.msg
}

// TestCookieFormat: a client cookie alone gets back the client cookie and
// a 16-byte server cookie: version 1, 3 reserved zero bytes, the Unix time
// and the first 8 bytes of HMAC-SHA256(secret, client cookie || client IP
// || version || reserved || timestamp).
func TestCookieFormat(t *testing.T) {
	for _, tc := range []struct {
		name string
		w    func() *fakeWriter
		ip   string
	}{
		{"UDP IPv4", func() *fakeWriter { return udpFrom("192.0.2.1") }, "192.0.2.1"},
		{"UDP IPv6", func() *fakeWriter { return udpFrom("2001:db8::7") }, "2001:db8::7"},
		{"UDP v4-mapped", func() *fakeWriter { return udpFrom("::ffff:192.0.2.1") }, "192.0.2.1"},
		{"TCP", func() *fakeWriter { return tcpFrom("192.0.2.1") }, "192.0.2.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newFakeClock(rt0)
			s := cookieServer(t, clk, newSeqRand())
			m := serve(s, tc.w(), cookieQuery("host.example.com.", dns.TypeA, testClientCookie))
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
				t.Fatalf("response %v", m)
			}
			got := cookieOf(t, m)
			if len(got) != 24 || !bytes.Equal(got[:8], testClientCookie) {
				t.Fatalf("response cookie %x, want the client cookie and a 16-byte server cookie", got)
			}
			sc := got[8:]
			if sc[0] != 1 || sc[1] != 0 || sc[2] != 0 || sc[3] != 0 {
				t.Errorf("version/reserved %x", sc[:4])
			}
			if ts := binary.BigEndian.Uint32(sc[4:8]); int64(ts) != rt0.Unix() {
				t.Errorf("timestamp %d, want %d", ts, rt0.Unix())
			}
			if want := wantHash(0x11, testClientCookie, netip.MustParseAddr(tc.ip), sc[:8]); !bytes.Equal(sc[8:], want) {
				t.Errorf("hash %x, want %x", sc[8:], want)
			}
			if st := s.Stats(); st.CookiesNew != 1 || st.CookiesValid+st.CookiesInvalid+st.CookiesMalformed != 0 {
				t.Errorf("stats %+v", st)
			}
		})
	}
	t.Run("a truncated answer keeps the cookie and the size limit", func(t *testing.T) {
		s := cookieServer(t, newFakeClock(rt0), newSeqRand())
		m := serve(s, udpFrom("192.0.2.1"), cookieQuery("big.example.com.", dns.TypeTXT, testClientCookie))
		m.Compress = true
		wire, err := m.Pack()
		if err != nil || len(wire) > ednsUDPSize || !m.Truncated || len(cookieOf(t, m)) != 24 {
			t.Errorf("%d bytes (limit %d), TC %v, cookie %x, err %v", len(wire), ednsUDPSize, m.Truncated, cookieOf(t, m), err)
		}
		m512 := serve(s, udpFrom("192.0.2.1"), withCookies(queryEDNS("big.example.com.", dns.TypeTXT, 512, false), testClientCookie))
		m512.Compress = true
		if wire, _ := m512.Pack(); len(wire) > 512 || len(cookieOf(t, m512)) != 24 {
			t.Errorf("512-byte client: %d bytes, cookie %x", len(wire), cookieOf(t, m512))
		}
	})
	t.Run("off: the option is ignored as before", func(t *testing.T) {
		v := mustBuild(t, testConfig())
		s := NewServer(func() *View { return v }, Options{Logger: quietLogger()})
		for _, q := range []*dns.Msg{
			cookieQuery("host.example.com.", dns.TypeA, testClientCookie),
			cookieQuery("host.example.com.", dns.TypeA, []byte{1, 2, 3}),
		} {
			m := serve(s, udpFrom("192.0.2.1"), q)
			got, _ := m.Pack()
			want, _ := v.Resolve(q, false).Pack()
			if cookieOf(t, m) != nil || !bytes.Equal(got, want) {
				t.Errorf("cookies off: response differs from Resolve or carries a cookie: %v", m)
			}
		}
	})
}

// TestCookieValidity: a server cookie is valid when its hash matches (by
// hmac.Equal) for this client cookie and address under the current or
// previous secret, and its timestamp is within [now-1h, now+5m]; an
// invalid one is handled as no cookie and replaced by a fresh one. A
// valid one is echoed until it is 30 minutes old.
func TestCookieValidity(t *testing.T) {
	const ip = "192.0.2.1"
	now := rt0.Add(2 * time.Hour)
	good := craft(0x11, testClientCookie, ip, now)
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i] ^= 0x01; return c }
	resign := func(sc []byte) []byte { // keep the head, fix the hash
		c := bytes.Clone(sc)
		copy(c[8:], wantHash(0x11, testClientCookie, netip.MustParseAddr(ip), c[:8]))
		return c
	}
	tests := []struct {
		name   string
		from   string
		cc     []byte
		sc     []byte
		result CookieResult
		echoed bool // the same server cookie comes back
	}{
		{"valid", ip, testClientCookie, good, CookieValid, true},
		{"valid, 29 minutes old", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(-29*time.Minute)), CookieValid, true},
		{"valid, 31 minutes old: refreshed", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(-31*time.Minute)), CookieValid, false},
		{"one hour old", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(-time.Hour)), CookieValid, false},
		{"expired", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(-time.Hour-time.Second)), CookieInvalid, false},
		{"5 minutes ahead", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(5*time.Minute)), CookieValid, true},
		{"too far ahead", ip, testClientCookie, craft(0x11, testClientCookie, ip, now.Add(5*time.Minute+time.Second)), CookieInvalid, false},
		{"bad hash", ip, testClientCookie, flip(good, 15), CookieInvalid, false},
		{"another client address", "192.0.2.2", testClientCookie, good, CookieInvalid, false},
		{"another client cookie", ip, []byte{8, 7, 6, 5, 4, 3, 2, 1}, good, CookieInvalid, false},
		{"another secret", ip, testClientCookie, craft(0x99, testClientCookie, ip, now), CookieInvalid, false},
		{"version 2", ip, testClientCookie, resign(append([]byte{2}, good[1:]...)), CookieInvalid, false},
		{"reserved bytes set", ip, testClientCookie, resign(flip(good, 2)), CookieInvalid, false},
		{"an 8-byte server cookie", ip, testClientCookie, good[:8], CookieInvalid, false},
		{"a 15-byte server cookie", ip, testClientCookie, good[:15], CookieInvalid, false},
		{"a 32-byte server cookie", ip, testClientCookie, append(bytes.Clone(good), good...), CookieInvalid, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clk := newFakeClock(rt0)
			s := cookieServer(t, clk, newSeqRand()) // draws 0x11
			// Two hours later the first cookie operation rotates (lazily)
			// to 0x22: 0x11, the previous secret, still verifies.
			clk.Advance(now.Sub(rt0))
			m := serve(s, udpFrom(tt.from), cookieQuery("host.example.com.", dns.TypeA, cat(tt.cc, tt.sc)))
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
				t.Fatalf("not answered normally: %v", m)
			}
			st := s.Stats()
			got := map[CookieResult]uint64{CookieValid: st.CookiesValid, CookieInvalid: st.CookiesInvalid, CookieNew: st.CookiesNew, CookieMalformed: st.CookiesMalformed}
			for r, n := range got {
				if want := uint64(0); r == tt.result {
					if n != 1 {
						t.Errorf("result %s counted %d times", r, n)
					}
				} else if n != want {
					t.Errorf("result %s counted %d times, want the query counted as %s", r, n, tt.result)
				}
			}
			back := cookieOf(t, m)
			if len(back) != 24 || !bytes.Equal(back[:8], tt.cc) {
				t.Fatalf("response cookie %x", back)
			}
			if echoed := bytes.Equal(back[8:], tt.sc); echoed != tt.echoed {
				t.Errorf("server cookie echoed %v, want %v", echoed, tt.echoed)
			}
			if !tt.echoed {
				// A fresh cookie: stamped now and signed with the current
				// secret.
				if ts := binary.BigEndian.Uint32(back[12:16]); int64(ts) != now.Unix() {
					t.Errorf("fresh cookie stamped %d, want %d", ts, now.Unix())
				}
				if !bytes.Equal(back[16:], wantHash(0x22, tt.cc, netip.MustParseAddr(tt.from), back[8:16])) {
					t.Error("fresh cookie not signed with the current secret")
				}
			}
		})
	}
}

// TestCookieMalformed: a COOKIE option shorter than 8 bytes, between 9
// and 15, longer than 40, or a second COOKIE option is answered FORMERR
// (with an OPT record and no cookie); never BADCOOKIE.
func TestCookieMalformed(t *testing.T) {
	s := cookieServer(t, newFakeClock(rt0), newSeqRand())
	long := bytes.Repeat([]byte{7}, 48)
	for _, n := range []int{0, 1, 7, 9, 15, 41, 48} {
		for _, w := range []*fakeWriter{udpFrom("192.0.2.1"), tcpFrom("192.0.2.1")} {
			q := cookieQuery("host.example.com.", dns.TypeA, long[:n])
			m := serve(s, w, q)
			if m.Rcode != dns.RcodeFormatError || m.Id != q.Id || len(m.Answer) != 0 || m.IsEdns0() == nil || cookieOf(t, m) != nil {
				t.Errorf("%d-byte cookie: %v", n, m)
			}
			if _, err := m.Pack(); err != nil {
				t.Errorf("%d-byte cookie: pack: %v", n, err)
			}
		}
	}
	m := serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie, testClientCookie))
	if m.Rcode != dns.RcodeFormatError {
		t.Errorf("two COOKIE options: rcode %s, want FORMERR", dns.RcodeToString[m.Rcode])
	}
	bad := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
	bad.IsEdns0().Option = append(bad.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "zz01020304050607"})
	if m := serve(s, udpFrom("192.0.2.1"), bad); m.Rcode != dns.RcodeFormatError {
		t.Errorf("non-hex cookie: rcode %s, want FORMERR", dns.RcodeToString[m.Rcode])
	}
	if st := s.Stats(); st.CookiesMalformed != 16 || st.CookiesNew+st.CookiesValid+st.CookiesInvalid != 0 {
		t.Errorf("stats %+v", st)
	}
	for _, n := range []int{8, 16, 24, 40} {
		if m := serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, long[:n])); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Errorf("%d-byte cookie: %v", n, m)
		}
	}
}

// cookieOnlyQuery is a query for a server cookie (RFC 7873 §5.4): opcode
// QUERY, no question, an OPT record with the COOKIE options raws.
func cookieOnlyQuery(raws ...[]byte) *dns.Msg {
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.RecursionDesired = true
	m.SetEdns0(1232, false)
	return withCookies(m, raws...)
}

// TestCookieOnlyQuery: RFC 7873 §5.4. With cookies on, a query with no
// question and a COOKIE option is answered NOERROR, with no records but an
// OPT carrying the client cookie and a server cookie, over UDP and TCP
// (miekg's default accept function answers FORMERR to any QDCOUNT but 1
// before the handler runs). A valid server cookie is echoed; an invalid
// one gets a fresh cookie (never BADCOOKIE). Without a COOKIE option, with
// a malformed one, or with cookies off, it is still FORMERR.
func TestCookieOnlyQuery(t *testing.T) {
	start := func(t *testing.T, o Options) (*Server, string, string) {
		v := mustBuild(t, testConfig())
		o.Logger = quietLogger()
		s := NewServer(func() *View { return v }, o)
		pc, ln := listen(t)
		if err := s.Start(pc, ln); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { shutdown(t, s) })
		return s, pc.LocalAddr().String(), ln.Addr().String()
	}
	exchange := func(t *testing.T, network, addr string, q *dns.Msg) *dns.Msg {
		t.Helper()
		r, _, err := (&dns.Client{Net: network, Timeout: 2 * time.Second}).Exchange(q, addr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if r.Id != q.Id || !r.Response || len(r.Question)+len(r.Answer)+len(r.Ns) != 0 {
			t.Fatalf("%s: reply %v", network, r)
		}
		return r
	}

	t.Run("cookies on", func(t *testing.T) {
		s, udp, tcp := start(t, Options{RRL: RRLOptions{Rate: 20, Slip: 2}, Cookies: CookieOptions{Enabled: true}})
		for _, nw := range []struct{ network, addr string }{{"udp", udp}, {"tcp", tcp}} {
			r := exchange(t, nw.network, nw.addr, cookieOnlyQuery(testClientCookie))
			full := cookieOf(t, r)
			if r.Rcode != dns.RcodeSuccess || len(full) != 24 || !bytes.Equal(full[:8], testClientCookie) || len(r.Extra) != 1 {
				t.Fatalf("%s: client cookie alone: rcode %s, cookie %x: %v", nw.network, dns.RcodeToString[r.Rcode], full, r)
			}
			r = exchange(t, nw.network, nw.addr, cookieOnlyQuery(full))
			if back := cookieOf(t, r); r.Rcode != dns.RcodeSuccess || !bytes.Equal(back, full) {
				t.Errorf("%s: valid server cookie: rcode %s, cookie %x, want %x echoed", nw.network, dns.RcodeToString[r.Rcode], back, full)
			}
			r = exchange(t, nw.network, nw.addr, cookieOnlyQuery(cat(testClientCookie, make([]byte, 16))))
			if back := cookieOf(t, r); r.Rcode != dns.RcodeSuccess || len(back) != 24 || bytes.Equal(back[8:], make([]byte, 16)) {
				t.Errorf("%s: invalid server cookie: rcode %s, cookie %x, want a fresh one", nw.network, dns.RcodeToString[r.Rcode], back)
			}
			r = exchange(t, nw.network, nw.addr, cookieOnlyQuery())
			if r.Rcode != dns.RcodeFormatError || cookieOf(t, r) != nil {
				t.Errorf("%s: no COOKIE option: %v", nw.network, r)
			}
			r = exchange(t, nw.network, nw.addr, cookieOnlyQuery(testClientCookie[:5]))
			if r.Rcode != dns.RcodeFormatError || r.IsEdns0() == nil || cookieOf(t, r) != nil {
				t.Errorf("%s: malformed cookie: %v", nw.network, r)
			}
		}
		// serve counts a query in a deferred function that runs after the
		// reply is written, so the client can read the last reply before
		// the server has counted it: wait for the count, briefly.
		st := s.Stats()
		for deadline := time.Now().Add(2 * time.Second); st.Queries < 10 && time.Now().Before(deadline); st = s.Stats() {
			time.Sleep(time.Millisecond)
		}
		if st.CookiesNew != 2 || st.CookiesValid != 2 || st.CookiesInvalid != 2 || st.CookiesMalformed != 2 || st.Queries != 10 {
			t.Errorf("stats %+v", st)
		}
	})
	t.Run("cookies off", func(t *testing.T) {
		s, udp, tcp := start(t, Options{})
		for _, nw := range []struct{ network, addr string }{{"udp", udp}, {"tcp", tcp}} {
			r := exchange(t, nw.network, nw.addr, cookieOnlyQuery(testClientCookie))
			if r.Rcode != dns.RcodeFormatError || len(r.Extra) != 0 {
				t.Errorf("%s: %v", nw.network, r)
			}
		}
		if st := s.Stats(); st.Queries != 0 {
			t.Errorf("stats %+v", st)
		}
	})
	t.Run("no secret", func(t *testing.T) {
		rnd := newSeqRand()
		rnd.setFailing(true)
		s := cookieServer(t, newFakeClock(rt0), rnd)
		m := serve(s, udpFrom("192.0.2.1"), cookieOnlyQuery(testClientCookie))
		if m.Rcode != dns.RcodeFormatError || cookieOf(t, m) != nil {
			t.Errorf("no server cookie can be issued: %v", m)
		}
	})
	t.Run("rate-limited as errors", func(t *testing.T) {
		s := cookieServer(t, newFakeClock(rt0), newSeqRand(), func(o *Options) { o.RRL = RRLOptions{Rate: 2, Slip: 2, Now: o.Cookies.Now} })
		var got [3]int
		for range 6 {
			w := udpFrom("192.0.2.1")
			s.ServeDNS(w, cookieOnlyQuery(testClientCookie))
			got[outcomeOf(w)]++
			if w.writes > 0 && len(cookieOf(t, w.msg)) != 24 {
				t.Fatalf("reply without a cookie: %v", w.msg)
			}
		}
		if got != [3]int{2, 2, 2} {
			t.Errorf("answered, slipped, dropped = %v", got)
		}
	})
}

// TestCookieRotation: the secret rotates every hour; cookies of the
// previous secret are still valid, those of the one before are not.
func TestCookieRotation(t *testing.T) {
	const ip = "192.0.2.1"
	clk := newFakeClock(rt0)
	s := cookieServer(t, clk, newSeqRand()) // draws 0x11
	result := func(secret byte) CookieResult {
		t.Helper()
		before := s.Stats()
		serve(s, udpFrom(ip), cookieQuery("host.example.com.", dns.TypeA, cat(testClientCookie, craft(secret, testClientCookie, ip, clk.Now()))))
		after := s.Stats()
		switch {
		case after.CookiesValid > before.CookiesValid:
			return CookieValid
		case after.CookiesInvalid > before.CookiesInvalid:
			return CookieInvalid
		}
		return CookieNone
	}
	issued := func() byte { // which secret signs new cookies
		t.Helper()
		back := cookieOf(t, serve(s, udpFrom(ip), cookieQuery("host.example.com.", dns.TypeA, testClientCookie)))
		for _, secret := range []byte{0x11, 0x22, 0x33, 0x44} {
			if bytes.Equal(back[16:], wantHash(secret, testClientCookie, netip.MustParseAddr(ip), back[8:16])) {
				return secret
			}
		}
		return 0
	}
	if got := issued(); got != 0x11 || result(0x11) != CookieValid || result(0x22) != CookieInvalid {
		t.Fatalf("at start: issued with %#x", got)
	}
	clk.Advance(59 * time.Minute)
	if got := issued(); got != 0x11 {
		t.Fatalf("after 59m: issued with %#x, want no rotation yet", got)
	}
	clk.Advance(time.Minute)
	if got := issued(); got != 0x22 {
		t.Fatalf("after 1h: issued with %#x, want the second secret", got)
	}
	if result(0x11) != CookieValid || result(0x22) != CookieValid {
		t.Error("after one rotation the previous secret must still verify")
	}
	clk.Advance(time.Hour)
	if got := issued(); got != 0x33 {
		t.Fatalf("after 2h: issued with %#x, want the third secret", got)
	}
	if result(0x11) != CookieInvalid {
		t.Error("the secret before the previous one still verifies")
	}
	if result(0x22) != CookieValid || result(0x33) != CookieValid {
		t.Error("the current and previous secrets must verify")
	}
}

// TestCookieRandFailure: when the random source fails the server keeps
// answering: without cookies if it never drew a secret, with its current
// secret (retried a minute later) if it had one.
func TestCookieRandFailure(t *testing.T) {
	t.Run("no secret ever", func(t *testing.T) {
		rnd := newSeqRand()
		rnd.setFailing(true)
		clk := newFakeClock(rt0)
		s := cookieServer(t, clk, rnd)
		m := serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie))
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || cookieOf(t, m) != nil {
			t.Fatalf("response %v", m)
		}
		rnd.setFailing(false)
		clk.Advance(cookieRandRetry)
		if back := cookieOf(t, serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie))); len(back) != 24 {
			t.Errorf("after the source recovered: cookie %x", back)
		}
	})
	t.Run("rotation fails", func(t *testing.T) {
		rnd := newSeqRand()
		clk := newFakeClock(rt0)
		s := cookieServer(t, clk, rnd) // 0x11
		rnd.setFailing(true)
		clk.Advance(time.Hour)
		back := cookieOf(t, serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie)))
		if len(back) != 24 || !bytes.Equal(back[16:], wantHash(0x11, testClientCookie, netip.MustParseAddr("192.0.2.1"), back[8:16])) {
			t.Fatalf("cookie %x: want one signed with the kept secret", back)
		}
		rnd.setFailing(false)
		clk.Advance(cookieRandRetry)
		back = cookieOf(t, serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie)))
		if !bytes.Equal(back[16:], wantHash(0x22, testClientCookie, netip.MustParseAddr("192.0.2.1"), back[8:16])) {
			t.Error("the secret did not rotate once the source recovered")
		}
	})
}

// TestCookieHook: OnResult sees every result; a panic in it is recovered
// and counted, and the query is still answered.
func TestCookieHook(t *testing.T) {
	var mu sync.Mutex
	seen := map[CookieResult]int{}
	s := cookieServer(t, newFakeClock(rt0), newSeqRand(), func(o *Options) {
		o.Cookies.OnResult = func(r CookieResult) {
			mu.Lock()
			seen[r]++
			mu.Unlock()
			if r == CookieInvalid {
				panic("hook fault")
			}
		}
	})
	serve(s, udpFrom("192.0.2.1"), query("host.example.com.", dns.TypeA))
	serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, testClientCookie))
	serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, []byte{1}))
	m := serve(s, udpFrom("192.0.2.1"), cookieQuery("host.example.com.", dns.TypeA, cat(testClientCookie, make([]byte, 16))))
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Errorf("query whose hook panicked: %v", m)
	}
	if seen[CookieNew] != 1 || seen[CookieMalformed] != 1 || seen[CookieInvalid] != 1 || seen[CookieNone] != 0 {
		t.Errorf("hook saw %v", seen)
	}
	if st := s.Stats(); st.HookPanics != 1 || st.Panics != 0 {
		t.Errorf("stats %+v", st)
	}
	for r, want := range map[CookieResult]string{CookieNone: "none", CookieNew: "new", CookieValid: "valid", CookieInvalid: "invalid", CookieMalformed: "malformed"} {
		if r.String() != want {
			t.Errorf("%d.String() = %s", r, r.String())
		}
	}
}

// TestCookieExemptsFromRRL: a client that returns a valid server cookie
// (two steps over real UDP: get one, then send it) is not rate-limited;
// the same client without it, or with an invalid one, is; a slipped reply
// carries a fresh cookie, so a real resolver can upgrade.
func TestCookieExemptsFromRRL(t *testing.T) {
	v := mustBuild(t, testConfig())
	s := NewServer(func() *View { return v }, Options{
		Logger:  quietLogger(),
		RRL:     RRLOptions{Rate: 2, Slip: 2},
		Cookies: CookieOptions{Enabled: true},
	})
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatal(err)
	}
	defer shutdown(t, s)
	addr := pc.LocalAddr().String()
	cl := &dns.Client{Net: "udp", Timeout: 2 * time.Second}

	// Step 1: a client cookie alone.
	r, _, err := cl.Exchange(cookieQuery("host.example.com.", dns.TypeA, testClientCookie), addr)
	if err != nil {
		t.Fatal(err)
	}
	full := cookieOf(t, r)
	if len(full) != 24 {
		t.Fatalf("no server cookie: %v", r)
	}
	// Step 2: send it back, far above the rate.
	conn, err := cl.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := range 100 {
		q := cookieQuery("host.example.com.", dns.TypeA, full)
		if err := conn.WriteMsg(q); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		r, err := conn.ReadMsg()
		if err != nil {
			t.Fatalf("query %d with a valid cookie: %v", i, err)
		}
		if r.Id != q.Id || r.Truncated || len(r.Answer) != 1 {
			t.Fatalf("query %d with a valid cookie limited: %v", i, r)
		}
	}
	if st := s.Stats(); st.RRLDropped+st.RRLSlipped != 0 || st.CookiesValid != 100 {
		t.Fatalf("stats %+v", st)
	}

	// Without it (client cookie only), or with an invalid one, the same
	// client is limited: count with a raw socket, since drops are silent.
	bad := cat(testClientCookie, make([]byte, 16))
	for _, raw := range [][]byte{testClientCookie, bad} {
		before := s.Stats()
		c, err := net.Dial("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := cookieQuery("host.example.com.", dns.TypeA, raw).Pack()
		for range 40 {
			if _, err := c.Write(wire); err != nil {
				t.Fatal(err)
			}
		}
		var slipCookie []byte
		buf := make([]byte, 2048)
		for {
			_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			k, err := c.Read(buf)
			if err != nil {
				break
			}
			m := new(dns.Msg)
			if m.Unpack(buf[:k]) == nil && m.Truncated && len(m.Answer) == 0 {
				slipCookie = cookieOf(t, m)
			}
		}
		c.Close()
		after := s.Stats()
		if limited := (after.RRLDropped + after.RRLSlipped) - (before.RRLDropped + before.RRLSlipped); limited < 35 {
			t.Errorf("cookie %x: %d of 40 limited, want at least 35", raw, limited)
		}
		// The slipped reply's server cookie is valid: sending it back
		// exempts the client.
		if len(slipCookie) != 24 {
			t.Fatalf("cookie %x: slipped reply without a cookie", raw)
		}
		r, _, err := cl.Exchange(cookieQuery("host.example.com.", dns.TypeA, slipCookie), addr)
		if err != nil || r.Truncated || len(r.Answer) != 1 {
			t.Errorf("cookie from a slipped reply: %v %v", r, err)
		}
	}
}

// TestCookieHMACEqual: server cookies are compared with hmac.Equal
// (constant time), never with bytes.Equal or ==.
func TestCookieHMACEqual(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "cookie.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]int{}
	var verify *ast.FuncDecl
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if n.Name.Name == "verify" {
				verify = n
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					calls[id.Name+"."+sel.Sel.Name]++
				}
			}
		}
		return true
	})
	if verify == nil {
		t.Fatal("no verify function in cookie.go")
	}
	inVerify := 0
	ast.Inspect(verify, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "hmac" && sel.Sel.Name == "Equal" {
					inVerify++
				}
			}
		}
		// string(a) == string(b) would be a variable-time comparison.
		if b, ok := n.(*ast.BinaryExpr); ok && (b.Op == token.EQL || b.Op == token.NEQ) {
			for _, x := range []ast.Expr{b.X, b.Y} {
				if c, ok := x.(*ast.CallExpr); ok {
					if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "string" {
						t.Errorf("verify compares a string conversion with %s at %v", b.Op, fset.Position(b.Pos()))
					}
				}
			}
		}
		return true
	})
	if inVerify == 0 {
		t.Error("verify does not use hmac.Equal")
	}
	for _, banned := range []string{"bytes.Equal", "bytes.Compare", "slices.Equal"} {
		if calls[banned] > 0 {
			t.Errorf("cookie.go calls %s", banned)
		}
	}
}

func BenchmarkCookieValidate(b *testing.B) {
	clk := newFakeClock(rt0)
	j := newCookieJar(CookieOptions{Enabled: true, Now: clk.Now, Rand: newSeqRand()}, quietLogger())
	client := netip.MustParseAddr("192.0.2.1")
	opt := cookieQuery("host.example.com.", dns.TypeA, cat(testClientCookie, craft(0x11, testClientCookie, "192.0.2.1", rt0))).IsEdns0()
	if c := j.inspect(opt, client); c.result != CookieValid {
		b.Fatalf("result %s", c.result)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		j.inspect(opt, client)
	}
}

func BenchmarkCookieIssue(b *testing.B) {
	clk := newFakeClock(rt0)
	j := newCookieJar(CookieOptions{Enabled: true, Now: clk.Now, Rand: newSeqRand()}, quietLogger())
	client := netip.MustParseAddr("192.0.2.1")
	c := cookieIn{result: CookieNew}
	copy(c.client[:], testClientCookie)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp := &dns.Msg{Extra: []dns.RR{&dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}}}
		j.attach(resp, &c, client)
	}
}
