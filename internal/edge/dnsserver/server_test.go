package dnsserver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeWriter is a dns.ResponseWriter that records the written message.
type fakeWriter struct {
	local, remote net.Addr
	msg           *dns.Msg
	writes        int
}

func (f *fakeWriter) LocalAddr() net.Addr  { return f.local }
func (f *fakeWriter) RemoteAddr() net.Addr { return f.remote }
func (f *fakeWriter) WriteMsg(m *dns.Msg) error {
	f.msg = m
	f.writes++
	return nil
}
func (f *fakeWriter) Write(b []byte) (int, error) { return len(b), nil }
func (f *fakeWriter) Close() error                { return nil }
func (f *fakeWriter) TsigStatus() error           { return nil }
func (f *fakeWriter) TsigTimersOnly(bool)         {}
func (f *fakeWriter) Hijack()                     {}

var (
	udpAddr = &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
	tcpAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
)

func TestServeDNS(t *testing.T) {
	v := mustBuild(t, testConfig())

	tests := []struct {
		name      string
		view      func() *View
		w         *fakeWriter
		req       *dns.Msg
		rcode     int
		answers   int // -1: don't check
		truncated bool
	}{
		{name: "answers from view", view: func() *View { return v }, w: &fakeWriter{local: udpAddr, remote: udpAddr},
			req: query("host.example.com.", dns.TypeA), answers: 1},
		{name: "nil view callback refuses", view: nil, w: &fakeWriter{local: udpAddr},
			req: query("host.example.com.", dns.TypeA), rcode: dns.RcodeRefused},
		{name: "nil view refuses", view: func() *View { return nil }, w: &fakeWriter{local: udpAddr},
			req: query("host.example.com.", dns.TypeA), rcode: dns.RcodeRefused},
		{name: "panic becomes SERVFAIL", view: func() *View { panic("boom") }, w: &fakeWriter{local: udpAddr},
			req: query("host.example.com.", dns.TypeA), rcode: dns.RcodeServerFailure},
		{name: "panic with nil request", view: func() *View { panic("boom") }, w: &fakeWriter{local: udpAddr},
			req: nil, rcode: dns.RcodeServerFailure},
		{name: "UDP truncates", view: func() *View { return v }, w: &fakeWriter{local: udpAddr, remote: udpAddr},
			req: query("big.example.com.", dns.TypeTXT), answers: -1, truncated: true},
		{name: "TCP by local address", view: func() *View { return v }, w: &fakeWriter{local: tcpAddr, remote: tcpAddr},
			req: query("big.example.com.", dns.TypeTXT), answers: bigTXTCount},
		{name: "TCP by remote address", view: func() *View { return v }, w: &fakeWriter{remote: tcpAddr},
			req: query("big.example.com.", dns.TypeTXT), answers: bigTXTCount},
		{name: "no addresses means UDP", view: func() *View { return v }, w: &fakeWriter{},
			req: query("big.example.com.", dns.TypeTXT), answers: -1, truncated: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewServer(tt.view, Options{Logger: quietLogger()})
			s.ServeDNS(tt.w, tt.req)
			if tt.w.writes != 1 || tt.w.msg == nil {
				t.Fatalf("writes = %d", tt.w.writes)
			}
			m := tt.w.msg
			if m.Rcode != tt.rcode {
				t.Errorf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[tt.rcode])
			}
			if !m.Response {
				t.Error("QR not set")
			}
			if tt.req != nil && m.Id != tt.req.Id {
				t.Errorf("id %d, want %d", m.Id, tt.req.Id)
			}
			if tt.answers >= 0 && len(m.Answer) != tt.answers {
				t.Errorf("answers %d, want %d", len(m.Answer), tt.answers)
			}
			if m.Truncated != tt.truncated {
				t.Errorf("TC %v, want %v", m.Truncated, tt.truncated)
			}
			if _, err := m.Pack(); err != nil {
				t.Errorf("pack: %v", err)
			}
		})
	}
}

func listen(t *testing.T) (net.PacketConn, net.Listener) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		pc.Close()
		t.Fatalf("listen tcp: %v", err)
	}
	return pc, ln
}

func shutdown(t *testing.T, s *Server) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
}

func TestServerIntegration(t *testing.T) {
	var cur atomic.Pointer[View]
	cur.Store(mustBuild(t, testConfig()))
	s := NewServer(cur.Load, Options{Logger: quietLogger()})
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatalf("Start: %v", err)
	}
	udpAddr, tcpAddr := pc.LocalAddr().String(), ln.Addr().String()
	udp := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
	tcp := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}

	t.Run("UDP answer", func(t *testing.T) {
		r, _, err := udp.Exchange(query("Host.Example.com.", dns.TypeA), udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode != dns.RcodeSuccess || !r.Authoritative || len(r.Answer) != 1 || r.Question[0].Name != "Host.Example.com." {
			t.Errorf("unexpected response: %v", r)
		}
	})
	t.Run("UDP NXDOMAIN", func(t *testing.T) {
		r, _, err := udp.Exchange(query("nope.example.com.", dns.TypeA), udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode != dns.RcodeNameError || len(r.Ns) != 1 || r.Ns[0].Header().Ttl != 300 {
			t.Errorf("unexpected response: %v", r)
		}
	})
	t.Run("UDP truncation without EDNS", func(t *testing.T) {
		r, _, err := udp.Exchange(query("big.example.com.", dns.TypeTXT), udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if !r.Truncated || len(r.Answer) >= bigTXTCount {
			t.Errorf("TC=%v answers=%d", r.Truncated, len(r.Answer))
		}
	})
	t.Run("UDP truncation with EDNS", func(t *testing.T) {
		r, _, err := udp.Exchange(queryEDNS("big.example.com.", dns.TypeTXT, 4096, false), udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		r.Compress = true // as sent by the server
		wire, _ := r.Pack()
		if !r.Truncated || len(wire) > ednsUDPSize || r.IsEdns0() == nil || r.IsEdns0().UDPSize() != ednsUDPSize {
			t.Errorf("TC=%v size=%d opt=%v", r.Truncated, len(wire), r.IsEdns0())
		}
	})
	t.Run("TCP full answer", func(t *testing.T) {
		r, _, err := tcp.Exchange(query("big.example.com.", dns.TypeTXT), tcpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if r.Truncated || len(r.Answer) != bigTXTCount {
			t.Errorf("TC=%v answers=%d", r.Truncated, len(r.Answer))
		}
	})
	t.Run("TCP pipelined queries on one connection", func(t *testing.T) {
		conn, err := tcp.Dial(tcpAddr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for _, name := range []string{"host.example.com.", "mail.example.com.", "alias.example.com."} {
			q := query(name, dns.TypeA)
			if err := conn.WriteMsg(q); err != nil {
				t.Fatal(err)
			}
			r, err := conn.ReadMsg()
			if err != nil {
				t.Fatal(err)
			}
			if r.Id != q.Id || r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
				t.Errorf("%s: %v", name, r)
			}
		}
	})
	t.Run("BADVERS over the wire", func(t *testing.T) {
		q := queryEDNS("host.example.com.", dns.TypeA, 1232, false)
		q.IsEdns0().SetVersion(1)
		r, _, err := udp.Exchange(q, udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode != dns.RcodeBadVers {
			t.Errorf("rcode %d, want BADVERS", r.Rcode)
		}
	})
	t.Run("view swap takes effect", func(t *testing.T) {
		old := cur.Swap(nil)
		defer cur.Store(old)
		r, _, err := udp.Exchange(query("host.example.com.", dns.TypeA), udpAddr)
		if err != nil {
			t.Fatal(err)
		}
		if r.Rcode != dns.RcodeRefused {
			t.Errorf("rcode %s, want REFUSED", dns.RcodeToString[r.Rcode])
		}
	})

	shutdown(t, s)
	if c, err := net.DialTimeout("tcp", tcpAddr, time.Second); err == nil {
		c.Close()
		t.Error("TCP listener still accepting after Shutdown")
	}
	// Shutdown is idempotent.
	shutdown(t, s)
}

func TestServerLifecycle(t *testing.T) {
	newS := func() *Server { return NewServer(func() *View { return nil }, Options{Logger: quietLogger()}) }

	t.Run("no listeners", func(t *testing.T) {
		if err := newS().Start(nil, nil); err == nil {
			t.Error("Start(nil, nil) succeeded")
		}
	})
	t.Run("start twice", func(t *testing.T) {
		s := newS()
		pc, ln := listen(t)
		if err := s.Start(pc, ln); err != nil {
			t.Fatal(err)
		}
		defer shutdown(t, s)
		pc2, ln2 := listen(t)
		defer pc2.Close()
		defer ln2.Close()
		if err := s.Start(pc2, ln2); err == nil {
			t.Error("second Start succeeded")
		}
	})
	t.Run("shutdown before start", func(t *testing.T) {
		s := newS()
		shutdown(t, s)
		pc, ln := listen(t)
		defer pc.Close()
		defer ln.Close()
		if err := s.Start(pc, ln); err == nil {
			t.Error("Start after Shutdown succeeded")
		}
	})
	t.Run("UDP only", func(t *testing.T) {
		s := newS()
		pc, ln := listen(t)
		ln.Close()
		if err := s.Start(pc, nil); err != nil {
			t.Fatal(err)
		}
		r, _, err := (&dns.Client{Net: "udp", Timeout: 5 * time.Second}).Exchange(query("x.example.com.", dns.TypeA), pc.LocalAddr().String())
		if err != nil || r.Rcode != dns.RcodeRefused {
			t.Errorf("r=%v err=%v", r, err)
		}
		shutdown(t, s)
	})
	t.Run("TCP only", func(t *testing.T) {
		s := newS()
		pc, ln := listen(t)
		pc.Close()
		if err := s.Start(nil, ln); err != nil {
			t.Fatal(err)
		}
		r, _, err := (&dns.Client{Net: "tcp", Timeout: 5 * time.Second}).Exchange(query("x.example.com.", dns.TypeA), ln.Addr().String())
		if err != nil || r.Rcode != dns.RcodeRefused {
			t.Errorf("r=%v err=%v", r, err)
		}
		shutdown(t, s)
	})
	t.Run("failed start closes listeners", func(t *testing.T) {
		s := newS()
		pc, ln := listen(t)
		pc.Close() // a closed UDP socket cannot be activated
		if err := s.Start(pc, ln); err == nil {
			shutdown(t, s)
			t.Fatal("Start with a closed UDP socket succeeded")
		}
		if c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
			c.Close()
			t.Error("TCP listener left open after failed Start")
		}
		shutdown(t, s) // still safe
	})
	t.Run("shutdown waits for in-flight TCP connections", func(t *testing.T) {
		s := newS()
		pc, ln := listen(t)
		if err := s.Start(pc, ln); err != nil {
			t.Fatal(err)
		}
		// An idle client connection must not block Shutdown.
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		done := make(chan struct{})
		go func() { shutdown(t, s); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Shutdown hung on an idle TCP connection")
		}
	})
}

func TestLimitListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := newLimitListener(inner, 1)
	defer ll.Close()

	c1, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	a1, err := ll.Accept()
	if err != nil {
		t.Fatal(err)
	}

	c2, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		a, err := ll.Accept()
		if err == nil {
			accepted <- a
		}
		close(accepted)
	}()
	select {
	case <-accepted:
		t.Fatal("second connection accepted beyond the limit")
	case <-time.After(50 * time.Millisecond):
	}
	a1.Close()
	a1.Close() // double close releases once
	select {
	case a2, ok := <-accepted:
		if !ok {
			t.Fatal("Accept failed")
		}
		a2.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("slot not released on Close")
	}

	// Close unblocks a waiting Accept.
	held, err := net.Dial("tcp", inner.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	a3, err := ll.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer a3.Close()
	errc := make(chan error, 1)
	go func() {
		_, err := ll.Accept()
		errc <- err
	}()
	time.Sleep(20 * time.Millisecond)
	ll.Close()
	select {
	case err := <-errc:
		if err == nil {
			t.Error("Accept after Close succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not unblock Accept")
	}
}

// panicWriter panics on its first WriteMsg: a fault while answering from a
// View that was already chosen.
type panicWriter struct {
	fakeWriter
	panicked bool
	entered  chan struct{} // closed when the first WriteMsg starts
	release  chan struct{} // the first WriteMsg waits for it
}

func (p *panicWriter) WriteMsg(m *dns.Msg) error {
	if !p.panicked {
		p.panicked = true
		close(p.entered)
		<-p.release
		panic("write fault")
	}
	return p.fakeWriter.WriteMsg(m)
}

// A recovered panic is charged to the View that answered the query, even
// when the server has moved on to another View in the meantime; the
// Server's counters cover every View.
func TestViewStats(t *testing.T) {
	v1, v2 := mustBuild(t, testConfig()), mustBuild(t, testConfig())
	var cur atomic.Pointer[View]
	cur.Store(v1)
	s := NewServer(cur.Load, Options{Logger: quietLogger()})

	s.ServeDNS(&fakeWriter{local: udpAddr}, query("host.example.com.", dns.TypeA))
	w := &panicWriter{fakeWriter: fakeWriter{local: udpAddr}, entered: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ServeDNS(w, query("host.example.com.", dns.TypeA))
	}()
	<-w.entered
	cur.Store(v2) // swapped while the query on v1 is still being answered
	s.ServeDNS(&fakeWriter{local: udpAddr}, query("host.example.com.", dns.TypeA))
	close(w.release)
	<-done

	if w.msg == nil || w.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("panicked query answered %v, want SERVFAIL", w.msg)
	}
	if got, want := v1.Stats(), (ViewStats{Queries: 2, Panics: 1}); got != want {
		t.Errorf("v1 stats %+v, want %+v", got, want)
	}
	if got, want := v2.Stats(), (ViewStats{Queries: 1}); got != want {
		t.Errorf("v2 stats %+v, want %+v", got, want)
	}
	if got := s.Stats(); got.Queries != 3 || got.Panics != 1 {
		t.Errorf("server stats %+v, want 3 queries and 1 panic", got)
	}
	if (*View)(nil).Stats() != (ViewStats{}) {
		t.Error("nil View stats not zero")
	}

	// A panic before any View was chosen is the Server's alone.
	s2 := NewServer(func() *View { panic("boom") }, Options{Logger: quietLogger()})
	s2.ServeDNS(&fakeWriter{local: udpAddr}, query("host.example.com.", dns.TypeA))
	if s2.Stats().Panics != 1 || v1.Stats().Panics != 1 || v2.Stats().Panics != 0 {
		t.Error("a panic in the view callback was charged to a View")
	}
}
