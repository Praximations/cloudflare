package dnsserver

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestRRLReplayMeasuredBurst replays the measured reflection: 5000 UDP
// queries from one socket for a large TXT RRset (a 44-byte query drew a
// 1174-byte answer, 26x the bytes in all, before RRL). With the edge's
// defaults the bytes sent back must be at most 1.5x the bytes received,
// full answers at most Rate + Rate x elapsed, and every other limited
// response a minimal TC=1 reply.
func TestRRLReplayMeasuredBurst(t *testing.T) {
	v := mustBuild(t, testConfig())
	s := newReplayServer(func() *View { return v })
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer shutdown(t, s)

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Room for every reply: the default holds a few hundred, and a reader
	// that a busy machine stops for some milliseconds would lose the rest.
	if err := c.(*net.UDPConn).SetReadBuffer(4 << 20); err != nil {
		t.Fatal(err)
	}
	q := queryEDNS("big.example.com.", dns.TypeTXT, 4096, false)
	q.Id = 7
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}

	const n = 5000
	var (
		mu                            sync.Mutex
		replies, bytes, full, slipped int
		badSlip                       int
		lastReply                     time.Time
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			k, err := c.Read(buf)
			if err != nil {
				return
			}
			m := new(dns.Msg)
			uerr := m.Unpack(buf[:k])
			mu.Lock()
			replies++
			bytes += k
			lastReply = time.Now()
			switch {
			case uerr != nil:
				badSlip++
			case len(m.Answer) > 0:
				full++
			default:
				slipped++
				// A slipped reply: TC=1, the query's ID and question, no
				// records but the OPT record.
				if !m.Truncated || m.Id != q.Id || len(m.Question) != 1 || m.Question[0] != q.Question[0] ||
					len(m.Ns) != 0 || len(m.Extra) != 1 || m.IsEdns0() == nil || m.Rcode != dns.RcodeSuccess {
					badSlip++
				}
			}
			mu.Unlock()
		}
	}()
	start := time.Now()
	for i := range n {
		if _, err := c.Write(wire); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if i%200 == 199 {
			time.Sleep(2 * time.Millisecond) // stay within the socket buffers
		}
	}
	sent := time.Since(start)
	<-done

	mu.Lock()
	defer mu.Unlock()
	elapsed := lastReply.Sub(start)
	reqBytes := n * len(wire)
	ratio := float64(bytes) / float64(reqBytes)
	dropped, slippedSrv := rrlCounts(s)
	t.Logf("%d queries of %d bytes sent in %v; %d replies (%d full, %d slipped), %d bytes back: ratio %.3f (was 26.2 without RRL); server: %d dropped, %d slipped",
		n, len(wire), sent.Round(time.Millisecond), replies, full, slipped, bytes, ratio, dropped, slippedSrv)
	if ratio > 1.5 {
		t.Fatalf("response bytes / request bytes = %.2f, want <= 1.5", ratio)
	}
	if maxFull := replayRate + int(float64(replayRate)*elapsed.Seconds()) + 1; full > maxFull {
		t.Errorf("%d full answers in %v, want at most Rate + Rate x elapsed = %d", full, elapsed, maxFull)
	}
	if full == 0 {
		t.Error("no full answer: the burst allowance was not served")
	}
	limited := dropped + slippedSrv
	if limited == 0 || slippedSrv*2 < limited-1 || slippedSrv*2 > limited+1 {
		t.Errorf("server slipped %d of %d limited responses, want half (slip %d)", slippedSrv, limited, replaySlip)
	}
	if badSlip != 0 {
		t.Errorf("%d replies without answers are not minimal TC=1 replies", badSlip)
	}
	// Loopback UDP may lose a few replies; nearly every slipped reply
	// arrives.
	if uint64(slipped) > slippedSrv || float64(slipped) < 0.95*float64(slippedSrv) {
		t.Errorf("client saw %d slipped replies, server sent %d", slipped, slippedSrv)
	}
}

// TestRRLReplayBurstTCP: the same burst over TCP is answered in full,
// every time: TCP is never limited.
func TestRRLReplayBurstTCP(t *testing.T) {
	v := mustBuild(t, testConfig())
	s := newReplayServer(func() *View { return v })
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer shutdown(t, s)

	q := queryEDNS("big.example.com.", dns.TypeTXT, 4096, false)
	const (
		n       = 5000
		perConn = 100 // the server serves at most 128 queries per connection
	)
	full := 0
	cl := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
	for sent := 0; sent < n; sent += perConn {
		conn, err := cl.Dial(ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		for i := range perConn {
			q.Id = uint16(sent + i)
			if err := conn.WriteMsg(q); err != nil {
				t.Fatal(err)
			}
		}
		for range perConn {
			r, err := conn.ReadMsg()
			if err != nil {
				t.Fatal(err)
			}
			if !r.Truncated && len(r.Answer) == bigTXTCount {
				full++
			}
		}
		conn.Close()
	}
	if full != n {
		t.Errorf("%d of %d TCP queries answered in full", full, n)
	}
	if d, sl := rrlCounts(s); d != 0 || sl != 0 {
		t.Errorf("RRL limited TCP: %d dropped, %d slipped", d, sl)
	}
}
