package e2e

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// rrlClock is a stopped clock that a test moves: the DNS defenses'
// token buckets refill only when it is advanced, so that the counts of a
// burst are exact whatever the machine's speed.
type rrlClock struct{ ns atomic.Int64 }

func newRRLClock() *rrlClock {
	c := &rrlClock{}
	c.ns.Store(time.Now().Truncate(time.Second).UnixNano())
	return c
}

func (c *rrlClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *rrlClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

// udpTally is what a burst of UDP queries got back.
type udpTally struct {
	sent, full, slipped int
	bytesIn, bytesOut   int
	slippedBytes        int
	queryLen            int
	lastCookie          []byte // the last server cookie seen
}

// udpBurst sends n copies of m to addr from one 127.0.0.1 socket, 100µs
// apart, and collects the replies until none came for quiet (or want
// replies arrived).
func udpBurst(t *testing.T, addr string, m *dns.Msg, n, want int, quiet time.Duration) udpTally {
	t.Helper()
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, raddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	q, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu  sync.Mutex
		got = udpTally{sent: n, bytesOut: n * len(q), queryLen: len(q)}
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			mu.Lock()
			replies := got.full + got.slipped
			mu.Unlock()
			if replies >= want {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(quiet))
			k, err := conn.Read(buf)
			if err != nil {
				return // quiet for long enough
			}
			r := new(dns.Msg)
			if r.Unpack(buf[:k]) != nil || r.Id != m.Id {
				continue
			}
			mu.Lock()
			got.bytesIn += k
			switch {
			case r.Truncated && len(r.Answer) == 0:
				got.slipped++
				got.slippedBytes += k
			case !r.Truncated && len(r.Answer) > 0:
				got.full++
			}
			if c := replyCookie(r); c != nil {
				got.lastCookie = c
			}
			mu.Unlock()
		}
	}()
	for range n {
		if _, err := conn.Write(q); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Microsecond)
	}
	<-done
	return got
}

// bigTXT is a query for the burst's name, with EDNS (1232 bytes) and, if
// cookie is set, a COOKIE option.
func bigTXT(cookie []byte) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("big.rrl.test.", dns.TypeTXT)
	m.Id = 0x5151
	m.RecursionDesired = false
	m.SetEdns0(1232, false)
	if cookie != nil {
		opt := m.IsEdns0()
		opt.Option = append(opt.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(cookie)})
	}
	return m
}

func replyCookie(r *dns.Msg) []byte {
	if opt := r.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if c, ok := o.(*dns.EDNS0_COOKIE); ok {
				b, _ := hex.DecodeString(c.Cookie)
				return b
			}
		}
	}
	return nil
}

// edgeMetrics reads an edge's /metrics from its admin listener and
// returns the samples by series.
func edgeMetrics(t *testing.T, e *testenv.Edge) map[string]float64 {
	t.Helper()
	resp, err := http.Get("http://" + e.Addrs().Admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/metrics: %s", resp.Status)
	}
	out := map[string]float64{}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		i := strings.LastIndexByte(line, ' ')
		if i < 0 {
			continue
		}
		v, err := strconv.ParseFloat(line[i+1:], 64)
		if err == nil {
			out[line[:i]] = v
		}
	}
	return out
}

// TestDNSReflectionDefenses runs two edges through the control plane, both
// with the production DNS defense defaults. Edge 0 also limits loopback
// clients (RRLLimitLoopback), so that this test's 127.0.0.1 client stands
// for a spoofed victim; edge 1 shows the default loopback exemption. Both
// run on a stopped clock (EdgeConfig.DNSDefense.Now), which the test
// advances to raise and clear the dns_rrl_active alarm without waiting.
func TestDNSReflectionDefenses(t *testing.T) {
	clock := newRRLClock()
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			cfg.DNSDefense.Now = clock.Now
			cfg.DNSDefense.RRLLimitLoopback = i == 0
			base := cfg.Tune
			cfg.Tune = func(o *edge.Options) {
				if base != nil {
					base(o)
				}
				o.ReportInterval = 50 * time.Millisecond // the alarm reaches the control plane quickly
			}
		},
	})
	zone, _ := env.CreateZone("rrl.test", nil)
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, nil)
	var rev uint64
	for i := range 5 {
		_, rev = env.CreateRecord(zone.ID, model.Record{Name: "big", Type: "TXT", Content: fmt.Sprintf("big-%d-%s", i, strings.Repeat("x", 190))})
	}
	env.WaitApplied(rev)
	e0, e1 := env.Edge(0), env.Edge(1)

	// The amplification a reflector would get without RRL: one 1232-byte
	// EDNS answer per 50-byte query.
	if m, err := e1.DNS().Exchange("udp", bigTXT(nil)); err != nil || len(m.Answer) != 5 || m.Truncated {
		t.Fatalf("big TXT: %v %v", m, err)
	}

	// 200 queries from one "victim" at one instant: edge 0 answers the
	// burst of 20; of the 180 limited responses every second one is a
	// minimal TC=1 reply and the others are dropped.
	burst := udpBurst(t, e0.Addrs().DNS, bigTXT(nil), 200, 110, 300*time.Millisecond)
	if burst.full != 20 || burst.slipped > 90 || burst.slipped < 80 {
		t.Fatalf("edge 0 burst: %+v, want 20 full and 90 slipped replies", burst)
	}
	// A slipped reply is no larger than its query (the bucket's burst
	// aside, the limited traffic does not amplify).
	if limitedOut := (burst.sent - burst.full) * burst.queryLen; burst.slippedBytes > limitedOut {
		t.Errorf("edge 0: %d bytes of slipped replies to %d bytes of limited queries", burst.slippedBytes, limitedOut)
	}
	m0 := edgeMetrics(t, e0)
	for series, want := range map[string]float64{
		"edge_dns_rrl_dropped_total":                 90,
		"edge_dns_rrl_slipped_total":                 90,
		"edge_dns_udp_shed_total":                    0,
		`edge_dns_cookies_total{result="new"}`:       0,
		`edge_dns_cookies_total{result="valid"}`:     0,
		`edge_dns_cookies_total{result="invalid"}`:   0,
		`edge_dns_cookies_total{result="malformed"}`: 0,
	} {
		if got, ok := m0[series]; !ok || got != want {
			t.Errorf("edge 0 %s = %v (present %v), want %v", series, got, ok, want)
		}
	}

	// Edge 1 exempts loopback: the same burst is answered in full.
	free := udpBurst(t, e1.Addrs().DNS, bigTXT(nil), 200, 200, 300*time.Millisecond)
	if free.full != 200 {
		t.Fatalf("edge 1 burst (loopback exempt): %+v", free)
	}
	ratio, ratioFree := float64(burst.bytesIn)/float64(burst.bytesOut), float64(free.bytesIn)/float64(free.bytesOut)
	t.Logf("200 queries of %d bytes: edge 0 sent back %d full + %d slipped replies, %d bytes (amplification %.2f); edge 1 (exempt) %d bytes (amplification %.2f)",
		burst.queryLen, burst.full, burst.slipped, burst.bytesIn, ratio, free.bytesIn, ratioFree)
	if ratio > ratioFree/5 {
		t.Errorf("amplification %.2f with RRL, %.2f without", ratio, ratioFree)
	}
	if m1 := edgeMetrics(t, e1); m1["edge_dns_rrl_dropped_total"] != 0 || m1["edge_dns_rrl_slipped_total"] != 0 {
		t.Errorf("edge 1 limited a loopback client: %v dropped, %v slipped", m1["edge_dns_rrl_dropped_total"], m1["edge_dns_rrl_slipped_total"])
	}

	// TCP is never limited, even with the bucket empty.
	if m, err := e0.DNS().Exchange("tcp", bigTXT(nil)); err != nil || len(m.Answer) != 5 {
		t.Fatalf("edge 0 over TCP: %v %v", m, err)
	}

	// A real resolver proves its address with a cookie: its client cookie
	// alone is limited like any query, but the slipped reply carries a
	// server cookie, and with it the resolver is answered in full.
	client := []byte{0xc0, 0x0c, 0x1e, 0x5e, 0xed, 0x00, 0x00, 0x01}
	two := udpBurst(t, e0.Addrs().DNS, bigTXT(client), 4, 2, 300*time.Millisecond)
	if two.full != 0 || two.slipped != 2 || len(two.lastCookie) != 24 || string(two.lastCookie[:8]) != string(client) {
		t.Fatalf("client cookie only: %+v", two)
	}
	valid := udpBurst(t, e0.Addrs().DNS, bigTXT(two.lastCookie), 30, 30, 300*time.Millisecond)
	if valid.full != 30 {
		t.Fatalf("with a valid server cookie: %+v, want 30 full answers", valid)
	}
	m0 = edgeMetrics(t, e0)
	if m0[`edge_dns_cookies_total{result="new"}`] != 4 || m0[`edge_dns_cookies_total{result="valid"}`] != 30 {
		t.Errorf("cookie counters: new %v valid %v, want 4 and 30", m0[`edge_dns_cookies_total{result="new"}`], m0[`edge_dns_cookies_total{result="valid"}`])
	}

	// dns_rrl_active: limiting every 5s for a minute raises it on edge 0
	// (and the control plane sees it); a minute without limiting clears it.
	alarmed := func(i int) bool { return slices.Contains(env.Edge(i).Status().Alarms, edge.AlarmDNSRRLActive) }
	if alarmed(0) {
		t.Fatal("dns_rrl_active after one burst")
	}
	for step := 1; step <= 12; step++ {
		clock.Advance(5 * time.Second)
		dropped := edgeMetrics(t, e0)["edge_dns_rrl_dropped_total"]
		udpBurst(t, e0.Addrs().DNS, bigTXT(nil), 25, 22, 100*time.Millisecond) // 20 answered, 5 limited
		env.Eventually("the burst limited", func() error {
			if d := edgeMetrics(t, e0)["edge_dns_rrl_dropped_total"]; d < dropped+2 {
				return fmt.Errorf("dropped %v -> %v", dropped, d)
			}
			return nil
		})
		if want := step == 12; alarmed(0) != want {
			t.Fatalf("after %ds of limiting: alarm %v, want %v", 5*step, alarmed(0), want)
		}
	}
	env.Eventually("the control plane sees dns_rrl_active", func() error {
		if st, ok := env.HubEdge(0); !ok || !slices.Contains(st.Alarms, edge.AlarmDNSRRLActive) {
			return fmt.Errorf("hub alarms of edge 0: %v", st.Alarms)
		}
		return nil
	})
	if alarmed(1) {
		t.Error("dns_rrl_active on edge 1, which never limited")
	}
	clock.Advance(61 * time.Second)
	if alarmed(0) {
		t.Fatal("dns_rrl_active a minute after limiting stopped")
	}
	env.Eventually("the control plane sees dns_rrl_active clear", func() error {
		if st, ok := env.HubEdge(0); !ok || slices.Contains(st.Alarms, edge.AlarmDNSRRLActive) {
			return fmt.Errorf("hub alarms of edge 0: %v", st.Alarms)
		}
		return nil
	})
}
