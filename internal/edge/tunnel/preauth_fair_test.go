package tunnel

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// This file uses only API that predates fair eviction (the pre-auth bounds
// of the former registry), so it also runs against it: there the floods
// below keep the connector out for at least PreAuthTimeout.

// floodAttachBound is how soon a connector must attach during a flood.
const floodAttachBound = 2 * time.Second

// flood is a set of holders: each keeps one idle connection open and
// redials as soon as the edge closes it (20ms later if the edge closed it
// at once, so a refused holder does not spin), until stop.
type flood struct {
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	mu      sync.Mutex
	open    map[net.Conn]struct{}
	redials atomic.Int64
}

// startFlood runs n holders per dial function; it is stopped (every
// holder gone) at the end of the test, before the edge closes.
func startFlood(t *testing.T, dials []func(context.Context) (net.Conn, error), n int) *flood {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &flood{ctx: ctx, cancel: cancel, open: map[net.Conn]struct{}{}}
	for _, dial := range dials {
		for range n {
			f.wg.Add(1)
			go f.hold(dial)
		}
	}
	t.Cleanup(f.stop)
	return f
}

func (f *flood) hold(dial func(context.Context) (net.Conn, error)) {
	defer f.wg.Done()
	for f.ctx.Err() == nil {
		c, err := dial(f.ctx)
		if err != nil {
			f.pause(20 * time.Millisecond)
			continue
		}
		f.mu.Lock()
		f.open[c] = struct{}{}
		f.mu.Unlock()
		if f.ctx.Err() != nil { // stop may have closed the others already
			_ = c.Close()
		}
		start := time.Now()
		_, _ = c.Read(make([]byte, 1)) // idle: returns once the edge closes it
		f.mu.Lock()
		delete(f.open, c)
		f.mu.Unlock()
		_ = c.Close()
		f.redials.Add(1)
		if time.Since(start) < 50*time.Millisecond {
			f.pause(20 * time.Millisecond)
		}
	}
}

func (f *flood) pause(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-f.ctx.Done():
	}
}

func (f *flood) stop() {
	f.cancel()
	f.mu.Lock()
	for c := range f.open {
		_ = c.Close()
	}
	f.mu.Unlock()
	f.wg.Wait()
}

// checkPreAuthBounds fails the test if the pre-auth slots in use exceed
// max overall or perIP for one address.
func checkPreAuthBounds(t *testing.T, r *Registry, max, perIP int) {
	t.Helper()
	n, per := preAuthSlots(r)
	if n > max {
		t.Fatalf("%d pre-auth slots in use, max %d", n, max)
	}
	for k, v := range per {
		if v > perIP {
			t.Fatalf("%s holds %d pre-auth slots, max %d", k, v, perIP)
		}
	}
}

// TestPreAuthFloodIPv4 (CG-F3): 64 IPv4 addresses hold all 256 pre-auth
// slots with idle connections (4 each, PreAuthPerIP), each redialled as
// soon as the edge closes it. A connector from another address attaches
// within floodAttachBound, and the bounds hold throughout.
func TestPreAuthFloodIPv4(t *testing.T) {
	const id, secret, max, perIP = "tn_flood_v4", "s", 256, 4
	var log refusalLog
	e := startEdgeWith(t, "127.0.0.1:0", Options{PreAuthTimeout: 5 * time.Second, PreAuthMax: max, PreAuthPerIP: perIP, OnRefuse: log.add}, nil, tun(id, secret))
	var dials []func(context.Context) (net.Conn, error)
	for i := range 64 {
		d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(2+i))}}
		dials = append(dials, func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", e.addr) })
	}
	f := startFlood(t, dials, perIP)
	waitFor(t, "the flood to hold every pre-auth slot", func() bool { n, _ := preAuthSlots(e.r); return n == max })
	checkPreAuthBounds(t, e.r, max, perIP)

	start := time.Now()
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: "http://127.0.0.1:1"})
	for !connected(e, id)() {
		checkPreAuthBounds(t, e.r, max, perIP)
		if time.Since(start) > floodAttachBound {
			n, _ := preAuthSlots(e.r)
			t.Fatalf("the connector did not attach within %v of a flood holding %d of %d pre-auth slots from 64 addresses (%d redials)", floodAttachBound, n, max, f.redials.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("attached after %v", time.Since(start))
	checkPreAuthBounds(t, e.r, max, perIP)
	if !slices.Contains(log.get(), "preauth_evicted") {
		t.Errorf("no eviction reported (refusals %d)", len(log.get()))
	}
}

// TestPreAuthFloodExempt (tunnel-preauth-exempt-unevictable): one address
// in an exempt prefix (a CGNAT range, say: no per-address bound) holds all
// 256 pre-auth slots with idle connections, more holders than slots
// redialling as soon as the edge closes one. A connector from another
// address attaches within floodAttachBound, and PreAuthMax holds.
func TestPreAuthFloodExempt(t *testing.T) {
	const id, secret, max = "tn_flood_exempt", "s", 256
	var log refusalLog
	exempt := []netip.Prefix{netip.MustParsePrefix("127.9.0.0/16")}
	e := startEdgeWith(t, "127.0.0.1:0", Options{PreAuthTimeout: 5 * time.Second, PreAuthMax: max, PreAuthPerIP: 4, PreAuthExempt: exempt, OnRefuse: log.add}, nil, tun(id, secret))
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 9, 0, 1)}}
	f := startFlood(t, []func(context.Context) (net.Conn, error){func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", e.addr) }}, max+20)
	waitFor(t, "the flood to hold every pre-auth slot", func() bool { n, _ := preAuthSlots(e.r); return n == max })
	checkPreAuthBounds(t, e.r, max, max)

	start := time.Now()
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: "http://127.0.0.1:1"})
	for !connected(e, id)() {
		checkPreAuthBounds(t, e.r, max, max)
		if time.Since(start) > floodAttachBound {
			n, _ := preAuthSlots(e.r)
			t.Fatalf("the connector did not attach within %v of a flood holding %d of %d pre-auth slots from one exempt address (%d redials)", floodAttachBound, n, max, f.redials.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("attached after %v", time.Since(start))
	checkPreAuthBounds(t, e.r, max, max)
	if !slices.Contains(log.get(), "preauth_evicted") {
		t.Errorf("no eviction reported (refusals %d)", len(log.get()))
	}
}

// TestPreAuthFloodIPv6 (CG-F3): 16 IPv6 /48s hold all 256 pre-auth slots
// (16 each, from four /64s of 4), redialling as soon as the edge closes a
// connection. A connector from another /48 authenticates and registers
// within floodAttachBound. The connections are pipes that report the
// addresses (the loopback interface has one IPv6 address).
func TestPreAuthFloodIPv6(t *testing.T) {
	const id, secret, max, perIP = "tn_flood_v6", "s", 256, 4
	var log refusalLog
	r := NewRegistry(Options{Logger: quietLogger(), TLSConfig: serverTLS(), PreAuthTimeout: 5 * time.Second, PreAuthMax: max, PreAuthPerIP: perIP, OnRefuse: log.add})
	r.Update([]edgeconfig.Tunnel{tun(id, secret)})
	ln := newPipeListener()
	serve := make(chan error, 1)
	go func() { serve <- r.Serve(ln) }()
	t.Cleanup(func() { _ = r.Close(); <-serve })

	pipeDial := func(addr string) func(context.Context) (net.Conn, error) {
		remote := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))
		return func(ctx context.Context) (net.Conn, error) {
			server, client := net.Pipe()
			select {
			case ln.conns <- addrConn{Conn: server, remote: remote}:
				return client, nil
			case <-ctx.Done():
			case <-ln.done:
			}
			_ = server.Close()
			_ = client.Close()
			return nil, net.ErrClosed
		}
	}
	var dials []func(context.Context) (net.Conn, error)
	for p := range 16 {
		for s := range 4 {
			dials = append(dials, pipeDial(fmt.Sprintf("[2001:db8:%x:%x::1]:1000", p+1, s)))
		}
	}
	f := startFlood(t, dials, perIP)
	waitFor(t, "the flood to hold every pre-auth slot", func() bool { n, _ := preAuthSlots(r); return n == max })
	checkPreAuthBounds(t, r, max, perIP)

	start := time.Now()
	dial := pipeDial("[2001:db8:ffff::1]:1000")
	attached := false
	for !attached {
		if time.Since(start) > floodAttachBound {
			n, _ := preAuthSlots(r)
			t.Fatalf("no connector authenticated within %v of a flood holding %d of %d pre-auth slots from 16 /48s (%d redials)", floodAttachBound, n, max, f.redials.Load())
		}
		attached = attachPipe(t, dial, id, secret)
		checkPreAuthBounds(t, r, max, perIP)
		if !attached {
			time.Sleep(10 * time.Millisecond)
		}
	}
	waitFor(t, "the connection to register", func() bool { p := r.pool(id); return p != nil && len(p.conns) == 1 })
	t.Logf("attached after %v", time.Since(start))
	if !slices.Contains(log.get(), "preauth_evicted") {
		t.Errorf("no eviction reported (refusals %d)", len(log.get()))
	}
}

// attachPipe runs the connector side of the protocol over a dialled pipe:
// TLS, hello, then the HTTP/2 server's preface. It reports whether the
// edge accepted the hello; the connection stays open until the test ends.
func attachPipe(t *testing.T, dial func(context.Context) (net.Conn, error), id, secret string) bool {
	t.Helper()
	raw, err := dial(context.Background())
	if err != nil {
		return false
	}
	tc := tls.Client(raw, &tls.Config{ServerName: edgeName, RootCAs: edgeCert().pool, NextProtos: []string{ALPN}})
	_ = tc.SetDeadline(time.Now().Add(floodAttachBound))
	ok := tc.Handshake() == nil
	if ok {
		_, err = io.WriteString(tc, helloLine(id, secret)+"\n")
		ok = err == nil
	}
	if ok {
		line, err := readLine(tc, maxHelloSize)
		ok = err == nil && string(line) == `{"ok":true}`
	}
	if !ok {
		_ = raw.Close()
		return false
	}
	_ = tc.SetDeadline(time.Time{})
	t.Cleanup(func() { _ = raw.Close() })
	fakeH2Server(t, tc)
	return true
}

// closedPipe reports whether the other end of the pipe c was closed.
func closedPipe(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	_ = c.SetReadDeadline(time.Time{})
	return err != nil && !isTimeout(err)
}

// TestPreAuthOnRefuseBeforeReset: OnRefuse runs before the refused (or
// evicted) connection is reset, so a client that saw the reset finds the
// refusal counted (the cause of TestPreAuthGlobal's flakes).
func TestPreAuthOnRefuseBeforeReset(t *testing.T) {
	var watch net.Conn // the client end the next refusal must find open
	var seen []bool
	o := Options{Logger: quietLogger(), PreAuthMax: 2, PreAuthPerIP: 1, OnRefuse: func(string, netip.Prefix) {
		seen = append(seen, !closedPipe(watch))
	}}
	r := NewRegistry(o)
	defer r.Close()
	dial := func(addr string) net.Conn {
		server, client := net.Pipe()
		t.Cleanup(func() { _ = client.Close() })
		watch = client
		r.admit(addrConn{Conn: server, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))})
		return client
	}
	dial("192.0.2.1:1000")
	dial("192.0.2.1:1001") // per_ip
	dial("192.0.2.2:1000")
	dial("192.0.2.3:1000") // global
	if !slices.Equal(seen, []bool{true, true}) {
		t.Fatalf("connection open when OnRefuse ran: %v, want [true true]", seen)
	}
	// Eviction: the victim is still open when OnRefuse runs.
	r2 := NewRegistry(Options{Logger: quietLogger(), PreAuthMax: 2, PreAuthPerIP: 2, OnRefuse: func(string, netip.Prefix) {
		seen = append(seen, !closedPipe(watch))
	}})
	defer r2.Close()
	server, victim := net.Pipe()
	defer victim.Close()
	r2.admit(addrConn{Conn: server, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1000"))})
	server2, other := net.Pipe()
	defer other.Close()
	r2.admit(addrConn{Conn: server2, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:1001"))})
	watch, seen = victim, nil
	server3, c3 := net.Pipe()
	defer c3.Close()
	if _, ok := r2.admit(addrConn{Conn: server3, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.2:1000"))}); !ok {
		t.Fatal("no eviction")
	}
	if !slices.Equal(seen, []bool{true}) || !closedPipe(victim) {
		t.Fatalf("victim open when OnRefuse ran: %v; closed after: %v", seen, closedPipe(victim))
	}
}
