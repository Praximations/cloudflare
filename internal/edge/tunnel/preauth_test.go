package tunnel

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// refusalLog records OnRefuse reasons and keys.
type refusalLog struct {
	mu      sync.Mutex
	reasons []string
	keys    []netip.Prefix
}

func (l *refusalLog) add(reason string, key netip.Prefix) {
	l.mu.Lock()
	l.reasons = append(l.reasons, reason)
	l.keys = append(l.keys, key)
	l.mu.Unlock()
}

func (l *refusalLog) getKeys() []netip.Prefix {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.keys)
}

func (l *refusalLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.reasons)
}

// held reports whether the edge keeps c open (in its handshake) for the
// next 150ms; false if it closes or resets it.
func held(t *testing.T, c net.Conn) bool {
	t.Helper()
	if c == nil {
		return false
	}
	_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	_ = c.SetReadDeadline(time.Time{})
	return isTimeout(err)
}

// preAuthSlots returns the pre-auth slots in use, overall and per address.
func preAuthSlots(r *Registry) (int, map[string]int) {
	r.preMu.Lock()
	defer r.preMu.Unlock()
	per := map[string]int{}
	for k, n := range r.preByKey {
		per[k.String()] = n
	}
	return len(r.hsSem), per
}

func TestPreAuthPerIP(t *testing.T) {
	var log refusalLog
	e := startEdge(t, Options{PreAuthTimeout: 5 * time.Second, PreAuthPerIP: 2, OnRefuse: log.add})
	a1 := dialFrom(t, e.addr, "127.0.0.2")
	a2 := dialFrom(t, e.addr, "127.0.0.2")
	waitFor(t, "two pre-auth connections", func() bool { n, _ := preAuthSlots(e.r); return n == 2 })
	a3 := dialFrom(t, e.addr, "127.0.0.2")
	if held(t, a3) {
		t.Fatal("a third pre-auth connection from one address was kept")
	}
	b1 := dialFrom(t, e.addr, "127.0.0.3")
	if !held(t, b1) || !held(t, a1) || !held(t, a2) {
		t.Fatal("a connection within the per-address bound was closed")
	}
	if got := log.get(); !slices.Equal(got, []string{RefusedPreAuthPerIP}) {
		t.Fatalf("OnRefuse reasons %q, want [%s]", got, RefusedPreAuthPerIP)
	}
	if got := log.getKeys(); got[0] != netip.MustParsePrefix("127.0.0.2/32") {
		t.Fatalf("OnRefuse keys %v, want 127.0.0.2/32", got)
	}
	if _, per := preAuthSlots(e.r); per["127.0.0.2/32"] != 2 || per["127.0.0.3/32"] != 1 {
		t.Fatalf("pre-auth slots per address %v", per)
	}
	// A client that gives up frees its slot.
	_ = a1.Close()
	waitFor(t, "the closed connection's slot", func() bool { _, per := preAuthSlots(e.r); return per["127.0.0.2/32"] == 1 })
	if a4 := dialFrom(t, e.addr, "127.0.0.2"); !held(t, a4) {
		t.Fatal("a connection was refused after a slot of its address was freed")
	}
}

func TestPreAuthGlobal(t *testing.T) {
	var log refusalLog
	e := startEdge(t, Options{PreAuthTimeout: 5 * time.Second, PreAuthMax: 3, PreAuthPerIP: 100, OnRefuse: log.add})
	var cs []net.Conn
	for i := range 3 {
		cs = append(cs, dialFrom(t, e.addr, fmt.Sprintf("127.0.0.%d", 2+i)))
	}
	waitFor(t, "three pre-auth connections", func() bool { n, _ := preAuthSlots(e.r); return n == 3 })
	if extra := dialFrom(t, e.addr, "127.0.0.9"); held(t, extra) {
		t.Fatal("a pre-auth connection over PreAuthMax was kept")
	}
	if got := log.get(); !slices.Equal(got, []string{RefusedPreAuthGlobal}) {
		t.Fatalf("OnRefuse reasons %q, want [%s]", got, RefusedPreAuthGlobal)
	}
	for _, c := range cs {
		if !held(t, c) {
			t.Fatal("a connection within PreAuthMax was closed")
		}
	}
	_ = cs[0].Close()
	waitFor(t, "the closed connection's slot", func() bool { n, _ := preAuthSlots(e.r); return n == 2 })
	if c := dialFrom(t, e.addr, "127.0.0.9"); !held(t, c) {
		t.Fatal("a connection was refused after a slot was freed")
	}
}

// TestPreAuthTimeout: PreAuthTimeout alone bounds the handshake, and an
// authenticated connection gives its slot back.
func TestPreAuthTimeout(t *testing.T) {
	const id, secret, timeout = "tn_pre", "s", 300 * time.Millisecond
	r := NewRegistry(Options{Logger: quietLogger(), TLSConfig: serverTLS(), PreAuthTimeout: timeout})
	r.Update([]edgeconfig.Tunnel{tun(id, secret)})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &testEdge{r: r, addr: ln.Addr().String(), serve: make(chan error, 1)}
	go func() { e.serve <- r.Serve(ln) }()
	t.Cleanup(func() { _ = r.Close() })

	start := time.Now()
	silent, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	assertCutOff(t, silent, start, timeout)

	start = time.Now()
	tc := dialTLS(t, e.addr, ALPN)
	_, _ = io.WriteString(tc, `{"v":1,"tunnel_id":`)
	assertCutOff(t, tc, start, timeout)

	c := attachRaw(t, e, id, secret)
	defer c.Close()
	waitFor(t, "slots to be given back", func() bool {
		n, per := preAuthSlots(r)
		return n == 0 && len(per) == 0
	})
}

func TestPreAuthTimeoutAlias(t *testing.T) {
	for _, tc := range []struct{ pre, hs, want time.Duration }{
		{0, 0, DefaultPreAuthTimeout},
		{time.Second, 0, time.Second},
		{0, 2 * time.Second, 2 * time.Second},
		{time.Second, 2 * time.Second, 2 * time.Second},
		{3 * time.Second, 2 * time.Second, 3 * time.Second},
		{-1, -1, DefaultPreAuthTimeout},
	} {
		r := NewRegistry(Options{PreAuthTimeout: tc.pre, HandshakeTimeout: tc.hs})
		r.Close()
		if r.o.PreAuthTimeout != tc.want || r.o.HandshakeTimeout != tc.want {
			t.Errorf("PreAuthTimeout %v, HandshakeTimeout %v: effective %v/%v, want %v",
				tc.pre, tc.hs, r.o.PreAuthTimeout, r.o.HandshakeTimeout, tc.want)
		}
	}
}

func TestPreAuthDefaults(t *testing.T) {
	r := NewRegistry(Options{PreAuthMax: -1, PreAuthPerIP: -3})
	defer r.Close()
	if r.o.PreAuthMax != 1024 || r.o.PreAuthPerIP != 4 || cap(r.hsSem) != 1024 || r.o.PreAuthTimeout != 5*time.Second {
		t.Fatalf("defaults: max %d per IP %d slots %d timeout %v", r.o.PreAuthMax, r.o.PreAuthPerIP, cap(r.hsSem), r.o.PreAuthTimeout)
	}
}

// TestPreAuthOnRefusePanics: a panicking OnRefuse does not stop Serve.
func TestPreAuthOnRefusePanics(t *testing.T) {
	const id, secret = "tn_panic", "s"
	e := startEdgeWith(t, "127.0.0.1:0", Options{PreAuthMax: 1, OnRefuse: func(string, netip.Prefix) { panic("hook") }}, nil, tun(id, secret))
	hold := dialFrom(t, e.addr, "127.0.0.2")
	waitFor(t, "the pre-auth slot", func() bool { n, _ := preAuthSlots(e.r); return n == 1 })
	if c := dialFrom(t, e.addr, "127.0.0.3"); held(t, c) {
		t.Fatal("a connection over PreAuthMax was kept")
	}
	_ = hold.Close()
	waitFor(t, "the slot to be freed", func() bool { n, _ := preAuthSlots(e.r); return n == 0 })
	c := attachRaw(t, e, id, secret)
	defer c.Close()
	waitFor(t, "a connection after the panic", connected(e, id))
}

// pipeListener hands out the server ends of net.Pipe connections that
// report a given remote address (the loopback interface has no IPv6
// addresses but ::1).
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, 64), done: make(chan struct{})}
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// dial queues a connection from addr and returns its client end, closed
// at the end of the test.
func (l *pipeListener) dial(t *testing.T, addr string) net.Conn {
	t.Helper()
	server, client := net.Pipe()
	l.conns <- addrConn{Conn: server, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv6loopback, Port: 1} }

// heldPipe reports whether the registry keeps the pipe c open (in its
// handshake) for the next 150ms; false if it closed it.
func heldPipe(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	_, err := c.Read(make([]byte, 1))
	_ = c.SetReadDeadline(time.Time{})
	return isTimeout(err)
}

// TestPreAuthPerPrefix: the addresses of one IPv6 /48 share
// PreAuthPerIP*connguard.PrefixFactor pre-auth slots (4 here), so one
// subscriber's many /64s cannot take all of PreAuthMax; another /48 is
// unaffected. Exempt prefixes skip the bound.
func TestPreAuthPerPrefix(t *testing.T) {
	for _, exempt := range []bool{false, true} {
		t.Run(fmt.Sprintf("exempt=%v", exempt), func(t *testing.T) {
			var log refusalLog
			o := Options{Logger: quietLogger(), TLSConfig: serverTLS(), PreAuthTimeout: 5 * time.Second, PreAuthPerIP: 1, OnRefuse: log.add}
			if exempt {
				o.PreAuthExempt = []netip.Prefix{netip.MustParsePrefix("2001:db8::/48")}
			}
			r := NewRegistry(o)
			ln := newPipeListener()
			serve := make(chan error, 1)
			go func() { serve <- r.Serve(ln) }()
			t.Cleanup(func() { _ = r.Close(); <-serve })

			var cs []net.Conn
			for i := range 5 { // five /64s of 2001:db8::/48
				cs = append(cs, ln.dial(t, fmt.Sprintf("[2001:db8:0:%x::1]:1000", i)))
			}
			other := ln.dial(t, "[2001:db8:1::1]:1000")
			for i, c := range cs {
				if want := exempt || i < 4; heldPipe(c) != want {
					t.Fatalf("connection %d of the /48 held %v, want %v (refusals %q)", i, !want, want, log.get())
				}
			}
			if !heldPipe(other) {
				t.Fatal("a connection of another /48 was refused")
			}
			if exempt {
				if got := log.get(); len(got) != 0 {
					t.Fatalf("exempt connections refused: %q", got)
				}
				return
			}
			if got, keys := log.get(), log.getKeys(); !slices.Equal(got, []string{RefusedPreAuthPerPrefix}) || keys[0] != netip.MustParsePrefix("2001:db8::/48") {
				t.Fatalf("OnRefuse %q %v, want [%s] for 2001:db8::/48", got, keys, RefusedPreAuthPerPrefix)
			}
		})
	}
}

// TestPreAuthExempt: connectors behind one NAT address in PreAuthExempt
// are not held to PreAuthPerIP; other addresses still are.
func TestPreAuthExempt(t *testing.T) {
	var log refusalLog
	e := startEdge(t, Options{PreAuthTimeout: 5 * time.Second, PreAuthPerIP: 1, OnRefuse: log.add,
		PreAuthExempt: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/30")}})
	var nat []net.Conn
	for range 3 {
		nat = append(nat, dialFrom(t, e.addr, "127.0.0.2"))
	}
	for i, c := range nat {
		if !held(t, c) {
			t.Fatalf("connection %d from the exempt address was refused (refusals %q)", i, log.get())
		}
	}
	b1 := dialFrom(t, e.addr, "127.0.0.9")
	waitFor(t, "the other address's pre-auth connection", func() bool { _, per := preAuthSlots(e.r); return per["127.0.0.9/32"] == 1 })
	if b2 := dialFrom(t, e.addr, "127.0.0.9"); held(t, b2) {
		t.Fatal("a second pre-auth connection of a non-exempt address was kept")
	}
	if !held(t, b1) {
		t.Fatal("the first connection of the non-exempt address was closed")
	}
	if got := log.get(); !slices.Equal(got, []string{RefusedPreAuthPerIP}) {
		t.Fatalf("OnRefuse reasons %q, want [%s]", got, RefusedPreAuthPerIP)
	}
}
