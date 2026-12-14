package connguard

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// refusalLog records OnRefuse calls.
type refusalLog struct {
	mu   sync.Mutex
	got  []string
	keys []netip.Prefix
}

func (r *refusalLog) add(listener, reason string, key netip.Prefix) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, listener+"/"+reason)
	r.keys = append(r.keys, key)
}

func (r *refusalLog) keyList() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.Prefix(nil), r.keys...)
}

func (r *refusalLog) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.got...)
}

func TestPerKeyCap(t *testing.T) {
	var log refusalLog
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 2, OnRefuse: log.add})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)

	a1, a2, a3 := newFakeConn("192.0.2.1:1001"), newFakeConn("192.0.2.1:1002"), newFakeConn("192.0.2.1:1003")
	b1 := newFakeConn("192.0.2.2:1001")
	inner.push(a1, a2, a3, b1)
	got := acceptN(t, ln, 3)
	if got[0].RemoteAddr() != a1.remote || got[1].RemoteAddr() != a2.remote || got[2].RemoteAddr() != b1.remote {
		t.Fatalf("accepted %v %v %v; want a1, a2, then b1 (a3 skipped)", got[0].RemoteAddr(), got[1].RemoteAddr(), got[2].RemoteAddr())
	}
	if !a3.closed() {
		t.Fatal("the third connection of 192.0.2.1 was not closed")
	}
	if a1.closed() || a2.closed() || b1.closed() {
		t.Fatal("a connection within the cap was closed")
	}
	if want := []string{"http/per_ip"}; fmt.Sprint(log.list()) != fmt.Sprint(want) {
		t.Fatalf("OnRefuse calls %v, want %v", log.list(), want)
	}
	if s := l.Stats(); s.Open != 3 || s.RefusedPerIP != 1 || s.Keys != 2 {
		t.Fatalf("stats %+v, want 3 open, 1 refused per IP, 2 keys", s)
	}

	// A closed connection frees its key's slot.
	_ = got[0].Close()
	a4 := newFakeConn("192.0.2.1:1004")
	inner.push(a4)
	if c := acceptN(t, ln, 1)[0]; c.RemoteAddr() != a4.remote {
		t.Fatalf("after a close, accepted %v, want 192.0.2.1:1004", c.RemoteAddr())
	}
	// The refused connection never reached the caller: Accept went on to
	// the next one and returned no error for it.
	if _, err := ln.Accept(); !errors.Is(err, errEmpty) {
		t.Fatalf("Accept on an empty queue: %v, want the inner error", err)
	}
}

// TestPerPrefixCap: the /64 keys of one IPv6 /48 share PrefixFactor times
// MaxPerKey connections; one more is closed (reason per_prefix, the /48
// reported); other /48s and IPv4 clients are unaffected, and a close frees
// the /48's slot.
func TestPerPrefixCap(t *testing.T) {
	var log refusalLog
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 2, OnRefuse: log.add})
	if _, perKey, perPrefix := l.Caps(); perKey != 2 || perPrefix != 2*PrefixFactor {
		t.Fatalf("caps per key %d, per prefix %d; want 2 and %d", perKey, perPrefix, 2*PrefixFactor)
	}
	inner := newFakeListener(false)
	ln := l.Listener("https", inner)
	var conns []*fakeConn
	for i := range 5 { // 5 /64s of 2001:db8::/48, 2 connections each: 10 > 8
		for j := range 2 {
			conns = append(conns, newFakeConn(fmt.Sprintf("[2001:db8:0:c%x::%x]:1", i, j+1)))
		}
	}
	other, v4 := newFakeConn("[2001:db8:1::1]:1"), newFakeConn("192.0.2.1:1")
	for _, c := range conns {
		inner.push(c)
	}
	inner.push(other, v4)
	got := acceptN(t, ln, 10)
	if _, err := ln.Accept(); !errors.Is(err, errEmpty) {
		t.Fatalf("Accept: %v, want the queue empty", err)
	}
	for i, c := range conns {
		if want := i >= 8; c.closed() != want {
			t.Fatalf("connection %d of the /48 closed %v, want %v", i, c.closed(), want)
		}
	}
	if other.closed() || v4.closed() {
		t.Fatal("a client of another /48 or IPv4 was refused")
	}
	if want := []string{"https/per_prefix", "https/per_prefix"}; fmt.Sprint(log.list()) != fmt.Sprint(want) {
		t.Fatalf("OnRefuse calls %v, want %v", log.list(), want)
	}
	if keys := log.keyList(); keys[0] != netip.MustParsePrefix("2001:db8::/48") {
		t.Fatalf("OnRefuse key %v, want the /48", keys)
	}
	if s := l.Stats(); s.Open != 10 || s.RefusedPerPrefix != 2 || s.RefusedPerIP != 0 || s.Keys != 6 || s.Prefixes != 2 {
		t.Fatalf("stats %+v, want 10 open, 2 refused per prefix, 6 keys, 2 prefixes", s)
	}
	_ = got[0].Close()
	again := newFakeConn("[2001:db8:0:ff::1]:1")
	inner.push(again)
	acceptN(t, ln, 1)
	if again.closed() {
		t.Fatal("refused after a connection of the /48 closed")
	}
	for _, c := range got[1:] {
		_ = c.Close()
	}
}

// TestOneIPv6SubscriberCannotFillMaxConns: with the defaults, one /58 (64
// /64 keys of 512 connections, exactly MaxConns) no longer holds every
// slot: a client from elsewhere is still accepted at once.
func TestOneIPv6SubscriberCannotFillMaxConns(t *testing.T) {
	l := NewLimiter(Options{})
	inner := newFakeListener(false)
	ln := l.Listener("https", inner)
	for k := range DefaultMaxConns / DefaultMaxPerKey {
		for i := range DefaultMaxPerKey {
			inner.push(newFakeConn(fmt.Sprintf("[2001:db8:0:%x::%x]:1", 0xc0+k, i+1)))
		}
	}
	outsider := newFakeConn("198.51.100.7:1")
	inner.push(outsider)
	accepted := make(chan net.Conn, DefaultMaxConns+1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = ln.Close()
		<-done
		t.Fatalf("Accept held a client at the global cap: %+v", l.Stats())
	}
	close(accepted)
	n, sawOutsider := 0, false
	for c := range accepted {
		n++
		sawOutsider = sawOutsider || c.RemoteAddr() == outsider.remote
		defer c.Close()
	}
	if !sawOutsider {
		t.Fatalf("the client from 198.51.100.7 was not accepted: %+v", l.Stats())
	}
	if want := PrefixFactor*DefaultMaxPerKey + 1; n != want {
		t.Fatalf("%d connections accepted, want %d (the /48's share and the outsider)", n, want)
	}
}

func TestAggregate(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"2001:db8:1:2::/64", "2001:db8:1::/48"},
		{"2001:db8:1:ff00::/64", "2001:db8:1::/48"},
		{"192.0.2.1/32", "invalid Prefix"},
	} {
		if got := Aggregate(netip.MustParsePrefix(tc.in)); got.String() != tc.want {
			t.Errorf("Aggregate(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
	if got := Aggregate(netip.Prefix{}); got.IsValid() {
		t.Errorf("Aggregate(invalid) = %s", got)
	}
}

func TestPerKeyRefusalIsAReset(t *testing.T) {
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 1})
	ln := l.Listener("http", listenTCP(t))
	first, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	kept, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()

	second, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := second.Read(make([]byte, 1))
	if n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("over-cap client read %d bytes, err %v; want the connection closed with no bytes", n, err)
	}
	select {
	case c := <-accepted:
		t.Fatalf("Accept returned the over-cap connection %v", c.RemoteAddr())
	default:
	}
	_ = ln.Close()
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func TestGlobalCapBlocksAccept(t *testing.T) {
	var log refusalLog
	l := NewLimiter(Options{MaxConns: 2, MaxPerKey: -1, OnRefuse: log.add})
	inner := newFakeListener(true)
	ln := l.Listener("https", inner)
	c1, c2, c3 := newFakeConn("192.0.2.1:1"), newFakeConn("198.51.100.1:1"), newFakeConn("203.0.113.1:1")
	inner.push(c1, c2, c3)
	got := acceptN(t, ln, 2)

	third := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			t.Errorf("third Accept: %v", err)
			close(third)
			return
		}
		third <- c
	}()
	waitFor(t, "Accept to wait at the global cap", func() bool { return l.Stats().Waiting == 1 })
	select {
	case c := <-third:
		t.Fatalf("Accept returned %v at the global cap", c)
	case <-time.After(50 * time.Millisecond):
	}
	if c3.closed() {
		t.Fatal("the connection waiting for a slot was closed")
	}
	if s := l.Stats(); s.Open != 2 || s.RefusedGlobal != 1 {
		t.Fatalf("stats %+v, want 2 open and 1 global refusal", s)
	}
	if !l.Limited("https", time.Now().Add(LimitedAfter+time.Second)) {
		t.Fatal("a listener waiting at the global cap does not count as refusing throughout the wait")
	}

	_ = got[0].Close()
	select {
	case c := <-third:
		if c == nil || c.RemoteAddr() != c3.remote {
			t.Fatalf("after a close, Accept returned %v, want 203.0.113.1:1", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not proceed after a slot freed")
	}
	if s := l.Stats(); s.Open != 2 || s.Waiting != 0 || s.Peak != 2 {
		t.Fatalf("stats %+v, want 2 open, none waiting, peak 2", s)
	}
	if want := []string{"https/global"}; fmt.Sprint(log.list()) != fmt.Sprint(want) {
		t.Fatalf("OnRefuse calls %v, want %v", log.list(), want)
	}
}

func TestCloseEndsAWaitAtTheGlobalCap(t *testing.T) {
	l := NewLimiter(Options{MaxConns: 1, MaxPerKey: -1})
	inner := newFakeListener(true)
	ln := l.Listener("http", inner)
	held := newFakeConn("192.0.2.9:1")
	inner.push(newFakeConn("192.0.2.1:1"), held)
	acceptN(t, ln, 1)
	errc := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		errc <- err
	}()
	waitFor(t, "Accept to wait at the global cap", func() bool { return l.Stats().Waiting == 1 })
	_ = ln.Close()
	select {
	case err := <-errc:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Accept after Close: %v, want net.ErrClosed", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept did not return after Close")
	}
	if !held.closed() {
		t.Fatal("the connection held for a slot was not closed")
	}
	if s := l.Stats(); s.Open != 1 || s.Waiting != 0 {
		t.Fatalf("stats %+v, want 1 open, none waiting", s)
	}
}

func TestExempt(t *testing.T) {
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 1, Exempt: []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::5/128"),      // one address, inside a /64 key
		netip.MustParsePrefix("::ffff:192.0.2.0/120"), // IPv4-mapped: matches IPv4 clients
		{}, // invalid: ignored
	}})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	for _, tc := range []struct {
		addr string
		n    int // connections accepted out of 3
	}{
		{"10.1.2.3:1", 3},
		{"[2001:db8::5]:1", 3},
		{"192.0.2.7:1", 3},
		{"[2001:db8::6]:1", 1}, // same /64 as the exempt address, not exempt itself
		{"192.0.3.1:1", 1},
	} {
		conns := []*fakeConn{newFakeConn(tc.addr), newFakeConn(tc.addr), newFakeConn(tc.addr)}
		for _, c := range conns {
			inner.push(c)
		}
		n := 0
		for {
			c, err := ln.Accept()
			if err != nil {
				break
			}
			n++
			defer c.Close()
		}
		if n != tc.n {
			t.Errorf("%s: accepted %d of 3, want %d", tc.addr, n, tc.n)
		}
	}
	// Exempt clients are not in the per-key table.
	if s := l.Stats(); s.Open != 11 || s.Keys != 2 {
		t.Fatalf("stats %+v, want 11 open and 2 keys (the non-exempt ones)", s)
	}
}

func TestExemptSkipsOnlyThePerKeyCap(t *testing.T) {
	l := NewLimiter(Options{MaxConns: 2, MaxPerKey: 1, Exempt: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	inner := newFakeListener(true)
	ln := l.Listener("http", inner)
	inner.push(newFakeConn("10.0.0.1:1"), newFakeConn("10.0.0.1:2"), newFakeConn("10.0.0.1:3"))
	acceptN(t, ln, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = ln.Accept()
	}()
	waitFor(t, "the exempt client's third connection to wait at the global cap", func() bool { return l.Stats().Waiting == 1 })
	_ = ln.Close()
	<-done
}

func TestKey(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"192.0.2.1", "192.0.2.1/32"},
		{"::ffff:192.0.2.1", "192.0.2.1/32"},
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"2001:db8:1:2::", "2001:db8:1:2::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"::1", "::/64"},
	} {
		if got := Key(netip.MustParseAddr(tc.in)); got.String() != tc.want {
			t.Errorf("Key(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
	if got := Key(netip.Addr{}); got.IsValid() {
		t.Errorf("Key(invalid) = %s, want the invalid prefix", got)
	}
}

func TestKeyGroupsConnections(t *testing.T) {
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: 1})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	for _, tc := range []struct {
		name   string
		a, b   string
		shared bool
	}{
		{"same IPv6 /64", "[2001:db8:0:1::1]:1", "[2001:db8:0:1:ffff::2]:1", true},
		{"neighbouring IPv6 /64s", "[2001:db8:0:2::1]:1", "[2001:db8:0:3::1]:1", false},
		{"IPv4 and its mapped form", "192.0.2.50:1", "[::ffff:192.0.2.50]:1", true},
		{"neighbouring IPv4 addresses", "192.0.2.60:1", "192.0.2.61:1", false},
	} {
		inner.push(newFakeConn(tc.a), newFakeConn(tc.b))
		n := 0
		for {
			c, err := ln.Accept()
			if err != nil {
				break
			}
			n++
			defer c.Close()
		}
		if want := map[bool]int{true: 1, false: 2}[tc.shared]; n != want {
			t.Errorf("%s: %d accepted, want %d", tc.name, n, want)
		}
	}
}

func TestDoubleCloseReleasesOnce(t *testing.T) {
	l := NewLimiter(Options{MaxConns: 2, MaxPerKey: 2})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	inner.push(newFakeConn("192.0.2.1:1"), newFakeConn("192.0.2.1:2"))
	cs := acceptN(t, ln, 2)
	for range 3 {
		_ = cs[0].Close()
	}
	if s := l.Stats(); s.Open != 1 || s.Keys != 1 {
		t.Fatalf("after closing one connection three times: %+v, want 1 open, 1 key", s)
	}
	l.mu.Lock()
	n := l.perKey[Key(netip.MustParseAddr("192.0.2.1"))]
	l.mu.Unlock()
	if n != 1 || len(l.slots) != 1 {
		t.Fatalf("key count %d, slots held %d; want 1 and 1", n, len(l.slots))
	}
	// The other connection still counts: a new one from the key fits once.
	inner.push(newFakeConn("192.0.2.1:3"), newFakeConn("192.0.2.1:4"))
	acceptN(t, ln, 1)
	if s := l.Stats(); s.Open != 2 {
		t.Fatalf("open %d, want 2", s.Open)
	}
}

func TestPressureHysteresis(t *testing.T) {
	calls := make(chan bool, 16)
	l := NewLimiter(Options{MaxConns: 10, MaxPerKey: -1, OnPressure: func(high bool) { calls <- high }})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	expect := func(what string, want ...bool) {
		t.Helper()
		for _, w := range want {
			select {
			case got := <-calls:
				if got != w {
					t.Fatalf("%s: OnPressure(%v), want OnPressure(%v)", what, got, w)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: no OnPressure(%v)", what, w)
			}
		}
		select {
		case got := <-calls:
			t.Fatalf("%s: unexpected OnPressure(%v)", what, got)
		case <-time.After(30 * time.Millisecond):
		}
	}
	open := func(n int) []net.Conn {
		for i := range n {
			inner.push(newFakeConn(fmt.Sprintf("192.0.2.%d:1", i+1)))
		}
		return acceptN(t, ln, n)
	}
	cs := open(8)
	expect("8 of 10 open")
	cs = append(cs, open(1)...)
	expect("9 of 10 open: high water (90%)", true)
	cs = append(cs, open(1)...)
	expect("10 of 10 open")
	_ = cs[9].Close()
	_ = cs[8].Close()
	expect("8 open: not below low water (80%) yet")
	_ = cs[7].Close()
	expect("7 open: below low water", false)
	cs = append(cs[:7], open(2)...)
	expect("9 open again", true)
	if !l.Stats().Pressure {
		t.Fatal("Stats.Pressure is false above high water")
	}
	for _, c := range cs {
		_ = c.Close()
	}
	expect("all closed", false)
}

func TestPressureCallbackMayCloseConnections(t *testing.T) {
	// OnPressure(true) closes idle connections (SetKeepAlivesEnabled does)
	// whose Close comes back into the Limiter: no deadlock.
	var mu sync.Mutex
	var idle []net.Conn
	calls := make(chan bool, 16)
	l := NewLimiter(Options{MaxConns: 10, MaxPerKey: -1, OnPressure: func(high bool) {
		if high {
			mu.Lock()
			for _, c := range idle {
				_ = c.Close()
			}
			mu.Unlock()
		}
		calls <- high
	}})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	for i := range 9 {
		inner.push(newFakeConn(fmt.Sprintf("192.0.2.%d:1", i+1)))
	}
	cs := acceptN(t, ln, 8)
	mu.Lock()
	idle = cs[:3]
	mu.Unlock()
	acceptN(t, ln, 1)
	for _, want := range []bool{true, false} {
		select {
		case got := <-calls:
			if got != want {
				t.Fatalf("OnPressure(%v), want %v", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no OnPressure(%v): deadlock?", want)
		}
	}
	if s := l.Stats(); s.Open != 6 || s.Pressure {
		t.Fatalf("stats %+v, want 6 open, no pressure", s)
	}
}

func TestForwardedInterfaces(t *testing.T) {
	l := NewLimiter(Options{})
	ln := l.Listener("http", listenTCP(t))
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// ReadFrom (net/http's sendfile path) reaches the TCP connection.
	rf, ok := srv.(io.ReaderFrom)
	if !ok {
		t.Fatal("the wrapped connection is not an io.ReaderFrom")
	}
	if _, err := rf.ReadFrom(strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(client, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("client read %q, %v", buf, err)
	}

	// Deadlines are the TCP connection's.
	_ = srv.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := srv.Read(buf); !isTimeout(err) {
		t.Fatalf("Read past the read deadline: %v, want a timeout", err)
	}
	_ = srv.SetDeadline(time.Time{})
	_ = srv.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err := srv.Write([]byte("x")); !isTimeout(err) {
		t.Fatalf("Write past the write deadline: %v, want a timeout", err)
	}
	_ = srv.SetWriteDeadline(time.Time{})

	// CloseWrite half-closes: the client sees EOF, the server still reads.
	cw, ok := srv.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("the wrapped TCP connection has no CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := client.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("client read after CloseWrite: %d, %v; want EOF", n, err)
	}
	if _, err := client.Write([]byte("late")); err != nil {
		t.Fatal(err)
	}
	_ = srv.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(srv, buf[:4]); err != nil || string(buf[:4]) != "late" {
		t.Fatalf("server read after CloseWrite: %q, %v", buf[:4], err)
	}

	// A connection without CloseWrite does not pretend to have one.
	inner := newFakeListener(false)
	inner.push(newFakeConn("192.0.2.1:1"))
	c := acceptN(t, l.Listener("http", inner), 1)[0]
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		t.Fatal("the wrapper of a connection without CloseWrite has CloseWrite")
	}
}

func TestAcceptErrorPassesThrough(t *testing.T) {
	l := NewLimiter(Options{})
	if _, err := l.Listener("http", newFakeListener(false)).Accept(); !errors.Is(err, errEmpty) {
		t.Fatalf("Accept: %v, want the inner listener's error", err)
	}
}

func TestCallbackPanicsAreContained(t *testing.T) {
	l := NewLimiter(Options{MaxConns: 1, MaxPerKey: 1,
		OnRefuse:   func(string, string, netip.Prefix) { panic("refuse") },
		OnPressure: func(bool) { panic("pressure") },
	})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	inner.push(newFakeConn("192.0.2.1:1"), newFakeConn("192.0.2.1:2"))
	c := acceptN(t, ln, 1)[0]
	if _, err := ln.Accept(); !errors.Is(err, errEmpty) {
		t.Fatalf("Accept after a panicking OnRefuse: %v", err)
	}
	_ = c.Close()
	if s := l.Stats(); s.Open != 0 || s.RefusedPerIP != 1 {
		t.Fatalf("stats %+v", s)
	}
}

// TestTableBoundedUnderChurn opens and closes connections of a few keys
// in random order: the per-key table never holds more entries than open
// connections, no key exceeds its cap, and everything returns to zero.
func TestTableBoundedUnderChurn(t *testing.T) {
	const maxConns, maxPerKey, keys, prefixes, steps = 64, 3, 20, 4, 20000
	rng := rand.New(rand.NewPCG(1, 2))
	l := NewLimiter(Options{MaxConns: maxConns, MaxPerKey: maxPerKey})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	var open []net.Conn
	perKey, perPrefix := map[netip.Prefix]int{}, map[netip.Prefix]int{}
	for step := range steps {
		if len(open) < maxConns && (len(open) == 0 || rng.IntN(2) == 0) {
			addr := fmt.Sprintf("[2001:db8:%x:%x::%x]:1", rng.IntN(prefixes), rng.IntN(keys), rng.IntN(1000)+1)
			inner.push(newFakeConn(addr))
			c, err := ln.Accept()
			if errors.Is(err, errEmpty) {
				continue // refused for its key
			}
			if err != nil {
				t.Fatal(err)
			}
			open = append(open, c)
			perKey[Key(AddrOf(c.RemoteAddr()))]++
			perPrefix[Aggregate(Key(AddrOf(c.RemoteAddr())))]++
		} else {
			i := rng.IntN(len(open))
			c := open[i]
			open = append(open[:i], open[i+1:]...)
			perKey[Key(AddrOf(c.RemoteAddr()))]--
			perPrefix[Aggregate(Key(AddrOf(c.RemoteAddr())))]--
			_ = c.Close()
			if rng.IntN(4) == 0 {
				_ = c.Close() // a double close changes nothing
			}
		}
		s := l.Stats()
		if s.Open != len(open) || s.Keys > s.Open || s.Prefixes > s.Open {
			t.Fatalf("step %d: stats %+v with %d open: a table outgrew the open connections", step, s, len(open))
		}
		for k, n := range perKey {
			if n > maxPerKey {
				t.Fatalf("step %d: key %s holds %d connections, cap %d", step, k, n, maxPerKey)
			}
		}
		for p, n := range perPrefix {
			if n > PrefixFactor*maxPerKey {
				t.Fatalf("step %d: /48 %s holds %d connections, cap %d", step, p, n, PrefixFactor*maxPerKey)
			}
		}
	}
	for _, c := range open {
		_ = c.Close()
	}
	if s := l.Stats(); s.Open != 0 || s.Keys != 0 || s.Prefixes != 0 || len(l.slots) != 0 {
		t.Fatalf("after closing everything: %+v, %d slots held", s, len(l.slots))
	}
}

func TestNoCapsStillCount(t *testing.T) {
	l := NewLimiter(Options{MaxConns: -1, MaxPerKey: -1})
	inner := newFakeListener(false)
	ln := l.Listener("http", inner)
	for i := range 100 {
		inner.push(newFakeConn(fmt.Sprintf("192.0.2.1:%d", i+1)))
	}
	cs := acceptN(t, ln, 100)
	if s := l.Stats(); s.Open != 100 || s.Keys != 0 || s.Pressure {
		t.Fatalf("stats %+v, want 100 open, no key table, no pressure", s)
	}
	for _, c := range cs {
		_ = c.Close()
	}
	if l.Open() != 0 {
		t.Fatalf("open %d after closing all", l.Open())
	}
}

func TestDefaults(t *testing.T) {
	l := NewLimiter(Options{HighWater: 7})
	if l.maxConns != DefaultMaxConns || l.maxPerKey != DefaultMaxPerKey || cap(l.slots) != DefaultMaxConns {
		t.Fatalf("defaults: max %d, per key %d, slots %d", l.maxConns, l.maxPerKey, cap(l.slots))
	}
	if mc, pk, pp := l.Caps(); mc != DefaultMaxConns || pk != DefaultMaxPerKey || pp != PrefixFactor*DefaultMaxPerKey {
		t.Fatalf("caps %d/%d/%d", mc, pk, pp)
	}
	if _, _, pp := NewLimiter(Options{MaxPerKey: -1}).Caps(); pp >= 0 {
		t.Fatalf("per-prefix cap %d without a per-key cap", pp)
	}
	if _, _, pp := NewLimiter(Options{MaxPerKey: 3, MaxPerPrefix: 5}).Caps(); pp != 5 {
		t.Fatalf("per-prefix cap %d, want the 5 given", pp)
	}
	if l.high != 29492 || l.low != 26215 {
		t.Fatalf("pressure thresholds %d/%d, want 29492 (90%%) and 26215 (80%%)", l.high, l.low)
	}
}
