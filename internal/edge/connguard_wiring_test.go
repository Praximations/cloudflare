package edge

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/connguard"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
)

func TestConnGuardOptionsChecked(t *testing.T) {
	many := make([]netip.Prefix, MaxConnLimitExempt+1)
	for i := range many {
		many[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
	}
	for name, o := range map[string]Options{
		"too many exempt":        {ConnLimitExempt: many},
		"invalid exempt":         {ConnLimitExempt: []netip.Prefix{{}}},
		"streams above max":      {HTTP2MaxStreams: MaxHTTP2MaxStreams + 1},
		"negative streams":       {HTTP2MaxStreams: -1},
		"negative pre-auth":      {TunnelPreAuthMax: -1},
		"negative pre-auth ip":   {TunnelPreAuthPerIP: -1},
		"plaintext ack with TLS": {AdminTLS: &tls.Config{}, AdminInsecurePlaintext: true},
	} {
		o.EdgeID, o.Source, o.Logger = "edge-1", &fakeSource{}, quietLogger()
		if e, err := New(o); err == nil {
			_ = e.Close()
			t.Errorf("%s: New accepted it", name)
		}
	}
	e := newTestEdge(t, Options{ConnLimitExempt: many[:MaxConnLimitExempt], HTTP2MaxStreams: MaxHTTP2MaxStreams})
	if e.cg.writeIdle != DefaultResponseWriteIdleTimeout {
		t.Fatalf("write-idle timeout %v, want the default %v", e.cg.writeIdle, DefaultResponseWriteIdleTimeout)
	}
	if e := newTestEdge(t, Options{ResponseWriteIdleTimeout: -1}); e.cg.writeIdle > 0 {
		t.Fatalf("write-idle timeout %v with a negative option", e.cg.writeIdle)
	}
}

// fakeAddrListener reports a non-loopback address for a loopback listener.
func fakeAddrListener(t *testing.T, ip string) net.Listener {
	return addrListener{Listener: listen(t), addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 9}}
}

func TestAdminPlaintextAlarm(t *testing.T) {
	ca := newCA(t, "admin-ca")
	adminTLS := &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"127.0.0.1", "admin.test"}, false)}}
	for _, tc := range []struct {
		name  string
		o     Options
		alarm bool
	}{
		{"non-loopback", Options{Listeners: Listeners{Admin: fakeAddrListener(t, "192.0.2.1")}}, true},
		{"wildcard", Options{Listeners: Listeners{Admin: fakeAddrListener(t, "0.0.0.0")}}, true},
		{"acknowledged", Options{Listeners: Listeners{Admin: fakeAddrListener(t, "192.0.2.1")}, AdminInsecurePlaintext: true}, false},
		{"loopback", Options{Listeners: Listeners{Admin: listen(t)}}, false},
		{"loopback v6", Options{Listeners: Listeners{Admin: fakeAddrListener(t, "::1")}}, false},
		{"tls", Options{Listeners: Listeners{Admin: fakeAddrListener(t, "192.0.2.1")}, AdminTLS: adminTLS}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := tc.o.Listeners.Admin.Addr().String()
			if al, ok := tc.o.Listeners.Admin.(addrListener); ok {
				real = al.Listener.Addr().String()
			}
			e := newTestEdge(t, tc.o)
			stop := runEdge(t, e)
			waitFor(t, 5*time.Second, "serving", e.serving.Load)
			if got := slices.Contains(e.Status().Alarms, AlarmAdminPlaintext); got != tc.alarm {
				t.Fatalf("alarms %v: admin_plaintext %v, want %v", e.Status().Alarms, got, tc.alarm)
			}
			// The admin server answers, over TLS when configured.
			client := &http.Client{Timeout: 5 * time.Second}
			url := "http://" + real + "/livez"
			if tc.o.AdminTLS != nil {
				client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool, ServerName: "admin.test", MaxVersion: tls.VersionTLS12}}
				url = "https://" + real + "/livez"
			}
			resp, err := client.Get(url)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /livez: %d", resp.StatusCode)
			}
			if tc.o.AdminTLS != nil && (resp.TLS == nil || resp.TLS.Version != tls.VersionTLS12) {
				t.Fatal("the admin server did not answer over TLS 1.2")
			}
			if err := stop(); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(e.Status().Alarms, AlarmAdminPlaintext) {
				t.Fatal("admin_plaintext raised after shutdown")
			}
		})
	}
}

// TestAdminTLSFloor: an AdminTLS that allows TLS 1.0 still refuses it.
func TestAdminTLSFloor(t *testing.T) {
	ca := newCA(t, "admin-ca")
	admin := listen(t)
	e := newTestEdge(t, Options{
		Listeners: Listeners{Admin: admin},
		AdminTLS:  &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"admin.test"}, false)}, MinVersion: tls.VersionTLS10},
	})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	c, err := tls.Dial("tcp", admin.Addr().String(), &tls.Config{RootCAs: ca.pool, ServerName: "admin.test", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	if err == nil {
		c.Close()
		t.Fatal("a TLS 1.1 handshake with the admin server succeeded")
	}
	c, err = tls.Dial("tcp", admin.Addr().String(), &tls.Config{RootCAs: ca.pool, ServerName: "admin.test", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("TLS 1.2 handshake with the admin server: %v", err)
	}
	c.Close()
}

// metric returns the value of the sample of e's metrics starting with
// prefix ("" if none).
func metric(t *testing.T, e *Edge, prefix string) string {
	t.Helper()
	var b bytes.Buffer
	if err := e.reg.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, prefix+" ") {
			return strings.TrimPrefix(line, prefix+" ")
		}
	}
	return ""
}

// refusedOnce dials addr and waits until the edge counted one more
// refusal of listener for reason.
func refusedOnce(t *testing.T, e *Edge, dial func() (net.Conn, error), listener, reason string) {
	t.Helper()
	before := e.cg.refused.With(listener, reason).Value()
	c, err := dial()
	if err == nil {
		defer c.Close()
	}
	waitFor(t, 5*time.Second, "the refusal to be counted", func() bool {
		return e.cg.refused.With(listener, reason).Value() > before
	})
}

// TestConnLimitedAlarm: a listener that refuses a connection every second
// for a minute (Options.Now) raises conn_limited:<listener>, which clears
// after a minute without a refusal; the refusals and open connections are
// in the metrics.
func TestConnLimitedAlarm(t *testing.T) {
	clock := newClock()
	ca := newCA(t, "edge-ca")
	httpLn, tunnelLn := listen(t), listen(t)
	e := newTestEdge(t, Options{
		Now:                clock.Now,
		MaxConnsPerIP:      1,
		TunnelPreAuthPerIP: 1,
		Listeners:          Listeners{HTTP: httpLn, Tunnel: tunnelLn},
		TunnelTLS:          &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"edge.test"}, false)}},
	})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	dialer := func(addr string) func() (net.Conn, error) {
		return func() (net.Conn, error) { return net.DialTimeout("tcp", addr, 5*time.Second) }
	}
	// One connection held on each listener.
	for _, ln := range []net.Listener{httpLn, tunnelLn} {
		c, err := dialer(ln.Addr().String())()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	waitFor(t, 5*time.Second, "the held HTTP connection", func() bool { return e.cg.limiter.Open() == 1 })

	for s := 0; s <= 60; s++ {
		refusedOnce(t, e, dialer(httpLn.Addr().String()), "http", connguard.RefusedPerIP)
		refusedOnce(t, e, dialer(tunnelLn.Addr().String()), "tunnel", "preauth_per_ip")
		if s < 60 {
			if alarms := e.Status().Alarms; slices.ContainsFunc(alarms, func(a string) bool { return strings.HasPrefix(a, AlarmConnLimitedPrefix) }) {
				t.Fatalf("after %ds of refusals: alarms %v", s, alarms)
			}
			clock.Advance(time.Second)
		}
	}
	alarms := e.Status().Alarms
	for _, want := range []string{AlarmConnLimitedPrefix + "http", AlarmConnLimitedPrefix + "tunnel"} {
		if !slices.Contains(alarms, want) {
			t.Fatalf("alarms %v, want %s", alarms, want)
		}
	}
	if slices.Contains(alarms, AlarmConnLimitedPrefix+"https") {
		t.Fatalf("alarms %v: https never refused", alarms)
	}
	for prefix, want := range map[string]string{
		`edge_conn_refused_total{listener="http",reason="per_ip"}`:           "61",
		`edge_conn_refused_total{listener="tunnel",reason="preauth_per_ip"}`: "61",
		`edge_conns_open`: "1",
	} {
		if got := metric(t, e, prefix); got != want {
			t.Errorf("%s = %q, want %s", prefix, got, want)
		}
	}
	clock.Advance(59 * time.Second)
	if !slices.Contains(e.Status().Alarms, AlarmConnLimitedPrefix+"http") {
		t.Fatal("conn_limited:http cleared within a minute of the last refusal")
	}
	clock.Advance(time.Second)
	if alarms := e.Status().Alarms; slices.ContainsFunc(alarms, func(a string) bool { return strings.HasPrefix(a, AlarmConnLimitedPrefix) }) {
		t.Fatalf("a minute after the last refusal: alarms %v", alarms)
	}
}

// TestConnGuardAlarmsBounded: the guard's alarms respect the room left.
func TestConnGuardAlarmsBounded(t *testing.T) {
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	e.cg.adminPlaintext.Store(true)
	e.serving.Store(true)
	defer e.serving.Store(false)
	opts := e.cg.tunnelOptions(tunnel.Options{})
	for s := 0; s <= 60; s++ {
		opts.OnRefuse("preauth_global", netip.MustParsePrefix("192.0.2.1/32"))
		clock.Advance(time.Second)
	}
	clock.Advance(-time.Second)
	if got := e.connGuardAlarms(clock.Now(), 5); !slices.Equal(got, []string{AlarmAdminPlaintext, AlarmConnLimitedPrefix + "tunnel"}) {
		t.Fatalf("alarms %v", got)
	}
	if got := e.connGuardAlarms(clock.Now(), 1); len(got) != 1 {
		t.Fatalf("alarms %v with room for one", got)
	}
	if got := e.connGuardAlarms(clock.Now(), 0); len(got) != 0 {
		t.Fatalf("alarms %v with no room", got)
	}
}

// TestVisitorKeepAlivesOffUnderPressure: from 90% of MaxConns the visitor
// servers close connections after each response; below 80% they keep them
// alive again.
func TestVisitorKeepAlivesOffUnderPressure(t *testing.T) {
	httpLn := listen(t)
	e := newTestEdge(t, Options{MaxConns: 10, MaxConnsPerIP: -1, Listeners: Listeners{HTTP: httpLn}})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	addr := httpLn.Addr().String()
	get := func() (closed bool) {
		t.Helper()
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.Close
	}
	if get() {
		t.Fatal("connection closed without pressure")
	}
	var idle []net.Conn
	for range 8 {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		idle = append(idle, c)
	}
	waitFor(t, 5*time.Second, "8 open connections", func() bool { return e.cg.limiter.Open() == 8 })
	// The 9th connection reaches high water (9 of 10).
	waitFor(t, 5*time.Second, "keep-alives off", func() bool { return get() })
	for _, c := range idle[:2] {
		_ = c.Close()
	}
	waitFor(t, 5*time.Second, "keep-alives back on", func() bool { return !get() })
}

// TestVisitorIdleHTTP2ClosedUnderPressure: keep-alives off closes only
// idle HTTP/1 connections (net/http), so under pressure the guard closes
// idle HTTP/2 connections too (no stream open for a second); a connection
// with a request in flight is left alone.
func TestVisitorIdleHTTP2ClosedUnderPressure(t *testing.T) {
	e := newTestEdge(t, Options{MaxConns: 10, MaxConnsPerIP: -1})
	ca := newCA(t, "visitor-ca")
	release := make(chan struct{})
	srv := e.newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}), 1<<20)
	srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"visitor.test"}, false)}, NextProtos: []string{"h2", "http/1.1"}}
	e.cg.guardVisitor(srv)
	inner := listen(t)
	go func() { _ = srv.ServeTLS(e.cg.listener("https", inner), "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	url := "https://" + inner.Addr().String()
	client := func() *http.Client {
		tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool, ServerName: "visitor.test", MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}

	// One connection with a request in flight, eight idle after one
	// request each: 9 of 10, high water.
	held := make(chan error, 1)
	go func() {
		resp, err := client().Get(url + "/hold")
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		held <- err
	}()
	waitFor(t, 5*time.Second, "the held request", func() bool { return e.cg.limiter.Open() == 1 })
	for i := range 8 {
		resp, err := client().Get(url + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("client %d: %s, want HTTP/2", i, resp.Proto)
		}
	}
	waitFor(t, 5*time.Second, "pressure", func() bool { return e.cg.limiter.Stats().Pressure })
	waitFor(t, 5*time.Second, "the idle HTTP/2 connections to close", func() bool { return e.cg.limiter.Open() == 1 })
	close(release)
	if err := <-held; err != nil {
		t.Fatalf("the request in flight under pressure: %v", err)
	}
}

// syncBuffer is a bytes.Buffer safe for concurrent writes (a log sink).
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) lines(sub string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, l := range strings.Split(b.b.String(), "\n") {
		if strings.Contains(l, sub) {
			out = append(out, l)
		}
	}
	return out
}

// TestConnRefusalLogged: a client refused for its own cap is logged with
// its key and the cap (so an operator can exempt it), once a minute per
// key and at most refusalLogMax keys a minute; the limits in effect are
// logged when the edge starts.
func TestConnRefusalLogged(t *testing.T) {
	clock := newClock()
	var logs syncBuffer
	httpLn := listen(t)
	e := newTestEdge(t, Options{
		Now: clock.Now, MaxConnsPerIP: 1, Listeners: Listeners{HTTP: httpLn},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	if got := logs.lines("connection limits"); len(got) != 1 || !strings.Contains(got[0], "max_conns=32768 max_conns_per_ip=1 max_conns_per_ipv6_48=4") || !strings.Contains(got[0], "tunnel_preauth_max=1024 tunnel_preauth_per_ip=4") {
		t.Fatalf("limits logged at start: %q", got)
	}
	held, err := net.DialTimeout("tcp", httpLn.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	waitFor(t, 5*time.Second, "the held connection", func() bool { return e.cg.limiter.Open() == 1 })
	const refusedLine = "connection refused: client over its connection cap"
	refuse := func(want int) {
		t.Helper()
		before := e.cg.limiter.Stats().RefusedPerIP
		c, err := net.DialTimeout("tcp", httpLn.Addr().String(), 5*time.Second)
		if err == nil {
			defer c.Close()
		}
		waitFor(t, 5*time.Second, "the refusal", func() bool { return e.cg.limiter.Stats().RefusedPerIP == before+1 })
		waitFor(t, 5*time.Second, "the refusal to be logged", func() bool { return len(logs.lines(refusedLine)) >= want })
		time.Sleep(50 * time.Millisecond) // the hook runs just after the count
		if got := logs.lines(refusedLine); len(got) != want {
			t.Fatalf("%d refusal lines, want %d: %q", len(got), want, got)
		}
	}
	refuse(1)
	refuse(1) // the same key within the minute
	if got := logs.lines(refusedLine)[0]; !strings.Contains(got, "level=WARN") || !strings.Contains(got, "listener=http reason=per_ip client=127.0.0.1/32 limit=1") {
		t.Fatalf("refusal line %q", got)
	}
	clock.Advance(time.Minute)
	refuse(2)

	// At most refusalLogMax keys a minute, then one line.
	clock.Advance(time.Minute)
	for i := range refusalLogMax + 5 {
		e.cg.countRefusal("https", connguard.RefusedPerPrefix, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i)}), 48))
	}
	e.cg.countRefusal("https", connguard.RefusedGlobal, netip.MustParsePrefix("192.0.2.1/32")) // not one client's cap: not logged
	if got := logs.lines(refusedLine); len(got) != 2+refusalLogMax {
		t.Fatalf("%d refusal lines, want %d", len(got), 2+refusalLogMax)
	}
	if got := logs.lines("more clients refused"); len(got) != 1 {
		t.Fatalf("%d 'more refused' lines, want 1", len(got))
	}
	if got := logs.lines("reason=per_prefix client=2001:db8::/48 limit=4"); len(got) != 1 {
		t.Fatalf("per-prefix refusal lines %q", got)
	}
}

// TestTunnelPreAuthGetsConnLimitExempt: the exempt prefixes also lift the
// tunnel listener's per-address pre-auth bounds (connectors behind one
// NAT), and the pre-auth bounds reach the registry.
func TestTunnelPreAuthGetsConnLimitExempt(t *testing.T) {
	exempt := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	e := newTestEdge(t, Options{ConnLimitExempt: exempt, TunnelPreAuthMax: 7, TunnelPreAuthPerIP: 3})
	o := e.cg.tunnelOptions(tunnel.Options{})
	if !slices.Equal(o.PreAuthExempt, exempt) || o.PreAuthMax != 7 || o.PreAuthPerIP != 3 || o.OnRefuse == nil {
		t.Fatalf("tunnel options: exempt %v, max %d, per IP %d", o.PreAuthExempt, o.PreAuthMax, o.PreAuthPerIP)
	}
}
