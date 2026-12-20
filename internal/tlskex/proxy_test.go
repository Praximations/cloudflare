package tlskex

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// tlsProxy is an https:// proxy: it answers CONNECT by piping to target,
// whatever host the client asked for (403 while refuse is set; the second
// CONNECT waits for gate when it is set), and any other request (an
// http:// URL through the proxy) itself. Its handshakes negotiate X25519
// only, so a recorded proxy handshake shows as classical.
type tlsProxy struct {
	srv      *httptest.Server
	target   string
	refuse   atomic.Bool
	connects atomic.Int32
	waiting  chan struct{} // the second CONNECT arrived (with gate)
	gate     chan struct{}
}

func startTLSProxy(t *testing.T, target string) *tlsProxy {
	t.Helper()
	_, scfg := testConfigs(t)
	scfg.CurvePreferences = []tls.CurveID{tls.X25519}
	p := &tlsProxy{target: target}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			_, _ = io.WriteString(w, "from the proxy")
			return
		}
		if p.connects.Add(1) == 2 && p.gate != nil {
			p.waiting <- struct{}{}
			<-p.gate
		}
		if p.refuse.Load() {
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", p.target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, brw.Reader); _ = up.Close() }()
		go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
	}))
	p.srv.Config.ErrorLog = discardLog()
	p.srv.TLS = scfg
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	return p
}

// client returns a transport that sends every request through p and an
// observed client of it (path control_client, as the edge's control-plane
// client, which takes the proxy from the environment).
func (p *tlsProxy) client(t *testing.T, m *Monitor, tweak func(*http.Transport)) (*http.Transport, *http.Client) {
	t.Helper()
	cli, _ := testConfigs(t)
	u, err := url.Parse(p.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: cli}
	if tweak != nil {
		tweak(tr)
	}
	t.Cleanup(tr.CloseIdleConnections)
	return tr, &http.Client{Transport: ObservedTransport(tr, PathControlClient, m), Timeout: 10 * time.Second}
}

// TestObservedTransportTLSProxy (tunnel-preauth-kex-https-proxy-double-count):
// through an https:// proxy, whose own handshake (classical here) net/http
// reports with the same trace, ObservedTransport records only the
// handshake with the target, once per connection: over HTTP/1.1 and
// HTTP/2, for a connection net/http dialled for a request that got
// another one and handed to a later request, never for a CONNECT the
// proxy refused, a target whose signature does not verify, or an http://
// request through the proxy. Last is always the target's.
func TestObservedTransportTLSProxy(t *testing.T) {
	_, scfg := testConfigs(t)
	entered, release := make(chan struct{}, 4), make(chan struct{})
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			entered <- struct{}{}
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}))
	target.EnableHTTP2 = true
	target.TLS = scfg
	target.Config.ErrorLog = discardLog()
	srvMon := NewMonitor(nil)
	ObserveServer(target.Config, PathVisitor, srvMon)
	target.StartTLS()
	t.Cleanup(target.Close)
	const base = "https://" + selfTestName

	get := func(c *http.Client, path string, proto int) error {
		resp, err := c.Get(base + path)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.ProtoMajor != proto {
			return fmt.Errorf("%s, want HTTP/%d", resp.Proto, proto)
		}
		return nil
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(what string, m *Monitor, n uint64, p *tlsProxy, connects int32) {
		t.Helper()
		got := m.Snapshot().Paths[PathControlClient]
		if m.Count(PathControlClient, LabelX25519MLKEM768) != n || got.Total != n {
			t.Fatalf("%s: recorded %+v, want %d target handshakes (X25519MLKEM768) and no proxy handshake (X25519)", what, got, n)
		}
		if last, ok := m.Last(PathControlClient); ok != (n > 0) || ok && last.Label != LabelX25519MLKEM768 {
			t.Fatalf("%s: Last %+v (%v), want the target's", what, last, ok)
		}
		if p != nil && p.connects.Load() != connects {
			t.Fatalf("%s: %d CONNECTs, want %d", what, p.connects.Load(), connects)
		}
	}

	// HTTP/1.1: three requests on one connection.
	p := startTLSProxy(t, target.Listener.Addr().String())
	m := NewMonitor(nil)
	tr, c := p.client(t, m, nil)
	for range 3 {
		must(get(c, "/", 1))
	}
	expect("HTTP/1.1 through the proxy, three requests", m, 1, p, 1)
	tr.CloseIdleConnections()
	must(get(c, "/", 1))
	expect("HTTP/1.1 through the proxy, after CloseIdleConnections", m, 2, p, 2)
	waitUntil(t, "the target's records", func() bool { return srvMon.Count(PathVisitor, LabelX25519MLKEM768) == 2 })

	// HTTP/2: six requests (five at once) on one connection.
	p = startTLSProxy(t, target.Listener.Addr().String())
	m = NewMonitor(nil)
	_, c = p.client(t, m, func(tr *http.Transport) { tr.ForceAttemptHTTP2 = true })
	must(get(c, "/", 2))
	errs := make(chan error, 5)
	for range 5 {
		go func() { errs <- get(c, "/", 2) }()
	}
	for range 5 {
		must(<-errs)
	}
	expect("HTTP/2 through the proxy, six requests", m, 1, p, 1)

	// A connection dialled for B, which got A's connection first, is
	// recorded when C or D gets it (net/http marks it reused when it
	// parks it unused).
	p = startTLSProxy(t, target.Listener.Addr().String())
	p.waiting, p.gate = make(chan struct{}), make(chan struct{})
	m = NewMonitor(nil)
	tr, c = p.client(t, m, func(tr *http.Transport) { tr.MaxConnsPerHost = 2 })
	done := make(chan error, 4)
	go func() { done <- get(c, "/hold", 1) }() // A
	<-entered
	go func() { done <- get(c, "/", 1) }() // B dials a second connection
	<-p.waiting
	release <- struct{}{} // A ends: B gets A's connection
	must(<-done)
	must(<-done)
	// B's connection is dialled and parked unused.
	close(p.gate)
	go func() { done <- get(c, "/hold", 1) }() // C
	go func() { done <- get(c, "/hold", 1) }() // D: both connections in use
	<-entered
	<-entered
	release <- struct{}{}
	release <- struct{}{}
	must(<-done)
	must(<-done)
	expect("a connection dialled for one request and used by another", m, 2, p, 2)
	// The connections seen are forgotten once closed and collected.
	o := c.Transport.(*observedTransport)
	tr.CloseIdleConnections()
	waitUntil(t, "the closed connections to be forgotten", func() bool {
		runtime.GC()
		o.mu.Lock()
		defer o.mu.Unlock()
		return len(o.seen) == 0
	})

	// A CONNECT refused after the proxy's handshake records nothing.
	p = startTLSProxy(t, target.Listener.Addr().String())
	p.refuse.Store(true)
	m = NewMonitor(nil)
	_, c = p.client(t, m, nil)
	if err := get(c, "/", 1); err == nil {
		t.Fatal("a refused CONNECT succeeded")
	}
	expect("CONNECT refused", m, 0, p, 1)

	// A target whose signature does not verify records nothing.
	bad := badSignatureServer(t, tls.VersionTLS13)
	p = startTLSProxy(t, bad.Listener.Addr().String())
	m = NewMonitor(nil)
	_, c = p.client(t, m, nil)
	if err := get(c, "/", 1); err == nil || !strings.Contains(err.Error(), "invalid signature by the server certificate") {
		t.Fatalf("error %v, want an invalid signature", err)
	}
	expect("bad target signature", m, 0, p, 1)

	// An http:// request through the proxy has no handshake with its
	// target; a trace of the caller's still sees the proxy's.
	m = NewMonitor(nil)
	_, c = p.client(t, m, nil)
	var traced atomic.Int32
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil {
				traced.Add(1)
			}
		},
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+selfTestName+"/", nil)
	resp, err := c.Do(req)
	must(err)
	_ = resp.Body.Close()
	if traced.Load() != 1 {
		t.Fatalf("the caller's trace saw %d handshakes, want the proxy's", traced.Load())
	}
	expect("http:// through the proxy", m, 0, nil, 0)
}
