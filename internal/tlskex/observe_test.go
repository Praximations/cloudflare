package tlskex

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// helloOnly is a client connection that closes itself at its first Read:
// the client sends its ClientHello and goes away without reading the
// server's flight.
type helloOnly struct{ net.Conn }

func (c helloOnly) Read([]byte) (int, error) {
	_ = c.Conn.Close()
	return 0, io.EOF
}

// aborts are clients that do not complete the handshake: two of them
// abort after the server's flight (its Finished included), the last one
// right after its ClientHello.
var aborts = []struct {
	name      string
	cli       func(cli *tls.Config)
	helloOnly bool
}{
	{"rejects the certificate", func(cli *tls.Config) { cli.RootCAs = x509.NewCertPool() }, false},
	{"VerifyConnection refuses", func(cli *tls.Config) {
		cli.VerifyConnection = func(tls.ConnectionState) error { return errors.New("refused") }
	}, false},
	{"ClientHello only", func(*tls.Config) {}, true},
}

// TestRecordConnAbortedHandshakes: on a server, RecordConn records only a
// completed handshake: a client that aborts after the server's flight
// (rejecting the certificate) or after its ClientHello records nothing,
// on a pipe and on TCP.
func TestRecordConnAbortedHandshakes(t *testing.T) {
	for _, p := range pairs {
		for _, a := range aborts {
			t.Run(p.name+"/"+a.name, func(t *testing.T) {
				cli, srv := testConfigs(t)
				a.cli(cli)
				m := NewMonitor(nil)
				cc, sc := p.conn(t)
				defer cc.Close()
				defer sc.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s := tls.Server(sc, srv)
				errc := make(chan error, 1)
				go func() { errc <- s.HandshakeContext(ctx) }()
				var raw net.Conn = cc
				if a.helloOnly {
					raw = helloOnly{cc}
				}
				cerr := cliHandshake(ctx, tls.Client(raw, cli), cc)
				serr := <-errc
				if cerr == nil || serr == nil {
					t.Fatalf("client %v, server %v: want both to fail", cerr, serr)
				}
				if RecordConn(s, PathTunnel, m) {
					t.Error("RecordConn recorded an aborted handshake")
				}
				if got := m.Snapshot().Paths; len(got) != 0 {
					t.Errorf("recorded %+v", got)
				}
			})
		}
	}
	if RecordConn(nil, PathTunnel, NewMonitor(nil)) || RecordConn(&tls.Conn{}, PathTunnel, nil) {
		t.Error("RecordConn with a nil conn or monitor")
	}
}

// logLines is a log destination safe for concurrent writes.
type logLines struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logLines) count(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), s)
}

// waitUntil polls cond for up to 5s.
func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestObserveServer: ObserveServer records each TLS connection of an
// http.Server once its handshake completed, and only then: clients that
// abort the handshake (after the server's Finished, or after their
// ClientHello) are never recorded; a connection is recorded once however
// many requests it carries, over HTTP/1.1 and HTTP/2; a connection that
// completed the handshake and sent nothing is recorded when it closes.
// The previous ConnState hook still runs; plain HTTP is not recorded.
func TestObserveServer(t *testing.T) {
	cli, scfg := testConfigs(t)
	var logs logLines
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	srv.EnableHTTP2 = true
	srv.TLS = scfg
	srv.Config.ErrorLog = log.New(&logs, "", 0)
	var prev atomic.Int32
	srv.Config.ConnState = func(net.Conn, http.ConnState) { prev.Add(1) }
	m := NewMonitor(nil)
	ObserveServer(srv.Config, PathVisitor, m)
	ObserveServer(srv.Config, PathVisitor, nil) // no-op
	ObserveServer(nil, PathVisitor, m)          // no-op
	srv.StartTLS()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	// Aborted handshakes: none is recorded.
	for i, a := range aborts {
		c := cli.Clone()
		a.cli(c)
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		var nc net.Conn = raw
		if a.helloOnly {
			nc = helloOnly{raw}
		}
		if err := tls.Client(nc, c).Handshake(); err == nil {
			t.Fatalf("%s: handshake completed", a.name)
		}
		_ = raw.Close()
		waitUntil(t, fmt.Sprintf("the server's handshake error %d (%s)", i+1, a.name), func() bool {
			return logs.count("TLS handshake error") >= i+1
		})
	}
	if got := m.Snapshot().Paths; len(got) != 0 {
		t.Fatalf("aborted handshakes recorded: %+v", got)
	}

	get := func(c *http.Client, n, proto int) {
		t.Helper()
		for range n {
			resp, err := c.Get("https://" + selfTestName + "/")
			if err != nil {
				t.Fatal(err)
			}
			if resp.ProtoMajor != proto {
				t.Fatalf("%s, want HTTP/%d", resp.Proto, proto)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	// HTTP/1.1, three requests on one connection: one record.
	h1 := &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: cli.Clone()}}
	get(h1, 3, 1)
	if n := m.Count(PathVisitor, LabelX25519MLKEM768); n != 1 {
		t.Fatalf("HTTP/1.1: %d records, want 1 (%+v)", n, m.Snapshot().Paths)
	}
	// HTTP/2, three requests on one connection: one more.
	h2 := &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: cli.Clone(), ForceAttemptHTTP2: true}}
	get(h2, 3, 2)
	if n := m.Count(PathVisitor, LabelX25519MLKEM768); n != 2 {
		t.Fatalf("HTTP/2: %d records, want 2 (%+v)", n, m.Snapshot().Paths)
	}
	// A classical client that completes the handshake and closes without
	// a request: recorded when the server sees the connection close.
	quiet := cli.Clone()
	quiet.CurvePreferences = []tls.CurveID{tls.X25519}
	tc, err := tls.Dial("tcp", addr, quiet)
	if err != nil {
		t.Fatal(err)
	}
	_ = tc.Close()
	waitUntil(t, "the silent connection recorded at close", func() bool { return m.Count(PathVisitor, LabelX25519) == 1 })
	h1.CloseIdleConnections()
	h2.CloseIdleConnections()
	srv.Close() // every connection closed: nothing more is recorded
	if r := m.Snapshot().Paths[PathVisitor]; r.Total != 3 || r.Hybrid != 2 {
		t.Errorf("visitor %+v, want 3 records, 2 hybrid", r)
	}
	if prev.Load() == 0 {
		t.Error("the previous ConnState hook was not called")
	}

	// Plain HTTP: not recorded.
	plain := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	pm := NewMonitor(nil)
	ObserveServer(plain.Config, PathVisitor, pm)
	plain.Start()
	defer plain.Close()
	resp, err := http.Get(plain.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := pm.Snapshot().Paths; len(got) != 0 {
		t.Errorf("plain HTTP recorded %+v", got)
	}
}

// badSignatureServer is an HTTPS server whose certificate chain the
// client trusts but whose handshake signature does not verify: it signs
// with another key, as an on-path party replaying the server's public
// chain would. maxV bounds its TLS version.
func badSignatureServer(t *testing.T, maxV uint16) *httptest.Server {
	t.Helper()
	cert, _, err := selfTestCert()
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ErrorLog = discardLog()
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: cert.Certificate, PrivateKey: other}}, MaxVersion: maxV}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// TestObservedTransport: an http.Transport observed with ObservedTransport
// records a client handshake only once it completed: a server whose
// certificate chain is accepted but whose signature does not verify is
// never counted (TLS 1.3 and 1.2); a good handshake is counted exactly
// once however many requests reuse its connection, over HTTP/1.1 and
// HTTP/2, and once per connection without keep-alives; the client's count
// equals the server's (ObserveServer). A trace the request already
// carries still runs.
func TestObservedTransport(t *testing.T) {
	cli, scfg := testConfigs(t)
	dialTo := func(addr string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	url := "https://" + selfTestName + "/"

	for _, maxV := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
		bad := badSignatureServer(t, maxV)
		m := NewMonitor(nil)
		c := &http.Client{Transport: ObservedTransport(&http.Transport{DialContext: dialTo(bad.Listener.Addr().String()), TLSClientConfig: cli.Clone()}, PathOrigin, m)}
		_, err := c.Get(url)
		if err == nil || !strings.Contains(err.Error(), "invalid signature by the server certificate") {
			t.Fatalf("TLS %x: error %v, want an invalid signature", maxV, err)
		}
		if got := m.Snapshot().Paths; len(got) != 0 {
			t.Errorf("TLS %x: a handshake that failed its signature check was recorded: %+v", maxV, got)
		}
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	srv.EnableHTTP2 = true
	srv.TLS = scfg
	srvMon := NewMonitor(nil)
	ObserveServer(srv.Config, PathVisitor, srvMon)
	srv.StartTLS()
	defer srv.Close()
	m := NewMonitor(nil)
	var traced atomic.Int32 // a trace of the caller's
	get := func(c *http.Client, n, proto int) {
		t.Helper()
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for range n {
			wg.Go(func() {
				ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
					TLSHandshakeDone: func(tls.ConnectionState, error) { traced.Add(1) },
				})
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				resp, err := c.Do(req)
				if err != nil {
					errs <- err
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.ProtoMajor != proto {
					errs <- fmt.Errorf("%s, want HTTP/%d", resp.Proto, proto)
				}
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
	}
	expect := func(what string, n uint64) {
		t.Helper()
		if got := m.Count(PathOrigin, LabelX25519MLKEM768); got != n || m.Snapshot().Paths[PathOrigin].Total != n {
			t.Fatalf("%s: %d handshakes recorded, want %d (%+v)", what, got, n, m.Snapshot().Paths)
		}
		waitUntil(t, "the server's records", func() bool { return srvMon.Count(PathVisitor, LabelX25519MLKEM768) == n })
		if uint64(traced.Load()) != n {
			t.Fatalf("%s: the caller's trace saw %d handshakes, want %d", what, traced.Load(), n)
		}
	}
	addr := srv.Listener.Addr().String()
	h1 := &http.Client{Transport: ObservedTransport(&http.Transport{DialContext: dialTo(addr), TLSClientConfig: cli.Clone()}, PathOrigin, m)}
	get(h1, 1, 1)
	get(h1, 1, 1)
	get(h1, 1, 1)
	expect("HTTP/1.1 keep-alive, three requests", 1)
	h2 := &http.Client{Transport: ObservedTransport(&http.Transport{DialContext: dialTo(addr), TLSClientConfig: cli.Clone(), ForceAttemptHTTP2: true}, PathOrigin, m)}
	get(h2, 1, 2)
	get(h2, 5, 2) // five streams on the same connection
	expect("HTTP/2, six requests", 2)
	h2.CloseIdleConnections() // the observed transport passes it on
	get(h2, 1, 2)
	expect("HTTP/2 after CloseIdleConnections", 3)
	fresh := &http.Client{Transport: ObservedTransport(&http.Transport{DialContext: dialTo(addr), TLSClientConfig: cli.Clone(), DisableKeepAlives: true}, PathOrigin, m)}
	get(fresh, 1, 1)
	get(fresh, 1, 1)
	expect("without keep-alives, two requests", 5)
	h1.CloseIdleConnections()
}
