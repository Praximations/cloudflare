package tlskex

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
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
	name       string
	cli        func(cli *tls.Config)
	afterFlush bool // the server's flight was sent in full
	helloOnly  bool
}{
	{"rejects the certificate", func(cli *tls.Config) { cli.RootCAs = x509.NewCertPool() }, true, false},
	{"VerifyConnection refuses", func(cli *tls.Config) {
		cli.VerifyConnection = func(tls.ConnectionState) error { return errors.New("refused") }
	}, true, false},
	{"ClientHello only", func(*tls.Config) {}, false, true},
}

// TestRecordConnAbortedHandshakes: on a server, RecordConn records only a
// completed handshake: a client that aborts after the server's flight
// (rejecting the certificate) or after its ClientHello records nothing,
// on a pipe and on TCP. Observe on a server config, by contrast, records
// the first kind (its VerifyConnection runs before the client's Finished
// is read), which is why the platform's servers do not use it.
func TestRecordConnAbortedHandshakes(t *testing.T) {
	for _, p := range pairs {
		for _, a := range aborts {
			t.Run(p.name+"/"+a.name, func(t *testing.T) {
				cli, srv := testConfigs(t)
				a.cli(cli)
				early, m := NewMonitor(nil), NewMonitor(nil)
				Observe(srv, PathTunnel, early)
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
				if a.afterFlush && early.Count(PathTunnel, LabelX25519MLKEM768) != 1 {
					t.Errorf("Observe on the server config: %+v (the documented early record did not happen)", early.Snapshot().Paths)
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
