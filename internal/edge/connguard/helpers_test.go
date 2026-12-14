package connguard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// errEmpty is what a non-blocking fakeListener returns when no connection
// is queued.
var errEmpty = errors.New("fakeListener: no queued connection")

// fakeListener hands out queued connections. A blocking one waits for the
// next push (or Close); a non-blocking one returns errEmpty at once.
type fakeListener struct {
	blocking bool
	mu       sync.Mutex
	queue    []net.Conn
	ready    chan struct{} // poked by push
	done     chan struct{}
	once     sync.Once
}

func newFakeListener(blocking bool) *fakeListener {
	return &fakeListener{blocking: blocking, ready: make(chan struct{}, 1), done: make(chan struct{})}
}

func (l *fakeListener) push(cs ...net.Conn) {
	l.mu.Lock()
	l.queue = append(l.queue, cs...)
	l.mu.Unlock()
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

func (l *fakeListener) Accept() (net.Conn, error) {
	for {
		l.mu.Lock()
		if len(l.queue) > 0 {
			c := l.queue[0]
			l.queue = l.queue[1:]
			more := len(l.queue) > 0
			l.mu.Unlock()
			if more {
				select {
				case l.ready <- struct{}{}:
				default:
				}
			}
			return c, nil
		}
		l.mu.Unlock()
		if !l.blocking {
			return nil, errEmpty
		}
		select {
		case <-l.ready:
		case <-l.done:
			return nil, net.ErrClosed
		}
	}
}

func (l *fakeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *fakeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

// fakeConn is a connection from a given remote address; it records Close.
type fakeConn struct {
	net.Conn // nil: only the methods below are used
	remote   net.Addr
	closes   atomic.Int32
}

func newFakeConn(addr string) *fakeConn {
	ap := netip.MustParseAddrPort(addr)
	return &fakeConn{remote: net.TCPAddrFromAddrPort(ap)}
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *fakeConn) Close() error         { c.closes.Add(1); return nil }
func (c *fakeConn) closed() bool         { return c.closes.Load() > 0 }

// acceptN accepts n connections from ln, failing the test on an error.
func acceptN(t *testing.T, ln net.Listener, n int) []net.Conn {
	t.Helper()
	out := make([]net.Conn, 0, n)
	for range n {
		c, err := ln.Accept()
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		out = append(out, c)
	}
	return out
}

// waitFor polls cond until it holds, failing the test after 10s.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// listenTCP returns a listener on 127.0.0.1:0, closed at the end of the
// test.
func listenTCP(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// smallBufListener shrinks the send buffer of every accepted TCP
// connection, so a server's writes block as soon as a client stops
// reading (loopback autotuning would otherwise buffer megabytes).
type smallBufListener struct{ net.Listener }

func (l smallBufListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetWriteBuffer(16 << 10)
	}
	return c, err
}

// dialSmall dials addr with a small receive buffer.
func dialSmall(t testing.TB, addr string) *net.TCPConn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	tc := c.(*net.TCPConn)
	_ = tc.SetReadBuffer(16 << 10)
	t.Cleanup(func() { _ = tc.Close() })
	return tc
}

// serveHTTP serves h over HTTP/1 on 127.0.0.1:0 (small send buffers) and
// returns the address; the server is closed at the end of the test.
func serveHTTP(t testing.TB, h http.Handler) string {
	t.Helper()
	ln := listenTCP(t)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(smallBufListener{ln}) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// testCert is a self-signed certificate for 127.0.0.1 and "localhost".
type testCert struct {
	cert tls.Certificate
	pool *x509.CertPool
}

var certOnce = sync.OnceValues(func() (testCert, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return testCert{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return testCert{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return testCert{}, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return testCert{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool: pool}, nil
})

func cert(t testing.TB) testCert {
	t.Helper()
	c, err := certOnce()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// serveH2 serves h over TLS with HTTP/2 (at most maxStreams streams per
// connection) on 127.0.0.1:0 and returns the address.
func serveH2(t testing.TB, h http.Handler, maxStreams int, onError func(string)) string {
	t.Helper()
	ln := listenTCP(t)
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		HTTP2:             HTTP2Config(maxStreams, onError),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert(t).cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS12,
		},
	}
	go func() { _ = srv.ServeTLS(smallBufListener{ln}, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// h2Client is an HTTP/2 client of serveH2's servers.
func h2Client(t testing.TB) *http.Client {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: cert(t).pool, ServerName: "localhost", MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}
