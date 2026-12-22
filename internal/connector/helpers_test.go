package connector

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// TestMain fails the run if a connector or HTTP/2 goroutine outlives the
// tests.
func TestMain(m *testing.M) {
	code := m.Run()
	if code == 0 {
		if leaks := waitForLeaks(3 * time.Second); leaks != "" {
			fmt.Fprintf(os.Stderr, "goroutine leak:\n%s\n", leaks)
			code = 1
		}
	}
	os.Exit(code)
}

// leakMarkers identify goroutines that must not outlive a finished
// connector. HTTP/2 runs in net/http's internal package
// (golang.org/x/net/http2 is what the fake edge uses).
var leakMarkers = []string{"internal/connector.", "golang.org/x/net/http2.", "net/http/internal/http2."}

func waitForLeaks(d time.Duration) string {
	deadline := time.Now().Add(d)
	for {
		leaks := leakedStacks()
		if leaks == "" || time.Now().After(deadline) {
			return leaks
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func leakedStacks() string {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var leaks []string
	for _, s := range strings.Split(string(buf), "\n\n")[1:] {
		if strings.Contains(s, "testing.(*M).Run") || strings.Contains(s, "testing.tRunner") {
			continue
		}
		for _, m := range leakMarkers {
			if strings.Contains(s, m) {
				leaks = append(leaks, s)
				break
			}
		}
	}
	return strings.Join(leaks, "\n\n")
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ---- certificates ---------------------------------------------------------

const edgeName = "edge.test"

type testCert struct {
	cert tls.Certificate
	pool *x509.CertPool
}

func selfSigned(name string) testCert {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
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
		panic(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return testCert{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool: pool}
}

var (
	edgeCert  = sync.OnceValue(func() testCert { return selfSigned(edgeName) })
	otherCert = sync.OnceValue(func() testCert { return selfSigned("other.test") })
)

// ---- fake edge --------------------------------------------------------------

// fakeEdge speaks the edge side of protocol v1 by hand, so these tests pin
// the wire format independently of internal/edge/tunnel.
type fakeEdge struct {
	t    *testing.T
	addr string
	ln   net.Listener

	// decide answers a hello; nil accepts everything. raw, if non-empty, is
	// sent instead of a JSON reply.
	decide func(n int, h hello) (rep reply, raw string)
	// after takes over an accepted connection instead of the default HTTP/2
	// client (nil: http2.Transport.NewClientConn).
	after func(tc *tls.Conn)
	// alpn overrides the negotiated protocols ([]string{ALPN}: an edge that
	// predates key authentication).
	alpn []string
	// onLine, if set, sees every hello line as it arrived, and the
	// connection it arrived on.
	onLine func(n int, tc *tls.Conn, line []byte)

	hellos chan hello
	ccs    chan *http2.ClientConn

	mu    sync.Mutex
	n     int
	conns []net.Conn
	wg    sync.WaitGroup
}

func newFakeEdge(t *testing.T, configure func(*fakeEdge)) *fakeEdge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &fakeEdge{t: t, addr: ln.Addr().String(), ln: ln, hellos: make(chan hello, 64), ccs: make(chan *http2.ClientConn, 64)}
	if configure != nil {
		configure(e)
	}
	e.wg.Add(1)
	go e.accept()
	t.Cleanup(e.close)
	return e
}

func (e *fakeEdge) close() {
	_ = e.ln.Close()
	e.mu.Lock()
	for _, c := range e.conns {
		_ = c.Close()
	}
	e.mu.Unlock()
	e.wg.Wait()
	for {
		select {
		case cc := <-e.ccs:
			_ = cc.Close()
		default:
			return
		}
	}
}

func (e *fakeEdge) accept() {
	defer e.wg.Done()
	for {
		nc, err := e.ln.Accept()
		if err != nil {
			return
		}
		e.mu.Lock()
		e.conns = append(e.conns, nc)
		e.n++
		n := e.n
		e.mu.Unlock()
		e.wg.Add(1)
		go func() {
			defer e.wg.Done()
			e.serve(n, nc)
		}()
	}
}

func (e *fakeEdge) serve(n int, nc net.Conn) {
	protos := []string{ALPN}
	if e.alpn != nil {
		protos = e.alpn
	}
	tc := tls.Server(nc, &tls.Config{Certificates: []tls.Certificate{edgeCert().cert}, NextProtos: protos})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		_ = nc.Close()
		return
	}
	line, err := readLine(tc, maxKeyLineSize)
	if err != nil {
		_ = nc.Close()
		return
	}
	if e.onLine != nil {
		e.onLine(n, tc, line)
	}
	var h hello
	if err := json.Unmarshal(line, &h); err != nil {
		e.t.Errorf("hello is not JSON: %q", line)
		_ = nc.Close()
		return
	}
	select {
	case e.hellos <- h:
	default: // nobody is looking; never block the edge
	}
	rep, raw := reply{OK: true}, ""
	if e.decide != nil {
		rep, raw = e.decide(n, h)
	}
	if raw == "" {
		b, _ := json.Marshal(rep)
		raw = string(b) + "\n"
	}
	if _, err := io.WriteString(tc, raw); err != nil || !rep.OK {
		_ = tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})
	if e.after != nil {
		e.after(tc)
		return
	}
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err != nil {
		_ = nc.Close()
		return
	}
	select {
	case e.ccs <- cc:
	default:
		_ = cc.Close()
	}
}

// nextHello waits for the next hello.
func (e *fakeEdge) nextHello(t *testing.T) hello {
	t.Helper()
	select {
	case h := <-e.hellos:
		return h
	case <-time.After(10 * time.Second):
		t.Fatal("no hello")
		return hello{}
	}
}

// nextConn waits for the next accepted connection's HTTP/2 client.
func (e *fakeEdge) nextConn(t *testing.T) *http2.ClientConn {
	t.Helper()
	select {
	case cc := <-e.ccs:
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	case <-time.After(10 * time.Second):
		t.Fatal("no tunnel connection")
		return nil
	}
}

// ---- connector ----------------------------------------------------------------

func testOptions(edges ...string) Options {
	return Options{
		Edges: edges, ServerName: edgeName, RootCAs: edgeCert().pool,
		TunnelID: "tn_1", Secret: "s3cret", ConnectorID: "c-test",
		Service: "http://127.0.0.1:1", Logger: quietLogger(),
		MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
	}
}

type running struct {
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
	err    error
}

func (r *running) stop(t *testing.T) error {
	t.Helper()
	r.once.Do(func() {
		r.cancel()
		select {
		case r.err = <-r.done:
		case <-time.After(15 * time.Second):
			t.Error("Run did not return")
		}
	})
	return r.err
}

// start runs a runner (after tweak) until the test ends.
func start(t *testing.T, o Options, tweak func(*runner)) *running {
	t.Helper()
	r, err := newRunner(o)
	if err != nil {
		t.Fatal(err)
	}
	if tweak != nil {
		tweak(r)
	}
	ctx, cancel := context.WithCancel(context.Background())
	rn := &running{cancel: cancel, done: make(chan error, 1)}
	go func() { rn.done <- r.run(ctx) }()
	t.Cleanup(func() { _ = rn.stop(t) })
	return rn
}

func get(t *testing.T, cc *http2.ClientConn, url string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	return cc.RoundTrip(req)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
