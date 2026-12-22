package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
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

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// TestMain fails the run if a goroutine of the registry, the connector or
// an HTTP/2 connection outlives the tests.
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

// leakMarkers identify goroutines that must not outlive a closed registry
// or a finished connector. HTTP/2 runs in net/http's internal package
// (golang.org/x/net/http2 is what the raw peers of these tests use).
var leakMarkers = []string{"internal/edge/tunnel.", "internal/connector.", "golang.org/x/net/http2.", "net/http/internal/http2."}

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
	stacks := strings.Split(string(buf), "\n\n")
	var leaks []string
	for _, s := range stacks[1:] { // stacks[0] is the caller
		if strings.Contains(s, "testing.(*M).Run") || strings.Contains(s, "testing.tRunner") {
			continue // the test runner itself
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

// syncBuffer is a bytes.Buffer for concurrent use.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *syncBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

// serveText is a local service that answers every request with body.
func serveText(t *testing.T, body string) string {
	t.Helper()
	return newLocalServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// ---- certificates ---------------------------------------------------------

const edgeName = "edge.test"

type testCert struct {
	cert tls.Certificate
	pool *x509.CertPool
}

// edgeCert is a self-signed certificate for edgeName and 127.0.0.1, made
// once per test binary.
var edgeCert = sync.OnceValue(func() testCert {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: edgeName},
		DNSNames:              []string{edgeName},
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
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return testCert{cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool: pool}
})

func serverTLS() *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{edgeCert().cert}}
}

// ---- edge -----------------------------------------------------------------

func hashHex(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func tun(id, secret string) edgeconfig.Tunnel {
	return edgeconfig.Tunnel{ID: id, Name: "name-" + id, SecretSHA256: hashHex(secret)}
}

type testEdge struct {
	r     *Registry
	addr  string
	serve chan error // Serve's result
}

// startEdge runs a registry on 127.0.0.1:0 (or addr) with the given
// tunnels. Zero options get fast test defaults. The registry is closed at
// the end of the test.
func startEdge(t *testing.T, o Options, tunnels ...edgeconfig.Tunnel) *testEdge {
	t.Helper()
	return startEdgeWith(t, "127.0.0.1:0", o, nil, tunnels...)
}

// startEdgeWith is startEdge on addr; tweak adjusts internals before any
// connection is served.
func startEdgeWith(t *testing.T, addr string, o Options, tweak func(*Registry), tunnels ...edgeconfig.Tunnel) *testEdge {
	t.Helper()
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	if o.TLSConfig == nil {
		o.TLSConfig = serverTLS()
	}
	if o.HandshakeTimeout == 0 {
		o.HandshakeTimeout = 2 * time.Second
	}
	r := NewRegistry(o)
	r.drainTimeout = time.Second
	if tweak != nil {
		tweak(r)
	}
	if tunnels != nil {
		r.Update(tunnels)
	}
	var ln net.Listener
	var err error
	for i := 0; ; i++ { // a restarted edge may briefly find its port busy
		ln, err = net.Listen("tcp", addr)
		if err == nil || i == 50 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	e := &testEdge{r: r, addr: ln.Addr().String(), serve: make(chan error, 1)}
	go func() { e.serve <- r.Serve(ln) }()
	t.Cleanup(func() { _ = r.Close() })
	return e
}

// connCount returns the number of registered connections of a tunnel.
func (e *testEdge) connCount(id string) int {
	p := e.r.pool(id)
	if p == nil {
		return 0
	}
	return len(p.conns)
}

func (e *testEdge) conns(id string) []*conn {
	p := e.r.pool(id)
	if p == nil {
		return nil
	}
	return p.conns
}

// ---- connector --------------------------------------------------------------

type runningConnector struct {
	cancel context.CancelFunc
	done   chan error
	once   sync.Once
}

// stop cancels the connector and waits for Run to return (idempotent).
func (c *runningConnector) stop(t *testing.T) {
	t.Helper()
	c.once.Do(func() {
		c.cancel()
		select {
		case err := <-c.done:
			if err != nil {
				t.Errorf("connector.Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("connector.Run did not return")
		}
	})
}

// startConnector runs a connector to edges; zero fields get test defaults.
// It is stopped at the end of the test.
func startConnector(t *testing.T, o connector.Options) *runningConnector {
	t.Helper()
	if o.ServerName == "" {
		o.ServerName = edgeName
	}
	if o.RootCAs == nil {
		o.RootCAs = edgeCert().pool
	}
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	if o.MinBackoff == 0 {
		o.MinBackoff = 10 * time.Millisecond
	}
	if o.MaxBackoff == 0 {
		o.MaxBackoff = 50 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &runningConnector{cancel: cancel, done: make(chan error, 1)}
	go func() { c.done <- connector.Run(ctx, o) }()
	t.Cleanup(func() { c.stop(t) })
	return c
}

// ---- raw protocol client -------------------------------------------------------

// dialTLS opens a TLS connection to the edge offering protos.
func dialTLS(t *testing.T, addr string, protos ...string) *tls.Conn {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	tc, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		ServerName: edgeName, RootCAs: edgeCert().pool, NextProtos: protos,
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	t.Cleanup(func() { _ = tc.Close() })
	return tc
}

// rawHello sends line (a newline is appended) and returns the reply line.
// It also reports whether the edge closed the connection afterwards.
func rawHello(t *testing.T, addr, line string) (reply string, closed bool) {
	t.Helper()
	tc := dialTLS(t, addr, ALPN)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(tc, line+"\n"); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	br := bufio.NewReader(tc)
	reply, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	_, err = br.ReadByte()
	return strings.TrimSuffix(reply, "\n"), errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || isConnReset(err)
}

func isConnReset(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "connection reset") || strings.Contains(err.Error(), "broken pipe"))
}

func helloLine(tunnelID, secret string) string {
	return fmt.Sprintf(`{"v":1,"tunnel_id":%q,"secret":%q,"connector_id":"raw","version":"test"}`, tunnelID, secret)
}

// attachRaw authenticates a hand-driven connector and returns its TLS
// connection positioned after the edge's {"ok":true} reply: the edge's
// HTTP/2 client preface comes next. The caller plays the HTTP/2 server.
func attachRaw(t *testing.T, e *testEdge, tunnelID, secret string) *tls.Conn {
	t.Helper()
	tc := dialTLS(t, e.addr, ALPN)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(tc, helloLine(tunnelID, secret)+"\n"); err != nil {
		t.Fatal(err)
	}
	line, err := readLine(tc, maxHelloSize) // must not consume the preface
	if err != nil {
		t.Fatal(err)
	}
	if string(line) != `{"ok":true}` {
		t.Fatalf("reply = %s", line)
	}
	_ = tc.SetDeadline(time.Time{})
	return tc
}

// fakeH2Server reads the edge's client preface on c and returns a framer
// playing the HTTP/2 server. It has sent its SETTINGS (with extra).
func fakeH2Server(t *testing.T, c net.Conn, extra ...http2.Setting) *http2.Framer {
	t.Helper()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c, preface); err != nil || string(preface) != http2.ClientPreface {
		t.Fatalf("client preface: %q, %v", preface, err)
	}
	fr := http2.NewFramer(c, c)
	if err := fr.WriteSettings(extra...); err != nil {
		t.Fatal(err)
	}
	return fr
}

// ---- requests ---------------------------------------------------------------

func newRequest(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

// roundTrip sends req through the tunnel's round tripper.
func roundTrip(t *testing.T, e *testEdge, id string, req *http.Request) (*http.Response, error) {
	t.Helper()
	rt, ok := e.r.RoundTripper(id)
	if !ok {
		t.Fatalf("tunnel %s not connected", id)
	}
	return rt.RoundTrip(req)
}

// get performs a GET through the tunnel and returns status and body.
func get(t *testing.T, e *testEdge, id, url string) (int, string) {
	t.Helper()
	res, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, url, nil))
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("GET %s: read body: %v", url, err)
	}
	return res.StatusCode, string(b)
}

// waitFor polls cond until it holds, failing the test after 10s.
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

// within fails the test if fn does not return within d.
func within(t *testing.T, d time.Duration, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s did not finish within %v", what, d)
	}
}
