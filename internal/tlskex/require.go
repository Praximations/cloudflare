package tlskex

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

// Require restricts c to TLS 1.3 and the hybrid groups (HybridGroups):
// CurvePreferences is replaced and MinVersion raised to TLS 1.3. A peer
// that cannot do a hybrid key exchange then fails the handshake (the
// server answers handshake_failure; a client finds no common group), so no
// application data, a bearer token included, ever crosses a classical
// session. It also holds under GODEBUG tlsmlkem=0, which in Go 1.27 only
// removes the hybrid from the defaults, not from explicit preferences.
//
// If c.GetConfigForClient is set it is wrapped so that every config it
// returns is cloned (tls.Config.Clone, once per handshake: one allocation
// of a few hundred bytes; session tickets keep working, since a clone
// without its own ticket keys uses the outer config's) and restricted the
// same way: Go ignores the outer config's settings once GetConfigForClient
// returned one. A nil c is a no-op. Require is for links where both ends
// are the platform's code; never for visitors or origins.
func Require(c *tls.Config) {
	if c == nil {
		return
	}
	requireFields(c)
	if get := c.GetConfigForClient; get != nil {
		c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			cc, err := get(hi)
			if cc == nil || err != nil {
				return cc, err
			}
			cc = cc.Clone()
			requireFields(cc)
			return cc, nil
		}
	}
}

func requireFields(c *tls.Config) {
	c.CurvePreferences = HybridGroups()
	if c.MinVersion < tls.VersionTLS13 {
		c.MinVersion = tls.VersionTLS13
	}
}

// ErrPQUnavailable is wrapped by every SelfTest failure.
var ErrPQUnavailable = errors.New("tlskex: post-quantum key exchange unavailable")

// ErrDefaultClassical is wrapped (with ErrPQUnavailable) by a SelfTest
// failure where a handshake restricted to the hybrid groups works but one
// with the default settings negotiates a classical group (GODEBUG
// tlsmlkem=0): links in "prefer" mode (every endpoint that leaves
// CurvePreferences nil) are classical, links Require'd are not.
var ErrDefaultClassical = errors.New("tlskex: the default key exchange is classical")

// RequireWorks reports whether a SelfTest result leaves links Require'd
// post-quantum: err is nil, or only the default handshake is classical
// (ErrDefaultClassical). A "require" mode refuses to start (or to send)
// when it reports false.
func RequireWorks(err error) bool { return err == nil || errors.Is(err, ErrDefaultClassical) }

// selfTestTimeout bounds SelfTest.
const selfTestTimeout = 5 * time.Second

// SelfTest checks, in memory, that this process negotiates a hybrid group:
// first a handshake with both sides Require'd (it must complete with a
// hybrid group), then one with the default settings of both sides (it must
// negotiate a hybrid group too). The certificate is an ephemeral
// self-signed ECDSA P-256 one, generated once per process. It returns nil,
// or an error wrapping ErrPQUnavailable, and also ErrDefaultClassical when
// only the default handshake is classical. It takes a few milliseconds and
// at most 5 seconds (or until ctx ends).
//
// With Go 1.27 the defaults lose the hybrid under GODEBUG tlsmlkem=0
// (ErrDefaultClassical); GODEBUG tlssecpmlkem=0 removes only the two
// SecP*MLKEM groups and keeps X25519MLKEM768; FIPS 140-3 mode
// (GODEBUG fips140=on) keeps the hybrids. Measured on go1.27.5.
func SelfTest(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, selfTestTimeout)
	defer cancel()
	cert, pool, err := selfTestCert()
	if err != nil {
		return fmt.Errorf("%w: self-test certificate: %v", ErrPQUnavailable, err)
	}
	r, err := selfHandshake(ctx, cert, pool, true)
	switch {
	case err != nil:
		return fmt.Errorf("%w: a handshake restricted to the hybrid groups failed: %v", ErrPQUnavailable, err)
	case !r.Hybrid():
		return fmt.Errorf("%w: a handshake restricted to the hybrid groups negotiated %s", ErrPQUnavailable, r.Label)
	}
	r, err = selfHandshake(ctx, cert, pool, false)
	switch {
	case err != nil:
		return fmt.Errorf("%w: a handshake with the default settings failed: %v", ErrPQUnavailable, err)
	case !r.Hybrid():
		return fmt.Errorf("%w: %w: a handshake with the default settings negotiated %s (is GODEBUG tlsmlkem=0 set?)", ErrPQUnavailable, ErrDefaultClassical, r.Label)
	}
	return nil
}

const selfTestName = "tlskex.self-test.invalid"

var (
	certOnce sync.Once
	certVal  tls.Certificate
	certPool *x509.CertPool
	certErr  error
)

// selfTestCert returns the self-test's certificate and a pool trusting it,
// generated once per process (valid for 10 years from then).
func selfTestCert() (tls.Certificate, *x509.CertPool, error) {
	certOnce.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			certErr = err
			return
		}
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: selfTestName},
			DNSNames:              []string{selfTestName},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			certErr = err
			return
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			certErr = err
			return
		}
		certPool = x509.NewCertPool()
		certPool.AddCert(leaf)
		certVal = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
	})
	return certVal, certPool, certErr
}

// selfHandshake runs one in-memory handshake and returns what the client
// observed.
func selfHandshake(ctx context.Context, cert tls.Certificate, pool *x509.CertPool, require bool) (Result, error) {
	srvConf := &tls.Config{Certificates: []tls.Certificate{cert}}
	cliConf := &tls.Config{ServerName: selfTestName, RootCAs: pool}
	if require {
		Require(srvConf)
		Require(cliConf)
	}
	a, b := memPipe()
	defer a.Close()
	defer b.Close()
	srv, cli := tls.Server(a, srvConf), tls.Client(b, cliConf)
	errc := make(chan error, 1)
	go func() { errc <- srv.HandshakeContext(ctx) }()
	cerr := cli.HandshakeContext(ctx)
	if cerr != nil {
		_ = a.Close() // unblock the server
	}
	serr := <-errc
	if cerr != nil {
		return Result{}, cerr
	}
	if serr != nil {
		return Result{}, serr
	}
	r := ResultOf(cli.ConnectionState())
	if s := ResultOf(srv.ConnectionState()); s != r {
		return Result{}, fmt.Errorf("client saw %s, server saw %s", r.Label, s.Label)
	}
	return r, nil
}

// memPipe returns a connected pair of in-memory conns with buffered writes:
// unlike net.Pipe, a write never waits for the peer's read, so both sides
// may write at once (a HelloRetryRequest and the client's compatibility
// ChangeCipherSpec do) without a deadlock. Close of either side ends both.
// Deadlines are not supported (tls.Conn.HandshakeContext closes the conn
// when its context ends).
func memPipe() (net.Conn, net.Conn) {
	ab, ba := newPipeBuf(), newPipeBuf()
	return &memConn{r: ba, w: ab}, &memConn{r: ab, w: ba}
}

// maxPipeBuf bounds what one direction of a memPipe holds (a handshake
// needs a few KiB).
const maxPipeBuf = 1 << 20

type pipeBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    []byte
	closed bool
}

func newPipeBuf() *pipeBuf {
	p := &pipeBuf{}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *pipeBuf) close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.cond.Broadcast()
}

type memConn struct{ r, w *pipeBuf }

func (c *memConn) Read(b []byte) (int, error) {
	p := c.r
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && !p.closed {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	return n, nil
}

func (c *memConn) Write(b []byte) (int, error) {
	p := c.w
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return 0, io.ErrClosedPipe
	case len(p.buf)+len(b) > maxPipeBuf:
		return 0, errors.New("tlskex: in-memory pipe full")
	}
	p.buf = append(p.buf, b...)
	p.cond.Broadcast()
	return len(b), nil
}

func (c *memConn) Close() error {
	c.r.close()
	c.w.close()
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return memAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return memAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type memAddr struct{}

func (memAddr) Network() string { return "memory" }
func (memAddr) String() string  { return "tlskex-self-test" }
