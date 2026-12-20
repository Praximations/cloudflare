package tlskex

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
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

// ErrPQUnavailable is wrapped by every SelfTest failure of the key
// exchange.
var ErrPQUnavailable = errors.New("tlskex: post-quantum key exchange unavailable")

// ErrDefaultClassical is wrapped (with ErrPQUnavailable) by a SelfTest
// failure where a handshake restricted to the hybrid groups works but one
// with the default settings negotiates a classical group (GODEBUG
// tlsmlkem=0): links in "prefer" mode (every endpoint that leaves
// CurvePreferences nil) are classical, links Require'd are not.
var ErrDefaultClassical = errors.New("tlskex: the default key exchange is classical")

// ErrSelfTestCertificate is wrapped by a SelfTest failure caused by the
// certificate policy of this process, not by the key exchange: no
// certificate the self-test can make is allowed (GODEBUG tlsauth, FIPS
// 140-3 mode), or a handshake failed on its certificate. It does not wrap
// ErrPQUnavailable: the key exchange was not tested. With Go 1.27 it does
// not happen (see SelfTest); RequireWorks reports false for it, so the
// "require" modes do not start untested.
var ErrSelfTestCertificate = errors.New("tlskex: the self-test certificate is not allowed in this process (GODEBUG tlsauth, FIPS 140-3 mode): the key exchange was not tested")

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
// negotiate a hybrid group too). It tests the key exchange only: its
// certificate is an ephemeral self-signed one of the first kind this
// process's certificate policy allows, generated once per process: ECDSA
// P-256, else ML-DSA-65 (GODEBUG tlsauth=no256ecc or tlsauth=pq), else
// ECDSA P-384 (tlsauth=no256ecc where ML-DSA is unavailable: FIPS 140-3
// module v1.0.0, which refuses tlsauth=pq at start). It returns nil, or an
// error wrapping ErrPQUnavailable, and also ErrDefaultClassical when only
// the default handshake is classical, or ErrSelfTestCertificate (and not
// ErrPQUnavailable) when the failure is the certificate's. It takes a few
// milliseconds and at most 5 seconds (or until ctx ends).
//
// With Go 1.27 the defaults lose the hybrid under GODEBUG tlsmlkem=0
// (ErrDefaultClassical); GODEBUG tlssecpmlkem=0 removes only the two
// SecP*MLKEM groups and keeps X25519MLKEM768; FIPS 140-3 mode
// (GODEBUG fips140=on) keeps the hybrids; tlsauth=no256ecc and tlsauth=pq
// change the certificate (ML-DSA-65), not the key exchange. Measured on
// go1.27.5.
func SelfTest(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, selfTestTimeout)
	defer cancel()
	tc, err := pickedCert()
	if err != nil {
		return err // wraps ErrSelfTestCertificate
	}
	r, err := selfHandshake(ctx, tc.cert, tc.pool, true)
	switch {
	case certPolicyError(err):
		return fmt.Errorf("%w: a handshake with the %s certificate failed on the certificate: %v", ErrSelfTestCertificate, tc.kind, err)
	case err != nil:
		return fmt.Errorf("%w: a handshake restricted to the hybrid groups failed: %v", ErrPQUnavailable, err)
	case !r.Hybrid():
		return fmt.Errorf("%w: a handshake restricted to the hybrid groups negotiated %s", ErrPQUnavailable, r.Label)
	}
	r, err = selfHandshake(ctx, tc.cert, tc.pool, false)
	switch {
	case certPolicyError(err):
		return fmt.Errorf("%w: a handshake with the %s certificate failed on the certificate: %v", ErrSelfTestCertificate, tc.kind, err)
	case err != nil:
		return fmt.Errorf("%w: a handshake with the default settings failed: %v", ErrPQUnavailable, err)
	case !r.Hybrid():
		return fmt.Errorf("%w: %w: a handshake with the default settings negotiated %s (is GODEBUG tlsmlkem=0 set?)", ErrPQUnavailable, ErrDefaultClassical, r.Label)
	}
	return nil
}

// certPolicyError reports whether a self-test handshake failed because the
// certificate policy of this process (GODEBUG tlsauth) refused the
// certificate or its signature algorithm on either side. crypto/tls
// reports it with an unexported error type only, whose text names the
// setting; pickCert normally keeps such a certificate out already.
func certPolicyError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "GODEBUG setting tlsauth")
}

const selfTestName = "tlskex.self-test.invalid"

// certKind is a kind of self-test certificate.
type certKind int

const (
	// certP256 (ECDSA P-256) is the fastest: refused by GODEBUG
	// tlsauth=no256ecc and tlsauth=pq.
	certP256 certKind = iota
	// certMLDSA65 (ML-DSA-65, crypto/mldsa) is allowed by every tlsauth
	// value of Go 1.27 and the only kind tlsauth=pq allows; unavailable
	// with the FIPS 140-3 module v1.0.0.
	certMLDSA65
	// certP384 (ECDSA P-384) is allowed by tlsauth=no256ecc.
	certP384
)

// selfTestKinds are the kinds SelfTest tries, in order (tests change it in
// a subprocess).
var selfTestKinds = []certKind{certP256, certMLDSA65, certP384}

func (k certKind) String() string {
	switch k {
	case certP256:
		return "ECDSA-P256"
	case certMLDSA65:
		return "ML-DSA-65"
	case certP384:
		return "ECDSA-P384"
	}
	return fmt.Sprintf("certKind(%d)", int(k))
}

// scheme is the TLS 1.3 signature algorithm of a certificate of kind k.
func (k certKind) scheme() tls.SignatureScheme {
	switch k {
	case certMLDSA65:
		return tls.MLDSA65
	case certP384:
		return tls.ECDSAWithP384AndSHA384
	}
	return tls.ECDSAWithP256AndSHA256
}

// testCert is a self-test certificate and a pool trusting it.
type testCert struct {
	kind certKind
	cert tls.Certificate
	pool *x509.CertPool
}

var (
	certOnce sync.Once
	certVal  testCert
	certErr  error
)

// pickedCert returns the self-test's certificate, picked and generated once
// per process (pickCert).
func pickedCert() (testCert, error) {
	certOnce.Do(func() { certVal, certErr = pickCert(selfTestKinds) })
	return certVal, certErr
}

// selfTestCert returns the self-test's certificate and a pool trusting it.
func selfTestCert() (tls.Certificate, *x509.CertPool, error) {
	tc, err := pickedCert()
	return tc.cert, tc.pool, err
}

// pickCert returns a certificate of the first of kinds this process may
// authenticate a TLS 1.3 server with (certAllowed), generating them in
// turn (one key and one self-signature each, valid for 10 years); an error
// wrapping ErrSelfTestCertificate when none may be used.
func pickCert(kinds []certKind) (testCert, error) {
	var why []string
	for _, k := range kinds {
		tc, err := newTestCert(k)
		if err == nil {
			err = certAllowed(&tc.cert, k.scheme())
		}
		if err == nil {
			return tc, nil
		}
		why = append(why, fmt.Sprintf("%s: %v", k, err))
	}
	return testCert{}, fmt.Errorf("%w: %s", ErrSelfTestCertificate, strings.Join(why, "; "))
}

// certAllowed returns nil if this process may authenticate a TLS 1.3
// server with c, which signs with scheme: crypto/tls checks its public key
// and signature algorithm against GODEBUG tlsauth and FIPS 140-3 mode as
// it does when it picks a server's certificate
// (ClientHelloInfo.SupportsCertificate); a client applies the same policy
// to the chain it accepts.
func certAllowed(c *tls.Certificate, scheme tls.SignatureScheme) error {
	chi := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{scheme}}
	return chi.SupportsCertificate(c)
}

// newTestCert generates a self-signed certificate of kind k for
// selfTestName.
func newTestCert(k certKind) (testCert, error) {
	var (
		key crypto.Signer
		pub any
		err error
	)
	switch k {
	case certMLDSA65:
		var sk *mldsa.PrivateKey
		if sk, err = mldsa.GenerateKey(mldsa.MLDSA65()); err == nil {
			key, pub = sk, sk.PublicKey()
		}
	case certP384:
		var sk *ecdsa.PrivateKey
		if sk, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err == nil {
			key, pub = sk, &sk.PublicKey
		}
	default:
		var sk *ecdsa.PrivateKey
		if sk, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err == nil {
			key, pub = sk, &sk.PublicKey
		}
	}
	if err != nil {
		return testCert{}, err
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if err != nil {
		return testCert{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return testCert{}, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return testCert{kind: k, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool: pool}, nil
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
	switch {
	case cerr != nil && serr != nil && cerr.Error() != serr.Error():
		// Both: the side that refused names why (a certificate policy
		// error is the server's when it refuses its own certificate).
		return Result{}, fmt.Errorf("%w (server: %v)", cerr, serr)
	case cerr != nil:
		return Result{}, cerr
	case serr != nil:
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
