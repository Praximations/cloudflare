package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// clientCert issues a client-auth certificate for cn.
func (ca *testCA) clientCert(t testing.TB, cn string) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (ca *testCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// mtlsConfig: mtls.test and mtls2.test request client certificates (CAs
// given), other.test does not, badca.test has an unusable bundle. One server
// certificate covers every host, so a client may offer a session ticket of
// one zone to another.
func mtlsConfig(t testing.TB, edgeCA *testCA, cas, cas2 string) *edgeconfig.Config {
	t.Helper()
	zone := func(id, name, clientCAs string) edgeconfig.Zone {
		z := zoneCfg(id, name, "full", hostCfg("www."+name, routeCfg("r-"+id, "/", "p1")))
		if clientCAs != "" {
			z.Access = &edgeconfig.Access{ClientCAs: clientCAs}
		}
		return z
	}
	cfg := baseConfig([]edgeconfig.Zone{
		zone("z1", "mtls.test", cas),
		zone("z2", "mtls2.test", cas2),
		zone("z3", "other.test", ""),
		zone("z4", "badca.test", "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n"),
	}, poolCfg("p1", "round_robin", edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}))
	cfg.Certs = []edgeconfig.Cert{edgeCA.edgeCert(t, "edge", 1, leafOpts{dns: []string{
		"*.mtls.test", "*.mtls2.test", "*.other.test", "*.badca.test"}})}
	return cfg
}

// mtlsEdge serves the current view of cur over TLS; the handler behind
// Ingress reports what the request's TLS state says about the client.
func mtlsEdge(t *testing.T, cur *atomic.Pointer[View], hits *atomic.Int64) *httptest.Server {
	t.Helper()
	report := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		cn := ""
		if len(r.TLS.VerifiedChains) > 0 {
			cn = r.TLS.VerifiedChains[0][0].Subject.CommonName
		}
		_, _ = fmt.Fprintf(w, "chains=%d cn=%s resumed=%v", len(r.TLS.VerifiedChains), cn, r.TLS.DidResume)
	})
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur.Load().Ingress(report).ServeHTTP(w, r)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		return cur.Load().GetConfigForClient(h)
	}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// stickyCache offers its session for every server name (a faulty or hostile
// client cache), so tests can try to resume a session in another zone.
// Frozen, it keeps the first session it got.
type stickyCache struct {
	mu     sync.Mutex
	cs     *tls.ClientSessionState
	frozen bool
}

func (c *stickyCache) Get(string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cs, c.cs != nil
}

func (c *stickyCache) Put(_ string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cs != nil && !(c.frozen && c.cs != nil) {
		c.cs = cs
	}
}

type mtlsClient struct {
	roots *x509.CertPool
	cert  *tls.Certificate // nil: present none when asked
	cache tls.ClientSessionCache
	asked atomic.Int64 // CertificateRequests received
}

// get requests https://www.<zone>/ from edge.
func (c *mtlsClient) get(t *testing.T, edge *httptest.Server, zone string) (string, error) {
	t.Helper()
	conf := &tls.Config{
		RootCAs:            c.roots,
		ServerName:         "www." + zone,
		ClientSessionCache: c.cache,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c.asked.Add(1)
			if c.cert == nil {
				return &tls.Certificate{}, nil
			}
			return c.cert, nil
		},
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: conf}
	defer tr.CloseIdleConnections()
	req, _ := http.NewRequest(http.MethodGet, edge.URL+"/", nil)
	req.Host = "www." + zone
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	return string(b), err
}

func TestMTLS(t *testing.T) {
	edgeCA, clientCA, otherCA := newTestCA(t, "edge ca"), newTestCA(t, "client ca"), newTestCA(t, "other ca")
	var cur atomic.Pointer[View]
	v := mustBuild(t, newRT(Options{}), mtlsConfig(t, edgeCA, clientCA.pem(), clientCA.pem()))
	cur.Store(v)
	var hits atomic.Int64
	edge := mtlsEdge(t, &cur, &hits)

	if w := v.Warnings(); len(w) != 1 || !strings.Contains(w[0], "zone badca.test: client CAs unusable, mTLS off") {
		t.Fatalf("warnings %q", w)
	}

	t.Run("trusted client certificate", func(t *testing.T) {
		c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice")}
		body, err := c.get(t, edge, "mtls.test")
		if err != nil || body != "chains=1 cn=alice resumed=false" || c.asked.Load() != 1 {
			t.Fatalf("%q %v (asked %d)", body, err, c.asked.Load())
		}
	})
	t.Run("certificate of another CA fails the handshake", func(t *testing.T) {
		before := hits.Load()
		c := &mtlsClient{roots: edgeCA.pool, cert: otherCA.clientCert(t, "mallory")}
		if body, err := c.get(t, edge, "mtls.test"); err == nil {
			t.Fatalf("accepted: %q", body)
		}
		if hits.Load() != before {
			t.Fatal("request reached the pipeline")
		}
		// TLS 1.2 fails in the handshake itself.
		conn, err := tls.Dial("tcp", edge.Listener.Addr().String(), &tls.Config{
			RootCAs: edgeCA.pool, ServerName: "www.mtls.test", MaxVersion: tls.VersionTLS12,
			Certificates: []tls.Certificate{*otherCA.clientCert(t, "mallory")},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return otherCA.clientCert(t, "mallory"), nil
			},
		})
		if err == nil {
			conn.Close()
			t.Fatal("TLS 1.2 handshake accepted an untrusted client certificate")
		}
	})
	t.Run("no client certificate", func(t *testing.T) {
		c := &mtlsClient{roots: edgeCA.pool}
		body, err := c.get(t, edge, "mtls.test")
		if err != nil || body != "chains=0 cn= resumed=false" || c.asked.Load() != 1 {
			t.Fatalf("%q %v (asked %d)", body, err, c.asked.Load())
		}
	})
	t.Run("zones without client CAs never ask", func(t *testing.T) {
		for _, zone := range []string{"other.test", "badca.test"} {
			c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice")}
			body, err := c.get(t, edge, zone)
			if err != nil || body != "chains=0 cn= resumed=false" || c.asked.Load() != 0 {
				t.Fatalf("%s: %q %v (asked %d)", zone, body, err, c.asked.Load())
			}
		}
	})
	t.Run("zone config", func(t *testing.T) {
		for zone, want := range map[string]tls.ClientAuthType{
			"www.mtls.test": tls.VerifyClientCertIfGiven, "www.other.test": tls.NoClientCert, "www.badca.test": tls.NoClientCert,
		} {
			conf, err := v.GetConfigForClient(&tls.ClientHelloInfo{ServerName: zone})
			if err != nil || conf.ClientAuth != want || (want == tls.NoClientCert) != (conf.ClientCAs == nil) {
				t.Fatalf("%s: %v %v", zone, conf.ClientAuth, err)
			}
		}
	})
}

// A session resumes only in the zone (and with the CA set) it was verified
// for: Go does not re-verify a resumed session's client certificate.
func TestMTLSSessionResumption(t *testing.T) {
	edgeCA, clientCA, otherCA := newTestCA(t, "edge ca"), newTestCA(t, "client ca"), newTestCA(t, "other ca")
	start := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var nowNS atomic.Int64
	nowNS.Store(start.UnixNano())
	rt := newRT(Options{Now: func() time.Time { return time.Unix(0, nowNS.Load()) }})
	var cur atomic.Pointer[View]
	cur.Store(mustBuild(t, rt, mtlsConfig(t, edgeCA, clientCA.pem(), clientCA.pem())))
	var hits atomic.Int64
	edge := mtlsEdge(t, &cur, &hits)

	verified := func(c *mtlsClient, zone, want string) {
		t.Helper()
		body, err := c.get(t, edge, zone)
		if err != nil || body != want {
			t.Fatalf("%s: %q %v, want %q", zone, body, err, want)
		}
	}
	const fresh, resumed = "chains=1 cn=alice resumed=false", "chains=1 cn=alice resumed=true"

	t.Run("same zone resumes with its verified chain", func(t *testing.T) {
		c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice"), cache: &stickyCache{}}
		verified(c, "mtls.test", fresh)
		verified(c, "mtls.test", resumed)
	})
	t.Run("not into another zone", func(t *testing.T) {
		c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice"), cache: &stickyCache{frozen: true}}
		verified(c, "mtls.test", fresh)
		// Same CAs, other zone: a full handshake, which verifies again.
		verified(c, "mtls2.test", fresh)
		// A zone without mTLS must not see the other zone's chain.
		c.cert = nil
		if body, err := c.get(t, edge, "other.test"); err != nil || body != "chains=0 cn= resumed=false" {
			t.Fatalf("other.test: %q %v", body, err)
		}
		// And without a certificate, mtls2.test sees none.
		if body, err := c.get(t, edge, "mtls2.test"); err != nil || body != "chains=0 cn= resumed=false" {
			t.Fatalf("mtls2.test without a certificate: %q %v", body, err)
		}
	})
	t.Run("a changed CA set invalidates sessions", func(t *testing.T) {
		c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice"), cache: &stickyCache{}}
		verified(c, "mtls.test", fresh)
		// A new snapshot with the same CAs keeps sessions.
		cur.Store(mustBuild(t, rt, mtlsConfig(t, edgeCA, clientCA.pem(), clientCA.pem())))
		verified(c, "mtls.test", resumed)
		// A new CA set does not, even when it still trusts the client.
		cur.Store(mustBuild(t, rt, mtlsConfig(t, edgeCA, clientCA.pem()+otherCA.pem(), clientCA.pem())))
		verified(c, "mtls.test", fresh)
		// Once the client's CA is gone, it is refused.
		cur.Store(mustBuild(t, rt, mtlsConfig(t, edgeCA, otherCA.pem(), clientCA.pem())))
		if body, err := c.get(t, edge, "mtls.test"); err == nil {
			t.Fatalf("revoked CA still accepted: %q", body)
		}
	})
	t.Run("ticket keys rotate daily, the previous day's still resume", func(t *testing.T) {
		cur.Store(mustBuild(t, rt, mtlsConfig(t, edgeCA, clientCA.pem(), clientCA.pem())))
		c := &mtlsClient{roots: edgeCA.pool, cert: clientCA.clientCert(t, "alice"), cache: &stickyCache{frozen: true}}
		verified(c, "mtls.test", fresh)
		nowNS.Add(int64(25 * time.Hour))
		verified(c, "mtls.test", resumed)
		nowNS.Add(int64(24 * time.Hour))
		verified(c, "mtls.test", fresh)
	})
}

func TestParseClientCAs(t *testing.T) {
	ca1, ca2 := newTestCA(t, "one"), newTestCA(t, "two")
	tests := []struct {
		name string
		pem  string
		err  string
	}{
		{"one", ca1.pem(), ""},
		{"two with openssl noise", "subject=CN = one\n" + ca1.pem() + "\nissuer=CN = two\n" + ca2.pem(), ""},
		{"empty", "  \n", "no PEM certificates"},
		{"not a certificate block", ca1.pem() + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "unexpected PEM block"},
		{"corrupt certificate", "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydA==\n-----END CERTIFICATE-----\n", "certificate 1"},
		{"too many", strings.Repeat(ca1.pem(), maxClientCAs+1), "more than"},
		{"too large", strings.Repeat("x", maxClientCAsPEM+1), "bytes (limit"},
	}
	digests := map[[32]byte]string{}
	for _, tt := range tests {
		pool, digest, err := parseClientCAs(tt.pem)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) || pool != nil {
				t.Errorf("%s: err %v, want %q", tt.name, err, tt.err)
			}
			continue
		}
		if err != nil || pool == nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if prev, dup := digests[digest]; dup {
			t.Errorf("%s and %s share a digest", tt.name, prev)
		}
		digests[digest] = tt.name
	}
	// The digest covers the certificates, not the surrounding text.
	_, d1, _ := parseClientCAs(ca1.pem())
	_, d2, _ := parseClientCAs("# comment\n" + ca1.pem())
	if d1 != d2 {
		t.Fatal("digest depends on text outside the PEM blocks")
	}
}
