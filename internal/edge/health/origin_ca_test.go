package health

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// unrelatedCAPEM returns a fresh self-signed CA certificate as PEM.
func unrelatedCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "unrelated ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// keyPEM returns a fresh private key as a PEM block.
func keyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// TestHTTPSProbeWithPoolOriginCA: https checks of a pool with an origin CA
// bundle verify against the bundle alone. The origin's certificate is
// httptest's self-signed one, standing in for a private CA.
func TestHTTPSProbeWithPoolOriginCA(t *testing.T) {
	srv := newStatusServer(t, true)
	addr, port := hostPort(t, srv.URL)
	bundle := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	trusted := x509.NewCertPool()
	trusted.AddCert(srv.Certificate())

	tests := []struct {
		name   string
		roots  *x509.CertPool // Options.RootCAs
		bundle string
		want   state
	}{
		{"bundle trusts the origin (system roots do not)", nil, bundle, stateHealthy},
		{"bundle replaces RootCAs", trusted, unrelatedCAPEM(t), stateUnhealthy},
		{"unusable bundle fails every probe", trusted, "not a certificate", stateUnhealthy},
		// The proxy fails such a pool closed (it loads the config with a
		// warning); the probes must not trust the usable part either.
		{"bundle with a private key block fails every probe", trusted, bundle + keyPEM(t), stateUnhealthy},
		{"bundle over the certificate limit fails every probe", trusted, strings.Repeat(bundle, 21), stateUnhealthy},
		{"no bundle: RootCAs as before", trusted, "", stateHealthy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestChecker(t, Options{RootCAs: tt.roots})
			p := poolWith("p", fastCheck("https"), edgeconfig.Origin{Name: "a", Address: addr, Port: port})
			p.OriginCAPEM = tt.bundle
			c.Reconcile([]edgeconfig.Pool{p})
			waitState(t, c, "p/a", tt.want)
		})
	}

	// A bundle change restarts the probe with the new roots.
	c := newTestChecker(t, Options{})
	p := poolWith("p", fastCheck("https"), edgeconfig.Origin{Name: "a", Address: addr, Port: port})
	p.OriginCAPEM = unrelatedCAPEM(t)
	c.Reconcile([]edgeconfig.Pool{p})
	waitState(t, c, "p/a", stateUnhealthy)
	p.OriginCAPEM = bundle
	c.Reconcile([]edgeconfig.Pool{p})
	waitState(t, c, "p/a", stateHealthy)
}
