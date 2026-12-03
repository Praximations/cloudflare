package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

// newTestCA returns a DevCA backed by a freshly generated CA valid for a
// year.
func newTestCA(t *testing.T, leafValidity time.Duration) *DevCA {
	t.Helper()
	return newTestCAValid(t, 365*24*time.Hour, leafValidity)
}

// newTestCAValid returns a DevCA whose CA certificate is valid for
// caValidity.
func newTestCAValid(t *testing.T, caValidity, leafValidity time.Duration) *DevCA {
	t.Helper()
	certPEM, keyPEM, err := GenerateCA("Test Dev CA", caValidity)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	ca, err := NewDevCA(certPEM, keyPEM, leafValidity)
	if err != nil {
		t.Fatalf("NewDevCA: %v", err)
	}
	return ca
}

func mustECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func mustRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return k
}

func mustEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return k
}

// testCert is a certificate and its key, built by makeCert.
type testCert struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// certOpts describes a certificate for makeCert.
type certOpts struct {
	cn        string
	dnsNames  []string
	isCA      bool
	notBefore time.Time
	notAfter  time.Time
}

// makeCert creates a certificate described by o, signed by parent (or
// self-signed when parent is nil).
func makeCert(t *testing.T, o certOpts, parent *testCert) *testCert {
	t.Helper()
	key := mustECKey(t)
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: o.cn},
		DNSNames:              o.dnsNames,
		NotBefore:             o.notBefore,
		NotAfter:              o.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  o.isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if o.isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tmpl.ExtKeyUsage = nil
	}
	signerCert, signerKey := tmpl, crypto.Signer(key)
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate(%s): %v", o.cn, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate(%s): %v", o.cn, err)
	}
	return &testCert{cert: c, key: key}
}

func chainPEMOf(certs ...*testCert) []byte {
	der := make([][]byte, len(certs))
	for i, c := range certs {
		der[i] = c.cert.Raw
	}
	return EncodeChainPEM(der)
}

func mustKeyPEM(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	b, err := EncodeKeyPEM(k)
	if err != nil {
		t.Fatalf("EncodeKeyPEM: %v", err)
	}
	return b
}
