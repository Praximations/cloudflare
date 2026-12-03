package certs

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	// DefaultLeafValidity is the lifetime of leaves issued by a DevCA when
	// NewDevCA is given zero.
	DefaultLeafValidity = 30 * 24 * time.Hour
	// backdate is subtracted from NotBefore to tolerate clock skew.
	backdate = time.Hour
	// maxCommonNameLen is the X.520 upper bound for a CommonName.
	maxCommonNameLen = 64
)

// GenerateCA creates a self-signed ECDSA P-256 CA certificate valid from one
// hour ago for validity. The CA may sign leaves only (MaxPathLen 0). It
// returns the certificate and its PKCS#8 key, both PEM encoded.
func GenerateCA(commonName string, validity time.Duration) (certPEM, keyPEM []byte, err error) {
	if commonName == "" || len(commonName) > maxCommonNameLen {
		return nil, nil, fmt.Errorf("certs: CA common name must be 1 to %d bytes", maxCommonNameLen)
	}
	if validity <= 0 {
		return nil, nil, errors.New("certs: CA validity must be positive")
	}
	key, err := GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(validity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, fmt.Errorf("certs: create CA certificate: %w", err)
	}
	keyPEM, err = EncodeKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return EncodeChainPEM([][]byte{der}), keyPEM, nil
}

// DevCA is an internal certificate authority for development and private
// deployments. It signs leaves immediately, without challenges. It is safe
// for concurrent use.
type DevCA struct {
	cert         *x509.Certificate
	key          crypto.Signer
	certPEM      []byte
	leafValidity time.Duration
}

var _ Issuer = (*DevCA)(nil)

// NewDevCA loads a CA from its PEM certificate and key (as produced by
// GenerateCA). Leaves are valid for leafValidity, or DefaultLeafValidity if
// it is zero, but never beyond the CA's own NotAfter.
func NewDevCA(caCertPEM, caKeyPEM []byte, leafValidity time.Duration) (*DevCA, error) {
	if leafValidity < 0 {
		return nil, errors.New("certs: dev CA leaf validity must not be negative")
	}
	if leafValidity == 0 {
		leafValidity = DefaultLeafValidity
	}
	chain, err := ParseChainPEM(caCertPEM)
	if err != nil {
		return nil, fmt.Errorf("certs: dev CA certificate: %w", err)
	}
	if len(chain) != 1 {
		return nil, fmt.Errorf("certs: dev CA certificate PEM holds %d certificates, want 1", len(chain))
	}
	cert := chain[0]
	if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("certs: dev CA certificate is not a CA allowed to sign certificates")
	}
	key, err := ParseKeyPEM(caKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("certs: dev CA key: %w", err)
	}
	if !publicKeysEqual(cert.PublicKey, key.Public()) {
		return nil, errors.New("certs: dev CA key does not match its certificate")
	}
	return &DevCA{
		cert:         cert,
		key:          key,
		certPEM:      EncodeChainPEM([][]byte{cert.Raw}),
		leafValidity: leafValidity,
	}, nil
}

// Name implements Issuer.
func (ca *DevCA) Name() string { return "devca" }

// Issue implements Issuer. It signs a leaf for req.Key's public key covering
// req.Hostnames (wildcards allowed) and returns the chain [leaf, CA].
// req.Challenges is ignored.
func (ca *DevCA) Issue(ctx context.Context, req IssueRequest) (*Issued, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := checkRequest(req); err != nil {
		return nil, err
	}
	return ca.sign(req.Key.Public(), req.Hostnames, time.Now())
}

// CertPEM returns the CA certificate in PEM form, for distribution to
// clients that should trust this CA.
func (ca *DevCA) CertPEM() []byte {
	return append([]byte(nil), ca.certPEM...)
}

// Pool returns a new pool holding only the CA certificate.
func (ca *DevCA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// sign issues a TLS server leaf for pub. Hostnames must have been checked.
func (ca *DevCA) sign(pub crypto.PublicKey, hostnames []string, now time.Time) (*Issued, error) {
	notAfter := now.Add(ca.leafValidity)
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, errors.New("certs: dev CA certificate has expired")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: leafCommonName(hostnames)},
		DNSNames:              append([]string(nil), hostnames...),
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		KeyUsage:              leafKeyUsage(pub),
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return nil, fmt.Errorf("certs: sign leaf: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certs: parse signed leaf: %w", err)
	}
	return &Issued{
		ChainDER:  [][]byte{der, ca.cert.Raw},
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

// leafCommonName returns the first hostname, or "" when it is too long to
// be a CommonName (clients use the SANs anyway).
func leafCommonName(hostnames []string) string {
	if len(hostnames) == 0 || len(hostnames[0]) > maxCommonNameLen {
		return ""
	}
	return hostnames[0]
}

// leafKeyUsage is DigitalSignature, plus KeyEncipherment for RSA keys (RSA
// key exchange in TLS 1.2 and earlier).
func leafKeyUsage(pub crypto.PublicKey) x509.KeyUsage {
	ku := x509.KeyUsageDigitalSignature
	if _, ok := pub.(*rsa.PublicKey); ok {
		ku |= x509.KeyUsageKeyEncipherment
	}
	return ku
}

// randomSerial returns a uniformly random 128-bit certificate serial number.
func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("certs: generate serial: %w", err)
	}
	return n, nil
}

// publicKeysEqual reports whether a and b are the same public key.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}
