package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// PEM block types.
const (
	pemCertificate  = "CERTIFICATE"
	pemPKCS8Key     = "PRIVATE KEY"
	pemECKey        = "EC PRIVATE KEY"
	pemRSAKey       = "RSA PRIVATE KEY"
	pemECParameters = "EC PARAMETERS" // emitted by "openssl ecparam -genkey"; skipped
)

const (
	// procTypeHeader marks a legacy encrypted PEM block.
	procTypeHeader = "Proc-Type"
	// maxPEMBlocksSeen bounds the blocks ParseKeyPEM skips looking for a key.
	maxPEMBlocksSeen = 64
)

// GenerateKey returns a fresh ECDSA P-256 private key, the platform default
// for certificate keys.
func GenerateKey() (*ecdsa.PrivateKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("certs: generate key: %w", err)
	}
	return k, nil
}

// EncodeKeyPEM encodes k as a PKCS#8 "PRIVATE KEY" PEM block.
func EncodeKeyPEM(k crypto.Signer) ([]byte, error) {
	if k == nil {
		return nil, errors.New("certs: encode key: nil key")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("certs: encode key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPKCS8Key, Bytes: der}), nil
}

// ParseKeyPEM parses the first private key in b. It accepts PKCS#8
// ("PRIVATE KEY"), SEC 1 ("EC PRIVATE KEY") and PKCS#1 ("RSA PRIVATE KEY")
// blocks, skips a leading "EC PARAMETERS" block, and rejects encrypted keys
// and keys that cannot sign.
func ParseKeyPEM(b []byte) (crypto.Signer, error) {
	rest := b
	for range maxPEMBlocksSeen {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == pemECParameters {
			continue
		}
		return parseKeyBlock(block)
	}
	return nil, errors.New("certs: no PEM private key found")
}

func parseKeyBlock(block *pem.Block) (crypto.Signer, error) {
	if _, ok := block.Headers[procTypeHeader]; ok {
		return nil, errors.New("certs: encrypted PEM private keys are not supported")
	}
	var (
		key any
		err error
	)
	switch block.Type {
	case pemPKCS8Key:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case pemECKey:
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case pemRSAKey:
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("certs: unsupported PEM block type %q (want a private key)", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("certs: parse %s: %w", block.Type, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("certs: %T keys cannot sign", key)
	}
	return signer, nil
}

// EncodeChainPEM encodes DER certificates as consecutive "CERTIFICATE" PEM
// blocks, in the given order.
func EncodeChainPEM(der [][]byte) []byte {
	var out []byte
	for _, d := range der {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: d})...)
	}
	return out
}

// ParseChainPEM parses every PEM block in b as a certificate, preserving
// order. Text between blocks is ignored; a block of any other type is an
// error, as is input without certificates.
func ParseChainPEM(b []byte) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("certs: unexpected PEM block type %q in certificate chain", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certs: parse certificate %d: %w", len(chain), err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("certs: no PEM certificates found")
	}
	return chain, nil
}

// Fingerprint returns the lowercase hex SHA-256 of c's DER encoding, or ""
// for a nil certificate.
func Fingerprint(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}
