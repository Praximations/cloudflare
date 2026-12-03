package certs

import (
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Upload limits.
const (
	maxUploadPEMBytes  = 64 << 10 // per input: chain PEM and key PEM
	maxUploadChainCert = 10
)

// Parsed is a validated, user-supplied certificate chain and key.
type Parsed struct {
	Leaf      *x509.Certificate
	Chain     []*x509.Certificate // full chain as uploaded, leaf first
	Hostnames []string            // leaf DNS SANs: lowercased, deduplicated, sorted
	NotBefore time.Time           // leaf validity window
	NotAfter  time.Time
	SHA256    string // Fingerprint of the leaf
	ChainPEM  string // canonical re-encoding of Chain
	KeyPEM    string // the key re-encoded as PKCS#8
}

// ParseUpload validates an uploaded chain and private key. It checks size
// limits, that the key matches the leaf, that the leaf is valid at now and
// names at least one DNS SAN, and that every certificate is signed by the
// next one. It does not verify the chain up to a trusted root; checking that
// the SANs belong to the zone is the caller's job.
func ParseUpload(chainPEM, keyPEM []byte, now time.Time) (*Parsed, error) {
	if err := checkUploadSize("certificate chain", chainPEM); err != nil {
		return nil, err
	}
	if err := checkUploadSize("private key", keyPEM); err != nil {
		return nil, err
	}
	chain, err := ParseChainPEM(chainPEM)
	if err != nil {
		return nil, err
	}
	if len(chain) > maxUploadChainCert {
		return nil, fmt.Errorf("certs: chain has %d certificates, limit is %d", len(chain), maxUploadChainCert)
	}
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	leaf := chain[0]
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		return nil, errors.New("certs: private key does not match the leaf certificate")
	}
	if err := checkValidAt(leaf, now); err != nil {
		return nil, err
	}
	if err := checkChainOrder(chain); err != nil {
		return nil, err
	}
	hostnames := leafHostnames(leaf)
	if len(hostnames) == 0 {
		return nil, errors.New("certs: leaf certificate has no DNS subject alternative names")
	}
	canonicalKey, err := EncodeKeyPEM(key)
	if err != nil {
		return nil, err
	}
	return &Parsed{
		Leaf:      leaf,
		Chain:     chain,
		Hostnames: hostnames,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		SHA256:    Fingerprint(leaf),
		ChainPEM:  string(EncodeChainPEM(rawChain(chain))),
		KeyPEM:    string(canonicalKey),
	}, nil
}

func checkUploadSize(what string, b []byte) error {
	switch {
	case len(b) == 0:
		return fmt.Errorf("certs: %s is empty", what)
	case len(b) > maxUploadPEMBytes:
		return fmt.Errorf("certs: %s is %d bytes, limit is %d", what, len(b), maxUploadPEMBytes)
	}
	return nil
}

func checkValidAt(c *x509.Certificate, now time.Time) error {
	switch {
	case now.Before(c.NotBefore):
		return fmt.Errorf("certs: leaf certificate is not valid until %s", c.NotBefore.UTC().Format(time.RFC3339))
	case now.After(c.NotAfter):
		return fmt.Errorf("certs: leaf certificate expired at %s", c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// checkChainOrder requires chain[i] to be signed by chain[i+1].
func checkChainOrder(chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return fmt.Errorf("certs: certificate %d is not signed by certificate %d "+
				"(the chain must be ordered leaf first, each followed by its issuer): %w", i, i+1, err)
		}
	}
	return nil
}

// leafHostnames returns c's DNS SANs lowercased, deduplicated and sorted.
func leafHostnames(c *x509.Certificate) []string {
	names := make([]string, 0, len(c.DNSNames))
	for _, n := range c.DNSNames {
		if n != "" {
			names = append(names, strings.ToLower(n))
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func rawChain(chain []*x509.Certificate) [][]byte {
	der := make([][]byte, len(chain))
	for i, c := range chain {
		der[i] = c.Raw
	}
	return der
}
