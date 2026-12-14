package health

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Bounds of a pool's origin CA bundle (model.MaxOriginCABytes,
// model.MaxOriginCACerts; the proxy's maxOriginCABytes, maxOriginCACerts).
const (
	maxOriginCABytes = 64 << 10
	maxOriginCACerts = 20
)

// originCARoots returns the roots of a pool's origin CA bundle
// (edgeconfig.Pool.OriginCAPEM): https probes of the pool's origins verify
// against it alone, as the proxy does in ssl_mode strict, so a private-CA
// origin is reported healthy when it presents a certificate of its CA (and
// unhealthy when it does not). It accepts exactly what the proxy accepts
// (proxy parseOriginCA): a bundle the proxy finds unusable fails its pool
// closed there (the config still loads, with a warning), and here every
// probe of the pool fails with the error, never verifying against other
// roots or against the usable part of a bad bundle. The returned pool is
// empty on error.
func originCARoots(caPEM string) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	if err := addOriginCAs(roots, caPEM); err != nil {
		return x509.NewCertPool(), fmt.Errorf("the pool's origin CA bundle is unusable: %w", err)
	}
	return roots, nil
}

// addOriginCAs adds the certificates of bundle to roots: at most
// maxOriginCABytes, 1 to maxOriginCACerts PEM CERTIFICATE blocks that all
// parse, and nothing but whitespace around them.
func addOriginCAs(roots *x509.CertPool, bundle string) error {
	if len(bundle) > maxOriginCABytes {
		return fmt.Errorf("%d bytes exceed the limit of %d", len(bundle), maxOriginCABytes)
	}
	rest := []byte(bundle)
	n := 0
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		b, r := pem.Decode(rest)
		if b == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return errors.New("data outside PEM CERTIFICATE blocks")
		}
		rest = r
		n++
		if n > maxOriginCACerts {
			return fmt.Errorf("more than %d certificates", maxOriginCACerts)
		}
		if b.Type != "CERTIFICATE" {
			return fmt.Errorf("block %d is not a CERTIFICATE", n)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return fmt.Errorf("block %d: %w", n, err)
		}
		roots.AddCert(c)
	}
	if n == 0 {
		return errors.New("no certificate")
	}
	return nil
}
