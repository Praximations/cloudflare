package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Bounds on a zone's client CA bundle (Access.ClientCAs).
const (
	maxClientCAsPEM = 1 << 20
	maxClientCAs    = 128
)

// enableMTLS parses pemData once for this snapshot and, if it is usable,
// makes zv request and verify client certificates. A bundle that cannot be
// used is reported as a warning and leaves mTLS off for the zone (no client
// certificate is requested, so tls.client.verified is never true).
func (v *View) enableMTLS(zv *zoneView, pemData string) {
	pool, digest, err := parseClientCAs(pemData)
	if err != nil {
		v.warnf("zone %s: client CAs unusable, mTLS off: %v", zv.name, err)
		return
	}
	zv.mtls, zv.caDigest = true, digest
	zv.tls.ClientAuth = tls.VerifyClientCertIfGiven
	zv.tls.ClientCAs = pool
	ep := ticketEpoch(v.rt.now())
	zv.tls.SetSessionTicketKeys(v.rt.mtlsTicketKeys(zv.name, digest, ep))
	zv.ticketEp.Store(ep)
}

// rotateTicketKeys installs the current rotation period's session ticket
// keys on an mTLS zone's config when the period has changed since they were
// set. tls.Config.SetSessionTicketKeys is safe for concurrent use.
func (v *View) rotateTicketKeys(zv *zoneView) {
	ep := ticketEpoch(v.rt.now())
	if old := zv.ticketEp.Load(); old == ep || !zv.ticketEp.CompareAndSwap(old, ep) {
		return
	}
	zv.tls.SetSessionTicketKeys(v.rt.mtlsTicketKeys(zv.name, zv.caDigest, ep))
}

// ticketEpoch is the session ticket key rotation period containing t.
func ticketEpoch(t time.Time) int64 {
	return t.Unix() / int64(ticketKeyRotation/time.Second)
}

// parseClientCAs parses a PEM bundle of CA certificates into a pool and
// returns a digest of the certificates (DER, in order). Text outside PEM
// blocks is ignored (bundles often carry openssl's "subject=" lines); a PEM
// block that is not a certificate, a certificate that does not parse, an
// empty bundle and oversized input are errors.
func parseClientCAs(pemData string) (*x509.CertPool, [32]byte, error) {
	var digest [32]byte
	if len(pemData) > maxClientCAsPEM {
		return nil, digest, fmt.Errorf("bundle is %d bytes (limit %d)", len(pemData), maxClientCAsPEM)
	}
	pool := x509.NewCertPool()
	h := sha256.New()
	n := 0
	for rest := []byte(pemData); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, digest, fmt.Errorf("unexpected PEM block %q", b.Type)
		}
		if n++; n > maxClientCAs {
			return nil, digest, fmt.Errorf("more than %d certificates", maxClientCAs)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, digest, fmt.Errorf("certificate %d: %w", n, err)
		}
		pool.AddCert(c)
		h.Write(b.Bytes)
	}
	if n == 0 {
		return nil, digest, errors.New("no PEM certificates")
	}
	copy(digest[:], h.Sum(nil))
	return pool, digest, nil
}
