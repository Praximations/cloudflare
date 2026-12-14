package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Per-pool origin CA bundles (edgeconfig.Pool.OriginCAPEM).
//
// In ssl_mode strict, the origins of a pool with a bundle are verified
// against that bundle alone, instead of Options.OriginRootCAs, so a
// private-CA origin can use strict without every edge trusting its CA for
// every tenant. Under full, flexible and off the bundle has no effect.
//
// Each View parses every distinct bundle once into an *x509.CertPool keyed
// by the full SHA-256 of the bundle text, reusing the pools of the
// previous Build (Runtime originCAs), so a config load parses only new
// bundles and the cache never holds more than one pool per pool of the
// latest config. The transport cache key carries the same digest: two
// bundles never share a transport or a pooled connection. The wire
// OriginCAID (64 bits of that digest) is only checked for consistency,
// never used as a key: finding a second bundle with another pool's 64-bit
// ID must not buy that pool's trust.
//
// A bundle the control plane should never have let through (it does not
// parse, breaks a limit, or its ID does not match) fails its pool closed,
// and only its pool: the config loads with a warning (the load_warnings
// alarm), the pool's transports trust no root at all, so its strict
// requests fail verification (502 origin_tls_invalid), and every other
// pool and tenant is unaffected. Rejecting the whole config instead would
// freeze every tenant of every edge on its last good config, for example
// after a store restore, or on an edge whose x509 parser is stricter than
// the one that accepted the bundle. The control plane checks the same
// limits at save time (model.ParseOriginCAPEM).

const (
	maxOriginCABytes = 64 << 10 // = model.MaxOriginCABytes
	maxOriginCACerts = 20       // = model.MaxOriginCACerts
)

// unusableOriginCA is the originCA key (and transportKey.ca) of every pool
// whose bundle is unusable: their transports trust no root. It cannot
// collide with a digest (64 hex digits).
const unusableOriginCA = "unusable"

// originCA is a pool's parsed origin CA bundle; the zero value means none.
type originCA struct {
	key   string         // hex SHA-256 of the bundle text, or unusableOriginCA
	roots *x509.CertPool // the bundle's certificates; empty for an unusable bundle
}

// buildOriginCAs parses the origin CA bundles of pools into v.poolCAs and
// records this generation's CA pools for the next Build. An unusable
// bundle gets a warning and roots that trust nothing.
func (v *View) buildOriginCAs(pools []edgeconfig.Pool) {
	var prev map[string]*x509.CertPool
	if p := v.rt.originCAs.Load(); p != nil {
		prev = *p
	}
	cur := make(map[string]*x509.CertPool)
	for i := range pools {
		p := &pools[i]
		if p.OriginCAPEM == "" && p.OriginCAID == "" {
			continue
		}
		ca, err := originCAOf(p, cur, prev)
		if err != nil {
			v.warnf("pool %s: origin CA bundle unusable, its origins fail verification in ssl_mode strict: %v", p.ID, err)
			ca = originCA{key: unusableOriginCA, roots: x509.NewCertPool()}
		} else {
			cur[ca.key] = ca.roots
		}
		if v.poolCAs == nil {
			v.poolCAs = make(map[string]originCA)
		}
		v.poolCAs[p.ID] = ca
	}
	v.rt.originCAs.Store(&cur)
}

// originCAOf returns pool p's bundle: reused from this Build (cur) or the
// previous one (prev) when the same bundle text was parsed there, parsed
// otherwise. It checks p.OriginCAID against the bundle.
func originCAOf(p *edgeconfig.Pool, cur, prev map[string]*x509.CertPool) (originCA, error) {
	if p.OriginCAPEM == "" {
		return originCA{}, errors.New("origin_ca_id without origin_ca_pem")
	}
	sum := sha256.Sum256([]byte(p.OriginCAPEM))
	if id := hex.EncodeToString(sum[:8]); p.OriginCAID != id { // compile.OriginCAID
		return originCA{}, fmt.Errorf("origin_ca_id does not match origin_ca_pem (computed %s)", id)
	}
	key := hex.EncodeToString(sum[:])
	roots := cur[key]
	if roots == nil {
		roots = prev[key]
	}
	if roots == nil {
		var err error
		if roots, err = parseOriginCA(p.OriginCAPEM); err != nil {
			return originCA{}, fmt.Errorf("origin_ca_pem: %w", err)
		}
	}
	return originCA{key: key, roots: roots}, nil
}

// parseOriginCA parses a bundle: at most maxOriginCABytes, 1 to
// maxOriginCACerts PEM CERTIFICATE blocks that all parse, and nothing but
// whitespace around them.
func parseOriginCA(pemText string) (*x509.CertPool, error) {
	if len(pemText) > maxOriginCABytes {
		return nil, fmt.Errorf("%d bytes exceed the limit of %d", len(pemText), maxOriginCABytes)
	}
	roots := x509.NewCertPool()
	rest := []byte(pemText)
	n := 0
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			break
		}
		b, r := pem.Decode(rest)
		if b == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, errors.New("data outside PEM CERTIFICATE blocks")
		}
		rest = r
		n++
		if n > maxOriginCACerts {
			return nil, fmt.Errorf("more than %d certificates", maxOriginCACerts)
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("block %d is not a CERTIFICATE", n)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("block %d: %w", n, err)
		}
		roots.AddCert(c)
	}
	if n == 0 {
		return nil, errors.New("no certificate")
	}
	return roots, nil
}

// poolRoots returns the roots of a pool's bundle for a transport. It never
// returns nil, which would mean the system roots: a bundle that is missing
// here fails verification instead of falling back.
func poolRoots(roots *x509.CertPool) *x509.CertPool {
	if roots == nil {
		return x509.NewCertPool()
	}
	return roots
}
