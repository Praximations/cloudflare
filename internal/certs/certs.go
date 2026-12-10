// Package certs issues and parses TLS certificates. It knows nothing about
// storage or distribution: the control plane persists results and implements
// the challenge Solvers (publishing challenge material to every edge).
package certs

import (
	"context"
	"crypto"
	"time"
)

// IssueRequest asks an Issuer for a certificate.
type IssueRequest struct {
	Hostnames []string      // SANs; may include wildcards ("*.example.com")
	Key       crypto.Signer // caller-generated key (ECDSA P-256 by default); issuer-agnostic
	// Challenges lists acceptable ACME challenge types in preference order,
	// e.g. {"dns-01", "http-01"}. Wildcards require dns-01. Ignored by
	// issuers that do not use challenges.
	Challenges []string
}

// Issued is a signed certificate chain.
type Issued struct {
	ChainDER  [][]byte // leaf first
	NotBefore time.Time
	NotAfter  time.Time
}

// Issuer obtains certificates. Implementations: DevCA (internal CA for
// development and private deployments) and ACMEIssuer (Let's Encrypt or any
// RFC 8555 CA). Future: Vault PKI, an origin CA, other public CAs.
type Issuer interface {
	Name() string
	// Issue may block for minutes (ACME); it must honour ctx.
	Issue(ctx context.Context, req IssueRequest) (*Issued, error)
}

// Challenge is challenge material to publish.
type Challenge struct {
	Type   string // "http-01" | "dns-01"
	Domain string // identifier being validated (no "*." prefix)
	Token  string // http-01 path token
	Value  string // http-01 key authorization | dns-01 TXT value
}

// Solver publishes and withdraws ACME challenge material.
type Solver interface {
	Type() string // "http-01" | "dns-01"
	// Present returns only once the material is live on every live edge.
	Present(ctx context.Context, ch Challenge) error
	CleanUp(ctx context.Context, ch Challenge) error
}

// BatchSolver is a Solver that can publish and withdraw several challenges
// (of its type) in one step. ACMEIssuer uses it for all the challenges of
// an order: when publishing is slow (every edge must serve the material,
// and a staged rollout bakes each change), one step per order instead of
// one per authorization is what keeps an issuance within its bounds.
type BatchSolver interface {
	Solver
	// PresentAll returns only once every challenge is live on every live
	// edge. On error, some may have been published: CleanUpAll follows.
	PresentAll(ctx context.Context, chs []Challenge) error
	// CleanUpAll withdraws chs; material already gone is not an error.
	CleanUpAll(ctx context.Context, chs []Challenge) error
}
