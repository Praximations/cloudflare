// Package access verifies visitor credentials at the edge and turns them
// into the auth.* and tls.client.* policy signals (contracts C7 and C9).
//
// Three credential kinds are supported, all verified locally from the
// config snapshot (never with a network call):
//
//   - JSON Web Tokens signed with RS256, ES256 or EdDSA (Ed25519) against a
//     static JWKS. "none", the HMAC algorithms and everything else are
//     rejected. exp is required; exp and nbf get 60 seconds of leeway; iss
//     and aud are checked when configured.
//   - Service tokens: a client ID and secret sent in the
//     Platform-Access-Client-Id and Platform-Access-Client-Secret headers.
//     The secret's SHA-256 is compared in constant time; expiry is enforced.
//   - Client certificates (mTLS): a certificate the TLS layer verified
//     against the zone's client CAs.
//
// A credential that fails verification never authenticates; failures are
// reported as auth.valid = false, not as errors, so the access phase rules
// decide what to do.
//
// The request is forwarded with the credentials it carries (except those
// the edge strips), and an origin may read a different one than the edge
// verified. So a request is authenticated only when its credentials are
// unambiguous and every one it presents verifies: a JWT header or cookie
// that appears more than once, configured locations carrying different
// tokens, a repeated service-token header, or a presented JWT or service
// token that fails verification makes the whole request unauthenticated,
// even if another credential verifies. Cookies are parsed leniently, so a
// duplicate a strict parser would drop still counts.
//
// Verification cost is bounded: one token per request, validators are
// pre-filtered by issuer and key ID before any signature work, at most
// MaxSignatureChecks signatures are verified per request, and RSA keys
// over 4096 bits or with an exponent over 65537 are skipped.
package access

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Methods reported in Result.Method (the auth.method signal).
const (
	MethodJWT          = "jwt"
	MethodServiceToken = "service_token"
	MethodMTLS         = "mtls"
)

// Service token headers.
const (
	HeaderClientID     = "Platform-Access-Client-Id"
	HeaderClientSecret = "Platform-Access-Client-Secret"
)

// Limits.
const (
	MaxJWTValidators = 16
	MaxServiceTokens = 10_000
	MaxJWKSBytes     = 256 << 10
	MaxJWKSKeys      = 64
	MaxTokenBytes    = 8192
	maxClientIDLen   = 256
	maxSecretLen     = 1024
	maxClientCAsPEM  = 1 << 20
	maxClientCAs     = 128
	maxDetails       = 8
	// MaxSignatureChecks bounds the signature verifications one request
	// can cause.
	MaxSignatureChecks = 4
)

// Leeway is the clock skew tolerated for exp and nbf.
const Leeway = 60 * time.Second

// Verifier holds the compiled credential verifiers of one zone. It is
// immutable and safe for concurrent use.
type Verifier struct {
	now    func() time.Time
	jwt    []*jwtValidator
	tokens map[string]*serviceToken

	mtls      bool              // client CAs configured and usable
	caDigests map[[32]byte]bool // sha256 of each client CA (DER)
}

type serviceToken struct {
	id      string
	name    string
	hash    [32]byte
	expires time.Time
}

// New compiles a zone's Access section. now defaults to time.Now. Any part
// that cannot be compiled (a JWKS without usable keys, a malformed secret
// hash, an unusable client CA bundle, limits exceeded) is an error: the
// caller must treat the zone's verification as broken rather than run with
// a partial verifier. warnings lists tolerated problems (e.g. JWKS keys of
// unsupported types that were skipped).
func New(a *edgeconfig.Access, now func() time.Time) (v *Verifier, warnings []string, err error) {
	if now == nil {
		now = time.Now
	}
	v = &Verifier{now: now, tokens: map[string]*serviceToken{}}
	if a == nil {
		return v, nil, nil
	}
	if len(a.JWT) > MaxJWTValidators {
		return nil, nil, fmt.Errorf("access: %d JWT validators exceed the limit of %d", len(a.JWT), MaxJWTValidators)
	}
	names := make(map[string]bool, len(a.JWT))
	for i := range a.JWT {
		jv, w, err := newJWTValidator(&a.JWT[i])
		if err != nil {
			return nil, nil, fmt.Errorf("access: jwt validator %q: %w", a.JWT[i].Name, err)
		}
		if names[jv.name] {
			return nil, nil, fmt.Errorf("access: duplicate jwt validator %q", jv.name)
		}
		names[jv.name] = true
		for _, s := range w {
			warnings = append(warnings, fmt.Sprintf("jwt validator %q: %s", jv.name, s))
		}
		v.jwt = append(v.jwt, jv)
	}
	if len(a.ServiceTokens) > MaxServiceTokens {
		return nil, nil, fmt.Errorf("access: %d service tokens exceed the limit of %d", len(a.ServiceTokens), MaxServiceTokens)
	}
	for _, t := range a.ServiceTokens {
		if t.ID == "" || len(t.ID) > maxClientIDLen {
			return nil, nil, fmt.Errorf("access: service token with invalid ID %q", clip(t.ID))
		}
		if _, dup := v.tokens[t.ID]; dup {
			return nil, nil, fmt.Errorf("access: duplicate service token %q", t.ID)
		}
		h, err := hex.DecodeString(strings.TrimSpace(t.SecretSHA256))
		if err != nil || len(h) != sha256.Size {
			return nil, nil, fmt.Errorf("access: service token %q: secret_sha256 is not a hex SHA-256", t.ID)
		}
		st := &serviceToken{id: t.ID, name: t.Name, expires: t.ExpiresAt}
		copy(st.hash[:], h)
		v.tokens[t.ID] = st
	}
	if strings.TrimSpace(a.ClientCAs) != "" {
		d, err := parseClientCAs(a.ClientCAs)
		if err != nil {
			return nil, nil, fmt.Errorf("access: client CAs: %w", err)
		}
		v.mtls, v.caDigests = true, d
	}
	return v, warnings, nil
}

// parseClientCAs returns the SHA-256 of each CA certificate in a PEM
// bundle, with the same rules as the TLS layer: text outside PEM blocks is
// ignored, other block types and unparsable certificates are errors.
func parseClientCAs(pemData string) (map[[32]byte]bool, error) {
	if len(pemData) > maxClientCAsPEM {
		return nil, fmt.Errorf("bundle is %d bytes (limit %d)", len(pemData), maxClientCAsPEM)
	}
	out := map[[32]byte]bool{}
	n := 0
	for rest := []byte(pemData); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", b.Type)
		}
		if n++; n > maxClientCAs {
			return nil, fmt.Errorf("more than %d certificates", maxClientCAs)
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, fmt.Errorf("certificate %d: %w", n, err)
		}
		out[sha256.Sum256(b.Bytes)] = true
	}
	if n == 0 {
		return nil, errors.New("no PEM certificates")
	}
	return out, nil
}

// MTLS reports whether the zone requests client certificates (without them
// tls.client.verified is false for every request).
func (v *Verifier) MTLS() bool { return v != nil && v.mtls }

// Result is the outcome of verifying a request's credentials.
type Result struct {
	Valid   bool
	Method  string            // MethodJWT, MethodServiceToken, MethodMTLS or ""
	Subject string            // JWT "sub", service token ID, or certificate subject
	Claims  map[string]string // JWT claims (strings as is, other values as compact JSON); nil otherwise
	// Details explains failed verifications, for traces (bounded).
	Details []string
}

// Verify checks the credentials r carries (see the package documentation
// for when a request counts as authenticated). The identity is the JWT's
// when the request presents one, else the service token's, else the
// verified client certificate's.
func (v *Verifier) Verify(r *http.Request) *Result {
	res := &Result{}
	if v == nil || r == nil {
		return res
	}
	now := v.now()
	tok, cands, ambiguous, notes := v.findJWT(r)
	for _, n := range notes {
		res.detail(n)
	}
	if ambiguous != "" {
		res.detail(ambiguous)
		return res
	}
	var jwtRes *Result
	if tok != "" {
		claims, sub, ok, why := v.verifyJWT(tok, cands, now)
		if !ok {
			for _, w := range why {
				res.detail(w)
			}
			return res
		}
		jwtRes = &Result{Valid: true, Method: MethodJWT, Subject: sub, Claims: claims}
	}
	id, presented, ok, why := v.verifyServiceToken(r, now)
	if presented && !ok {
		res.detail("service token: " + why)
		return res
	}
	switch {
	case jwtRes != nil:
		return jwtRes
	case ok:
		return &Result{Valid: true, Method: MethodServiceToken, Subject: id}
	}
	if cc := v.ClientCert(r); cc.Verified {
		return &Result{Valid: true, Method: MethodMTLS, Subject: cc.Subject}
	}
	return res
}

func (r *Result) detail(s string) {
	if len(r.Details) < maxDetails {
		r.Details = append(r.Details, s)
	}
}

// dummyHash is compared against when a client ID is unknown, so a lookup
// miss costs the same as a wrong secret.
var dummyHash = sha256.Sum256([]byte("access: no such service token"))

// verifyServiceToken verifies the service-token headers. presented is
// false when the request carries neither; a repeated header is ambiguous
// and fails.
func (v *Verifier) verifyServiceToken(r *http.Request, now time.Time) (id string, presented, ok bool, why string) {
	ids, secrets := r.Header[HeaderClientID], r.Header[HeaderClientSecret]
	if len(ids) > 1 || len(secrets) > 1 {
		return "", true, false, "more than one client ID or secret header"
	}
	var secret string
	if len(ids) == 1 {
		id = ids[0]
	}
	if len(secrets) == 1 {
		secret = secrets[0]
	}
	if id == "" && secret == "" {
		return "", false, false, ""
	}
	if id == "" || secret == "" || len(id) > maxClientIDLen || len(secret) > maxSecretLen {
		return "", true, false, "incomplete or oversized credentials"
	}
	got := sha256.Sum256([]byte(secret))
	t := v.tokens[id]
	want := dummyHash
	if t != nil {
		want = t.hash
	}
	match := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	switch {
	case t == nil || !match:
		return "", true, false, "unknown client ID or wrong secret"
	case !t.expires.IsZero() && !now.Before(t.expires):
		return "", true, false, "token expired"
	}
	return t.id, true, true, ""
}

// ClientCert describes the client certificate of a request.
type ClientCert struct {
	// Requested reports whether the zone requests client certificates;
	// when false no certificate can verify (tls.client.verified is false).
	Requested   bool
	Verified    bool
	Subject     string // leaf subject (RFC 2253 form) when verified
	Fingerprint string // hex SHA-256 of the leaf (DER) when verified
}

// ClientCert reports the request's verified client certificate. A chain
// counts only if the TLS layer verified it and it ends at one of this
// zone's client CAs (defence in depth against a certificate verified for
// another zone).
func (v *Verifier) ClientCert(r *http.Request) ClientCert {
	if v == nil || !v.mtls {
		return ClientCert{}
	}
	cc := ClientCert{Requested: true}
	if r == nil || r.TLS == nil {
		return cc
	}
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil || chain[len(chain)-1] == nil {
			continue
		}
		if !v.caDigests[sha256.Sum256(chain[len(chain)-1].Raw)] {
			continue
		}
		leaf := chain[0]
		fp := sha256.Sum256(leaf.Raw)
		cc.Verified = true
		cc.Subject = leaf.Subject.String()
		cc.Fingerprint = hex.EncodeToString(fp[:])
		return cc
	}
	return cc
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}
