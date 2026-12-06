package model

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"
)

// Access: credential verification for a zone. The edge verifies JWTs
// (against static JWKS documents), service tokens (client ID + secret)
// and client certificates locally; rules in the access phase decide what
// to do with the resulting auth.* and tls.client.* signals.

const (
	KindAccessConfig   = "access_configs"
	PrefixAccessConfig = "ac"
	KindServiceToken   = "service_tokens"
	PrefixServiceToken = "st"
)

// Access limits.
const (
	MaxJWTValidators       = 10
	MaxJWKSKeys            = 20
	MaxJWKSBytes           = 64 << 10
	MaxJWTAudiences        = 20
	MaxClientCAs           = 20
	MaxClientCAsBytes      = 256 << 10
	MaxServiceTokens       = 100 // per zone
	MaxServiceTokenTTL     = 5 * 365 * 24 * time.Hour
	maxAccessIssuerLen     = 1024
	maxAccessAudienceLen   = 256
	maxServiceTokenNameLen = 128
)

var (
	accessNameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	// httpTokenRe matches HTTP header and cookie names (RFC 9110 token).
	httpTokenRe = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
)

// AccessConfig is a zone's credential verification setup (one per zone).
type AccessConfig struct {
	Meta
	ZoneID string         `json:"zone_id"`
	JWT    []JWTValidator `json:"jwt"`
	// ClientCAs is a PEM bundle of 1..20 CA certificates. When set, the edge
	// requests client certificates for the zone's hosts; verified
	// certificates set tls.client.verified.
	ClientCAs string `json:"client_cas,omitempty"`
}

func (a *AccessConfig) ScopeID() string { return a.ZoneID }

// JWTValidator verifies JSON Web Tokens against a static key set.
type JWTValidator struct {
	Name      string   `json:"name"`   // unique within the config; ^[a-z][a-z0-9_-]{0,63}$
	Issuer    string   `json:"issuer"` // required "iss" value
	Audiences []string `json:"audiences,omitempty"`
	// JWKS is the JSON Web Key Set document: 1..20 public signature keys,
	// each RSA (2048..4096 bits, exponent at most 65537, alg RS256), EC
	// P-256 (ES256) or OKP Ed25519 (EdDSA), with unique "kid" values.
	JWKS   string `json:"jwks"`
	Header string `json:"header,omitempty"` // default "Authorization" (Bearer scheme)
	Cookie string `json:"cookie,omitempty"` // optional cookie carrying the token
}

// Normalize trims fields, compacts the JWKS document and canonicalises the
// CA bundle (certificates re-encoded, order kept). Invalid values are kept
// so that Validate can report them.
func (a *AccessConfig) Normalize() {
	for i := range a.JWT {
		j := &a.JWT[i]
		j.Name = strings.TrimSpace(j.Name)
		j.Issuer = strings.TrimSpace(j.Issuer)
		j.Header = strings.TrimSpace(j.Header)
		j.Cookie = strings.TrimSpace(j.Cookie)
		for k := range j.Audiences {
			j.Audiences[k] = strings.TrimSpace(j.Audiences[k])
		}
		var buf bytes.Buffer
		if len(j.JWKS) <= MaxJWKSBytes && json.Compact(&buf, []byte(j.JWKS)) == nil {
			j.JWKS = buf.String()
		}
	}
	if a.JWT == nil {
		a.JWT = []JWTValidator{}
	}
	a.ClientCAs = strings.TrimSpace(a.ClientCAs)
	if a.ClientCAs != "" {
		if certs, err := ParseClientCAs(a.ClientCAs); err == nil {
			var b strings.Builder
			for _, c := range certs {
				b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
			}
			a.ClientCAs = b.String()
		}
	}
}

// Validate checks every validator and the CA bundle. An access config must
// configure something: at least one validator or a CA bundle.
func (a *AccessConfig) Validate() error {
	ve := &ValidationError{}
	if a.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if len(a.JWT) == 0 && a.ClientCAs == "" {
		ve.Add("", "an access configuration needs at least one JWT validator or client_cas; delete it instead")
	}
	if len(a.JWT) > MaxJWTValidators {
		ve.Add("jwt", "has %d validators; the limit is %d", len(a.JWT), MaxJWTValidators)
		return ve.Err()
	}
	names := map[string]bool{}
	for i, j := range a.JWT {
		f := fmt.Sprintf("jwt[%d]", i)
		ve.Merge(f, j.Validate())
		if names[j.Name] {
			ve.Add(f+".name", "duplicate validator name %q", j.Name)
		}
		names[j.Name] = true
	}
	if a.ClientCAs != "" {
		if _, err := ParseClientCAs(a.ClientCAs); err != nil {
			ve.Add("client_cas", "%s", err.Error())
		}
	}
	return ve.Err()
}

// Validate checks one JWT validator.
func (j JWTValidator) Validate() error {
	ve := &ValidationError{}
	if !accessNameRe.MatchString(j.Name) {
		ve.Add("name", "must be 1-64 characters of a-z, 0-9, '_' and '-', starting with a letter")
	}
	if j.Issuer == "" || len(j.Issuer) > maxAccessIssuerLen || !printableLine(j.Issuer) {
		ve.Add("issuer", "must be 1-%d bytes of printable text", maxAccessIssuerLen)
	}
	if len(j.Audiences) > MaxJWTAudiences {
		ve.Add("audiences", "has %d audiences; the limit is %d", len(j.Audiences), MaxJWTAudiences)
	}
	seen := map[string]bool{}
	for i, aud := range j.Audiences {
		f := fmt.Sprintf("audiences[%d]", i)
		switch {
		case aud == "" || len(aud) > maxAccessAudienceLen || !printableLine(aud):
			ve.Add(f, "must be 1-%d bytes of printable text", maxAccessAudienceLen)
		case seen[aud]:
			ve.Add(f, "duplicate audience %q", clip(aud, 80))
		}
		seen[aud] = true
	}
	if err := ValidateJWKS(j.JWKS); err != nil {
		ve.Add("jwks", "%s", err.Error())
	}
	if j.Header != "" && !httpTokenRe.MatchString(j.Header) {
		ve.Add("header", "must be a valid HTTP header name")
	}
	if j.Cookie != "" && !httpTokenRe.MatchString(j.Cookie) {
		ve.Add("cookie", "must be a valid cookie name")
	}
	return ve.Err()
}

// jwk is the subset of RFC 7517/7518/8037 key members we check.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
	// Private and symmetric key members must be absent.
	D   *json.RawMessage `json:"d"`
	P   *json.RawMessage `json:"p"`
	Q   *json.RawMessage `json:"q"`
	DP  *json.RawMessage `json:"dp"`
	DQ  *json.RawMessage `json:"dq"`
	QI  *json.RawMessage `json:"qi"`
	K   *json.RawMessage `json:"k"`
	Oth *json.RawMessage `json:"oth"`
}

// ValidateJWKS checks a JSON Web Key Set document: it parses, holds 1..20
// public signature keys the edge can verify (see MaxRSAKeyBits), and every
// "kid" is unique (and present when there is more than one key). Symmetric
// ("oct") and private keys are rejected: the document is published to
// every edge. Errors name the key ("keys[2]: ...").
func ValidateJWKS(doc string) error {
	if strings.TrimSpace(doc) == "" {
		return fmt.Errorf("required")
	}
	if len(doc) > MaxJWKSBytes {
		return fmt.Errorf("document larger than %d bytes", MaxJWKSBytes)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &set); err != nil {
		return fmt.Errorf("not a JSON Web Key Set: %v", err)
	}
	if len(set.Keys) == 0 || len(set.Keys) > MaxJWKSKeys {
		return fmt.Errorf("must hold between 1 and %d keys, has %d", MaxJWKSKeys, len(set.Keys))
	}
	kids := map[string]bool{}
	for i, raw := range set.Keys {
		var k jwk
		if err := json.Unmarshal(raw, &k); err != nil {
			return fmt.Errorf("keys[%d]: not a JSON Web Key: %v", i, err)
		}
		if err := checkJWK(k); err != nil {
			return fmt.Errorf("keys[%d]: %v", i, err)
		}
		if k.Kid == "" && len(set.Keys) > 1 {
			return fmt.Errorf("keys[%d]: \"kid\" is required when the set has more than one key", i)
		}
		if kids[k.Kid] {
			return fmt.Errorf("keys[%d]: duplicate kid %q", i, clip(k.Kid, 80))
		}
		kids[k.Kid] = true
	}
	return nil
}

// Key limits. The edge (internal/edge/security/access) verifies RS256,
// ES256 (P-256) and EdDSA (Ed25519) signatures only; it skips RSA keys
// over 4096 bits or with an exponent over 65537 (they are costlier to
// verify than it allows) and decodes key members as strict unpadded
// base64url. The control plane accepts exactly the keys the edge uses, so
// a published key never breaks or silently drops out of a zone's Access.
const (
	MinRSAKeyBits  = 2048
	MaxRSAKeyBits  = 4096
	MaxRSAExponent = 65537
)

// jwkAlg is the one JWS algorithm allowed for each key type ("alg" may
// also be absent).
var jwkAlg = map[string]string{"RSA": "RS256", "EC": "ES256", "OKP": "EdDSA"}

// b64url is the edge's decoder: unpadded base64url with zero padding bits.
var b64url = base64.RawURLEncoding.Strict()

func checkJWK(k jwk) error {
	if k.Kty == "oct" {
		return fmt.Errorf("symmetric (\"oct\") keys are not allowed; publish public keys only")
	}
	if k.D != nil || k.P != nil || k.Q != nil || k.DP != nil || k.DQ != nil || k.QI != nil || k.K != nil || k.Oth != nil {
		return fmt.Errorf("private key material is not allowed; publish public keys only")
	}
	if len(k.Kid) > 256 || !printableLine(k.Kid) {
		return fmt.Errorf("\"kid\" must be at most 256 bytes of printable text")
	}
	if k.Use != "" && k.Use != "sig" {
		return fmt.Errorf("\"use\" must be \"sig\"")
	}
	alg, ok := jwkAlg[k.Kty]
	if !ok {
		return fmt.Errorf("key type %q is not allowed (RSA, EC or OKP)", clip(k.Kty, 32))
	}
	if k.Alg != "" && k.Alg != alg {
		return fmt.Errorf("\"alg\" %q is not supported for %s keys (only %s; the edge verifies RS256, ES256 and EdDSA)", clip(k.Alg, 32), k.Kty, alg)
	}
	switch k.Kty {
	case "RSA":
		n, err := b64uint(k.N)
		if err != nil {
			return fmt.Errorf("\"n\": %v", err)
		}
		if bits := n.BitLen(); bits < MinRSAKeyBits || bits > MaxRSAKeyBits {
			return fmt.Errorf("RSA modulus has %d bits; at least %d and at most %d are supported", bits, MinRSAKeyBits, MaxRSAKeyBits)
		}
		e, err := b64uint(k.E)
		if err != nil {
			return fmt.Errorf("\"e\": %v", err)
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > MaxRSAExponent || e.Bit(0) == 0 {
			return fmt.Errorf("RSA public exponent must be odd and between 3 and %d", MaxRSAExponent)
		}
	case "EC":
		if k.Crv != "P-256" {
			return fmt.Errorf("EC curve %q is not supported (only P-256)", clip(k.Crv, 32))
		}
		x, err := b64fixed(k.X, 32)
		if err != nil {
			return fmt.Errorf("\"x\": %v", err)
		}
		y, err := b64fixed(k.Y, 32)
		if err != nil {
			return fmt.Errorf("\"y\": %v", err)
		}
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return fmt.Errorf("the point is not on curve P-256")
		}
	case "OKP":
		if k.Crv != "Ed25519" {
			return fmt.Errorf("OKP curve %q is not supported (only Ed25519)", clip(k.Crv, 32))
		}
		if _, err := b64fixed(k.X, 32); err != nil {
			return fmt.Errorf("\"x\": %v", err)
		}
	}
	return nil
}

// b64uint decodes an unpadded base64url big-endian unsigned integer.
func b64uint(s string) (*big.Int, error) {
	if s == "" {
		return nil, fmt.Errorf("required")
	}
	b, err := b64url.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not strict unpadded base64url")
	}
	return new(big.Int).SetBytes(b), nil
}

// b64fixed decodes an unpadded base64url value of exactly n bytes.
func b64fixed(s string, n int) ([]byte, error) {
	b, err := b64url.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not strict unpadded base64url")
	}
	if len(b) != n {
		return nil, fmt.Errorf("must be a %d-byte base64url value, has %d bytes", n, len(b))
	}
	return b, nil
}

// ParseClientCAs parses a PEM bundle of 1..MaxClientCAs CA certificates.
// Blocks other than CERTIFICATE (in particular private keys) and
// certificates that are not CAs are rejected.
func ParseClientCAs(bundle string) ([]*x509.Certificate, error) {
	if len(bundle) > MaxClientCAsBytes {
		return nil, fmt.Errorf("bundle larger than %d bytes", MaxClientCAsBytes)
	}
	rest := []byte(bundle)
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("PEM block %d is a %q; only CERTIFICATE blocks are allowed", len(out)+1, clip(block.Type, 40))
		}
		if len(out) == MaxClientCAs {
			return nil, fmt.Errorf("more than %d certificates", MaxClientCAs)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d does not parse: %v", len(out)+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("certificate %d (%s) is not a CA certificate", len(out)+1, clip(c.Subject.String(), 120))
		}
		out = append(out, c)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, fmt.Errorf("unexpected data after the last PEM block")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no PEM certificates found")
	}
	return out, nil
}

// ServiceToken authenticates machines to a zone with a client ID (the
// token ID) and a secret. Only the secret's SHA-256 is stored; the secret
// is shown once, when the token is created or rotated.
type ServiceToken struct {
	Meta
	ZoneID string `json:"zone_id"`
	Name   string `json:"name"`
	// SecretSHA256 is the lowercase hex SHA-256 of the secret as presented
	// by clients. Never returned by the API (see Redacted).
	SecretSHA256 string     `json:"secret_sha256,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	// Status is TokenActive or TokenExpired at the time of an API
	// response (see View); it is never stored. Only active tokens are
	// published to the edges.
	Status string `json:"status,omitempty"`
}

// Service token statuses (ServiceToken.Status).
const (
	TokenActive  = "active"
	TokenExpired = "expired"
)

func (t *ServiceToken) ScopeID() string { return t.ZoneID }

// Redacted returns a copy without the secret hash, for API responses.
func (t *ServiceToken) Redacted() *ServiceToken {
	cp := *t
	cp.SecretSHA256 = ""
	if t.ExpiresAt != nil {
		e := *t.ExpiresAt
		cp.ExpiresAt = &e
	}
	return &cp
}

// View returns the token as API responses show it at now: redacted, with
// its Status.
func (t *ServiceToken) View(now time.Time) *ServiceToken {
	cp := t.Redacted()
	cp.Status = TokenActive
	if t.Expired(now) {
		cp.Status = TokenExpired
	}
	return cp
}

// Expired reports whether the token has expired at now.
func (t *ServiceToken) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt)
}

// Normalize trims the name, drops a zero expiry and clears Status.
func (t *ServiceToken) Normalize() {
	t.Name = strings.TrimSpace(t.Name)
	t.Status = "" // computed for responses, never stored
	if t.ExpiresAt != nil {
		if t.ExpiresAt.IsZero() {
			t.ExpiresAt = nil
		} else {
			e := t.ExpiresAt.UTC()
			t.ExpiresAt = &e
		}
	}
}

// Validate checks the zone, name and secret hash. The expiry window is
// checked by the control plane, which owns the clock.
func (t *ServiceToken) Validate() error {
	ve := &ValidationError{}
	if t.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if t.Name == "" || len(t.Name) > maxServiceTokenNameLen || !printableLine(t.Name) {
		ve.Add("name", "must be 1-%d bytes of printable text", maxServiceTokenNameLen)
	}
	if !IsSHA256Hex(t.SecretSHA256) {
		ve.Add("secret_sha256", "must be a lowercase hex SHA-256")
	}
	return ve.Err()
}

// IsSHA256Hex reports whether s is a lowercase hex SHA-256 digest.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
