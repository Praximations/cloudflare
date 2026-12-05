package access

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/security/internal/lenient"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Supported JWS algorithms. Everything else ("none", HS*, RS384, PS256, …)
// is rejected.
const (
	AlgRS256 = "RS256"
	AlgES256 = "ES256"
	AlgEdDSA = "EdDSA"
)

const (
	minRSABits = 2048
	maxRSABits = 8192 // larger is malformed (the control plane's bound)
	// Keys costlier to verify than this are skipped (with a warning): an
	// attacker can make the edge verify garbage signatures against any key
	// whose issuer and kid are public.
	maxVerifyRSABits = 4096
	maxRSAExponent   = 65537
	maxKidLen        = 256
)

type keyType uint8

const (
	ktRSA keyType = iota + 1
	ktEC
	ktEd25519
)

// algKeyType is the key type each supported algorithm needs.
var algKeyType = map[string]keyType{AlgRS256: ktRSA, AlgES256: ktEC, AlgEdDSA: ktEd25519}

type jwk struct {
	kid string
	kt  keyType
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
	ed  ed25519.PublicKey
}

type jwtValidator struct {
	name      string
	issuer    string
	audiences []string
	header    string // canonical header name
	bearer    bool   // the header is Authorization: require the Bearer scheme
	cookie    string
	byKid     map[string][]*jwk
	keys      []*jwk
}

func newJWTValidator(c *edgeconfig.JWTValidator) (*jwtValidator, []string, error) {
	jv := &jwtValidator{
		name:      c.Name,
		issuer:    c.Issuer,
		audiences: append([]string(nil), c.Audiences...),
		cookie:    strings.TrimSpace(c.Cookie),
		byKid:     map[string][]*jwk{},
	}
	h := strings.TrimSpace(c.Header)
	if h == "" {
		h = "Authorization"
	}
	jv.header = textproto.CanonicalMIMEHeaderKey(h)
	jv.bearer = jv.header == "Authorization"
	keys, warnings, err := parseJWKS(c.JWKS)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range keys {
		jv.keys = append(jv.keys, k)
		jv.byKid[k.kid] = append(jv.byKid[k.kid], k)
	}
	if jv.issuer == "" {
		warnings = append(warnings, "no issuer configured; iss is not checked")
	}
	if len(jv.audiences) == 0 {
		warnings = append(warnings, "no audiences configured; aud is not checked")
	}
	return jv, warnings, nil
}

type rawJWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS parses a JSON Web Key Set. Keys of unsupported types, curves or
// algorithms, and encryption keys, are skipped with a warning; a malformed
// key of a supported type, oversized input or a set without a usable key is
// an error.
func parseJWKS(doc string) ([]*jwk, []string, error) {
	if len(doc) > MaxJWKSBytes {
		return nil, nil, fmt.Errorf("jwks is %d bytes (limit %d)", len(doc), MaxJWKSBytes)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(doc), &set); err != nil {
		return nil, nil, fmt.Errorf("jwks: %v", err)
	}
	if len(set.Keys) > MaxJWKSKeys {
		return nil, nil, fmt.Errorf("jwks has %d keys (limit %d)", len(set.Keys), MaxJWKSKeys)
	}
	var keys []*jwk
	var warnings []string
	for i, raw := range set.Keys {
		var rk rawJWK
		if err := json.Unmarshal(raw, &rk); err != nil {
			return nil, nil, fmt.Errorf("jwks key %d: %v", i, err)
		}
		if len(rk.Kid) > maxKidLen {
			return nil, nil, fmt.Errorf("jwks key %d: kid longer than %d bytes", i, maxKidLen)
		}
		if rk.Use != "" && rk.Use != "sig" {
			warnings = append(warnings, fmt.Sprintf("jwks key %d (kid %q): use %q skipped", i, rk.Kid, rk.Use))
			continue
		}
		k, skip, err := parseKey(&rk)
		if err != nil {
			return nil, nil, fmt.Errorf("jwks key %d (kid %q): %v", i, rk.Kid, err)
		}
		if skip != "" {
			warnings = append(warnings, fmt.Sprintf("jwks key %d (kid %q): %s; skipped", i, rk.Kid, skip))
			continue
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, nil, errors.New("jwks has no usable signing keys")
	}
	return keys, warnings, nil
}

// parseKey returns the key, or a reason to skip it (unsupported), or an
// error (malformed).
func parseKey(rk *rawJWK) (*jwk, string, error) {
	k := &jwk{kid: rk.Kid}
	switch rk.Kty {
	case "RSA":
		if rk.Alg != "" && rk.Alg != AlgRS256 {
			return nil, "unsupported alg " + quoteClip(rk.Alg), nil
		}
		n, err := b64Int(rk.N)
		if err != nil {
			return nil, "", fmt.Errorf("n: %v", err)
		}
		e, err := b64Int(rk.E)
		if err != nil {
			return nil, "", fmt.Errorf("e: %v", err)
		}
		if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
			return nil, "", fmt.Errorf("RSA modulus of %d bits (allowed %d..%d)", bits, minRSABits, maxRSABits)
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > math.MaxInt32 || e.Bit(0) == 0 {
			return nil, "", errors.New("unsupported RSA exponent")
		}
		if bits := n.BitLen(); bits > maxVerifyRSABits {
			return nil, fmt.Sprintf("RSA modulus of %d bits is costlier to verify than the edge allows (at most %d bits)", bits, maxVerifyRSABits), nil
		}
		if e.Int64() > maxRSAExponent {
			return nil, fmt.Sprintf("RSA exponent %d is costlier to verify than the edge allows (at most %d)", e.Int64(), maxRSAExponent), nil
		}
		k.kt, k.rsa = ktRSA, &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		if rk.Crv != "P-256" {
			return nil, "unsupported curve " + quoteClip(rk.Crv), nil
		}
		if rk.Alg != "" && rk.Alg != AlgES256 {
			return nil, "unsupported alg " + quoteClip(rk.Alg), nil
		}
		x, err := b64Fixed(rk.X, 32)
		if err != nil {
			return nil, "", fmt.Errorf("x: %v", err)
		}
		y, err := b64Fixed(rk.Y, 32)
		if err != nil {
			return nil, "", fmt.Errorf("y: %v", err)
		}
		// crypto/ecdh validates that the point is on the curve.
		if _, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, x...), y...)); err != nil {
			return nil, "", errors.New("point is not on P-256")
		}
		k.kt = ktEC
		k.ec = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	case "OKP":
		if rk.Crv != "Ed25519" {
			return nil, "unsupported curve " + quoteClip(rk.Crv), nil
		}
		if rk.Alg != "" && rk.Alg != AlgEdDSA {
			return nil, "unsupported alg " + quoteClip(rk.Alg), nil
		}
		x, err := b64Fixed(rk.X, ed25519.PublicKeySize)
		if err != nil {
			return nil, "", fmt.Errorf("x: %v", err)
		}
		k.kt, k.ed = ktEd25519, ed25519.PublicKey(x)
	default:
		return nil, "unsupported key type " + quoteClip(rk.Kty), nil
	}
	return k, "", nil
}

func b64Int(s string) (*big.Int, error) {
	b, err := b64(s)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("empty")
	}
	return new(big.Int).SetBytes(b), nil
}

func b64Fixed(s string, n int) ([]byte, error) {
	b, err := b64(s)
	if err != nil {
		return nil, err
	}
	if len(b) != n {
		return nil, fmt.Errorf("%d bytes, want %d", len(b), n)
	}
	return b, nil
}

// b64 decodes base64url without padding (RFC 7515 §2).
func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func quoteClip(s string) string { return fmt.Sprintf("%q", clip(s)) }

// findJWT collects the JWT r presents to this zone's validators: the token
// and the validators that read it from where it was found. ambiguous says
// why the request's JWT credentials are ambiguous (a configured header or
// cookie present more than once, or configured locations carrying different
// tokens); notes explain values that are not tokens (an Authorization
// header without the Bearer scheme, e.g. credentials for the origin).
func (v *Verifier) findJWT(r *http.Request) (tok string, cands []*jwtValidator, ambiguous string, notes []string) {
	var cookies []lenient.Pair
	cookiesParsed := false
	for _, jv := range v.jwt {
		var found []string
		switch vals := r.Header[jv.header]; {
		case len(vals) > 1:
			return "", nil, fmt.Sprintf("jwt: more than one %s header", jv.header), notes
		case len(vals) == 1:
			t, note := jv.headerToken(vals[0])
			if note != "" && len(notes) == 0 {
				notes = append(notes, "jwt "+jv.name+": "+note)
			}
			if t != "" {
				found = append(found, t)
			}
		}
		if jv.cookie != "" {
			if !cookiesParsed {
				cookies, cookiesParsed = lenient.Cookies(r.Header["Cookie"], 0), true
			}
			var vals []string
			for _, c := range cookies {
				if c.Name == jv.cookie {
					vals = append(vals, c.Value)
				}
			}
			switch {
			case len(vals) > 1:
				return "", nil, fmt.Sprintf("jwt: more than one %s cookie", jv.cookie), notes
			case len(vals) == 1 && vals[0] != "":
				found = append(found, vals[0])
			}
		}
		for _, t := range found {
			if tok == "" {
				tok = t
			} else if t != tok {
				return "", nil, "jwt: the request carries different tokens", notes
			}
		}
		if len(found) > 0 {
			cands = append(cands, jv)
		}
	}
	return tok, cands, "", notes
}

// headerToken extracts the token from a value of this validator's header:
// the Authorization header needs the Bearer scheme; another header may
// carry the token raw or after "Bearer ".
func (jv *jwtValidator) headerToken(val string) (tok, note string) {
	t := strings.TrimSpace(val)
	if t == "" {
		return "", ""
	}
	scheme, rest, found := strings.Cut(t, " ")
	if found && strings.EqualFold(scheme, "Bearer") {
		return strings.TrimSpace(rest), ""
	}
	if jv.bearer {
		return "", "authorization header is not a Bearer token"
	}
	return t, ""
}

// verifyJWT verifies tok with the candidate validators, in order, until one
// accepts it, spending at most MaxSignatureChecks signature verifications.
func (v *Verifier) verifyJWT(tok string, cands []*jwtValidator, now time.Time) (claims map[string]string, sub string, ok bool, why []string) {
	budget := MaxSignatureChecks
	for _, jv := range cands {
		c, s, err := jv.verify(tok, now, &budget)
		if err == nil {
			return c, s, true, nil
		}
		why = append(why, "jwt "+jv.name+": "+err.Error())
		if errors.Is(err, errSignatureBudget) {
			break
		}
	}
	return nil, "", false, why
}

// Token verification errors (exported for tests and traces).
var (
	ErrMalformed    = errors.New("malformed token")
	ErrAlgorithm    = errors.New("unsupported algorithm")
	ErrUnknownKey   = errors.New("no matching key")
	ErrSignature    = errors.New("invalid signature")
	ErrExpired      = errors.New("token expired")
	ErrNotYetValid  = errors.New("token not yet valid")
	ErrIssuer       = errors.New("wrong issuer")
	ErrAudience     = errors.New("wrong audience")
	ErrMissingClaim = errors.New("missing exp claim")

	errSignatureBudget = errors.New("too many candidate keys: signature check limit per request reached")
)

type jwsHeader struct {
	Alg  string          `json:"alg"`
	Kid  *string         `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

// verify checks one compact JWS: structure, algorithm, key, signature, then
// the registered claims. A signature check spends one unit of budget; none
// left is errSignatureBudget.
func (jv *jwtValidator) verify(token string, now time.Time, budget *int) (map[string]string, string, error) {
	if len(token) > MaxTokenBytes || strings.Count(token, ".") != 2 {
		return nil, "", ErrMalformed
	}
	h64, rest, _ := strings.Cut(token, ".")
	p64, s64, _ := strings.Cut(rest, ".")
	hb, err1 := b64(h64)
	pb, err2 := b64(p64)
	sig, err3 := b64(s64)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, "", ErrMalformed
	}
	hdrFields, err := decodeObject(hb)
	if err != nil {
		return nil, "", ErrMalformed
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, "", ErrMalformed
	}
	if _, crit := hdrFields["crit"]; crit {
		return nil, "", fmt.Errorf("%w: critical header extensions are not supported", ErrMalformed)
	}
	kt, ok := algKeyType[hdr.Alg]
	if !ok {
		return nil, "", fmt.Errorf("%w %q", ErrAlgorithm, clip(hdr.Alg))
	}
	claims, err := decodeObject(pb)
	if err != nil {
		return nil, "", ErrMalformed
	}
	// Cheap pre-filter before any signature work: a token from another
	// issuer is not this validator's (checked again below).
	if jv.issuer != "" {
		if iss, ok := stringClaim(claims, "iss"); !ok || iss != jv.issuer {
			return nil, "", ErrIssuer
		}
	}
	key := jv.key(hdr.Kid, kt)
	if key == nil {
		return nil, "", ErrUnknownKey
	}
	if *budget <= 0 {
		return nil, "", errSignatureBudget
	}
	*budget--
	if !verifySignature(key, hdr.Alg, []byte(token[:len(h64)+1+len(p64)]), sig) {
		return nil, "", ErrSignature
	}
	if err := jv.checkClaims(claims, now); err != nil {
		return nil, "", err
	}
	out := make(map[string]string, len(claims))
	for k, raw := range claims {
		out[k] = claimString(raw)
	}
	sub, _ := stringClaim(claims, "sub")
	return out, sub, nil
}

// key selects the verification key: by kid when the token has one;
// without a kid only when exactly one key of the algorithm's type exists.
func (jv *jwtValidator) key(kid *string, kt keyType) *jwk {
	if kid != nil {
		for _, k := range jv.byKid[*kid] {
			if k.kt == kt {
				return k
			}
		}
		return nil
	}
	var found *jwk
	for _, k := range jv.keys {
		if k.kt == kt {
			if found != nil {
				return nil // ambiguous: require a kid
			}
			found = k
		}
	}
	return found
}

// verifySignature is verifySig; tests wrap it to count signature checks.
var verifySignature = verifySig

func verifySig(k *jwk, alg string, input, sig []byte) bool {
	switch alg {
	case AlgRS256:
		sum := sha256.Sum256(input)
		return k.rsa != nil && rsa.VerifyPKCS1v15(k.rsa, crypto.SHA256, sum[:], sig) == nil
	case AlgES256:
		if k.ec == nil || len(sig) != 64 {
			return false
		}
		sum := sha256.Sum256(input)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		return ecdsa.Verify(k.ec, sum[:], r, s)
	case AlgEdDSA:
		return k.ed != nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(k.ed, input, sig)
	}
	return false
}

func (jv *jwtValidator) checkClaims(claims map[string]json.RawMessage, now time.Time) error {
	exp, ok, err := numericClaim(claims, "exp")
	if err != nil {
		return err
	}
	if !ok {
		return ErrMissingClaim
	}
	nowF := float64(now.UnixNano()) / 1e9
	leeway := Leeway.Seconds()
	if nowF >= exp+leeway {
		return ErrExpired
	}
	if nbf, ok, err := numericClaim(claims, "nbf"); err != nil {
		return err
	} else if ok && nowF+leeway < nbf {
		return ErrNotYetValid
	}
	if jv.issuer != "" {
		if iss, ok := stringClaim(claims, "iss"); !ok || iss != jv.issuer {
			return ErrIssuer
		}
	}
	if len(jv.audiences) > 0 && !jv.audienceOK(claims["aud"]) {
		return ErrAudience
	}
	return nil
}

func (jv *jwtValidator) audienceOK(raw json.RawMessage) bool {
	if raw == nil {
		return false
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		return contains(jv.audiences, one)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return false
	}
	for _, a := range many {
		if contains(jv.audiences, a) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func numericClaim(claims map[string]json.RawMessage, name string) (float64, bool, error) {
	raw, ok := claims[name]
	if !ok {
		return 0, false, nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false, fmt.Errorf("%w: %s is not a number", ErrMalformed, name)
	}
	return f, true, nil
}

func stringClaim(claims map[string]json.RawMessage, name string) (string, bool) {
	raw, ok := claims[name]
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// claimString renders a claim for auth.claims: a JSON string as its value,
// anything else as compact JSON.
func claimString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	var b bytes.Buffer
	if err := json.Compact(&b, raw); err != nil {
		return string(raw)
	}
	return b.String()
}

// decodeObject decodes a JSON object into its members, rejecting duplicate
// member names (different JSON parsers keep different duplicates, which
// would let a token mean one thing here and another at the origin) and
// trailing data.
func decodeObject(b []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, ok := t.(string)
		if !ok {
			return nil, errors.New("invalid member name")
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("duplicate member %q", clip(name))
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[name] = v
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after the JSON object")
	}
	return out, nil
}
