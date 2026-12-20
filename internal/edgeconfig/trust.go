package edgeconfig

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// ---- trust set --------------------------------------------------------------

// TrustedKey is a public key an edge trusts, with the signature algorithm
// it verifies. Pub's type is the algorithm's: ed25519.PublicKey for
// AlgEd25519, an ML-DSA-65 *mldsa.PublicKey for AlgMLDSA65.
type TrustedKey struct {
	Alg string
	Pub crypto.PublicKey
}

// Equal reports whether x is the same public key as k (by the encoding of
// k's algorithm). x may also be a TrustedKey, which must then have k's
// algorithm too.
func (k TrustedKey) Equal(x crypto.PublicKey) bool {
	if t, ok := x.(TrustedKey); ok {
		if t.Alg != k.Alg {
			return false
		}
		x = t.Pub
	}
	a, ok := algorithms[k.Alg]
	if !ok {
		return false
	}
	kb, ok1 := a.keyBytes(k.Pub)
	xb, ok2 := a.keyBytes(x)
	return ok1 && ok2 && bytes.Equal(kb, xb)
}

// Keys is a trust set: trusted public keys indexed by key id (KeyIDFor).
// Verify (the signer's check) requires a valid signature for every
// algorithm in it (AND across algorithms) from any of its keys of that
// algorithm (OR within one); an edge requires only the algorithms of its
// TrustPolicy.
type Keys map[string]TrustedKey

// NewKeys indexes ed25519 public keys by KeyID.
func NewKeys(pubs ...ed25519.PublicKey) Keys {
	k := make(Keys, len(pubs))
	for _, p := range pubs {
		k[KeyID(p)] = TrustedKey{Alg: AlgEd25519, Pub: p}
	}
	return k
}

// Add trusts pub for algorithm alg and returns its key id. An algorithm
// this build cannot verify, or a key that is not one of alg's, is an
// error (so a trust file of an unknown algorithm fails an edge at start,
// not at its first config). Adding a key again is a no-op.
func (k Keys) Add(alg string, pub crypto.PublicKey) (id string, err error) {
	id, err = KeyIDFor(alg, pub)
	if err != nil {
		return "", err
	}
	if k == nil {
		return "", errors.New("edgeconfig: Add to a nil Keys")
	}
	if old, ok := k[id]; ok {
		if old.Equal(TrustedKey{Alg: alg, Pub: pub}) {
			return id, nil
		}
		return "", fmt.Errorf("edgeconfig: key id %s is already taken by another %s key", id, old.Alg)
	}
	k[id] = TrustedKey{Alg: alg, Pub: pub}
	return id, nil
}

// Algorithms returns the distinct algorithms of the trust set, sorted:
// those Verify requires a signature for (an edge's TrustPolicy may require
// fewer).
func (k Keys) Algorithms() []string {
	var out []string
	for _, t := range k {
		if !slices.Contains(out, t.Alg) {
			out = append(out, t.Alg)
		}
	}
	slices.Sort(out)
	return out
}

// ---- acceptance policy ----------------------------------------------------------

// DefaultRequired returns the algorithms an edge requires when it names
// none: ed25519, the algorithm of schema 1. An ed25519-only trust set
// with it accepts and rejects exactly what Verify does. NewTrustPolicy
// also keeps each of them required, whatever else is named, for as long
// as a key of it is trusted.
func DefaultRequired() []string { return []string{AlgEd25519} }

// TrustPolicy is an edge's acceptance rule: the keys it trusts and, decided
// separately, the algorithms it requires. A config is accepted when its
// digest matches its content, it carries at least one valid signature by
// a trusted key, and a valid signature by a trusted key for every
// Required algorithm. A trusted algorithm that is not required is checked
// and reported (Verify's AlgCheck) but never enforced, so trusting a key
// never makes an edge reject a config it accepted before; requiring an
// algorithm is the separate step, taken once every config carries its
// signature, and from then on a config without it is refused even if
// every other algorithm signed it (no downgrade). Build it with
// NewTrustPolicy. The zero TrustPolicy (no keys) disables verification.
type TrustPolicy struct {
	// Keys is the trust set.
	Keys Keys
	// Required are the required algorithms (sorted, distinct, each with a
	// key in Keys when built by NewTrustPolicy). Empty (a TrustPolicy built by hand)
	// requires one valid signature by any trusted key.
	Required []string
}

// NewTrustPolicy returns the policy of trust set keys requiring required
// (DefaultRequired when empty). Naming algorithms adds to the default:
// an algorithm of DefaultRequired (ed25519) stays required while a key
// of it is trusted, so requiring a new algorithm never drops ed25519 by
// accident (a config signed with the new algorithm alone would then be
// accepted); to stop requiring it, stop trusting it (remove its keys).
// Each required algorithm must be registered and have a key in keys:
// requiring an algorithm without a trusted key, or removing an
// algorithm's last key from the trust set while it is named, is an
// error, so an edge fails at start rather than rejecting every config.
// Without keys, required must be empty (verification disabled: the zero
// TrustPolicy).
func NewTrustPolicy(keys Keys, required []string) (TrustPolicy, error) {
	if len(keys) == 0 {
		if len(required) > 0 {
			return TrustPolicy{}, fmt.Errorf("edgeconfig: algorithm %s is required, but no key is trusted", clipReported(required[0]))
		}
		return TrustPolicy{}, nil
	}
	trusted := keys.Algorithms()
	defaulted := len(required) == 0
	req := slices.Clone(required)
	if defaulted {
		req = DefaultRequired()
	} else {
		for _, alg := range DefaultRequired() {
			if slices.Contains(trusted, alg) {
				req = append(req, alg)
			}
		}
	}
	slices.Sort(req)
	req = slices.Compact(req)
	for _, alg := range req {
		if _, ok := algorithms[alg]; !ok {
			return TrustPolicy{}, fmt.Errorf("edgeconfig: required algorithm %q: unsupported signature algorithm", clipReported(alg))
		}
		if !slices.Contains(trusted, alg) {
			if defaulted {
				return TrustPolicy{}, fmt.Errorf("edgeconfig: algorithm %s is required by default, but no %s key is trusted (trusted: %s); name the required algorithms",
					alg, alg, strings.Join(trusted, ", "))
			}
			return TrustPolicy{}, fmt.Errorf("edgeconfig: algorithm %s is required, but no %s key is trusted (trusted: %s)", alg, alg, strings.Join(trusted, ", "))
		}
	}
	return TrustPolicy{Keys: maps.Clone(keys), Required: req}, nil
}

// Optional returns the trusted algorithms p does not require, sorted.
func (p TrustPolicy) Optional() []string {
	var out []string
	for _, alg := range p.Keys.Algorithms() {
		if !slices.Contains(p.Required, alg) {
			out = append(out, alg)
		}
	}
	return out
}

// RequiredKeys returns the trusted keys of p's required algorithms: the
// strict Verify with them decides exactly as p.Verify does (signatures by
// keys of algorithms p does not require are ignored by both), so a
// checker built on Verify (edge.CheckConfig) can apply p.
func (p TrustPolicy) RequiredKeys() Keys {
	out := make(Keys, len(p.Keys))
	for id, k := range p.Keys {
		if slices.Contains(p.Required, k.Alg) {
			out[id] = k
		}
	}
	return out
}

// Verify accepts or rejects c by p (see TrustPolicy) and returns the verdict of
// every trusted algorithm, sorted by alg (nil when verification is
// disabled, or when the digest or the number of signatures failed). An
// error that is not about c's digest or size wraps ErrUnsigned (a required
// algorithm lacks a valid signature, named) or names the first signature
// by a trusted key of a required algorithm that is wrong (alg mismatch,
// unregistered alg, does not verify). With an ed25519-only trust set and
// the default required set, it decides and words its errors exactly as
// Verify does.
func (p TrustPolicy) Verify(c *Config) ([]AlgCheck, error) {
	if len(p.Keys) == 0 {
		return nil, nil
	}
	return verifyWith(c, p.Keys, p.Required, "required")
}

// AlgCheck is what a config's signatures prove for one trusted algorithm
// (TrustPolicy.Verify; platform check-config reports it).
type AlgCheck struct {
	Alg string `json:"alg"`
	// Required: the policy requires a valid signature of Alg.
	Required bool `json:"required"`
	// Signed: the config carries a signature by a trusted key of Alg.
	Signed bool `json:"signed"`
	// Verified: one of those signatures is valid (of Alg, verifying over
	// SigningMessage).
	Verified bool `json:"verified"`
}

// KeyIDFor returns the key id of pub under algorithm alg. An ed25519 key's
// id is KeyID(pub), unchanged. Any other algorithm's is namespaced: the
// first 16 hex characters of SHA-256(alg || 0x00 || public key bytes), so
// the same bytes under two algorithms never share an id. alg must be
// registered and pub one of its keys.
func KeyIDFor(alg string, pub crypto.PublicKey) (string, error) {
	a, ok := algorithms[alg]
	if !ok {
		return "", fmt.Errorf("edgeconfig: unsupported signature algorithm %q", clipReported(alg))
	}
	raw, ok := a.keyBytes(pub)
	if !ok {
		return "", fmt.Errorf("edgeconfig: a %T is not a valid %s public key", pub, alg)
	}
	if alg == AlgEd25519 {
		return KeyID(ed25519.PublicKey(raw)), nil
	}
	h := sha256.New()
	h.Write([]byte(alg))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)[:8]), nil
}

// AlgorithmOf returns the registered algorithm whose public keys pub is
// one of (AlgEd25519 for an ed25519.PublicKey of the right size,
// AlgMLDSA65 for an ML-DSA-65 *mldsa.PublicKey); ok is false for any
// other key, ML-DSA-44 and ML-DSA-87 keys included. Trust-file parsers use it to accept keys of a
// registered algorithm only.
func AlgorithmOf(pub crypto.PublicKey) (alg string, ok bool) {
	names := make([]string, 0, len(algorithms))
	for name := range algorithms {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if _, ok := algorithms[name].keyBytes(pub); ok {
			return name, true
		}
	}
	return "", false
}

// ---- verifier registry --------------------------------------------------------

// algorithm is a registered signature algorithm: how to read its public
// keys and how to verify its signatures. Neither function may panic on any
// input (a malformed key or signature is false).
type algorithm struct {
	// keyBytes returns the encoding of pub that key ids hash, and false if
	// pub is not a well-formed key of this algorithm.
	keyBytes func(pub crypto.PublicKey) ([]byte, bool)
	// verify reports whether sig is a valid signature of msg by pub.
	verify func(pub crypto.PublicKey, msg, sig []byte) bool
}

// algorithms is the verifier registry, fixed at init: ed25519 and
// ML-DSA-65 (mldsa.go). Tests add a fake algorithm (testalg.go). It is
// never written after init, so it is read without a lock. A new algorithm is one entry here plus a Signer; its name must not
// contain a NUL byte (KeyIDFor's namespacing relies on it). AlgorithmOf
// runs every entry's keyBytes on any key, so an entry must refuse nil,
// zero and foreign keys before calling their methods (a nil or zero
// *mldsa.PublicKey panics in Parameters: check nil and the length of
// Bytes instead); TestRegistryNeverPanics drives every entry that way.
var algorithms = map[string]algorithm{
	AlgEd25519: {keyBytes: ed25519KeyBytes, verify: ed25519Verify},
	AlgMLDSA65: {keyBytes: mldsa65KeyBytes, verify: mldsa65Verify},
}

func ed25519KeyBytes(pub crypto.PublicKey) ([]byte, bool) {
	p, ok := pub.(ed25519.PublicKey)
	return p, ok && len(p) == ed25519.PublicKeySize
}

func ed25519Verify(pub crypto.PublicKey, msg, sig []byte) bool {
	p, ok := ed25519KeyBytes(pub)
	return ok && ed25519.Verify(ed25519.PublicKey(p), msg, sig) // a short key would panic: checked above
}

// ---- signers ------------------------------------------------------------------

// Signer produces signatures of one algorithm with one key, for SignWith.
// KeyID must be KeyIDFor(Alg(), Public()). Implementations never reveal
// private key material through their methods, String or errors.
type Signer interface {
	Alg() string
	KeyID() string
	Public() crypto.PublicKey
	Sign(msg []byte) ([]byte, error)
}

// ed25519Signer is the Signer of an ed25519 key.
type ed25519Signer struct {
	priv ed25519.PrivateKey
	id   string
}

// NewEd25519Signer returns a Signer for priv, which must be a well-formed
// ed25519 private key (its public half matches its seed). Errors never
// show key material.
func NewEd25519Signer(priv ed25519.PrivateKey) (Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("edgeconfig: invalid ed25519 private key")
	}
	k := ed25519.NewKeyFromSeed(priv.Seed())
	if !bytes.Equal(k, priv) {
		return nil, errors.New("edgeconfig: malformed ed25519 private key (its public half does not match its seed)")
	}
	return &ed25519Signer{priv: k, id: KeyID(k.Public().(ed25519.PublicKey))}, nil
}

func (s *ed25519Signer) Alg() string              { return AlgEd25519 }
func (s *ed25519Signer) KeyID() string            { return s.id }
func (s *ed25519Signer) Public() crypto.PublicKey { return s.priv.Public() }
func (s *ed25519Signer) Sign(msg []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, msg), nil
}

// String and GoString keep the private key out of %v, %+v and %#v.
func (s *ed25519Signer) String() string   { return "ed25519 signer " + s.id }
func (s *ed25519Signer) GoString() string { return s.String() }

// ---- reports ------------------------------------------------------------------

// SignatureCheck is the verdict on one signature of a config, for reports
// (platform check-config). Verify alone decides whether a config is
// accepted.
type SignatureCheck struct {
	KeyID string `json:"key_id"`
	Alg   string `json:"alg"`
	// Trusted: the key id is in the trust set.
	Trusted bool `json:"trusted"`
	// Valid: trusted, of the key's algorithm, of a registered algorithm,
	// and the signature verifies over SigningMessage.
	Valid bool `json:"valid"`
}

// CheckSignatures returns a verdict for each of c's first MaxSignatures
// signatures (in order; key ids and algs are clipped to 64 bytes).
func CheckSignatures(c *Config, keys Keys) []SignatureCheck {
	n := min(len(c.Signatures), MaxSignatures)
	out := make([]SignatureCheck, 0, n)
	msg := SigningMessage(c)
	for _, s := range c.Signatures[:n] {
		r := SignatureCheck{KeyID: clipReported(s.KeyID), Alg: clipReported(s.Alg)}
		k, ok := keys[s.KeyID]
		r.Trusted = ok
		if a, reg := algorithms[s.Alg]; ok && reg && s.Alg == k.Alg {
			raw, err := base64.StdEncoding.DecodeString(s.Sig)
			r.Valid = err == nil && a.verify(k.Pub, msg, raw)
		}
		out = append(out, r)
	}
	return out
}
