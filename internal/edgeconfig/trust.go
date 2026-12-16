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
	"slices"
)

// ---- trust set --------------------------------------------------------------

// TrustedKey is a public key an edge trusts, with the signature algorithm
// it verifies. Pub's type is the algorithm's: ed25519.PublicKey for
// AlgEd25519.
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
// Verify requires a valid signature for every algorithm in it (AND across
// algorithms) from any of its keys of that algorithm (OR within one).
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
// those Verify requires a signature for.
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
// one of (AlgEd25519 for an ed25519.PublicKey of the right size); ok is
// false for any other key. Trust-file parsers use it to accept keys of a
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

// algorithms is the verifier registry, fixed at init: ed25519 only.
// Tests of this package add a fake second algorithm (export_test.go). It
// is never written after init, so it is read without a lock. A new
// algorithm is one entry here plus a Signer; its name must not contain a
// NUL byte (KeyIDFor's namespacing relies on it). AlgorithmOf runs every
// entry's keyBytes on any key, so an entry must refuse nil, zero and
// foreign keys before calling their methods (a nil or zero
// *mldsa.PublicKey panics in Parameters: check nil and the length of
// Bytes instead); TestRegistryNeverPanics drives every entry that way.
var algorithms = map[string]algorithm{
	AlgEd25519: {keyBytes: ed25519KeyBytes, verify: ed25519Verify},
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
