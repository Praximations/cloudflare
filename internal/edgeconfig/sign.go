package edgeconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// AlgEd25519 is the signature algorithm of schema 1. This build also
// verifies AlgMLDSA65 (see the verifier registry in trust.go).
const AlgEd25519 = "ed25519"

// MaxSignatures bounds the signatures an edge will examine.
const MaxSignatures = 8

// KeyID returns the identifier of an ed25519 public key: the first 16 hex
// characters of its SHA-256. Keys of other algorithms have namespaced ids
// (KeyIDFor); ed25519 ids keep this form, so existing ids and signatures
// stay valid.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SigningMessage returns the bytes a signature covers.
func SigningMessage(c *Config) []byte {
	return []byte("platform-edgeconfig-v1\n" + c.Epoch + "\n" + strconv.FormatUint(c.Rev, 10) + "\n" + c.Digest)
}

// Sign sets c.Digest from the content and appends an ed25519 signature
// by priv. Re-signing with the same key replaces that key's signature.
// It is SignWith(c, NewEd25519Signer(priv)).
func Sign(c *Config, priv ed25519.PrivateKey) error {
	s, err := NewEd25519Signer(priv)
	if err != nil {
		return err
	}
	return SignWith(c, s)
}

// SignWith sets c.Digest from the content and adds a signature by s over
// SigningMessage(c), replacing the signature of s.KeyID() only: the other
// signatures (other keys, other algorithms) are kept. s must be of a
// registered algorithm and its KeyID must be KeyIDFor its public key, or
// edges could not match the signature to their trusted key.
func SignWith(c *Config, s Signer) error {
	if s == nil {
		return errors.New("edgeconfig: nil signer")
	}
	alg, id := s.Alg(), s.KeyID()
	want, err := KeyIDFor(alg, s.Public())
	if err != nil {
		return err
	}
	if id != want {
		return fmt.Errorf("edgeconfig: signer key id %q is not the id of its %s public key (%s)", clipReported(id), alg, want)
	}
	d := ComputeDigest(c)
	if d == "" {
		return errors.New("edgeconfig: config cannot be encoded")
	}
	c.Digest = d
	raw, err := s.Sign(SigningMessage(c))
	if err != nil {
		return fmt.Errorf("edgeconfig: signing with %s key %s: %w", alg, id, err)
	}
	if len(raw) == 0 {
		return fmt.Errorf("edgeconfig: signing with %s key %s gave an empty signature", alg, id)
	}
	sig := Signature{KeyID: id, Alg: alg, Sig: base64.StdEncoding.EncodeToString(raw)}
	out := c.Signatures[:0:0]
	for _, x := range c.Signatures {
		if x.KeyID != id {
			out = append(out, x)
		}
	}
	c.Signatures = append(out, sig)
	return nil
}

// ErrUnsigned is returned (wrapped, naming the algorithms that lack a
// signature) by Verify and TrustPolicy.Verify when a required algorithm has no
// valid signature from a trusted key.
var ErrUnsigned = errors.New("edgeconfig: no signature from a trusted key")

// ErrDigestMismatch is wrapped by Decode, Verify and TrustPolicy.Verify
// when a config's digest does not match its content (a tampered,
// corrupted or truncated file), so readers can tell it from other
// failures. Its text is the start of the error.
var ErrDigestMismatch = errors.New("edgeconfig: digest mismatch")

// Verify checks c as a signer checks its own output: its digest matches
// its content and it carries a valid signature for EVERY algorithm of
// keys (AND across algorithms, OR within one). It is the strict rule the
// control plane checks the configs it signs against (every edge accepts
// them, whatever algorithms an edge requires). Edges accept by
// TrustPolicy.Verify, which requires only the algorithms the operator named
// (TrustPolicy.Required), so that trusting a key never rejects a config.
//
//   - Every algorithm of keys (keys.Algorithms) needs at least one valid
//     signature by a trusted key of that algorithm; otherwise the error
//     wraps ErrUnsigned and names the algorithms missing.
//   - Within one algorithm one valid signature suffices, so key rotation
//     stays make-before-break (control planes sign with the old and new
//     key during the overlap).
//   - Signatures by key ids not in keys are ignored: rotation, and
//     signatures of algorithms this edge does not trust yet (an edge of an
//     older release ignores a new algorithm's signature the same way).
//   - A signature by a trusted key id is an error, even if others are
//     valid, when its alg is not the key's (alg mismatch), when that
//     algorithm is not registered, or when it does not verify: it
//     indicates tampering or a signer bug that must be visible.
//
// An empty key set disables verification (the edge raises the
// unsigned_config alarm when it syncs from a control plane that way).
func Verify(c *Config, keys Keys) error {
	if len(keys) == 0 {
		return nil
	}
	_, err := verifyWith(c, keys, keys.Algorithms(), "trusted")
	return err
}

// verifyWith checks c's digest and signatures against keys, requiring a
// valid signature for each algorithm of required (rule names the set in
// the error: "trusted" or "required"); with required empty, one valid
// signature by any trusted key. A signature by a trusted key of a required
// algorithm that is wrong (alg mismatch, unregistered alg, does not
// verify) is an error: the first one, in signature order. One of a
// trusted algorithm that is not required is only reported (its AlgCheck
// is Signed without Verified): the algorithm protects nothing until it is
// required, so a bad signature of it is no worse than none. It returns
// the verdict of every trusted algorithm (sorted by alg) once the digest
// and signature count passed, also with an error.
func verifyWith(c *Config, keys Keys, required []string, rule string) ([]AlgCheck, error) {
	if d := ComputeDigest(c); d == "" || d != c.Digest {
		return nil, fmt.Errorf("%w (have %q)", ErrDigestMismatch, clipReported(c.Digest))
	}
	return verifySignatures(c, keys, required, rule)
}

// verifySignatures is verifyWith for a config whose digest is known to match
// its content. It uses c's Epoch, Rev, Digest and Signatures only.
func verifySignatures(c *Config, keys Keys, required []string, rule string) ([]AlgCheck, error) {
	if len(c.Signatures) > MaxSignatures {
		return nil, fmt.Errorf("edgeconfig: %d signatures exceeds limit %d", len(c.Signatures), MaxSignatures)
	}
	algs := keys.Algorithms()
	checks := make([]AlgCheck, len(algs))
	for i, alg := range algs {
		checks[i] = AlgCheck{Alg: alg, Required: slices.Contains(required, alg)}
	}
	msg := SigningMessage(c)
	var firstErr error
	for _, s := range c.Signatures {
		k, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		ch := &checks[slices.Index(algs, k.Alg)]
		ch.Signed = true
		var err error
		if a, reg := algorithms[s.Alg]; s.Alg != k.Alg {
			err = fmt.Errorf("edgeconfig: signature by %s has alg %q, but that key is trusted for %q (alg mismatch)", s.KeyID, clipReported(s.Alg), k.Alg)
		} else if !reg {
			err = fmt.Errorf("edgeconfig: signature by %s uses unsupported alg %q", s.KeyID, clipReported(s.Alg))
		} else if raw, derr := base64.StdEncoding.DecodeString(s.Sig); derr != nil || !a.verify(k.Pub, msg, raw) {
			err = fmt.Errorf("edgeconfig: invalid signature by trusted key %s", s.KeyID)
		} else {
			ch.Verified = true
		}
		if err != nil && ch.Required && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return checks, firstErr
	}
	var missing []string
	for _, alg := range required {
		if !slices.ContainsFunc(checks, func(ch AlgCheck) bool { return ch.Alg == alg && ch.Verified }) {
			missing = append(missing, alg)
		}
	}
	switch {
	case len(missing) == 0 && len(required) > 0:
		return checks, nil
	case len(missing) == 0: // nothing required: one valid trusted signature will do
		if slices.ContainsFunc(checks, func(ch AlgCheck) bool { return ch.Verified }) {
			return checks, nil
		}
		return checks, ErrUnsigned
	case len(required) == 1:
		return checks, fmt.Errorf("%w (%s)", ErrUnsigned, missing[0])
	default:
		return checks, fmt.Errorf("%w for %s (a config must carry a valid signature for every %s algorithm: %s)",
			ErrUnsigned, strings.Join(missing, ", "), rule, strings.Join(required, ", "))
	}
}

// maxReportedLen bounds a string taken from a config (a signature's key id
// or alg, a digest) in errors and reports: configs are unverified input.
const maxReportedLen = 64

// clipReported returns s cut to maxReportedLen bytes.
func clipReported(s string) string {
	if len(s) > maxReportedLen {
		return s[:maxReportedLen] + "..."
	}
	return s
}
