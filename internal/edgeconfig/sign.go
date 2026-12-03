package edgeconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
)

// AlgEd25519 is the only signature algorithm in schema 1.
const AlgEd25519 = "ed25519"

// MaxSignatures bounds the signatures an edge will examine.
const MaxSignatures = 8

// KeyID returns the identifier of a public key: the first 16 hex characters
// of its SHA-256.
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
func Sign(c *Config, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("edgeconfig: invalid ed25519 private key")
	}
	d := ComputeDigest(c)
	if d == "" {
		return errors.New("edgeconfig: config cannot be encoded")
	}
	c.Digest = d
	id := KeyID(priv.Public().(ed25519.PublicKey))
	sig := Signature{KeyID: id, Alg: AlgEd25519, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, SigningMessage(c)))}
	out := c.Signatures[:0:0]
	for _, s := range c.Signatures {
		if s.KeyID != id {
			out = append(out, s)
		}
	}
	c.Signatures = append(out, sig)
	return nil
}

// Keys is a set of trusted public keys indexed by KeyID.
type Keys map[string]ed25519.PublicKey

// NewKeys indexes public keys by KeyID.
func NewKeys(pubs ...ed25519.PublicKey) Keys {
	k := make(Keys, len(pubs))
	for _, p := range pubs {
		k[KeyID(p)] = p
	}
	return k
}

// ErrUnsigned is returned by Verify when no signature from a trusted key is present.
var ErrUnsigned = errors.New("edgeconfig: no signature from a trusted key")

// Verify checks that c's digest matches its content and that at least one
// signature by a trusted key is valid. Signatures by unknown keys are
// ignored (key rotation is make-before-break: CPs sign with old and new keys
// during the overlap). A present-but-invalid signature by a trusted key is
// an error even if another one is valid, because it indicates tampering or
// a signer bug that must be visible. An empty key set disables verification.
func Verify(c *Config, keys Keys) error {
	if len(keys) == 0 {
		return nil
	}
	if d := ComputeDigest(c); d == "" || d != c.Digest {
		return fmt.Errorf("edgeconfig: digest mismatch (have %q)", c.Digest)
	}
	if len(c.Signatures) > MaxSignatures {
		return fmt.Errorf("edgeconfig: %d signatures exceeds limit %d", len(c.Signatures), MaxSignatures)
	}
	msg := SigningMessage(c)
	valid := false
	for _, s := range c.Signatures {
		pub, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		if s.Alg != AlgEd25519 {
			return fmt.Errorf("edgeconfig: signature by %s uses unsupported alg %q", s.KeyID, s.Alg)
		}
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || !ed25519.Verify(pub, msg, raw) {
			return fmt.Errorf("edgeconfig: invalid signature by trusted key %s", s.KeyID)
		}
		valid = true
	}
	if !valid {
		return ErrUnsigned
	}
	return nil
}
