package edgeconfig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// AlgMLDSA65 is the signature algorithm label of ML-DSA-65 (FIPS 204,
// parameter set ML-DSA-65, NIST security category 3), the post-quantum
// algorithm of config signatures. The label is part of the wire format
// (Signature.Alg), of key ids (KeyIDFor) and of operator settings
// (-require-sig-alg mldsa65, alarms sig_alg_unsigned:mldsa65 and
// sig_alg_requirable:mldsa65): it never changes. ML-DSA-44 and ML-DSA-87
// keys are not keys of this algorithm.
const AlgMLDSA65 = "mldsa65"

// MLDSA65Context is the FIPS 204 context string of every ML-DSA-65 config
// signature (pure ML-DSA, ctx of FIPS 204 algorithms 2 and 3). It
// separates config signatures from any other use of the same key: a
// signature made by that key with another context (the empty one of TLS
// and X.509, for instance) never verifies as a config signature, and the
// reverse. Fixed; changing it invalidates every ML-DSA signature.
const MLDSA65Context = "platform-edgeconfig-sig-v1"

// mldsa65KeyBytes returns the FIPS 204 encoding of an ML-DSA-65 public key
// (mldsa.MLDSA65PublicKeySize bytes), which key ids hash. It refuses nil
// and zero keys before calling Parameters (which panics on them), and
// keys of the other parameter sets.
func mldsa65KeyBytes(pub crypto.PublicKey) ([]byte, bool) {
	p, ok := pub.(*mldsa.PublicKey)
	if !ok || p == nil {
		return nil, false
	}
	b := p.Bytes() // a zero key gives a short encoding, never a panic
	if len(b) != mldsa.MLDSA65PublicKeySize || p.Parameters() != mldsa.MLDSA65() {
		return nil, false
	}
	return b, true
}

// mldsa65Verify reports whether sig is an ML-DSA-65 signature of msg by
// pub under MLDSA65Context.
func mldsa65Verify(pub crypto.PublicKey, msg, sig []byte) bool {
	return verifyMLDSA65(pub, msg, sig, MLDSA65Context)
}

// verifyMLDSA65 is mldsa65Verify with any context (tests check it against
// the NIST vectors).
func verifyMLDSA65(pub crypto.PublicKey, msg, sig []byte, context string) bool {
	if _, ok := mldsa65KeyBytes(pub); !ok || len(sig) != mldsa.MLDSA65SignatureSize {
		return false
	}
	return mldsa.Verify(pub.(*mldsa.PublicKey), msg, sig, &mldsa.Options{Context: context}) == nil
}

// mldsa65Signer is the Signer of an ML-DSA-65 key.
type mldsa65Signer struct {
	priv *mldsa.PrivateKey
	pub  *mldsa.PublicKey
	id   string
}

// NewMLDSA65Signer returns a Signer for an ML-DSA-65 private key (as
// x509.ParsePKCS8PrivateKey returns one, or mldsa.NewPrivateKey with
// mldsa.MLDSA65). A key of another parameter set (ML-DSA-44, ML-DSA-87)
// is an error naming it: edges trust ML-DSA-65 keys only. Signatures are
// hedged (FIPS 204's default: randomized), so signing the same config twice
// gives two different valid signatures. A nil or zero key (&mldsa.PrivateKey{})
// is an error, never a panic. Errors never show key material.
func NewMLDSA65Signer(priv *mldsa.PrivateKey) (Signer, error) {
	if priv == nil {
		return nil, errors.New("edgeconfig: nil ML-DSA private key")
	}
	pub := priv.PublicKey() // never nil; a zero key's public key has no parameter set
	if _, ok := mldsa65KeyBytes(pub); !ok {
		// Parameters panics on a zero key: call it only for a key the size
		// of another parameter set's.
		switch len(pub.Bytes()) {
		case mldsa.MLDSA44PublicKeySize, mldsa.MLDSA87PublicKeySize:
			return nil, fmt.Errorf("edgeconfig: an %s key cannot sign configs: config signatures use ML-DSA-65 keys (%s)", pub.Parameters(), AlgMLDSA65)
		}
		return nil, errors.New("edgeconfig: invalid ML-DSA private key (zero or malformed)")
	}
	id, err := KeyIDFor(AlgMLDSA65, pub)
	if err != nil {
		return nil, err
	}
	return &mldsa65Signer{priv: priv, pub: pub, id: id}, nil
}

func (s *mldsa65Signer) Alg() string              { return AlgMLDSA65 }
func (s *mldsa65Signer) KeyID() string            { return s.id }
func (s *mldsa65Signer) Public() crypto.PublicKey { return s.pub }
func (s *mldsa65Signer) Sign(msg []byte) ([]byte, error) {
	return s.priv.Sign(nil, msg, &mldsa.Options{Context: MLDSA65Context})
}

// String and GoString keep the private key out of %v, %+v and %#v.
func (s *mldsa65Signer) String() string   { return AlgMLDSA65 + " signer " + s.id }
func (s *mldsa65Signer) GoString() string { return s.String() }

// PublicKeyFingerprint returns "sha256:" and the hex SHA-256 of the public
// key's encoding under alg (the bytes KeyIDFor hashes, without the
// algorithm prefix), for operators to compare key files: an ML-DSA-65
// public key is 1952 bytes, too long to print. alg must be registered and
// pub one of its keys.
func PublicKeyFingerprint(alg string, pub crypto.PublicKey) (string, error) {
	a, ok := algorithms[alg]
	if !ok {
		return "", fmt.Errorf("edgeconfig: unsupported signature algorithm %q", clipReported(alg))
	}
	raw, ok := a.keyBytes(pub)
	if !ok {
		return "", fmt.Errorf("edgeconfig: a %T is not a valid %s public key", pub, alg)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
