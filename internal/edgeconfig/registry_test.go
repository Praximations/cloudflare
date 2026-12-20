package edgeconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// malformedKeys are public keys that are no well-formed key of any
// algorithm: nil, typed nils, zero values, wrong sizes, unregistered types.
// The ML-DSA ones matter for the registry entry that wave 2 adds: on a nil
// *mldsa.PublicKey, Bytes and Parameters panic, and on a zero one
// Parameters panics ("unknown parameters"), so that entry must check for
// nil and the encoding's length before anything else.
func malformedKeys() map[string]crypto.PublicKey {
	return map[string]crypto.PublicKey{
		"nil":             nil,
		"nil ed25519":     ed25519.PublicKey(nil),
		"empty ed25519":   ed25519.PublicKey{},
		"short ed25519":   make(ed25519.PublicKey, ed25519.PublicKeySize-1),
		"long ed25519":    make(ed25519.PublicKey, ed25519.PublicKeySize+1),
		"byte slice":      make([]byte, ed25519.PublicKeySize),
		"nil rsa":         (*rsa.PublicKey)(nil),
		"zero rsa":        &rsa.PublicKey{},
		"nil ecdsa":       (*ecdsa.PublicKey)(nil),
		"zero ecdsa":      &ecdsa.PublicKey{},
		"nil ml-dsa":      (*mldsa.PublicKey)(nil),
		"zero ml-dsa":     &mldsa.PublicKey{},
		"empty test key":  testHMACKey{},
		"zero TrustedKey": TrustedKey{},
	}
}

// noPanic runs f and reports a panic as a test error naming what was done.
func noPanic(t *testing.T, what string, f func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("%s panicked: %v", what, r)
		}
	}()
	f()
}

// The registry's contract (trust.go, type algorithm): neither function of
// an entry panics on any input. Every registered algorithm, ed25519 and the
// test algorithm today and any entry added later, is driven with malformed
// keys through every exported path that reaches it (AlgorithmOf, KeyIDFor,
// Keys.Add, TrustedKey.Equal, Verify, CheckSignatures), and with malformed
// signatures; each must refuse, not panic.
func TestRegistryNeverPanics(t *testing.T) {
	algs := make([]string, 0, len(algorithms))
	for name := range algorithms {
		algs = append(algs, name)
	}
	slices.Sort(algs)
	if len(algs) < 2 {
		t.Fatalf("registered algorithms %v: the test algorithm is missing", algs)
	}

	c := sample()
	if err := Sign(c, key(t, 1)); err != nil {
		t.Fatal(err)
	}
	const id = "0123456789abcdef"
	sigs := []string{"", "AA==", base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
		base64.StdEncoding.EncodeToString(make([]byte, mldsa.MLDSA65SignatureSize)), strings.Repeat("A", 8192), "not base64"}

	for name, pub := range malformedKeys() {
		noPanic(t, fmt.Sprintf("AlgorithmOf(%s)", name), func() {
			if alg, ok := AlgorithmOf(pub); ok {
				t.Errorf("AlgorithmOf(%s) = %s, want none", name, alg)
			}
		})
		for _, alg := range algs {
			what := fmt.Sprintf("%s with a %s key", alg, name)
			noPanic(t, "KeyIDFor: "+what, func() {
				if got, err := KeyIDFor(alg, pub); err == nil {
					t.Errorf("KeyIDFor: %s = %s, want an error", what, got)
				}
			})
			noPanic(t, "Keys.Add: "+what, func() {
				if got, err := (Keys{}).Add(alg, pub); err == nil {
					t.Errorf("Keys.Add: %s = %s, want an error", what, got)
				}
			})
			noPanic(t, "TrustedKey.Equal: "+what, func() {
				if (TrustedKey{Alg: alg, Pub: pub}).Equal(pub) {
					t.Errorf("TrustedKey.Equal: %s reports equal", what)
				}
			})
			noPanic(t, "verify: "+what, func() {
				for _, s := range sigs {
					raw, _ := base64.StdEncoding.DecodeString(s)
					if algorithms[alg].verify(pub, SigningMessage(c), raw) {
						t.Errorf("verify: %s accepted a %d-byte signature", what, len(raw))
					}
				}
			})
			// A hand-built trust set holding the malformed key, and a
			// config with a signature by its id: refused, not a panic.
			keys := Keys{id: {Alg: alg, Pub: pub}}
			for _, s := range sigs {
				bad := *c
				bad.Signatures = []Signature{{KeyID: id, Alg: alg, Sig: s}}
				noPanic(t, "Verify: "+what, func() {
					if err := Verify(&bad, keys); err == nil {
						t.Errorf("Verify: %s accepted signature %.12q", what, s)
					}
				})
				noPanic(t, "CheckSignatures: "+what, func() {
					if r := CheckSignatures(&bad, keys); len(r) != 1 || r[0].Valid {
						t.Errorf("CheckSignatures: %s = %+v, want one invalid", what, r)
					}
				})
			}
		}
	}

	// Well-formed keys with malformed signatures.
	good := map[string]crypto.PublicKey{AlgEd25519: edPub(key(t, 2)), AlgMLDSA65: mlKey(t, 2).PublicKey(), algTestHMAC: testHMACKey("k")}
	for _, alg := range algs {
		pub, ok := good[alg]
		if !ok {
			continue // a later algorithm: its own tests hold a real key
		}
		noPanic(t, "verify of malformed signatures under "+alg, func() {
			for _, s := range sigs {
				raw, _ := base64.StdEncoding.DecodeString(s)
				if algorithms[alg].verify(pub, SigningMessage(c), raw) {
					t.Errorf("%s accepted a malformed %d-byte signature", alg, len(raw))
				}
			}
		})
	}
}
