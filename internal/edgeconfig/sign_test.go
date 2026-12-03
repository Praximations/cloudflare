package edgeconfig

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
)

func key(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	return ed25519.NewKeyFromSeed(s)
}

func TestSignVerify(t *testing.T) {
	k1, k2, k3 := key(t, 1), key(t, 2), key(t, 3)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

	c := sample()
	if err := Sign(c, k1); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, NewKeys(pub(k1))); err != nil {
		t.Fatalf("valid signature: %v", err)
	}
	if err := Verify(c, nil); err != nil {
		t.Fatalf("no keys disables verification: %v", err)
	}
	if err := Verify(c, NewKeys(pub(k2))); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unknown signer: want ErrUnsigned, got %v", err)
	}

	// Rotation: signed by old and new key; edge trusting only the new key accepts.
	if err := Sign(c, k2); err != nil {
		t.Fatal(err)
	}
	if len(c.Signatures) != 2 {
		t.Fatalf("want 2 signatures, got %d", len(c.Signatures))
	}
	if err := Verify(c, NewKeys(pub(k2), pub(k3))); err != nil {
		t.Fatal(err)
	}
	// Re-signing with the same key replaces, not duplicates.
	if err := Sign(c, k2); err != nil || len(c.Signatures) != 2 {
		t.Fatalf("re-sign: %v, %d signatures", err, len(c.Signatures))
	}

	// Relabelling the revision breaks the signature.
	relabelled := *c
	relabelled.Rev++
	if err := Verify(&relabelled, NewKeys(pub(k1))); err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Fatalf("relabelled rev: got %v", err)
	}
	// Content change breaks the digest.
	changed := *c
	changed.Zones = append([]Zone(nil), c.Zones...)
	changed.Zones[0].Name = "evil.example"
	if err := Verify(&changed, NewKeys(pub(k1))); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("changed content: got %v", err)
	}
	// Unsigned config with trusted keys configured is rejected.
	unsigned := sample()
	if err := Verify(unsigned, NewKeys(pub(k1))); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: got %v", err)
	}
	// Garbage signature by a trusted key is an error.
	bad := *c
	bad.Signatures = []Signature{{KeyID: KeyID(pub(k1)), Alg: AlgEd25519, Sig: "!!"}}
	if err := Verify(&bad, NewKeys(pub(k1))); err == nil {
		t.Fatal("garbage signature accepted")
	}
	// Wrong algorithm by a trusted key is an error.
	bad.Signatures = []Signature{{KeyID: KeyID(pub(k1)), Alg: "rsa", Sig: c.Signatures[0].Sig}}
	if err := Verify(&bad, NewKeys(pub(k1))); err == nil {
		t.Fatal("unsupported alg accepted")
	}
	// Signatures survive encode/decode, and the digest ignores them.
	b, err := encodeBytes(c)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(got, NewKeys(pub(k1), pub(k2))); err != nil {
		t.Fatal(err)
	}
}

func TestSignRejectsBadKey(t *testing.T) {
	if err := Sign(sample(), ed25519.PrivateKey{1, 2, 3}); err == nil {
		t.Fatal("want error for short key")
	}
}
