package edgeconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The ML-DSA-65 fixture key and its frozen identity. Changing any of these
// means config signatures changed: existing ML-DSA trust files and
// signatures would no longer match.
const (
	// fixtureMLDSAKeyID is KeyIDFor(AlgMLDSA65, fixture public key):
	// SHA-256("mldsa65" || 0x00 || public key)[:8], hex.
	fixtureMLDSAKeyID = "fe6016d9a557813e"
	// fixtureMLDSAFingerprint is SHA-256 of the fixture public key's FIPS
	// 204 encoding (1952 bytes).
	fixtureMLDSAFingerprint = "sha256:e00c3ad05e18901d30ebc2c9044f4b0756ae6922ff258d688292e8ead8d4a2d5"
	// fixtureMLDSA is the dual-signed fixture: the content of fixtureDual
	// as rev 44, signed by the fixture ed25519 key and the fixture ML-DSA-65
	// key (as a control plane with both keys publishes it). ML-DSA signing
	// is hedged, so it cannot be re-created byte for byte: it was written
	// once with -write-mldsa-fixture and is frozen.
	fixtureMLDSA = "testdata/signed-ed25519-mldsa65.json"
	// acvpVectors are NIST ACVP vectors for ML-DSA-65 (key generation from
	// a seed; signature verification with a context string).
	acvpVectors = "testdata/acvp-mldsa65.json"
)

var writeMLDSAFixture = flag.Bool("write-mldsa-fixture", false, "write "+fixtureMLDSA+" (once; it is frozen)")

// fixtureMLDSASeed is the fixture ML-DSA-65 key's seed: bytes 0x80..0x9f.
func fixtureMLDSASeed() []byte {
	seed := make([]byte, mldsa.PrivateKeySize)
	for i := range seed {
		seed[i] = byte(0x80 + i)
	}
	return seed
}

// mlKey returns the ML-DSA-65 key of seed (seed byte 0 = n, the rest 0),
// or the fixture key for n == 0.
func mlKey(t testing.TB, n byte) *mldsa.PrivateKey {
	t.Helper()
	seed := fixtureMLDSASeed()
	if n != 0 {
		seed = make([]byte, mldsa.PrivateKeySize)
		seed[0] = n
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mlSigner(t testing.TB, k *mldsa.PrivateKey) Signer {
	t.Helper()
	s, err := NewMLDSA65Signer(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// trustEdML returns the trust set of the ed25519 key a and the ML-DSA-65
// key m.
func trustEdML(t testing.TB, a ed25519.PrivateKey, m *mldsa.PrivateKey) Keys {
	t.Helper()
	keys := NewKeys(edPub(a))
	if _, err := keys.Add(AlgMLDSA65, m.PublicKey()); err != nil {
		t.Fatal(err)
	}
	return keys
}

// dualSigned returns sample() signed by a (ed25519) and m (ML-DSA-65).
func dualSigned(t testing.TB, a ed25519.PrivateKey, m *mldsa.PrivateKey) *Config {
	t.Helper()
	c := sample()
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	if err := SignWith(c, mlSigner(t, m)); err != nil {
		t.Fatal(err)
	}
	return c
}

func flipBit(b []byte, bit int) []byte {
	out := slices.Clone(b)
	out[bit/8] ^= 1 << (bit % 8)
	return out
}

// TestWriteMLDSAFixture writes the dual-signed fixture when asked to
// (go test -run TestWriteMLDSAFixture -write-mldsa-fixture); it is frozen
// otherwise.
func TestWriteMLDSAFixture(t *testing.T) {
	if !*writeMLDSAFixture {
		t.Skip("the fixture is frozen; -write-mldsa-fixture writes it again")
	}
	c := readFixture(t, fixtureDual)
	c.Rev = 44
	c.Signatures = nil
	if err := Sign(c, fixturePriv()); err != nil {
		t.Fatal(err)
	}
	if err := SignWith(c, mlSigner(t, mlKey(t, 0))); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Encode(&buf, c); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixtureMLDSA, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	fp, _ := PublicKeyFingerprint(AlgMLDSA65, mlKey(t, 0).PublicKey())
	t.Logf("wrote %s: ML-DSA key id %s, %s", fixtureMLDSA, c.Signatures[1].KeyID, fp)
}

// Known answers: the fixed seed gives the frozen public key and key id;
// the frozen dual-signed fixture verifies; one-bit changes of the
// signature, the digest, the context string or the key are refused. Also
// NIST's vectors: key generation from a seed, and verification with a
// context string, through the functions the registry entry uses.
func TestMLDSA65KnownAnswer(t *testing.T) {
	m := mlKey(t, 0)
	pub := m.PublicKey()
	if fp, err := PublicKeyFingerprint(AlgMLDSA65, pub); err != nil || fp != fixtureMLDSAFingerprint {
		t.Fatalf("fixture public key %s, %v; want %s", fp, err, fixtureMLDSAFingerprint)
	}
	id, err := KeyIDFor(AlgMLDSA65, pub)
	if err != nil || id != fixtureMLDSAKeyID {
		t.Fatalf("fixture key id %s, %v; want %s", id, err, fixtureMLDSAKeyID)
	}
	h := sha256.New()
	h.Write([]byte("mldsa65\x00"))
	h.Write(pub.Bytes())
	if want := hex.EncodeToString(h.Sum(nil)[:8]); id != want {
		t.Fatalf("key id %s is not SHA-256(alg || 0x00 || pub)[:8] = %s", id, want)
	}

	c := readFixture(t, fixtureMLDSA)
	if len(c.Signatures) != 2 || c.Signatures[0].KeyID != fixtureKeyID || c.Signatures[0].Alg != AlgEd25519 ||
		c.Signatures[1].KeyID != fixtureMLDSAKeyID || c.Signatures[1].Alg != AlgMLDSA65 {
		t.Fatalf("fixture signatures %+v", c.Signatures)
	}
	keys := NewKeys(fixturePub())
	if _, err := keys.Add(AlgMLDSA65, pub); err != nil {
		t.Fatal(err)
	}
	both, err := NewTrustPolicy(keys, []string{AlgMLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(both.Required, []string{AlgEd25519, AlgMLDSA65}) {
		t.Fatalf("required %v", both.Required)
	}
	if _, err := both.Verify(c); err != nil {
		t.Fatalf("frozen dual-signed fixture: %v", err)
	}
	raw, err := base64.StdEncoding.DecodeString(c.Signatures[1].Sig)
	if err != nil || len(raw) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("fixture ML-DSA signature: %d bytes, %v", len(raw), err)
	}
	msg := SigningMessage(c)
	if !mldsa65Verify(pub, msg, raw) {
		t.Fatal("the registry entry refuses the fixture signature")
	}

	// One-bit flips. Signature: every byte region (first, middle, last bit).
	for _, bit := range []int{0, 7, len(raw) * 4, len(raw)*8 - 1} {
		bad := flipBit(raw, bit)
		if mldsa65Verify(pub, msg, bad) {
			t.Errorf("signature with bit %d flipped verifies", bit)
		}
		cp := *c
		cp.Signatures = slices.Clone(c.Signatures)
		cp.Signatures[1].Sig = base64.StdEncoding.EncodeToString(bad)
		if _, err := both.Verify(&cp); err == nil || !strings.Contains(err.Error(), "invalid signature by trusted key "+fixtureMLDSAKeyID) {
			t.Errorf("config with signature bit %d flipped: %v", bit, err)
		}
	}
	// Digest: the signature covers it (checked on its own, not only
	// through the digest check), and a config with it changed fails.
	d, _ := hex.DecodeString(c.Digest)
	flipped := *c
	flipped.Digest = hex.EncodeToString(flipBit(d, 0))
	if mldsa65Verify(pub, SigningMessage(&flipped), raw) {
		t.Error("signature verifies over a digest with one bit flipped")
	}
	if _, err := both.Verify(&flipped); !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("config with a digest bit flipped: %v", err)
	}
	// Epoch and revision are covered too (no relabelling).
	relabelled := *c
	relabelled.Rev ^= 1
	if mldsa65Verify(pub, SigningMessage(&relabelled), raw) {
		t.Error("signature verifies for another revision")
	}
	// Context: one bit off, empty, or none at all.
	ctx := []byte(MLDSA65Context)
	for _, other := range []string{string(flipBit(ctx, 0)), string(flipBit(ctx, len(ctx)*8-1)), ""} {
		if verifyMLDSA65(pub, msg, raw, other) {
			t.Errorf("signature verifies under context %q", other)
		}
	}
	if mldsa.Verify(pub, msg, raw, nil) == nil {
		t.Error("signature verifies without a context")
	}
	if !verifyMLDSA65(pub, msg, raw, MLDSA65Context) {
		t.Error("verifyMLDSA65 with the fixed context disagrees with mldsa65Verify")
	}
	// Key: one bit flipped in its encoding is another key (it still parses):
	// the signature does not verify with it, and trusting it alone leaves
	// the config without a trusted ML-DSA signature (its id differs).
	for _, bit := range []int{0, len(pub.Bytes())*8 - 1} {
		other, err := mldsa.NewPublicKey(mldsa.MLDSA65(), flipBit(pub.Bytes(), bit))
		if err != nil {
			continue // an encoding that no longer parses is refused anyway
		}
		if mldsa65Verify(other, msg, raw) {
			t.Errorf("signature verifies with key bit %d flipped", bit)
		}
		k := NewKeys(fixturePub())
		otherID, err := k.Add(AlgMLDSA65, other)
		if err != nil || otherID == fixtureMLDSAKeyID {
			t.Fatalf("flipped key: id %s, %v", otherID, err)
		}
		p, err := NewTrustPolicy(k, []string{AlgMLDSA65})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Verify(c); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), AlgMLDSA65) {
			t.Errorf("trusting the key with bit %d flipped: %v", bit, err)
		}
	}

	// NIST ACVP vectors.
	var v struct {
		KeyGen []struct {
			TcID     int    `json:"tcId"`
			Seed     string `json:"seed"`
			PKSha256 string `json:"pkSha256"`
			PKPrefix string `json:"pkPrefix"`
		} `json:"keyGen"`
		SigVer []struct {
			TcID       int    `json:"tcId"`
			TestPassed bool   `json:"testPassed"`
			PK         string `json:"pk"`
			Message    string `json:"message"`
			Context    string `json:"context"`
			Signature  string `json:"signature"`
		} `json:"sigVer"`
	}
	b, err := os.ReadFile(acvpVectors)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.KeyGen) == 0 || len(v.SigVer) == 0 {
		t.Fatalf("%s: %d keyGen, %d sigVer vectors", acvpVectors, len(v.KeyGen), len(v.SigVer))
	}
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, kg := range v.KeyGen {
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), unhex(kg.Seed))
		if err != nil {
			t.Fatal(err)
		}
		pk, ok := mldsa65KeyBytes(k.PublicKey())
		sum := sha256.Sum256(pk)
		if !ok || hex.EncodeToString(sum[:]) != kg.PKSha256 || !strings.HasPrefix(hex.EncodeToString(pk), kg.PKPrefix) {
			t.Errorf("ACVP keyGen %d: public key does not match", kg.TcID)
		}
	}
	passed := 0
	for _, sv := range v.SigVer {
		pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), unhex(sv.PK))
		if err != nil {
			t.Fatal(err)
		}
		if got := verifyMLDSA65(pk, unhex(sv.Message), unhex(sv.Signature), string(unhex(sv.Context))); got != sv.TestPassed {
			t.Errorf("ACVP sigVer %d: verify %v, want %v", sv.TcID, got, sv.TestPassed)
		}
		if sv.TestPassed {
			passed++
		}
	}
	if passed == 0 || passed == len(v.SigVer) {
		t.Fatalf("ACVP sigVer: %d of %d valid; want both kinds", passed, len(v.SigVer))
	}
}

// Key ids are namespaced (the existing rule for new algorithms), ML-DSA-44
// and ML-DSA-87 keys are not ML-DSA-65 keys anywhere, and the registry
// maps an ML-DSA-65 public key to mldsa65.
func TestMLDSA65Keys(t *testing.T) {
	m := mlKey(t, 1)
	if alg, ok := AlgorithmOf(m.PublicKey()); !ok || alg != AlgMLDSA65 {
		t.Fatalf("AlgorithmOf(ML-DSA-65 key) = %q, %v", alg, ok)
	}
	keys := Keys{}
	id, err := keys.Add(AlgMLDSA65, m.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !keys[id].Equal(m.PublicKey()) || keys[id].Equal(mlKey(t, 2).PublicKey()) {
		t.Fatal("TrustedKey.Equal of ML-DSA keys")
	}
	if again, err := keys.Add(AlgMLDSA65, m.PublicKey()); err != nil || again != id || len(keys) != 1 {
		t.Fatalf("adding the same key again: %s, %v, %d keys", again, err, len(keys))
	}
	// The ed25519 id rule is not applied: the id hashes the algorithm too.
	plain := sha256.Sum256(m.PublicKey().Bytes())
	if id == hex.EncodeToString(plain[:8]) {
		t.Fatal("ML-DSA key id is not namespaced")
	}
	if _, err := KeyIDFor(AlgEd25519, m.PublicKey()); err == nil {
		t.Fatal("an ML-DSA key has an ed25519 id")
	}
	if _, err := KeyIDFor(AlgMLDSA65, edPub(key(t, 1))); err == nil {
		t.Fatal("an ed25519 key has an ML-DSA id")
	}

	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		k, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		if alg, ok := AlgorithmOf(k.PublicKey()); ok {
			t.Errorf("AlgorithmOf(%s key) = %s", params, alg)
		}
		if _, err := (Keys{}).Add(AlgMLDSA65, k.PublicKey()); err == nil {
			t.Errorf("an %s key was trusted as %s", params, AlgMLDSA65)
		}
		if _, err := KeyIDFor(AlgMLDSA65, k.PublicKey()); err == nil {
			t.Errorf("an %s key has an %s id", params, AlgMLDSA65)
		}
		if _, err := NewMLDSA65Signer(k); err == nil || !strings.Contains(err.Error(), params.String()) || !strings.Contains(err.Error(), "ML-DSA-65") {
			t.Errorf("NewMLDSA65Signer(%s key): %v", params, err)
		}
		if _, err := PublicKeyFingerprint(AlgMLDSA65, k.PublicKey()); err == nil {
			t.Errorf("PublicKeyFingerprint(%s key) accepted", params)
		}
	}
}

// With ed25519 and ML-DSA-65 both required, a config needs a valid
// signature of each by a trusted key: stripping either, swapping them
// between key ids, relabelling an algorithm, replaying a signature of
// another revision or signing with an untrusted ML-DSA key is refused,
// even though the remaining ed25519 signature is valid.
func TestMLDSA65BothRequired(t *testing.T) {
	a, m := key(t, 1), mlKey(t, 1)
	keys := trustEdML(t, a, m)
	p, err := NewTrustPolicy(keys, []string{AlgEd25519, AlgMLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	c := dualSigned(t, a, m)
	edID, mlID := KeyID(edPub(a)), mlSigner(t, m).KeyID()
	checks, err := p.Verify(c)
	if err != nil {
		t.Fatalf("dual-signed: %v", err)
	}
	want := []AlgCheck{{Alg: AlgEd25519, Required: true, Signed: true, Verified: true}, {Alg: AlgMLDSA65, Required: true, Signed: true, Verified: true}}
	if !slices.Equal(checks, want) {
		t.Fatalf("checks %+v", checks)
	}
	sigOf := func(id string) Signature {
		i := slices.IndexFunc(c.Signatures, func(s Signature) bool { return s.KeyID == id })
		return c.Signatures[i]
	}
	edSig, mlSig := sigOf(edID), sigOf(mlID)
	with := func(sigs ...Signature) *Config {
		cp := *c
		cp.Signatures = sigs
		return &cp
	}
	other := mlKey(t, 9)
	otherSigned := sample()
	if err := SignWith(otherSigned, mlSigner(t, other)); err != nil {
		t.Fatal(err)
	}
	otherSig := otherSigned.Signatures[0]
	prev := sample()
	prev.Rev--
	if err := SignWith(prev, mlSigner(t, m)); err != nil {
		t.Fatal(err)
	}
	replayed := prev.Signatures[0]

	for _, tc := range []struct {
		name string
		cfg  *Config
		want string // error substring
		is   error
	}{
		{"ML-DSA signature stripped", without(c, mlID), "for " + AlgMLDSA65 + " (", ErrUnsigned},
		{"ed25519 signature stripped", without(c, edID), "for " + AlgEd25519 + " (", ErrUnsigned},
		{"both stripped", with(), "for ed25519, mldsa65", ErrUnsigned},
		{"ML-DSA signature under the ed25519 key id", with(edSig, Signature{KeyID: edID, Alg: AlgMLDSA65, Sig: mlSig.Sig}, mlSig), "alg mismatch", nil},
		{"ed25519 signature under the ML-DSA key id", with(edSig, Signature{KeyID: mlID, Alg: AlgEd25519, Sig: edSig.Sig}), "alg mismatch", nil},
		{"ML-DSA signature labelled ed25519", with(edSig, Signature{KeyID: mlID, Alg: AlgEd25519, Sig: mlSig.Sig}), "alg mismatch", nil},
		{"ed25519 signature labelled mldsa65", with(Signature{KeyID: edID, Alg: AlgMLDSA65, Sig: edSig.Sig}, mlSig), "alg mismatch", nil},
		{"ed25519 signature bytes as the ML-DSA signature", with(edSig, Signature{KeyID: mlID, Alg: AlgMLDSA65, Sig: edSig.Sig}), "invalid signature by trusted key " + mlID, nil},
		{"ML-DSA signature of another revision", with(edSig, replayed), "invalid signature by trusted key " + mlID, nil},
		{"untrusted ML-DSA key", with(edSig, otherSig), "for " + AlgMLDSA65 + " (", ErrUnsigned},
		{"untrusted ML-DSA key's signature under the trusted key id", with(edSig, Signature{KeyID: mlID, Alg: AlgMLDSA65, Sig: otherSig.Sig}), "invalid signature by trusted key " + mlID, nil},
		{"a valid and an invalid signature by the ML-DSA key", with(edSig, mlSig, Signature{KeyID: mlID, Alg: AlgMLDSA65, Sig: otherSig.Sig}), "invalid signature by trusted key " + mlID, nil},
		{"unknown alg label by the ML-DSA key", with(edSig, Signature{KeyID: mlID, Alg: "ml-dsa-65", Sig: mlSig.Sig}), "alg mismatch", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Verify(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || (tc.is != nil && !errors.Is(err, tc.is)) {
				t.Fatalf("Verify = %v; want an error containing %q", err, tc.want)
			}
			// The signer's own check (Verify with the trust set) agrees.
			if err := Verify(tc.cfg, keys); err == nil {
				t.Fatal("Verify(keys) accepted it")
			}
		})
	}

	// While ML-DSA is only trusted (ed25519 required), the same configs
	// that keep a valid ed25519 signature are accepted and the ML-DSA
	// verdict reported (D35): trusting never rejects.
	trusting, err := NewTrustPolicy(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		cfg              *Config
		signed, verified bool
	}{
		"dual-signed":        {c, true, true},
		"ML-DSA stripped":    {without(c, mlID), false, false},
		"ML-DSA invalid":     {with(edSig, Signature{KeyID: mlID, Alg: AlgMLDSA65, Sig: otherSig.Sig}), true, false},
		"untrusted ML-DSA":   {with(edSig, otherSig), false, false},
		"ML-DSA of a replay": {with(edSig, replayed), true, false},
	} {
		checks, err := trusting.Verify(tc.cfg)
		if err != nil || len(checks) != 2 || checks[1] != (AlgCheck{Alg: AlgMLDSA65, Signed: tc.signed, Verified: tc.verified}) {
			t.Errorf("trusted, not required, %s: %+v, %v", name, checks, err)
		}
	}

	// An ML-DSA-only trust set must name its algorithm (ed25519 is the
	// default), and then a config signed with ML-DSA alone is accepted.
	mlOnly := Keys{}
	if _, err := mlOnly.Add(AlgMLDSA65, m.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTrustPolicy(mlOnly, nil); err == nil || !strings.Contains(err.Error(), "name the required algorithms") {
		t.Fatalf("ML-DSA-only trust set with the default: %v", err)
	}
	pm, err := NewTrustPolicy(mlOnly, []string{AlgMLDSA65})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pm.Verify(without(c, edID)); err != nil {
		t.Fatalf("ML-DSA-only policy, ML-DSA-only config: %v", err)
	}
}

// The registry entry with a real key refuses malformed signatures (every
// length, garbage of the right length) without panicking, and so does a
// trust set holding the key.
func TestMLDSA65MalformedSignatures(t *testing.T) {
	a, m := key(t, 1), mlKey(t, 1)
	c := dualSigned(t, a, m)
	mlID := mlSigner(t, m).KeyID()
	keys := trustEdML(t, a, m)
	n := mldsa.MLDSA65SignatureSize
	garbage := make([]byte, n)
	for i := range garbage {
		garbage[i] = byte(i * 7)
	}
	for _, sig := range [][]byte{nil, {0}, make([]byte, n-1), make([]byte, n), make([]byte, n+1), make([]byte, 2*n), garbage, bytes.Repeat([]byte{0xff}, n)} {
		noPanic(t, fmt.Sprintf("verify of a %d-byte signature", len(sig)), func() {
			if mldsa65Verify(m.PublicKey(), SigningMessage(c), sig) {
				t.Errorf("a malformed %d-byte signature verifies", len(sig))
			}
			bad := *c
			bad.Signatures = []Signature{c.Signatures[0], {KeyID: mlID, Alg: AlgMLDSA65, Sig: base64.StdEncoding.EncodeToString(sig)}}
			if err := Verify(&bad, keys); err == nil {
				t.Errorf("a config with a malformed %d-byte ML-DSA signature was accepted", len(sig))
			}
		})
	}
}

// NewMLDSA65Signer: nil keys are refused; the key id is the namespaced
// one; signatures are hedged (two differ, both verify); formatting the
// signer never shows the seed.
func TestNewMLDSA65Signer(t *testing.T) {
	if _, err := NewMLDSA65Signer(nil); err == nil {
		t.Fatal("nil key accepted")
	}
	// A zero key is an error, not a panic (its public key has no
	// parameter set, and Parameters panics on it).
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("NewMLDSA65Signer(&mldsa.PrivateKey{}) panics: %v", r)
			}
		}()
		if s, err := NewMLDSA65Signer(&mldsa.PrivateKey{}); err == nil || !strings.Contains(err.Error(), "invalid ML-DSA private key") {
			t.Fatalf("zero key: %v, %v", s, err)
		}
	}()
	// Keys of the other parameter sets are refused by name.
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		k, err := mldsa.NewPrivateKey(params, make([]byte, mldsa.PrivateKeySize))
		if err != nil {
			t.Fatal(err)
		}
		want := "an " + params.String() + " key cannot sign configs"
		if s, err := NewMLDSA65Signer(k); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s key: %v, %v (want %q)", params, s, err, want)
		}
	}
	m := mlKey(t, 3)
	s := mlSigner(t, m)
	if id, _ := KeyIDFor(AlgMLDSA65, m.PublicKey()); s.KeyID() != id || s.Alg() != AlgMLDSA65 || !m.PublicKey().Equal(s.Public()) {
		t.Fatalf("signer %s %s", s.Alg(), s.KeyID())
	}
	msg := []byte("message")
	s1, err1 := s.Sign(msg)
	s2, err2 := s.Sign(msg)
	if err1 != nil || err2 != nil || bytes.Equal(s1, s2) {
		t.Fatalf("two signatures: equal %v, %v %v", bytes.Equal(s1, s2), err1, err2)
	}
	if !mldsa65Verify(m.PublicKey(), msg, s1) || !mldsa65Verify(m.PublicKey(), msg, s2) {
		t.Fatal("hedged signatures do not verify")
	}
	seed := m.Bytes()
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		out := fmt.Sprintf(f, s)
		if strings.Contains(out, hex.EncodeToString(seed)) || strings.Contains(out, fmt.Sprint(seed)) || strings.Contains(out, base64.StdEncoding.EncodeToString(seed)) {
			t.Fatalf("%s shows the seed: %s", f, out)
		}
	}
	// Re-signing replaces this key's signature only.
	a := key(t, 1)
	c := dualSigned(t, a, m)
	if err := SignWith(c, s); err != nil || len(c.Signatures) != 2 {
		t.Fatalf("re-sign: %v, %d signatures", err, len(c.Signatures))
	}
	if err := Verify(c, trustEdML(t, a, m)); err != nil {
		t.Fatal(err)
	}
}

// Size and cost of a dual signature, for the record (go test -v -run
// TestMLDSA65Sizes; the benchmarks below give the times).
func TestMLDSA65Sizes(t *testing.T) {
	a, m := key(t, 1), mlKey(t, 1)
	size := func(c *Config) int {
		var buf bytes.Buffer
		if err := Encode(&buf, c); err != nil {
			t.Fatal(err)
		}
		return buf.Len()
	}
	unsigned := sample()
	ed := sample()
	if err := Sign(ed, a); err != nil {
		t.Fatal(err)
	}
	dual := dualSigned(t, a, m)
	u, e, d := size(unsigned), size(ed), size(dual)
	// An ML-DSA-65 signature is 3309 bytes, 4412 in base64, plus the JSON
	// of its key id and alg.
	if d-e < 4412 || d-e > 4412+80 {
		t.Fatalf("an ML-DSA-65 signature adds %d bytes", d-e)
	}
	pubDER := len(m.PublicKey().Bytes())
	t.Logf("encoded config: unsigned %d B, ed25519 %d B (+%d), ed25519+ML-DSA-65 %d B (+%d over ed25519); ML-DSA-65 signature %d B raw, public key %d B raw",
		u, e, e-u, d, d-e, mldsa.MLDSA65SignatureSize, pubDER)
}

// edKey is key(t, seed) for benchmarks.
func edKey(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	return ed25519.NewKeyFromSeed(s)
}

func BenchmarkSignEd25519(b *testing.B) {
	s, err := NewEd25519Signer(edKey(1))
	if err != nil {
		b.Fatal(err)
	}
	benchSign(b, s)
}

func BenchmarkSignMLDSA65(b *testing.B) { benchSign(b, mlSigner(b, mlKey(b, 1))) }

func benchSign(b *testing.B, s Signer) {
	c := sample()
	b.ReportAllocs()
	for b.Loop() {
		c.Signatures = nil
		if err := SignWith(c, s); err != nil {
			b.Fatal(err)
		}
	}
}

// Verification as an edge does it: the trust policy over a dual-signed
// config, requiring ed25519 only (ML-DSA trusted) or both.
func BenchmarkVerifyEd25519(b *testing.B) {
	a := edKey(1)
	c := sample()
	if err := Sign(c, a); err != nil {
		b.Fatal(err)
	}
	benchVerify(b, c, NewKeys(edPub(a)), nil)
}

func BenchmarkVerifyEd25519MLDSA65(b *testing.B) {
	a, m := edKey(1), mlKey(b, 1)
	benchVerify(b, dualSigned(b, a, m), trustEdML(b, a, m), []string{AlgEd25519, AlgMLDSA65})
}

func BenchmarkVerifyMLDSA65Only(b *testing.B) {
	a, m := edKey(1), mlKey(b, 1)
	keys := Keys{}
	if _, err := keys.Add(AlgMLDSA65, m.PublicKey()); err != nil {
		b.Fatal(err)
	}
	benchVerify(b, dualSigned(b, a, m), keys, []string{AlgMLDSA65})
}

func benchVerify(b *testing.B, c *Config, keys Keys, required []string) {
	p, err := NewTrustPolicy(keys, required)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := p.Verify(c); err != nil {
			b.Fatal(err)
		}
	}
}
