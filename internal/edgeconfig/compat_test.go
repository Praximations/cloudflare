package edgeconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// Compatibility fixtures (testdata/), frozen:
//
//   - signed-ed25519-v1.json: rev 42 signed by the fixture ed25519 key with
//     the signing code as it was before the trust set was typed (one
//     ed25519 signature, KeyID ids).
//   - signed-ed25519-test-alg.json: the same content as rev 43, dual-signed
//     by the fixture ed25519 key and the test-alg key fixtureTestKey (as a
//     control plane signing with a second algorithm will publish).
//   - encodings-*.jsonl: one config per line, written by the compilers of
//     two earlier builds and signed by the fixture ed25519 key: one that
//     knew neither HSTS nor any tunnel authentication but the secret, and one
//     that knew HSTS, tunnel keys and secret graces, whose first config is
//     also signed by the ML-DSA-65 key of the same seed.
//
// They prove there is no flag day: signatures made before stay valid, and
// an edge of the previous release (legacyVerify) accepts a dual-signed
// config while it trusts the ed25519 key only.

const (
	fixtureOld  = "testdata/signed-ed25519-v1.json"
	fixtureDual = "testdata/signed-ed25519-test-alg.json"
	// fixtureKeyID is KeyID(fixturePub()) as the former code computed it.
	fixtureKeyID = "65b60673d6ed884b"
)

// fixtureTestKey is the test-alg key of the dual-signed fixture.
var fixtureTestKey = testHMACKey("sig-trust fixture test-alg key")

// fixturePriv is the fixtures' ed25519 key: seed bytes 1..32.
func fixturePriv() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func fixturePub() ed25519.PublicKey { return edPub(fixturePriv()) }

func readFixture(t *testing.T, path string) *Config {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := Decode(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return c
}

// A config signed by the former code verifies under the new verifier,
// and also shows the migration order: once an edge trusts a second
// algorithm, a config signed with ed25519 only is refused.
func TestCompatFormerSignatureVerifies(t *testing.T) {
	c := readFixture(t, fixtureOld)
	if len(c.Signatures) != 1 || c.Signatures[0].KeyID != fixtureKeyID || c.Signatures[0].Alg != AlgEd25519 {
		t.Fatalf("fixture signatures %+v", c.Signatures)
	}
	if err := Verify(c, NewKeys(fixturePub())); err != nil {
		t.Fatalf("former signature: %v", err)
	}
	keys := Keys{}
	if _, err := keys.Add(AlgEd25519, fixturePub()); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, keys); err != nil {
		t.Fatalf("former signature, key added with Add: %v", err)
	}
	if err := legacyVerify(c, legacyKeys{fixtureKeyID: fixturePub()}); err != nil {
		t.Fatalf("legacyVerify of its own fixture: %v", err)
	}
	if _, err := keys.Add(algTestHMAC, fixtureTestKey); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, keys); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), algTestHMAC) {
		t.Fatalf("ed25519-only config on an edge trusting two algorithms: %v", err)
	}
	// Re-signing the fixture's content with the fixture key reproduces its
	// signature (ed25519 is deterministic): the signing path is unchanged.
	again := *c
	again.Signatures = nil
	if err := Sign(&again, fixturePriv()); err != nil {
		t.Fatal(err)
	}
	if again.Signatures[0] != c.Signatures[0] || again.Digest != c.Digest {
		t.Fatalf("re-signed %+v, fixture %+v", again.Signatures[0], c.Signatures[0])
	}
}

// A dual-signed config loads on an edge of the previous release (frozen
// verifier) that trusts only the ed25519 key, and on a new edge under
// every trust set that its signatures satisfy.
func TestCompatDualSignedOnFormerEdge(t *testing.T) {
	c := readFixture(t, fixtureDual)
	idB, err := KeyIDFor(algTestHMAC, fixtureTestKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Signatures) != 2 || c.Signatures[0].KeyID != fixtureKeyID || c.Signatures[1].KeyID != idB || c.Signatures[1].Alg != algTestHMAC {
		t.Fatalf("fixture signatures %+v", c.Signatures)
	}
	if err := legacyVerify(c, legacyKeys{fixtureKeyID: fixturePub()}); err != nil {
		t.Fatalf("former edge refuses a dual-signed config: %v", err)
	}
	if err := legacyVerify(c, legacyKeys{KeyID(edPub(key(t, 7))): edPub(key(t, 7))}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("former edge, other key: %v", err)
	}

	both := Keys{}
	if _, err := both.Add(AlgEd25519, fixturePub()); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, both); err != nil {
		t.Fatalf("new edge trusting ed25519 only: %v", err)
	}
	if _, err := both.Add(algTestHMAC, fixtureTestKey); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, both); err != nil {
		t.Fatalf("new edge trusting both: %v", err)
	}
	if err := Verify(without(c, idB), both); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("stripped fixture: %v", err)
	}
}

// Every config of an earlier build decodes from its known fields alone,
// verifies, and encodes to the same bytes.
func TestFrozenEncodings(t *testing.T) {
	keys := NewKeys(fixturePub())
	seed := fixturePriv().Seed()
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Add(AlgMLDSA65, ml.PublicKey()); err != nil {
		t.Fatal(err)
	}
	policy, err := NewTrustPolicy(keys, nil) // requires ed25519
	if err != nil {
		t.Fatal(err)
	}
	mldsaSigned := 0
	for file, configs := range map[string]int{"encodings-secret-tunnels.jsonl": 13, "encodings-hsts-tunnel-keys.jsonl": 6} {
		b, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for line := range bytes.Lines(b) {
			n++
			c, err := Decode(bytes.NewReader(line))
			if err != nil {
				t.Errorf("%s:%d: %v", file, n, err)
				continue
			}
			if c.NewerContent() || len(UnknownSettings(line)) > 0 {
				t.Errorf("%s:%d: holds content this build does not know: %q", file, n, UnknownSettings(line))
			}
			checks, err := policy.Verify(c)
			if err != nil {
				t.Errorf("%s:%d: %v", file, n, err)
			}
			if slices.ContainsFunc(checks, func(ch AlgCheck) bool { return ch.Alg == AlgMLDSA65 && ch.Verified }) {
				mldsaSigned++
			}
			var out bytes.Buffer
			if err := Encode(&out, c); err != nil || !bytes.Equal(out.Bytes(), line) {
				t.Errorf("%s:%d: encodes to other bytes (%v):\n%s\nwant\n%s", file, n, err, out.Bytes(), line)
			}
		}
		if n != configs {
			t.Errorf("%s has %d configs, want %d", file, n, configs)
		}
	}
	if mldsaSigned != 1 {
		t.Errorf("%d configs carry a valid ML-DSA-65 signature, want 1", mldsaSigned)
	}
}

// legacyKeys and legacyVerify are a frozen copy of the verifier of the
// previous release (before the trust set was typed), as an older edge
// runs it. Do not change them: they stand for edges already deployed.
type legacyKeys map[string]ed25519.PublicKey

func legacyVerify(c *Config, keys legacyKeys) error {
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
