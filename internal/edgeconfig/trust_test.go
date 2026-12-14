package edgeconfig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func edPub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// trustBoth returns a trust set of the ed25519 key a and the test-alg key b.
func trustBoth(t *testing.T, a ed25519.PrivateKey, b testHMACKey) Keys {
	t.Helper()
	keys := Keys{}
	if _, err := keys.Add(AlgEd25519, edPub(a)); err != nil {
		t.Fatal(err)
	}
	if _, err := keys.Add(algTestHMAC, b); err != nil {
		t.Fatal(err)
	}
	return keys
}

// without returns a copy of c without the signatures of key id.
func without(c *Config, id string) *Config {
	cp := *c
	cp.Signatures = slices.DeleteFunc(slices.Clone(c.Signatures), func(s Signature) bool { return s.KeyID == id })
	return &cp
}

// Stripping: once two algorithms are trusted, a config needs a valid
// signature of each. Removing either signature is refused, and the error
// names the algorithm missing. (Under the former OR rule, any one valid
// trusted signature passed, so forging ed25519 alone was enough.)
func TestVerifyRequiresEveryTrustedAlgorithm(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	idA := KeyID(edPub(a))
	idB, err := KeyIDFor(algTestHMAC, b)
	if err != nil {
		t.Fatal(err)
	}
	keys := trustBoth(t, a, b)
	if got := keys.Algorithms(); !slices.Equal(got, []string{AlgEd25519, algTestHMAC}) {
		t.Fatalf("Algorithms = %v", got)
	}

	c := sample()
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	if err := SignWith(c, testHMACSigner{key: b}); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, keys); err != nil {
		t.Fatalf("signed by both: %v", err)
	}

	// An unknown third signer does not stand in for a missing algorithm.
	withOther := without(c, idB)
	if err := Sign(withOther, key(t, 9)); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		c       *Config
		missing []string
	}{
		{"test-alg signature stripped", without(c, idB), []string{algTestHMAC}},
		{"test-alg stripped, unknown ed25519 signer added", withOther, []string{algTestHMAC}},
		{"ed25519 signature stripped", without(c, idA), []string{AlgEd25519}},
		{"both stripped", without(without(c, idA), idB), []string{AlgEd25519, algTestHMAC}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Verify(tc.c, keys)
			if !errors.Is(err, ErrUnsigned) {
				t.Fatalf("Verify = %v, want ErrUnsigned", err)
			}
			want := "for " + strings.Join(tc.missing, ", ") + " ("
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error %q does not name the missing %v", err, tc.missing)
			}
		})
	}

	// A single trusted algorithm keeps the former message, naming it.
	if err := Verify(without(c, idA), NewKeys(edPub(a))); !errors.Is(err, ErrUnsigned) || err.Error() != ErrUnsigned.Error()+" (ed25519)" {
		t.Fatalf("single algorithm: %v", err)
	}
}

// OR within one algorithm: any trusted key of an algorithm satisfies it
// (rotation), alone or next to another algorithm.
func TestVerifyAnyKeyWithinAnAlgorithm(t *testing.T) {
	a1, a2 := key(t, 1), key(t, 2)
	b1, b2 := testHMACKey("b1"), testHMACKey("b2")

	c := sample()
	if err := Sign(c, a1); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, NewKeys(edPub(a1), edPub(a2))); err != nil {
		t.Fatalf("two ed25519 keys trusted, signed by one: %v", err)
	}
	if err := Verify(c, NewKeys(edPub(a2), edPub(a1))); err != nil {
		t.Fatalf("order of trust: %v", err)
	}

	keys := NewKeys(edPub(a1), edPub(a2))
	for _, b := range []testHMACKey{b1, b2} {
		if _, err := keys.Add(algTestHMAC, b); err != nil {
			t.Fatal(err)
		}
	}
	if err := SignWith(c, testHMACSigner{key: b2}); err != nil {
		t.Fatal(err)
	}
	if err := Verify(c, keys); err != nil {
		t.Fatalf("one key of each algorithm: %v", err)
	}
}

// A signature by a trusted key id is checked against that key's
// algorithm; signatures by unknown key ids are skipped whatever their alg.
func TestVerifySignatureAlgorithms(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	idA := KeyID(edPub(a))
	c := sample()
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	edSig := c.Signatures[0]

	forged := *c
	// A test-alg signature presented under the ed25519 key's id: the
	// signature is a valid HMAC by a key the attacker chose, and it must
	// not be checked as if the trusted key were of that algorithm.
	forged.Signatures = []Signature{edSig, {KeyID: idA, Alg: algTestHMAC, Sig: edSig.Sig}}
	if err := Verify(&forged, NewKeys(edPub(a))); err == nil || !strings.Contains(err.Error(), "alg mismatch") {
		t.Fatalf("alg mismatch on a trusted key id: %v", err)
	}

	// A trusted key of an algorithm this build cannot verify (only a key
	// set built by hand can hold one: Add refuses it).
	future := Keys{idA: {Alg: AlgEd25519, Pub: edPub(a)}, "f00dfeedf00dfeed": {Alg: "ml-dsa-99", Pub: []byte{1, 2, 3}}}
	unreg := *c
	unreg.Signatures = []Signature{edSig, {KeyID: "f00dfeedf00dfeed", Alg: "ml-dsa-99", Sig: "AAAA"}}
	if err := Verify(&unreg, future); err == nil || !strings.Contains(err.Error(), `unsupported alg "ml-dsa-99"`) {
		t.Fatalf("unregistered alg on a trusted key id: %v", err)
	}
	// ... and without its signature that algorithm is missing: fail closed.
	if err := Verify(c, future); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "ml-dsa-99") {
		t.Fatalf("unregistered trusted algorithm without a signature: %v", err)
	}

	// Unknown key ids are skipped, unknown algorithm or not.
	skipped := *c
	skipped.Signatures = []Signature{
		{KeyID: "0123456789abcdef", Alg: "ml-dsa-65", Sig: "not base64 at all"},
		edSig,
		{KeyID: "fedcba9876543210", Alg: AlgEd25519, Sig: "AAAA"},
	}
	if err := Verify(&skipped, NewKeys(edPub(a))); err != nil {
		t.Fatalf("unknown key ids not skipped: %v", err)
	}

	// The test-alg key of b with a valid ed25519-format signature by a:
	// invalid, because b's signature is checked with b's algorithm.
	keys := trustBoth(t, a, b)
	idB, _ := KeyIDFor(algTestHMAC, b)
	bad := *c
	bad.Signatures = []Signature{edSig, {KeyID: idB, Alg: algTestHMAC, Sig: edSig.Sig}}
	if err := Verify(&bad, keys); err == nil || !strings.Contains(err.Error(), "invalid signature by trusted key "+idB) {
		t.Fatalf("invalid test-alg signature: %v", err)
	}
}

// A malformed trusted key or signature is an error, never a panic.
func TestVerifyMalformedInput(t *testing.T) {
	a := key(t, 1)
	c := sample()
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	short := ed25519.PublicKey(edPub(a)[:10])
	keys := Keys{c.Signatures[0].KeyID: {Alg: AlgEd25519, Pub: short}}
	if err := Verify(c, keys); err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Fatalf("short trusted key: %v", err)
	}
	keys = Keys{c.Signatures[0].KeyID: {Alg: AlgEd25519, Pub: nil}}
	if err := Verify(c, keys); err == nil {
		t.Fatal("nil trusted key accepted")
	}
	for _, sig := range []string{"", "AA==", strings.Repeat("A", 4096)} {
		bad := *c
		bad.Signatures = []Signature{{KeyID: c.Signatures[0].KeyID, Alg: AlgEd25519, Sig: sig}}
		if err := Verify(&bad, NewKeys(edPub(a))); err == nil {
			t.Fatalf("signature %.10q accepted", sig)
		}
	}
	// Strings taken from the config are clipped in errors.
	long := *c
	long.Signatures = []Signature{{KeyID: c.Signatures[0].KeyID, Alg: strings.Repeat("x", 10000), Sig: "AA"}}
	if err := Verify(&long, NewKeys(edPub(a))); err == nil || len(err.Error()) > 300 {
		t.Fatalf("long alg: %d-byte error %.80q", len(err.Error()), err)
	}
}

// Namespaced key ids: equal bytes under two algorithms never share an id,
// and ed25519 ids are what KeyID always computed.
func TestKeyIDFor(t *testing.T) {
	// Golden: KeyID of the fixture key (seed 1..32), as computed by the
	// signing code before the trust set was typed (testdata fixtures).
	if got := KeyID(fixturePub()); got != fixtureKeyID {
		t.Fatalf("KeyID changed: %s, want %s", got, fixtureKeyID)
	}
	if got, err := KeyIDFor(AlgEd25519, fixturePub()); err != nil || got != fixtureKeyID {
		t.Fatalf("KeyIDFor(ed25519) = %s, %v; want %s", got, err, fixtureKeyID)
	}

	raw := []byte(fixturePub())
	ed, err1 := KeyIDFor(AlgEd25519, ed25519.PublicKey(raw))
	other, err2 := KeyIDFor(algTestHMAC, testHMACKey(raw))
	if err1 != nil || err2 != nil || ed == other {
		t.Fatalf("same bytes, two algorithms: %s %v, %s %v", ed, err1, other, err2)
	}
	sum := sha256.Sum256(append([]byte(algTestHMAC+"\x00"), raw...))
	if want := hex.EncodeToString(sum[:8]); other != want {
		t.Fatalf("namespaced id %s, want SHA-256(alg || 0x00 || key)[:8] = %s", other, want)
	}

	for _, tc := range []struct {
		name string
		alg  string
		pub  any
		want string
	}{
		{"unknown algorithm", "ml-dsa-65", raw, "unsupported signature algorithm"},
		{"empty algorithm", "", raw, "unsupported signature algorithm"},
		{"wrong key type", AlgEd25519, testHMACKey(raw), "is not a valid ed25519 public key"},
		{"short ed25519 key", AlgEd25519, ed25519.PublicKey(raw[:31]), "is not a valid ed25519 public key"},
		{"nil key", AlgEd25519, nil, "is not a valid ed25519 public key"},
		{"test key under ed25519 bytes", algTestHMAC, ed25519.PublicKey(raw), "is not a valid test-hmac-sha256 public key"},
	} {
		if id, err := KeyIDFor(tc.alg, tc.pub); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: KeyIDFor = %q, %v; want an error containing %q", tc.name, id, err, tc.want)
		}
	}
}

func TestKeys(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	keys := Keys{}
	id, err := keys.Add(AlgEd25519, edPub(a))
	if err != nil || id != KeyID(edPub(a)) {
		t.Fatalf("Add ed25519 = %s, %v", id, err)
	}
	if again, err := keys.Add(AlgEd25519, edPub(a)); err != nil || again != id || len(keys) != 1 {
		t.Fatalf("adding a key again: %s, %v, %d keys", again, err, len(keys))
	}
	if _, err := keys.Add("rsa", edPub(a)); err == nil {
		t.Fatal("unknown algorithm accepted")
	}
	if _, err := keys.Add(algTestHMAC, edPub(a)); err == nil {
		t.Fatal("an ed25519 key accepted as a test-alg key")
	}
	if _, err := (Keys(nil)).Add(AlgEd25519, edPub(a)); err == nil {
		t.Fatal("Add to a nil Keys did not fail")
	}
	// A different key under an id already taken (a collision of the
	// truncated hash, simulated) is refused.
	idB, _ := KeyIDFor(algTestHMAC, b)
	keys[idB] = TrustedKey{Alg: algTestHMAC, Pub: testHMACKey("someone else")}
	if _, err := keys.Add(algTestHMAC, b); err == nil || !strings.Contains(err.Error(), "already taken") {
		t.Fatalf("id collision: %v", err)
	}
	if got := keys.Algorithms(); !slices.Equal(got, []string{AlgEd25519, algTestHMAC}) {
		t.Fatalf("Algorithms = %v", got)
	}
	if got := (Keys{}).Algorithms(); len(got) != 0 {
		t.Fatalf("empty Algorithms = %v", got)
	}

	// NewKeys keeps its signature and types its keys as ed25519.
	nk := NewKeys(edPub(a))
	tk := nk[id]
	if tk.Alg != AlgEd25519 || !tk.Equal(edPub(a)) || !tk.Equal(TrustedKey{Alg: AlgEd25519, Pub: edPub(a)}) {
		t.Fatalf("NewKeys entry %+v", tk)
	}
	if tk.Equal(edPub(key(t, 2))) || tk.Equal(TrustedKey{Alg: algTestHMAC, Pub: edPub(a)}) || tk.Equal(nil) || (TrustedKey{}).Equal(edPub(a)) {
		t.Fatal("Equal matched another key")
	}

	if alg, ok := AlgorithmOf(edPub(a)); !ok || alg != AlgEd25519 {
		t.Fatalf("AlgorithmOf(ed25519) = %q, %v", alg, ok)
	}
	if alg, ok := AlgorithmOf(b); !ok || alg != algTestHMAC {
		t.Fatalf("AlgorithmOf(test key) = %q, %v", alg, ok)
	}
	for _, k := range []any{nil, "x", []byte{1}, ed25519.PublicKey{1, 2}, a} {
		if alg, ok := AlgorithmOf(k); ok {
			t.Errorf("AlgorithmOf(%T) = %q", k, alg)
		}
	}
}

func TestSignWith(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	idA := KeyID(edPub(a))
	idB, _ := KeyIDFor(algTestHMAC, b)
	c := sample()
	if err := SignWith(c, testHMACSigner{key: b}); err != nil {
		t.Fatal(err)
	}
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	// Re-signing with one key replaces only that key's signature.
	before := slices.Clone(c.Signatures)
	c.Rev++
	if err := SignWith(c, testHMACSigner{key: b}); err != nil {
		t.Fatal(err)
	}
	if len(c.Signatures) != 2 || c.Signatures[0] != before[1] || c.Signatures[1].KeyID != idB || c.Signatures[1].Sig == before[0].Sig {
		t.Fatalf("signatures %+v (before %+v)", c.Signatures, before)
	}
	if c.Signatures[0].KeyID != idA || c.Signatures[1].Alg != algTestHMAC {
		t.Fatalf("signatures %+v", c.Signatures)
	}
	// SignWith recomputes the digest.
	c.Zones[0].Name = "changed.example"
	if err := SignWith(c, testHMACSigner{key: b}); err != nil || c.Digest != ComputeDigest(c) {
		t.Fatalf("digest not recomputed: %v", err)
	}

	for _, tc := range []struct {
		name string
		s    Signer
		want string
	}{
		{"nil signer", nil, "nil signer"},
		{"signer error", testHMACSigner{key: b, err: errTestSigner}, "test signer failed"},
		{"wrong key id", testHMACSigner{key: b, id: idA}, "is not the id of its test-hmac-sha256 public key"},
		{"unregistered algorithm", testHMACSigner{key: b, alg: "ml-dsa-65"}, "unsupported signature algorithm"},
		{"key of another algorithm", testHMACSigner{key: b, alg: AlgEd25519}, "is not a valid ed25519 public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sample()
			err := SignWith(c, tc.s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("SignWith = %v, want an error containing %q", err, tc.want)
			}
			if tc.name == "signer error" && !errors.Is(err, errTestSigner) {
				t.Fatalf("signer error not wrapped: %v", err)
			}
			if len(c.Signatures) != 0 {
				t.Fatalf("a failed SignWith added %+v", c.Signatures)
			}
		})
	}
}

func TestNewEd25519Signer(t *testing.T) {
	a := key(t, 1)
	s, err := NewEd25519Signer(a)
	if err != nil {
		t.Fatal(err)
	}
	if s.Alg() != AlgEd25519 || s.KeyID() != KeyID(edPub(a)) || !edPub(a).Equal(s.Public()) {
		t.Fatalf("signer %s %s %v", s.Alg(), s.KeyID(), s.Public())
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if out := fmt.Sprintf(verb, s); strings.Contains(out, hex.EncodeToString(a.Seed())) || strings.Contains(out, fmt.Sprint([]byte(a.Seed()))) || !strings.Contains(out, s.KeyID()) {
			t.Errorf("%s of a signer: %q", verb, out)
		}
	}
	broken := slices.Clone(a)
	broken[40] ^= 0xff
	for name, k := range map[string]ed25519.PrivateKey{"short": a[:10], "nil": nil, "malformed": broken} {
		if _, err := NewEd25519Signer(k); err == nil {
			t.Errorf("%s key accepted", name)
		} else if strings.Contains(err.Error(), hex.EncodeToString(a.Seed())) {
			t.Errorf("%s: error shows the key: %v", name, err)
		}
		if err := Sign(sample(), k); err == nil {
			t.Errorf("Sign with a %s key accepted", name)
		}
	}
}

func TestCheckSignatures(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	keys := trustBoth(t, a, b)
	c := sample()
	if err := Sign(c, a); err != nil {
		t.Fatal(err)
	}
	if err := Sign(c, key(t, 2)); err != nil { // untrusted
		t.Fatal(err)
	}
	idB, _ := KeyIDFor(algTestHMAC, b)
	c.Signatures = append(c.Signatures, Signature{KeyID: idB, Alg: algTestHMAC, Sig: "AAAA"}, Signature{KeyID: strings.Repeat("k", 100), Alg: "x", Sig: ""})
	got := CheckSignatures(c, keys)
	want := []SignatureCheck{
		{KeyID: KeyID(edPub(a)), Alg: AlgEd25519, Trusted: true, Valid: true},
		{KeyID: KeyID(edPub(key(t, 2))), Alg: AlgEd25519},
		{KeyID: idB, Alg: algTestHMAC, Trusted: true},
		{KeyID: strings.Repeat("k", maxReportedLen) + "...", Alg: "x"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("CheckSignatures =\n%+v\nwant\n%+v", got, want)
	}
	// Bounded by MaxSignatures.
	for range MaxSignatures {
		c.Signatures = append(c.Signatures, c.Signatures[0])
	}
	if n := len(CheckSignatures(c, keys)); n != MaxSignatures {
		t.Fatalf("%d verdicts, want at most %d", n, MaxSignatures)
	}
	if got := CheckSignatures(sample(), nil); len(got) != 0 {
		t.Fatalf("unsigned: %+v", got)
	}
}
