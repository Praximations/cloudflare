package edgeconfig

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Edges already deployed must accept configs dual-signed with ed25519 and
// ML-DSA-65 while they trust the ed25519 key: that is rollout step (a),
// the control plane dual-signs before any edge is upgraded. The verifiers
// below are frozen copies of the edges of two earlier releases, with the
// algorithm registry they shipped (ed25519 alone); legacyVerify
// (compat_test.go) is the release before them. Do not change them: they
// stand for edges already deployed.
//
//   - d99b723: typed trust set, AND across every trusted algorithm (D31).
//   - 2861613: trust split from requirement (TrustPolicy, D35).
//
// Those edges cannot trust an ML-DSA key at all (their trust-file parser
// maps an ML-DSA public key to no registered algorithm: a start error),
// so their trust sets hold ed25519 keys only, and they skip the ML-DSA
// signature as one by an unknown key id.

// frozenKey and frozenKeys are the trust set of those releases (Keys).
type frozenKey struct {
	Alg string
	Pub ed25519.PublicKey
}

type frozenKeys map[string]frozenKey

// frozenRegistry is their verifier registry: ed25519 only.
var frozenRegistry = map[string]func(pub ed25519.PublicKey, msg, sig []byte) bool{
	"ed25519": func(pub ed25519.PublicKey, msg, sig []byte) bool {
		return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, msg, sig)
	},
}

func (k frozenKeys) algorithms() []string {
	var out []string
	for _, t := range k {
		if !slices.Contains(out, t.Alg) {
			out = append(out, t.Alg)
		}
	}
	slices.Sort(out)
	return out
}

func frozenSigningMessage(c *Config) []byte {
	return []byte("platform-edgeconfig-v1\n" + c.Epoch + "\n" + strconv.FormatUint(c.Rev, 10) + "\n" + c.Digest)
}

func frozenClip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

// frozenVerifyD99b723 is Verify of commit d99b723.
func frozenVerifyD99b723(c *Config, keys frozenKeys) error {
	if len(keys) == 0 {
		return nil
	}
	if d := ComputeDigest(c); d == "" || d != c.Digest {
		return fmt.Errorf("edgeconfig: digest mismatch (have %q)", frozenClip(c.Digest))
	}
	if len(c.Signatures) > 8 {
		return fmt.Errorf("edgeconfig: %d signatures exceeds limit %d", len(c.Signatures), 8)
	}
	msg := frozenSigningMessage(c)
	var signed []string // algorithms with a valid signature
	for _, s := range c.Signatures {
		k, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		if s.Alg != k.Alg {
			return fmt.Errorf("edgeconfig: signature by %s has alg %q, but that key is trusted for %q (alg mismatch)", s.KeyID, frozenClip(s.Alg), k.Alg)
		}
		verify, ok := frozenRegistry[s.Alg]
		if !ok {
			return fmt.Errorf("edgeconfig: signature by %s uses unsupported alg %q", s.KeyID, frozenClip(s.Alg))
		}
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || !verify(k.Pub, msg, raw) {
			return fmt.Errorf("edgeconfig: invalid signature by trusted key %s", s.KeyID)
		}
		if !slices.Contains(signed, s.Alg) {
			signed = append(signed, s.Alg)
		}
	}
	algs := keys.algorithms()
	var missing []string
	for _, alg := range algs {
		if !slices.Contains(signed, alg) {
			missing = append(missing, alg)
		}
	}
	switch {
	case len(missing) == 0:
		return nil
	case len(algs) == 1:
		return fmt.Errorf("%w (%s)", ErrUnsigned, missing[0])
	default:
		return fmt.Errorf("%w for %s (a config must carry a valid signature for every trusted algorithm: %s)",
			ErrUnsigned, strings.Join(missing, ", "), strings.Join(algs, ", "))
	}
}

// frozenPolicy2861613 is TrustPolicy.Verify of commit 2861613 (verifyWith
// with the required algorithms of NewTrustPolicy: ed25519 by default,
// named ones added to it while an ed25519 key is trusted).
func frozenPolicy2861613(c *Config, keys frozenKeys, required []string) error {
	if len(keys) == 0 {
		return nil
	}
	req := slices.Clone(required)
	if len(req) == 0 || slices.Contains(keys.algorithms(), "ed25519") {
		req = append(req, "ed25519")
	}
	slices.Sort(req)
	req = slices.Compact(req)
	if d := ComputeDigest(c); d == "" || d != c.Digest {
		return fmt.Errorf("%w (have %q)", ErrDigestMismatch, frozenClip(c.Digest))
	}
	if len(c.Signatures) > 8 {
		return fmt.Errorf("edgeconfig: %d signatures exceeds limit %d", len(c.Signatures), 8)
	}
	type check struct {
		alg                        string
		required, signed, verified bool
	}
	algs := keys.algorithms()
	checks := make([]check, len(algs))
	for i, alg := range algs {
		checks[i] = check{alg: alg, required: slices.Contains(req, alg)}
	}
	msg := frozenSigningMessage(c)
	var firstErr error
	for _, s := range c.Signatures {
		k, ok := keys[s.KeyID]
		if !ok {
			continue
		}
		ch := &checks[slices.Index(algs, k.Alg)]
		ch.signed = true
		var err error
		if verify, reg := frozenRegistry[s.Alg]; s.Alg != k.Alg {
			err = fmt.Errorf("edgeconfig: signature by %s has alg %q, but that key is trusted for %q (alg mismatch)", s.KeyID, frozenClip(s.Alg), k.Alg)
		} else if !reg {
			err = fmt.Errorf("edgeconfig: signature by %s uses unsupported alg %q", s.KeyID, frozenClip(s.Alg))
		} else if raw, derr := base64.StdEncoding.DecodeString(s.Sig); derr != nil || !verify(k.Pub, msg, raw) {
			err = fmt.Errorf("edgeconfig: invalid signature by trusted key %s", s.KeyID)
		} else {
			ch.verified = true
		}
		if err != nil && ch.required && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return firstErr
	}
	var missing []string
	for _, alg := range req {
		if !slices.ContainsFunc(checks, func(ch check) bool { return ch.alg == alg && ch.verified }) {
			missing = append(missing, alg)
		}
	}
	switch {
	case len(missing) == 0:
		return nil
	case len(req) == 1:
		return fmt.Errorf("%w (%s)", ErrUnsigned, missing[0])
	default:
		return fmt.Errorf("%w for %s (a config must carry a valid signature for every required algorithm: %s)",
			ErrUnsigned, strings.Join(missing, ", "), strings.Join(req, ", "))
	}
}

// The frozen dual-signed fixture, and configs dual-signed now, load on
// edges of the three earlier releases that trust the ed25519 key only,
// and are refused by them when they trust another key (the ML-DSA
// signature never stands in for ed25519 on an old edge).
func TestCompatMLDSADualSignedOnFormerEdges(t *testing.T) {
	fixture := readFixture(t, fixtureMLDSA)
	fresh := readFixture(t, fixtureMLDSA)
	fresh.Rev = 45
	fresh.Signatures = nil
	if err := Sign(fresh, fixturePriv()); err != nil {
		t.Fatal(err)
	}
	if err := SignWith(fresh, mlSigner(t, mlKey(t, 0))); err != nil {
		t.Fatal(err)
	}
	// The ML-DSA signature first: order does not matter to old edges.
	reversed := *fresh
	reversed.Signatures = []Signature{fresh.Signatures[1], fresh.Signatures[0]}

	edOnly := frozenKeys{fixtureKeyID: {Alg: "ed25519", Pub: fixturePub()}}
	other := edPub(key(t, 7))
	wrong := frozenKeys{KeyID(other): {Alg: "ed25519", Pub: other}}
	for name, c := range map[string]*Config{"frozen fixture": fixture, "signed now": fresh, "ML-DSA signature first": &reversed} {
		if len(c.Signatures) != 2 || !slices.ContainsFunc(c.Signatures, func(s Signature) bool { return s.Alg == AlgMLDSA65 }) {
			t.Fatalf("%s: signatures %+v", name, c.Signatures)
		}
		for edge, verify := range map[string]func(keys frozenKeys) error{
			"release before the typed trust set": func(k frozenKeys) error {
				lk := legacyKeys{}
				for id, x := range k {
					lk[id] = x.Pub
				}
				return legacyVerify(c, lk)
			},
			"d99b723":                          func(k frozenKeys) error { return frozenVerifyD99b723(c, k) },
			"2861613":                          func(k frozenKeys) error { return frozenPolicy2861613(c, k, nil) },
			"2861613 -require-sig-alg ed25519": func(k frozenKeys) error { return frozenPolicy2861613(c, k, []string{"ed25519"}) },
		} {
			if err := verify(edOnly); err != nil {
				t.Errorf("%s on an edge of %s trusting the ed25519 key: %v", name, edge, err)
			}
			if err := verify(wrong); !errors.Is(err, ErrUnsigned) {
				t.Errorf("%s on an edge of %s trusting another ed25519 key: %v", name, edge, err)
			}
		}
		// A new edge decides the same with an ed25519-only trust set, and
		// accepts it whatever it requires once it trusts both keys.
		if err := Verify(c, NewKeys(fixturePub())); err != nil {
			t.Errorf("%s on a new edge trusting ed25519 only: %v", name, err)
		}
		keys := trustEdML(t, fixturePriv(), mlKey(t, 0))
		for _, req := range [][]string{nil, {AlgEd25519, AlgMLDSA65}} {
			p, err := NewTrustPolicy(keys, req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.Verify(c); err != nil {
				t.Errorf("%s on a new edge trusting both, requiring %v: %v", name, req, err)
			}
		}
	}
	// The frozen verifiers are faithful where it matters: a broken ed25519
	// signature is refused by them all.
	broken := *fixture
	broken.Signatures = slices.Clone(fixture.Signatures)
	broken.Signatures[0].Sig = broken.Signatures[1].Sig[:88]
	if frozenVerifyD99b723(&broken, edOnly) == nil || frozenPolicy2861613(&broken, edOnly, nil) == nil ||
		legacyVerify(&broken, legacyKeys{fixtureKeyID: fixturePub()}) == nil {
		t.Fatal("a frozen verifier accepted a broken ed25519 signature")
	}
}
