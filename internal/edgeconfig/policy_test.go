package edgeconfig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// policyCase is a config an edge may be handed.
type policyCase struct {
	name string
	c    *Config
}

// policyCases signs sample() in every way that matters to a trust set of
// the ed25519 key a and the test-alg key b.
func policyCases(t *testing.T, a ed25519.PrivateKey, b testHMACKey) []policyCase {
	t.Helper()
	idA := KeyID(edPub(a))
	idB, _ := KeyIDFor(algTestHMAC, b)
	signed := func(signers ...Signer) *Config {
		c := sample()
		for _, s := range signers {
			if err := SignWith(c, s); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	ed, err := NewEd25519Signer(a)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewEd25519Signer(key(t, 9))
	both := signed(ed, testHMACSigner{key: b})
	edOnly := signed(ed)
	badB := signed(ed)
	badB.Signatures = append(badB.Signatures, Signature{KeyID: idB, Alg: algTestHMAC, Sig: edOnly.Signatures[0].Sig})
	mismatchB := signed(ed)
	mismatchB.Signatures = append(mismatchB.Signatures, Signature{KeyID: idB, Alg: AlgEd25519, Sig: edOnly.Signatures[0].Sig})
	badA := signed(testHMACSigner{key: b})
	badA.Signatures = append(badA.Signatures, Signature{KeyID: idA, Alg: AlgEd25519, Sig: "AAAA"})
	relabelled := signed(ed, testHMACSigner{key: b})
	relabelled.Rev++
	noDigest := signed(ed)
	noDigest.Digest = ""
	return []policyCase{
		{"signed by both", both},
		{"ed25519 only", edOnly},
		{"test-alg only", signed(testHMACSigner{key: b})},
		{"untrusted ed25519 key", signed(other)},
		{"untrusted key and test-alg", signed(other, testHMACSigner{key: b})},
		{"unsigned", sample()},
		{"ed25519 and an invalid test-alg signature", badB},
		{"ed25519 and a test-alg key id with the ed25519 alg", mismatchB},
		{"test-alg and an invalid ed25519 signature", badA},
		{"relabelled revision", relabelled},
		{"empty digest", noDigest},
	}
}

// GOAL 1: trusting a key never makes an edge reject a config it accepted
// before. With the default required set, adding a test-alg key to an
// ed25519 trust set accepts exactly what the ed25519 set accepted (with
// the same errors), and the ed25519-only policy decides and words every
// error exactly as Verify does (today's behaviour, byte for byte). The
// strict Verify, by contrast, rejects every config the new key did not
// sign: the restart-goes-dark failure.
func TestTrustPolicyTrustingNeverRejects(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	edKeys := NewKeys(edPub(a))
	bothKeys := trustBoth(t, a, b)
	edPolicy, err := NewTrustPolicy(edKeys, nil)
	if err != nil {
		t.Fatal(err)
	}
	bothPolicy, err := NewTrustPolicy(bothKeys, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(edPolicy.Required, []string{AlgEd25519}) || !slices.Equal(bothPolicy.Optional(), []string{algTestHMAC}) || len(edPolicy.Optional()) != 0 {
		t.Fatalf("required %v, optional %v / %v", edPolicy.Required, bothPolicy.Optional(), edPolicy.Optional())
	}
	strictRejectsMore := 0
	for _, tc := range policyCases(t, a, b) {
		t.Run(tc.name, func(t *testing.T) {
			want := Verify(tc.c, edKeys)
			_, got := edPolicy.Verify(tc.c)
			if errText(got) != errText(want) {
				t.Fatalf("ed25519 policy: %v; Verify: %v", got, want)
			}
			_, added := bothPolicy.Verify(tc.c)
			if errText(added) != errText(want) {
				t.Fatalf("after trusting the test-alg key: %v; before: %v", added, want)
			}
			if want == nil && Verify(tc.c, bothKeys) != nil {
				strictRejectsMore++
			}
		})
	}
	if strictRejectsMore == 0 {
		t.Fatal("no case where the strict rule rejects a config the ed25519 set accepted: the cases do not exercise the change")
	}
}

func errText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// Once an algorithm is required, a config without its valid signature is
// refused even if every other trusted algorithm signed it (no downgrade),
// and a wrong signature by a key of it is an error as before.
func TestTrustPolicyRequiredAlgorithms(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	idA := KeyID(edPub(a))
	idB, _ := KeyIDFor(algTestHMAC, b)
	keys := trustBoth(t, a, b)
	cases := map[string]*Config{}
	for _, tc := range policyCases(t, a, b) {
		cases[tc.name] = tc.c
	}
	both, err := NewTrustPolicy(keys, []string{algTestHMAC, AlgEd25519, algTestHMAC})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(both.Required, []string{AlgEd25519, algTestHMAC}) || len(both.Optional()) != 0 {
		t.Fatalf("required %v (want sorted, distinct), optional %v", both.Required, both.Optional())
	}
	// The last step of a migration off ed25519: its keys are no longer
	// trusted, only the test algorithm is required. (While an ed25519 key
	// is trusted, ed25519 stays required: TestTrustPolicyNamingKeepsDefault.)
	testKeys := Keys{}
	if _, err := testKeys.Add(algTestHMAC, b); err != nil {
		t.Fatal(err)
	}
	testOnly, err := NewTrustPolicy(testKeys, []string{algTestHMAC})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(testOnly.Required, []string{algTestHMAC}) {
		t.Fatalf("required %v", testOnly.Required)
	}
	for _, tc := range []struct {
		policy TrustPolicy
		name   string
		want   string // "" = accepted
	}{
		{both, "signed by both", ""},
		{both, "ed25519 only", "no signature from a trusted key for test-hmac-sha256 (a config must carry a valid signature for every required algorithm: ed25519, test-hmac-sha256)"},
		{both, "test-alg only", "for ed25519 ("},
		{both, "untrusted key and test-alg", "for ed25519 ("},
		{both, "ed25519 and an invalid test-alg signature", "invalid signature by trusted key " + idB},
		{both, "ed25519 and a test-alg key id with the ed25519 alg", "(alg mismatch)"},
		{both, "test-alg and an invalid ed25519 signature", "invalid signature by trusted key " + idA},
		{both, "relabelled revision", "invalid signature by trusted key "},
		{both, "empty digest", "digest mismatch"},
		// Only the test algorithm trusted and required (the last step of
		// a migration off ed25519).
		{testOnly, "test-alg only", ""},
		{testOnly, "untrusted key and test-alg", ""},
		{testOnly, "test-alg and an invalid ed25519 signature", ""},
		{testOnly, "ed25519 only", "no signature from a trusted key (test-hmac-sha256)"},
		{testOnly, "ed25519 and an invalid test-alg signature", "invalid signature by trusted key " + idB},
	} {
		t.Run(strings.Join(tc.policy.Required, "+")+"/"+tc.name, func(t *testing.T) {
			_, err := tc.policy.Verify(cases[tc.name])
			if tc.want == "" {
				if err != nil {
					t.Fatalf("rejected: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// A missing required algorithm is ErrUnsigned.
	if _, err := both.Verify(cases["ed25519 only"]); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("missing required algorithm: %v is not ErrUnsigned", err)
	}
}

// The verdict per trusted algorithm: what platform check-config and the
// edge's sig_alg alarms report. A trusted algorithm that is not required
// is checked (signed? verified?) without deciding.
func TestTrustPolicyAlgChecks(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	pol, err := NewTrustPolicy(trustBoth(t, a, b), nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]*Config{}
	for _, tc := range policyCases(t, a, b) {
		cases[tc.name] = tc.c
	}
	ed := func(signed, verified bool) AlgCheck {
		return AlgCheck{Alg: AlgEd25519, Required: true, Signed: signed, Verified: verified}
	}
	tst := func(signed, verified bool) AlgCheck {
		return AlgCheck{Alg: algTestHMAC, Signed: signed, Verified: verified}
	}
	for _, tc := range []struct {
		name string
		want []AlgCheck
		ok   bool
	}{
		{"signed by both", []AlgCheck{ed(true, true), tst(true, true)}, true},
		{"ed25519 only", []AlgCheck{ed(true, true), tst(false, false)}, true},
		{"ed25519 and an invalid test-alg signature", []AlgCheck{ed(true, true), tst(true, false)}, true},
		{"ed25519 and a test-alg key id with the ed25519 alg", []AlgCheck{ed(true, true), tst(true, false)}, true},
		{"test-alg only", []AlgCheck{ed(false, false), tst(true, true)}, false},
		{"test-alg and an invalid ed25519 signature", []AlgCheck{ed(true, false), tst(true, true)}, false},
		{"unsigned", []AlgCheck{ed(false, false), tst(false, false)}, false},
		{"empty digest", nil, false},
	} {
		got, err := pol.Verify(cases[tc.name])
		if (err == nil) != tc.ok || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %+v, %v\nwant %+v (accepted %v)", tc.name, got, err, tc.want, tc.ok)
		}
	}
	// Verification disabled: nothing to report.
	if got, err := (TrustPolicy{}).Verify(sample()); got != nil || err != nil {
		t.Fatalf("zero policy: %v, %v", got, err)
	}
	// A policy built by hand without a required set needs one valid
	// trusted signature (any algorithm).
	loose := TrustPolicy{Keys: trustBoth(t, a, b)}
	if _, err := loose.Verify(cases["test-alg only"]); err != nil {
		t.Fatalf("no required set, one valid signature: %v", err)
	}
	if _, err := loose.Verify(cases["untrusted ed25519 key"]); !errors.Is(err, ErrUnsigned) || err.Error() != ErrUnsigned.Error() {
		t.Fatalf("no required set, no valid signature: %v", err)
	}
	// Required by hand without a trusted key: rejected, naming it.
	byHand := TrustPolicy{Keys: NewKeys(edPub(a)), Required: []string{AlgEd25519, algTestHMAC}}
	if _, err := byHand.Verify(cases["signed by both"]); !errors.Is(err, ErrUnsigned) || !strings.Contains(err.Error(), "for "+algTestHMAC+" (") {
		t.Fatalf("required without a trusted key: %v", err)
	}
}

// Review finding trust-split-1: naming the algorithms to require adds to
// the default. While an ed25519 key is trusted, ed25519 stays required
// whatever is named, so an operator who requires only the new algorithm
// (as the edge's own hint, "require it once ... sig_alg_requirable:<alg>",
// suggests) keeps the hybrid AND: a config signed with the new algorithm
// alone, or with an invalid ed25519 signature beside it, is still
// rejected. Before the fix the named list replaced the default and both
// were accepted. To stop requiring ed25519, stop trusting it.
func TestTrustPolicyNamingKeepsDefault(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	idA := KeyID(edPub(a))
	cases := map[string]*Config{}
	for _, tc := range policyCases(t, a, b) {
		cases[tc.name] = tc.c
	}
	p, err := NewTrustPolicy(trustBoth(t, a, b), []string{algTestHMAC})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Required, []string{AlgEd25519, algTestHMAC}) || len(p.Optional()) != 0 {
		t.Fatalf("only the new algorithm named, ed25519 trusted: required %v, optional %v; want ed25519 kept required", p.Required, p.Optional())
	}
	for name, want := range map[string]string{
		"test-alg only": "no signature from a trusted key for ed25519 (a config must carry a valid signature for every required algorithm: ed25519, test-hmac-sha256)",
		"test-alg and an invalid ed25519 signature": "invalid signature by trusted key " + idA,
		"ed25519 only":   "no signature from a trusted key for test-hmac-sha256 (",
		"signed by both": "",
	} {
		_, err := p.Verify(cases[name])
		if want == "" {
			if err != nil {
				t.Errorf("%s: rejected: %v", name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Verify = %v, want an error containing %q", name, err, want)
		}
	}
	// Naming ed25519 too changes nothing; without an ed25519 key, the
	// named list is the required set.
	named, err := NewTrustPolicy(trustBoth(t, a, b), []string{algTestHMAC, AlgEd25519})
	if err != nil || !slices.Equal(named.Required, p.Required) {
		t.Fatalf("both named: %v, %v", named.Required, err)
	}
	testKeys := Keys{}
	if _, err := testKeys.Add(algTestHMAC, b); err != nil {
		t.Fatal(err)
	}
	if q, err := NewTrustPolicy(testKeys, []string{algTestHMAC}); err != nil || !slices.Equal(q.Required, []string{algTestHMAC}) {
		t.Fatalf("ed25519 not trusted: %v, %v", q.Required, err)
	}
}

// Requiring an algorithm is a decision the trust set must back: each
// required algorithm needs a trusted key (also after an algorithm's keys
// were removed from the trust set) and must be registered. The default
// required set is ed25519.
func TestNewTrustPolicy(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	both := trustBoth(t, a, b)
	testOnly := Keys{}
	if _, err := testOnly.Add(algTestHMAC, b); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		keys     Keys
		required []string
		want     string // error substring; "" = accepted
	}{
		{"no keys, nothing required", nil, nil, ""},
		{"no keys, ed25519 required", nil, []string{AlgEd25519}, "algorithm ed25519 is required, but no key is trusted"},
		{"default", NewKeys(edPub(a)), nil, ""},
		{"default, empty list", both, []string{}, ""},
		{"default without an ed25519 key", testOnly, nil, "algorithm ed25519 is required by default, but no ed25519 key is trusted (trusted: test-hmac-sha256); name the required algorithms"},
		{"test-alg required, its key removed", NewKeys(edPub(a)), []string{AlgEd25519, algTestHMAC}, "algorithm test-hmac-sha256 is required, but no test-hmac-sha256 key is trusted (trusted: ed25519)"},
		{"unregistered algorithm", both, []string{"ml-dsa-99"}, `required algorithm "ml-dsa-99": unsupported signature algorithm`},
		{"empty algorithm name", both, []string{""}, `required algorithm "": unsupported`},
		{"test-alg alone", testOnly, []string{algTestHMAC}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := NewTrustPolicy(tc.keys, tc.required)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("NewTrustPolicy = %+v, %v; want an error containing %q", p, err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(tc.keys) == 0 && (p.Keys != nil || p.Required != nil) {
				t.Fatalf("no keys: %+v, want the zero policy", p)
			}
		})
	}
	// The policy keeps its own copy of the trust set.
	keys := NewKeys(edPub(a))
	p, err := NewTrustPolicy(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	keys["0b0b0b0b0b0b0b0b"] = TrustedKey{Alg: algTestHMAC, Pub: b}
	if len(p.Keys) != 1 {
		t.Fatal("the policy shares the caller's map")
	}
}

// GOAL 2's reader side: Decode's digest mismatch is ErrDigestMismatch,
// with the former message.
func TestDecodeDigestMismatch(t *testing.T) {
	c := sample()
	if err := Sign(c, key(t, 1)); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := Encode(&buf, c); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(buf.Bytes(), []byte(c.Zones[0].Name), []byte("tampered.example"[:len(c.Zones[0].Name)]), 1)
	if bytes.Equal(tampered, buf.Bytes()) {
		t.Fatal("nothing replaced")
	}
	_, err := Decode(bytes.NewReader(tampered))
	if !errors.Is(err, ErrDigestMismatch) || !strings.HasPrefix(err.Error(), "edgeconfig: digest mismatch (have "+c.Digest+", computed ") {
		t.Fatalf("Decode of a tampered config: %v", err)
	}
	if _, err := Decode(bytes.NewReader(buf.Bytes()[:buf.Len()/2])); err == nil || errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("truncated: %v", err)
	}
	// The verifiers' own digest check says the same, as before.
	c.Zones[0].Name = "changed.example"
	keys := NewKeys(key(t, 1).Public().(ed25519.PublicKey))
	p, err := NewTrustPolicy(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, perr := p.Verify(c)
	for _, err := range []error{Verify(c, keys), perr} {
		if !errors.Is(err, ErrDigestMismatch) || err.Error() != fmt.Sprintf("edgeconfig: digest mismatch (have %q)", c.Digest) {
			t.Fatalf("Verify of a changed config: %v", err)
		}
	}
}

// The test algorithm stays out of platform binaries: no non-test file of
// the module calls RegisterTestAlgorithm (testalg.go only defines it).
func TestRegisterTestAlgorithmOnlyInTests(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(root, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(root)
		if parent == root {
			t.Fatal("go.mod not found")
		}
		root = parent
	}
	var callers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "testalg.go" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(b, []byte("RegisterTestAlgorithm")) {
			callers = append(callers, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(callers) > 0 {
		t.Fatalf("non-test files name RegisterTestAlgorithm (the test-only algorithm must never be registered in a platform binary): %v", callers)
	}
}

// RequiredKeys lets the strict Verify apply a policy: the same decision
// for every case, whatever is required.
func TestTrustPolicyRequiredKeys(t *testing.T) {
	a, b := key(t, 1), testHMACKey("key b")
	keys := trustBoth(t, a, b)
	for _, required := range [][]string{nil, {AlgEd25519, algTestHMAC}, {algTestHMAC}} {
		p, err := NewTrustPolicy(keys, required)
		if err != nil {
			t.Fatal(err)
		}
		rk := p.RequiredKeys()
		if got := rk.Algorithms(); !slices.Equal(got, p.Required) {
			t.Fatalf("required %v: RequiredKeys algorithms %v", p.Required, got)
		}
		for _, tc := range policyCases(t, a, b) {
			_, want := p.Verify(tc.c)
			if got := Verify(tc.c, rk); (got == nil) != (want == nil) {
				t.Errorf("required %v, %s: Verify with RequiredKeys %v, policy %v", p.Required, tc.name, got, want)
			}
		}
	}
}
