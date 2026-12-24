package edgeconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// ---- the form of an encoding ---------------------------------------------------

// encodingForm is the form that edges with trusted keys accept (Encode),
// written down apart from the code. Do not change it: it stands for edges in
// use, which refuse every config of another form.
var encodingForm = regexp.MustCompile(`^(\{"schema":1,"epoch":"(?:[^"\\]|\\.)*","rev":)([0-9]+)(,"digest":")([0-9a-f]{64})(","generated":)("[^"\\]*")(,".*?)(,"signatures":\[(?:\{"key_id":"(?:[^"\\]|\\.)*","alg":"(?:[^"\\]|\\.)*","sig":"(?:[^"\\]|\\.)*"\},?)+\])?\}\n?$`)

// checkForm fails if raw, which Encode wrote, is not in the form that edges
// in use accept.
func checkForm(t *testing.T, raw string) {
	t.Helper()
	const help = "Encode no longer writes the form that edges in use accept: they would refuse every config. See the comment on Encode."
	m := encodingForm.FindStringSubmatch(raw)
	if m == nil {
		t.Fatalf("%s\n%s", help, raw)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(raw)); err != nil || compact.String() != strings.TrimSuffix(raw, "\n") {
		t.Fatalf("%s It has white space (%v)\n%s", help, err, raw)
	}
	sum := sha256.Sum256([]byte(m[1] + "0" + m[3] + m[5] + `"0001-01-01T00:00:00Z"` + m[7] + "}"))
	if d := hex.EncodeToString(sum[:]); d != m[4] {
		t.Fatalf("%s Its digest is %s, not that of the written bytes, %s\n%s", help, m[4], d, raw)
	}
}

// TestEncodingForm pins the form of the encoding, for configs of this build
// and for those of a later build that an edge or a control plane passes on.
func TestEncodingForm(t *testing.T) {
	known := contractPaths(t)
	policy, ed, _ := receivedKeys(t)
	encode := func(c *Config) string {
		var b bytes.Buffer
		if err := Encode(&b, c); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	for n := range uint64(100) {
		r := rand.New(rand.NewPCG(n, 2))
		c := randomConfig(r)
		members := make([]newMember, r.IntN(3))
		for i := range members {
			members[i] = awkwardMembers[r.IntN(len(awkwardMembers))]
		}
		text, _, _ := newerText(t, r, known, c, members)
		later, err := Decode(strings.NewReader(text))
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []*Config{c, later} {
			raw := encode(c)
			checkForm(t, raw)
			if digest, err := policy.VerifyReceived(strings.NewReader(raw)); digest != c.Digest || !errors.Is(err, ErrUnsigned) {
				t.Fatalf("not signed by a trusted key: digest %q, %v\n%s", digest, err, raw)
			}
			if err := SignWith(c, ed); err != nil {
				t.Fatal(err)
			}
			raw = encode(c)
			checkForm(t, raw)
			if digest, err := policy.VerifyReceived(strings.NewReader(raw)); digest != c.Digest || err != nil {
				t.Fatalf("signed: digest %q, %v\n%s", digest, err, raw)
			}
		}
	}
}

// ---- what VerifyReceived promises ----------------------------------------------

// receivedKeys returns signers with the fixture keys and the policy that
// trusts both and requires ed25519.
func receivedKeys(t testing.TB) (p TrustPolicy, ed, ml Signer) {
	t.Helper()
	ed, err := NewEd25519Signer(fixturePriv())
	if err != nil {
		t.Fatal(err)
	}
	if p, err = NewTrustPolicy(trustEdML(t, fixturePriv(), mlKey(t, 0)), nil); err != nil {
		t.Fatal(err)
	}
	return p, ed, mlSigner(t, mlKey(t, 0))
}

// signText adds signatures to raw, an encoding without any, as text.
func signText(t testing.TB, raw string, signers ...Signer) string {
	t.Helper()
	var c Config
	if err := json.Unmarshal([]byte(raw), &struct {
		Epoch  *string `json:"epoch"`
		Rev    *uint64 `json:"rev"`
		Digest *string `json:"digest"`
	}{&c.Epoch, &c.Rev, &c.Digest}); err != nil {
		t.Fatal(err)
	}
	for _, s := range signers {
		sig, err := s.Sign(SigningMessage(&c))
		if err != nil {
			t.Fatal(err)
		}
		c.Signatures = append(c.Signatures, Signature{KeyID: s.KeyID(), Alg: s.Alg(), Sig: base64.StdEncoding.EncodeToString(sig)})
	}
	return strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "}") + `,"signatures":` + jsonText(t, c.Signatures) + "}\n"
}

// signedConfigs is what trusted keys have signed: all that an edge may run.
type signedConfigs struct {
	policy TrustPolicy
	// text is the encoding without signatures and with the zero time, by
	// SigningMessage.
	text map[string]string
	// unreadable has the digests of content of which Decode refuses a member
	// for its type.
	unreadable map[string]bool
}

// check calls VerifyReceived for raw, whatever raw is, and compares the
// result with Decode and Verify.
func (s *signedConfigs) check(t testing.TB, raw string) (digest string, err error) {
	t.Helper()
	digest, err = s.policy.VerifyReceived(strings.NewReader(raw))
	c, decodeErr := Decode(strings.NewReader(raw))
	var verifyErr error
	if decodeErr == nil {
		_, verifyErr = s.policy.Verify(c)
	}
	switch {
	case err == nil && s.unreadable[digest]:
		var wrongType *json.UnmarshalTypeError
		if !errors.As(decodeErr, &wrongType) {
			t.Errorf("accepted; Decode: %v, want an error about a type\n%.2000q", decodeErr, raw)
		}
	case err == nil:
		if decodeErr != nil || verifyErr != nil {
			t.Errorf("accepted; Decode: %v; Verify: %v\n%.2000q", decodeErr, verifyErr, raw)
			break
		}
		bare := *c
		bare.Generated, bare.Signatures = time.Time{}, nil
		if want, ok := s.text[string(SigningMessage(c))]; !ok || c.Digest != digest || encoded(t, &bare) != want {
			t.Errorf("accepted with digest %q, and decoded into something that no trusted key signed:\n%.2000q\nfrom\n%.2000q", digest, encoded(t, &bare), raw)
		}
	case digest != "" && decodeErr == nil: // whole, but not trusted
		if len(c.Signatures) <= MaxSignatures+1 && errText(verifyErr) != err.Error() {
			t.Errorf("%v; Verify: %v\n%.2000q", err, verifyErr, raw)
		}
	}
	return digest, err
}

// hostileCase is an answer that somebody made from what trusted keys signed.
type hostileCase struct {
	name, raw string
	whole     bool   // the content has the digest of the head
	err       string // "" if it is accepted
}

// Errors of a config that is not whole.
const (
	notInForm   = "edgeconfig: decode: not in the form a control plane writes: "
	notItsHead  = "edgeconfig: digest mismatch (have "
	notItsEnd   = "edgeconfig: decode: cut short, or followed by something else"
	longEpoch   = "edgeconfig: epoch of 129 bytes exceeds the limit of 128"
	otherSchema = "edgeconfig: unsupported schema "
)

// hostileCases returns genuine configs, every kind of change to them that
// somebody between a control plane and an edge could try, and what was signed.
func hostileCases(t testing.TB) ([]hostileCase, *signedConfigs) {
	t.Helper()
	policy, ed, ml := receivedKeys(t)
	signed := &signedConfigs{policy, map[string]string{}, map[string]bool{}}
	// genuine signs raw and records it.
	genuine := func(raw string) string {
		c := new(Config)
		if err := json.Unmarshal([]byte(raw), c); err != nil {
			signed.unreadable[c.Digest] = true
		}
		m := encodingForm.FindStringSubmatch(raw + "\n")
		if m == nil {
			t.Fatalf("not in the form of an encoding:\n%s", raw)
		}
		signed.text[string(SigningMessage(c))] = m[1] + m[2] + m[3] + m[4] + m[5] + `"0001-01-01T00:00:00Z"` + m[7] + "}"
		return signText(t, raw, ed)
	}
	sampleText := func(epoch string, rev uint64, records ...string) string {
		c := sample()
		c.Epoch, c.Rev, c.Zones[0].Records = epoch, rev, records
		c.Digest = ComputeDigest(c)
		return encoded(t, c)
	}
	const quoted = `a.test. 300 IN TXT "\",\"signatures\":[{" ,"signatures":[]}`
	unsigned := sampleText("epochA", 7, quoted)
	a := genuine(unsigned)
	a8 := genuine(sampleText("epochA", 8, quoted))
	b := genuine(sampleText("e<&>\u2028", 7, "b.test. 300 IN A 192.0.2.1"))
	later := func(platform string) string {
		return signedText(`{"schema":1,"epoch":"epochA","rev":0,"digest":"","generated":"0001-01-01T00:00:00Z",` + platform + `,"zones":[],"pools":null,"certs":null}`)
	}
	n := genuine(later(`"platform":{"edge_addrs":null,"x":1,"signatures":[{"key_id":"q"}],"proxied_ttl":300,"cdn_loop_token":"t"}`))
	unreadable := genuine(later(`"platform":{"edge_addrs":null,"proxied_ttl":"5m","cdn_loop_token":"t"}`))
	if len(signed.unreadable) != 1 {
		t.Fatalf("%d configs that Decode cannot read, want 1", len(signed.unreadable))
	}

	// a in parts: head, content, `,"signatures":` + array + "}\n".
	platform := strings.Index(a, `"platform"`)
	signatures := strings.LastIndex(a, `,"signatures":[`)
	head, content, tail := a[:platform], a[platform:signatures], a[signatures:]
	array := strings.TrimSuffix(strings.TrimPrefix(tail, `,"signatures":`), "}\n")
	edit := func(s, old, new string) string {
		t.Helper()
		if !strings.Contains(s, old) {
			t.Fatalf("no %s in %s", old, s)
		}
		return strings.Replace(s, old, new, 1)
	}
	generated := head[strings.Index(head, `"generated":`):]
	digest := func(s string) string { return encodingForm.FindStringSubmatch(s)[4] }
	withSignatures := func(array string) string { return head + content + `,"signatures":` + array + "}\n" }
	withElement := func(e string) string { return withSignatures(`[` + e + `,` + array[1:]) }
	const evil = `"zones":[{"id":"evil","name":"evil.test","settings":{},"records":null}]`
	other, err := NewEd25519Signer(edKey(9))
	if err != nil {
		t.Fatal(err)
	}

	return []hostileCase{
		{"genuine", a, true, ""},
		{"genuine, next revision", a8, true, ""},
		{"genuine, another epoch", b, true, ""},
		{"genuine, of a later build", n, true, ""},
		{"genuine, with a type this build cannot read", unreadable, true, ""},

		// What no signature covers.
		{"no newline at the end", strings.TrimSuffix(a, "\n"), true, ""},
		{"generated changed", edit(a, generated, `"generated":"2001-02-03T04:05:06.123456789+01:00",`), true, ""},
		{"white space in the signatures", withSignatures("[ " + array[1:len(array)-1] + " ]"), true, ""},
		{"empty signature added", withElement(`{}`), true, ""},
		{"null signatures added", withElement(`null,null`), true, ""},
		{"8 signatures", withElement(`{},{},{},null,{},{},{}`), true, ""},
		{"members added to a signature", withElement(`{"key_id":"x","KEY_ID":"y","new":{"signature":[]}}`), true, ""},
		{"signature with invalid UTF-8", withElement("{\"key_id\":\"\xff\xfe\"}"), true, ""},
		{"signature nested deeply", withElement(`{"a":` + strings.Repeat("[", 9000) + strings.Repeat("]", 9000) + `}`), true, ""},
		{"signature of 900 KiB", withElement(`{"key_id":"` + strings.Repeat("a", 900<<10) + `"}`), true, ""},

		// Whole, but no trusted key signed it.
		{"signatures removed", unsigned + "\n", true, ErrUnsigned.Error()},
		{"no signature in the list", withSignatures("[]"), true, ErrUnsigned.Error()},
		{"signed by another key", signText(t, unsigned, other), true, ErrUnsigned.Error()},
		{"ML-DSA-65 signature only", signText(t, unsigned, ml), true, ErrUnsigned.Error()},
		{"rev changed", edit(a, `"rev":7`, `"rev":9`), true, "edgeconfig: invalid signature by trusted key "},
		{"rev changed to one that was signed", edit(a, `"rev":7`, `"rev":8`), true, "edgeconfig: invalid signature by trusted key "},
		{"signatures of another rev", head + content + a8[strings.LastIndex(a8, `,"signatures":[`):], true, "edgeconfig: invalid signature by trusted key "},
		{"9 signatures", withElement(`{},{},{},{},{},{},{},{}`), true, "edgeconfig: 9 signatures exceeds limit 8"},
		{"31 signatures, all but one null", withSignatures(array[:len(array)-1] + strings.Repeat(",null", 30) + "]"), true, "edgeconfig: 9 signatures exceeds limit 8"},

		// Members added.
		{"zones again, before the signatures", head + content + `,` + evil + tail, false, notItsHead},
		{"zones again, in another case", head + content + `,` + edit(evil, "zones", "Zones") + tail, false, notItsHead},
		{"zones again, first", head + evil + `,` + content + tail, false, notItsHead},
		{"zones again, after the signatures", withSignatures(array + `,` + evil), false, notItsHead},
		{"rev again, before the signatures", head + content + `,"rev":9` + tail, false, notItsHead},
		{"rev again, in another case", head + `"Rev":9,` + content + tail, false, notItsHead},
		{"digest again", head + content + `,"digest":"00"` + tail, false, notItsHead},
		{"generated again", head + `"generated":"0001-01-01T00:00:00Z",` + content + tail, false, notItsHead},
		{"empty signatures before the signatures", head + content + `,"signatures":[]` + tail, false, notItsHead},
		{"empty signatures after the signatures", withSignatures(array + `,"signatures":[]`), false, notItsHead},
		{"signatures twice", head + content + strings.TrimSuffix(tail, "}\n") + tail, false, notItsHead},
		{"signatures in another case", head + content + edit(tail, "signatures", "Signatures"), false, notItsHead},
		{"signatures with an escaped name", head + content + edit(tail, "signatures", `\u0073ignatures`), false, notItsHead},
		{"signatures null", withSignatures("null"), false, notItsHead},
		{"signatures an object", withSignatures(array[1 : len(array)-1]), false, notItsHead},
		{"signatures in a signature", withElement(`{"signatures":` + array + `}`), true, ""},
		{"signatures in the last signature", withSignatures(array[:len(array)-1] + `,{"x":0,"signatures":[]}]`), false, notItsHead},
		{"signatures in the only signature", withSignatures(`[{"x":0,"signatures":` + array + `}]`), false, notItsHead},
		{"signature that is a list", withElement(`[]`), false, notItsHead},
		{"tenth signature a number", withElement(`{},{},{},{},{},{},{},{},{},1`), false, notItsHead},
		{"key id that is a number", withElement(`{"key_id":5}`), false, notItsHead},
		{"signature nested too deeply", withElement(`{"a":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `}`), false, notItsHead},
		{"2 MiB of signatures", withElement(`{"key_id":"` + strings.Repeat("a", 2<<20) + `"}`), false, notItsHead},

		// Members of the head.
		{"generated holds a member", edit(a, generated, `"generated":"0001-01-01T00:00:00Z",`+evil+`,`), false, notItsHead},
		{"generated holds an escaped quote", edit(a, generated, `"generated":"\",`+evil+`,\"",`), false, notInForm},
		{"generated not a time", edit(a, generated, `"generated":"x",`), false, notInForm},
		{"generated of a later build not a time", edit(n, `"generated":"`, `"generated":"x`), false, notInForm},
		{"generated escaped", edit(a, generated, `"generated":"\u0030001-01-01T00:00:00Z",`), false, notInForm},
		{"generated null", edit(a, generated, `"generated":null,`), false, notInForm},
		{"generated a number", edit(a, generated, `"generated":1,`), false, notInForm},
		{"generated missing", edit(a, generated, ``), false, notInForm},
		{"epoch escaped", edit(a, `"epochA"`, `"\u0065pochA"`), false, notInForm},
		{"epoch of a later build escaped", edit(n, `"epochA"`, `"\u0065pochA"`), false, notInForm},
		{"epoch not escaped", edit(b, `\u003c`, `<`), false, notInForm},
		{"epoch with upper-case hex", edit(b, `\u003c`, `\u003C`), false, notInForm},
		{"epoch with invalid UTF-8", edit(a, `"epochA"`, "\"epochA\xff\""), false, notInForm},
		{"epoch with a NUL", edit(a, `"epochA"`, "\"epochA\x00\""), false, notInForm},
		{"epoch with an escaped NUL", edit(a, `"epochA"`, `"epochA\u0000"`), false, notItsHead},
		{"epoch with a rev", edit(a, `"epochA"`, `"epochA\n7"`), false, notItsHead},
		{"epoch of another config", edit(a, `"epochA"`, `"epochB"`), false, notItsHead},
		{"epoch too long", edit(a, `"epochA"`, `"`+strings.Repeat("a", 129)+`"`), false, longEpoch},
		{"epoch longer than a head", edit(a, `"epochA"`, `"`+strings.Repeat("a", 5000)+`"`), false, notInForm + "schema, epoch,"},
		{"rev 7e0", edit(a, `"rev":7`, `"rev":7e0`), false, notInForm},
		{"rev 07", edit(a, `"rev":7`, `"rev":07`), false, notInForm},
		{"rev 7.0", edit(a, `"rev":7`, `"rev":7.0`), false, notInForm},
		{"rev -0", edit(a, `"rev":7`, `"rev":-0`), false, notInForm},
		{"rev a string", edit(a, `"rev":7`, `"rev":"7"`), false, notInForm},
		{"rev 2^64+7", edit(a, `"rev":7`, `"rev":18446744073709551623`), false, notInForm},
		{"schema 1e0", edit(a, `"schema":1`, `"schema":1e0`), false, notInForm},
		{"schema 01", edit(a, `"schema":1`, `"schema":01`), false, notInForm},
		{"schema 1.0", edit(a, `"schema":1`, `"schema":1.0`), false, notInForm},
		{"schema -1", edit(a, `"schema":1`, `"schema":-1`), false, notInForm},
		{"schema 0", edit(a, `"schema":1`, `"schema":0`), false, otherSchema + "0 "},
		{"schema 2", edit(a, `"schema":1`, `"schema":2`), false, otherSchema + "2 "},
		{"schema 2 and nothing else that is known", `{"schema":2,"new":1}`, false, otherSchema + "2 "},
		{"schema 2^64+1", edit(a, `"schema":1`, `"schema":18446744073709551617`), false, otherSchema},
		{"digest in upper case", edit(a, digest(a), strings.ToUpper(digest(a))), false, notInForm},
		{"digest empty", edit(a, digest(a), ""), false, notInForm},
		{"digest of another config", edit(a, digest(a), digest(b)), false, notItsHead},
		{"head of another config", head + b[strings.Index(b, `"platform"`):], false, notItsHead},
		{"head in another order", edit(edit(a, `"rev":7,`, ``), `"generated"`, `"rev":7,"generated"`), false, notInForm},
		{"member in the head", edit(a, `"rev"`, `"x":1,"rev"`), false, notInForm},
		{"member before the head", edit(a, `{"schema"`, `{"x":1,"schema"`), false, notInForm},
		{"head only", head, false, notItsEnd},

		// Around the object.
		{"nothing", "", false, notInForm},
		{"BOM first", "\ufeff" + a, false, notInForm},
		{"space first", " " + a, false, notInForm},
		{"space in the head", edit(a, `"schema":`, `"schema": `), false, notInForm},
		{"space in the content", edit(a, `"zones":`, `"zones": `), false, notItsHead},
		{"space before the signatures", withSignatures(" " + array), false, notItsHead},
		{"space before the last brace", withSignatures(array + " "), true, ""},
		{"newline before the last brace", withSignatures(array + "\n"), true, ""},
		{"two newlines at the end", a + "\n", false, notItsEnd},
		{"CRLF at the end", strings.TrimSuffix(a, "\n") + "\r\n", false, notItsEnd},
		{"NUL at the end", a + "\x00", false, notItsEnd},
		{"brace at the end", a + "}", false, notItsHead},
		{"config again", a + a, false, notItsHead},
		{"another config after it", a + b, false, notItsHead},
	}, signed
}

func TestVerifyReceivedHostile(t *testing.T) {
	cases, signed := hostileCases(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			digest, err := signed.check(t, tc.raw)
			if (digest != "") != tc.whole {
				t.Errorf("digest %q, want one: %v", digest, tc.whole)
			}
			if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.err)) {
				t.Errorf("error %v, want %q", err, tc.err)
			}
		})
	}

	// Cut short anywhere: never accepted, and never whole.
	raw := strings.TrimSuffix(cases[0].raw, "\n")
	for i := range raw {
		if digest, err := signed.policy.VerifyReceived(strings.NewReader(raw[:i])); digest != "" || err == nil {
			t.Fatalf("cut after %d of %d bytes: digest %q, %v", i, len(raw), digest, err)
		}
	}
}

// FuzzVerifyReceived checks for any input that VerifyReceived accepts only
// what Decode turns into a config that a trusted key signed. Without
// -fuzzminimizetime 20x a run of a minute tries next to nothing: it spends the
// time on making the first inputs shorter.
func FuzzVerifyReceived(f *testing.F) {
	cases, signed := hostileCases(f)
	for _, tc := range cases {
		if len(tc.raw) < 8<<10 {
			f.Add([]byte(tc.raw))
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) { signed.check(t, string(raw)) })
}

// TestVerifyReceivedLikeVerify: for what control planes write, the decision
// and the words are those of Decode and Verify, under every policy.
func TestVerifyReceivedLikeVerify(t *testing.T) {
	policy, ed, ml := receivedKeys(t)
	other, err := NewEd25519Signer(edKey(9))
	if err != nil {
		t.Fatal(err)
	}
	keys := func(alg string) Keys {
		out := Keys{}
		for id, k := range policy.Keys {
			if k.Alg == alg {
				out[id] = k
			}
		}
		return out
	}
	policies := map[string]TrustPolicy{
		"none required":                 {Keys: policy.Keys},
		"ed25519 required":              policy,
		"ed25519 only":                  {Keys: keys(AlgEd25519), Required: []string{AlgEd25519}},
		"ML-DSA-65 only":                {Keys: keys(AlgMLDSA65), Required: []string{AlgMLDSA65}},
		"both required":                 {Keys: policy.Keys, Required: []string{AlgEd25519, AlgMLDSA65}},
		"required, but no key of it":    {Keys: keys(AlgEd25519), Required: []string{AlgEd25519, AlgMLDSA65}},
		"another key":                   {Keys: NewKeys(edPub(edKey(8))), Required: []string{AlgEd25519}},
		"another key, nothing required": {Keys: NewKeys(edPub(edKey(8)))},
	}

	big := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xa5}, 50_000))
	signature := func(id, alg, sig string) Signature { return Signature{KeyID: id, Alg: alg, Sig: sig} }
	unknown := func(n int) (out []Signature) {
		for i := range n {
			out = append(out, signature(fmt.Sprint("unknown", i), "slh-dsa-sha2-256f", big))
		}
		return out
	}
	base := sample()
	for _, s := range []Signer{ed, ml, other} {
		if err := SignWith(base, s); err != nil {
			t.Fatal(err)
		}
	}
	sigEd, sigML, sigOther := base.Signatures[0], base.Signatures[1], base.Signatures[2]
	cut := signature(sigEd.KeyID, AlgEd25519, sigEd.Sig[:40])
	configs := map[string][]Signature{
		"unsigned":                          nil,
		"ed25519":                           {sigEd},
		"ML-DSA-65":                         {sigML},
		"both":                              {sigEd, sigML},
		"both, other order":                 {sigML, sigEd},
		"another key":                       {sigOther},
		"another key first":                 {sigOther, sigEd, sigML},
		"unknown key and algorithm":         {signature("x", "y", "z"), sigEd, sigML},
		"ed25519 under the ML-DSA-65 id":    {sigEd, signature(sigML.KeyID, AlgEd25519, sigEd.Sig)},
		"ML-DSA-65 under the ed25519 id":    {signature(sigEd.KeyID, AlgMLDSA65, sigML.Sig), sigML},
		"unknown algorithm by trusted keys": {signature(sigEd.KeyID, "y", sigEd.Sig), signature(sigML.KeyID, "y", sigML.Sig)},
		"signature of another key":          {signature(sigEd.KeyID, AlgEd25519, sigOther.Sig), sigML},
		"signature cut short":               {cut, sigML},
		"not base64":                        {sigEd, signature(sigML.KeyID, AlgMLDSA65, "!"+sigML.Sig[1:])},
		"empty signature":                   {signature(sigEd.KeyID, AlgEd25519, ""), signature(sigML.KeyID, AlgMLDSA65, "")},
		"valid and invalid of one key":      {sigEd, cut, sigML},
		"twice":                             {sigEd, sigEd, sigML, sigML},
		"8 signatures":                      slices.Concat(slices.Repeat([]Signature{sigOther}, 6), []Signature{sigEd, sigML}),
		"9 signatures":                      slices.Concat(slices.Repeat([]Signature{sigOther}, 7), []Signature{sigEd, sigML}),
		"9 signatures, the last not kept":   slices.Concat([]Signature{sigEd, sigML}, slices.Repeat([]Signature{sigOther}, 7)),
		"8 signatures of 50 KB":             slices.Concat(unknown(6), []Signature{sigEd, sigML}),
		"9 signatures of 50 KB":             slices.Concat([]Signature{sigEd}, unknown(8)),
		"50 KB by trusted keys":             {signature(sigEd.KeyID, AlgEd25519, big), signature(sigML.KeyID, AlgMLDSA65, big)},
	}
	accepted := 0
	for name, sigs := range configs {
		for _, rev := range []uint64{base.Rev, base.Rev + 1} { // the second one is not signed
			c := *base
			c.Rev, c.Signatures = rev, sigs
			raw, err := encodeBytes(&c)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			for policyName, p := range policies {
				_, want := p.Verify(decoded)
				digest, err := p.VerifyReceived(bytes.NewReader(raw))
				if errText(err) != errText(want) || errors.Is(err, ErrUnsigned) != errors.Is(want, ErrUnsigned) || digest != c.Digest {
					t.Errorf("%s, rev %d, policy %s: digest %q, %v; Verify: %v", name, rev, policyName, digest, err, want)
				}
				if err == nil {
					accepted++
				}
			}
		}
	}
	if accepted < 30 {
		t.Errorf("only %d configs were accepted", accepted)
	}

	// A policy without keys accepts nothing here, unlike Verify.
	raw, err := encodeBytes(base)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := (TrustPolicy{}).VerifyReceived(bytes.NewReader(raw)); digest != base.Digest || !errors.Is(err, ErrUnsigned) {
		t.Errorf("without keys: digest %q, %v", digest, err)
	}
}

// TestVerifyReceivedOfOtherBuilds: configs as earlier builds wrote them and
// as later builds will.
func TestVerifyReceivedOfOtherBuilds(t *testing.T) {
	policy, ed, _ := receivedKeys(t)
	accept := func(name, raw string) {
		t.Helper()
		c, err := Decode(strings.NewReader(raw))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if digest, err := policy.VerifyReceived(strings.NewReader(raw)); err != nil || digest != c.Digest {
			t.Errorf("%s: digest %q, %v\n%.2000s", name, digest, err, raw)
		}
	}
	for file, lines := range map[string]int{
		"encodings-secret-tunnels.jsonl": 13, "encodings-hsts-tunnel-keys.jsonl": 6,
		"signed-ed25519-v1.json": 1, "signed-ed25519-test-alg.json": 1, "signed-ed25519-mldsa65.json": 1,
		"challengekeys-accept-80e418e.json": 1, "challengekeys-sign-80e418e.json": 1,
	} {
		b, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for raw := range strings.Lines(string(b)) {
			n++
			checkForm(t, raw)
			if strings.HasPrefix(file, "challengekeys-") { // not signed
				raw = signText(t, raw, ed)
			}
			accept(file, raw)
		}
		if n != lines {
			t.Errorf("%s has %d configs, want %d", file, n, lines)
		}
	}

	c := sample()
	raw := string(newerEncoding(t, c, func(s string) string {
		s = strings.Replace(s, `,"zones":[{`, `,"signatures ":[{"signatures":[]}],"zones":[{"x":1.0,`, 1)
		return strings.TrimSuffix(s, "}") + `,"last":{"signatures":[]}}`
	}))
	accept("a later build", signText(t, raw, ed))
	known := contractPaths(t)
	for n := range uint64(150) {
		r := rand.New(rand.NewPCG(n, 3))
		c := randomConfig(r)
		c.Signatures = nil
		members := make([]newMember, 1+r.IntN(4))
		for i := range members {
			members[i] = awkwardMembers[r.IntN(len(awkwardMembers))]
		}
		raw, _, _ := newerText(t, r, known, c, members)
		accept("a later build", signText(t, raw, ed))
	}
}

// ---- what it costs ---------------------------------------------------------------

// cycle is a text without an end: s again and again.
type cycle struct {
	s   string
	off int
}

func (c *cycle) Read(p []byte) (int, error) {
	n := copy(p, c.s[c.off:])
	c.off = (c.off + n) % len(c.s)
	return n, nil
}

// times returns a reader of s n times over, which does not hold it.
func times(s string, n int) io.Reader {
	return io.LimitReader(&cycle{s: strings.Repeat(s, 64<<10/len(s)+1)}, int64(n)*int64(len(s)))
}

func concat(parts ...any) io.Reader {
	var rs []io.Reader
	for _, p := range parts {
		if s, ok := p.(string); ok {
			p = strings.NewReader(s)
		}
		rs = append(rs, p.(io.Reader))
	}
	return io.MultiReader(rs...)
}

// splitEncoding returns the parts of raw, an encoding without signatures: the
// head and the rest without its last brace.
func splitEncoding(t *testing.T, raw string) (head, content string) {
	t.Helper()
	i := strings.Index(raw, `"platform"`)
	if i < 0 || !strings.HasSuffix(raw, "}") {
		t.Fatalf("not an encoding without signatures: %s", raw)
	}
	return raw[:i], raw[i : len(raw)-1]
}

// TestVerifyReceivedMemory: the memory does not grow with the input, or with
// what the input would take when decoded.
func TestVerifyReceivedMemory(t *testing.T) {
	policy, ed, ml := receivedKeys(t)
	policy.Required = []string{AlgEd25519, AlgMLDSA65}
	head, content := splitEncoding(t, encoded(t, sample()))
	const (
		limit  = 8 << 20
		window = 2 * maxSignaturesSize // what is held of the end, at most
	)
	sig := func(s Signer) string { return `{"key_id":"` + s.KeyID() + `","alg":"` + s.Alg() + `","sig":"` }

	// The largest config a control plane can publish: content, a long member
	// and the signatures.
	bare := sample()
	bare.Rev, bare.Digest, bare.Generated = 0, "", time.Time{}
	bareHead, _ := splitEncoding(t, encoded(t, bare))
	around := func(digest string) (start, end string) {
		start = strings.Replace(head, sample().Digest, digest, 1)
		return start, `"` + signText(t, start+content+"}", ed, ml)[len(start+content):]
	}
	start, end := around(sample().Digest)
	content2 := content + `,"new":"`
	long := func() io.Reader { return times("a", MaxEncodedSize-len(start+content2+end)) }
	h := sha256.New()
	if _, err := io.Copy(h, concat(bareHead, content2, long(), `"}`)); err != nil {
		t.Fatal(err)
	}
	start, end = around(hex.EncodeToString(h.Sum(nil)))

	for _, tc := range []struct {
		name string
		r    io.Reader
		err  string
	}{
		{"zones without members", concat(head, `"platform":{},"zones":[{}`, times(`,{}`, 4<<20), `]}`), notItsHead},
		{"512 MiB of spaces", concat(head, times(" ", MaxEncodedSize)), "edgeconfig: decode: larger than 512 MiB"},
		{"512 MiB of spaces first", times(" ", MaxEncodedSize), notInForm},
		{"signatures without members", concat(head, content, `,"signatures":[{}`, times(`,{}`, (window-len(content)-100)/3), `]}`), "edgeconfig: 9 signatures exceeds limit 8"},
		{"null signatures", concat(head, content, `,"signatures":[null`, times(`,null`, (window-len(content)-100)/5), `]}`), "edgeconfig: 9 signatures exceeds limit 8"},
		{"a long key id", concat(head, content, `,"signatures":[{"key_id":"`, times(`a`, window-len(content)-100), `"}]}`), ErrUnsigned.Error()},
		{"a long key id, escaped", concat(head, content, `,"signatures":[{"key_id":"`, times(`\u20ac`, (window-len(content)-100)/6), `"}]}`), ErrUnsigned.Error()},
		{"long signatures by a trusted key", concat(head, content, `,"signatures":[`, sig(ml), times(`AAAA`, 60<<10), `"},`, sig(ml), times(`AAAA`, 60<<10), `"},`,
			sig(ed), times(`AAAA`, 60<<10), `"},`, sig(ml), times(`AAAA`, 60<<10), `"}]}`), "edgeconfig: invalid signature by trusted key " + ml.KeyID()},
		{"the largest config", concat(start, content2, long(), end), ""},
		{"one byte more", concat(start, content2, "a", long(), end), "edgeconfig: decode: larger than 512 MiB"},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		began := time.Now()
		digest, err := policy.VerifyReceived(tc.r)
		took := time.Since(began)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%-34s %5.1f MiB in %v", tc.name, float64(allocated)/(1<<20), took.Round(time.Millisecond))
		if tc.err == "" && err != nil || tc.err != "" && (err == nil || !strings.HasPrefix(err.Error(), tc.err)) {
			t.Errorf("%s: digest %q, %v, want %q", tc.name, digest, err, tc.err)
		}
		if allocated > limit {
			t.Errorf("%s: allocated %d MiB, more than %d", tc.name, allocated>>20, limit>>20)
		}
	}
}

// TestVerifyReceivedNestedSignatures: an end full of places where the
// signatures could start is looked at once, not once for each of them, which
// would take a minute.
func TestVerifyReceivedNestedSignatures(t *testing.T) {
	policy, _, _ := receivedKeys(t)
	head, content := splitEncoding(t, encoded(t, sample()))
	const open = `,"signatures":[{"":0`
	const room = 2*maxSignaturesSize - 4096
	for name, r := range map[string]func() io.Reader{
		"not closed": func() io.Reader { return concat(head, content, times(open, room/len(open)), "}") },
		"closed":     func() io.Reader { return concat(head, content, times(open, 9000), times("}]", 9000), "}") },
		"closed, spaces": func() io.Reader {
			return concat(head, content, times(open, 5000), times(" ", 1<<20), times("}]", 5000), "}")
		},
		"after an array": func() io.Reader { return concat(head, content, times(`,"signatures":[]`, room/16), "}") },
		"in one array": func() io.Reader {
			return concat(head, content, open, `},{"a":0`, times(`,"signatures":[]`, room/16), "}]}")
		},
		"before 1 MiB": func() io.Reader {
			return concat(head, content, times(`,"signatures":[`, 60000), times("0", 1<<20), "}")
		},
		"of open objects": func() io.Reader { return concat(head, content, times(`,"signatures":[{`, room/16), "}") },
	} {
		start := time.Now()
		if digest, err := policy.VerifyReceived(r()); digest != "" || !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("%s: digest %q, %v", name, digest, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
	}
}

// ---- how it reads ----------------------------------------------------------------

// paddedConfig returns a config, signed by ed, of which size bytes follow the
// head and the signatures take tail bytes (0: only that of ed).
func paddedConfig(t *testing.T, ed Signer, size, tail int) string {
	t.Helper()
	const bySigner = len(`,"signatures":[{"key_id":"0123456789abcdef","alg":"ed25519","sig":""}]}`+"\n") + 88
	const byOther = len(`{"key_id":"","alg":"","sig":""},`)
	c := sample()
	pad := func(c *Config, n int) { c.Zones[0].Records[0] = strings.Repeat("r", n) }
	pad(c, 0)
	_, content := splitEncoding(t, encoded(t, c))
	if tail == 0 {
		tail = bySigner
	} else {
		c.Signatures = []Signature{{KeyID: strings.Repeat("k", tail-bySigner-byOther)}}
	}
	pad(c, size-tail-len(content))
	if err := SignWith(c, ed); err != nil {
		t.Fatal(err)
	}
	raw := encoded(t, c) + "\n"
	if got := len(raw) - strings.Index(raw, `"platform"`); got != size {
		t.Fatalf("%d bytes after the head, want %d", got, size)
	}
	if got := len(raw) - strings.LastIndex(raw, `,"signatures":[`); got != tail {
		t.Fatalf("%d bytes of signatures, want %d", got, tail)
	}
	return raw
}

// TestVerifyReceivedWindow: configs whose sizes are around those of the parts
// that are hashed, with small signatures and with signatures that fill the
// room for them.
func TestVerifyReceivedWindow(t *testing.T) {
	policy, ed, _ := receivedKeys(t)
	const room = maxSignaturesSize
	for _, size := range []int{room - 1, room, room + 1, 2*room - 1, 2 * room, 2*room + 1, 3*room - 1, 3 * room} {
		raw := paddedConfig(t, ed, size, 0)
		if digest, err := policy.VerifyReceived(strings.NewReader(raw)); digest == "" || err != nil {
			t.Errorf("%d bytes: digest %q, %v", size, digest, err)
		}
		i := size / 2 // in the padding
		changed := raw[:i] + "s" + raw[i+1:]
		if digest, err := policy.VerifyReceived(strings.NewReader(changed)); digest != "" || !errors.Is(err, ErrDigestMismatch) {
			t.Errorf("%d bytes, one changed: digest %q, %v", size, digest, err)
		}
		if size < 2*room-1 {
			continue
		}
		if digest, err := policy.VerifyReceived(strings.NewReader(paddedConfig(t, ed, size, room))); digest == "" || err != nil {
			t.Errorf("%d bytes, %d of signatures: digest %q, %v", size, room, digest, err)
		}
	}
	// More does not fit if only the room is held back.
	if digest, err := policy.VerifyReceived(strings.NewReader(paddedConfig(t, ed, 2*room, room+1))); digest != "" || !errors.Is(err, ErrDigestMismatch) {
		t.Errorf("%d bytes of signatures: digest %q, %v", room+1, digest, err)
	}
}

// TestVerifyReceivedReads: how the input is cut into reads makes no
// difference, and an error of the reader is returned as it is.
func TestVerifyReceivedReads(t *testing.T) {
	policy, ed, _ := receivedKeys(t)
	small, large := signText(t, encoded(t, sample()), ed), paddedConfig(t, ed, 2*maxSignaturesSize+5, 0)
	for name, reader := range map[string]func(io.Reader) io.Reader{
		"one byte":          iotest.OneByteReader,
		"half":              iotest.HalfReader,
		"data with the end": iotest.DataErrReader,
	} {
		for _, raw := range []string{small, large} {
			if digest, err := policy.VerifyReceived(reader(strings.NewReader(raw))); digest == "" || err != nil {
				t.Errorf("%s, %d bytes: digest %q, %v", name, len(raw), digest, err)
			}
			if digest, err := policy.VerifyReceived(reader(strings.NewReader(raw + "x"))); digest != "" || err == nil || err.Error() != notItsEnd {
				t.Errorf("%s, %d bytes and one more: digest %q, %v", name, len(raw), digest, err)
			}
		}
	}
	broken := errors.New("connection reset")
	for _, raw := range []string{small, large} {
		for _, n := range []int{0, 1, 100, maxHeadSize - 1, maxHeadSize, maxHeadSize + 1, maxSignaturesSize, 2 * maxSignaturesSize, len(raw) - 1, len(raw)} {
			if n > len(raw) {
				continue
			}
			for _, end := range []error{broken, io.ErrUnexpectedEOF} {
				if digest, err := policy.VerifyReceived(concat(raw[:n], iotest.ErrReader(end))); digest != "" || err != end {
					t.Errorf("%v after %d of %d bytes: digest %q, %v", end, n, len(raw), digest, err)
				}
			}
		}
	}
}

// TestReceivedRoom: the longest head and the most signatures of the largest
// standard algorithm take not much more than half of the room for them.
func TestReceivedRoom(t *testing.T) {
	policy, ed, ml := receivedKeys(t)
	const largestSignature = 49856 // SLH-DSA with 256-bit security, fast
	c := sample()
	c.Epoch = strings.Repeat("\x01", MaxEpochLen) // six bytes each
	c.Rev = math.MaxUint64
	c.Generated = time.Date(2026, 12, 24, 1, 2, 3, 123456789, time.FixedZone("", -23*3600-59*60))
	for i := range MaxSignatures - 2 {
		c.Signatures = append(c.Signatures, Signature{
			KeyID: fmt.Sprintf("%016d", i),
			Alg:   "slh-dsa-shake-256f",
			Sig:   base64.StdEncoding.EncodeToString(make([]byte, largestSignature)),
		})
	}
	for _, s := range []Signer{ed, ml} {
		if err := SignWith(c, s); err != nil {
			t.Fatal(err)
		}
	}
	raw := encoded(t, c)
	if n := strings.Index(raw, `"platform"`); n > maxHeadSize/2 {
		t.Errorf("a head of %d bytes", n)
	}
	each := len(jsonText(t, c.Signatures[0])) + len(",")
	if n := MaxSignatures*each + len(`,"signatures":[]}`); n > maxSignaturesSize*3/5 {
		t.Errorf("signatures of %d bytes", n)
	}
	if digest, err := policy.VerifyReceived(strings.NewReader(raw)); err != nil || digest != c.Digest {
		t.Errorf("digest %q, %v", digest, err)
	}
}
