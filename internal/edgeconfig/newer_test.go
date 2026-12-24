package edgeconfig

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// Random configs of later builds: every struct of the contract filled by
// reflection, encoded, and members this build does not know added to the
// text at random places. The tests work on the text, not with the code under
// test.

var randomStrings = []string{
	"", "a", "www.example.com", "a.test. 300 IN TXT \"<&>\"", "1\nchallenge-keys/1 {\"accept\":[\"aw==\"]}",
	"\u2028\u00e9\U0001F600\\\"/", "\x00\x1f\x7f", `,"signatures":[]}`, "\ufffd",
}

func fillRandom(r *rand.Rand, v reflect.Value) {
	switch v.Interface().(type) {
	case time.Time:
		if r.IntN(4) > 0 {
			v.Set(reflect.ValueOf(time.Unix(r.Int64N(4e9), r.Int64N(2)*r.Int64N(1e9)).UTC()))
		}
		return
	case Duration:
		v.SetInt([]int64{0, 1, int64(time.Hour), math.MaxInt64, math.MinInt64}[r.IntN(5)])
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(randomStrings[r.IntN(len(randomStrings))])
	case reflect.Bool:
		v.SetBool(r.IntN(2) == 0)
	case reflect.Int, reflect.Int64:
		v.SetInt([]int64{0, 1, -1, math.MaxInt64, math.MinInt64}[r.IntN(5)])
	case reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(r.Uint64() >> (64 - v.Type().Bits()) >> r.IntN(v.Type().Bits()))
	case reflect.Pointer:
		if r.IntN(3) > 0 {
			v.Set(reflect.New(v.Type().Elem()))
			fillRandom(r, v.Elem())
		}
	case reflect.Slice:
		if n := r.IntN(4) - 1; n >= 0 {
			v.Set(reflect.MakeSlice(v.Type(), n, n))
			for i := range n {
				fillRandom(r, v.Index(i))
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				fillRandom(r, v.Field(i))
			}
		}
	default:
		panic("fillRandom: " + v.Type().String())
	}
}

// randomConfig returns a config as this build would compile it, digest
// included.
func randomConfig(r *rand.Rand) *Config {
	c := new(Config)
	fillRandom(r, reflect.ValueOf(c).Elem())
	c.Schema = 1
	c.Digest = ComputeDigest(c)
	return c
}

// place is a position in an encoded config where a member can be added to
// an object.
type place struct {
	off    int
	path   string // of the object, "" for the config itself
	before string // the member it follows, "" at the start of the object
	value  string // that member's value
	empty  bool   // the object has no members
	member bool   // a later build may add one: not in the envelope or signatures
}

func (p place) insert(raw, member string) string {
	switch {
	case p.empty:
	case p.before == "":
		member += ","
	default:
		member = "," + member
	}
	return raw[:p.off] + member + raw[p.off:]
}

// places returns every place in raw, which has no white space.
func places(t testing.TB, raw string) []place {
	dec := json.NewDecoder(strings.NewReader(raw))
	token := func() json.Token {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("%v in %s", err, raw)
		}
		return tok
	}
	var out []place
	var walk func(path string)
	walk = func(path string) {
		inContent := !strings.HasPrefix(path, "signatures")
		switch token() {
		case json.Delim('{'):
			off := int(dec.InputOffset())
			out = append(out, place{off: off, path: path, empty: !dec.More(), member: inContent && path != ""})
			afterHead := path != ""
			for dec.More() {
				name := foldName(token().(string))
				start := int(dec.InputOffset()) + len(":")
				p := name
				if path != "" {
					p = path + "." + name
				}
				walk(p)
				end := int(dec.InputOffset())
				afterHead = afterHead || name == "generated"
				out = append(out, place{off: end, path: path, before: name, value: raw[start:end], member: inContent && afterHead && p != "signatures"})
			}
			token()
		case json.Delim('['):
			for dec.More() {
				walk(path + "[]")
			}
			token()
		}
	}
	walk("")
	return out
}

// foldName folds the case of a name as encoding/json does to find its field.
// The names of the contract are lowercase.
func foldName(s string) string { return strings.ToLower(strings.ToUpper(s)) }

// newMember is a member added to an encoded config, as JSON text without
// white space.
type newMember struct{ name, value string }

// shown is how IgnoredSettings writes the member's name.
func (m newMember) shown(t testing.TB) string {
	var name string
	if err := json.Unmarshal([]byte(m.name), &name); err != nil {
		t.Fatal(err)
	}
	if len(name) > maxSettingName {
		n := maxSettingName
		for !utf8.RuneStart(name[n]) {
			n--
		}
		name = name[:n] + "..."
	}
	return name
}

// addMembers adds members to text, each at one of the places at, unless its
// path is one of known. It returns the paths added as UnknownSettings does.
func addMembers(t testing.TB, r *rand.Rand, known map[string]bool, text string, at []place, members []newMember) (string, []string) {
	type addition struct {
		at     place
		member newMember
	}
	var adds []addition
	paths := []string{}
	for i, j := range r.Perm(len(at)) {
		if i == len(members) {
			break
		}
		p, m := at[j], members[i]
		path := m.shown(t)
		if p.path != "" {
			path = p.path + "." + path
		}
		if known[foldName(path)] {
			continue
		}
		adds = append(adds, addition{p, m})
		if !strings.HasPrefix(p.path, "signatures") {
			paths = append(paths, path)
		}
	}
	slices.SortFunc(adds, func(a, b addition) int { return cmp.Compare(b.at.off, a.at.off) })
	for _, a := range adds {
		text = a.at.insert(text, a.member.name+":"+a.member.value)
	}
	slices.Sort(paths)
	return text, slices.Compact(paths)
}

// contractPaths returns the paths of the members of a config.
func contractPaths(t *testing.T) map[string]bool {
	out := map[string]bool{}
	for _, m := range contractWalk(t, "", reflect.TypeFor[Config](), nil) {
		out[m.path] = true
	}
	return out
}

func jsonText(t testing.TB, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func encoded(t testing.TB, c *Config) string {
	var b bytes.Buffer
	if err := Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// newerText encodes c as a later build does that has members more. The first
// head bytes of raw are the envelope: up to and with the value of generated.
func newerText(t testing.TB, r *rand.Rand, known map[string]bool, c *Config, members []newMember) (raw string, head int, added []string) {
	bare := *c
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	text := jsonText(t, bare)
	at := slices.DeleteFunc(places(t, text), func(p place) bool { return !p.member })
	if p := at[r.IntN(len(at))]; len(members) > 0 && p.before != "" && p.before != "generated" {
		// A known member twice, the second time in another spelling.
		name := strings.NewReplacer("s", "\u017f", "k", "\u212a", "p", "P").Replace(p.before)
		text = p.insert(text, jsonText(t, name)+":"+p.value)
		at = slices.DeleteFunc(places(t, text), func(p place) bool { return !p.member })
	}
	text, added = addMembers(t, r, known, text, at, members)
	sum := sha256.Sum256([]byte(text))
	const zero = `"rev":0,"digest":"","generated":"0001-01-01T00:00:00Z"`
	envelope := `"rev":` + jsonText(t, c.Rev) + `,"digest":"` + hex.EncodeToString(sum[:]) + `","generated":` + jsonText(t, c.Generated)
	head = strings.Index(text, zero) + len(envelope)
	raw = strings.Replace(text, zero, envelope, 1)
	if len(c.Signatures) > 0 {
		raw = strings.TrimSuffix(raw, "}") + `,"signatures":` + jsonText(t, c.Signatures) + "}"
	}
	return raw, head, added
}

// checkNewerConfig checks what Decode promises about settings it does not
// know, on a random config with members added to it.
func checkNewerConfig(t *testing.T, r *rand.Rand, known map[string]bool, members []newMember) {
	c := randomConfig(r)
	fields := func(c *Config) string { // what this build reads
		cp := *c
		cp.kept, cp.Digest = nil, ""
		return encoded(t, &cp)
	}

	// The digest covers the settings: accepted, listed, kept.
	raw, head, added := newerText(t, r, known, c, members)
	got, err := Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode: %v\n%s", err, raw)
	}
	if ignored := got.IgnoredSettings(); !slices.Equal(ignored, added) {
		t.Fatalf("IgnoredSettings %q, want %q\n%s", ignored, added, raw)
	}
	if fields(got) != fields(c) || ComputeDigest(got) != got.Digest || got.NewerContent() == (knownDigest(got) == got.Digest) {
		t.Fatalf("decoded (newer content %v)\n%s\nwant\n%s", got.NewerContent(), fields(got), fields(c))
	}
	if again := encoded(t, got); again != raw {
		t.Fatalf("Encode:\n%s\nwant\n%s", again, raw)
	}

	// same reports whether a config accepted from another text says what
	// this one says: only rev, generated and signatures may differ.
	same := func(x *Config) bool {
		x.Rev, x.Generated, x.Signatures = got.Rev, got.Generated, got.Signatures
		return x.Digest == got.Digest && encoded(t, x) == raw
	}
	var indented bytes.Buffer
	if err := json.Indent(&indented, []byte(raw), " ", "\t"); err != nil {
		t.Fatal(err)
	}
	relayed := *got
	relayed.Rev, relayed.Signatures = r.Uint64(), []Signature{{KeyID: "other"}}
	for name, s := range map[string]string{"white space, data after the object": indented.String() + "\r\n{]", "another rev, other signatures": encoded(t, &relayed)} {
		if x, err := Decode(strings.NewReader(s)); err != nil || !same(x) {
			t.Fatalf("%s: %v\n%s", name, err, s)
		}
	}

	// No change of one byte is accepted that changes what the digest covers,
	// except one that leaves the config without a digest: there is nothing to
	// check then, and Verify refuses it.
	for range 8 {
		i, b := r.IntN(len(raw)), byte(r.Uint32())
		if r.IntN(2) == 0 {
			b = `"\{}[],:0 u`[r.IntN(11)]
		}
		s := raw[:i] + string([]byte{b}) + raw[i+r.IntN(2):]
		if r.IntN(3) == 0 {
			s = raw[:i] + raw[i+1:]
		}
		x, err := Decode(strings.NewReader(s))
		if err == nil && x.Digest == "" && i < head {
			continue // the name "digest" changed
		}
		if err == nil && !same(x) {
			t.Fatalf("byte %d changed: accepted\n%s\nfrom\n%s", i, s, raw)
		}
	}

	// The settings removed, the digest left.
	bare, _, _ := newerText(t, r, known, c, nil)
	if x, err := Decode(strings.NewReader(bare)); err != nil {
		t.Fatalf("without settings: %v\n%s", err, bare)
	} else if x.NewerContent() {
		t.Fatalf("knownDigest leaves out a member other than rev, digest, generated and signatures\n%s", bare)
	} else if len(added) > 0 {
		s := strings.Replace(bare, x.Digest, got.Digest, 1)
		if _, err := Decode(strings.NewReader(s)); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("settings removed: %v\n%s", err, s)
		}
	}

	// The settings added to a config whose digest does not cover them,
	// anywhere: dropped.
	text, unknown := addMembers(t, r, known, bare, places(t, bare), members)
	x, err := Decode(strings.NewReader(text))
	if err != nil || x.NewerContent() || encoded(t, x) != bare {
		t.Fatalf("settings the digest does not cover: %v\n%s", err, text)
	}
	if u := UnknownSettings([]byte(text)); !slices.Equal(u, unknown) {
		t.Fatalf("UnknownSettings %q, want %q\n%s", u, unknown, text)
	}
}

// awkwardMembers are names and values that are easy to get wrong.
var awkwardMembers = []newMember{
	{`"x_test_setting"`, `true`},
	{`"a.b"`, `7.0`},
	{`"q\"u\\o[]te"`, `1e1`},
	{`"\u0065scaped"`, `-0`},
	{`""`, `null`},
	{`"new\nline\u0000"`, `1E+400`},
	{"\"\xff\"", "\"\xff\""},
	{`"\ud800"`, `"\ud800<&>\u2028` + "\u2028" + `"`},
	{`"` + strings.Repeat("n", 64) + `"`, `[]`},
	{`"` + strings.Repeat("n", 65) + `"`, `{}`},
	{`"` + strings.Repeat("n", 63) + "\u00e9" + `"`, `""`},
	{`"` + strings.Repeat("long", 500) + `"`, `[[],{},[{"a":{"a":1,"a":2}}]]`},
	{`"signatures"`, `[{"sig":"AA=="}]`},
	{`"digest"`, `"0"`},
	{`"schema"`, `{"schema":2,"epoch":"x","rev":9,"digest":"","generated":null,"zones":[],"signatures":[]}`},
	{`"deep"`, strings.Repeat(`[{"a":`, 400) + `0` + strings.Repeat(`}]`, 400)},
	{`"proxiedttl"`, `1`}, // not proxied_ttl
}

// TestNewerConfigs runs checkNewerConfig on the same random configs every
// time, for at most two seconds.
func TestNewerConfigs(t *testing.T) {
	known := contractPaths(t)
	n := 0
	defer func() { t.Logf("config %d", n) }()
	for start := time.Now(); n < 3000 && time.Since(start) < 2*time.Second; n++ {
		r := rand.New(rand.NewPCG(uint64(n), 0))
		members := make([]newMember, r.IntN(5))
		for i := range members {
			members[i] = awkwardMembers[r.IntN(len(awkwardMembers))]
		}
		checkNewerConfig(t, r, known, members)
	}
}

func FuzzNewerConfig(f *testing.F) {
	for i, m := range awkwardMembers {
		f.Add(uint64(i), m.name, []byte(m.value))
	}
	var known map[string]bool
	f.Fuzz(func(t *testing.T, seed uint64, name string, value []byte) {
		if known == nil {
			known = contractPaths(t)
		}
		var n, v bytes.Buffer // without white space, like the encoding of every build
		if json.Compact(&n, []byte(name)) != nil || n.Bytes()[0] != '"' {
			n.Reset()
			n.WriteString(jsonText(t, name))
		}
		if json.Compact(&v, value) != nil {
			v.Reset()
			v.WriteString("0")
		}
		members := []newMember{{n.String(), v.String()}, {n.String(), "0"}}
		checkNewerConfig(t, rand.New(rand.NewPCG(seed, 1)), known, members)
	})
}

// signedText returns text, a config with an empty digest, with the digest
// that covers what it says, computed as the contract defines it: of the text
// without white space, with rev 0 and the zero time.
func signedText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return strings.Replace(text, `"digest":""`, `"digest":"`+hex.EncodeToString(sum[:])+`"`, 1)
}

// TestDecodeCornerCases: JSON that a build of this program does not write
// but that a digest can cover.
func TestDecodeCornerCases(t *testing.T) {
	const head = `{"schema":1,"epoch":"e","rev":0,"digest":"","generated":"0001-01-01T00:00:00Z",`
	base := head + `"platform":{"edge_addrs":null,"proxied_ttl":300,"cdn_loop_token":"t"},"zones":[],"pools":null,"certs":null}`
	if c, err := Decode(strings.NewReader(signedText(base))); err != nil || c.NewerContent() {
		t.Fatalf("the base of all cases: %v", err)
	}
	with := func(member string) string { return strings.TrimSuffix(base, "}") + "," + member + "}" }
	edit := func(old, new string) string {
		if !strings.Contains(base, old) {
			t.Fatalf("the base has no %s", old)
		}
		return strings.Replace(base, old, new, 1)
	}
	newer := func(text string) string { return strings.TrimSuffix(text, "}") + `,"a":1}` }
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	for _, tc := range []struct {
		name    string
		text    string // its digest is added
		err     string // "" if it is accepted
		ignored []string
	}{
		{"unknown object and array null", with(`"a":null,"b":[null]`), "", []string{"a", "b"}},
		{"known array null", edit(`"zones":[]`, `"zones":[null]`), "", nil},
		{"known object null", edit(`"platform":{"edge_addrs":null,"proxied_ttl":300,"cdn_loop_token":"t"}`, `"platform":null`), "", nil},
		{"optional member null", with(`"tunnels":null`), "", nil},
		{"member twice", with(`"zones":[],"zones":[{"id":"z","name":"a.test","settings":{},"records":null}]`), "", nil},
		{"known name in another case", edit(`"zones"`, `"ZONE\u017f"`), "", nil},
		{"known name escaped", edit(`"zones"`, `"\u007aones"`), "", nil},
		{"unknown name escaped", with(`"\u0061":1`), "", []string{"a"}},
		{"unknown name like a known one", with(`"max-stale":1,"maxstale":1`), "", []string{"max-stale", "maxstale"}},
		{"unknown name with dots and brackets", with(`"zones[].name":1`), "", []string{"zones[].name"}},
		{"invalid UTF-8", with("\"a\xff\":\"\xfe\""), "", []string{"a\ufffd"}},
		{"numbers", with(`"n":[7.0,1e1,-0,1E+999,123456789012345678901234567890]`), "", []string{"n"}},
		{"number with an exponent in a known field", edit(`300`, `3e2`), "cannot unmarshal number", nil},
		{"fraction in a known field", edit(`300`, `300.0`), "cannot unmarshal number", nil},
		{"nested deeply", with(`"d":` + deep(9000)), "", []string{"d"}},
		{"nested too deeply", with(`"d":` + deep(10001)), "exceeded max depth", nil},
		{"huge name", with(`"` + strings.Repeat("x", 1<<20) + `":1`), "", []string{strings.Repeat("x", 64) + "..."}},

		// The first and last members have one form when there is anything
		// this build does not know.
		{"epoch escaped", newer(edit(`"e"`, `"\u0065"`)), "digest mismatch", nil},
		{"envelope name escaped", newer(edit(`"epoch"`, `"epo\u0063h"`)), "digest mismatch", nil},
		{"envelope name in another case", newer(edit(`"schema"`, `"Schema"`)), "digest mismatch", nil},
		{"member first", edit(`{"schema"`, `{"a":1,"schema"`), "digest mismatch", nil},
		{"member in the envelope", edit(`"rev"`, `"a":1,"rev"`), "digest mismatch", nil},
		{"rev again", with(`"rev":9`), "digest mismatch", nil},
		{"rev again, null", with(`"rev":null`), "digest mismatch", nil},
		{"rev again, in another case", with(`"REV":9`), "digest mismatch", nil},
		{"digest again", with(`"digest":"00"`), "digest mismatch", nil},
		{"generated again", with(`"generated":"2026-12-23T00:00:00Z"`), "digest mismatch", nil},
		{"epoch again", with(`"epoch":"f"`), "digest mismatch", nil},
		{"signatures in another case", with(`"Signatures":[{"key_id":"k","alg":"a","sig":"s"}]`), "digest mismatch", nil},
		{"signatures twice", with(`"signatures":[],"signatures":[]`), "digest mismatch", nil},
	} {
		raw := signedText(tc.text)
		c, err := Decode(strings.NewReader(raw))
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got := c.IgnoredSettings(); !slices.Equal(got, tc.ignored) || !c.NewerContent() {
			t.Errorf("%s: ignored %q (newer content %v), want %q", tc.name, got, c.NewerContent(), tc.ignored)
		}
		if got := encoded(t, c); got != raw {
			t.Errorf("%s: Encode:\n%s\nwant\n%s", tc.name, got, raw)
		}
	}
}

func TestUnknownSettingsBounds(t *testing.T) {
	// The first MaxIgnoredSettings names in the text, each once, sorted.
	var zone, want []string
	for i := range MaxIgnoredSettings + 8 {
		name := fmt.Sprintf("n%02d", MaxIgnoredSettings+8-i)
		zone = append(zone, fmt.Sprintf(`"%s":{"%s":1}`, name, name))
		if i < MaxIgnoredSettings {
			want = append(want, "zones[]."+name)
		}
	}
	slices.Sort(want)
	z := "{" + strings.Join(zone, ",") + "}"
	if got := UnknownSettings([]byte(`{"zones":[` + z + "," + z + `]}`)); !slices.Equal(got, want) {
		t.Errorf("UnknownSettings = %q, want %q", got, want)
	}

	// Nothing in a map or a raw message is shown: its names can be data.
	type inner struct {
		A int `json:"a"`
	}
	type outer struct {
		M map[string]*inner `json:"m"`
		N [][]*inner        `json:"n"`
		R json.RawMessage   `json:"r"`
	}
	w := &settingsWalker{
		dec:  json.NewDecoder(strings.NewReader(`{"m":{"secret":{"a":1,"b":2}},"N":[[{"A":1},null,{"c":2}],null],"r":{"secret":1},"q":1}`)),
		seen: map[string]bool{}, fields: map[reflect.Type][]jsonField{},
	}
	if err := w.value(reflect.TypeFor[outer](), ""); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(w.seen)); !slices.Equal(got, []string{"n[][].c", "q"}) {
		t.Errorf("in maps and lists: %q", got)
	}
}
