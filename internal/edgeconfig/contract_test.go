package edgeconfig

import (
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// contractFile lists every member of the contract, in struct order: its
// path, "optional" if it is absent when empty, its JSON kind and, for a
// member newer than frozenMembers, the decision what an edge that does not
// know it does.
const contractFile = "testdata/contract.txt"

// frozenMembers is the SHA-256 of the lines of contractFile without a
// decision: the members the first edges that ignore unknown settings know.
const frozenMembers = "c1c04ad57b585b02af8265469720e8c3c326600a596074e58135aba254b998a0"

const newMembersHelp = `new members, not in %s yet:

%s
Edges in use do not know them. Decide for each what such an edge does with a
config that uses it, and add its line at that place, with ONE decision:

    <path> <kind> = ignore: <why an edge may serve without it>
    <path> <kind> = requires: <name>
    <path> <kind> = schema: <number>

A new member must be optional: absent when empty. If it is a string with a
fixed set of values, add it to vocabulary, too
(internal/conformance/vocabulary_test.go).

ignore    The edge serves as if the member were absent and reports it as an
          ignored setting. If the member carries or changes rules, access,
          cache, tunnels, routes or origins, ignoring it usually weakens
          protection or sends traffic to the wrong place: the reason must
          say why it is safe there. If you cannot say it, use requires.
requires  The edge refuses one service of the zones that need the name and
          serves everything else. A name that starts with "dns:" is for a
          setting of the zone's DNS answers: the edge answers REFUSED to
          every DNS query for the zone, and HTTP goes on. Any other name is
          for HTTP(S): the edge answers 503 for the zone's hosts, and DNS
          goes on. A setting that concerns both needs a name of each kind;
          write one of them into the line. Add the names to implements
          (config.go) and, in the compiler, to Zone.Requires of every zone
          that uses the member.
schema    The edge refuses the whole config and keeps its old one, for every
          zone. The rollout halts and the edges that took the config go back,
          so while one connected edge is older, the setting is in force
          nowhere and no tenant's change goes out. If older edges must not
          serve without the setting, use requires on every zone instead.
          Only for a setting that belongs to no zone: raise SchemaVersion
          and return the number from RequiredSchema for the configs that use
          the member, and only for those.

Members of the body of an extension line (paths with ":<name>/<major>.") are
different: an edge ignores one without any report. If that is not safe, raise
the extension's major version: an older edge then refuses the tunnel
(tunnel-auth), or takes only the current key (challenge-keys). New data gets a
member of its own instead.`

// contractRoots are the types whose members travel in a config: Config and
// the JSON bodies of extension lines (ext.go), under the member that carries
// them.
var contractRoots = []struct {
	path string
	typ  reflect.Type
}{
	{"", reflect.TypeFor[Config]()},
	{"tunnels[].name:" + TunnelAuthExt + "/" + strconv.Itoa(tunnelAuthMajor), reflect.TypeFor[TunnelAuth]()},
	{"zones[].policy.bot.version:" + ChallengeKeysExt + "/" + strconv.Itoa(challengeKeysMajor), reflect.TypeFor[challengeKeysBody]()},
}

// contractMember is one member at its place in the config.
type contractMember struct {
	path, kind string
	parent     reflect.Type
}

// contractWalk collects the members below typ, in struct order. within are
// the types it is inside of.
func contractWalk(t *testing.T, path string, typ reflect.Type, within []reflect.Type) []contractMember {
	if slices.Contains(within, typ) {
		t.Fatalf("%s: %s contains itself; the contract has no recursive types", path, typ)
	}
	within = append(within[:len(within):len(within)], typ)
	var out []contractMember
	present := emptyMembers(t, typ)
	for _, f := range jsonFields(typ) {
		p := f.name
		if path != "" {
			p = path + "." + f.name
		}
		kind := jsonKind(t, p, f.typ)
		if !slices.Contains(present, f.name) {
			kind = "optional " + kind
		}
		out = append(out, contractMember{p, kind, typ})
		if !f.holds {
			continue
		}
		elem := f.typ
		for elem.Kind() != reflect.Struct {
			if elem.Kind() != reflect.Pointer {
				p += "[]"
			}
			elem = elem.Elem()
		}
		out = append(out, contractWalk(t, p, elem, within)...)
	}
	return out
}

// jsonKind names the JSON form of typ. Numbers keep their Go kind: an edge
// refuses a config with a number its field cannot hold.
func jsonKind(t *testing.T, path string, typ reflect.Type) string {
	switch typ {
	case reflect.TypeFor[time.Time]():
		return "time"
	case reflect.TypeFor[Duration]():
		return "duration"
	case reflect.TypeFor[json.RawMessage]():
		return "raw"
	}
	if p := reflect.PointerTo(typ); p.Implements(reflect.TypeFor[json.Marshaler]()) || p.Implements(reflect.TypeFor[encoding.TextMarshaler]()) {
		t.Fatalf("%s: %s has its own JSON form: name it in jsonKind", path, typ)
	}
	switch k := typ.Kind(); k {
	case reflect.Pointer:
		return jsonKind(t, path, typ.Elem())
	case reflect.Struct:
		return "object"
	case reflect.String, reflect.Bool:
		return k.String()
	case reflect.Int, reflect.Int64:
		return "number int64"
	case reflect.Uint, reflect.Uint64:
		return "number uint64"
	case reflect.Int8, reflect.Int16, reflect.Int32, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Float32, reflect.Float64:
		return "number " + k.String()
	case reflect.Slice, reflect.Array:
		return "array of " + jsonKind(t, path, typ.Elem())
	case reflect.Map:
		t.Fatalf("%s: the contract has no maps: use a list of objects with a name, sorted by it", path)
	}
	t.Fatalf("%s: a %s has no fixed JSON kind", path, typ)
	return ""
}

// contractLine is a line of contractFile: "<path> [optional ]<kind>[ = <decision>]".
type contractLine struct{ path, kind, decision string }

func readContract(t *testing.T) (lines []contractLine, frozen string) {
	b, err := os.ReadFile(contractFile)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for l := range strings.Lines(string(b)) {
		l = strings.TrimSuffix(l, "\n")
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		member, decision, decided := strings.Cut(l, " = ")
		path, kind, _ := strings.Cut(member, " ")
		if slices.ContainsFunc(lines, func(x contractLine) bool { return x.path == path }) {
			t.Errorf("%s lists %s twice", contractFile, path)
		}
		if !decided {
			fmt.Fprintln(h, l)
		} else if err := checkDecision(decision); err != nil {
			t.Errorf("%s: %s: %v", contractFile, path, err)
		}
		lines = append(lines, contractLine{path, kind, decision})
	}
	return lines, hex.EncodeToString(h.Sum(nil))
}

func checkDecision(d string) error {
	verb, arg, _ := strings.Cut(d, ": ")
	if arg = strings.TrimSpace(arg); arg == "" || strings.HasPrefix(arg, "<") {
		return fmt.Errorf("the decision %q says nothing", d)
	}
	switch verb {
	case "ignore":
		return nil
	case "requires":
		if !slices.Contains(implements, arg) {
			return fmt.Errorf("it requires %q, which this build does not name in implements (config.go)", arg)
		}
		return nil
	case "schema":
		if n, err := strconv.Atoi(arg); err != nil || n < 2 || n > SchemaVersion {
			return fmt.Errorf("schema %q is not one after the first and up to SchemaVersion (%d)", arg, SchemaVersion)
		}
		return nil
	}
	return fmt.Errorf("the decision %q is not \"ignore: <reason>\", \"requires: <name>\" or \"schema: <number>\"", d)
}

// TestContract fails for every change of the contract that edges in use
// could misread, and for a new member until somebody decided what an edge
// that does not know it does.
func TestContract(t *testing.T) {
	var members []contractMember
	for _, r := range contractRoots {
		if r.path != "" {
			members = append(members, contractMember{path: r.path, kind: "object"})
		}
		members = append(members, contractWalk(t, r.path, r.typ, nil)...)
	}
	lines, frozen := readContract(t)
	if frozen != frozenMembers {
		t.Errorf("the lines of %s without a decision changed. They are the members every edge knows: never add, change or remove one. "+
			"The line of a new member needs a decision (\" = ignore: ...\", \" = requires: ...\" or \" = schema: ...\").", contractFile)
	}

	// Every member has its line, and the reverse.
	inFile, inCode := map[string]contractLine{}, map[string]bool{}
	for _, l := range lines {
		inFile[l.path] = l
	}
	var added strings.Builder
	for i, m := range members {
		inCode[m.path] = true
		l, ok := inFile[m.path]
		switch {
		case !ok && i == 0:
			fmt.Fprintf(&added, "    %s %s (the first line)\n", m.path, m.kind)
		case !ok:
			fmt.Fprintf(&added, "    %s %s (after %s)\n", m.path, m.kind, members[i-1].path)
		case l.kind != m.kind:
			t.Errorf("%s was %q and is %q now: an edge in use cannot decode it, or computes another digest, and refuses the whole config. Add a member with a new name instead.", m.path, l.kind, m.kind)
		case l.decision != "" && !strings.HasPrefix(m.kind, "optional "):
			t.Errorf("%s is present in the encoding of an empty %s. An edge of a build without kept.go then refuses every config that holds one, whether or not it uses the member. "+
				"Make it absent when empty: omitempty, or for a struct or a time omitzero or a pointer.", m.path, m.parent)
		}
	}
	if added.Len() > 0 {
		t.Errorf(newMembersHelp, contractFile, added.String())
	}
	for _, l := range lines {
		if !inCode[l.path] {
			t.Errorf("%s is gone. Edges in use still read it, and older control planes still write it: keep the field, with the same name.", l.path)
		}
	}

	// In the same order: edges of builds without kept.go compute the digest
	// from their own fields in their own order.
	var code, file []string
	for _, m := range members {
		if _, ok := inFile[m.path]; ok {
			code = append(code, m.path)
		}
	}
	for _, l := range lines {
		if inCode[l.path] {
			file = append(file, l.path)
		}
	}
	for i := range min(len(code), len(file)) { // different lengths: a line is there twice
		if code[i] != file[i] {
			t.Errorf("the order of the members changed: %s stands where %s has %s. An edge in use computes another digest from another order and refuses the config: "+
				"move the field back. (If the line is new, move the line.)", code[i], contractFile, file[i])
			break
		}
	}

	// Edges check received bytes that have this form only (Encode).
	top := jsonFields(reflect.TypeFor[Config]())
	first := []string{"schema", "epoch", "rev", "digest", "generated"}
	if len(top) <= len(first) || !slices.EqualFunc(top[:len(first)], first, func(f jsonField, name string) bool { return f.name == name }) {
		t.Errorf("Config must start with %s: edges in use refuse every other form. A new member goes after generated and before signatures", strings.Join(first, ", "))
	}
	if top[len(top)-1].name != "signatures" {
		t.Error("Config must end with signatures: edges in use refuse every other form. A new member goes after generated and before signatures")
	}
	for _, m := range members {
		if strings.HasPrefix(m.path, "signatures[].") && strings.HasSuffix(m.path, ".signatures") {
			t.Errorf("%s: edges in use look for the last \"signatures\" in the encoding (VerifyReceived) and refuse every config that has one in a signature. Give the member another name.", m.path)
		}
	}

	checked := map[reflect.Type]bool{}
	for _, m := range members {
		if m.parent != nil && !checked[m.parent] {
			checked[m.parent] = true
			checkContractType(t, m.parent)
		}
	}
}

// checkContractType checks what jsonFields and the walk of unknown.go rely
// on.
func checkContractType(t *testing.T, typ reflect.Type) {
	for i := range typ.NumField() {
		f := typ.Field(i)
		if f.Anonymous {
			t.Errorf("%s embeds %s: name the field, or repeat its members", typ, f.Type)
		}
		_, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		for o := range strings.SplitSeq(opts, ",") {
			if o != "" && o != "omitempty" && o != "omitzero" {
				t.Errorf("%s.%s: the contract does not use the json option %q", typ, f.Name, o)
			}
		}
	}
	fields := jsonFields(typ)
	for i, f := range fields {
		for _, g := range fields[:i] {
			if strings.EqualFold(f.name, g.name) {
				t.Errorf("%s has the members %q and %q: encoding/json takes one for the other", typ, g.name, f.name)
			}
		}
	}
}

// emptyMembers returns the members in the encoding of an empty typ: every
// field zero, but slices empty and not nil, as a compiler may leave them.
func emptyMembers(t *testing.T, typ reflect.Type) []string {
	v := reflect.New(typ).Elem()
	for i := range typ.NumField() {
		if f := typ.Field(i); f.IsExported() && f.Type.Kind() == reflect.Slice {
			v.Field(i).Set(reflect.MakeSlice(f.Type, 0, 0))
		}
	}
	b, err := json.Marshal(v.Interface())
	if err != nil {
		t.Fatal(err)
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(b, &present); err != nil {
		t.Fatal(err)
	}
	var out []string
	for name := range present {
		out = append(out, name)
	}
	return out
}

// TestContractHasEveryType: every struct with JSON members that this package
// or the compiler declares is part of TestContract, or is listed here
// because it never travels in a config. (A new extension body is easy to
// forget: it hides in a string.)
func TestContractHasEveryType(t *testing.T) {
	known := map[string]bool{
		"AlgCheck": true, "SignatureCheck": true, // reports of check-config
	}
	var note func(typ reflect.Type)
	note = func(typ reflect.Type) {
		if known[typ.Name()] {
			return
		}
		known[typ.Name()] = true
		for _, f := range jsonFields(typ) {
			if f.holds {
				e := f.typ
				for e.Kind() != reflect.Struct {
					e = e.Elem()
				}
				note(e)
			}
		}
	}
	for _, r := range contractRoots {
		note(r.typ)
	}
	var files []string
	for _, pattern := range []string{"*.go", "../compile/*.go", "../compile/*/*.go"} {
		m, err := filepath.Glob(pattern)
		if err != nil || len(m) == 0 {
			t.Fatalf("no files match %s (%v)", pattern, err)
		}
		files = append(files, m...)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok || known[spec.Name.Name] {
				return true
			}
			if st, ok := spec.Type.(*ast.StructType); ok && slices.ContainsFunc(st.Fields.List, func(f *ast.Field) bool {
				return f.Tag != nil && strings.Contains(f.Tag.Value, `json:"`)
			}) {
				t.Errorf("%s: type %s has JSON members and is not reached from contractRoots. If it travels in a config, add it there; if not, list it in this test.", name, spec.Name.Name)
			}
			return true
		})
	}
}
