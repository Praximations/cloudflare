package policy

import (
	"encoding/json"
	"errors"
	"hash/fnv"
	"math/rand/v2"
	"os"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"
)

// pfRegex is a regex compiled the way the matches operator compiles it,
// with its prefilter (nil: none).
type pfRegex struct {
	pat string
	re  *regexp.Regexp
	syn *syntax.Regexp // parsed, not simplified: the input of sample
	pf  *prefilter
}

func compilePF(tb testing.TB, pat string) pfRegex {
	tb.Helper()
	sre, _, _, err := parseRegex(pat, MaxStoredRegexInsts)
	if err != nil {
		tb.Fatalf("%q: %v", pat, err)
	}
	syn, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		tb.Fatal(err)
	}
	return pfRegex{pat: pat, re: regexp.MustCompile(pat), syn: syn, pf: regexPrefilter(sre)}
}

// sound reports whether s matches the regex, and false for ok when it
// does and the prefilter rules it out (a bypass).
func (r pfRegex) sound(s string) (matched, ok bool) {
	if !r.re.MatchString(s) {
		return false, true
	}
	return true, r.pf == nil || r.pf.pass(s)
}

// pfTricky are regexes built to exercise each rule of the analysis.
var pfTricky = []string{
	// Empty branches, optional parts, empty matches.
	`abc|`, `|abc`, `(?:abc|)def`, `a?b?c?`, `colou?r`, `(?:abc)?def`, `x(?:abc)?yz`, `(?:)abc(?:)`,
	// Case folding, ASCII and Unicode orbits.
	`(?i)kelvin`, `(?i)k`, `(?i)sks`, `(?i)ſelect`, `(?i)SELECT`, `(?i)[k]elvin`, `[Kk]elvin`, `[Aa]bc`,
	`(?i)straße`, `(?i)ǅzz`, `(?i)ΣΑΣ`, `(?i)ÉTÉ`, `(?i:ab)CD`, `ab(?i:cd)`, `(?i)abcdefghijklmnopqrstuvwxyz`,
	// Anchors and word boundaries.
	`^abc$`, `\Aabc\z`, `\babc\b`, `\Babc\B`, `(?m)^abc$`, `(?s).abc.`, `^$`, `\b`,
	// Classes, U+FFFD (which also matches invalid UTF-8), surrogates, Unicode.
	`[abc]de`, `[a-e]fg`, `[^a]bc`, `[\x{FFFD}a]bc`, `\x{FFFD}abc`, `abc\x{FFFD}`, `[\x{D800}-\x{D801}a]bc`,
	`\x{D800}abc|xyz`, `é+tude`, `日本語`, `[日本]語`, `\x00abc`, `\xffabc`, `[\x80-\x{10FFFF}]abc`, `\pL+abc`,
	// Repetitions and nesting.
	`a{0,3}bcd`, `(?:bcd){0,2}e`, `(?:ab){2,}c`, `(?:ab){2,5}`, `x{3}`, `(?:abc|def)+ghi`, `((a|b)(c|d)){3}`,
	`(((abc)))`, `(?:a|b)(?:c|d)(?:e|f)(?:g|h)(?:i|j)`, `[ab][cd][ef][gh][ij]k`, `(?:select|union)\s+(?:all|distinct)?`,
	`(?:a+b)+c`, `(?:ab*c)+`, `(?:abc)*`, `(?:abc){0}xyz`, `(?:x|yy|zzz){2,3}`,
	// Without selective literals.
	`a.*b.*c`, `a.b.c`, `ab.cd`, `.*`, `.+`, `x*`, `[^x]*`, `\pL+`, `\d{3}-\d{4}`, `[a-z]+=[0-9]{4}`,
	// Single rare bytes, alternations, long literals, many literals.
	`'`, `[<>]`, `<(?:script|svg)`, `(?i)<(?:script|svg)`, `aaaaaaaaaaaaaaaaaaaaaaaaaaaab`,
	`aaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbb|cccccccccccccccccccccccc|dddddddddddddddddd|eeeeeeeeeeeeeeeeeee`,
	`(?i)(?:alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india|juliet|kilo|lima|mike|november|oscar|papa|quebec|romeo|sierra|tango|uniform|victor|whiskey|xray|yankee|zulu)`,
	`(?:alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india|juliet|kilo|lima|mike|november|oscar|papa|quebec|romeo|sierra|tango|uniform|victor|whiskey|xray|yankee|zulu)[0-9]`,
}

// pfFixtures are the tenant regexes of the repository's tests, examples and
// replay scenarios.
var pfFixtures = []string{
	`(?i)union\s+select`, `union\s+select`, `(?i)<script`, `<script[\s>/]`, `(?i)\.\./`, `^/wp-(admin|login)`,
	`(.*a){1}x`, `(.*a){4}x`, `(.*a){16}x`, `(.*a){30}x`, `(?i)a{88}x`, `(?i)s{88}x`, `a{88}x`, `\pL{29}x`,
	`(?i)\pL{29}x`, `\PL{29}x`, `[\pL\pN]{29}x`, `[^x]{44}x`, `\w{44}x`, `.{88}x`, `[a-z]{88}x`, `\pL{88}x`,
	`(?i)(session|token|auth|sid|jwt|apikey)=[a-z0-9]{16}`,
	`(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|acunetix|nessus|openvas|w3af|havij|arachni|skipfish|wfuzz|ffuf|feroxbuster|jaeles)`,
	`(?i)(sqlmap|nikto|nmap|masscan)`,
	`(?i)(union|select|insert|update|delete|drop)\s+[a-z0-9_]{1,64}\s+(from|into|where|table)`,
	`(?i)curl|wget`, `curl|wget|python`, `curl`, `a.*b.*c`, `a.*b`, `[a-z]+=[0-9]{4}`, `(a|aa)+$`, `x+y`,
	`^/api/v[0-9]+/items$`, `^/api/v[0-9]+/`, `^/api`, `/api`, `^v[0-9]`, `v[0-9]`, `[<>]`, `^/a+x$`, `^/a`,
	`aaab|aaac|aaad`, `aaaaaaaaaaaaaaab`, `(?i)union\s+select07`, `[a-z]{100}x7`, `a{1000}`,
	`^(?:(abcdefghijklmnopqrstuvwxyz0123){1000}|PURGE)$`,
	`(\b(and|or|xor|select|if|then|else|when|case|where)\b|[=(,'"|&;]|^)\s*(sleep\s*\(\s*\d+(\.\d+)?\s*\)|benchmark\s*\(\s*\d+\s*,)`,
}

// managedPatterns returns the regexes of the managed ruleset
// (../compile/managed/platform-core.json; that package imports this one).
func managedPatterns(tb testing.TB) []string {
	tb.Helper()
	b, err := os.ReadFile("../compile/managed/platform-core.json")
	if err != nil {
		tb.Fatal(err)
	}
	var rs struct {
		Rules []struct{ ID, Expression string }
	}
	if err := json.Unmarshal(b, &rs); err != nil {
		tb.Fatal(err)
	}
	var pats []string
	var walk func(n *node)
	walk = func(n *node) {
		if n.kind == nCmp && n.op == "matches" {
			pats = append(pats, n.kids[1].lit.Str)
		}
		for _, k := range n.kids {
			walk(k)
		}
	}
	for _, r := range rs.Rules {
		root, err := parse(r.Expression)
		if err != nil {
			tb.Fatalf("%s: %v", r.ID, err)
		}
		walk(root)
	}
	if len(pats) < 40 {
		tb.Fatalf("%d managed regexes", len(pats))
	}
	return pats
}

// corpusStrings returns the strings of the WAF corpus
// (../compile/managed/testdata/corpus.json): URIs, header values and
// bodies of the attack, benign and per-rule samples.
func corpusStrings(tb testing.TB) []string {
	tb.Helper()
	b, err := os.ReadFile("../compile/managed/testdata/corpus.json")
	if err != nil {
		tb.Fatal(err)
	}
	type request struct {
		URI     string            `json:"uri"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	var c struct {
		Samples map[string]struct {
			Match   []request `json:"match"`
			NoMatch []request `json:"no_match"`
		} `json:"samples"`
		Attacks []request `json:"attacks"`
		Benign  []request `json:"benign"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		tb.Fatal(err)
	}
	reqs := append(slices.Clone(c.Attacks), c.Benign...)
	for _, s := range c.Samples {
		reqs = append(reqs, s.Match...)
		reqs = append(reqs, s.NoMatch...)
	}
	var out []string
	for _, r := range reqs {
		out = append(out, r.URI, r.Body)
		for _, v := range r.Headers {
			out = append(out, v)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// transforms returns s as the managed rules see it: as is, lowercased,
// URL-decoded, and both.
func transforms(s string) []string {
	d := urlDecode(s)
	return []string{s, asciiLower(s), d, asciiLower(d)}
}

var (
	pfRulesOnce sync.Once
	pfRules     []pfRegex
)

// allPF returns the managed, fixture and tricky regexes, compiled.
func allPF(tb testing.TB) []pfRegex {
	pfRulesOnce.Do(func() {
		for _, pat := range append(append(managedPatterns(tb), pfFixtures...), pfTricky...) {
			pfRules = append(pfRules, compilePF(tb, pat))
		}
	})
	if len(pfRules) == 0 {
		tb.Fatal("no regexes")
	}
	return pfRules
}

// ---- sampling the language of a regex ---------------------------------------

// pfRunes are the runes sampled for . and wide classes: ASCII, the
// non-ASCII members of ASCII fold orbits, other Unicode, and U+FFFD (sampled
// as itself or as an invalid byte).
var pfRunes = []rune("aAbBkKsSzZ09 \t\n'\"<>/\\.;=&%+-_()$`{}|éKſÉ日ßẞσςΣ�")

// appendRune appends c, or for U+FFFD sometimes an invalid UTF-8 byte
// (which the regex reads as U+FFFD). A rune no input can hold (a
// surrogate) is left out, so the sample does not match.
func appendRune(r *rand.Rand, b []byte, c rune) []byte {
	if c == utf8.RuneError && r.IntN(2) == 0 {
		return append(b, "\x80\xbf\xc0\xff"[r.IntN(4)])
	}
	if !utf8.ValidRune(c) {
		return b
	}
	return utf8.AppendRune(b, c)
}

// sample appends a string of the language of re (ignoring its
// empty-width assertions, which the caller checks by matching), at most
// about *room bytes.
func sample(r *rand.Rand, re *syntax.Regexp, b []byte, room *int) []byte {
	if *room <= 0 {
		return b
	}
	n0 := len(b)
	defer func() { *room -= len(b) - n0 }()
	reps := func(lo, hi int) {
		if hi < 0 {
			hi = lo + 2
		}
		for n := lo + r.IntN(hi-lo+1); n > 0 && *room > 0; n-- {
			b = sample(r, re.Sub[0], b, room)
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, c := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				orbit := []rune{c}
				for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
					orbit = append(orbit, f)
				}
				c = orbit[r.IntN(len(orbit))]
			}
			b = appendRune(r, b, c)
		}
	case syntax.OpCharClass:
		if len(re.Rune) == 0 {
			return b
		}
		// Half the time a sampled rune the class holds, else one of the
		// class's ranges.
		if r.IntN(2) == 0 {
			var in []rune
			for _, c := range pfRunes {
				for i := 0; i+1 < len(re.Rune); i += 2 {
					if re.Rune[i] <= c && c <= re.Rune[i+1] {
						in = append(in, c)
						break
					}
				}
			}
			if len(in) > 0 {
				return appendRune(r, b, in[r.IntN(len(in))])
			}
		}
		i := 2 * r.IntN(len(re.Rune)/2)
		lo, hi := re.Rune[i], re.Rune[i+1]
		b = appendRune(r, b, lo+rune(r.Int64N(int64(hi-lo)+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		c := pfRunes[r.IntN(len(pfRunes))]
		if c == '\n' && re.Op == syntax.OpAnyCharNotNL {
			c = 'n'
		}
		b = appendRune(r, b, c)
	case syntax.OpStar:
		reps(0, 2)
	case syntax.OpPlus:
		reps(1, 2)
	case syntax.OpQuest:
		reps(0, 1)
	case syntax.OpRepeat:
		reps(re.Min, re.Max)
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			b = sample(r, sub, b, room)
		}
	case syntax.OpAlternate:
		b = sample(r, re.Sub[r.IntN(len(re.Sub))], b, room)
	case syntax.OpCapture:
		b = sample(r, re.Sub[0], b, room)
	}
	return b
}

// minLen is the length in runes of the shortest string of re's language
// (at most 1<<20).
func minLen(re *syntax.Regexp) int {
	n := 0
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		n = 1
	case syntax.OpPlus, syntax.OpCapture:
		n = minLen(re.Sub[0])
	case syntax.OpRepeat:
		n = re.Min * minLen(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			n += minLen(sub)
		}
	case syntax.OpAlternate:
		n = 1 << 20
		for _, sub := range re.Sub {
			n = min(n, minLen(sub))
		}
	}
	return min(n, 1<<20)
}

// noise returns up to n random bytes of text.
func noise(r *rand.Rand, n int) string {
	var b []byte
	for range r.IntN(n + 1) {
		b = appendRune(r, b, pfRunes[r.IntN(len(pfRunes))])
	}
	return string(b)
}

// mutate returns s with a few random edits: case flips, the non-ASCII
// members of the k and s fold orbits, insertions, deletions, and repeats.
func mutate(r *rand.Rand, s string) string {
	b := []byte(s)
	for range 1 + r.IntN(3) {
		if len(b) == 0 {
			b = append(b, noise(r, 4)...)
			continue
		}
		i := r.IntN(len(b))
		switch r.IntN(6) {
		case 0:
			if c := b[i] | 0x20; c >= 'a' && c <= 'z' {
				b[i] ^= 0x20
			}
		case 1:
			switch b[i] | 0x20 {
			case 'k':
				b = slices.Concat(b[:i], []byte("K"), b[i+1:])
			case 's':
				b = slices.Concat(b[:i], []byte("ſ"), b[i+1:])
			}
		case 2:
			b = slices.Concat(b[:i], []byte(noise(r, 3)), b[i:])
		case 3:
			b = slices.Delete(b, i, i+1)
		case 4:
			j := i + r.IntN(len(b)-i)
			b = slices.Concat(b[:j], b[i:j], b[j:])
		default:
			b[i] = byte(r.IntN(256))
		}
	}
	return string(b)
}

// ---- tests ----------------------------------------------------------------------

// TestPrefilterChoice pins the prefilter of typical regexes: the literals it
// scans for, whether ASCII letters fold, and its passes; none for regexes
// without a selective literal (the replay scenario R9's probes among them).
func TestPrefilterChoice(t *testing.T) {
	for _, tc := range []struct {
		pat    string
		lits   []string // nil: no prefilter
		fold   bool
		passes int
	}{
		{`(?i)union\s+select`, []string{"select", "ſelect"}, true, 1},
		{`union\s+select`, []string{"select"}, false, 1},
		{`(?i)\.\./`, []string{"../"}, false, 1},
		{`^/wp-(admin|login)`, []string{"/wp-admin", "/wp-login"}, false, 2},
		{`colou?r`, []string{"color", "colour"}, false, 2},
		{`(?i)kelvin`, []string{"kelvin", "Kelvin"}, true, 1},
		{`[Kk]elvin`, []string{"Kelvin", "kelvin"}, false, 2},
		{`(?:abc|)def`, []string{"def"}, false, 1},
		{`\x{FFFD}abc`, []string{"abc"}, false, 1},
		{`[\x{FFFD}a]bc`, []string{"bc"}, false, 1},
		{`'`, []string{"'"}, false, 1},
		{`aaaaaaaaaaaaaaaaaaaaaaaaaaaab`, []string{"aaaaaaaaaaaaaaaa"}, false, 1},
		{`(?i)a{88}x`, []string{"aaaaaaaaaaaaaaaa"}, true, 1},
		{`^(?:(abcdefghijklmnopqrstuvwxyz0123){1000}|PURGE)$`, []string{"PURGE", "abcdefghijklmnop"}, false, 2},
		{`aaab|aaac|aaad`, []string{"aaab", "aaac", "aaad"}, false, 3},
		{`(.*a){16}x`, nil, false, 0},
		{`\pL{29}x`, nil, false, 0},
		{`a.*b.*c`, nil, false, 0},
		{`[a-z]+=[0-9]{4}`, nil, false, 0},
		{`(a|aa)+$`, nil, false, 0},
		{`x`, nil, false, 0},
		{`a?b?c?`, nil, false, 0},
		{`abc|`, nil, false, 0},
		{`\d{3}-\d{4}`, nil, false, 0},
	} {
		p := compilePF(t, tc.pat)
		if tc.lits == nil {
			if p.pf != nil {
				t.Errorf("%s: prefilter %q, want none", tc.pat, p.pf.lits)
			}
			continue
		}
		if p.pf == nil || !slices.Equal(p.pf.lits, tc.lits) || p.pf.fold != tc.fold || p.pf.passes != tc.passes {
			t.Errorf("%s: prefilter %+v, want %q fold %v in %d passes", tc.pat, p.pf, tc.lits, tc.fold, tc.passes)
		}
	}
	// The calibration case of four Shift-And words (BenchmarkCostModel).
	if p := compilePF(t, saWords(4)); p.pf == nil || p.pf.passes != 4 || !p.pf.fold {
		t.Errorf("saWords(4): prefilter %+v, want 4 folded Shift-And words", p.pf)
	}
	// Every prefilter fits its scan.
	for _, p := range allPF(t) {
		if p.pf != nil && (p.pf.passes < 1 || p.pf.passes > max(pfMaxIndex, pfMaxWords) || weight(p.pf.lits) > pfMaxWeight) {
			t.Errorf("%s: prefilter %+v", p.pat, p.pf)
		}
	}
}

// TestPrefilterSound: inputs the regex matches pass its prefilter, in the
// cases the analysis must get right (empty branches, folding orbits,
// U+FFFD and invalid UTF-8, anchors, classes, repetitions); inputs without
// the literals are ruled out.
func TestPrefilterSound(t *testing.T) {
	for _, tc := range []struct {
		pat string
		in  []string // the regex matches them: the prefilter must pass them
		out []string // the regex does not match them, and the prefilter rules them out
	}{
		{`(?i)kelvin`, []string{"KELVIN", "kelvin", "Kelvin", "xKELVINx"}, []string{"kelvi", "Kelvi n"}},
		{`(?i)k`, []string{"k", "K", "K"}, nil},
		{`(?i)sks`, []string{"SKS", "ſKſ", "sKſ"}, []string{"sk", "s k s"}},
		{`(?i)select`, []string{"SELECT", "ſelect", "SeLeCt"}, []string{"selec", "s elect"}},
		{`(?i)ſelect`, []string{"SELECT", "ſELECT", "select"}, []string{"elect"}},
		{`[Kk]elvin`, []string{"Kelvin", "kelvin"}, []string{"Kelvin", "KELVIN"}},
		{`(?i)[k]elvin`, []string{"Kelvin", "KELVIN"}, []string{"elvin"}},
		{`[Aa]bc`, []string{"abc", "Abc"}, []string{"bc", "a bc"}},
		{`(?i)straße`, []string{"STRAẞE", "straße", "STRAßE"}, []string{"strasse"}},
		{`(?i)ΣΑΣ`, []string{"σας", "ΣΑΣ", "ςας"}, []string{"σ α σ"}},
		{`(?i)ÉTÉ`, []string{"été", "ÉTÉ", "éTé"}, []string{"ete"}},
		{`(?i:ab)CD`, []string{"abCD", "ABCD"}, []string{"abC"}},
		{`\x{FFFD}abc`, []string{"\xffabc", "�abc", "\x80abc", "\xe2\x82abc"}, []string{"ab c"}},
		{`[\x{FFFD}a]bc`, []string{"\xffbc", "abc", "�bc"}, []string{"b c"}},
		{`abc\x{FFFD}`, []string{"abc\xff", "abc\xe2\x82"}, []string{"ab"}},
		{`[\x80-\x{10FFFF}]abc`, []string{"\xffabc", "éabc"}, []string{"abd"}},
		{`a?b?c?`, []string{"", "zzz"}, nil},
		{`abc|`, []string{"", "x"}, nil},
		{`|abc`, []string{"", "x"}, nil},
		{`(?:abc|)def`, []string{"def", "abcdef"}, []string{"abc"}},
		{`colou?r`, []string{"color", "colour"}, []string{"colr"}},
		{`x(?:abc)?yz`, []string{"xyz", "xabcyz"}, []string{"xy"}},
		{`^abc$`, []string{"abc"}, []string{"ab"}},
		{`\babc\b`, []string{"x abc y", "abc"}, []string{"ab c"}},
		{`\Babc\B`, []string{"xabcx"}, []string{"xab"}},
		{`(?m)^abc$`, []string{"x\nabc\ny"}, []string{"x\nab\ny"}},
		{`^$`, []string{""}, nil},
		{`[abc]de`, []string{"ade", "bde", "cde"}, []string{"de", "dde"}},
		{`a{0,3}bcd`, []string{"bcd", "aaabcd"}, []string{"bc d"}},
		{`(?:ab){2,}c`, []string{"ababc", "abababc"}, []string{"abc"}},
		{`(?:abc|def)+ghi`, []string{"abcghi", "defabcghi"}, []string{"abcgh"}},
		{`(?:abc){0}xyz`, []string{"xyz"}, []string{"abc"}},
		{`é+tude`, []string{"étude", "éétude"}, []string{"etude"}},
		{`日本語`, []string{"日本語"}, []string{"日本"}},
		{`\x{D800}abc|xyz`, []string{"xyz"}, []string{"ab"}},
		{`aaaaaaaaaaaaaaaaaaaaaaaaaaaab`, []string{strings.Repeat("a", 28) + "b"}, []string{"b", strings.Repeat("a", 15)}},
		{`(?i)(?:alpha|bravo|charlie|delta|echo|foxtrot|golf|hotel|india|juliet|kilo|lima|mike|november|oscar|papa|quebec|romeo|sierra|tango|uniform|victor|whiskey|xray|yankee|zulu)`,
			[]string{"ZULU", "Kilo", "KILO", "Sierra", "ſierra", "x-ray xray"}, []string{"zzz", "zul u"}},
	} {
		p := compilePF(t, tc.pat)
		for _, s := range tc.in {
			if matched, ok := p.sound(s); !matched || !ok {
				t.Errorf("%s on %q: match %v, prefilter %+v passes it: %v", tc.pat, s, matched, p.pf, ok)
			}
		}
		for _, s := range tc.out {
			if p.re.MatchString(s) || p.pf == nil || p.pf.pass(s) {
				t.Errorf("%s on %q: match %v, prefilter %+v must rule it out", tc.pat, s, p.re.MatchString(s), p.pf)
			}
		}
	}
}

// TestPrefilterDifferential is the differential proof of soundness over
// every managed, fixture and tricky regex: strings sampled from each
// regex's own language (in random context, with random edits), and the WAF
// corpus with random edits, as is and transformed like the managed rules'
// fields; every one the regex matches must pass its prefilter. FuzzPrefilter
// and FuzzPrefilterPattern search further.
func TestPrefilterDifferential(t *testing.T) {
	rules := allPF(t)
	corpus := corpusStrings(t)
	r := rand.New(rand.NewPCG(1, 2))
	// The race detector slows matching 15-30x: it checks a tenth (the
	// analysis is single-threaded; the normal build checks it all).
	samples, stride := 300, 1
	if testing.Short() || raceEnabled {
		samples, stride = 30, 10
	}
	var checked, matched int
	check := func(p pfRegex, s string) bool {
		m, ok := p.sound(s)
		if !ok {
			t.Fatalf("%s matches %q, but its prefilter %q (fold %v) rules it out", p.pat, s, p.pf.lits, p.pf.fold)
		}
		checked++
		if m {
			matched++
		}
		return m
	}
	for _, p := range rules {
		hits := 0
		// Fewer samples of regexes whose strings are long (a{1000}): each
		// match takes time in proportion to the length.
		room0 := 64 + 4*minLen(p.syn)
		for range max(10, samples*64/room0) {
			room := room0
			s := string(sample(r, p.syn, nil, &room))
			for _, v := range []string{s, noise(r, 8) + s + noise(r, 8), mutate(r, s)} {
				if check(p, v) {
					hits++
				}
			}
		}
		for i := 0; i < len(corpus); i += stride {
			for _, v := range transforms(corpus[i]) {
				check(p, v)
				check(p, mutate(r, v))
			}
		}
		// The sampler must reach the regex's matches, or the test proves
		// nothing about it.
		if p.pf != nil && hits == 0 {
			t.Errorf("%s: no sample matched", p.pat)
		}
	}
	t.Logf("%d regexes, %d inputs checked, %d matched", len(rules), checked, matched)
}

// TestShiftAndFind checks the Shift-And scan against strings.Contains on
// random sets and inputs over a small alphabet (so that matches are
// common), folded and not.
func TestShiftAndFind(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	alpha := "abABKſ-\x00\xff"
	str := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = alpha[r.IntN(len(alpha))]
		}
		return string(b)
	}
	for range 3000 {
		fold := r.IntN(2) == 0
		lits := make([]string, 1+r.IntN(12))
		for i := range lits {
			lits[i] = str(1 + r.IntN(pfMaxLit))
			if fold {
				lits[i] = asciiLower(lits[i])
			}
		}
		lits = minimal(lits)
		sa := newShiftAnd(lits, fold)
		if sa == nil || len(sa.words) > pfMaxWords {
			t.Fatalf("%q: no automaton", lits)
		}
		for range 20 {
			s := str(r.IntN(40))
			hay := s
			if fold {
				hay = asciiLower(s)
			}
			want := slices.ContainsFunc(lits, func(l string) bool { return strings.Contains(hay, l) })
			if got := sa.find(s); got != want {
				t.Fatalf("%q (fold %v) in %q: %v, want %v", lits, fold, s, got, want)
			}
		}
	}
	// Five words' worth of literals do not fit.
	var lits []string
	for i := range 5 * 4 {
		lits = append(lits, strings.Repeat(string(rune('a'+i)), 16))
	}
	if sa := newShiftAnd(lits, false); sa != nil {
		t.Errorf("%d words built", len(sa.words))
	}
}

// TestPrefilterCharges: the static cost of a regex with a prefilter is the
// scan plus the regex at the field's bound; an evaluation is charged the
// scan, and the regex only when the scan finds a literal, each before it
// runs.
func TestPrefilterCharges(t *testing.T) {
	const pat = `(?i)union\s+select`
	p := mustCompile(t, `http.uri matches "(?i)union\\s+select"`)
	insts, weight, err := regexInsts(pat, MaxRegexInsts)
	if err != nil {
		t.Fatal(err)
	}
	scan := prefilterCost(1, maxURILen)
	if want := 2 + 2 + scan + regexCost(weight, maxURILen); p.Cost() != want {
		t.Errorf("cost %d, want %d", p.Cost(), want)
	}
	if d := p.CostDriver(); d.Scan != scan || d.Insts != insts || d.Cost != scan+regexCost(weight, maxURILen) ||
		!strings.Contains(d.String(), "units to scan for its literals first") {
		t.Errorf("driver %+v (%s)", d, d)
	}
	for _, tc := range []struct {
		uri    string
		regex  bool // the scan finds a literal, so the regex runs
		result bool
	}{
		{"/" + strings.Repeat("a", 4000), false, false},
		{"/" + strings.Repeat("a", 4000) + "?q=SELECT", true, false},
		{"/" + strings.Repeat("a", 4000) + "?q=UNION%20SELECT", true, false},
		{"/q=union\tſelect", true, true},
	} {
		env := StaticEnv{"http.uri": StringValue(tc.uri)}
		want := 2 + 2 + prefilterCost(1, len(tc.uri))
		if tc.regex {
			want += regexCost(weight, len(tc.uri))
		}
		b := Budget{Steps: p.Cost()}
		if ok, err := p.Eval(env, nil, &b); ok != tc.result || err != nil || p.Cost()-b.Steps != want {
			t.Errorf("%.20q: %v, %v, charged %d, want %v and %d", tc.uri, ok, err, p.Cost()-b.Steps, tc.result, want)
		}
		// One unit short: refused before the last step runs, which is not
		// charged.
		b = Budget{Steps: want - 1}
		if _, err := p.Eval(env, nil, &b); !errors.Is(err, ErrBudget) {
			t.Errorf("%.20q with %d units: %v, want ErrBudget", tc.uri, want-1, err)
		}
	}
}

// FuzzPrefilter: an input any managed, fixture or tricky regex matches (as
// is, lowercased, URL-decoded, or both, as the managed rules see their
// fields) passes the regex's prefilter. Seeded with the WAF corpus.
func FuzzPrefilter(f *testing.F) {
	rules := allPF(f)
	for _, s := range corpusStrings(f) {
		f.Add(s)
	}
	f.Add("Kelvin ſelect \xff<script")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 4096 {
			return // longer inputs exercise nothing new, slowly
		}
		for _, v := range transforms(s) {
			for _, p := range rules {
				if _, ok := p.sound(v); !ok {
					t.Fatalf("%s matches %q, but its prefilter %q (fold %v) rules it out", p.pat, v, p.pf.lits, p.pf.fold)
				}
			}
		}
	})
}

// FuzzPrefilterPattern: for any regex the policy language accepts, the
// input and strings sampled from the regex's language (seeded by the
// input), alone and around the input, pass its prefilter when the regex
// matches them; and building the prefilter never panics.
func FuzzPrefilterPattern(f *testing.F) {
	for _, pat := range append(slices.Clone(pfTricky), pfFixtures...) {
		f.Add(pat, "x")
	}
	f.Fuzz(func(t *testing.T, pat, s string) {
		if len(pat) > MaxRegexLen {
			return
		}
		sre, _, _, err := parseRegex(pat, MaxRegexInsts)
		if err != nil {
			return
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return
		}
		pf := regexPrefilter(sre)
		if pf == nil {
			return
		}
		syn, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		h := fnv.New64a()
		h.Write([]byte(s))
		r := rand.New(rand.NewPCG(h.Sum64(), 5))
		in := []string{s}
		for range 8 {
			room := 64 + 4*minLen(syn)
			x := string(sample(r, syn, nil, &room))
			in = append(in, x, s+x, x+s, mutate(r, x))
		}
		for _, v := range in {
			if re.MatchString(v) && !pf.pass(v) {
				t.Fatalf("%s matches %q, but its prefilter %q (fold %v) rules it out", pat, v, pf.lits, pf.fold)
			}
		}
	})
}

// TestPrefilterWork: the analysis of every managed and fixture regex stays
// well within its work bound (so the bound never weakens their
// prefilter), and regexes built to be costly to analyze stop at it.
func TestPrefilterWork(t *testing.T) {
	most := 0
	for _, p := range allPF(t) {
		sre, _, _, err := parseRegex(p.pat, MaxStoredRegexInsts)
		if err != nil {
			t.Fatal(err)
		}
		a := &analysis{}
		a.required(a.analyze(sre))
		most = max(most, a.work)
		if a.work > pfMaxWork/4 {
			t.Errorf("%s: analysis work %d of %d", p.pat, a.work, pfMaxWork)
		}
	}
	t.Logf("most work: %d units of %d", most, pfMaxWork)
	alt := func(n int, f func(i int) string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = f(i)
		}
		return strings.Join(parts, "|")
	}
	for _, pat := range []string{
		alt(200, func(i int) string { return string(rune('a'+i%26)) + "." + string(rune('A'+i%26)) }),
		"(?:" + alt(40, func(i int) string { return string(rune('a'+i%26)) + "." + string(rune('c'+i%24)) }) + "){6}",
		"(?:" + alt(40, func(i int) string { return string(rune('a'+i%26)) + "." + string(rune('c'+i%24)) }) + "){100}",
		strings.Repeat("[ab]", 250),
		"(?:(?:ab|cd)(?:ef|gh)){120}",
		alt(4, func(i int) string { return strings.Repeat(string(rune('a'+i)), 250) }),
	} {
		sre, _, _, err := parseRegex(pat, MaxStoredRegexInsts)
		if err != nil {
			t.Fatalf("%.40s: %v", pat, err)
		}
		a := &analysis{}
		a.required(a.analyze(sre))
		// One step may overshoot the bound by what it was charged.
		if a.work > pfMaxWork+4*pfMaxSet*pfMaxSet*pfMaxExactLen {
			t.Errorf("%.40s: analysis work %d of %d", pat, a.work, pfMaxWork)
		}
	}
}
