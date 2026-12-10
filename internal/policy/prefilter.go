package policy

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A regex prefilter is a necessary condition for a regex to match, derived
// from its syntax tree at compile time: a set of literal byte strings of
// which every match contains at least one. The matches operator scans the
// input for them first and runs the regex only when one occurs, so on the
// (common) inputs that contain none of its literals a regex costs a scan.
// Most regexes of a WAF do not match most requests, and most contain
// literals every match must include ("select", "<script", "../", "${").
//
// Soundness is the whole point (a prefilter that says no when the regex
// would match is a bypass of the rule), so the analysis only relaxes, over
// the tree regexp.Compile compiles (syntax.Perl, simplified):
//
//   - a literal rune is required as its UTF-8 bytes, a case-folded one as
//     the encodings of every rune of its fold orbit, ASCII letters in
//     either case (k: also U+212A KELVIN SIGN, s: also U+017F LATIN SMALL
//     LETTER LONG S); U+FFFD, which also matches any invalid UTF-8 byte,
//     requires nothing;
//   - the empty-width assertions (^ $ \A \z \b \B) match the empty string;
//   - a character class of at most pfMaxClass runes matches its runes, a
//     larger one (and .) requires nothing;
//   - x* and x{0,n} require nothing, x? is x or the empty string, x+ and
//     x{n,m} with n >= 1 are x followed by anything;
//   - an alternation requires the union of what its branches require; a
//     concatenation requires what each of its factors requires (runs of
//     literals are concatenated while their product stays within
//     pfMaxExact strings of pfMaxExactLen bytes), and the most selective
//     of these is used;
//   - a set searched case-insensitively may hold strings that were
//     case-sensitive (the search then accepts more inputs, never fewer); a
//     required string may be shortened to its prefix, and a string that
//     contains another one of the set dropped;
//   - the analysis stops at pfMaxWork units of work, taking what is left
//     of the regex to require nothing.
//
// TestPrefilterSound and TestPrefilterDifferential check it over the
// managed rules, the repository's tenant regexes and regexes built for
// each rule above; FuzzPrefilter and FuzzPrefilterPattern search further.
//
// A regex gets a prefilter only if the chosen set is selective (weight:
// at most pfMaxWeight, about as rare as a single byte of uncommon
// punctuation or two letters; a single letter or digit, or a set holding
// one, is not) and fits one of two scans, both linear in the input:
//
//   - at most pfMaxIndex case-sensitive strings: a strings.Index pass each
//     (SIMD, usually far below 0.1 ns per byte; at worst, for a needle of
//     up to 32 bytes whose first byte recurs every eight bytes of the
//     input, about 0.9 ns per byte);
//   - otherwise a bit-parallel Shift-And automaton (ASCII letters folded
//     for a case-insensitive set), one pass per 64-bit word of literal
//     bytes, at most pfMaxWords words: about 0.9 ns per byte and word,
//     whatever the input.
//
// The cost model charges prefilterCost per pass (see Cost in the package
// documentation).
const (
	pfMaxExact    = 16       // strings of an exact set (the strings a node matches)
	pfMaxExactLen = 256      // bytes of a string of an exact set
	pfMaxWork     = 1 << 20  // units of work of the analysis of a regex
	pfMaxSet      = 128      // strings of a required set
	pfMaxCands    = 4        // required sets a node keeps, the most selective first
	pfMaxClass    = 4        // runes of a character class taken as literals
	pfMaxLit      = 16       // bytes of a literal the scan looks for (a longer one: its prefix)
	pfMaxIndex    = 3        // case-sensitive literals searched with strings.Index
	pfMaxWords    = 4        // 64-bit words of the Shift-And automaton
	pfMaxWeight   = 1.0 / 32 // the least selective set worth a scan
)

// prefilterCost is the cost of passes scan passes over n bytes,
// floor(n/6) + 1 units each: at each scan's worst case, about the CPU per
// unit of the regex classes (BenchmarkCostModel; the measurements are next
// to MaxRuleCost).
func prefilterCost(passes, n int) int { return satMul(passes, (n+6)/6) }

// prefilter is the scan of a regex's required literals.
type prefilter struct {
	lits   []string // the literals (ASCII letters in lowercase when fold), sorted
	fold   bool     // ASCII letters match either case
	sa     *shiftAnd
	passes int
}

// pass reports whether s contains one of the literals; false means the
// regex cannot match s.
func (p *prefilter) pass(s string) bool {
	if p.sa != nil {
		return p.sa.find(s)
	}
	for _, l := range p.lits {
		if strings.Contains(s, l) {
			return true
		}
	}
	return false
}

// cost is what a scan of n bytes is charged.
func (p *prefilter) cost(n int) int { return prefilterCost(p.passes, n) }

// regexPrefilter returns the prefilter of a regex (parsed with syntax.Perl
// and simplified), or nil when it has no selective one that fits a scan.
func regexPrefilter(re *syntax.Regexp) *prefilter {
	a := &analysis{}
	for _, set := range a.required(a.analyze(re)) {
		if set.weight() > pfMaxWeight {
			break // the rest are less selective
		}
		if pf := buildPrefilter(set); pf != nil {
			return pf
		}
	}
	return nil
}

// buildPrefilter builds the scan of a required set. Literals over pfMaxLit
// bytes are searched by their prefix; a set that fits neither pfMaxIndex
// strings.Index passes (case-sensitive sets) nor pfMaxWords Shift-And
// words is shortened further while it stays selective. nil when it does
// not fit.
func buildPrefilter(set *litSet) *prefilter {
	for _, limit := range []int{pfMaxLit, 8, 4, 2, 1} {
		lits := truncate(set.strs, limit)
		if weight(lits) > pfMaxWeight {
			return nil
		}
		fold := set.fold && slices.ContainsFunc(lits, hasASCIILetter)
		if !fold && len(lits) <= pfMaxIndex {
			return &prefilter{lits: lits, passes: len(lits)}
		}
		if sa := newShiftAnd(lits, fold); sa != nil {
			return &prefilter{lits: lits, fold: fold, sa: sa, passes: len(sa.words)}
		}
	}
	return nil
}

// truncate returns strs shortened to at most n bytes, minimal.
func truncate(strs []string, n int) []string {
	out := make([]string, 0, len(strs))
	for _, s := range strs {
		out = append(out, s[:min(len(s), n)])
	}
	return minimal(out)
}

// ---- literal sets ------------------------------------------------------------

// litSet is a set of byte strings. With fold, ASCII letters match either
// case (the strings hold them in lowercase); other bytes match exactly.
type litSet struct {
	strs []string // sorted, without duplicates
	fold bool
	w    float64 // weight(strs)
}

// emptySet is the exact set of the empty string.
var emptySet = &litSet{strs: []string{""}, w: 1}

// newSet returns the set of strs (which it may modify); fold applies only
// if a string has an ASCII letter.
func newSet(fold bool, strs ...string) *litSet {
	s := &litSet{strs: strs}
	if fold {
		for i, x := range strs {
			strs[i] = asciiLower(x)
			s.fold = s.fold || hasASCIILetter(x)
		}
	}
	slices.Sort(s.strs)
	s.strs = slices.Compact(s.strs)
	s.w = weight(s.strs)
	return s
}

func hasASCIILetter(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c >= 'a' && c <= 'z' {
			return true
		}
	}
	return false
}

// size is the work of handling strs: a unit per string and per byte.
func size(strs []string) int {
	n := len(strs)
	for _, s := range strs {
		n += len(s)
	}
	return n
}

// minimal sorts and deduplicates strs and drops every string that contains
// another one (an input that contains it contains the other).
func minimal(strs []string) []string {
	slices.Sort(strs)
	strs = slices.Compact(strs)
	slices.SortStableFunc(strs, func(a, b string) int { return len(a) - len(b) })
	out := strs[:0]
	for _, s := range strs {
		if !slices.ContainsFunc(out, func(kept string) bool { return strings.Contains(s, kept) }) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// weight estimates how likely an input is to contain one of the strings of
// the required set s: lower is more selective.
func (s *litSet) weight() float64 { return s.w }

// weight is the sum, over strs, of the chance of each string at a position
// of request text (byteChance of each byte, at least 2^-24); 1 at most, and
// 1 for no strings or an empty one (no condition).
func weight(strs []string) float64 {
	w := 0.0
	for _, x := range strs {
		if x == "" {
			return 1
		}
		p := 1.0
		for i := 0; i < len(x) && p > 1.0/(1<<24); i++ {
			p *= byteChance(x[i])
		}
		w += max(p, 1.0/(1<<24))
	}
	if len(strs) == 0 {
		return 1
	}
	return min(w, 1)
}

// byteChance is a coarse chance of byte c at a position of request text:
// letters, digits, the space and the punctuation of URLs, forms and JSON
// are common; other punctuation, control bytes and non-ASCII bytes rare.
func byteChance(c byte) float64 {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return 1.0 / 12
	case strings.IndexByte(" &=/.,:-_%+\"", c) >= 0:
		return 1.0 / 16
	}
	return 1.0 / 256
}

// better reports whether required set a is more selective than b.
func better(a, b *litSet) bool {
	if a.w != b.w {
		return a.w < b.w
	}
	if len(a.strs) != len(b.strs) {
		return len(a.strs) < len(b.strs)
	}
	if c := slices.Compare(a.strs, b.strs); c != 0 {
		return c < 0
	}
	return !a.fold && b.fold
}

// ---- the analysis ------------------------------------------------------------

// pfInfo is what the analysis knows of a node: the exact set of strings it
// matches, or required sets (every match contains a string of each; none:
// no condition).
type pfInfo struct {
	exact *litSet
	cands []*litSet // when exact is nil; the most selective first
}

// analysis computes what a regex requires. Its work is bounded by
// pfMaxWork units (one to two nanoseconds each, so that no regex takes
// more than a few milliseconds, and the managed ones take a tenth of
// that: TestPrefilterWork); past it, the
// analysis takes the nodes left to require nothing and stops dropping
// strings that contain others, which leaves a less selective prefilter, or
// none, never an unsound one.
type analysis struct{ work int }

// spend records n units of work and reports whether the analysis is still
// within pfMaxWork.
func (a *analysis) spend(n int) bool {
	a.work = satAdd(a.work, n)
	return a.work <= pfMaxWork
}

// minimal is minimal(strs) within the work bound; past it, strs only
// sorted and deduplicated.
func (a *analysis) minimal(strs []string) []string {
	if !a.spend(4*len(strs)*len(strs) + size(strs)) {
		slices.Sort(strs)
		return slices.Compact(strs)
	}
	return minimal(strs)
}

// union returns x ∪ y, or nil when it would hold more than limit strings.
func (a *analysis) union(x, y *litSet, limit int) *litSet {
	if len(x.strs)+len(y.strs) > 2*limit || !a.spend(32*(len(x.strs)+len(y.strs))+size(x.strs)+size(y.strs)) {
		return nil
	}
	u := newSet(x.fold || y.fold, append(slices.Clone(x.strs), y.strs...)...)
	if len(u.strs) > limit {
		return nil
	}
	return u
}

// product returns the concatenations of a string of x and a string of y,
// or nil when there would be more than pfMaxExact, or strings longer than
// pfMaxExactLen.
func (a *analysis) product(x, y *litSet) *litSet {
	n := len(x.strs) * len(y.strs)
	if n > pfMaxExact || longest(x.strs)+longest(y.strs) > pfMaxExactLen ||
		!a.spend(32*n+len(y.strs)*size(x.strs)+len(x.strs)*size(y.strs)) {
		return nil
	}
	out := make([]string, 0, n)
	for _, s := range x.strs {
		for _, t := range y.strs {
			out = append(out, s+t)
		}
	}
	return newSet(x.fold || y.fold, out...)
}

func longest(strs []string) int {
	n := 0
	for _, s := range strs {
		n = max(n, len(s))
	}
	return n
}

// asRequired returns the exact set s as a required set, minimal, or nil
// (no condition) when s holds the empty string.
func (a *analysis) asRequired(s *litSet) *litSet {
	if slices.Contains(s.strs, "") {
		return nil
	}
	strs := a.minimal(slices.Clone(s.strs))
	return &litSet{strs: strs, fold: s.fold, w: weight(strs)}
}

// required returns the required sets of a node, the most selective first.
func (a *analysis) required(i pfInfo) []*litSet {
	if i.exact == nil {
		return i.cands
	}
	if r := a.asRequired(i.exact); r != nil {
		return []*litSet{r}
	}
	return nil
}

// top sorts required sets, the most selective first, and keeps the first
// pfMaxCands distinct ones.
func (a *analysis) top(sets []*litSet) []*litSet {
	a.spend(32 * len(sets))
	slices.SortStableFunc(sets, func(x, y *litSet) int {
		switch {
		case better(x, y):
			return -1
		case better(y, x):
			return 1
		}
		return 0
	})
	sets = slices.CompactFunc(sets, func(x, y *litSet) bool { return x.fold == y.fold && slices.Equal(x.strs, y.strs) })
	return sets[:min(len(sets), pfMaxCands)]
}

// analyze computes the pfInfo of re.
func (a *analysis) analyze(re *syntax.Regexp) pfInfo {
	if !a.spend(1) {
		return pfInfo{}
	}
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return pfInfo{exact: emptySet}
	case syntax.OpLiteral:
		a.spend(len(re.Rune))
		if re.Flags&syntax.FoldCase == 0 && !slices.ContainsFunc(re.Rune, func(r rune) bool { return !litRune(r) }) {
			return pfInfo{exact: newSet(false, string(re.Rune))}
		}
		infos := make([]pfInfo, len(re.Rune))
		for i, r := range re.Rune {
			infos[i] = pfInfo{exact: runeSet(r, re.Flags&syntax.FoldCase != 0)}
		}
		return a.concat(infos)
	case syntax.OpCharClass:
		return pfInfo{exact: classSet(re.Rune)}
	case syntax.OpCapture:
		return a.analyze(re.Sub[0])
	case syntax.OpQuest:
		if sub := a.analyze(re.Sub[0]); sub.exact != nil {
			if u := a.union(sub.exact, emptySet, pfMaxExact); u != nil {
				return pfInfo{exact: u}
			}
		}
		return pfInfo{}
	case syntax.OpPlus, syntax.OpRepeat:
		return a.concat(a.factors(re))
	case syntax.OpConcat:
		var infos []pfInfo
		for _, sub := range re.Sub {
			infos = append(infos, a.factors(sub)...)
		}
		return a.concat(infos)
	case syntax.OpAlternate:
		return a.alternate(re.Sub)
	}
	// OpNoMatch, OpAnyChar, OpAnyCharNotNL, OpStar: no condition.
	return pfInfo{}
}

// factors returns re as factors of a concatenation: x+ and x{n,m} with
// n >= 1 as x followed by anything (a relaxation that keeps x's literals
// joinable to what precedes them), x{0,m} as anything, anything else as
// itself.
func (a *analysis) factors(re *syntax.Regexp) []pfInfo {
	switch {
	case re.Op == syntax.OpPlus, re.Op == syntax.OpRepeat && re.Min >= 1:
		return []pfInfo{a.analyze(re.Sub[0]), {}}
	case re.Op == syntax.OpRepeat:
		return []pfInfo{{}}
	}
	return []pfInfo{a.analyze(re)}
}

// concat combines the factors of a concatenation. Runs of exact sets are
// multiplied while the product stays within pfMaxExact strings of at most
// pfMaxExactLen bytes: the result is exact if every factor was and the
// product never overflowed; else it requires each run and what each other
// factor requires.
func (a *analysis) concat(infos []pfInfo) pfInfo {
	acc := emptySet
	split := false
	var cands []*litSet
	add := func(sets ...*litSet) {
		for _, s := range sets {
			if s != nil {
				cands = append(cands, s)
			}
		}
	}
	for _, in := range infos {
		if in.exact != nil {
			if p := a.product(acc, in.exact); p != nil {
				acc = p
				continue
			}
			split = true
			add(a.asRequired(acc))
			acc = in.exact
			continue
		}
		split = true
		add(a.asRequired(acc))
		add(in.cands...)
		acc = emptySet
	}
	if !split {
		return pfInfo{exact: acc}
	}
	add(a.asRequired(acc))
	return pfInfo{cands: a.top(cands)}
}

// alternate combines the branches of an alternation: exact if every
// branch is and the union fits pfMaxExact strings; else it requires the
// union of one required set of each branch (no condition if a branch has
// none), chosen branch by branch to keep the union selective.
func (a *analysis) alternate(subs []*syntax.Regexp) pfInfo {
	infos := make([]pfInfo, len(subs))
	exact := true
	for i, sub := range subs {
		infos[i] = a.analyze(sub)
		exact = exact && infos[i].exact != nil
	}
	if exact {
		u := newSet(false)
		for _, in := range infos {
			if u = a.union(u, in.exact, pfMaxExact); u == nil {
				break
			}
		}
		if u != nil {
			return pfInfo{exact: u}
		}
	}
	u := newSet(false)
	for _, in := range infos {
		var best *litSet
		for _, c := range a.required(in) {
			if v := a.union(u, c, pfMaxSet); v != nil {
				v.strs = a.minimal(v.strs)
				v.w = weight(v.strs)
				if best == nil || better(v, best) {
					best = v
				}
			}
		}
		if best == nil {
			return pfInfo{}
		}
		u = best
	}
	return pfInfo{cands: []*litSet{u}}
}

// litRune reports whether literal rune r matches its UTF-8 encoding only:
// U+FFFD also matches every invalid UTF-8 byte, and a surrogate or an
// out-of-range rune matches nothing.
func litRune(r rune) bool { return r != utf8.RuneError && utf8.ValidRune(r) }

// runeSet is the exact set of a literal rune: its encoding, or with fold
// the encodings of every rune of its fold orbit (ASCII letters folded).
// nil (no condition) when one of them is not litRune.
func runeSet(r rune, fold bool) *litSet {
	if !litRune(r) {
		return nil
	}
	strs := []string{string(r)}
	if fold {
		for m := unicode.SimpleFold(r); m != r; m = unicode.SimpleFold(m) {
			if !litRune(m) {
				return nil
			}
			strs = append(strs, string(m))
		}
	}
	return newSet(fold, strs...)
}

// classSet is the exact set of a character class (ranges as pairs) of at
// most pfMaxClass runes, or nil. Runes that never match (surrogates) are
// left out; a class holding U+FFFD requires nothing.
func classSet(ranges []rune) *litSet {
	n := 0
	for i := 0; i+1 < len(ranges); i += 2 {
		if n += int(ranges[i+1]-ranges[i]) + 1; n > pfMaxClass {
			return nil
		}
	}
	var strs []string
	for i := 0; i+1 < len(ranges); i += 2 {
		for r := ranges[i]; r <= ranges[i+1]; r++ {
			if r == utf8.RuneError {
				return nil
			}
			if utf8.ValidRune(r) {
				strs = append(strs, string(r))
			}
		}
	}
	if len(strs) == 0 {
		return nil
	}
	return newSet(false, strs...)
}

// ---- Shift-And -----------------------------------------------------------------

// shiftAnd finds any of a set of strings in one pass per 64-bit word. The
// strings are laid out side by side in the words (none across two); after
// each byte, bit j of a word's state is set when the string holding
// position j matches up to position j, so the state advances by a shift,
// an or and an and per byte and word. The masks are kept per class of
// bytes (the bytes of the strings, an ASCII letter with its upper case
// when folded, and every other byte as class 0), so that a prefilter takes
// a few hundred bytes rather than 2 KiB per word.
type shiftAnd struct {
	class [256]uint8 // the class of each byte
	words []saWord
}

type saWord struct {
	mask  []uint64 // by class: the positions a byte of the class may take
	start uint64   // the first position of each string
	final uint64   // the last position of each string
}

// newShiftAnd lays out lits (longest first, each in the first word with
// room) in at most pfMaxWords words, or returns nil. With fold, the upper
// case of an ASCII letter takes the positions of its lowercase.
func newShiftAnd(lits []string, fold bool) *shiftAnd {
	sa := &shiftAnd{}
	classes := 1 // class 0: the bytes no string holds
	for _, l := range lits {
		for j := 0; j < len(l); j++ {
			if c := l[j]; sa.class[c] == 0 {
				if classes == 256 {
					return nil
				}
				sa.class[c] = uint8(classes)
				if fold && c >= 'a' && c <= 'z' {
					sa.class[c-'a'+'A'] = uint8(classes)
				}
				classes++
			}
		}
	}
	order := slices.Clone(lits)
	slices.SortStableFunc(order, func(a, b string) int { return len(b) - len(a) })
	var used []int
	for _, l := range order {
		if l == "" || len(l) > 64 {
			return nil
		}
		w := slices.IndexFunc(used, func(u int) bool { return u+len(l) <= 64 })
		if w < 0 {
			if len(used) == pfMaxWords {
				return nil
			}
			used = append(used, 0)
			sa.words = append(sa.words, saWord{mask: make([]uint64, classes)})
			w = len(used) - 1
		}
		word, pos := &sa.words[w], used[w]
		word.start |= 1 << pos
		for j := 0; j < len(l); j++ {
			word.mask[sa.class[l[j]]] |= 1 << (pos + j)
		}
		word.final |= 1 << (pos + len(l) - 1)
		used[w] += len(l)
	}
	return sa
}

// find reports whether s contains one of the strings.
func (sa *shiftAnd) find(s string) bool {
	for k := range sa.words {
		w := &sa.words[k]
		var d uint64
		for i := 0; i < len(s); i++ {
			d = (d<<1 | w.start) & w.mask[sa.class[s[i]]]
			if d&w.final != 0 {
				return true
			}
		}
	}
	return false
}
