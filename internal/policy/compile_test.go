package policy

import (
	"errors"
	"fmt"
	"math"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

func TestTypeErrors(t *testing.T) {
	tests := []struct {
		expr string
		pos  int
		msg  string
	}{
		{`http.host`, 0, "expression must be Bool, got String"},
		{`bot.score`, 0, "expression must be Bool, got Int"},
		{`ip.src`, 0, "expression must be Bool, got IP"},
		{`len(http.host)`, 0, "expression must be Bool, got Int"},
		{`"a"`, 0, "expression must be Bool, got String"},
		{`not http.host`, 4, "operand of 'not' must be Bool, got String"},
		{`ssl and http.host`, 8, "operand of 'and' must be Bool, got String"},
		{`http.host or ssl`, 0, "operand of 'or' must be Bool, got String"},
		{`http.host == 1`, 10, "mismatched types: String == Int"},
		{`ip.src == "1.2.3.4"`, 7, "mismatched types: IP == String"},
		{`true == 1`, 5, "mismatched types: Bool == Int"},
		{`bot.score != ssl`, 10, "mismatched types: Int != Bool"},
		{`ip.src < 1.2.3.4`, 7, "operator < requires Int operands, got IP"},
		{`http.host >= "a"`, 10, "operator >= requires Int operands, got String"},
		{`ssl > false`, 4, "operator > requires Int operands, got Bool"},
		{`bot.score contains 1`, 10, "operator contains requires String operands, got Int"},
		{`ip.src starts_with ip.src`, 7, "operator starts_with requires String operands, got IP"},
		{`http.host ends_with 1`, 10, "mismatched types: String ends_with Int"},
		{`bot.score matches "a"`, 10, "matches requires a String operand, got Int"},
		{`http.host matches http.path`, 18, "matches requires a string literal pattern"},
		{`http.host matches lower("a")`, 18, "matches requires a string literal pattern"},
		{`http.host matches "(a"`, 18, "invalid regular expression: missing closing )"},
		{`http.host matches "(a)\\1"`, 18, "invalid regular expression: invalid escape sequence"},
		{`http.host matches "(?=a)"`, 18, "invalid or unsupported Perl syntax"},
		{`http.host matches "(?<!a)b"`, 18, "invalid"},
		{`http.host matches "a{1001}"`, 18, "invalid repeat count"},
		{`http.host in {1 2}`, 14, "set item 1 is Int, expected String"},
		{`bot.score in {"a"}`, 14, `set item "a" is String, expected Int`},
		{`http.host in {10.0.0.0/8}`, 14, "set item 10.0.0.0/8 is a CIDR prefix, expected String"},
		{`bot.score in {1 10.0.0.0/8}`, 16, "is a CIDR prefix, expected Int"},
		{`ip.src in {10.0.0.0/8 "x"}`, 22, `set item "x" is String, expected IP`},
		{`ssl in {1}`, 4, "operator in requires a String, Int or IP operand, got Bool"},
		{`ip.src in $nope`, 10, "unknown list $nope"},
		{`http.host in $bad_ips`, 10, "$bad_ips is an ip list; cannot look up String"},
		{`ip.src in $names`, 7, "$names is a string list; cannot look up IP"},
		{`bot.score in $names`, 10, "$names is a string list; cannot look up Int"},
		{`ip.src in $weird`, 10, `list $weird has unsupported kind "blob"`},
		{`lower(bot.score) == "a"`, 6, "lower() requires a String argument, got Int"},
		{`upper(ssl) == "a"`, 6, "upper() requires a String argument, got Bool"},
		{`url_decode(1) == "a"`, 11, "url_decode() requires a String argument, got Int"},
		{`len(ip.src) > 1`, 4, "len() requires a String argument, got IP"},
		{`known("x")`, 6, "known() requires a field reference"},
		{`known(lower(http.host))`, 6, "known() requires a field reference"},
		{`known(ssl and ssl)`, 10, "known() requires a field reference"},
		{`lower(http.host) == 1`, 17, "mismatched types: String == Int"},
		{`len(http.host) == "3"`, 15, "mismatched types: Int == String"},
		{`known(ssl) == 1`, 11, "mismatched types: Bool == Int"},
	}
	for _, tc := range tests {
		_, err := Compile(tc.expr, testLists)
		wantError(t, tc.expr, err, tc.pos, tc.msg)
	}
}

func TestProgramMetadata(t *testing.T) {
	p := mustCompile(t, `http.request.headers["a"] == "x" and ip.src in $bad_ips and (ssl or known(bot.score)) `+
		`and http.host in $names and ip.src in $bad_ips and http.request.headers["b"] == "y"`)
	if got, want := p.Fields(), []string{"bot.score", "http.host", "http.request.headers", "ip.src", "ssl"}; !slices.Equal(got, want) {
		t.Errorf("Fields() = %v, want %v", got, want)
	}
	if got, want := p.Lists(), []string{"bad_ips", "names"}; !slices.Equal(got, want) {
		t.Errorf("Lists() = %v, want %v", got, want)
	}
	p.Fields()[0] = "mutated"
	if p.Fields()[0] != "bot.score" {
		t.Error("Fields() exposes internal state")
	}
	if got := mustCompile(t, "true").Fields(); len(got) != 0 {
		t.Errorf("Fields() of constant = %v", got)
	}
}

func TestConstant(t *testing.T) {
	tests := []struct {
		expr  string
		konst bool
		val   Tri
	}{
		{`true`, true, True},
		{`false`, true, False},
		{`not false`, true, True},
		{`1 == 1`, true, True},
		{`"a" contains "b"`, true, False},
		{`"abc" matches "b"`, true, True},
		{`lower("ABC") == "abc"`, true, True},
		{`2 in {1 2 3}`, true, True},
		{`1.2.3.4 in {1.0.0.0/8}`, true, True},
		{`ssl or true`, true, True},
		{`bot.verified or (true and true)`, true, True},
		{`ssl and false`, true, False},
		{`not (ssl and false)`, true, True},
		{`ssl`, false, 0},
		{`ssl or false`, false, 0},
		{`ssl and true`, false, 0},
		{`known(ssl)`, false, 0},
		{`"a" in $names`, false, 0},
		{`len(http.host) > 0 or true and false`, false, 0},
	}
	for _, tc := range tests {
		v, ok := mustCompile(t, tc.expr).Constant()
		if ok != tc.konst || (ok && v != tc.val) {
			t.Errorf("Constant(%q) = %v, %v; want %v, %v", tc.expr, v, ok, tc.val, tc.konst)
		}
	}
}

func TestCostExact(t *testing.T) {
	host, _ := LookupField("http.host") // MaxLen 255, Cost 1
	hostRef := 1 + host.Cost
	tests := []struct {
		expr string
		want int
	}{
		{`true`, 1},
		{`ssl`, 2},
		{`not ssl`, 3},
		{`ssl and ssl`, 5},
		{`ssl or ssl or ssl`, 7},
		{`bot.score > 10`, 1 + 6 + 1},
		{`http.host == "a"`, 1 + hostRef + 1 + strCost(255+1)},
		{`http.host contains "abc"`, 1 + hostRef + 1 + scanCost(255+3)},
		{`lower(http.host) == "a"`, 1 + (1 + hostRef + scanCost(255)) + 1 + strCost(256)},
		{`len(http.host) > 3`, 1 + (1 + hostRef) + 1},
		{`known(bot.score)`, 1 + 6},
		{`ip.src == 1.2.3.4`, 1 + 2 + 1},
		{`ip.src in {10.0.0.0/8 192.168.0.0/16}`, 2 + 2 + 1 + 2},
		{`bot.score in {1 2 3}`, 2 + 6 + 1},
		{`http.host in {"a" "b"}`, 2 + hostRef + strCost(255)},
		{`ip.src in $bad_ips`, 2 + 2 + listIPCost},
		{`http.host in $names`, 2 + hostRef + strCost(255)},
		// "a" compiles to 3 instructions (fail, rune, match); a match costs
		// one unit per instruction per input position (MaxLen + 1).
		{`http.host matches "a"`, 2 + hostRef + 3*256},
		{`http.request.body matches "a"`, 2 + 101 + 3*16385},
		{`http.request.headers["x"] == ""`, 1 + 3 + 1 + strCost(8192)},
	}
	for _, tc := range tests {
		if got := mustCompile(t, tc.expr).Cost(); got != tc.want {
			t.Errorf("Cost(%q) = %d, want %d", tc.expr, got, tc.want)
		}
	}
}

// TestRegexInsts: a regex is priced by the size of the program Go's
// regexp runs, which counted repetitions make much larger than the
// pattern, and programs over MaxRegexInsts are refused.
func TestRegexInsts(t *testing.T) {
	for _, tc := range []struct {
		pat      string
		min, max int
	}{
		{"a", 3, 3},
		{"abcd", 6, 6},
		{"[a-z]{1000}", 1000, 1010},
		{strings.Repeat("a", 400), 400, 410},
		{"(.*a){30}x", 120, 200},
	} {
		n, _, err := regexInsts(tc.pat, MaxRegexInsts)
		if err != nil || n < tc.min || n > tc.max {
			t.Errorf("regexInsts(%.20q) = %d, %v; want %d..%d", tc.pat, n, err, tc.min, tc.max)
		}
	}
	// Over the limit after compilation, and far over it before (refused
	// from the parse tree without expanding a million instructions).
	big := "(abcdefghijklmnopqrstuvwxyz0123){1000}" // ~32K instructions
	for _, pat := range []string{"[a-z]{1000}[0-9]{1000}[A-Z]{100}", big} {
		if _, _, err := regexInsts(pat, MaxRegexInsts); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("regexInsts(%q) = %v, want too large", pat, err)
		}
		_, err := Compile(`http.host matches "`+pat+`"`, Options{})
		var pe *Error
		if !errors.As(err, &pe) || pe.Pos != 18 || !strings.Contains(err.Error(), "too large") {
			t.Errorf("Compile(%q) = %v, want a too-large error at the pattern", pat, err)
		}
	}
	if est := estimateInsts(mustParseRegex(t, big)); est <= 4*MaxRegexInsts {
		t.Errorf("estimate of %s = %d, want it refused before expansion", big, est)
	}
	// x{0} compiles to the empty match: its operand is not counted.
	if est := estimateInsts(mustParseRegex(t, "a(?:(?:[a-z]{1000}){0}b){1000}")); est > 4*2001 {
		t.Errorf("estimate with x{0} = %d, want about 2000", est)
	}
}

// TestStoredRegexInsts: a rule stored before MaxRegexInsts existed (when
// a regex over a field of at most 256 bytes could have about 39,900
// instructions) still compiles with Options.Stored, priced by its size,
// and reports its size; a write (no Stored) is refused at the pattern, and
// Stored has a bound too.
func TestStoredRegexInsts(t *testing.T) {
	for _, tc := range []struct {
		expr     string
		min, max int // RegexInsts
		stored   bool
	}{
		{`http.host matches "[a-z]{1000}[0-9]{1000}[A-Z]{100}"`, 2100, 2110, true},
		{`http.host matches "(abcdefghijklmnopqrstuvwxyz0123){1000}"`, 32000, 33010, true},
		{`http.host matches "a" and http.host matches "[a-z]{1000}[0-9]{1000}[A-Z]{1000}[a-f]{1000}"`, 4000, 4010, true},
		{`http.host matches "(abcdefghijklmnopqrstuvwxyz0123456789ab){1000}"`, 0, 0, false}, // 40,002: over what earlier versions admitted too
		{`http.host matches "(abcdefghij){1000}(abcdefghij){1000}(abcdefghij){1000}(abcdefghij){1000}(abcdefghij){1000}"`, 0, 0, false},
	} {
		if _, err := Compile(tc.expr, Options{}); err == nil || !strings.Contains(err.Error(), "too large") {
			t.Errorf("Compile(%.60q) = %v, want too large without Stored", tc.expr, err)
		}
		p, err := Compile(tc.expr, Options{Stored: true})
		if !tc.stored {
			var pe *Error
			if !errors.As(err, &pe) || !strings.Contains(err.Error(), fmt.Sprintf("the limit is %d", MaxStoredRegexInsts)) {
				t.Errorf("Compile(%.60q, Stored) = %v, want too large", tc.expr, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("Compile(%.60q, Stored) = %v", tc.expr, err)
			continue
		}
		n := p.RegexInsts()
		if n < tc.min || n > tc.max {
			t.Errorf("%.60q: RegexInsts = %d, want %d..%d", tc.expr, n, tc.min, tc.max)
		}
		if want := regexCost(n, 255); p.Cost() < want || p.CostDriver().Insts != n || p.CostDriver().Weight < n || p.CostDriver().Field != "http.host" {
			t.Errorf("%.60q: cost %d, driver %+v, want at least %d for %d instructions over http.host", tc.expr, p.Cost(), p.CostDriver(), want, n)
		}
		// Within budget on a short host, stopped by the budget on a long
		// one. The long host holds the regexes' literals, so that their
		// prefilter passes and the regex runs (on a host without them only
		// the literal scan would).
		short := StaticEnv{"http.host": StringValue("a.example")}
		long := StaticEnv{"http.host": StringValue(strings.Repeat("abcdefghijklmnopqrstuvwxyz0123", 9)[:255])}
		b := Budget{Steps: 750_000}
		if _, err := p.Eval(short, nil, &b); err != nil {
			t.Errorf("%.60q on a short host: %v", tc.expr, err)
		}
		b = Budget{Steps: 750_000}
		if _, err := p.Eval(long, nil, &b); n*256 > 750_000 && !errors.Is(err, ErrBudget) {
			t.Errorf("%.60q on a 255-byte host: %v, want ErrBudget", tc.expr, err)
		}
	}
	if p := mustCompile(t, `http.host == "a"`); p.RegexInsts() != 0 {
		t.Errorf("RegexInsts without a regex = %d", p.RegexInsts())
	}
}

func mustParseRegex(t *testing.T, pat string) *syntax.Regexp {
	t.Helper()
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	return re
}

// TestRegexChargedBeforeMatch: the evaluator charges a match before it
// runs it, so a budget too small for the input fails at once instead of
// running a match it cannot pay for.
func TestRegexChargedBeforeMatch(t *testing.T) {
	p := mustCompile(t, `http.uri matches "(.*a){30}x"`)
	insts, weight, err := regexInsts("(.*a){30}x", MaxRegexInsts)
	if err != nil || weight != insts {
		t.Fatal(insts, weight, err)
	}
	uri := strings.Repeat("a", 8000)
	env := StaticEnv{"http.uri": StringValue(uri)}
	need := 2 + 2 + insts*(len(uri)+1)
	b := Budget{Steps: need - 1}
	// The match is refused before it runs and its units are not taken: the
	// budget keeps everything but the 4 units of the nodes evaluated.
	if _, err := p.Eval(env, nil, &b); !errors.Is(err, ErrBudget) || b.Steps != need-1-4 {
		t.Fatalf("Eval with %d of %d units = %v, %d left, want %d", need-1, need, err, b.Steps, need-1-4)
	}
	short := StaticEnv{"http.uri": StringValue("/a")}
	b = Budget{Steps: need - 1}
	if ok, err := p.Eval(short, nil, &b); ok || err != nil || need-1-b.Steps != 2+2+insts*3 {
		t.Fatalf("short input: %v, %v, charged %d, want %d", ok, err, need-1-b.Steps, 2+2+insts*3)
	}
}

func TestSaturatingCost(t *testing.T) {
	if satAdd(math.MaxInt-1, 5) != math.MaxInt || satAdd(2, 3) != 5 {
		t.Error("satAdd")
	}
	if satMul(math.MaxInt/2, 3) != math.MaxInt || satMul(0, math.MaxInt) != 0 || satMul(6, 7) != 42 {
		t.Error("satMul")
	}
	if regexCost(MaxRegexInsts, math.MaxInt-1) != math.MaxInt {
		t.Error("regexCost must saturate")
	}
}

// TestRegexWeight is the regression test of review finding costfix-2:
// every instruction was charged one unit per byte, but Go's matchers test
// a rune against a character class by scanning its ranges (up to four) or
// by a binary search (more), so with every thread live \pL{88}x took
// 15-19 ns per charged unit against 5-7 for literals: a single admitted
// rule took about 12 ms, three times the cost model's bound. A class now
// weighs its lookup: 2 for two to four ranges, 3 for more (the
// measurements are in BenchmarkCostModel).
func TestRegexWeight(t *testing.T) {
	for _, tc := range []struct {
		pat           string
		insts, weight int
	}{
		{`a{8}x`, 11, 11},                   // literals
		{`(?i)a{8}x`, 11, 11},               // case-folded literals: one rune each
		{`[a-z]{8}x`, 11, 11},               // one range
		{`[^x]{8}x`, 11, 19},                // two ranges
		{`\w{8}x`, 11, 19},                  // four ranges
		{`[0-9A-Z_a-z\x{100}]{8}x`, 11, 27}, // five ranges: binary search
		{`\pL{8}x`, 11, 27},
		{`(?i)\pL{8}x`, 11, 27},
		{`[\pL\pN]{8}x`, 11, 27},
		{`(.*a){4}x`, 23, 23},
	} {
		insts, weight, err := regexInsts(tc.pat, MaxRegexInsts)
		if err != nil || insts != tc.insts || weight != tc.weight {
			t.Errorf("regexInsts(%q) = %d, %d, %v; want %d instructions of weight %d", tc.pat, insts, weight, err, tc.insts, tc.weight)
		}
	}
	// The weight is what a match is charged, statically and at run time,
	// and the cost driver names it.
	p := mustCompile(t, `http.uri matches "\\pL{88}x"`)
	d := p.CostDriver()
	if d.Insts != 91 || d.Weight != 267 || d.Cost != regexCost(267, maxURILen) || !strings.Contains(d.String(), "a regex of 91 instructions weighing 267") {
		t.Errorf("driver %+v (%s)", d, d)
	}
	uri := strings.Repeat("a", 1000)
	b := Budget{Steps: p.Cost()}
	if _, err := p.Eval(StaticEnv{"http.uri": StringValue(uri)}, nil, &b); err != nil || p.Cost()-b.Steps < regexCost(267, len(uri)) {
		t.Errorf("charged %d for 1000 bytes (%v), want at least %d", p.Cost()-b.Steps, err, regexCost(267, len(uri)))
	}
}

// TestCostMonotonic: adding structure, longer operands or bigger patterns
// never lowers the static cost.
func TestCostMonotonic(t *testing.T) {
	grows := [][2]string{
		{`ssl`, `ssl and ssl`},
		{`ssl`, `not ssl`},
		{`ssl and ssl`, `ssl and ssl and bot.verified`},
		{`http.host == "a"`, `http.host == "a" or http.host == "b"`},
		{`http.host contains "a"`, `http.uri contains "a"`},
		{`http.uri contains "a"`, `http.request.body contains "a"`},
		{`http.host contains "a"`, `http.host contains "` + strings.Repeat("a", 200) + `"`},
		{`http.host matches "a"`, `http.host matches "` + strings.Repeat("a", 400) + `"`},
		{`http.host matches "a"`, `http.uri matches "a"`},
		{`http.host == "a"`, `lower(http.host) == "a"`},
		{`http.host == "a"`, `http.host matches "a"`},
		{`ip.src in {1.2.3.4}`, `ip.src in {1.2.3.4 5.6.7.8 9.9.9.0/24}`},
		{`ssl`, `known(ssl)`},
		{`bot.score > 3`, `auth.valid`},
	}
	for _, pair := range grows {
		a, b := mustCompile(t, pair[0]).Cost(), mustCompile(t, pair[1]).Cost()
		if b <= a {
			t.Errorf("cost(%q)=%d should exceed cost(%q)=%d", pair[1], b, pair[0], a)
		}
	}
}

func TestPhaseCost(t *testing.T) {
	p := mustCompile(t, `http.request.body matches "x" and http.request.body contains "y"`)
	n := MaxPhaseCost / p.Cost()
	progs := make([]*Program, n, n+2)
	for i := range progs {
		progs[i] = p
	}
	progs = append(progs, nil)
	total, err := PhaseCost(progs...)
	if err != nil || total != n*p.Cost() {
		t.Fatalf("PhaseCost = %d, %v; want %d", total, err, n*p.Cost())
	}
	progs = append(progs, p)
	if total, err := PhaseCost(progs...); err == nil || total <= MaxPhaseCost {
		t.Fatalf("PhaseCost over the limit = %d, %v", total, err)
	}
	if total, err := PhaseCost(); total != 0 || err != nil {
		t.Errorf("empty PhaseCost = %d, %v", total, err)
	}
	// SumCost applies no limit (managed rules are summed with it).
	if total := SumCost(progs...); total != (n+1)*p.Cost() {
		t.Errorf("SumCost = %d, want %d", total, (n+1)*p.Cost())
	}
}
