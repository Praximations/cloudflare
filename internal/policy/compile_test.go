package policy

import (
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
		{`http.host contains "abc"`, 1 + hostRef + 1 + strCost(255+3)},
		{`lower(http.host) == "a"`, 1 + (1 + hostRef + strCost(255)) + 1 + strCost(256)},
		{`len(http.host) > 3`, 1 + (1 + hostRef) + 1},
		{`known(bot.score)`, 1 + 6},
		{`ip.src == 1.2.3.4`, 1 + 2 + 1},
		{`ip.src in {10.0.0.0/8 192.168.0.0/16}`, 2 + 2 + 1 + 2},
		{`bot.score in {1 2 3}`, 2 + 6 + 1},
		{`http.host in {"a" "b"}`, 2 + hostRef + strCost(255)},
		{`ip.src in $bad_ips`, 2 + 2 + listIPCost},
		{`http.host in $names`, 2 + hostRef + strCost(255)},
		{`http.host matches "a"`, 2 + hostRef + regexWeight("a")*1},
		{`http.request.body matches "a"`, 2 + 101 + regexWeight("a")*64},
		{`http.request.headers["x"] == ""`, 1 + 3 + 1 + strCost(8192)},
	}
	for _, tc := range tests {
		if got := mustCompile(t, tc.expr).Cost(); got != tc.want {
			t.Errorf("Cost(%q) = %d, want %d", tc.expr, got, tc.want)
		}
	}
	if w := regexWeight("[a-z]{1000}"); w < 20+1000/4 {
		t.Errorf("regexWeight should reflect program size, got %d", w)
	}
	if w := regexWeight("abcd"); w < regexBaseCost+1 {
		t.Errorf("regexWeight(abcd) = %d", w)
	}
	if w := regexWeight(strings.Repeat("a", 400)); w < regexBaseCost+400/4 {
		t.Errorf("regexWeight should be at least 20 + len/4, got %d", w)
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
}
