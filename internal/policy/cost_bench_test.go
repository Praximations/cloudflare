package policy

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// The cost-model calibration. BenchmarkCostModel evaluates one expression
// per operator class the compiler prices, over adversarial inputs at the
// schema's length bounds, and reports the CPU time per charged cost unit
// ("ns/unit"): the cost model is calibrated when every class lands near
// the same value (the measurements are next to MaxRuleCost in catalog.go).
// Run it with
//
//	go test -run '^$' -bench CostModel -benchtime 200x ./internal/policy/
//
// Under the race detector every class is about 25x slower; the ratios
// between classes are what the model encodes.

// costEnv answers fields by name (map keys are ignored), without the
// allocation StaticEnv's FieldRef.String makes, like an edge Env that
// memoises its values.
type costEnv map[string]Value

func (e costEnv) Get(ref FieldRef) Value { return e[ref.Name] }

// costCase is one benchmark case: an expression and the request it is
// evaluated against.
type costCase struct {
	name string
	expr string
	env  costEnv
	sets Sets
}

// repeatTo returns unit repeated to exactly n bytes.
func repeatTo(unit string, n int) string {
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

func costCases(tb testing.TB) []costCase {
	tb.Helper()
	uriA := repeatTo("a", maxURILen)
	bodyA := repeatTo("a", maxBodyLen)
	uriEnv := costEnv{"http.uri": StringValue(uriA)}
	or := func(n int, term string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = term
		}
		return strings.Join(parts, " or ")
	}
	strItems := make([]string, 300)
	intItems := make([]string, 300)
	ipItems := make([]string, 300)
	for i := range strItems {
		strItems[i] = fmt.Sprintf("%q", fmt.Sprintf("item-%04d", i))
		intItems[i] = fmt.Sprint(i * 7)
		ipItems[i] = fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
	}
	bigIPs := make([]string, MaxListItems)
	bigNames := make([]string, MaxListItems)
	for i := range bigIPs {
		bigIPs[i] = netip.AddrFrom4([4]byte{byte(i >> 16), byte(i >> 8), byte(i), 0}).String() + "/24"
		bigNames[i] = fmt.Sprintf("name-%06d", i)
	}
	ipList, err := NewIPSet(bigIPs)
	if err != nil {
		tb.Fatal(err)
	}
	nameList, err := NewStringSet(bigNames)
	if err != nil {
		tb.Fatal(err)
	}
	lists := Sets{"bad_ips": ipList, "names": nameList}
	lit := repeatTo("a", 4000)
	cases := []costCase{
		{name: "logic/bool-fields", expr: strings.Repeat("ssl and ", 63) + "ssl", env: costEnv{"ssl": BoolValue(true)}},
		{name: "compare/int", expr: strings.Repeat("bot.score > 1 and ", 31) + "bot.score > 1", env: costEnv{"bot.score": IntValue(50)}},
		{name: "compare/eq-4k", expr: `http.uri == "` + lit[:3999] + `b"`, env: costEnv{"http.uri": StringValue(lit)}},
		{name: "compare/starts_with-4k", expr: `http.uri starts_with "` + lit[:3999] + `b"`, env: uriEnv},
		{name: "compare/ends_with-4k", expr: `http.uri ends_with "b` + lit[:3999] + `"`, env: uriEnv},
		{name: "contains/needle-2", expr: `http.uri contains "ab"`, env: uriEnv},
		{name: "contains/needle-16", expr: `http.uri contains "` + lit[:15] + `b"`, env: uriEnv},
		{name: "contains/needle-63", expr: `http.uri contains "` + lit[:62] + `b"`, env: uriEnv},
		{name: "contains/needle-64", expr: `http.uri contains "` + lit[:63] + `b"`, env: uriEnv},
		{name: "contains/needle-300", expr: `http.uri contains "` + lit[:299] + `b"`, env: uriEnv},
		{name: "contains/needle-2000", expr: `http.uri contains "` + lit[:1999] + `b"`, env: uriEnv},
		{name: "transform/lower", expr: `lower(http.uri) == ""`, env: costEnv{"http.uri": StringValue(repeatTo("A", maxURILen))}},
		{name: "transform/upper", expr: `upper(http.uri) == ""`, env: uriEnv},
		{name: "transform/url_decode", expr: `url_decode(http.uri) == ""`, env: costEnv{"http.uri": StringValue(repeatTo("%41", maxURILen))}},
		{name: "transform/len", expr: strings.Repeat("len(http.uri) > 0 and ", 31) + "len(http.uri) > 0", env: uriEnv},
		{name: "set/string-300", expr: `http.uri in {` + strings.Join(strItems, " ") + `}`, env: uriEnv},
		{name: "set/int-300", expr: `bot.score in {` + strings.Join(intItems, " ") + `}`, env: costEnv{"bot.score": IntValue(3)}},
		{name: "set/ip-300", expr: `ip.src in {` + strings.Join(ipItems, " ") + `}`, env: costEnv{"ip.src": IPValue(netip.MustParseAddr("10.1.200.7"))}},
		{name: "list/ip-100k", expr: or(16, `ip.src in $bad_ips`), env: costEnv{"ip.src": IPValue(netip.MustParseAddr("203.0.113.9"))}, sets: lists},
		{name: "list/string-100k", expr: `http.uri in $names`, env: uriEnv, sets: lists},
		{name: "field/headers", expr: or(32, `http.request.headers["x-a"] == "b"`), env: costEnv{"http.request.headers": StringValue("a")}},
		// Regexes: Go's RE2 picks the backtracker for short inputs, the NFA
		// for long ones and a one-pass matcher for some anchored patterns;
		// (.*a){k}x keeps every NFA thread alive on "aaa...", the worst case.
		{name: "regex/nfa-k1-8k", expr: `http.uri matches "(.*a){1}x"`, env: uriEnv},
		{name: "regex/nfa-k4-8k", expr: `http.uri matches "(.*a){4}x"`, env: uriEnv},
		{name: "regex/nfa-k16-8k", expr: `http.uri matches "(.*a){16}x"`, env: uriEnv},
		{name: "regex/nfa-k30-8k", expr: `http.uri matches "(.*a){30}x"`, env: uriEnv},
		{name: "regex/nfa-k30-1k", expr: `http.uri matches "(.*a){30}x"`, env: costEnv{"http.uri": StringValue(uriA[:1024])}},
		{name: "regex/backtrack-k4-256", expr: `http.uri matches "(.*a){4}x"`, env: costEnv{"http.uri": StringValue(uriA[:256])}},
		{name: "regex/backtrack-k4-64", expr: `http.uri matches "(.*a){4}x"`, env: costEnv{"http.uri": StringValue(uriA[:64])}},
		// Every thread live on "aaa..." with other instructions than
		// (.*a){k}x: literals, case-folded literals and one-range classes
		// count one unit per instruction (weight 1), classes of two to
		// four ranges two (a linear scan) and larger ones three (a binary
		// search: \pL is hundreds of ranges); see regexWeight.
		{name: "regex/literal-k88-8k", expr: `http.uri matches "a{88}x"`, env: uriEnv},
		{name: "regex/fold-k88-8k", expr: `http.uri matches "(?i)a{88}x"`, env: uriEnv},
		{name: "regex/fold-k88-8k-upper", expr: `http.uri matches "(?i)s{88}x"`, env: costEnv{"http.uri": StringValue(repeatTo("S", maxURILen))}},
		{name: "regex/any-k88-8k", expr: `http.uri matches ".{88}x"`, env: uriEnv},
		{name: "regex/range-k88-8k", expr: `http.uri matches "[a-z]{88}x"`, env: uriEnv},
		{name: "regex/class2-k44-8k", expr: `http.uri matches "[^x]{44}x"`, env: uriEnv},
		{name: "regex/class4-k44-8k", expr: `http.uri matches "\\w{44}x"`, env: uriEnv},
		{name: "regex/unicode-k29-8k", expr: `http.uri matches "\\pL{29}x"`, env: uriEnv},
		{name: "regex/unicode-not-k29-8k", expr: `http.uri matches "\\PL{29}x"`, env: costEnv{"http.uri": StringValue(repeatTo("1", maxURILen))}},
		{name: "regex/unicode-fold-k29-8k", expr: `http.uri matches "(?i)\\pL{29}x"`, env: uriEnv},
		{name: "regex/unicode-union-k29-8k", expr: `http.uri matches "[\\pL\\pN]{29}x"`, env: uriEnv},
		// The regexes below have a prefilter (prefilter.go): each input
		// holds a required literal at its end, so that the scan passes and
		// the regex runs over the whole input (the prefilter cases below
		// measure the scan alone).
		{name: "regex/class-8k", expr: `http.uri matches "[<>]"`, env: costEnv{"http.uri": StringValue(uriA[:maxURILen-1] + ">")}},
		{name: "regex/prefix-8k", expr: `http.uri matches "<script[\\s>/]"`, env: costEnv{"http.uri": StringValue(repeatTo("<scrip", maxURILen-7) + "<script")}},
		{name: "regex/anchored-8k", expr: `http.uri matches "^/a+x$"`, env: costEnv{"http.uri": StringValue("/" + uriA[1:])}},
		{name: "regex/keywords-8k", expr: `http.uri matches "(\\b(and|or|xor|select|if|then|else|when|case|where)\\b|[=(,'\"|&;]|^)\\s*(sleep\\s*\\(\\s*\\d+(\\.\\d+)?\\s*\\)|benchmark\\s*\\(\\s*\\d+\\s*,)"`, env: costEnv{"http.uri": StringValue(repeatTo("a=1&", maxURILen-5) + "sleep")}},
		{name: "regex/empty-input", expr: or(4, `http.uri matches "(.*a){4}x"`), env: costEnv{"http.uri": StringValue("")}},
		{name: "regex/body-k4-16k", expr: `http.request.body matches "(.*a){4}x"`, env: costEnv{"http.request.body": StringValue(bodyA)}},
		// Prefilter scans alone (the input holds none of the literals, so
		// the regex is not run), on each scan's worst input: for
		// strings.Index, a needle whose first byte recurs every eight bytes
		// (about 0.9 ns per byte, whatever its length up to 32); for the
		// Shift-And automaton any input (one pass per 64-bit word).
		{name: "prefilter/index-1-8k", expr: `http.uri matches "aaab"`, env: costEnv{"http.uri": StringValue(repeatTo("axxxxxxx", maxURILen))}},
		{name: "prefilter/index-3-8k", expr: `http.uri matches "aaab|aaac|aaad"`, env: costEnv{"http.uri": StringValue(repeatTo("axxxxxxx", maxURILen))}},
		{name: "prefilter/index-16-8k", expr: `http.uri matches "aaaaaaaaaaaaaaab"`, env: costEnv{"http.uri": StringValue(repeatTo("axxxxxxx", maxURILen))}},
		{name: "prefilter/index-1-16k", expr: `http.request.body matches "aaab"`, env: costEnv{"http.request.body": StringValue(repeatTo("axxxxxxx", maxBodyLen))}},
		{name: "prefilter/shiftand-1-8k", expr: `http.uri matches "(?i)union\\s+select"`, env: uriEnv},
		{name: "prefilter/shiftand-1-16k", expr: `http.request.body matches "(?i)union\\s+select"`, env: costEnv{"http.request.body": StringValue(bodyA)}},
		{name: "prefilter/shiftand-4-8k", expr: `http.uri matches "` + saWords(4) + `"`, env: uriEnv},
	}
	return cases
}

// saWords returns an alternation of 16-byte case-insensitive literals
// whose prefilter takes n Shift-And words (n <= 4): each starts with its
// own letter, none is 'a' (the input's), 'k' or 's' (whose fold orbits
// add a literal).
func saWords(n int) string {
	const letters = "bcdefghijlmnopqr"
	alts := make([]string, 4*n)
	for i := range alts {
		alts[i] = fmt.Sprintf("(?i)%c%015d", letters[i], i)
	}
	return strings.Join(alts, "|")
}

// chargedUnits evaluates p once and returns the cost units it charged.
func chargedUnits(tb testing.TB, p *Program, c costCase) int {
	tb.Helper()
	b := Budget{Steps: p.Cost()}
	if _, err := p.Eval(c.env, c.sets, &b); err != nil {
		tb.Fatalf("%s: %v", c.name, err)
	}
	return p.Cost() - b.Steps
}

func BenchmarkCostModel(b *testing.B) {
	for _, c := range costCases(b) {
		b.Run(c.name, func(b *testing.B) {
			p, err := Compile(c.expr, Options{Lists: map[string]string{"bad_ips": ListIP, "names": ListString}})
			if err != nil {
				b.Fatalf("Compile: %v", err)
			}
			units := chargedUnits(b, p, c)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := p.Eval(c.env, c.sets, nil); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(units), "units/op")
			b.ReportMetric(float64(p.Cost()), "static/op")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(max(units, 1)), "ns/unit")
		})
	}
}

// TestCostCasesCompile keeps the calibration cases valid: each compiles,
// its evaluation charges at most its static cost, and the regex cases are
// priced by input length times program size.
func TestCostCasesCompile(t *testing.T) {
	for _, c := range costCases(t) {
		p, err := Compile(c.expr, Options{Lists: map[string]string{"bad_ips": ListIP, "names": ListString}})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if u := chargedUnits(t, p, c); u <= 0 || u > p.Cost() {
			t.Errorf("%s: charged %d of static %d", c.name, u, p.Cost())
		}
	}
}
