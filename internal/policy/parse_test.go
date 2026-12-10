package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

var testLists = Options{Lists: map[string]string{
	"bad_ips":   ListIP,
	"good_ips":  ListIP,
	"names":     ListString,
	"weird":     "blob",
	"countries": ListString,
}}

func mustCompile(t testing.TB, expr string) *Program {
	t.Helper()
	p, err := Compile(expr, testLists)
	if err != nil {
		t.Fatalf("Compile(%q): %v\n%s", expr, err, FormatError(expr, err))
	}
	return p
}

// wantError asserts err is an *Error at pos whose message contains msg.
func wantError(t *testing.T, expr string, err error, pos int, msg string) {
	t.Helper()
	var pe *Error
	if !errors.As(err, &pe) {
		t.Errorf("%q: got %v, want *Error %q at %d", expr, err, msg, pos)
		return
	}
	if pe.Pos != pos || !strings.Contains(pe.Msg, msg) {
		t.Errorf("%q: got %q at %d, want %q at %d\n%s", expr, pe.Msg, pe.Pos, msg, pos, FormatError(expr, err))
	}
}

func TestCompileValid(t *testing.T) {
	valid := []string{
		`ssl`,
		`true`,
		`false or not true`,
		`!ssl`,
		`not not ssl`,
		`http.host == "example.com"`,
		`http.host=="example.com"&&ssl||!ssl`,
		`http.host != "a"`,
		`(ssl)`,
		`((ssl and (ssl or ssl)))`,
		`bot.score < 30 and bot.score <= 30 and bot.score > -1 and bot.score >= 0`,
		`http.request.content_length == -1`,
		`http.path contains "/admin" or http.path starts_with "/api" or http.path ends_with ".php"`,
		`http.path matches "^/v[0-9]+/"`,
		`http.request.headers["X-Api-Key"] == "k"`,
		`http.request.headers["x-api-key"] == "k"`,
		`http.request.cookies["session"] != ""`,
		`http.request.args["q"] contains "<script"`,
		`auth.claims["groups"] contains "admins"`,
		`ip.src == 192.0.2.1`,
		`ip.src == 2001:db8::1`,
		`ip.src == ::1`,
		`ip.src == ::ffff:192.0.2.1`,
		`ip.src in {10.0.0.0/8 192.168.0.0/16, 2001:db8::/32 ::1}`,
		`ip.src in {192.0.2.1}`,
		`ip.src in $bad_ips`,
		`not ip.src in $bad_ips`,
		`http.host in {"a" "b", "c"}`,
		`bot.score in {1, 2 3}`,
		`http.host in $names`,
		`lower(http.host) == "a"`,
		`upper(http.method) in {"GET" "HEAD"}`,
		`len(http.path) > 100`,
		`url_decode(http.query) contains "union select"`,
		`known(bot.score)`,
		`known(http.request.headers["x"])`,
		`not known(auth.valid) or auth.valid`,
		`len(lower(url_decode(http.uri))) > 10`,
		`(ssl) == (http.scheme == "https")`,
		`ssl == true`,
		`"a" == "a"`,
		`1 < 2`,
		"http.host\n==\t\"x\"\r\n",
		`http.host == "\"\\\n\t\x41\xff"`,
		`tls.client.verified and tls.client.subject contains "CN=svc"`,
		`ip.src.country in {"US" "CA"}`,
		`auth.method == "jwt" and auth.subject == "u"`,
		`zone.name == "example.com" and http.version == "HTTP/1.1" and tls.version == "TLSv1.3"`,
		`http.request.body contains "x" and http.request.content_type == "application/json"`,
		`http.cookie contains "a" and http.referer == "" and http.user_agent == "" and http.path.raw == "/"`,
		`bot.verified or bot.cleared`,
	}
	for _, expr := range valid {
		p := mustCompile(t, expr)
		if p.Source() != expr {
			t.Errorf("Source() = %q", p.Source())
		}
		if p.Cost() < 1 || p.Cost() > maxProgramCost {
			t.Errorf("%q: cost %d", expr, p.Cost())
		}
	}
}

func TestSyntaxErrors(t *testing.T) {
	deep := strings.Repeat("(", 33) + "ssl" + strings.Repeat(")", 33)
	nots := strings.Repeat("not ", 33) + "ssl"
	tests := []struct {
		expr string
		pos  int
		msg  string
	}{
		{``, 0, "empty expression"},
		{"  \n\t", 0, "empty expression"},
		{`http.host ==`, 12, "unexpected end of expression"},
		{`http.host == "a" and`, 20, "unexpected end of expression"},
		{`not`, 3, "unexpected end of expression"},
		{`(http.host == "a"`, 17, "expected ')'"},
		{`ssl and ()`, 9, "unexpected ')'"},
		{`http.host = "a"`, 10, "unexpected '='"},
		{`http.host == "a" & ssl`, 17, "use '&&'"},
		{`http.host == "a" | ssl`, 17, "use '||'"},
		{`http.host == "abc`, 13, "unterminated string literal"},
		{`http.host == "abc\`, 13, "unterminated string literal"},
		{`http.host == "a\qb"`, 15, "invalid escape sequence"},
		{`http.host == "\x4"`, 14, `invalid \x escape`},
		{`http.host == "\xZZ"`, 14, `invalid \x escape`},
		{`http.hots == "a"`, 0, `unknown field "http.hots"`},
		{`AND`, 0, `unknown field "AND"`},
		{`http..host == "a"`, 0, "invalid identifier"},
		{`http.host. == "a"`, 0, "invalid identifier"},
		{`http/host == "a"`, 0, "invalid identifier"},
		{`1http == 2`, 0, "invalid number"},
		{`bot.score > 1e5`, 12, "invalid number"},
		{`http.host == "a" garbage`, 17, `unexpected identifier "garbage"`},
		{`http.host == "a" == "b"`, 17, "unexpected '=='"},
		{`http.host == "a" #`, 17, "unexpected character"},
		{`-`, 0, "unexpected character"},
		{`http.host == "a" and $`, 21, "expected a list name"},
		{`ip.src in $` + strings.Repeat("x", maxListName+1), 10, "list name longer"},
		{`http.request.headers == "a"`, 0, "requires an index"},
		{`http.host["a"] == "b"`, 9, "is not a map"},
		{`http.request.headers[1] == "b"`, 21, "map key must be a string literal"},
		{`http.request.headers[""] == "b"`, 21, "must not be empty"},
		{`http.request.headers["a b"] == "x"`, 21, "invalid header name"},
		{`http.request.headers["` + strings.Repeat("a", maxMapKeyLen+1) + `"] == "x"`, 21, "map key longer"},
		{`http.request.headers["a"`, 24, "expected ']'"},
		{`foo(http.host)`, 0, `unknown function "foo"`},
		{`lower(http.host, http.host) == "a"`, 0, "takes 1 argument(s), got 2"},
		{`lower() == "a"`, 0, "takes 1 argument(s), got 0"},
		{`lower(http.host == "a"`, 22, "expected ')'"},
		{`ip.src == 10.0.0.0/8`, 10, "only valid inside a set"},
		{`ip.src in 10.0.0.1`, 10, "expected '{' or $list"},
		{`ip.src in {}`, 11, "empty set"},
		{`ip.src in {1.2.3.4,}`, 19, "expected a literal after ','"},
		{`ip.src in {1.2.3.4,,1.2.3.5}`, 19, "expected a string, integer, IP or CIDR literal"},
		{`ip.src in {1.2.3.4`, 18, "unterminated set"},
		{`ip.src in {true}`, 11, "expected a string, integer, IP or CIDR literal"},
		{`ip.src == 1.2.3`, 10, "invalid IPv4 address literal"},
		{`ip.src == 01.2.3.4`, 10, "invalid IPv4 address literal"},
		{`ip.src in {1.2.3.4/33}`, 11, "invalid IPv4 CIDR literal"},
		{`ip.src == 2001:db8::zz`, 10, "invalid IPv6 address literal"},
		{`ip.src in {2001:db8::/129}`, 11, "invalid IPv6 CIDR literal"},
		{`http.request.content_length > 99999999999999999999`, 30, "out of range"},
		{deep, 32, "nested too deeply"},
		{nots, 4 * 32, "nested too deeply"},
		{`lower(` + strings.Repeat("lower(", 32) + `http.host` + strings.Repeat(")", 33) + ` == "a"`, 6 * 32, "nested too deeply"},
	}
	for _, tc := range tests {
		_, err := Compile(tc.expr, testLists)
		wantError(t, tc.expr, err, tc.pos, tc.msg)
	}
}

func TestDepthLimitAST(t *testing.T) {
	// Each parenthesis level adds two AST levels (or + and) but only one
	// parser nesting level, so the AST check is what trips here.
	e := "ssl"
	for range 16 {
		e = "ssl or ssl and (" + e + ")"
	}
	_, err := Compile(e, Options{})
	wantError(t, e, err, 4, "nested too deeply (depth 33")

	e = "ssl"
	for range 15 {
		e = "ssl or ssl and (" + e + ")"
	}
	mustCompile(t, e) // depth 31
}

func TestLimits(t *testing.T) {
	t.Run("length", func(t *testing.T) {
		ok := "ssl" + strings.Repeat(" ", MaxExprLen-3)
		mustCompile(t, ok)
		_, err := Compile(ok+" ", Options{})
		wantError(t, "long", err, MaxExprLen, "longer than 4096")
	})
	t.Run("nodes", func(t *testing.T) {
		// One or-node plus k field nodes.
		ok := strings.TrimSuffix(strings.Repeat("ssl or ", MaxNodes-1), " or ")
		mustCompile(t, ok)
		_, err := Compile(ok+" or ssl", Options{})
		wantError(t, "nodes", err, len(ok)+4, "more than 256 nodes")
	})
	t.Run("regexes", func(t *testing.T) {
		parts := make([]string, MaxRegexes+1)
		for i := range parts {
			parts[i] = fmt.Sprintf(`http.host matches "a%d"`, i)
		}
		mustCompile(t, strings.Join(parts[:MaxRegexes], " or "))
		e := strings.Join(parts, " or ")
		_, err := Compile(e, Options{})
		wantError(t, e, err, strings.LastIndex(e, "matches"), "more than 16 regular expressions")
	})
	t.Run("regex length", func(t *testing.T) {
		mustCompile(t, `http.method matches "`+strings.Repeat("a", MaxRegexLen)+`"`)
		e := `http.method matches "` + strings.Repeat("a", MaxRegexLen+1) + `"`
		_, err := Compile(e, Options{})
		wantError(t, "regex", err, 20, "longer than 1024 bytes")
	})
	t.Run("set items", func(t *testing.T) {
		mustCompile(t, "bot.score in {"+strings.Repeat("1 ", MaxSetItems)+"}")
		e := "bot.score in {" + strings.Repeat("1 ", MaxSetItems+1) + "}"
		_, err := Compile(e, Options{})
		wantError(t, "set", err, 14+2*MaxSetItems, "more than 1024 items")
	})
	t.Run("cost", func(t *testing.T) {
		// Compile applies no cost limit (the caller applies its class's):
		// MaxRegexes regexes of about 1.7M units each (103 instructions
		// over 16 KiB of body) compile, at a cost far above any limit and
		// within the bound the other limits give (about 540M).
		parts := make([]string, MaxRegexes)
		for i := range parts {
			parts[i] = fmt.Sprintf(`http.request.body matches "[a-z]{100}x%d"`, i)
		}
		p := mustCompile(t, strings.Join(parts, " or "))
		if p.Cost() <= MaxManagedRuleCost || p.Cost() > maxProgramCost {
			t.Errorf("cost %d", p.Cost())
		}
	})
}

// maxProgramCost bounds the static cost of any program the other limits
// admit: MaxRegexes regexes of MaxRegexInsts instructions (of weight 3 at
// most each, regexWeight) over the longest field, and MaxNodes nodes of at
// most a field reference (101) plus a scan of the longest field and the
// longest literal.
var maxProgramCost = MaxRegexes*regexCost(3*MaxRegexInsts, maxBodyLen) + MaxNodes*(101+scanCost(maxBodyLen+MaxExprLen))

func TestCostDriver(t *testing.T) {
	tests := []struct {
		expr  string
		op    string
		field string
		max   int
		insts bool
	}{
		{`ssl and bot.score > 3`, "", "", 0, false},
		{`http.request.body matches "(?i)union\\s+select"`, "matches", "http.request.body", maxBodyLen, true},
		{`http.host == "a" or http.uri contains "/admin"`, "contains", "http.uri", maxURILen + len("/admin"), false},
		{`lower(http.request.headers["X-A"]) == "b"`, "lower", `http.request.headers["x-a"]`, maxHeaderLen, false},
		{`http.path matches "^/a" or lower(http.request.body) contains "x"`, "matches", "http.path", maxURILen, true},
		{`url_decode(http.query) in {"a" "b"}`, "url_decode", "http.query", maxURILen, false},
		{`"abc" contains "b"`, "contains", "", 4, false},
	}
	for _, tc := range tests {
		p := mustCompile(t, tc.expr)
		d := p.CostDriver()
		if d.Op != tc.op || d.Field != tc.field || d.MaxLen != tc.max || (d.Insts > 0) != tc.insts {
			t.Errorf("%s: driver %+v; want %s over %q (%d bytes)", tc.expr, d, tc.op, tc.field, tc.max)
		}
		if tc.op != "" && (d.Cost <= 0 || d.Cost > p.Cost() || !strings.Contains(d.String(), tc.op)) {
			t.Errorf("%s: driver %+v (%s), program cost %d", tc.expr, d, d, p.Cost())
		}
	}
	d := mustCompile(t, `http.request.body matches "(?i)union\\s+select"`).CostDriver()
	if want := "matches over http.request.body (up to 16384 bytes, a regex of 15 instructions"; !strings.HasPrefix(d.String(), want) {
		t.Errorf("String() = %q; want prefix %q", d.String(), want)
	}
}

func TestFormatError(t *testing.T) {
	tests := []struct {
		expr string
		err  error
		want string
	}{
		{"x", nil, ""},
		{"x", errors.New("plain"), "plain"},
		{`http.hots == "a"`, &Error{Pos: 0, Msg: "unknown field"},
			"unknown field (line 1, column 1)\n  http.hots == \"a\"\n  ^"},
		{`ssl and bot.score == "a"`, &Error{Pos: 18, Msg: "mismatched"},
			"mismatched (line 1, column 19)\n  ssl and bot.score == \"a\"\n                    ^"},
		{"ssl and\n  http.hots == 1\nor ssl", &Error{Pos: 10, Msg: "m"},
			"m (line 2, column 3)\n    http.hots == 1\n    ^"},
		{"\tssl ==", &Error{Pos: 5, Msg: "m"},
			"m (line 1, column 6)\n  \tssl ==\n  \t    ^"},
		{"ssl", &Error{Pos: 99, Msg: "m"}, "m (line 1, column 4)\n  ssl\n     ^"},
		{"ssl", &Error{Pos: -5, Msg: "m"}, "m (line 1, column 1)\n  ssl\n  ^"},
		{"é ==", &Error{Pos: 3, Msg: "m"}, "m (line 1, column 3)\n  é ==\n    ^"},
		{"a\x01b", &Error{Pos: 2, Msg: "m"}, "m (line 1, column 3)\n  a?b\n    ^"},
		{"x", fmt.Errorf("wrapped: %w", &Error{Pos: 0, Msg: "inner"}), "inner (line 1, column 1)\n  x\n  ^"},
	}
	for _, tc := range tests {
		if got := FormatError(tc.expr, tc.err); got != tc.want {
			t.Errorf("FormatError(%q, %v) =\n%s\nwant\n%s", tc.expr, tc.err, got, tc.want)
		}
	}

	// Long lines are windowed and the caret still points at the error.
	long := strings.Repeat("ssl and ", 30) + "http.hots == 1 and " + strings.Repeat("ssl and ", 30) + "ssl"
	_, err := Compile(long, Options{})
	out := FormatError(long, err)
	lines := strings.Split(out, "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "  ...") || !strings.HasSuffix(lines[1], "...") {
		t.Fatalf("windowed output:\n%s", out)
	}
	caret := strings.Index(lines[2], "^")
	if !strings.HasPrefix(lines[1][caret:], "http.hots") {
		t.Errorf("caret misaligned:\n%s", out)
	}
	if len(lines[1]) > formatWidth+10 {
		t.Errorf("window too wide: %d", len(lines[1]))
	}
}

func TestErrorString(t *testing.T) {
	e := &Error{Pos: 3, Msg: "boom"}
	if e.Error() != "policy: boom (at offset 3)" {
		t.Errorf("Error() = %q", e.Error())
	}
}

func TestParseFieldRef(t *testing.T) {
	tests := []struct {
		in, name, key string
	}{
		{"ip.src", "ip.src", ""},
		{"  ip.src\t", "ip.src", ""},
		{`http.request.headers["X-Api-Key"]`, "http.request.headers", "x-api-key"},
		{`http.request.headers[ "x" ]`, "http.request.headers", "x"},
		{`http.request.cookies["Session"]`, "http.request.cookies", "Session"},
		{`auth.claims["a\"b\\c\xff"]`, "auth.claims", "a\"b\\c\xff"},
		{"bot.score", "bot.score", ""},
	}
	for _, tc := range tests {
		ref, err := ParseFieldRef(tc.in)
		if err != nil {
			t.Errorf("ParseFieldRef(%q): %v", tc.in, err)
			continue
		}
		if ref.Name != tc.name || ref.Key != tc.key || ref.Field.Name != tc.name {
			t.Errorf("ParseFieldRef(%q) = %+v", tc.in, ref)
		}
		back, err := ParseFieldRef(ref.String())
		if err != nil || back != ref {
			t.Errorf("round trip of %q via %q: %+v, %v", tc.in, ref.String(), back, err)
		}
	}
	bad := []struct {
		in  string
		pos int
		msg string
	}{
		{"", 0, "expected a field name"},
		{"ip.src == 1.2.3.4", 7, "unexpected '=='"},
		{"nope", 0, "unknown field"},
		{"http.request.headers", 0, "requires an index"},
		{`ip.src["a"]`, 6, "not a map"},
		{"1.2.3.4", 0, "expected a field name"},
		{"$list", 0, "expected a field name"},
		{`http.request.headers["a"] x`, 26, "unexpected identifier"},
		{`"x`, 0, "unterminated"},
		{strings.Repeat("a", MaxExprLen+1), MaxExprLen, "longer than"},
	}
	for _, tc := range bad {
		_, err := ParseFieldRef(tc.in)
		wantError(t, tc.in, err, tc.pos, tc.msg)
	}
}

func TestQuoteRoundTrip(t *testing.T) {
	for _, s := range []string{"", "plain", `q"uote`, `back\slash`, "nl\ntab\t", "\x00\x1f\x7f\xff", "héllo"} {
		toks, err := lex(quote(s))
		if err != nil || len(toks) != 2 || toks[0].kind != tString || toks[0].text != s {
			t.Errorf("quote(%q) = %s does not lex back: %v %v", s, quote(s), toks, err)
		}
	}
}

func TestCanonical(t *testing.T) {
	same := [][2]string{
		{`http.host == "a" and ssl`, `(http.host=="a")&&(ssl)`},
		{`ip.src in {10.0.0.0/8 1.2.3.4}`, `ip.src in {1.2.3.4, 10.0.0.1/8}`},
		{`http.request.headers["X-A"] == "1"`, `http.request.headers["x-a"] == "1"`},
		{`not ssl or bot.score > 3`, `!ssl || (bot.score > 3)`},
		{`ip.src == ::ffff:1.2.3.4`, `ip.src == 1.2.3.4`},
		{`http.host in $names`, `http.host  in  $names`},
	}
	for _, pair := range same {
		a, b := mustCompile(t, pair[0]), mustCompile(t, pair[1])
		if a.canon != b.canon {
			t.Errorf("canon differs:\n%s -> %s\n%s -> %s", pair[0], a.canon, pair[1], b.canon)
		}
	}
	diff := [][2]string{
		{`http.host == "a"`, `http.host == "b"`},
		{`ssl and bot.verified`, `ssl or bot.verified`},
		{`http.request.headers["a"] == "1"`, `http.request.cookies["a"] == "1"`},
	}
	for _, pair := range diff {
		if mustCompile(t, pair[0]).canon == mustCompile(t, pair[1]).canon {
			t.Errorf("canon equal for %q and %q", pair[0], pair[1])
		}
	}
}
