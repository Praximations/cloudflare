package policy

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func testSets(t testing.TB) Sets {
	t.Helper()
	bad, err := NewIPSet([]string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	names, err := NewStringSet([]string{"alpha", "beta"})
	if err != nil {
		t.Fatal(err)
	}
	return Sets{"bad_ips": bad, "names": names, "good_ips": bad, "countries": names}
}

func evalTri(t *testing.T, expr string, env Env) Tri {
	t.Helper()
	p := mustCompile(t, expr)
	b := &Budget{Steps: p.Cost()}
	got, err := p.EvalTri(env, testSets(t), b)
	if err != nil {
		t.Fatalf("EvalTri(%q): %v", expr, err)
	}
	if b.Steps < 0 {
		t.Fatalf("budget went negative: %d", b.Steps)
	}
	ok, err := p.Eval(env, testSets(t), nil)
	if err != nil || ok != (got == True) {
		t.Fatalf("Eval(%q) = %v, %v; EvalTri = %v", expr, ok, err, got)
	}
	return got
}

var baseEnv = StaticEnv{
	"http.host":                         StringValue("www.example.com"),
	"http.method":                       StringValue("POST"),
	"http.scheme":                       StringValue("https"),
	"http.version":                      StringValue("HTTP/1.1"),
	"http.path":                         StringValue("/api/v2/users"),
	"http.path.raw":                     StringValue("/api/./v2//users"),
	"http.query":                        StringValue("q=%3Cscript%3E+x&id=7"),
	"http.uri":                          StringValue("/api/v2/users?q=%3Cscript%3E+x&id=7"),
	"http.user_agent":                   StringValue("Mozilla/5.0 CURL"),
	"http.referer":                      StringValue(""),
	"http.cookie":                       StringValue("session=abc; theme=dark"),
	`http.request.headers["x-api-key"]`: StringValue("k1"),
	`http.request.headers["accept"]`:    StringValue("text/html, application/json"),
	`http.request.cookies["session"]`:   StringValue("abc"),
	`http.request.args["id"]`:           StringValue("7"),
	"http.request.content_type":         StringValue("application/json"),
	"http.request.content_length":       IntValue(42),
	"http.request.body":                 StringValue(`{"a":"union select"}`),
	"ip.src":                            IPValue(netip.MustParseAddr("10.1.2.3")),
	"ip.src.country":                    StringValue("DE"),
	"ssl":                               BoolValue(true),
	"tls.version":                       StringValue("TLSv1.3"),
	"zone.name":                         StringValue("example.com"),
	"bot.score":                         IntValue(12),
	"bot.verified":                      BoolValue(false),
	"auth.valid":                        BoolValue(true),
	"auth.method":                       StringValue("jwt"),
	`auth.claims["groups"]`:             StringValue("admins, devs"),
	// tls.client.*, bot.cleared, auth.subject: unknown
}

func TestOperatorsAndFunctions(t *testing.T) {
	tests := []struct {
		expr string
		want Tri
	}{
		// equality / ordering
		{`http.host == "www.example.com"`, True},
		{`http.host == "WWW.example.com"`, False},
		{`http.host != "x"`, True},
		{`http.method == "POST" && http.scheme == "https"`, True},
		{`http.request.content_length == 42`, True},
		{`http.request.content_length != 42`, False},
		{`http.request.content_length < 43 and http.request.content_length <= 42`, True},
		{`http.request.content_length > 42 or http.request.content_length >= 43`, False},
		{`bot.score >= -5`, True},
		{`ssl == true`, True},
		{`ssl != true`, False},
		{`bot.verified == false`, True},
		{`ip.src == 10.1.2.3`, True},
		{`ip.src == ::ffff:10.1.2.3`, True},
		{`ip.src != 10.1.2.4`, True},
		// string operators (case-sensitive, byte-wise)
		{`http.path contains "/v2/"`, True},
		{`http.path contains "/V2/"`, False},
		{`http.path starts_with "/api"`, True},
		{`http.path starts_with "api"`, False},
		{`http.path ends_with "users"`, True},
		{`http.path ends_with "/"`, False},
		{`http.referer == ""`, True},
		{`http.referer contains ""`, True},
		{`http.path.raw contains "//"`, True},
		// regex (RE2, unanchored)
		{`http.path matches "^/api/v[0-9]+/"`, True},
		{`http.path matches "v[0-9]"`, True},
		{`http.path matches "^v[0-9]"`, False},
		{`http.user_agent matches "(?i)curl|wget"`, True},
		{`http.user_agent matches "curl"`, False},
		{`http.request.body matches "union\\s+select"`, True},
		// maps
		{`http.request.headers["x-api-key"] == "k1"`, True},
		{`http.request.headers["X-API-KEY"] == "k1"`, True},
		{`http.request.headers["accept"] contains "json"`, True},
		{`http.request.cookies["session"] == "abc"`, True},
		{`http.request.args["id"] == "7"`, True},
		{`auth.claims["groups"] contains "admins"`, True},
		// functions
		{`lower(http.user_agent) contains "curl"`, True},
		{`upper(http.host) == "WWW.EXAMPLE.COM"`, True},
		{`len(http.host) == 15`, True},
		{`len(http.referer) == 0`, True},
		{`url_decode(http.query) contains "<script> x"`, True},
		{`lower(upper(http.path)) == http.path`, True},
		{`known(http.host)`, True},
		{`known(tls.client.subject)`, False},
		{`not known(bot.cleared)`, True},
		{`known(http.request.headers["x-api-key"])`, True},
		{`known(http.request.headers["missing"])`, False},
		// sets
		{`http.method in {"GET" "POST"}`, True},
		{`http.method in {"get" "post"}`, False},
		{`http.request.content_length in {1 42}`, True},
		{`http.request.content_length in {1 43}`, False},
		{`ip.src in {10.0.0.0/8}`, True},
		{`ip.src in {10.1.2.3}`, True},
		{`ip.src in {11.0.0.0/8 2001:db8::/32}`, False},
		{`ip.src in $bad_ips`, True},
		{`http.host in $names`, False},
		{`"alpha" in $names`, True},
		// logic and precedence
		{`not ssl and ssl`, False},
		{`not (ssl and false)`, True},
		{`ssl or bot.verified and false`, True},
		{`(ssl or bot.verified) and false`, False},
		{`!bot.verified && ssl || false`, True},
		{`not http.host == "x"`, True},
		{`not ip.src in $bad_ips`, False},
		{`(http.scheme == "https") == ssl`, True},
		// literals only
		{`true`, True},
		{`1 < 2 and "a" != "b"`, True},
	}
	for _, tc := range tests {
		if got := evalTri(t, tc.expr, baseEnv); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestStringFunctions(t *testing.T) {
	tests := []struct {
		f      func(string) string
		in, ex string
	}{
		{asciiLower, "ABC-xyz", "abc-xyz"},
		{asciiLower, "abc", "abc"},
		{asciiLower, "ÄBC\xff", "Äbc\xff"}, // non-ASCII bytes unchanged, length preserved
		{asciiUpper, "abc-XYZ", "ABC-XYZ"},
		{asciiUpper, "ABC", "ABC"},
		{asciiUpper, "äbc", "äBC"},
		{urlDecode, "a%41%2fb+c", "aA/b c"},
		{urlDecode, "plain", "plain"},
		{urlDecode, "%zz%4%", "%zz%4%"},
		{urlDecode, "%252e", "%2e"}, // single pass
		{urlDecode, "%E2%82%AC", "€"},
		{urlDecode, "%", "%"},
		{urlDecode, "%4", "%4"},
		{urlDecode, "+%20", "  "},
	}
	for _, tc := range tests {
		if got := tc.f(tc.in); got != tc.ex {
			t.Errorf("f(%q) = %q, want %q", tc.in, got, tc.ex)
		}
		if len(tc.f(tc.in)) > len(tc.in) {
			t.Errorf("f(%q) grew", tc.in)
		}
	}
	if got := evalTri(t, `len("héllo") == 6`, nil); got != True {
		t.Error("len counts bytes")
	}
}

// Kleene truth tables over two Bool signals with true/false/unknown values.
func TestThreeValuedLogic(t *testing.T) {
	vals := map[Tri]Value{True: BoolValue(true), False: BoolValue(false), Unknown: UnknownValue(TBool)}
	T, F, U := True, False, Unknown
	and := map[[2]Tri]Tri{
		{T, T}: T, {T, F}: F, {T, U}: U,
		{F, T}: F, {F, F}: F, {F, U}: F,
		{U, T}: U, {U, F}: F, {U, U}: U,
	}
	or := map[[2]Tri]Tri{
		{T, T}: T, {T, F}: T, {T, U}: T,
		{F, T}: T, {F, F}: F, {F, U}: U,
		{U, T}: T, {U, F}: U, {U, U}: U,
	}
	eq := map[[2]Tri]Tri{
		{T, T}: T, {T, F}: F, {T, U}: U,
		{F, T}: F, {F, F}: T, {F, U}: U,
		{U, T}: U, {U, F}: U, {U, U}: U,
	}
	for in, want := range and {
		env := StaticEnv{"bot.verified": vals[in[0]], "auth.valid": vals[in[1]]}
		if got := evalTri(t, `bot.verified and auth.valid`, env); got != want {
			t.Errorf("%v and %v = %v, want %v", in[0], in[1], got, want)
		}
		if got := evalTri(t, `bot.verified && auth.valid && bot.verified`, env); got != want {
			t.Errorf("n-ary %v and %v = %v, want %v", in[0], in[1], got, want)
		}
		if got := evalTri(t, `bot.verified or auth.valid`, env); got != or[in] {
			t.Errorf("%v or %v = %v, want %v", in[0], in[1], got, or[in])
		}
		if got := evalTri(t, `bot.verified == auth.valid`, env); got != eq[in] {
			t.Errorf("%v == %v = %v, want %v", in[0], in[1], got, eq[in])
		}
		wantNe := eq[in].not()
		if got := evalTri(t, `bot.verified != auth.valid`, env); got != wantNe {
			t.Errorf("%v != %v = %v, want %v", in[0], in[1], got, wantNe)
		}
		// De Morgan holds in Kleene logic.
		if a, b := evalTri(t, `not (bot.verified and auth.valid)`, env), evalTri(t, `not bot.verified or not auth.valid`, env); a != b {
			t.Errorf("De Morgan fails for %v, %v: %v vs %v", in[0], in[1], a, b)
		}
	}
	for in, want := range map[Tri]Tri{T: F, F: T, U: U} {
		env := StaticEnv{"bot.verified": vals[in]}
		if got := evalTri(t, `not bot.verified`, env); got != want {
			t.Errorf("not %v = %v, want %v", in, got, want)
		}
		if got := evalTri(t, `!!bot.verified`, env); got != in {
			t.Errorf("not not %v = %v", in, got)
		}
		wantKnown := triOf(in != U)
		if got := evalTri(t, `known(bot.verified)`, env); got != wantKnown {
			t.Errorf("known(%v) = %v", in, got)
		}
		if got := evalTri(t, `not known(bot.verified)`, env); got != wantKnown.not() {
			t.Errorf("not known(%v) = %v", in, got)
		}
		// The idiom for "unknown counts as a match": not known(x) or x.
		if got := evalTri(t, `not known(bot.verified) or bot.verified`, env); got != triOf(in != F) {
			t.Errorf("unknown-as-true idiom for %v = %v", in, got)
		}
	}

	// Every comparison and function propagates unknown.
	unknownCases := []string{
		`bot.score > 10`, `bot.score == 10`, `bot.score != 10`, `bot.score in {1 2}`,
		`tls.client.subject == "x"`, `tls.client.subject != "x"`, `tls.client.subject contains "x"`,
		`tls.client.subject starts_with "x"`, `tls.client.subject ends_with "x"`,
		`tls.client.subject matches "x"`, `tls.client.subject in {"x"}`, `tls.client.subject in $names`,
		`lower(tls.client.subject) == "x"`, `upper(tls.client.subject) == "x"`,
		`url_decode(tls.client.subject) == "x"`, `len(tls.client.subject) > 0`,
		`ip.src == 1.2.3.4`, `ip.src in {1.2.3.4}`, `ip.src in $bad_ips`, `not ip.src in $bad_ips`,
		`tls.client.verified`, `not tls.client.verified`, `tls.client.verified == true`,
		`"x" == tls.client.subject`, `http.request.body contains "a"`,
	}
	for _, expr := range unknownCases {
		if got := evalTri(t, expr, StaticEnv{}); got != Unknown {
			t.Errorf("%s with unknown inputs = %v, want unknown", expr, got)
		}
	}
	// Unknown never matches, even negated.
	p := mustCompile(t, `not bot.score > 10`)
	if ok, err := p.Eval(StaticEnv{}, nil, nil); ok || err != nil {
		t.Errorf("Eval of unknown = %v, %v", ok, err)
	}
}

func TestEnvContract(t *testing.T) {
	long := strings.Repeat("a", 300) + "TAIL"
	tests := []struct {
		name string
		expr string
		env  StaticEnv
		want Tri
	}{
		{"wrong type is unknown", `http.host == "x"`, StaticEnv{"http.host": IntValue(1)}, Unknown},
		{"wrong type for known()", `known(http.host)`, StaticEnv{"http.host": BoolValue(true)}, False},
		{"untyped value takes field type", `http.host == "x"`, StaticEnv{"http.host": {Str: "x", Known: true}}, True},
		{"untyped int", `bot.score == 7`, StaticEnv{"bot.score": {Int: 7, Known: true}}, True},
		{"known=false ignores members", `http.host == "x"`, StaticEnv{"http.host": {Type: TString, Str: "x"}}, Unknown},
		{"invalid IP is unknown", `known(ip.src)`, StaticEnv{"ip.src": {Type: TIP, Known: true}}, False},
		{"IPValue of invalid is unknown", `known(ip.src)`, StaticEnv{"ip.src": IPValue(netip.Addr{})}, False},
		{"mapped IP is unmapped", `ip.src == 192.0.2.1`, StaticEnv{"ip.src": IPValue(netip.MustParseAddr("::ffff:192.0.2.1"))}, True},
		{"zone is stripped", `ip.src == fe80::1`, StaticEnv{"ip.src": IPValue(netip.MustParseAddr("fe80::1%eth0"))}, True},
		{"over-long string truncated", `http.host ends_with "TAIL"`, StaticEnv{"http.host": StringValue(long)}, False},
		{"truncated to MaxLen", `len(http.host) == 255`, StaticEnv{"http.host": StringValue(long)}, True},
		{"nil env value missing", `known(http.host)`, StaticEnv{}, False},
	}
	for _, tc := range tests {
		if got := evalTri(t, tc.expr, tc.env); got != tc.want {
			t.Errorf("%s: %s = %v, want %v", tc.name, tc.expr, got, tc.want)
		}
	}
	// A nil Env answers everything as unknown.
	p := mustCompile(t, `known(http.host) or http.host == "x"`)
	if got, err := p.EvalTri(nil, nil, nil); got != Unknown || err != nil { // false or unknown
		t.Errorf("nil env: %v, %v", got, err)
	}
}

type countingEnv struct {
	StaticEnv
	calls map[string]int
}

func (e *countingEnv) Get(ref FieldRef) Value {
	e.calls[ref.String()]++
	return e.StaticEnv.Get(ref)
}

func TestLazyEnv(t *testing.T) {
	env := &countingEnv{StaticEnv: baseEnv, calls: map[string]int{}}
	p := mustCompile(t, `ssl or http.request.body contains "x" or bot.score > 1`)
	if ok, err := p.Eval(env, nil, nil); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if env.calls["ssl"] != 1 || env.calls["http.request.body"] != 0 || env.calls["bot.score"] != 0 {
		t.Errorf("or did not short-circuit lazily: %v", env.calls)
	}
	env.calls = map[string]int{}
	p = mustCompile(t, `bot.verified and http.request.body contains "x"`)
	if ok, err := p.Eval(env, nil, nil); ok || err != nil {
		t.Fatal(ok, err)
	}
	if env.calls["http.request.body"] != 0 {
		t.Errorf("and did not short-circuit on false: %v", env.calls)
	}
	env.calls = map[string]int{}
	p = mustCompile(t, `http.request.headers["X-Api-Key"] == "k1"`)
	if ok, _ := p.Eval(env, nil, nil); !ok || env.calls[`http.request.headers["x-api-key"]`] != 1 {
		t.Errorf("map lookup: %v %v", ok, env.calls)
	}
}

func TestBudget(t *testing.T) {
	p := mustCompile(t, `ssl and http.host == "www.example.com" and ip.src in $bad_ips`)
	sets := testSets(t)

	// Exactly the static cost always suffices.
	b := &Budget{Steps: p.Cost()}
	if ok, err := p.Eval(baseEnv, sets, b); !ok || err != nil {
		t.Fatalf("Eval with Cost() budget: %v, %v", ok, err)
	}
	used := p.Cost() - b.Steps
	if used <= 0 || used > p.Cost() {
		t.Fatalf("used %d steps of %d", used, p.Cost())
	}

	// One step fewer than actually used fails with ErrBudget. The charge
	// that failed is not taken: b keeps what was left before it (less
	// than it started with, as earlier charges were taken).
	b = &Budget{Steps: used - 1}
	ok, err := p.Eval(baseEnv, sets, b)
	if ok || !errors.Is(err, ErrBudget) || b.Steps < 0 || b.Steps >= used-1 {
		t.Fatalf("short budget: %v, %v, steps %d", ok, err, b.Steps)
	}
	if tri, err := p.EvalTri(baseEnv, sets, &Budget{Steps: used - 1}); tri != Unknown || !errors.Is(err, ErrBudget) {
		t.Fatalf("EvalTri short budget: %v, %v", tri, err)
	}
	for _, steps := range []int{0, -10} {
		if _, err := p.Eval(baseEnv, sets, &Budget{Steps: steps}); !errors.Is(err, ErrBudget) {
			t.Errorf("budget %d: %v", steps, err)
		}
	}

	// A budget is shared across evaluations (one per phase).
	shared := &Budget{Steps: 3*used - 1}
	for i := range 3 {
		_, err := p.Eval(baseEnv, sets, shared)
		if (i < 2) != (err == nil) {
			t.Fatalf("shared eval %d: %v (steps %d)", i, err, shared.Steps)
		}
	}

	// Budget exhaustion mid-expression: a regex over a long body.
	rp := mustCompile(t, `http.request.body matches "x+y"`)
	env := StaticEnv{"http.request.body": StringValue(strings.Repeat("x", 16384))}
	if _, err := rp.Eval(env, nil, &Budget{Steps: 200}); !errors.Is(err, ErrBudget) {
		t.Errorf("regex budget: %v", err)
	}
	if _, err := rp.Eval(env, nil, &Budget{Steps: rp.Cost()}); err != nil {
		t.Errorf("regex within static cost: %v", err)
	}
}

func TestMissingList(t *testing.T) {
	p := mustCompile(t, `false and ip.src in $bad_ips`)
	for _, sets := range []Sets{nil, {}, {"bad_ips": nil}} {
		ok, err := p.Eval(baseEnv, sets, nil)
		if ok || !errors.Is(err, ErrMissingList) || !strings.Contains(err.Error(), "$bad_ips") {
			t.Errorf("sets %v: %v, %v", sets, ok, err)
		}
	}
}

type panicEnv struct{}

func (panicEnv) Get(FieldRef) Value { panic("env exploded") }

type wrongKindSet struct{}

func (wrongKindSet) ContainsString(string) bool { return true }
func (wrongKindSet) ContainsIP(netip.Addr) bool { return false }

func TestEvalRobustness(t *testing.T) {
	p := mustCompile(t, `http.host == "a"`)
	tri, err := p.EvalTri(panicEnv{}, nil, nil)
	if tri != Unknown || !errors.Is(err, ErrInternal) || !strings.Contains(err.Error(), "env exploded") {
		t.Errorf("panicking env: %v, %v", tri, err)
	}
	// The pooled state is reset after a panic.
	if ok, err := p.Eval(StaticEnv{"http.host": StringValue("a")}, nil, nil); !ok || err != nil {
		t.Errorf("after panic: %v, %v", ok, err)
	}
	var nilProg *Program
	if _, err := nilProg.Eval(nil, nil, nil); err == nil {
		t.Error("nil program should fail")
	}
	// A list of the wrong kind simply does not match.
	ip := mustCompile(t, `ip.src in $bad_ips`)
	if ok, err := ip.Eval(baseEnv, Sets{"bad_ips": wrongKindSet{}}, nil); ok || err != nil {
		t.Errorf("wrong kind set: %v, %v", ok, err)
	}
}

func TestConcurrentEval(t *testing.T) {
	p := mustCompile(t, `http.host in {"www.example.com"} and ip.src in $bad_ips and http.path matches "^/api" and lower(http.user_agent) contains "curl"`)
	sets := testSets(t)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				b := &Budget{Steps: p.Cost()}
				if ok, err := p.Eval(baseEnv, sets, b); !ok || err != nil {
					t.Errorf("concurrent eval: %v %v", ok, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
