package policy

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"
)

// exprGen generates random well-typed expressions.
type exprGen struct{ r *rand.Rand }

var (
	genStrFields = []string{
		"http.host", "http.method", "http.path", "http.uri", "http.user_agent", "http.query",
		`http.request.headers["x-a"]`, `http.request.cookies["s"]`, `http.request.args["q"]`,
		`auth.claims["g"]`, "tls.client.subject", "ip.src.country", "auth.method", "http.request.body",
	}
	genIntFields  = []string{"bot.score", "http.request.content_length"}
	genBoolFields = []string{"ssl", "bot.verified", "auth.valid", "tls.client.verified", "bot.cleared"}
	genStrLits    = []string{`""`, `"a"`, `"A%41+b"`, `"/api"`, `"curl"`, `"x\ty\x00"`, `"` + strings.Repeat("ab", 100) + `"`}
	genPatterns   = []string{`"a+b"`, `"(?i)curl"`, `"^/api/v[0-9]+"`, `"[a-z]{20}$"`, `"%4"`}
	genStrSets    = []string{`{"a" "b"}`, `{"" "/api" "curl"}`}
	genIntSets    = []string{`{1 2 3}`, `{-1 0 42 99}`}
	genIPSets     = []string{`{10.0.0.0/8}`, `{192.0.2.1 2001:db8::/32 10.1.0.0/16}`, `{0.0.0.0/0 ::/0}`}
)

func (g *exprGen) pick(xs []string) string { return xs[g.r.IntN(len(xs))] }

func (g *exprGen) boolExpr(d int) string {
	if d <= 0 {
		switch g.r.IntN(4) {
		case 0:
			return g.pick(genBoolFields)
		case 1:
			return "known(" + g.pick(append(append([]string{}, genBoolFields...), genStrFields...)) + ")"
		case 2:
			return g.pick([]string{"true", "false"})
		default:
			return g.strExpr(0) + " == " + g.strExpr(0)
		}
	}
	switch g.r.IntN(13) {
	case 0:
		return "not " + g.boolExpr(d-1)
	case 1, 2:
		n := 2 + g.r.IntN(3)
		parts := make([]string, n)
		for i := range parts {
			parts[i] = g.boolExpr(d - 1)
		}
		return "(" + strings.Join(parts, g.pick([]string{" and ", " or ", " && ", " || "})) + ")"
	case 3:
		return g.strExpr(d-1) + " " + g.pick([]string{"==", "!=", "contains", "starts_with", "ends_with"}) + " " + g.strExpr(d-1)
	case 4:
		return g.intExpr(d-1) + " " + g.pick([]string{"==", "!=", "<", "<=", ">", ">="}) + " " + g.intExpr(d-1)
	case 5:
		return g.strExpr(d-1) + " matches " + g.pick(genPatterns)
	case 6:
		return g.strExpr(d-1) + " in " + g.pick(genStrSets)
	case 7:
		return g.intExpr(d-1) + " in " + g.pick(genIntSets)
	case 8:
		return "ip.src in " + g.pick(genIPSets)
	case 9:
		return "ip.src in $bad_ips"
	case 10:
		return g.strExpr(d-1) + " in $names"
	case 11:
		return "ip.src " + g.pick([]string{"==", "!="}) + " " + g.pick([]string{"10.1.2.3", "2001:db8::1", "::ffff:192.0.2.1"})
	default:
		return "(" + g.boolExpr(d-1) + ") " + g.pick([]string{"==", "!="}) + " " + g.pick(genBoolFields)
	}
}

func (g *exprGen) strExpr(d int) string {
	if d <= 0 || g.r.IntN(3) == 0 {
		if g.r.IntN(3) == 0 {
			return g.pick(genStrLits)
		}
		return g.pick(genStrFields)
	}
	return g.pick([]string{"lower", "upper", "url_decode"}) + "(" + g.strExpr(d-1) + ")"
}

func (g *exprGen) intExpr(d int) string {
	switch g.r.IntN(4) {
	case 0:
		return fmt.Sprint(g.r.IntN(120) - 10)
	case 1:
		return "len(" + g.strExpr(d) + ")"
	default:
		return g.pick(genIntFields)
	}
}

// randEnv answers fields with random values, memoised per reference so a
// request's values are stable across evaluations. Some values are unknown,
// wrongly typed, or longer than the field's MaxLen.
type randEnv struct {
	r    *rand.Rand
	memo map[string]Value
}

var strPool = func() map[int][]string {
	r := rand.New(rand.NewPCG(7, 7))
	const alphabet = "aAbB%+/41xyz-cuRL\x00\xff"
	pool := map[int][]string{}
	for _, n := range []int{0, 1, 5, 63, 64, 65, 255, 256, 300, 2048, 8192, 8300, 16384, 16500} {
		for range 3 {
			b := make([]byte, n)
			for i := range b {
				b[i] = alphabet[r.IntN(len(alphabet))]
			}
			pool[n] = append(pool[n], string(b))
		}
	}
	return pool
}()

var strPoolSizes = []int{0, 1, 5, 63, 64, 65, 255, 256, 300, 2048, 8192, 8300, 16384, 16500}

var ipPool = []netip.Addr{
	netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:10.9.9.9"),
	netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("8.8.8.8"),
}

func (e *randEnv) Get(ref FieldRef) Value {
	k := ref.String()
	if v, ok := e.memo[k]; ok {
		return v
	}
	var v Value
	switch e.r.IntN(20) {
	case 0, 1, 2:
		v = UnknownValue(ref.Field.Type)
	case 3:
		v = IntValue(7) // wrong type for most fields
	default:
		switch ref.Field.Type {
		case TString:
			v = StringValue(e.pickStr())
		case TInt:
			v = IntValue(int64(e.r.IntN(130) - 20))
		case TBool:
			v = BoolValue(e.r.IntN(2) == 0)
		case TIP:
			v = IPValue(ipPool[e.r.IntN(len(ipPool))])
		}
	}
	e.memo[k] = v
	return v
}

func (e *randEnv) pickStr() string {
	switch e.r.IntN(6) {
	case 0:
		return "/api/v2/curl"
	case 1:
		return "a"
	}
	p := strPool[strPoolSizes[e.r.IntN(len(strPoolSizes))]]
	return p[e.r.IntN(len(p))]
}

// TestRuntimeWithinStaticCost is the H6 property: for random well-typed
// expressions and random request values, evaluation never needs more steps
// than the static cost, the budget accounting is exact, and the Kleene
// negation of an expression evaluates to the negated result.
func TestRuntimeWithinStaticCost(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	g := &exprGen{r: r}
	sets := testSets(t)
	iters := 1500
	if testing.Short() {
		iters = 200
	}
	compiled, maxUsed := 0, 0
	for i := range iters {
		src := g.boolExpr(1 + r.IntN(4))
		p, err := Compile(src, testLists)
		if err != nil {
			var pe *Error
			if !errors.As(err, &pe) || !strings.Contains(pe.Msg, "limit") && !strings.Contains(pe.Msg, "more than") {
				t.Fatalf("generated expression failed to compile: %v\n%s", err, FormatError(src, err))
			}
			continue
		}
		compiled++
		neg, negErr := Compile("not ("+src+")", testLists)
		for j := range 10 {
			env := &randEnv{r: rand.New(rand.NewPCG(uint64(i), uint64(j))), memo: map[string]Value{}}
			b := &Budget{Steps: p.Cost()}
			res, err := p.EvalTri(env, sets, b)
			if err != nil {
				t.Fatalf("%s: eval with static budget %d failed: %v", src, p.Cost(), err)
			}
			used := p.Cost() - b.Steps
			if used < 1 || used > p.Cost() {
				t.Fatalf("%s: used %d steps, static cost %d", src, used, p.Cost())
			}
			maxUsed = max(maxUsed, used)
			// Accounting is exact: the same request with exactly `used`
			// steps succeeds, with one step fewer it fails.
			if again, err := p.EvalTri(env, sets, &Budget{Steps: used}); err != nil || again != res {
				t.Fatalf("%s: re-eval with %d steps = %v, %v (first %v)", src, used, again, err, res)
			}
			if _, err := p.EvalTri(env, sets, &Budget{Steps: used - 1}); !errors.Is(err, ErrBudget) {
				t.Fatalf("%s: eval with %d steps should exhaust the budget, got %v", src, used-1, err)
			}
			if c, ok := p.Constant(); ok && c != res {
				t.Fatalf("%s: constant %v but evaluated to %v", src, c, res)
			}
			if negErr == nil {
				if nres, err := neg.EvalTri(env, sets, nil); err != nil || nres != res.not() {
					t.Fatalf("not (%s) = %v, %v; want %v", src, nres, err, res.not())
				}
			}
		}
	}
	if compiled < iters*3/4 {
		t.Errorf("only %d of %d generated expressions compiled", compiled, iters)
	}
	t.Logf("%d programs compiled, max steps used %d", compiled, maxUsed)
}
