package policy

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
)

// Options parameterises Compile.
type Options struct {
	// Lists maps list names usable as $name to their kind: ListIP or
	// ListString. Referencing a list not present here is a compile error.
	Lists map[string]string
	// Stored compiles a rule already accepted (stored by the control
	// plane, or published to the edge) rather than one being written: a
	// regex may then have up to MaxStoredRegexInsts instructions instead
	// of MaxRegexInsts, so that rules stored under earlier limits keep
	// compiling. Validation of a write leaves it false.
	Stored bool
}

// Program is a compiled, type-checked expression. It is immutable and safe
// for concurrent use.
type Program struct {
	src     string
	root    triFn
	cost    int
	driver  CostDriver
	insts   int
	fields  []string
	lists   []string
	canon   string
	konst   Tri
	isConst bool
}

// Source returns the expression the program was compiled from.
func (p *Program) Source() string { return p.src }

// Cost returns the static upper bound on the cost units one evaluation
// charges (see the Cost section of the package documentation: one unit is
// about one regex NFA step, a few nanoseconds of CPU).
func (p *Program) Cost() int { return p.cost }

// CostDriver returns the operation contributing most to the program's
// static cost (the zero CostDriver when no operation's cost depends on an
// input length), for explaining a cost to the rule's author.
func (p *Program) CostDriver() CostDriver { return p.driver }

// RegexInsts returns the instruction count of the program's largest
// regex (0 when it has none). Over MaxRegexInsts only for a program
// compiled with Options.Stored.
func (p *Program) RegexInsts() int { return p.insts }

// CostDriver is one operation of a program whose static cost scales with
// the length of an operand.
type CostDriver struct {
	// Op is the operator or function: "matches", "contains", "==", "!=",
	// "starts_with", "ends_with", "in" (a set or $list lookup), "lower",
	// "upper" or "url_decode".
	Op string
	// Field is the field reference the length bound comes from (for
	// example http.request.body or http.request.headers["x-a"]), or ""
	// when it comes from literals only.
	Field string
	// MaxLen is the length bound in bytes the operation is priced at (the
	// field's MaxLen, plus the other operand's length for a comparison).
	MaxLen int
	// Insts is the size of the regex program (matches only).
	Insts int
	// Weight is what the regex is charged per input byte (matches only):
	// its instructions, a character class counting 2 or 3 by the cost of
	// its lookup (see regexWeight).
	Weight int
	// Scan is the part of Cost that scans the input for the regex's
	// required literals before it runs (matches with a prefilter; 0
	// otherwise).
	Scan int
	// Cost is the operation's static cost in units.
	Cost int
}

// String describes d for an error message, e.g. "matches over
// http.request.body (up to 16384 bytes, a regex of 15 instructions,
// charged per instruction per byte): 245775 units".
func (d CostDriver) String() string {
	if d.Op == "" {
		return "no operation depends on an input's length"
	}
	what := d.Op
	if d.Field != "" {
		what += " over " + d.Field
	}
	scan := ""
	if d.Scan > 0 {
		scan = fmt.Sprintf(", and %d units to scan for its literals first", d.Scan)
	}
	switch {
	case d.Insts > 0 && d.Weight > d.Insts:
		return fmt.Sprintf("%s (up to %d bytes, a regex of %d instructions weighing %d with its character classes, charged per weight per byte%s): %d units",
			what, d.MaxLen, d.Insts, d.Weight, scan, d.Cost)
	case d.Insts > 0:
		return fmt.Sprintf("%s (up to %d bytes, a regex of %d instructions, charged per instruction per byte%s): %d units", what, d.MaxLen, d.Insts, scan, d.Cost)
	}
	return fmt.Sprintf("%s (up to %d bytes): %d units", what, d.MaxLen, d.Cost)
}

// Fields returns the names of the fields the expression references, sorted
// and deduplicated (map fields without their keys).
func (p *Program) Fields() []string { return slices.Clone(p.fields) }

// Lists returns the names of the $lists the expression references, sorted
// and deduplicated. Eval fails unless every one is present in Sets.
func (p *Program) Lists() []string { return slices.Clone(p.lists) }

// Constant reports whether the expression evaluates to the same truth value
// for every request (e.g. `true`, `1 == 1`, `http.host == "a" or true`), and
// that value.
func (p *Program) Constant() (Tri, bool) { return p.konst, p.isConst }

// SumCost sums the static costs of programs (nil entries are skipped),
// saturating instead of overflowing.
func SumCost(progs ...*Program) int {
	total := 0
	for _, p := range progs {
		if p != nil {
			total = satAdd(total, p.cost)
		}
	}
	return total
}

// PhaseCost sums the static costs of a tenant phase's programs (SumCost)
// and fails if the sum exceeds MaxPhaseCost, the tenant limit. Managed
// rules have their own limit, MaxManagedPhaseCost.
func PhaseCost(progs ...*Program) (int, error) {
	total := SumCost(progs...)
	if total > MaxPhaseCost {
		return total, fmt.Errorf("policy: phase cost %d exceeds the limit of %d", total, MaxPhaseCost)
	}
	return total, nil
}

// Compile parses and type-checks expr. Syntax, type and limit errors are
// returned as *Error with the byte offset they refer to. The cost limits
// depend on the class of the rule (MaxRuleCost for tenant rules,
// MaxManagedRuleCost for managed ones) and are the caller's to apply:
// Compile does not refuse an expression for its cost. Compile never
// panics: an internal fault is recovered and reported as an *Error.
func Compile(expr string, o Options) (prog *Program, err error) {
	defer func() {
		if r := recover(); r != nil {
			prog, err = nil, errAt(0, "internal compiler error: %v", r)
		}
	}()
	root, err := parse(expr)
	if err != nil {
		return nil, err
	}
	c := &compiler{opts: o, fields: map[string]bool{}, lists: map[string]bool{}}
	ce, err := c.compile(root)
	if err != nil {
		return nil, err
	}
	if ce.typ != TBool {
		return nil, errAt(root.pos, "expression must be Bool, got %s", ce.typ)
	}
	var b strings.Builder
	canon(root, &b)
	return &Program{
		src:     expr,
		root:    ce.tri,
		cost:    ce.cost,
		driver:  c.driver,
		insts:   c.insts,
		fields:  sortedKeys(c.fields),
		lists:   sortedKeys(c.lists),
		canon:   b.String(),
		konst:   ce.konst,
		isConst: ce.isConst,
	}, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// ---- evaluation --------------------------------------------------------------

type state struct {
	env   Env
	sets  Sets
	steps int
	err   error
}

// charge consumes n steps; it fails (recording ErrBudget) when that would
// take the budget below zero, without consuming them: the work it would
// pay for is not done, so a caller sharing the budget between rules keeps
// what is left for the next rule.
func (s *state) charge(n int) bool {
	if s.err != nil {
		return false
	}
	if s.steps < n {
		s.err = ErrBudget
		return false
	}
	s.steps -= n
	return true
}

var statePool = sync.Pool{New: func() any { return new(state) }}

// Eval evaluates the program. It returns true only when the expression is
// true; false and unknown both give false. Errors: ErrBudget when b runs
// out, ErrMissingList (wrapped) when a referenced $list is absent from sets,
// ErrInternal (wrapped) if evaluation panicked (e.g. in the Env).
//
// b is shared and decremented by the units charged; a charge that fails
// with ErrBudget is not taken (its work is not done), so b keeps what was
// left before it. A nil b allows exactly Cost() steps, which always
// suffices. A nil env answers every field as unknown.
func (p *Program) Eval(env Env, sets Sets, b *Budget) (bool, error) {
	t, err := p.EvalTri(env, sets, b)
	return t == True && err == nil, err
}

// EvalTri is Eval returning the three-valued result (for traces). On error
// the result is Unknown.
func (p *Program) EvalTri(env Env, sets Sets, b *Budget) (res Tri, err error) {
	if p == nil || p.root == nil {
		return Unknown, errors.New("policy: nil program")
	}
	for _, name := range p.lists {
		if sets[name] == nil {
			return Unknown, fmt.Errorf("%w: $%s", ErrMissingList, name)
		}
	}
	s := statePool.Get().(*state)
	s.env, s.sets, s.steps, s.err = env, sets, p.cost, nil
	if env == nil {
		s.env = unknownEnv{}
	}
	if b != nil {
		s.steps = b.Steps
	}
	defer func() {
		if r := recover(); r != nil {
			res, err = Unknown, fmt.Errorf("%w: %v", ErrInternal, r)
		}
		if b != nil {
			b.Steps = s.steps
		}
		*s = state{}
		statePool.Put(s)
	}()
	res = p.root(s)
	if s.err != nil {
		return Unknown, s.err
	}
	return res, nil
}

// ---- compilation -------------------------------------------------------------

// Compiled sub-expressions are typed closures. Each returns ok=false (or
// Unknown) when its value is unknown or the budget ran out; the state's err
// distinguishes the two.
type (
	triFn func(*state) Tri
	strFn func(*state) (string, bool)
	intFn func(*state) (int64, bool)
	ipFn  func(*state) (netip.Addr, bool)
)

// cexpr is a compiled, typed sub-expression; the closure matching typ is set.
type cexpr struct {
	typ     Type
	tri     triFn
	str     strFn
	num     intFn
	ip      ipFn
	cost    int    // static cost bound
	maxLen  int    // TString: bound on the value's length
	src     string // TString: the field reference maxLen comes from ("" for literals)
	dyn     bool   // depends on the Env or on Sets
	konst   Tri    // TBool: value when isConst
	isConst bool
}

type compiler struct {
	opts    Options
	regexes int
	insts   int // instructions of the largest regex so far
	fields  map[string]bool
	lists   map[string]bool
	driver  CostDriver // the costliest length-dependent operation so far
}

// note records an operation whose cost depends on the length of operand
// src (maxLen bytes), keeping the costliest (the first of equals). insts,
// weight and scan describe a regex (0 for other operations).
func (c *compiler) note(op, src string, maxLen, insts, weight, scan, cost int) {
	if cost > c.driver.Cost {
		c.driver = CostDriver{Op: op, Field: src, MaxLen: maxLen, Insts: insts, Weight: weight, Scan: scan, Cost: cost}
	}
}

// longer returns the source of the longer of two String operands.
func longer(l, r cexpr) string {
	if r.maxLen > l.maxLen {
		return r.src
	}
	return l.src
}

// strCost is the cost of comparing or hashing n bytes (==, starts_with,
// ends_with, set and list lookups): vectorised, 64 bytes per unit.
func strCost(n int) int { return (n + 63) / 64 }

// scanCost is the cost of searching or rewriting n bytes (contains, lower,
// upper, url_decode): up to about 2ns per byte, two bytes per unit.
func scanCost(n int) int { return (n + 1) / 2 }

// regexCost is the cost of matching a program of weight w (regexWeight)
// against n bytes: w units per input position, the work bound of Go's NFA
// and backtracker, which may step every instruction at every position (the
// one-pass matcher does less).
func regexCost(w, n int) int { return satMul(w, n+1) }

// regexWeight is what one input position can cost a program, in units:
// one per instruction, except that a character class costs its lookup.
// Go's matchers test a rune against a class (an InstRune of several
// ranges) by a linear scan of up to four ranges and a binary search of
// more, so with every thread live a class of two to four ranges ([^x],
// \w) costs about twice a literal or a one-range class, and a larger one
// (\pL, [\pL\pN], (?i)\pL: hundreds of ranges) about three times
// (BenchmarkCostModel). A literal, a case-folded literal and a one-range
// class ([a-z]) count one, like the control instructions.
func regexWeight(prog *syntax.Prog) int {
	w := 0
	for i := range prog.Inst {
		in := &prog.Inst[i]
		switch {
		case in.Op != syntax.InstRune || len(in.Rune) <= 2:
			w++
		case len(in.Rune) <= 8:
			w += 2
		default:
			w += 3
		}
	}
	return w
}

// satAdd and satMul add and multiply non-negative costs, saturating at
// math.MaxInt instead of overflowing (int is 32 bits on some platforms).
func satAdd(a, b int) int {
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}

func satMul(a, b int) int {
	if a != 0 && b > math.MaxInt/a {
		return math.MaxInt
	}
	return a * b
}

// boolExpr builds a Bool cexpr and folds the value of env-independent
// expressions.
func boolExpr(tri triFn, cost int, dyn bool) cexpr {
	ce := cexpr{typ: TBool, tri: tri, cost: cost, dyn: dyn}
	if !dyn {
		s := &state{env: unknownEnv{}, steps: cost}
		if t := tri(s); s.err == nil {
			ce.konst, ce.isConst = t, true
		}
	}
	return ce
}

func (c *compiler) compile(n *node) (cexpr, error) {
	switch n.kind {
	case nLit:
		return litExpr(n.lit), nil
	case nField:
		return c.field(n), nil
	case nNot:
		return c.not(n)
	case nAnd, nOr:
		return c.logic(n)
	case nCmp:
		return c.cmp(n)
	case nIn:
		return c.in(n)
	case nCall:
		return c.call(n)
	}
	return cexpr{}, errAt(n.pos, "unexpected expression")
}

func (c *compiler) compileBool(n *node, what string) (cexpr, error) {
	ce, err := c.compile(n)
	if err != nil {
		return ce, err
	}
	if ce.typ != TBool {
		return ce, errAt(n.pos, "%s must be Bool, got %s", what, ce.typ)
	}
	return ce, nil
}

func litExpr(v Value) cexpr {
	switch v.Type {
	case TString:
		str := v.Str
		return cexpr{typ: TString, cost: 1, maxLen: len(str), str: func(s *state) (string, bool) {
			return str, s.charge(1)
		}}
	case TInt:
		n := v.Int
		return cexpr{typ: TInt, cost: 1, num: func(s *state) (int64, bool) {
			return n, s.charge(1)
		}}
	case TIP:
		a := v.IP
		return cexpr{typ: TIP, cost: 1, ip: func(s *state) (netip.Addr, bool) {
			return a, s.charge(1)
		}}
	}
	t := triOf(v.Bool)
	return boolExpr(func(s *state) Tri {
		if !s.charge(1) {
			return Unknown
		}
		return t
	}, 1, false)
}

// field compiles a field reference. The closures enforce the Env contract:
// a value of another type or an invalid IP is unknown, strings are
// truncated to MaxLen, IPs are unmapped and unzoned.
func (c *compiler) field(n *node) cexpr {
	f := n.field
	ref := FieldRef{Name: f.Name, Key: n.key, Field: f}
	cost := 1 + f.Cost
	typ := f.Type
	c.fields[f.Name] = true
	ce := cexpr{typ: typ, cost: cost, maxLen: f.MaxLen, dyn: true}
	switch typ {
	case TString:
		ce.src = ref.String()
		maxLen := f.MaxLen
		ce.str = func(s *state) (string, bool) {
			if !s.charge(cost) {
				return "", false
			}
			v := s.env.Get(ref)
			if !v.Known || (v.Type != TInvalid && v.Type != TString) {
				return "", false
			}
			if len(v.Str) > maxLen {
				return v.Str[:maxLen], true
			}
			return v.Str, true
		}
	case TInt:
		ce.num = func(s *state) (int64, bool) {
			if !s.charge(cost) {
				return 0, false
			}
			v := s.env.Get(ref)
			return v.Int, v.Known && (v.Type == TInvalid || v.Type == TInt)
		}
	case TBool:
		ce.tri = func(s *state) Tri {
			if !s.charge(cost) {
				return Unknown
			}
			v := s.env.Get(ref)
			if !v.Known || (v.Type != TInvalid && v.Type != TBool) {
				return Unknown
			}
			return triOf(v.Bool)
		}
	case TIP:
		ce.ip = func(s *state) (netip.Addr, bool) {
			if !s.charge(cost) {
				return netip.Addr{}, false
			}
			v := s.env.Get(ref)
			if !v.Known || (v.Type != TInvalid && v.Type != TIP) || !v.IP.IsValid() {
				return netip.Addr{}, false
			}
			return v.IP.Unmap().WithZone(""), true
		}
	}
	return ce
}

func (c *compiler) not(n *node) (cexpr, error) {
	k, err := c.compileBool(n.kids[0], "operand of 'not'")
	if err != nil {
		return k, err
	}
	kt := k.tri
	ce := boolExpr(func(s *state) Tri {
		if !s.charge(1) {
			return Unknown
		}
		return kt(s).not()
	}, 1+k.cost, k.dyn)
	if k.isConst {
		ce.konst, ce.isConst = k.konst.not(), true
	}
	return ce, nil
}

func (c *compiler) logic(n *node) (cexpr, error) {
	isAnd := n.kind == nAnd
	what := "operand of 'or'"
	if isAnd {
		what = "operand of 'and'"
	}
	kids := make([]triFn, len(n.kids))
	cost, dyn := 1, false
	// Kleene folding: a constant false (and) / true (or) operand decides
	// the result whatever the other operands are.
	decided := false
	for i, kn := range n.kids {
		k, err := c.compileBool(kn, what)
		if err != nil {
			return k, err
		}
		kids[i] = k.tri
		cost += k.cost
		dyn = dyn || k.dyn
		if k.isConst && k.konst == triOf(!isAnd) {
			decided = true
		}
	}
	// and stops at the first false operand, or at the first true one.
	stop, empty := False, True
	if !isAnd {
		stop, empty = True, False
	}
	ce := boolExpr(func(s *state) Tri {
		if !s.charge(1) {
			return Unknown
		}
		res := empty
		for _, k := range kids {
			switch k(s) {
			case stop:
				return stop
			case Unknown:
				res = Unknown
			}
		}
		return res
	}, cost, dyn)
	if decided {
		ce.konst, ce.isConst = stop, true
	}
	return ce, nil
}

func (c *compiler) cmp(n *node) (cexpr, error) {
	l, err := c.compile(n.kids[0])
	if err != nil {
		return l, err
	}
	if n.op == "matches" {
		return c.matches(n, l)
	}
	r, err := c.compile(n.kids[1])
	if err != nil {
		return r, err
	}
	op := n.op
	if l.typ != r.typ {
		return cexpr{}, errAt(n.pos, "mismatched types: %s %s %s", l.typ, op, r.typ)
	}
	switch op {
	case "<", "<=", ">", ">=":
		if l.typ != TInt {
			return cexpr{}, errAt(n.pos, "operator %s requires Int operands, got %s", op, l.typ)
		}
	case "contains", "starts_with", "ends_with":
		if l.typ != TString {
			return cexpr{}, errAt(n.pos, "operator %s requires String operands, got %s", op, l.typ)
		}
	}
	cost := 1 + l.cost + r.cost
	dyn := l.dyn || r.dyn
	ne := op == "!="
	switch l.typ {
	case TString:
		ls, rs := l.str, r.str
		var f func(a, b string) bool
		byteCost := strCost
		switch op {
		case "==", "!=":
			f = func(a, b string) bool { return (a == b) != ne }
		case "contains":
			f, byteCost = strings.Contains, scanCost
		case "starts_with":
			f = strings.HasPrefix
		case "ends_with":
			f = strings.HasSuffix
		}
		c.note(op, longer(l, r), l.maxLen+r.maxLen, 0, 0, 0, byteCost(l.maxLen+r.maxLen))
		return boolExpr(func(s *state) Tri {
			if !s.charge(1) {
				return Unknown
			}
			a, ok := ls(s)
			if !ok {
				return Unknown
			}
			b, ok := rs(s)
			if !ok || !s.charge(byteCost(len(a)+len(b))) {
				return Unknown
			}
			return triOf(f(a, b))
		}, cost+byteCost(l.maxLen+r.maxLen), dyn), nil
	case TInt:
		ln, rn := l.num, r.num
		var f func(a, b int64) bool
		switch op {
		case "==", "!=":
			f = func(a, b int64) bool { return (a == b) != ne }
		case "<":
			f = func(a, b int64) bool { return a < b }
		case "<=":
			f = func(a, b int64) bool { return a <= b }
		case ">":
			f = func(a, b int64) bool { return a > b }
		case ">=":
			f = func(a, b int64) bool { return a >= b }
		}
		return boolExpr(func(s *state) Tri {
			if !s.charge(1) {
				return Unknown
			}
			a, ok := ln(s)
			if !ok {
				return Unknown
			}
			b, ok := rn(s)
			if !ok {
				return Unknown
			}
			return triOf(f(a, b))
		}, cost, dyn), nil
	case TBool:
		lt, rt := l.tri, r.tri
		return boolExpr(func(s *state) Tri {
			if !s.charge(1) {
				return Unknown
			}
			a := lt(s)
			if a == Unknown {
				return Unknown
			}
			b := rt(s)
			if b == Unknown {
				return Unknown
			}
			return triOf((a == b) != ne)
		}, cost, dyn), nil
	case TIP:
		la, ra := l.ip, r.ip
		return boolExpr(func(s *state) Tri {
			if !s.charge(1) {
				return Unknown
			}
			a, ok := la(s)
			if !ok {
				return Unknown
			}
			b, ok := ra(s)
			if !ok {
				return Unknown
			}
			return triOf((a == b) != ne)
		}, cost, dyn), nil
	}
	return cexpr{}, errAt(n.pos, "operator %s is not defined on %s", op, l.typ)
}

func (c *compiler) matches(n *node, l cexpr) (cexpr, error) {
	if l.typ != TString {
		return cexpr{}, errAt(n.pos, "operator matches requires a String operand, got %s", l.typ)
	}
	pn := n.kids[1]
	if pn.kind != nLit || pn.lit.Type != TString {
		return cexpr{}, errAt(pn.pos, "matches requires a string literal pattern")
	}
	pat := pn.lit.Str
	if len(pat) > MaxRegexLen {
		return cexpr{}, errAt(pn.pos, "regular expression longer than %d bytes", MaxRegexLen)
	}
	c.regexes++
	if c.regexes > MaxRegexes {
		return cexpr{}, errAt(n.pos, "expression has more than %d regular expressions", MaxRegexes)
	}
	limit := MaxRegexInsts
	if c.opts.Stored {
		limit = MaxStoredRegexInsts
	}
	sre, insts, weight, err := parseRegex(pat, limit)
	if err != nil {
		var se *syntax.Error
		if errors.As(err, &se) {
			return cexpr{}, errAt(pn.pos, "invalid regular expression: %s: `%s`", se.Code, se.Expr)
		}
		return cexpr{}, errAt(pn.pos, "%v", err)
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return cexpr{}, errAt(pn.pos, "invalid regular expression: %v", err)
	}
	ls := l.str
	c.insts = max(c.insts, insts)
	// The prefilter (prefilter.go) scans for literals every match
	// contains; the regex runs only when one occurs. The static cost is
	// the scan plus the regex at the field's length bound; an evaluation
	// is charged the scan, and the regex only when it runs.
	pf := regexPrefilter(sre)
	scan := 0
	if pf != nil {
		scan = pf.cost(l.maxLen)
	}
	worst := satAdd(scan, regexCost(weight, l.maxLen))
	c.note("matches", l.src, l.maxLen, insts, weight, scan, worst)
	return boolExpr(func(s *state) Tri {
		if !s.charge(2) {
			return Unknown
		}
		// The scan and the match are each charged before they run, so a
		// budget too small for one fails without spending its CPU.
		a, ok := ls(s)
		if !ok {
			return Unknown
		}
		if pf != nil {
			if !s.charge(pf.cost(len(a))) {
				return Unknown
			}
			if !pf.pass(a) {
				return False
			}
		}
		if !s.charge(regexCost(weight, len(a))) {
			return Unknown
		}
		return triOf(re.MatchString(a))
	}, satAdd(2+l.cost, worst), l.dyn), nil
}

// regexInsts returns the size of the program Go's regexp compiles pat to
// (the same Perl syntax and simplification as regexp.Compile) and its
// weight (regexWeight), or an error if pat is invalid or the program has
// more than limit instructions
// (MaxRegexInsts, or MaxStoredRegexInsts for a stored rule). Counted
// repetitions are short to write but large to run ([a-z]{1000} is a
// thousand instructions), so the size is estimated from the parse tree
// first and a pattern far over the limit is refused before it is expanded.
func regexInsts(pat string, limit int) (insts, weight int, err error) {
	_, insts, weight, err = parseRegex(pat, limit)
	return insts, weight, err
}

// parseRegex is regexInsts that also returns the simplified syntax tree
// (the input of the prefilter analysis).
func parseRegex(pat string, limit int) (sre *syntax.Regexp, insts, weight int, err error) {
	re, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return nil, 0, 0, err
	}
	if est := estimateInsts(re); est > 4*limit {
		return nil, 0, 0, fmt.Errorf("regular expression too large: about %d instructions, the limit is %d", est, limit)
	}
	sre = re.Simplify()
	prog, err := syntax.Compile(sre)
	if err != nil {
		return nil, 0, 0, err
	}
	if n := len(prog.Inst); n > limit {
		return nil, 0, 0, fmt.Errorf("regular expression too large: %d instructions, the limit is %d", n, limit)
	}
	return sre, len(prog.Inst), regexWeight(prog), nil
}

// estimateInsts approximates the compiled size of re without expanding
// counted repetitions (saturating). It is used only to refuse huge
// patterns early; the exact size is checked after compilation.
func estimateInsts(re *syntax.Regexp) int {
	n := 1
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpRepeat:
		count := re.Max
		if count < 0 {
			count = re.Min + 1
		}
		if count == 0 {
			return 1 // x{0} simplifies to the empty match
		}
		return satAdd(satMul(count, satAdd(estimateInsts(re.Sub[0]), 1)), 1)
	}
	for _, sub := range re.Sub {
		n = satAdd(n, satAdd(estimateInsts(sub), 1))
	}
	return n
}

func (c *compiler) in(n *node) (cexpr, error) {
	l, err := c.compile(n.kids[0])
	if err != nil {
		return l, err
	}
	if n.list != "" {
		return c.inList(n, l)
	}
	set := n.kids[1]
	cost := 2 + l.cost
	switch l.typ {
	case TString:
		items := make([]string, 0, len(set.items))
		for _, it := range set.items {
			if err := checkItem(it, TString); err != nil {
				return cexpr{}, err
			}
			items = append(items, it.lit.Str)
		}
		ss, ls := newStringSet(items), l.str
		c.note("in", l.src, l.maxLen, 0, 0, 0, strCost(l.maxLen))
		return boolExpr(func(s *state) Tri {
			if !s.charge(2) {
				return Unknown
			}
			a, ok := ls(s)
			if !ok || !s.charge(strCost(len(a))) {
				return Unknown
			}
			return triOf(ss.ContainsString(a))
		}, cost+strCost(l.maxLen), l.dyn), nil
	case TInt:
		is := make(map[int64]struct{}, len(set.items))
		for _, it := range set.items {
			if err := checkItem(it, TInt); err != nil {
				return cexpr{}, err
			}
			is[it.lit.Int] = struct{}{}
		}
		ln := l.num
		return boolExpr(func(s *state) Tri {
			if !s.charge(3) {
				return Unknown
			}
			a, ok := ln(s)
			if !ok {
				return Unknown
			}
			_, found := is[a]
			return triOf(found)
		}, cost+1, l.dyn), nil
	case TIP:
		pfxs := make([]netip.Prefix, 0, len(set.items))
		for _, it := range set.items {
			if err := checkItem(it, TIP); err != nil {
				return cexpr{}, err
			}
			if it.isPfx {
				pfxs = append(pfxs, it.pfx)
			} else {
				pfxs = append(pfxs, netip.PrefixFrom(it.lit.IP, it.lit.IP.BitLen()))
			}
		}
		ips, la := newIPSet(pfxs), l.ip
		lookup := 1 + bits.Len(uint(ips.ranges()))
		return boolExpr(func(s *state) Tri {
			if !s.charge(2) {
				return Unknown
			}
			a, ok := la(s)
			if !ok || !s.charge(lookup) {
				return Unknown
			}
			return triOf(ips.ContainsIP(a))
		}, cost+lookup, l.dyn), nil
	}
	return cexpr{}, errAt(n.pos, "operator in requires a String, Int or IP operand, got %s", l.typ)
}

func checkItem(it *node, want Type) error {
	if it.isPfx && want != TIP {
		return errAt(it.pos, "set item %s is a CIDR prefix, expected %s", it.pfx, want)
	}
	if it.lit.Type != want {
		return errAt(it.pos, "set item %s is %s, expected %s", litString(it), it.lit.Type, want)
	}
	return nil
}

func (c *compiler) inList(n *node, l cexpr) (cexpr, error) {
	name := n.list
	kind, ok := c.opts.Lists[name]
	if !ok {
		return cexpr{}, errAt(n.kids[1].pos, "unknown list $%s", name)
	}
	// lookup finds the list; Eval has already checked that every
	// referenced list is present, so a miss here is a defensive error.
	lookup := func(s *state) Set {
		set := s.sets[name]
		if set == nil && s.err == nil {
			s.err = fmt.Errorf("%w: $%s", ErrMissingList, name)
		}
		return set
	}
	switch kind {
	case ListIP:
		if l.typ != TIP {
			return cexpr{}, errAt(n.pos, "$%s is an ip list; cannot look up %s", name, l.typ)
		}
		c.lists[name] = true
		la := l.ip
		return boolExpr(func(s *state) Tri {
			if !s.charge(2) {
				return Unknown
			}
			set := lookup(s)
			if set == nil {
				return Unknown
			}
			a, ok := la(s)
			if !ok || !s.charge(listIPCost) {
				return Unknown
			}
			return triOf(set.ContainsIP(a))
		}, 2+l.cost+listIPCost, true), nil
	case ListString:
		if l.typ != TString {
			return cexpr{}, errAt(n.pos, "$%s is a string list; cannot look up %s", name, l.typ)
		}
		c.lists[name] = true
		ls := l.str
		c.note("in", l.src, l.maxLen, 0, 0, 0, strCost(l.maxLen))
		return boolExpr(func(s *state) Tri {
			if !s.charge(2) {
				return Unknown
			}
			set := lookup(s)
			if set == nil {
				return Unknown
			}
			a, ok := ls(s)
			if !ok || !s.charge(strCost(len(a))) {
				return Unknown
			}
			return triOf(set.ContainsString(a))
		}, 2+l.cost+strCost(l.maxLen), true), nil
	}
	return cexpr{}, errAt(n.kids[1].pos, "list $%s has unsupported kind %q", name, kind)
}

func (c *compiler) call(n *node) (cexpr, error) {
	arg := n.kids[0]
	if n.op == "known" {
		if arg.kind != nField {
			return cexpr{}, errAt(arg.pos, "known() requires a field reference")
		}
		a := c.field(arg)
		var known func(*state) bool
		switch a.typ {
		case TString:
			known = func(s *state) bool { _, ok := a.str(s); return ok }
		case TInt:
			known = func(s *state) bool { _, ok := a.num(s); return ok }
		case TIP:
			known = func(s *state) bool { _, ok := a.ip(s); return ok }
		default:
			known = func(s *state) bool { return a.tri(s) != Unknown }
		}
		return boolExpr(func(s *state) Tri {
			if !s.charge(1) {
				return Unknown
			}
			k := known(s)
			if s.err != nil {
				return Unknown
			}
			return triOf(k)
		}, 1+a.cost, true), nil
	}
	a, err := c.compile(arg)
	if err != nil {
		return a, err
	}
	if a.typ != TString {
		return cexpr{}, errAt(arg.pos, "%s() requires a String argument, got %s", n.op, a.typ)
	}
	as := a.str
	if n.op == "len" {
		return cexpr{typ: TInt, cost: 1 + a.cost, dyn: a.dyn, num: func(s *state) (int64, bool) {
			if !s.charge(1) {
				return 0, false
			}
			v, ok := as(s)
			return int64(len(v)), ok
		}}, nil
	}
	var f func(string) string
	switch n.op {
	case "lower":
		f = asciiLower
	case "upper":
		f = asciiUpper
	case "url_decode":
		f = urlDecode
	}
	c.note(n.op, a.src, a.maxLen, 0, 0, 0, scanCost(a.maxLen))
	return cexpr{typ: TString, cost: 1 + a.cost + scanCost(a.maxLen), maxLen: a.maxLen, src: a.src, dyn: a.dyn, str: func(s *state) (string, bool) {
		if !s.charge(1) {
			return "", false
		}
		v, ok := as(s)
		if !ok || !s.charge(scanCost(len(v))) {
			return "", false
		}
		return f(v), true
	}}, nil
}

// ---- string functions ----------------------------------------------------------

// asciiLower lowercases ASCII letters only, byte-wise (length-preserving;
// other bytes are unchanged).
func asciiLower(s string) string { return asciiCase(s, 'A', 'Z') }

// asciiUpper uppercases ASCII letters only, byte-wise.
func asciiUpper(s string) string { return asciiCase(s, 'a', 'z') }

// asciiCase flips the case of bytes in [lo, hi]; it allocates only when a
// byte changes.
func asciiCase(s string, lo, hi byte) string {
	i := 0
	for i < len(s) && (s[i] < lo || s[i] > hi) {
		i++
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; c >= lo && c <= hi {
			b[i] = c ^ 0x20
		}
	}
	return string(b)
}

// urlDecode decodes %HH escapes and '+' (as a space) in one pass. Invalid
// escapes are kept verbatim. The result is never longer than the input.
func urlDecode(s string) string {
	if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '+') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(b)
}
