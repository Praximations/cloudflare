package policy

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type nodeKind uint8

const (
	nOr    nodeKind = iota + 1 // kids: 2+ Bool operands
	nAnd                       // kids: 2+ Bool operands
	nNot                       // kids[0]
	nCmp                       // op; kids[0] op kids[1]
	nIn                        // kids[0] in kids[1] (an nSet or nList)
	nField                     // field[key]
	nLit                       // lit
	nSet                       // items (nLit; CIDR items have isPfx)
	nCall                      // op = function name; kids = args
	nList                      // list (operand of nIn)
)

type node struct {
	kind  nodeKind
	pos   int
	op    string // nCmp operator, nCall function name
	kids  []*node
	field Field  // nField
	key   string // nField (map key)
	list  string // nIn and nList: list name, if the operand is a $list
	lit   Value  // nLit
	pfx   netip.Prefix
	isPfx bool    // nLit inside a set: a CIDR prefix
	items []*node // nSet
}

var functions = map[string]int{ // name -> arity
	"lower":      1,
	"upper":      1,
	"len":        1,
	"url_decode": 1,
	"known":      1,
}

type parser struct {
	toks  []token
	i     int
	nodes int
	nest  int
}

// parse parses src into an AST, enforcing the size and nesting limits.
func parse(src string) (*node, error) {
	if len(src) > MaxExprLen {
		return nil, errAt(MaxExprLen, "expression longer than %d bytes", MaxExprLen)
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	if toks[0].kind == tEOF {
		return nil, errAt(0, "empty expression")
	}
	p := &parser{toks: toks}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		return nil, errAt(t.pos, "unexpected %s", t.describe())
	}
	if d := depth(n); d > MaxDepth {
		return nil, errAt(n.pos, "expression nested too deeply (depth %d, limit %d)", d, MaxDepth)
	}
	return n, nil
}

func (p *parser) peek() token { return p.toks[p.i] }

func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

func (p *parser) expect(k tokKind, what string) (token, error) {
	t := p.next()
	if t.kind != k {
		return t, errAt(t.pos, "expected %s, found %s", what, t.describe())
	}
	return t, nil
}

func (p *parser) newNode(n *node) (*node, error) {
	p.nodes++
	if p.nodes > MaxNodes {
		return nil, errAt(n.pos, "expression has more than %d nodes", MaxNodes)
	}
	return n, nil
}

// enter guards recursion: parentheses, not and function calls nest.
func (p *parser) enter(pos int) error {
	p.nest++
	if p.nest > MaxDepth {
		return errAt(pos, "expression nested too deeply (limit %d)", MaxDepth)
	}
	return nil
}

func (p *parser) leave() { p.nest-- }

func (p *parser) parseOr() (*node, error) {
	return p.parseNary(tOr, nOr, p.parseAnd)
}

func (p *parser) parseAnd() (*node, error) {
	return p.parseNary(tAnd, nAnd, p.parseNot)
}

func (p *parser) parseNary(op tokKind, kind nodeKind, sub func() (*node, error)) (*node, error) {
	first, err := sub()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != op {
		return first, nil
	}
	n, err := p.newNode(&node{kind: kind, pos: p.peek().pos, kids: []*node{first}})
	if err != nil {
		return nil, err
	}
	for p.peek().kind == op {
		p.next()
		k, err := sub()
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, k)
	}
	return n, nil
}

func (p *parser) parseNot() (*node, error) {
	t := p.peek()
	if t.kind != tNot {
		return p.parseCmp()
	}
	p.next()
	if err := p.enter(t.pos); err != nil {
		return nil, err
	}
	defer p.leave()
	k, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	return p.newNode(&node{kind: nNot, pos: t.pos, kids: []*node{k}})
}

func (p *parser) parseCmp() (*node, error) {
	l, err := p.parseOperand()
	if err != nil {
		return nil, err
	}
	t := p.peek()
	switch t.kind {
	case tCmp:
		p.next()
		r, err := p.parseOperand()
		if err != nil {
			return nil, err
		}
		return p.newNode(&node{kind: nCmp, pos: t.pos, op: t.text, kids: []*node{l, r}})
	case tIn:
		p.next()
		switch s := p.peek(); s.kind {
		case tList:
			p.next()
			ln, err := p.newNode(&node{kind: nList, pos: s.pos, list: s.text})
			if err != nil {
				return nil, err
			}
			return p.newNode(&node{kind: nIn, pos: t.pos, kids: []*node{l, ln}, list: s.text})
		case tLBrace:
			set, err := p.parseSet()
			if err != nil {
				return nil, err
			}
			return p.newNode(&node{kind: nIn, pos: t.pos, kids: []*node{l, set}})
		default:
			return nil, errAt(s.pos, "expected '{' or $list after 'in', found %s", s.describe())
		}
	}
	return l, nil
}

func (p *parser) parseSet() (*node, error) {
	lb := p.next() // '{'
	set, err := p.newNode(&node{kind: nSet, pos: lb.pos})
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		if t.kind == tRBrace && len(set.items) > 0 {
			p.next()
			return set, nil
		}
		if t.kind == tComma && len(set.items) > 0 {
			p.next()
			t = p.peek()
		}
		var it *node
		switch t.kind {
		case tString:
			it = &node{kind: nLit, pos: t.pos, lit: StringValue(t.text)}
		case tInt:
			it = &node{kind: nLit, pos: t.pos, lit: IntValue(t.num)}
		case tIP:
			it = &node{kind: nLit, pos: t.pos, lit: IPValue(t.ip)}
		case tCIDR:
			it = &node{kind: nLit, pos: t.pos, lit: Value{Type: TIP, Known: true}, pfx: t.pfx, isPfx: true}
		case tRBrace:
			if len(set.items) > 0 {
				return nil, errAt(t.pos, "expected a literal after ','")
			}
			return nil, errAt(t.pos, "empty set")
		case tEOF:
			return nil, errAt(t.pos, "unterminated set (expected '}')")
		default:
			return nil, errAt(t.pos, "expected a string, integer, IP or CIDR literal in set, found %s", t.describe())
		}
		p.next()
		if len(set.items) >= MaxSetItems {
			return nil, errAt(t.pos, "set has more than %d items", MaxSetItems)
		}
		set.items = append(set.items, it)
	}
}

func (p *parser) parseOperand() (*node, error) {
	t := p.next()
	switch t.kind {
	case tIdent:
		if p.peek().kind == tLParen {
			return p.parseCall(t)
		}
		return p.parseField(t)
	case tString:
		return p.newNode(&node{kind: nLit, pos: t.pos, lit: StringValue(t.text)})
	case tInt:
		return p.newNode(&node{kind: nLit, pos: t.pos, lit: IntValue(t.num)})
	case tIP:
		return p.newNode(&node{kind: nLit, pos: t.pos, lit: IPValue(t.ip)})
	case tTrue, tFalse:
		return p.newNode(&node{kind: nLit, pos: t.pos, lit: BoolValue(t.kind == tTrue)})
	case tCIDR:
		return nil, errAt(t.pos, "CIDR prefix %s is only valid inside a set, e.g. ip.src in {%s}", t.pfx, t.pfx)
	case tLParen:
		if err := p.enter(t.pos); err != nil {
			return nil, err
		}
		defer p.leave()
		e, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(tRParen, "')'"); err != nil {
			return nil, err
		}
		return e, nil
	case tEOF:
		return nil, errAt(t.pos, "unexpected end of expression")
	}
	return nil, errAt(t.pos, "unexpected %s", t.describe())
}

func (p *parser) parseCall(name token) (*node, error) {
	arity, ok := functions[name.text]
	if !ok {
		return nil, errAt(name.pos, "unknown function %q", name.text)
	}
	if err := p.enter(name.pos); err != nil {
		return nil, err
	}
	defer p.leave()
	p.next() // '('
	n, err := p.newNode(&node{kind: nCall, pos: name.pos, op: name.text})
	if err != nil {
		return nil, err
	}
	if p.peek().kind != tRParen {
		for {
			a, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, a)
			if p.peek().kind != tComma {
				break
			}
			p.next()
		}
	}
	if _, err := p.expect(tRParen, "')'"); err != nil {
		return nil, err
	}
	if len(n.kids) != arity {
		return nil, errAt(name.pos, "%s() takes %d argument(s), got %d", name.text, arity, len(n.kids))
	}
	return n, nil
}

func (p *parser) parseField(name token) (*node, error) {
	f, ok := LookupField(name.text)
	if !ok {
		return nil, errAt(name.pos, "unknown field %q", name.text)
	}
	n := &node{kind: nField, pos: name.pos, field: f}
	if p.peek().kind == tLBrack {
		lb := p.next()
		if !f.Map {
			return nil, errAt(lb.pos, "field %s is not a map and cannot be indexed", f.Name)
		}
		k := p.next()
		if k.kind != tString {
			return nil, errAt(k.pos, "map key must be a string literal, found %s", k.describe())
		}
		key, err := mapKey(f, k.text)
		if err != nil {
			return nil, errAt(k.pos, "%s", err.Msg)
		}
		n.key = key
		if _, err := p.expect(tRBrack, "']'"); err != nil {
			return nil, err
		}
	} else if f.Map {
		return nil, errAt(name.pos, "map field %s requires an index, e.g. %s[\"name\"]", f.Name, f.Name)
	}
	return p.newNode(n)
}

// mapKey validates and normalises a map index key: header names are
// lowercased and must be valid HTTP tokens.
func mapKey(f Field, k string) (string, *Error) {
	if k == "" {
		return "", &Error{Msg: "map key must not be empty"}
	}
	if len(k) > maxMapKeyLen {
		return "", &Error{Msg: "map key longer than " + strconv.Itoa(maxMapKeyLen) + " bytes"}
	}
	if f.Name == "http.request.headers" {
		for i := 0; i < len(k); i++ {
			if !isTokenChar(k[i]) {
				return "", &Error{Msg: "invalid header name " + quote(k)}
			}
		}
		return asciiLower(k), nil
	}
	return k, nil
}

// isTokenChar reports whether c may appear in an HTTP token (RFC 9110 tchar).
func isTokenChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// depth is the AST depth (and/or are n-ary; parentheses add nothing).
func depth(n *node) int {
	d := 0
	for _, k := range n.kids {
		d = max(d, depth(k))
	}
	return d + 1
}

// canon renders n canonically (prefix notation, sorted set items) so that
// expressions differing only in spacing, parentheses or set order compare
// equal.
func canon(n *node, b *strings.Builder) {
	switch n.kind {
	case nOr, nAnd, nNot, nCmp, nCall:
		b.WriteByte('(')
		switch n.kind {
		case nOr:
			b.WriteString("or")
		case nAnd:
			b.WriteString("and")
		case nNot:
			b.WriteString("not")
		default:
			b.WriteString(n.op)
		}
		for _, k := range n.kids {
			b.WriteByte(' ')
			canon(k, b)
		}
		b.WriteByte(')')
	case nIn:
		b.WriteString("(in ")
		canon(n.kids[0], b)
		b.WriteByte(' ')
		if n.list != "" {
			b.WriteString("$" + n.list)
		} else {
			canon(n.kids[1], b)
		}
		b.WriteByte(')')
	case nField:
		b.WriteString(FieldRef{Name: n.field.Name, Key: n.key, Field: n.field}.String())
	case nLit:
		b.WriteString(litString(n))
	case nSet:
		items := make([]string, len(n.items))
		for i, it := range n.items {
			items[i] = litString(it)
		}
		slices.Sort(items)
		items = slices.Compact(items)
		b.WriteString("{" + strings.Join(items, " ") + "}")
	}
}

func litString(n *node) string {
	if n.isPfx {
		return n.pfx.String()
	}
	switch v := n.lit; v.Type {
	case TString:
		return quote(v.Str)
	case TInt:
		return strconv.FormatInt(v.Int, 10)
	case TBool:
		return strconv.FormatBool(v.Bool)
	case TIP:
		return v.IP.String()
	}
	return "?"
}

// ---- field references --------------------------------------------------------

// FieldRef is a reference to a field, with the map key for map fields.
type FieldRef struct {
	Name  string
	Key   string // map key (header names lowercased); "" for non-map fields
	Field Field
}

// String renders r in expression syntax: `ip.src` or `http.request.headers["x-id"]`.
func (r FieldRef) String() string {
	if r.Key == "" && !r.Field.Map {
		return r.Name
	}
	return r.Name + "[" + quote(r.Key) + "]"
}

// ParseFieldRef parses a single field reference, optionally indexed, such as
// a rate-limit characteristic: `ip.src` or `http.request.headers["X-Api-Key"]`.
// Map fields require an index; header names are lowercased.
func ParseFieldRef(s string) (FieldRef, error) {
	if len(s) > MaxExprLen {
		return FieldRef{}, errAt(MaxExprLen, "field reference longer than %d bytes", MaxExprLen)
	}
	toks, err := lex(s)
	if err != nil {
		return FieldRef{}, err
	}
	p := &parser{toks: toks}
	t := p.next()
	if t.kind != tIdent {
		return FieldRef{}, errAt(t.pos, "expected a field name, found %s", t.describe())
	}
	n, err := p.parseField(t)
	if err != nil {
		return FieldRef{}, err
	}
	if t := p.peek(); t.kind != tEOF {
		return FieldRef{}, errAt(t.pos, "unexpected %s after field reference", t.describe())
	}
	return FieldRef{Name: n.field.Name, Key: n.key, Field: n.field}, nil
}
