package policy

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tIdent
	tString
	tInt
	tIP
	tCIDR
	tList // $name
	tLParen
	tRParen
	tLBrack
	tRBrack
	tLBrace
	tRBrace
	tComma
	tAnd
	tOr
	tNot
	tIn
	tCmp // == != < <= > >= contains starts_with ends_with matches
	tTrue
	tFalse
)

type token struct {
	kind tokKind
	pos  int
	text string // identifier, operator, list name, or decoded string literal
	num  int64
	ip   netip.Addr
	pfx  netip.Prefix
}

// describe names a token for error messages.
func (t token) describe() string {
	switch t.kind {
	case tEOF:
		return "end of expression"
	case tIdent:
		return fmt.Sprintf("identifier %q", t.text)
	case tString:
		return "string literal"
	case tInt:
		return fmt.Sprintf("integer %d", t.num)
	case tIP:
		return fmt.Sprintf("IP address %s", t.ip)
	case tCIDR:
		return fmt.Sprintf("CIDR prefix %s", t.pfx)
	case tList:
		return "list $" + t.text
	}
	return "'" + t.text + "'"
}

var keywords = map[string]tokKind{
	"and":         tAnd,
	"or":          tOr,
	"not":         tNot,
	"in":          tIn,
	"contains":    tCmp,
	"starts_with": tCmp,
	"ends_with":   tCmp,
	"matches":     tCmp,
	"true":        tTrue,
	"false":       tFalse,
}

// lex splits src into tokens, ending with a tEOF token.
func lex(src string) ([]token, error) {
	var toks []token
	i := 0
	for {
		for i < len(src) && isSpace(src[i]) {
			i++
		}
		if i >= len(src) {
			return append(toks, token{kind: tEOF, pos: i}), nil
		}
		c := src[i]
		start := i
		two := ""
		if i+1 < len(src) {
			two = src[i : i+2]
		}
		switch {
		case c == '"':
			s, n, err := lexString(src, i)
			if err != nil {
				return nil, err
			}
			toks = append(toks, token{kind: tString, pos: start, text: s})
			i = n
		case c == '$':
			i++
			for i < len(src) && isNameChar(src[i]) {
				i++
			}
			name := src[start+1 : i]
			if name == "" {
				return nil, errAt(start, "expected a list name after '$'")
			}
			if len(name) > maxListName {
				return nil, errAt(start, "list name longer than %d bytes", maxListName)
			}
			toks = append(toks, token{kind: tList, pos: start, text: name})
		case two == "==" || two == "!=" || two == "<=" || two == ">=":
			toks = append(toks, token{kind: tCmp, pos: start, text: two})
			i += 2
		case two == "&&":
			toks = append(toks, token{kind: tAnd, pos: start, text: two})
			i += 2
		case two == "||":
			toks = append(toks, token{kind: tOr, pos: start, text: two})
			i += 2
		case c == '<' || c == '>':
			toks = append(toks, token{kind: tCmp, pos: start, text: src[i : i+1]})
			i++
		case c == '!':
			toks = append(toks, token{kind: tNot, pos: start, text: "!"})
			i++
		case c == '=':
			return nil, errAt(start, "unexpected '=' (use '==' to compare)")
		case c == '&' || c == '|':
			return nil, errAt(start, "unexpected '%c' (use '%c%c')", c, c, c)
		case strings.IndexByte("()[]{},", c) >= 0:
			toks = append(toks, token{kind: punct[c], pos: start, text: src[i : i+1]})
			i++
		case isWordStart(c) || (c == '-' && i+1 < len(src) && isDigit(src[i+1])):
			i++
			for i < len(src) && isWordChar(src[i]) {
				i++
			}
			t, err := classifyWord(src[start:i], start)
			if err != nil {
				return nil, err
			}
			toks = append(toks, t)
		default:
			return nil, errAt(start, "unexpected character %q", rune(c))
		}
	}
}

var punct = map[byte]tokKind{
	'(': tLParen, ')': tRParen, '[': tLBrack, ']': tRBrack, '{': tLBrace, '}': tRBrace, ',': tComma,
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isNameChar(c byte) bool {
	return isAlpha(c) || isDigit(c) || c == '_'
}

// Words are identifiers, integers and IP/CIDR literals; they are scanned as
// one run of these characters and then classified.
func isWordStart(c byte) bool { return isNameChar(c) || c == ':' }
func isWordChar(c byte) bool  { return isNameChar(c) || c == '.' || c == ':' || c == '/' }

func classifyWord(w string, pos int) (token, error) {
	switch {
	case strings.ContainsRune(w, ':'):
		return lexIP(w, pos, "IPv6")
	case isDigit(w[0]) || w[0] == '-':
		if allDigits(strings.TrimPrefix(w, "-")) {
			n, err := strconv.ParseInt(w, 10, 64)
			if err != nil {
				return token{}, errAt(pos, "integer %s out of range", w)
			}
			return token{kind: tInt, pos: pos, text: w, num: n}, nil
		}
		if w[0] != '-' && strings.ContainsAny(w, "./") {
			return lexIP(w, pos, "IPv4")
		}
		return token{}, errAt(pos, "invalid number %q", w)
	}
	if !validIdent(w) {
		return token{}, errAt(pos, "invalid identifier %q", w)
	}
	if k, ok := keywords[w]; ok {
		return token{kind: k, pos: pos, text: w}, nil
	}
	return token{kind: tIdent, pos: pos, text: w}, nil
}

func lexIP(w string, pos int, family string) (token, error) {
	if strings.Contains(w, "/") {
		p, err := parsePrefix(w)
		if err != nil {
			return token{}, errAt(pos, "invalid %s CIDR literal %q", family, w)
		}
		return token{kind: tCIDR, pos: pos, text: w, pfx: p}, nil
	}
	a, err := parseAddr(w)
	if err != nil {
		return token{}, errAt(pos, "invalid %s address literal %q", family, w)
	}
	return token{kind: tIP, pos: pos, text: w, ip: a}, nil
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// validIdent: dot-separated segments, each [A-Za-z_][A-Za-z0-9_]*.
func validIdent(w string) bool {
	for _, seg := range strings.Split(w, ".") {
		if seg == "" || isDigit(seg[0]) {
			return false
		}
		for i := 0; i < len(seg); i++ {
			if !isNameChar(seg[i]) {
				return false
			}
		}
	}
	return true
}

// lexString decodes the string literal starting at src[i] (a '"'). It
// returns the value and the offset just past the closing quote.
func lexString(src string, i int) (string, int, error) {
	start := i
	i++
	// Fast path: no escapes.
	if j := strings.IndexAny(src[i:], "\"\\"); j >= 0 && src[i+j] == '"' {
		return src[i : i+j], i + j + 1, nil
	}
	var b strings.Builder
	for {
		if i >= len(src) {
			return "", 0, errAt(start, "unterminated string literal")
		}
		c := src[i]
		switch c {
		case '"':
			return b.String(), i + 1, nil
		case '\\':
			if i+1 >= len(src) {
				return "", 0, errAt(start, "unterminated string literal")
			}
			switch e := src[i+1]; e {
			case '"', '\\':
				b.WriteByte(e)
				i += 2
			case 'n':
				b.WriteByte('\n')
				i += 2
			case 't':
				b.WriteByte('\t')
				i += 2
			case 'x':
				if i+3 >= len(src) || !isHex(src[i+2]) || !isHex(src[i+3]) {
					return "", 0, errAt(i, `invalid \x escape (want \xHH)`)
				}
				b.WriteByte(unhex(src[i+2])<<4 | unhex(src[i+3]))
				i += 4
			default:
				return "", 0, errAt(i, "invalid escape sequence \\%s in string literal", strconv.QuoteRune(rune(e)))
			}
		default:
			b.WriteByte(c)
			i++
		}
	}
}

func isHex(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func unhex(c byte) byte {
	switch {
	case isDigit(c):
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// quote renders s as a string literal this lexer decodes back to s.
func quote(s string) string {
	const hexdig = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			b.WriteString(`\x`)
			b.WriteByte(hexdig[c>>4])
			b.WriteByte(hexdig[c&0xf])
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// parseAddr parses an IP address literal (no zone) and unmaps IPv4-mapped
// IPv6 addresses, so ::ffff:192.0.2.1 and 192.0.2.1 are the same value.
func parseAddr(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, err
	}
	if a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("zoned address %q", s)
	}
	return a.Unmap(), nil
}

// parsePrefix parses a CIDR prefix, masks host bits, and converts
// IPv4-mapped IPv6 prefixes (::ffff:0:0/96 and longer) to IPv4.
func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}
