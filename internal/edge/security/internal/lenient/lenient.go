// Package lenient parses the parts of a request that origins parse in many
// different ways (cookies, query strings, percent-escapes) the way the most
// permissive of them do: nothing is ever dropped, invalid escapes are kept
// verbatim, and duplicate names are all kept. The security stage inspects
// what this package returns, so a value hidden from a strict parser (a
// cookie with a quote, an argument with a stray '%') is still inspected.
package lenient

import "strings"

// Pair is one name/value pair, in the order received.
type Pair struct {
	Name, Value string
}

// Cookies splits Cookie header values into pairs: every value is split on
// ';', each part is trimmed of spaces and tabs and split on its first '='
// (a part without '=' is a name with an empty value), and a value wrapped in
// double quotes loses the quotes. Empty parts are skipped; nothing else is
// validated or dropped. At most limit pairs are returned (limit <= 0: no
// limit).
func Cookies(values []string, limit int) []Pair {
	var out []Pair
	for _, line := range values {
		for line != "" {
			var part string
			part, line, _ = strings.Cut(line, ";")
			part = strings.Trim(part, " \t")
			if part == "" {
				continue
			}
			if limit > 0 && len(out) >= limit {
				return out
			}
			name, val, _ := strings.Cut(part, "=")
			name = strings.Trim(name, " \t")
			val = strings.Trim(val, " \t")
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			out = append(out, Pair{Name: name, Value: val})
		}
	}
	return out
}

// CookieValues returns the values of every cookie named name, in order.
func CookieValues(values []string, name string) []string {
	var out []string
	for _, p := range Cookies(values, 0) {
		if p.Name == name {
			out = append(out, p.Value)
		}
	}
	return out
}

// StripCookie removes every cookie named name from Cookie header values and
// reports whether any was removed. The other cookies are kept as received
// (rejoined with "; "); a header value left empty is dropped.
func StripCookie(values []string, name string) ([]string, bool) {
	removed := false
	out := make([]string, 0, len(values))
	for _, line := range values {
		var kept []string
		lineRemoved := false
		for rest := line; rest != ""; {
			var part string
			part, rest, _ = strings.Cut(rest, ";")
			trimmed := strings.Trim(part, " \t")
			if trimmed == "" {
				continue
			}
			n, _, _ := strings.Cut(trimmed, "=")
			if strings.Trim(n, " \t") == name {
				lineRemoved = true
				continue
			}
			kept = append(kept, trimmed)
		}
		if !lineRemoved {
			out = append(out, line)
			continue
		}
		removed = true
		if len(kept) > 0 {
			out = append(out, strings.Join(kept, "; "))
		}
	}
	return out, removed
}

// Query splits a raw query string into decoded pairs: pairs are separated
// by '&' only (';' is data, as in the WHATWG URL standard and current
// PHP, Rack, Express and Python), each pair is split on its first '=', and
// names and values are decoded by Unescape with '+' as a space. Empty pairs
// are skipped; nothing else is dropped.
func Query(raw string) []Pair {
	out := make([]Pair, 0, strings.Count(raw, "&")+1)
	for raw != "" {
		var part string
		part, raw, _ = strings.Cut(raw, "&")
		if part == "" {
			continue
		}
		name, val, _ := strings.Cut(part, "=")
		out = append(out, Pair{Name: Unescape(name, true), Value: Unescape(val, true)})
	}
	return out
}

// Unescape decodes %XX escapes; a '%' not followed by two hex digits is
// kept verbatim. With plus, '+' decodes to a space.
func Unescape(s string, plus bool) string {
	if strings.IndexByte(s, '%') < 0 && (!plus || strings.IndexByte(s, '+') < 0) {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		case c == '+' && plus:
			b = append(b, ' ')
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}
