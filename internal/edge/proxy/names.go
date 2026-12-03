package proxy

import (
	"net/netip"
	"strings"
)

const (
	maxNameLen    = 253
	maxRawHostLen = 1024 // longer Host/SNI values are rejected without parsing
)

// normalizeHost lowercases h and strips a port and one trailing dot. It
// returns "" for empty, oversized or malformed input. IPv6 literals lose
// their brackets.
func normalizeHost(h string) string {
	if h == "" || len(h) > maxRawHostLen {
		return ""
	}
	if h[0] == '[' {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return ""
		}
		h = h[1:end]
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.IndexByte(h, ':') == i {
		h = h[:i] // "host:port"; several colons is a bare IPv6 literal
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxNameLen {
		return ""
	}
	return strings.ToLower(h) // no allocation when already lowercase
}

// canonName canonicalises a configured name (zone, host, SAN): trimmed,
// lowercase, no trailing dot.
func canonName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

// parentName returns name without its first label, or "" for a single label.
func parentName(name string) string {
	if i := strings.IndexByte(name, '.'); i >= 0 && i+1 < len(name) {
		return name[i+1:]
	}
	return ""
}

// validWildcard reports whether name is "*.<parent>" with a non-empty,
// star-free parent, and returns the parent.
func validWildcard(name string) (string, bool) {
	if !strings.HasPrefix(name, "*.") {
		return "", false
	}
	p := name[2:]
	if p == "" || strings.Contains(p, "*") || strings.HasPrefix(p, ".") {
		return "", false
	}
	return p, true
}

// validName reports whether name is a plausible exact hostname (non-empty,
// bounded, no wildcard, no empty labels).
func validName(name string) bool {
	if name == "" || len(name) > maxNameLen || strings.Contains(name, "*") {
		return false
	}
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	return true
}

func isIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}

// inZone reports whether name equals apex or is below it.
func inZone(name, apex string) bool {
	return name == apex || (len(name) > len(apex) && strings.HasSuffix(name, apex) && name[len(name)-len(apex)-1] == '.')
}

// hasTokenFold reports whether any comma-separated element of values equals
// token, ignoring case and surrounding whitespace.
func hasTokenFold(values []string, token string) bool {
	for _, v := range values {
		for v != "" {
			var el string
			el, v, _ = strings.Cut(v, ",")
			if strings.EqualFold(strings.TrimSpace(el), token) {
				return true
			}
		}
	}
	return false
}

// hasEdgePrefix reports whether header name k starts with "X-Edge-",
// ignoring case.
func hasEdgePrefix(k string) bool {
	const p = "x-edge-"
	return len(k) >= len(p) && strings.EqualFold(k[:len(p)], p)
}

// deleteEdgeHeaders removes every X-Edge-* header from h.
func deleteEdgeHeaders(h map[string][]string) {
	for k := range h {
		if hasEdgePrefix(k) {
			delete(h, k)
		}
	}
}
