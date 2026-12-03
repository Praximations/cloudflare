package dnsserver

import (
	"strings"

	"github.com/miekg/dns"
)

// Name helpers. All names handled here are in miekg/dns presentation format
// (escaped, e.g. "a\.b.example.com."), fully qualified and lowercase. None of
// them allocate: parents are substrings of their children.

// parentName returns the name with its leftmost label removed. It reports
// false for the root (or an empty string), which has no parent. The result is
// always strictly shorter than name, so walks up the tree terminate.
func parentName(name string) (string, bool) {
	if name == "" || name == "." {
		return "", false
	}
	off, end := dns.NextLabel(name, 0)
	if end || off >= len(name) {
		return ".", true
	}
	return name[off:], true
}

// inZone reports whether name is apex or below it, honouring escaped dots
// ("a\.example.com." is a single label "a.example" under "com.", so it is not
// below "example.com.").
func inZone(name, apex string) bool {
	if apex == "." {
		return true
	}
	if name == apex {
		return true
	}
	if len(name) <= len(apex) || !strings.HasSuffix(name, apex) {
		return false
	}
	i := len(name) - len(apex) - 1 // must be an unescaped label separator
	if name[i] != '.' {
		return false
	}
	backslashes := 0
	for j := i - 1; j >= 0 && name[j] == '\\'; j-- {
		backslashes++
	}
	return backslashes%2 == 0
}

// isWildcard reports whether the leftmost label of name is exactly "*".
func isWildcard(name string) bool {
	return strings.HasPrefix(name, "*.")
}

// clip shortens s for inclusion in a warning.
func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
