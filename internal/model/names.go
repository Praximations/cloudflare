package model

import (
	"errors"
	"strings"
)

// Name rules shared by zones, records, routes and certificates.
//
// Names are stored canonically: lowercase ASCII, no trailing dot. Only
// A-labels are accepted (IDNA conversion is deferred; "xn--" labels are fine).

const (
	maxNameLen  = 253
	maxLabelLen = 63
)

// NameOptions controls which non-hostname forms a name may take.
type NameOptions struct {
	AllowWildcard   bool // a leftmost "*" label, as in "*.example.com"
	AllowUnderscore bool // labels such as "_acme-challenge" or "_sip._tcp"
	MinLabels       int  // e.g. 2 for zones; 0 means 1
}

// NormalizeName lowercases s, strips one trailing dot and validates it.
func NormalizeName(s string, o NameOptions) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSuffix(s, ".")
	s = strings.ToLower(s)
	if s == "" {
		return "", errors.New("name is empty")
	}
	if len(s) > maxNameLen {
		return "", errors.New("name longer than 253 bytes")
	}
	labels := strings.Split(s, ".")
	min := o.MinLabels
	if min < 1 {
		min = 1
	}
	if len(labels) < min {
		return "", errors.New("name has too few labels")
	}
	for i, l := range labels {
		if l == "*" {
			if !o.AllowWildcard {
				return "", errors.New("wildcard is not allowed")
			}
			if i != 0 {
				return "", errors.New("wildcard is only allowed as the leftmost label")
			}
			if len(labels) < 2 {
				return "", errors.New("bare wildcard is not allowed")
			}
			continue
		}
		if err := checkLabel(l, o.AllowUnderscore); err != nil {
			return "", err
		}
	}
	return s, nil
}

func checkLabel(l string, allowUnderscore bool) error {
	if l == "" {
		return errors.New("empty label")
	}
	if len(l) > maxLabelLen {
		return errors.New("label longer than 63 bytes")
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if i == 0 || i == len(l)-1 {
				return errors.New("label may not start or end with '-'")
			}
		case c == '_' && allowUnderscore:
		default:
			return errors.New("invalid character in name (only a-z, 0-9, '-' allowed)")
		}
	}
	return nil
}

// InZone reports whether name equals apex or is below it.
func InZone(name, apex string) bool {
	return name == apex || strings.HasSuffix(name, "."+apex)
}

// IsWildcard reports whether name starts with "*.".
func IsWildcard(name string) bool { return strings.HasPrefix(name, "*.") }

// RelativeToAbsolute resolves an API-supplied record name against a zone:
// "@" or "" is the apex, a name ending in "."+apex (or equal to it) is taken as
// absolute, anything else is relative to the apex.
func RelativeToAbsolute(name, apex string) string {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" || n == "@" {
		return apex
	}
	if InZone(n, apex) {
		return n
	}
	return n + "." + apex
}
