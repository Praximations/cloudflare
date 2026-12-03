package certs

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// maxHostnames bounds the SANs in one IssueRequest (the platform limit
	// is 50 SANs per certificate).
	maxHostnames = 50
	// maxHostnameLen is the longest DNS name in presentation form.
	maxHostnameLen = 253
)

// checkRequest validates the issuer-independent parts of req. Hostnames
// must already be canonical (the control plane normalises them); this is a
// defence-in-depth check of shape and limits, not a full DNS name parser.
func checkRequest(req IssueRequest) error {
	if req.Key == nil {
		return errors.New("certs: issue request has no key")
	}
	if len(req.Hostnames) == 0 || len(req.Hostnames) > maxHostnames {
		return fmt.Errorf("certs: issue request must list between 1 and %d hostnames, got %d",
			maxHostnames, len(req.Hostnames))
	}
	seen := make(map[string]bool, len(req.Hostnames))
	for _, h := range req.Hostnames {
		if err := checkHostname(h); err != nil {
			return err
		}
		if seen[h] {
			return fmt.Errorf("certs: duplicate hostname %q", h)
		}
		seen[h] = true
	}
	return nil
}

// checkHostname rejects names that are empty, too long, have empty labels,
// or contain characters other than letters, digits, '-' and '_' in their
// labels. A single leading "*." wildcard label is allowed.
func checkHostname(h string) error {
	if h == "" || len(h) > maxHostnameLen {
		return fmt.Errorf("certs: invalid hostname %q: length must be 1 to %d", h, maxHostnameLen)
	}
	name := strings.TrimPrefix(h, "*.")
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return fmt.Errorf("certs: invalid hostname %q: empty label", h)
		}
		for _, r := range label {
			if !isHostnameRune(r) {
				return fmt.Errorf("certs: invalid hostname %q: unexpected character %q", h, r)
			}
		}
	}
	return nil
}

func isHostnameRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	case r == '-', r == '_':
		return true
	}
	return false
}
