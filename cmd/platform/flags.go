package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// Bounds of repeatable flags, so a command line cannot grow a table
// without limit.
const (
	maxListFlag   = 64
	maxLabelFlags = 64
	maxCIDRFlags  = 1024
)

// stringList is a repeatable string flag.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(v string) error {
	if v == "" {
		return errors.New("empty value")
	}
	if len(*l) >= maxListFlag {
		return fmt.Errorf("at most %d values", maxListFlag)
	}
	*l = append(*l, v)
	return nil
}

// labelFlag is a repeatable k=v flag collecting into a map.
type labelFlag map[string]string

func (m labelFlag) String() string {
	parts := make([]string, 0, len(m))
	for _, k := range sortedKeys(m) {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ",")
}

func (m labelFlag) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	k = strings.TrimSpace(k)
	if !ok || k == "" {
		return fmt.Errorf("want key=value, got %q", v)
	}
	if _, dup := m[k]; !dup && len(m) >= maxLabelFlags {
		return fmt.Errorf("at most %d labels", maxLabelFlags)
	}
	m[k] = strings.TrimSpace(val)
	return nil
}

// prefixList is a repeatable CIDR flag (a bare address is a /32 or /128).
type prefixList []netip.Prefix

func (l *prefixList) String() string {
	parts := make([]string, len(*l))
	for i, p := range *l {
		parts[i] = p.String()
	}
	return strings.Join(parts, ",")
}

func (l *prefixList) Set(v string) error {
	if len(*l) >= maxCIDRFlags {
		return fmt.Errorf("at most %d prefixes", maxCIDRFlags)
	}
	p, err := parsePrefix(v)
	if err != nil {
		return err
	}
	*l = append(*l, p)
	return nil
}

func parsePrefix(v string) (netip.Prefix, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

// isLoopbackListen reports whether the listen address addr ("host:port")
// binds only loopback: a loopback IP or "localhost". An empty host (every
// interface) is not loopback.
func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
