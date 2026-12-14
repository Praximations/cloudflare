package main

import (
	"fmt"
	"net/url"
	"strings"
)

// checkProxyEnv refuses an HTTP(S)_PROXY setting that net/http would
// misuse without a word. http.ProxyFromEnvironment reads HTTPS_PROXY (or
// https_proxy) and HTTP_PROXY (or http_proxy) leniently: a value that
// does not parse as a URL with a scheme and a host is parsed again with
// "http://" in front, and one that still does not parse is dropped, so
// requests go direct. Since Go 1.26 (urlstrictcolons) url.Parse refuses
// an IPv6 address without brackets, so HTTPS_PROXY=http://2001:db8::1:3128
// became a proxy at host "http", port 80 (the scheme read as a host), and
// HTTPS_PROXY=2001:db8::1:3128 no proxy at all; both used to reach
// [2001:db8::1]:3128. The edge's requests to the control plane and the
// control plane's to its ACME CA use these variables, so a value that
// would go either way stops the command at start instead.
func checkProxyEnv(getenv func(string) string) error {
	for _, names := range [][2]string{{"HTTPS_PROXY", "https_proxy"}, {"HTTP_PROXY", "http_proxy"}} {
		name, v := names[0], getenv(names[0])
		if v == "" {
			name, v = names[1], getenv(names[1])
		}
		if v == "" {
			continue
		}
		if err := checkProxyValue(v); err != nil {
			return fmt.Errorf("%s=%q: %v; an IPv6 address must be in brackets, as in http://[2001:db8::1]:3128", name, v, err)
		}
	}
	return nil
}

// checkProxyValue follows net/http's parse of a proxy variable (its
// vendored golang.org/x/net/http/httpproxy) and reports a value it would
// drop, or read with "http://" in front although it has a scheme.
func checkProxyValue(v string) error {
	u, err := url.Parse(v)
	if err == nil && u.Scheme != "" && u.Host != "" {
		return nil
	}
	if strings.Contains(v, "://") {
		if err != nil {
			return fmt.Errorf("not a valid URL (%v), and net/http would read %q as the proxy's host", err, v[:strings.Index(v, "://")])
		}
		return fmt.Errorf("no proxy host")
	}
	if u, err = url.Parse("http://" + v); err != nil {
		return fmt.Errorf("not a valid proxy address (%v), and net/http would ignore it: requests would not use a proxy", err)
	}
	if u.Host == "" {
		return fmt.Errorf("no proxy host")
	}
	return nil
}
