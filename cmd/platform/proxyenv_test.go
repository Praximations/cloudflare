package main

import (
	"bytes"
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/http/httpproxy"
)

// TestCheckProxyEnv is the regression test of review finding
// tc-behaviour-4: since Go 1.26 (urlstrictcolons) net/http reads an
// HTTPS_PROXY with an IPv6 address without brackets as a proxy at host
// "http" (with a scheme) or drops it (without one), where it used to
// reach the address. checkProxyEnv refuses exactly the values net/http
// would misread, which the edge and the control plane then refuse at
// start.
func TestCheckProxyEnv(t *testing.T) {
	for _, tc := range []struct {
		v     string
		inErr string // "" accepted
	}{
		{"", ""},
		{"http://proxy.example:3128", ""},
		{"https://proxy.example", ""},
		{"proxy.example:3128", ""},
		{"http://[2001:db8::1]:3128", ""},
		{"[2001:db8::1]:3128", ""},
		{"socks5://[::1]:1080", ""},
		{"http://user:pass@proxy.example:3128", ""},
		{"http://2001:db8::1:3128", `read "http" as the proxy's host`},
		{"https://2001:db8::1", `read "https" as the proxy's host`},
		{"2001:db8::1:3128", "would ignore it"},
		{"http://", "no proxy host"},
	} {
		for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
			err := checkProxyEnv(func(n string) string {
				if n == name {
					return tc.v
				}
				return ""
			})
			switch {
			case tc.inErr == "" && err != nil:
				t.Errorf("%s=%q: %v, want accepted", name, tc.v, err)
			case tc.inErr != "" && (err == nil || !strings.Contains(err.Error(), tc.inErr) || !strings.Contains(err.Error(), name+"=") || !strings.Contains(err.Error(), "brackets")):
				t.Errorf("%s=%q: %v, want an error naming the variable, %q and the brackets", name, tc.v, err, tc.inErr)
			}
		}
		// What net/http's own parser (the same code as golang.org/x/net's
		// httpproxy) makes of the value: an accepted value is a proxy at
		// the host it names; a refused one is no proxy, or one at the
		// scheme's name.
		if tc.v == "" {
			continue
		}
		pf := (&httpproxy.Config{HTTPSProxy: tc.v}).ProxyFunc()
		got, err := pf(&url.URL{Scheme: "https", Host: "cp.example.test", Path: "/"})
		misread := err != nil || got == nil || got.Hostname() == "http" || got.Hostname() == "https"
		if misread != (tc.inErr != "") {
			t.Errorf("HTTPS_PROXY=%q: net/http's proxy %v (%v), but checkProxyEnv says refused=%v", tc.v, got, err, tc.inErr != "")
		}
	}
	// The upper-case variable wins, as in net/http.
	if err := checkProxyEnv(func(n string) string {
		return map[string]string{"HTTPS_PROXY": "http://[2001:db8::1]:3128", "https_proxy": "http://2001:db8::1:3128"}[n]
	}); err != nil {
		t.Errorf("HTTPS_PROXY set and valid, https_proxy ignored by net/http: %v", err)
	}
}

// TestProxyEnvRefusedAtStart: the edge with -control, and the control
// plane with -acme-directory, refuse a proxy variable net/http would
// misread; without them (no request uses it) they do not look.
func TestProxyEnvRefusedAtStart(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://2001:db8::1:3128")
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"edge", []string{"edge", "-control", "https://cp.example.test", "-edge-id", "e1", "-state-dir", filepath.Join(dir, "state"),
			"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", ""}},
		{"control", []string{"control", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", filepath.Join(dir, "admin.token"),
			"-acme-directory", "https://acme.example.test/directory", "-acme-account-key-file", filepath.Join(dir, "acme.key")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(context.Background(), tc.args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
			}
			if !strings.Contains(stderr.String(), `HTTPS_PROXY="http://2001:db8::1:3128"`) || !strings.Contains(stderr.String(), "brackets") {
				t.Fatalf("stderr does not name the variable and the brackets:\n%s", stderr.String())
			}
		})
	}
}
