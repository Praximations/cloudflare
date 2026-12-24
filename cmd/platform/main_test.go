package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/store"
)

// syncBuffer is a bytes.Buffer safe for a writer goroutine and a reader.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// runCmd runs a command to completion and returns its exit code and
// output. A command still running after 20s is stopped (a regression that
// makes it run instead of failing then fails the test instead of hanging
// it).
func runCmd(args ...string) (code int, stdout, stderr string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var out, errb syncBuffer
	code = run(ctx, args, &out, &errb)
	return code, out.String(), errb.String()
}

// proc is a command running in the background until stop.
type proc struct {
	t      *testing.T
	cancel context.CancelFunc
	done   chan int
	out    *syncBuffer
	err    *syncBuffer
}

// start runs a command in the background; the test's cleanup stops it if
// the test did not.
func start(t *testing.T, args ...string) *proc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	p := &proc{t: t, cancel: cancel, done: make(chan int, 1), out: &syncBuffer{}, err: &syncBuffer{}}
	go func() { p.done <- run(ctx, args, p.out, p.err) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-p.done:
		case <-time.After(20 * time.Second):
		}
	})
	return p
}

// stop asks the command to shut down and returns its exit code.
func (p *proc) stop() int {
	p.t.Helper()
	p.cancel()
	select {
	case code := <-p.done:
		p.done <- code // for the cleanup
		return code
	case <-time.After(20 * time.Second):
		p.t.Fatalf("command did not stop within 20s\nstderr:\n%s", p.err.String())
		return -1
	}
}

// waitFor waits until re matches the stream and returns the submatches.
func (p *proc) waitFor(stream *syncBuffer, re *regexp.Regexp) []string {
	p.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if m := re.FindStringSubmatch(stream.String()); m != nil {
			return m
		}
		select {
		case code := <-p.done:
			p.done <- code
			p.t.Fatalf("command exited with %d before %q appeared\nstdout:\n%s\nstderr:\n%s", code, re, p.out.String(), p.err.String())
		default:
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("%q did not appear\nstdout:\n%s\nstderr:\n%s", re, p.out.String(), p.err.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// apiClient talks to a control plane's REST API with an admin token.
type apiClient struct {
	t     *testing.T
	base  string // http://host:port
	token string
}

// do sends a request and decodes the JSON answer into out; it fails the
// test on a status >= 300 and returns the X-Config-Revision header.
func (c apiClient) do(method, path string, body, out any) uint64 {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		c.t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			c.t.Fatalf("%s %s: decode %s: %v", method, path, raw, err)
		}
	}
	rev, _ := strconv.ParseUint(resp.Header.Get("X-Config-Revision"), 10, 64)
	return rev
}

func (c apiClient) id(method, path string, body any) (string, uint64) {
	c.t.Helper()
	var obj struct {
		ID string `json:"id"`
	}
	rev := c.do(method, path, body, &obj)
	return obj.ID, rev
}

func TestCommandLine(t *testing.T) {
	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		inOut    string // substring of stdout
		inErr    string // substring of stderr
		notInOut string
	}{
		{name: "no arguments", args: nil, code: exitUsage, inErr: "usage: platform <command>"},
		{name: "unknown command", args: []string{"frobnicate"}, code: exitUsage, inErr: `unknown command "frobnicate"`},
		{name: "help", args: []string{"help"}, code: exitOK, inOut: "check-config"},
		{name: "--help", args: []string{"--help"}, code: exitOK, inOut: "connector"},
		{name: "help command", args: []string{"help", "edge"}, code: exitOK, inOut: "-join-token-file"},
		{name: "help control", args: []string{"help", "control"}, code: exitOK, inOut: "-signing-key-file"},
		{name: "help unknown", args: []string{"help", "nope"}, code: exitUsage, inErr: "unknown command"},
		{name: "help too many", args: []string{"help", "a", "b"}, code: exitUsage, inErr: "usage: platform help"},
		{name: "command -h", args: []string{"keygen", "-h"}, code: exitOK, inErr: "-out"},
		{name: "bad flag", args: []string{"version", "-nope"}, code: exitUsage, inErr: "flag provided but not defined"},
		{name: "positional args", args: []string{"version", "extra"}, code: exitUsage, inErr: "unexpected arguments: extra"},
		{name: "bad log level", args: []string{"version", "-log-level", "loud"}, code: exitUsage, inErr: "invalid -log-level"},
		{name: "version", args: []string{"version"}, code: exitOK, inOut: "platform dev\ncommit: dev\ngo: go1."},
		{name: "keygen without -out", args: []string{"keygen"}, code: exitUsage, inErr: "-out is required"},
		{name: "check-config without file", args: []string{"check-config"}, code: exitUsage, inErr: "-config-file is required"},
		{name: "connector without edge", args: []string{"connector", "-tunnel-id", "t", "-secret-file", "s", "-origin", "http://127.0.0.1:1"}, code: exitUsage, inErr: "-edge is required"},
		{name: "connector without secret", args: []string{"connector", "-edge", "127.0.0.1:1", "-tunnel-id", "t", "-origin", "http://x"}, code: exitUsage, inErr: "-secret-file is required"},
		{name: "control without store", args: []string{"control", "-admin-token-file", "x"}, code: exitUsage, inErr: "-store-file is required"},
		{name: "control without token", args: []string{"control", "-store-file", "x"}, code: exitUsage, inErr: "-admin-token-file is required"},
		{name: "control plaintext on all interfaces", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-listen", ":8000"}, code: exitUsage, inErr: "refusing plain HTTP"},
		{name: "control half TLS", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-tls-cert-file", "c"}, code: exitUsage, inErr: "go together"},
		{name: "control acme without key", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-acme-directory", "https://acme.test/dir"}, code: exitUsage, inErr: "-acme-account-key-file"},
		{name: "control bad edge addr", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-edge-addr", "not-an-ip"}, code: exitUsage, inErr: "-edge-addr"},
		// Values only control.New would refuse are usage errors naming the
		// flag, found before anything is opened (the files x and y do not
		// exist).
		{name: "control bad lane", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-rollout-lane", "bogus"}, code: exitUsage, inErr: `-rollout-lane "bogus": want normal, emergency or immediate`},
		{name: "control long seed wait", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-rollout-seed-wait", "20m"}, code: exitUsage, inErr: "-rollout-seed-wait 20m0s: at most 10m0s"},
		{name: "control negative tick", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-rollout-tick", "-1s"}, code: exitUsage, inErr: "-rollout-tick -1s: must not be negative"},
		{name: "control negative token TTL", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-node-token-ttl", "-1h"}, code: exitUsage, inErr: "-node-token-ttl"},
		{name: "control long clock skew", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-max-clock-skew", "2h"}, code: exitUsage, inErr: "-max-clock-skew"},
		{name: "control slow analytics", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-analytics-interval", "20s"}, code: exitUsage, inErr: "-analytics-interval 20s: at most 15s"},
		{name: "control long analytics window", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-analytics-window", "4h"}, code: exitUsage, inErr: "-analytics-window 4h0m0s"},
		{name: "control partial analytics minute", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-analytics-window", "90s"}, code: exitUsage, inErr: "whole minutes"},
		{name: "control negative config size", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-max-config-bytes", "-5"}, code: exitUsage, inErr: "-max-config-bytes -5"},
		{name: "control unknown issuer", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-default-issuer", "bogus"}, code: exitUsage, inErr: `-default-issuer "bogus"`},
		{name: "control devca issuer without dev CA", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-default-issuer", "devca"}, code: exitUsage, inErr: "needs -dev-ca"},
		{name: "control acme issuer without ACME", args: []string{"control", "-store-file", "x", "-admin-token-file", "y", "-dev-ca", "-default-issuer", "acme"}, code: exitUsage, inErr: "needs -acme-directory"},
		{name: "edge without source", args: []string{"edge"}, code: exitUsage, inErr: "exactly one of -control and -config-file"},
		{name: "edge with two sources", args: []string{"edge", "-control", "http://127.0.0.1:1", "-config-file", "x"}, code: exitUsage, inErr: "exactly one of"},
		{name: "edge with both tokens", args: []string{"edge", "-control", "http://127.0.0.1:1", "-token-file", "a", "-join-token-file", "b"}, code: exitUsage, inErr: "exclude each other"},
		{name: "edge file with token", args: []string{"edge", "-config-file", "x", "-token-file", "a"}, code: exitUsage, inErr: "need -control"},
		{name: "edge bad label", args: []string{"edge", "-label", "novalue"}, code: exitUsage, inErr: "want key=value"},
		{name: "edge bad cidr", args: []string{"edge", "-origin-allow-cidr", "10.0.0.0/33"}, code: exitUsage, inErr: "origin-allow-cidr"},
		{name: "edge public admin without token", args: []string{"edge", "-config-file", "x", "-admin", "0.0.0.0:0", "-http", "", "-https", "", "-dns", "", "-tunnel", ""}, code: exitUsage, inErr: "set -admin-token-file"},
		{name: "edge public admin without token, all interfaces", args: []string{"edge", "-config-file", "x", "-admin", ":0", "-http", "", "-https", "", "-dns", "", "-tunnel", ""}, code: exitUsage, inErr: "unauthenticated admin listener"},
		{name: "dev public api", args: []string{"dev", "-api", "0.0.0.0:0"}, code: exitUsage, inErr: "refusing plain HTTP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out, errOut := runCmd(tc.args...)
			if code != tc.code {
				t.Errorf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, out, errOut)
			}
			if tc.inOut != "" && !strings.Contains(out, tc.inOut) {
				t.Errorf("stdout lacks %q:\n%s", tc.inOut, out)
			}
			if tc.inErr != "" && !strings.Contains(errOut, tc.inErr) {
				t.Errorf("stderr lacks %q:\n%s", tc.inErr, errOut)
			}
		})
	}
}

// Lines of package log, which net/http writes as often as a peer wants, are
// debug lines.
func TestStandardLogIsDebug(t *testing.T) {
	for level, want := range map[string]bool{"info": false, "debug": true} {
		var out, errb syncBuffer
		if code := run(t.Context(), []string{"version", "-log-level", level}, &out, &errb); code != exitOK {
			t.Fatalf("exit code %d: %s", code, &errb)
		}
		log.Print("from a peer")
		if got := strings.Contains(errb.String(), "from a peer"); got != want {
			t.Errorf("-log-level %s: logged %v, want %v: %q", level, got, want, &errb)
		}
	}
}

func TestFlagTypes(t *testing.T) {
	labels := labelFlag{}
	for _, v := range []string{"region=eu-west", " rack = r1 ", "region=us-east"} {
		if err := labels.Set(v); err != nil {
			t.Fatalf("Set(%q): %v", v, err)
		}
	}
	if labels.String() != "rack=r1,region=us-east" {
		t.Errorf("labels %q", labels.String())
	}
	for _, bad := range []string{"novalue", "=v", ""} {
		if err := labels.Set(bad); err == nil {
			t.Errorf("label %q accepted", bad)
		}
	}

	var list stringList
	for i := range maxListFlag {
		if err := list.Set(fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := list.Set("one-too-many"); err == nil {
		t.Error("stringList is unbounded")
	}
	if err := list.Set(""); err == nil {
		t.Error("empty value accepted")
	}

	var prefixes prefixList
	for in, want := range map[string]string{"10.1.2.3/8": "10.0.0.0/8", "192.0.2.1": "192.0.2.1/32", "::ffff:192.0.2.1": "192.0.2.1/32", "2001:db8::/32": "2001:db8::/32"} {
		prefixes = nil
		if err := prefixes.Set(in); err != nil || prefixes[0] != netip.MustParsePrefix(want) {
			t.Errorf("prefix %q: %v %v, want %s", in, prefixes, err, want)
		}
	}
	if err := prefixes.Set("nope"); err == nil {
		t.Error("bad prefix accepted")
	}

	for addr, want := range map[string]bool{
		"127.0.0.1:8000": true, "[::1]:80": true, "localhost:1": true, "127.1.2.3:0": true,
		":8000": false, "0.0.0.0:80": false, "192.0.2.1:80": false, "example.com:80": false, "nonsense": false,
	} {
		if got := isLoopbackListen(addr); got != want {
			t.Errorf("isLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestControlOptionsFromFlags(t *testing.T) {
	f := &controlFlags{
		edgeAddrs:     stringList{"192.0.2.1", "2001:db8::1@eu-west"},
		nameservers:   stringList{"ns1.example.net=192.0.2.53,2001:db8::53", "ns2.example.net"},
		platformZone:  "example.net",
		proxiedTTL:    60,
		acmeDirectory: "https://acme.test/directory",
		rolloutLane:   "emergency",
	}
	o, err := f.options()
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Platform.EdgeAddrs) != 2 || o.Platform.EdgeAddrs[1].IP != "2001:db8::1" || o.Platform.EdgeAddrs[1].Region != "eu-west" {
		t.Errorf("edge addrs %+v", o.Platform.EdgeAddrs)
	}
	if len(o.Platform.Nameservers) != 2 || len(o.Platform.Nameservers[0].Addrs) != 2 || o.Platform.Nameservers[1].Addrs != nil {
		t.Errorf("nameservers %+v", o.Platform.Nameservers)
	}
	if o.DefaultIssuer != "acme" || o.Platform.ProxiedTTL != 60 || o.RolloutLane != "emergency" || o.CheckDelegation != nil {
		t.Errorf("options %+v", o)
	}
	f.devCA = true
	if o, _ := f.options(); o.DefaultIssuer != "" {
		t.Errorf("default issuer %q with the dev CA, want the control default", o.DefaultIssuer)
	}
	f.delegationResolver = "192.0.2.53:53"
	if o, err := f.options(); err != nil || o.CheckDelegation == nil {
		t.Errorf("delegation resolver: %v", err)
	}
	for _, bad := range []*controlFlags{
		{nameservers: stringList{"=192.0.2.1"}},
		{nameservers: stringList{"ns1.example.net=nope"}},
		{delegationResolver: "no-port"},
	} {
		if _, err := bad.options(); err == nil {
			t.Errorf("flags %+v accepted", bad)
		}
	}
}

// TestControlBadFlagCreatesNothing checks that a bad flag value is refused
// before the store file is created.
func TestControlBadFlagCreatesNothing(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	storeFile := filepath.Join(dir, "store.json")
	code, _, stderr := runCmd("control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", tok, "-rollout-lane", "bogus")
	if code != exitUsage || strings.Contains(stderr, "RolloutLane") {
		t.Fatalf("exit %d, want %d naming the flag: %s", code, exitUsage, stderr)
	}
	if _, err := os.Stat(storeFile); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the refused command created the store file: %v", err)
	}
}

// TestControlFlagBoundsMatchControl checks that the flag checks accept
// exactly what control.New accepts, at and just past each bound.
func TestControlFlagBoundsMatchControl(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tc := range []struct {
		name string
		set  func(*controlFlags)
		ok   bool
	}{
		{"lane normal", func(f *controlFlags) { f.rolloutLane = "normal" }, true},
		{"lane bogus", func(f *controlFlags) { f.rolloutLane = "bogus" }, false},
		{"seed wait at max", func(f *controlFlags) { f.rolloutSeedWait = maxRolloutSeedWait }, true},
		{"seed wait past max", func(f *controlFlags) { f.rolloutSeedWait = maxRolloutSeedWait + 1 }, false},
		{"seed wait negative", func(f *controlFlags) { f.rolloutSeedWait = -1 }, false},
		{"tick negative", func(f *controlFlags) { f.rolloutTick = -1 }, false},
		{"token TTL negative", func(f *controlFlags) { f.nodeTokenTTL = -1 }, false},
		{"token rotate grace negative", func(f *controlFlags) { f.nodeTokenRotateGrace = -1 }, false},
		{"token rotate grace", func(f *controlFlags) { f.nodeTokenRotateGrace = time.Hour }, true},
		{"feed interval negative", func(f *controlFlags) { f.feedInterval = -1 }, false},
		{"clock skew at max", func(f *controlFlags) { f.maxClockSkew = maxClockSkew }, true},
		{"clock skew past max", func(f *controlFlags) { f.maxClockSkew = maxClockSkew + 1 }, false},
		{"clock skew negative", func(f *controlFlags) { f.maxClockSkew = -1 }, false},
		{"analytics interval at max", func(f *controlFlags) { f.analyticsInterval = maxAnalyticsInterval }, true},
		{"analytics interval past max", func(f *controlFlags) { f.analyticsInterval = maxAnalyticsInterval + 1 }, false},
		{"analytics disabled", func(f *controlFlags) { f.analyticsInterval = -1 }, true},
		{"analytics window at max", func(f *controlFlags) { f.analyticsWindow = maxAnalyticsWindow }, true},
		{"analytics window past max", func(f *controlFlags) { f.analyticsWindow = maxAnalyticsWindow + time.Minute }, false},
		{"analytics window one minute", func(f *controlFlags) { f.analyticsWindow = time.Minute }, true},
		{"analytics window partial minute", func(f *controlFlags) { f.analyticsWindow = 90 * time.Second }, false},
		{"analytics window under a minute", func(f *controlFlags) { f.analyticsWindow = 30 * time.Second }, false},
		{"config bytes at max", func(f *controlFlags) { f.maxConfigBytes = edgeconfig.MaxEncodedSize }, true},
		{"config bytes past max", func(f *controlFlags) { f.maxConfigBytes = edgeconfig.MaxEncodedSize + 1 }, false},
		{"config bytes one", func(f *controlFlags) { f.maxConfigBytes = 1 }, true},
		{"config bytes negative", func(f *controlFlags) { f.maxConfigBytes = -1 }, false},
		{"issuer bogus", func(f *controlFlags) { f.defaultIssuer = "bogus" }, false},
		{"issuer devca", func(f *controlFlags) { f.devCA, f.defaultIssuer = true, "devca" }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &controlFlags{}
			tc.set(f)
			if _, err := f.options(); (err == nil) != tc.ok {
				t.Errorf("flag check: %v, want ok %v", err, tc.ok)
			}
			o, err := f.build()
			if err != nil {
				t.Fatal(err)
			}
			o.Store, o.Hub, o.Logger = store.NewMemory(), configsync.NewHub(configsync.HubOptions{Logger: quiet}), quiet
			if _, err := control.New(o); (err == nil) != tc.ok {
				t.Errorf("control.New: %v, want ok %v", err, tc.ok)
			}
		})
	}
}
