package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
)

// TestConnLimitFlags: the connection limit flags of platform edge and the
// assemble.EdgeConfig fields they become (the edge reads 0 as its default
// and a negative value as off, so a flag's 0 is passed as -1).
func TestConnLimitFlags(t *testing.T) {
	exempt := func(n int) []string {
		var args []string
		for i := range n {
			args = append(args, "-conn-limit-exempt", fmt.Sprintf("10.%d.%d.0/24", i>>8, i&0xff))
		}
		return args
	}
	type limits struct {
		maxConns, perIP, streams, preMax, preIP int
		writeIdle                               time.Duration
		exempt                                  int
		plaintext                               bool
	}
	for _, tc := range []struct {
		name    string
		args    []string
		want    limits
		wantErr string
	}{
		{name: "defaults", want: limits{32768, 512, 100, 1024, 4, 60 * time.Second, 0, false}},
		{name: "caps off", args: []string{"-max-conns", "0", "-max-conns-per-ip", "0", "-response-write-idle-timeout", "0"},
			want: limits{-1, -1, 100, 1024, 4, -1, 0, false}},
		{name: "explicit values", args: []string{"-max-conns", "1000", "-max-conns-per-ip", "8", "-http2-max-streams", "1000",
			"-tunnel-preauth-max", "16", "-tunnel-preauth-per-ip", "1", "-response-write-idle-timeout", "5s",
			"-conn-limit-exempt", "100.64.0.0/10", "-admin-insecure-plaintext"},
			want: limits{1000, 8, 1000, 16, 1, 5 * time.Second, 1, true}},
		{name: "1000 exemptions", args: exempt(1000), want: limits{32768, 512, 100, 1024, 4, 60 * time.Second, 1000, false}},
		{name: "1001 exemptions", args: exempt(1001), wantErr: "at most 1000 -conn-limit-exempt prefixes, got 1001"},
		{name: "negative max-conns", args: []string{"-max-conns", "-1"}, wantErr: "-max-conns must be 0 (no cap) or more, got -1"},
		{name: "negative per-ip", args: []string{"-max-conns-per-ip", "-1"}, wantErr: "-max-conns-per-ip must be 0 (no cap) or more, got -1"},
		{name: "negative write idle", args: []string{"-response-write-idle-timeout", "-1s"}, wantErr: "-response-write-idle-timeout must be 0 (off) or more, got -1s"},
		{name: "no streams", args: []string{"-http2-max-streams", "0"}, wantErr: "-http2-max-streams must be 1 to 1000, got 0"},
		{name: "too many streams", args: []string{"-http2-max-streams", "1001"}, wantErr: "-http2-max-streams must be 1 to 1000, got 1001"},
		{name: "no pre-auth", args: []string{"-tunnel-preauth-max", "0"}, wantErr: "-tunnel-preauth-max must be 1 or more, got 0"},
		{name: "negative pre-auth per ip", args: []string{"-tunnel-preauth-per-ip", "-4"}, wantErr: "-tunnel-preauth-per-ip must be 1 or more, got -4"},
		{name: "cert without key", args: []string{"-admin-cert-file", "c.pem"}, wantErr: "-admin-cert-file and -admin-key-file go together"},
		{name: "key without cert", args: []string{"-admin-key-file", "k.pem"}, wantErr: "-admin-cert-file and -admin-key-file go together"},
		{name: "cert without admin", args: []string{"-admin", "", "-admin-cert-file", "c.pem", "-admin-key-file", "k.pem"}, wantErr: "-admin-cert-file needs -admin"},
		{name: "cert and plaintext", args: []string{"-admin-cert-file", "c.pem", "-admin-key-file", "k.pem", "-admin-insecure-plaintext"},
			wantErr: "-admin-insecure-plaintext and -admin-cert-file exclude each other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("edge", flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			f := &edgeFlags{}
			f.define(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			err := f.checkConnLimits()
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var cfg assemble.EdgeConfig
			f.applyConnLimits(&cfg)
			got := limits{cfg.MaxConns, cfg.MaxConnsPerIP, cfg.HTTP2MaxStreams, cfg.TunnelPreAuthMax, cfg.TunnelPreAuthPerIP,
				cfg.ResponseWriteIdleTimeout, len(cfg.ConnLimitExempt), cfg.AdminInsecurePlaintext}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestConnLimitFlagErrorsAreUsageErrors: platform edge refuses bad
// connection limit flags with exit code 2 before starting anything.
func TestConnLimitFlagErrorsAreUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		inErr string
	}{
		{[]string{"-max-conns", "-5"}, "-max-conns must be 0 (no cap) or more"},
		{[]string{"-max-conns-per-ip", "-5"}, "-max-conns-per-ip must be 0 (no cap) or more"},
		{[]string{"-http2-max-streams", "2000"}, "-http2-max-streams must be 1 to 1000"},
		{[]string{"-tunnel-preauth-per-ip", "0"}, "-tunnel-preauth-per-ip must be 1 or more"},
		{[]string{"-response-write-idle-timeout", "-1m"}, "-response-write-idle-timeout must be 0 (off) or more"},
		{[]string{"-conn-limit-exempt", "10.0.0.0/33"}, "conn-limit-exempt"},
		{[]string{"-admin-cert-file", "c.pem"}, "-admin-cert-file and -admin-key-file go together"},
	} {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"edge", "-config-file", "x", "-http", "", "-https", "", "-dns", "", "-tunnel", ""}, tc.args...)
			if !strings.Contains(strings.Join(tc.args, " "), "-admin-") {
				args = append(args, "-admin", "")
			}
			if code := run(context.Background(), args, &stdout, &stderr); code != exitUsage {
				t.Fatalf("exit %d, want %d; stderr:\n%s", code, exitUsage, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.inErr) {
				t.Fatalf("stderr lacks %q:\n%s", tc.inErr, stderr.String())
			}
		})
	}
}

// loopbackCert returns a self-signed certificate for 127.0.0.1 and its key,
// in PEM, and a pool that trusts it.
func loopbackCert(t *testing.T) (certPEM, keyPEM string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "admin"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(leaf)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})), pool
}

// TestAdminTLSFlags: with -admin-cert-file and -admin-key-file the admin
// listener serves HTTPS (TLS 1.2 at least) and refuses plain HTTP.
func TestAdminTLSFlags(t *testing.T) {
	dir := t.TempDir()
	certPEM, keyPEM, pool := loopbackCert(t)
	cert := writeFile(t, filepath.Join(dir, "admin.pem"), certPEM, 0o644)
	key := writeFile(t, filepath.Join(dir, "admin.key"), keyPEM, 0o600)
	ed := start(t, "edge", "-config-file", publishedConfig(t, nil), "-state-dir", filepath.Join(dir, "state"), "-edge-id", "edge-tls",
		"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", "127.0.0.1:0", "-log-level", "info",
		"-admin-cert-file", cert, "-admin-key-file", key)
	admin := ed.waitFor(ed.err, regexp.MustCompile(`msg="edge starting" .*admin=(\S+)`))[1]

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	var resp *http.Response
	deadline := time.Now().Add(8 * time.Second)
	for {
		var err error
		resp, err = client.Get("https://" + admin + "/livez")
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET https://%s/livez: %v\n%s", admin, err, ed.err.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil {
		t.Fatalf("GET /livez over TLS: %d, TLS %v", resp.StatusCode, resp.TLS != nil)
	}
	plain, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + admin + "/livez")
	if err == nil {
		plain.Body.Close()
		if plain.StatusCode == http.StatusOK {
			t.Fatal("the admin listener answered plain HTTP")
		}
	}
	if strings.Contains(ed.err.String(), "admin_plaintext") {
		t.Fatalf("admin_plaintext logged with TLS:\n%s", ed.err.String())
	}
	if code := ed.stop(); code != exitOK {
		t.Fatalf("exit %d", code)
	}
}

// TestAdminTLSFlagFileErrors: unreadable or mismatched admin certificate
// files fail the command, naming the admin flags.
func TestAdminTLSFlagFileErrors(t *testing.T) {
	dir := t.TempDir()
	certPEM, _, _ := loopbackCert(t)
	_, otherKey, _ := loopbackCert(t)
	cert := writeFile(t, filepath.Join(dir, "admin.pem"), certPEM, 0o644)
	key := writeFile(t, filepath.Join(dir, "other.key"), otherKey, 0o600)
	base := []string{"edge", "-config-file", filepath.Join(dir, "config.json"), "-state-dir", filepath.Join(dir, "state"),
		"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", "127.0.0.1:0"}
	for _, tc := range []struct{ name, cert, key, want string }{
		{"missing certificate", filepath.Join(dir, "missing.pem"), key, "-admin-cert-file: open"},
		{"mismatched key", cert, key, "-admin-cert-file/-admin-key-file:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCmd(append(base, "-admin-cert-file", tc.cert, "-admin-key-file", tc.key)...)
			if code != exitFail || !strings.Contains(stderr, tc.want) {
				t.Fatalf("exit %d, want %d naming %q:\n%s", code, exitFail, tc.want, stderr)
			}
		})
	}
}

// TestConnLimitFlagsReachTheEdge: the connection limit flags reach the
// running edge. With -max-conns-per-ip 1, a second connection from
// 127.0.0.1 is refused while the first is open, and counted; once the first
// closes, a new one is served.
func TestConnLimitFlagsReachTheEdge(t *testing.T) {
	dir := t.TempDir()
	ed := start(t, "edge", "-config-file", publishedConfig(t, nil), "-state-dir", filepath.Join(dir, "state"), "-edge-id", "edge-limits",
		"-http", "127.0.0.1:0", "-https", "", "-dns", "", "-tunnel", "", "-admin", "127.0.0.1:0", "-log-level", "info",
		"-max-conns-per-ip", "1")
	m := ed.waitFor(ed.err, regexp.MustCompile(`msg="edge serving" .* http=(\S+) .* admin=(\S+)`))
	httpAddr, admin := m[1], m[2]

	metric := func(sample string) float64 {
		t.Helper()
		resp, err := http.Get("http://" + admin + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			if v, ok := strings.CutPrefix(line, sample+" "); ok {
				var f float64
				if _, err := fmt.Sscan(v, &f); err != nil {
					t.Fatalf("%s: %v", sample, err)
				}
				return f
			}
		}
		return 0
	}
	waitUntil := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s\n%s", what, ed.err.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	get := func() (int, error) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := c.Get("http://" + httpAddr + "/")
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}

	held, err := net.Dial("tcp", httpAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	waitUntil("the held connection to be open", func() bool { return metric("edge_conns_open") >= 1 })
	if code, err := get(); err == nil {
		t.Fatalf("a second connection from 127.0.0.1 was served (%d) with -max-conns-per-ip 1", code)
	}
	if n := metric(`edge_conn_refused_total{listener="http",reason="per_ip"}`); n < 1 {
		t.Fatalf("edge_conn_refused_total{listener=\"http\",reason=\"per_ip\"} = %v, want at least 1", n)
	}
	held.Close()
	waitUntil("a connection to be served after the held one closed", func() bool { _, err := get(); return err == nil })
	if code := ed.stop(); code != exitOK {
		t.Fatalf("exit %d", code)
	}
}
