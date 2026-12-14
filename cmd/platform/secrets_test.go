package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func writeFile(t *testing.T, path, content string, mode os.FileMode) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // umask
		t.Fatal(err)
	}
	return path
}

func TestReadSecretFile(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, content string
		mode          os.FileMode
		want, err     string
		warn          bool
	}{
		{name: "trimmed", content: "  s3cret\n", mode: 0o600, want: "s3cret"},
		{name: "group readable", content: "s3cret", mode: 0o640, want: "s3cret", warn: true},
		{name: "world readable", content: "s3cret", mode: 0o604, want: "s3cret", warn: true},
		{name: "empty", content: " \n\t", mode: 0o600, err: "is empty"},
		{name: "two lines", content: "a\nb\n", mode: 0o600, err: "more than one line"},
		{name: "oversized", content: strings.Repeat("x", maxSecretFile+1), mode: 0o600, err: "exceeds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeFile(t, filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")), tc.content, tc.mode)
			var logs syncBuffer
			got, err := readSecretFile(slog.New(slog.NewTextHandler(&logs, nil)), "token-file", path)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("error %v, want %q", err, tc.err)
				}
				if strings.Contains(err.Error(), "s3cret") {
					t.Fatal("the error quotes the secret")
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v; want %q", got, err, tc.want)
			}
			if warned := strings.Contains(logs.String(), "chmod 600"); warned != tc.warn {
				t.Errorf("warned %v, want %v: %s", warned, tc.warn, logs.String())
			}
			if strings.Contains(logs.String(), "s3cret") {
				t.Error("the secret was logged")
			}
		})
	}
	if _, err := readSecretFile(slog.Default(), "token-file", filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
	if _, err := readSecretFile(slog.Default(), "token-file", dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory: %v", err)
	}
}

// TestEdgeTunnelTLSFlagNames checks that `platform edge` names its own
// flags (-tunnel-cert-file, -tunnel-key-file) in tunnel certificate errors
// and in the key file's permission warning.
func TestEdgeTunnelTLSFlagNames(t *testing.T) {
	dir := t.TempDir()
	certPEM, _, err := certs.GenerateCA("tunnel", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := certs.GenerateCA("other", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := writeFile(t, filepath.Join(dir, "tunnel.pem"), string(certPEM), 0o644)
	key := writeFile(t, filepath.Join(dir, "tunnel.key"), string(otherKey), 0o644) // shared, and not cert's key
	base := []string{"edge", "-config-file", filepath.Join(dir, "config.json"), "-http", "", "-https", "", "-dns", "", "-admin", "", "-tunnel", "127.0.0.1:0"}
	for _, tc := range []struct {
		name       string
		cert, key  string
		want, warn string
	}{
		{"missing certificate", filepath.Join(dir, "missing.pem"), key, "-tunnel-cert-file: open", ""},
		{"mismatched key", cert, key, "-tunnel-cert-file/-tunnel-key-file:", "flag=-tunnel-key-file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCmd(append(base, "-tunnel-cert-file", tc.cert, "-tunnel-key-file", tc.key)...)
			if code != exitFail || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "-tls-") {
				t.Fatalf("exit %d, want %d naming %q and no -tls- flag:\n%s", code, exitFail, tc.want, stderr)
			}
			if tc.warn != "" && (!strings.Contains(stderr, "chmod 600") || !strings.Contains(stderr, tc.warn)) {
				t.Fatalf("no permission warning naming %s:\n%s", tc.warn, stderr)
			}
		})
	}
}

func TestSigningKeyFiles(t *testing.T) {
	priv, privPEM, pubPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseSigningKey(privPEM)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("parseSigningKey: %v", err)
	}
	pub, err := parsePublicKey(pubPEM)
	if err != nil || !pub.Equal(priv.Public()) {
		t.Fatalf("parsePublicKey: %v", err)
	}
	if _, err := parsePublicKey(privPEM); err == nil || !strings.Contains(err.Error(), "private key") {
		t.Errorf("a private key accepted as a trusted key: %v", err)
	}
	if _, err := parseSigningKey(pubPEM); err == nil {
		t.Error("a public key accepted as a signing key")
	}
	for _, bad := range [][]byte{nil, []byte("garbage"), []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")} {
		if _, err := parsePublicKey(bad); err == nil {
			t.Errorf("parsePublicKey(%q) accepted", bad)
		}
		if _, err := parseSigningKey(bad); err == nil {
			t.Errorf("parseSigningKey(%q) accepted", bad)
		}
	}

	dir := t.TempDir()
	pubPath := writeFile(t, filepath.Join(dir, "k.pub"), string(pubPEM), 0o644)
	keys, err := loadTrustedKeys([]string{pubPath})
	if err != nil || len(keys) != 1 || !keys[edgeconfig.KeyID(priv.Public().(ed25519.PublicKey))].Equal(pub) {
		t.Fatalf("loadTrustedKeys: %v %v", keys, err)
	}
	if keys, err := loadTrustedKeys(nil); err != nil || keys != nil {
		t.Fatalf("no trusted keys: %v %v", keys, err)
	}
	many := make([]string, edgeconfig.MaxSignatures+1)
	if _, err := loadSigningKeys(slog.Default(), many); err == nil {
		t.Error("more signing keys than signatures accepted")
	}
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "signing.key")
	code, stdout, stderr := runCmd("keygen", "-out", out)
	if code != exitOK {
		t.Fatalf("keygen: exit %d: %s", code, stderr)
	}
	for path, mode := range map[string]os.FileMode{out: 0o600, out + ".pub": 0o644} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v mode %v, want %v", path, err, fi.Mode().Perm(), mode)
		}
	}
	b, _ := os.ReadFile(out)
	priv, err := parseSigningKey(b)
	if err != nil {
		t.Fatal(err)
	}
	id := edgeconfig.KeyID(priv.Public().(ed25519.PublicKey))
	for _, want := range []string{"key id:     " + id, "-signing-key-file " + out, "-trusted-key-file " + out + ".pub", "public key: "} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, string(b)) || strings.Contains(stderr, "PRIVATE") {
		t.Error("the private key was printed")
	}

	// Never overwrite: neither the key nor a lone public key file.
	code, _, stderr = runCmd("keygen", "-out", out)
	if code != exitFail || !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("second keygen: exit %d: %s", code, stderr)
	}
	if b2, _ := os.ReadFile(out); string(b2) != string(b) {
		t.Fatal("the key was modified")
	}
	other := filepath.Join(dir, "other.key")
	writeFile(t, other+".pub", "keep me", 0o644)
	if code, _, _ := runCmd("keygen", "-out", other); code != exitFail {
		t.Fatalf("keygen over an existing .pub: exit %d", code)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("keygen left a private key behind: %v", err)
	}
	if code, _, _ := runCmd("keygen", "-out", filepath.Join(dir, "no", "such", "dir")); code != exitFail {
		t.Fatalf("keygen into a missing directory: exit %d", code)
	}
}

// publishedConfig runs a control plane (signing with keys) until it
// published a config with one zone, and writes it to a file.
func publishedConfig(t *testing.T, keys []ed25519.PrivateKey) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctl, err := assemble.NewControl(ctx, assemble.ControlConfig{
		AdminTokens: []string{"t"}, Logger: slog.New(slog.DiscardHandler),
		Options: control.Options{DevMode: true, SigningKeys: keys, Platform: devPlatform()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	done := make(chan error, 1)
	go func() { done <- ctl.Run(ctx, nil, nil) }()
	defer func() { cancel(); <-done }()
	_, rev, err := ctl.Service.CreateZone(ctx, "check.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for ctl.Hub.Current() == nil || ctl.Hub.Current().Rev < uint64(rev) {
		if time.Now().After(deadline) {
			t.Fatal("no config published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configsync.WriteFile(path, ctl.Hub.Current()); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckConfig(t *testing.T) {
	dir := t.TempDir()
	priv, _, pubPEM, err := generateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	_, _, otherPEM, _ := generateSigningKey()
	pub := writeFile(t, filepath.Join(dir, "k.pub"), string(pubPEM), 0o644)
	other := writeFile(t, filepath.Join(dir, "other.pub"), string(otherPEM), 0o644)
	signed := publishedConfig(t, []ed25519.PrivateKey{priv})
	unsigned := publishedConfig(t, nil)
	corrupt := writeFile(t, filepath.Join(dir, "corrupt.json"), `{"schema":1,"rev":`, 0o644)

	for _, tc := range []struct {
		name     string
		args     []string
		code     int
		ok       bool
		verified bool
		inError  string
	}{
		{name: "unsigned, no keys", args: []string{"-config-file", unsigned}, code: exitOK, ok: true},
		{name: "signed, trusted key", args: []string{"-config-file", signed, "-trusted-key-file", pub}, code: exitOK, ok: true, verified: true},
		{name: "signed, two keys", args: []string{"-config-file", signed, "-trusted-key-file", other, "-trusted-key-file", pub}, code: exitOK, ok: true, verified: true},
		{name: "signed by an untrusted key", args: []string{"-config-file", signed, "-trusted-key-file", other}, code: exitFail, inError: "no signature from a trusted key"},
		{name: "unsigned, trusted key", args: []string{"-config-file", unsigned, "-trusted-key-file", pub}, code: exitFail, inError: "no signature from a trusted key"},
		{name: "corrupt", args: []string{"-config-file", corrupt}, code: exitFail, inError: "config"},
		{name: "missing", args: []string{"-config-file", filepath.Join(dir, "missing.json")}, code: exitFail, inError: "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCmd(append([]string{"check-config"}, tc.args...)...)
			if code != tc.code {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, tc.code, stdout, stderr)
			}
			var res struct {
				OK       bool           `json:"ok"`
				Error    string         `json:"error"`
				Verified bool           `json:"verified"`
				Rev      uint64         `json:"rev"`
				Sections map[string]int `json:"sections"`
			}
			if err := json.Unmarshal([]byte(stdout), &res); err != nil {
				t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
			}
			if res.OK != tc.ok || res.Verified != tc.verified || !strings.Contains(res.Error, tc.inError) {
				t.Fatalf("report %+v, want ok %v verified %v error ~%q", res, tc.ok, tc.verified, tc.inError)
			}
			if tc.ok && (res.Rev == 0 || res.Sections["zones"] == 0) {
				t.Fatalf("report without the config's content: %s", stdout)
			}
		})
	}
	// A private key is refused as a trusted key (usage of the wrong file).
	keyFile := filepath.Join(dir, "signing.key")
	if code, _, _ := runCmd("keygen", "-out", keyFile); code != exitOK {
		t.Fatal("keygen failed")
	}
	code, _, stderr := runCmd("check-config", "-config-file", signed, "-trusted-key-file", keyFile)
	if code != exitFail || !regexp.MustCompile(`private key`).MatchString(stderr) {
		t.Fatalf("private key as trusted key: exit %d: %s", code, stderr)
	}
}
