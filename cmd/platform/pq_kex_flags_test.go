package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestKexFlagUsageErrors: the -kex, -control-kex and -tunnel-kex flags
// take prefer or require; require needs https:// (edge) or TLS
// (control).
func TestKexFlagUsageErrors(t *testing.T) {
	noListeners := []string{"-http", "", "-https", "", "-dns", "", "-tunnel", "", "-admin", ""}
	for _, tc := range []struct {
		name  string
		args  []string
		inErr string
	}{
		{"edge bad value", append([]string{"edge", "-config-file", "x", "-control-kex", "always"}, noListeners...), `must be "prefer" or "require"`},
		{"edge bad tunnel value", append([]string{"edge", "-config-file", "x", "-tunnel-kex", "yes"}, noListeners...), `must be "prefer" or "require"`},
		{"edge require over http", append([]string{"edge", "-control", "http://127.0.0.1:1", "-control-kex", "require"}, noListeners...), "-control-kex require needs an https:// -control"},
		{"edge require without control", append([]string{"edge", "-config-file", "x", "-control-kex", "require"}, noListeners...), "-control-kex require needs an https:// -control"},
		{"control require without TLS", []string{"control", "-store-file", "s", "-admin-token-file", "a", "-kex", "require"}, "-kex require needs TLS"},
		{"connector bad value", []string{"connector", "-edge", "127.0.0.1:1", "-tunnel-id", "t", "-secret-file", "s", "-origin", "http://x", "-kex", "maybe"}, `must be "prefer" or "require"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCmd(tc.args...)
			if code != exitUsage || !strings.Contains(stderr, tc.inErr) {
				t.Fatalf("exit %d, want %d with %q; stderr:\n%s", code, exitUsage, tc.inErr, stderr)
			}
		})
	}
}

// TestConnectorKexSelfTest: with -kex require a failing self-test stops
// the connector at start (exit 1, nothing dialed); with prefer it is a
// warning and the connector runs. A failure of only the defaults
// (ErrDefaultClassical) does not stop -kex require.
func TestConnectorKexSelfTest(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("s3cret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prev := kexSelfTest
	t.Cleanup(func() { kexSelfTest = prev })
	fail := fmt.Errorf("%w: test", tlskex.ErrPQUnavailable)
	onlyDefaults := fmt.Errorf("%w: %w: test", tlskex.ErrPQUnavailable, tlskex.ErrDefaultClassical)
	for _, tc := range []struct {
		name, mode string
		err        error
		code       int
		inErr      string
	}{
		{"require fails", kexRequire, fail, exitFail, "-kex require: this process cannot negotiate a post-quantum key exchange"},
		{"prefer warns", kexPrefer, fail, exitOK, "post-quantum key exchange self-test failed"},
		{"require, only the defaults classical", kexRequire, onlyDefaults, exitOK, "connector starting"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kexSelfTest = func(context.Context) error { return tc.err }
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			var out, errb syncBuffer
			code := run(ctx, []string{"connector", "-edge", "127.0.0.1:1", "-tunnel-id", "t", "-secret-file", secret, "-origin", "http://127.0.0.1:1", "-kex", tc.mode}, &out, &errb)
			if code != tc.code || !strings.Contains(errb.String(), tc.inErr) {
				t.Fatalf("exit %d, want %d with %q; stderr:\n%s", code, tc.code, tc.inErr, errb.String())
			}
			if tc.code == exitFail && strings.Contains(errb.String(), "connector starting") {
				t.Fatalf("the connector started:\n%s", errb.String())
			}
		})
	}
}

// TestControlKexRequireSelfTest: platform control -kex require does not
// start when the self-test fails (exit 1, the listener is closed).
func TestControlKexRequireSelfTest(t *testing.T) {
	prev := kexSelfTest
	t.Cleanup(func() { kexSelfTest = prev })
	kexSelfTest = func(context.Context) error { return fmt.Errorf("%w: test", tlskex.ErrPQUnavailable) }
	dir := t.TempDir()
	certPEM, keyPEM, _ := loopbackCert(t)
	cert := writeFile(t, filepath.Join(dir, "api.pem"), certPEM, 0o644)
	key := writeFile(t, filepath.Join(dir, "api.key"), keyPEM, 0o600)
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-token-for-the-kex-test\n", 0o600)
	code, _, stderr := runCmd("control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "store.json"), "-admin-token-file", tok,
		"-tls-cert-file", cert, "-tls-key-file", key, "-kex", "require")
	if code != exitFail || !strings.Contains(stderr, "KexRequire") || strings.Contains(stderr, "control plane serving") {
		t.Fatalf("exit %d, want %d naming KexRequire, before serving; stderr:\n%s", code, exitFail, stderr)
	}
}
