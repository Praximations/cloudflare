package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// selfSignedPEM returns a fresh self-signed CA certificate in PEM.
func selfSignedPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "another test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestControlACMECAFile checks -acme-ca-file: the ACME issuer's HTTP client
// verifies the CA against the certificates of that file alone (a private
// ACME CA works with it and fails without it), a file without a certificate
// is refused, and refused files create no account key or store file.
func TestControlACMECAFile(t *testing.T) {
	ca := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"newNonce":"x"}`)
	}))
	ca.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshakes
	ca.StartTLS()
	defer ca.Close()

	dir := t.TempDir()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate().Raw})
	otherPEM := selfSignedPEM(t) // a root that did not sign the CA's certificate
	files := map[string]string{
		"ca.pem":     writeFile(t, filepath.Join(dir, "ca.pem"), string(caPEM), 0o644),
		"other.pem":  writeFile(t, filepath.Join(dir, "other.pem"), otherPEM, 0o644),
		"bundle.pem": writeFile(t, filepath.Join(dir, "bundle.pem"), otherPEM+string(caPEM), 0o644),
		"empty.pem":  writeFile(t, filepath.Join(dir, "empty.pem"), "", 0o644),
		"key.pem":    writeFile(t, filepath.Join(dir, "key.pem"), "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", 0o600),
	}
	quiet := &env{stdout: io.Discard, stderr: io.Discard, log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	for _, tc := range []struct {
		name    string
		caFile  string // a key of files, a missing name, or "" for no flag
		wantErr string // substring of the config error; "" means built
		reaches bool   // the client verifies the private CA
	}{
		{name: "no flag: system pool", caFile: "", reaches: false},
		{name: "the CA's certificate", caFile: "ca.pem", reaches: true},
		{name: "a bundle holding it", caFile: "bundle.pem", reaches: true},
		{name: "another CA only", caFile: "other.pem", reaches: false},
		{name: "no certificate", caFile: "empty.pem", wantErr: "-acme-ca-file: no PEM certificate"},
		{name: "a key, not a certificate", caFile: "key.pem", wantErr: "-acme-ca-file: no PEM certificate"},
		{name: "missing file", caFile: "missing.pem", wantErr: "-acme-ca-file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyFile := filepath.Join(t.TempDir(), "acme-account.key")
			f := &controlFlags{acmeDirectory: ca.URL + "/directory", acmeEmail: "ops@example.test", acmeKey: keyFile}
			if tc.caFile != "" {
				f.acmeCAFile = filepath.Join(dir, tc.caFile)
				if p, ok := files[tc.caFile]; ok {
					f.acmeCAFile = p
				}
			}
			cfg, err := f.acmeConfig(quiet)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %v, want one containing %q", err, tc.wantErr)
				}
				if _, err := os.Stat(keyFile); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("a refused -acme-ca-file created the account key file: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.DirectoryURL != f.acmeDirectory || cfg.Email != f.acmeEmail || cfg.AccountKey == nil {
				t.Errorf("config %+v does not carry the flags", cfg)
			}
			// Always the bounded ACME client, never http.DefaultClient.
			if cfg.HTTPClient == nil || cfg.HTTPClient == http.DefaultClient || cfg.HTTPClient.Timeout <= 0 {
				t.Fatalf("HTTP client %+v, want certs.NewACMEHTTPClient", cfg.HTTPClient)
			}
			resp, err := cfg.HTTPClient.Get(ca.URL + "/directory")
			if resp != nil {
				_ = resp.Body.Close()
			}
			if reached := err == nil && resp.StatusCode == http.StatusOK; reached != tc.reaches {
				t.Errorf("reaching the private ACME CA: err %v, want reached %v", err, tc.reaches)
			}
		})
	}
}

// TestControlACMECAFileCommandLine checks the flag through the command: it
// needs -acme-directory (usage error), and a file without a certificate
// fails the start naming the flag, before the store or key file exists.
func TestControlACMECAFileCommandLine(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	empty := writeFile(t, filepath.Join(dir, "empty.pem"), "not a certificate\n", 0o644)
	storeFile := filepath.Join(dir, "store.json")
	keyFile := filepath.Join(dir, "acme-account.key")

	code, _, stderr := runCmd("control", "-store-file", storeFile, "-admin-token-file", tok, "-acme-ca-file", empty)
	if code != exitUsage || !strings.Contains(stderr, "-acme-ca-file needs -acme-directory") {
		t.Errorf("without -acme-directory: exit %d, want %d naming the flag:\n%s", code, exitUsage, stderr)
	}

	code, _, stderr = runCmd("control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", tok,
		"-acme-directory", "https://127.0.0.1:1/directory", "-acme-account-key-file", keyFile, "-acme-ca-file", empty)
	if code == exitOK || code == exitUsage || !strings.Contains(stderr, "-acme-ca-file: no PEM certificate in "+empty) {
		t.Errorf("CA file without a certificate: exit %d, want a failure naming the flag:\n%s", code, stderr)
	}
	for _, p := range []string{storeFile, keyFile} {
		if _, err := os.Stat(p); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the refused start created %s: %v", p, err)
		}
	}

	code, out, _ := runCmd("help", "control")
	if code != exitOK || !strings.Contains(out, "-acme-ca-file") {
		t.Errorf("help control does not list -acme-ca-file (exit %d):\n%s", code, out)
	}
}
