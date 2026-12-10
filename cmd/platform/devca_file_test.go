package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// TestControlDevCAFile: a `platform control -dev-ca` running in its own
// process writes the dev CA certificate (never its key) to devca.pem next
// to the store file, mode 0644, and serves the same PEM at
// GET /api/v1/dev_ca, so a separate edge or client can trust what it issues.
func TestControlDevCAFile(t *testing.T) {
	dir := t.TempDir()
	adminToken := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	storeDir := filepath.Join(dir, "state")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cp := start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(storeDir, "store.json"),
		"-admin-token-file", adminToken, "-dev-ca")
	url := cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+)`))[1]
	caPath := filepath.Join(storeDir, devCAFile)
	logged := cp.waitFor(cp.err, regexp.MustCompile(`msg="dev CA certificate written[^"]*" file=(\S+)`))[1]
	if logged != caPath {
		t.Errorf("logged dev CA file %q, want %q", logged, caPath)
	}
	fi, err := os.Stat(caPath)
	if err != nil {
		t.Fatalf("dev CA file not written: %v", err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("dev CA file mode %v, want 0644", fi.Mode().Perm())
	}
	file, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(file, []byte("PRIVATE KEY")) {
		t.Fatal("dev CA file contains a private key")
	}
	if b, rest := pem.Decode(file); b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("dev CA file is not exactly one certificate:\n%s", file)
	}

	req, _ := http.NewRequest("GET", url+"/api/v1/dev_ca", nil)
	req.Header.Set("Authorization", "Bearer admin-secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	served, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(served, file) {
		t.Fatalf("GET /api/v1/dev_ca = %d %q, want 200 and the file's PEM", resp.StatusCode, served)
	}
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}

	// A restart on the same store keeps the same CA and rewrites the same file.
	cp = start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(storeDir, "store.json"),
		"-admin-token-file", adminToken, "-dev-ca")
	cp.waitFor(cp.err, regexp.MustCompile(`msg="dev CA certificate written`))
	if again, _ := os.ReadFile(caPath); !bytes.Equal(again, file) {
		t.Error("dev CA file changed across a restart on the same store")
	}
	cp.stop()

	// Without -dev-ca nothing is written and nothing is served.
	other := filepath.Join(dir, "plain")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	cp = start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(other, "store.json"),
		"-admin-token-file", adminToken)
	url = cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+)`))[1]
	if _, err := os.Stat(filepath.Join(other, devCAFile)); !os.IsNotExist(err) {
		t.Errorf("control without -dev-ca wrote %s (err %v)", devCAFile, err)
	}
	req, _ = http.NewRequest("GET", url+"/api/v1/dev_ca", nil)
	req.Header.Set("Authorization", "Bearer admin-secret-token")
	if resp, err = http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /api/v1/dev_ca without -dev-ca = %d, want 404", resp.StatusCode)
	}
	cp.stop()
}
