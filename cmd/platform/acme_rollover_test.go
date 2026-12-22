package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestControlRefusesMissingKeyWithPending: the account key file is missing
// but the pending key of an interrupted rollover is there. The control
// plane must not create a new account key (the CA may hold the pending one
// for the account): it refuses to start, naming both files, and creates
// nothing.
func TestControlRefusesMissingKeyWithPending(t *testing.T) {
	dir := t.TempDir()
	tok := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	storeFile := filepath.Join(dir, "store.json")
	keyFile := filepath.Join(dir, "acme-account.key")
	writeFile(t, keyFile+".pending", "pending key\n", 0o600)

	code, _, stderr := runCmd("control", "-listen", "127.0.0.1:0", "-store-file", storeFile, "-admin-token-file", tok,
		"-acme-directory", "https://127.0.0.1:1/directory", "-acme-account-key-file", keyFile)
	if code == exitOK || code == exitUsage || !strings.Contains(stderr, keyFile+".pending") || !strings.Contains(stderr, "interrupted account key rollover") {
		t.Fatalf("exit %d, want a refusal naming the pending file:\n%s", code, stderr)
	}
	if _, err := os.Stat(keyFile); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a new account key was created: %v", err)
	}
	if b, err := os.ReadFile(keyFile + ".pending"); err != nil || string(b) != "pending key\n" {
		t.Errorf("the pending key changed: %q, %v", b, err)
	}
}
