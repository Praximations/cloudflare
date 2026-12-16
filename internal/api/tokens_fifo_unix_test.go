//go:build unix

package api

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// returnsSoon reports whether done closes within a few seconds. If it does
// not, a call is blocked opening the FIFO at path: it runs blocked, then
// opens the FIFO for writing until done closes, so that the call returns,
// and reports false.
func returnsSoon(t *testing.T, path string, done <-chan struct{}, blocked func()) bool {
	t.Helper()
	select {
	case <-done:
		return true
	case <-time.After(5 * time.Second):
	}
	blocked()
	for {
		select {
		case <-done:
			return false
		default:
		}
		if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestTokenFileFIFONeverBlocks: a FIFO at a token path (or any file that is
// not regular) is a file that cannot be loaded, refused before it is
// opened: a poll does not block on it (which would hold back every later
// reload, and so every revocation), the FIFO keeps the tokens its path had
// in use (admin_tokens_stale), another file's revocation applies, and the
// start fails at once instead of hanging.
func TestTokenFileFIFONeverBlocks(t *testing.T) {
	dir := t.TempDir()
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), tokDef{name: "ta", secret: "secret-ta", role: RoleAdmin})
	tb := tokDef{name: "tb", secret: "secret-tb", role: RoleAdmin}
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tb, tokDef{name: "tc", secret: "secret-tc", role: RoleAdmin})
	f := newReloadFixture(t, a, b)
	if err := os.Remove(a); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(a, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	writeTokenFile(t, b, tb) // tc revoked

	for round := 1; round <= 2; round++ { // the failing file is read again at every poll
		done := make(chan struct{})
		go func() { defer close(done); f.poll() }()
		tcValid := false
		if !returnsSoon(t, a, done, func() { tcValid = f.valid("secret-tc") }) {
			t.Fatalf("poll %d blocked opening the FIFO at %s; meanwhile tc, removed from b, valid %v: no reload, so no revocation, until a writer comes", round, a, tcValid)
		}
	}
	if f.valid("secret-tc") {
		t.Fatal("tc, removed from b, is still valid")
	}
	if !f.valid("secret-ta") || !f.valid("secret-tb") {
		t.Fatal("ta (kept by the FIFO's path) or tb is not valid")
	}
	if w := f.warning(WarnTokensStale); len(w) != 1 || !strings.Contains(w[0], a) || !strings.Contains(w[0], "not a regular file") {
		t.Fatalf("stale lines %q, want the FIFO's", f.store.warnings())
	}

	done := make(chan struct{})
	var err error
	go func() { defer close(done); _, err = NewTokenStore([]string{a}, 0, nil, quietLogger()) }()
	if !returnsSoon(t, a, done, func() {}) {
		t.Fatalf("the start blocked opening the FIFO at %s (then: %v)", a, err)
	}
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("start on a FIFO: %v, want not a regular file", err)
	}
}
