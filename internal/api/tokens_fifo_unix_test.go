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

// swapInFIFOAfterStat makes readTokenFile find a FIFO at path when it
// opens the file: the regular file it checked with Stat is replaced in
// between (the race readTokenFile's open must survive).
func swapInFIFOAfterStat(t *testing.T, path string) {
	t.Helper()
	swapped := false
	hook := func(p string) {
		if p != path || swapped {
			return
		}
		swapped = true
		if err := os.Remove(p); err != nil {
			t.Errorf("remove %s: %v", p, err)
			return
		}
		if err := syscall.Mkfifo(p, 0o600); err != nil {
			t.Errorf("mkfifo %s: %v", p, err)
		}
	}
	afterTokenStat.Store(&hook)
	t.Cleanup(func() { afterTokenStat.Store(nil) })
}

// TestTokenFileFIFOSwappedAfterStat: a token file replaced by a FIFO after
// readTokenFile's Stat, before its open, does not block the poll (opened
// with O_NONBLOCK, refused by the fstat of the open file); the FIFO's path
// keeps its tokens (admin_tokens_stale) and another file's revocation
// applies in the same poll. Opening it as before (blocking) waits for a
// writer: the poll, and every later one, would hang.
func TestTokenFileFIFOSwappedAfterStat(t *testing.T) {
	dir := t.TempDir()
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), tokDef{name: "ta", secret: "secret-ta", role: RoleAdmin})
	tb := tokDef{name: "tb", secret: "secret-tb", role: RoleAdmin}
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tb, tokDef{name: "tc", secret: "secret-tc", role: RoleAdmin})
	f := newReloadFixture(t, a, b)
	writeTokenFile(t, b, tb) // tc revoked
	// a changes (td added), so the poll reads it; its read finds the FIFO.
	writeTokenFile(t, a, tokDef{name: "ta", secret: "secret-ta", role: RoleAdmin}, tokDef{name: "td", secret: "secret-td", role: RoleAdmin})
	swapInFIFOAfterStat(t, a)

	done := make(chan struct{})
	start := time.Now()
	go func() { defer close(done); f.poll() }()
	if !returnsSoon(t, a, done, func() {}) {
		t.Fatalf("the poll blocked opening the FIFO swapped in at %s after its Stat: no reload, so no revocation, until a writer comes", a)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the poll took %v", d)
	}
	if fi, err := os.Lstat(a); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("%s is not the FIFO the hook made: %v", a, err)
	}
	if f.valid("secret-tc") {
		t.Fatal("tc, removed from b, is still valid")
	}
	if !f.valid("secret-ta") || !f.valid("secret-tb") {
		t.Fatal("ta (kept by the FIFO's path) or tb is not valid")
	}
	if f.valid("secret-td") {
		t.Fatal("td, written to a before the FIFO replaced it, is valid")
	}
	if w := f.warning(WarnTokensStale); len(w) != 1 || !strings.Contains(w[0], a) || !strings.Contains(w[0], "not a regular file") {
		t.Fatalf("stale lines %q, want the FIFO's", f.store.warnings())
	}
}

// TestReadTokenFileRegularAfterNonblockingOpen: a regular token file is
// read whole after the non-blocking open (larger than one read), and a
// FIFO swapped in after the Stat is refused at once.
func TestReadTokenFileRegularAfterNonblockingOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "big.jsonl")
	want := []byte("# " + strings.Repeat("x", 200<<10) + "\n")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readTokenFile(path)
	if err != nil || string(got) != string(want) {
		t.Fatalf("readTokenFile: %d bytes, %v; want %d bytes", len(got), err, len(want))
	}

	swapInFIFOAfterStat(t, path)
	done := make(chan struct{})
	go func() { defer close(done); _, err = readTokenFile(path) }()
	if !returnsSoon(t, path, done, func() {}) {
		t.Fatalf("readTokenFile blocked opening the FIFO swapped in at %s (then: %v)", path, err)
	}
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("readTokenFile on the swapped-in FIFO: %v, want not a regular file", err)
	}
}
