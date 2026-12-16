package api

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// reloadFixture is a TokenStore over token files in a temporary directory,
// with a fake clock, a log buffer and an audit log; it polls by hand.
type reloadFixture struct {
	t     *testing.T
	dir   string
	clk   *fakeClock
	logs  *logBuffer
	store *TokenStore
	audit string // the audit log's path
}

func newReloadFixture(t *testing.T, files ...string) *reloadFixture {
	t.Helper()
	f := &reloadFixture{t: t, dir: filepath.Dir(files[0]), clk: newFakeClock(), logs: &logBuffer{}}
	s, err := NewTokenStore(files, time.Hour, f.clk.Now, f.logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	f.store, f.audit = s, filepath.Join(f.dir, "audit.jsonl")
	s.audit.Store(openTestAudit(t, f.audit, AuditOptions{Now: f.clk.Now}))
	return f
}

// valid reports whether secret authenticates; name, when set, must be the
// token it authenticates as.
func (f *reloadFixture) valid(secret string) bool {
	_, ok := f.store.Lookup(secret)
	return ok
}

func (f *reloadFixture) as(secret string) TokenSpec {
	spec, _ := f.store.Lookup(secret)
	return spec
}

// poll runs one round of Run, a second later.
func (f *reloadFixture) poll() {
	f.clk.Advance(time.Second)
	f.store.poll()
}

// count returns how often the log holds s.
func (f *reloadFixture) count(s string) int { return strings.Count(f.logs.String(), s) }

// auditKinds returns the kinds of the audit log's entries (it verifies).
func (f *reloadFixture) auditKinds() []string {
	var out []string
	for _, e := range readAudit(f.t, f.audit) {
		out = append(out, e.Kind)
	}
	return out
}

// warning returns the store's status lines that hold marker.
func (f *reloadFixture) warning(marker string) []string {
	var out []string
	for _, w := range f.store.warnings() {
		if strings.Contains(w, marker) {
			out = append(out, w)
		}
	}
	return out
}

// breakFile replaces the first '{' of a v2 token file with '[': the file
// keeps its size and no longer parses (a damaged v2 file, never a legacy
// token).
func breakFile(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.IndexByte(b, '{')
	if i < 0 {
		t.Fatalf("%s has no v2 line", path)
	}
	b[i] = '['
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

const staleError = `level=ERROR msg="admin token file cannot be loaded`

// TestTokenReloadRevocationNotHeldBack is the reproduction of the
// all-or-nothing reload: two files, A made unparsable and token tc removed
// from B in the same round. After one poll tc gets 401 while A's tokens
// still work (A keeps what it had: fail static), and A is visible: ERROR
// once, a token_reload_failed audit entry, an admin_tokens_stale status
// line naming it.
func TestTokenReloadRevocationNotHeldBack(t *testing.T) {
	dir := t.TempDir()
	ta1 := tokDef{name: "ta1", secret: "secret-ta1", role: RoleAdmin}
	ta2 := tokDef{name: "ta2", secret: "secret-ta2", role: RoleViewer}
	tb := tokDef{name: "tb", secret: "secret-tb", role: RoleOperator}
	tc := tokDef{name: "tc", secret: "secret-tc", role: RoleAdmin}
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), ta1, ta2)
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tb, tc)
	f := newReloadFixture(t, a, b)
	if !f.valid("secret-tc") || f.store.Len() != 4 || len(f.store.warnings()) != 0 {
		t.Fatalf("start: tc %v, %d tokens, warnings %q", f.valid("secret-tc"), f.store.Len(), f.store.warnings())
	}

	breakFile(t, a)
	writeTokenFile(t, b, tb) // tc revoked
	f.poll()
	if f.valid("secret-tc") {
		t.Fatal("tc is still valid one poll after its line was removed: a damaged file held the revocation back")
	}
	if !f.valid("secret-ta1") || !f.valid("secret-ta2") || !f.valid("secret-tb") {
		t.Fatal("a token that should still work does not (A keeps its tokens, tb is unchanged)")
	}
	if spec := f.as("secret-ta1"); spec.Name != "ta1" || spec.Role != RoleAdmin {
		t.Fatalf("A's kept token %+v", spec)
	}
	if n := f.count(staleError); n != 1 || !strings.Contains(f.logs.String(), "file="+a) {
		t.Fatalf("%d stale ERROR lines naming %s, want 1:\n%s", n, a, f.logs.String())
	}
	stale := f.warning(WarnTokensStale)
	if len(stale) != 1 || !strings.Contains(stale[0], a) || !strings.Contains(stale[0], "2 of its tokens stay in use") {
		t.Fatalf("status lines %q, want one admin_tokens_stale line naming %s", f.store.warnings(), a)
	}
	// The reload applied B: one token_reload, after A's failure.
	if got := strings.Join(f.auditKinds(), " "); got != "token_reload_failed token_reload" {
		t.Fatalf("audit kinds %q", got)
	}
	for _, e := range readAudit(t, f.audit) {
		if e.Kind == AuditTokenReload && (e.Counts["admin"] != 1 || e.Counts["viewer"] != 1 || e.Counts["operator"] != 1) {
			t.Errorf("token_reload counts %v, want ta1, ta2 and tb", e.Counts)
		}
		if e.Kind == AuditTokenReloadFailed && (!strings.Contains(e.Reason, a) || !strings.Contains(e.Reason, "a legacy token file holds one line")) {
			t.Errorf("token_reload_failed reason %q", e.Reason)
		}
	}
	raw, _ := os.ReadFile(f.audit)
	for _, secret := range []string{"secret-ta1", "secret-tc", sha256Hex("secret-ta1"), sha256Hex("secret-tc")} {
		if bytes.Contains(raw, []byte(secret)) || strings.Contains(f.logs.String(), secret) {
			t.Errorf("the audit log or the log holds %q", secret)
		}
	}

	// A removal from the broken file itself waits for it to load; once it
	// does, the removal applies and the stale state clears.
	writeTokenFile(t, a, ta1)
	f.poll()
	if f.valid("secret-ta2") || !f.valid("secret-ta1") || len(f.store.warnings()) != 0 {
		t.Fatalf("A fixed: ta2 %v ta1 %v, warnings %q", f.valid("secret-ta2"), f.valid("secret-ta1"), f.store.warnings())
	}
	if f.count(`msg="admin token file loads again`) != 1 {
		t.Errorf("the recovery was not logged once:\n%s", f.logs.String())
	}
}

// TestTokenReloadRetriesFailingFile: a file that fails is read again at
// every poll, even when its modification time and size do not change (a
// transient read error, a fix that kept both), and only it: a healthy file
// whose stat did not change is not read. The failure is logged and
// audited once, not at every poll.
func TestTokenReloadRetriesFailingFile(t *testing.T) {
	dir := t.TempDir()
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), tokDef{name: "ta", secret: "secret-ta", role: RoleAdmin})
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tokDef{name: "tb", secret: "secret-tb", role: RoleAdmin})
	f := newReloadFixture(t, a, b)
	good, _ := os.ReadFile(a)
	breakFile(t, a)
	f.poll()
	fi, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		f.poll()
	}
	// sameStat rewrites path with data and the modification time of fi
	// (same size): only a retry reads it.
	sameStat := func(path string, data []byte, fi os.FileInfo) {
		t.Helper()
		if int64(len(data)) != fi.Size() {
			t.Fatalf("%d bytes, want %d", len(data), fi.Size())
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, fi.ModTime(), fi.ModTime()); err != nil {
			t.Fatal(err)
		}
	}
	// A is fixed (and its token renamed) with the size and modification
	// time it had broken; B, healthy, changes the same way.
	sameStat(a, bytes.Replace(good, []byte(`"ta"`), []byte(`"tz"`), 1), fi)
	bText, _ := os.ReadFile(b)
	bFi, _ := os.Stat(b)
	sameStat(b, bytes.Replace(bText, []byte(`"tb"`), []byte(`"tx"`), 1), bFi)
	f.poll()
	if name := f.as("secret-ta").Name; name != "tz" {
		t.Fatalf("A's token is named %q after a poll, want tz: the failing file was not read again", name)
	}
	if name := f.as("secret-tb").Name; name != "tb" {
		t.Fatalf("B's token is named %q, want tb: a healthy file whose stat did not change was read again", name)
	}
	if len(f.store.warnings()) != 0 || f.count(`msg="admin token file loads again`) != 1 {
		t.Fatalf("warnings %q after A loaded\n%s", f.store.warnings(), f.logs.String())
	}
	if n := f.count(staleError); n != 1 {
		t.Fatalf("%d stale ERROR lines over five failing polls, want 1:\n%s", n, f.logs.String())
	}
	if got := strings.Join(f.auditKinds(), " "); got != "token_reload_failed token_reload" {
		t.Fatalf("audit kinds %q, want one token_reload_failed (not one per poll), then the reload", got)
	}
}

// TestTokenReloadNameClash: names and digests stay unique across files. A
// token in use keeps its name and digest; a newcomer in another file that
// claims one is refused (401) until the clash is gone, and when no token
// in use holds the name every token of the clash is refused. Nothing is
// granted on a name or digest two files claim; the other changes of the
// newcomer's file apply, revocations included; a failing file keeps
// exactly what it had in use.
func TestTokenReloadNameClash(t *testing.T) {
	dir := t.TempDir()
	ci := tokDef{name: "ci", secret: "secret-ci-a", role: RoleViewer}
	keep := tokDef{name: "keep", secret: "secret-keep", role: RoleViewer}
	tb := tokDef{name: "tb", secret: "secret-tb", role: RoleOperator}
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), ci, keep)
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tb)
	f := newReloadFixture(t, a, b)

	// A fails, keeping ci; B now uses the name ci (another secret, admin),
	// a token with ci's secret under another name, and drops tb.
	breakFile(t, a)
	ciB := tokDef{name: "ci", secret: "secret-ci-b", role: RoleAdmin}
	sameSecret := tokDef{name: "copy", secret: "secret-ci-a", role: RoleAdmin}
	fresh := tokDef{name: "fresh", secret: "secret-fresh", role: RoleViewer}
	writeTokenFile(t, b, ciB, sameSecret, fresh)
	f.poll()
	switch {
	case f.valid("secret-tb"):
		t.Fatal("tb, removed from B, is still valid")
	case f.valid("secret-ci-b"):
		t.Fatal("B's ci, whose name A's kept token holds, is valid")
	case !f.valid("secret-fresh"):
		t.Fatal("B's new token without a clash is not valid")
	case !f.valid("secret-keep"):
		t.Fatal("A's kept token keep is not valid")
	}
	if spec := f.as("secret-ci-a"); spec.Name != "ci" || spec.Role != RoleViewer {
		t.Fatalf("ci's secret authenticates as %+v, want A's ci (viewer), never B's copy (admin)", spec)
	}
	conflict := f.warning(WarnTokensConflict)
	if len(conflict) != 2 || !strings.Contains(conflict[0], `"ci" of `+b) || !strings.Contains(conflict[0], "its name is also held by "+a) ||
		!strings.Contains(conflict[1], `"copy" of `+b) || !strings.Contains(conflict[1], "its sha256 is also held by "+a) {
		t.Fatalf("conflict lines %q", conflict)
	}
	if n := f.count(`level=ERROR msg="admin tokens refused`); n != 1 {
		t.Fatalf("%d refusal ERROR lines, want 1:\n%s", n, f.logs.String())
	}
	if strings.Contains(f.logs.String(), sha256Hex("secret-ci-a")) {
		t.Fatal("the log holds a digest")
	}
	f.poll() // nothing changed: nothing logged again
	if n := f.count(`level=ERROR msg="admin tokens refused`); n != 1 {
		t.Fatalf("the refusal was logged again without a change:\n%s", f.logs.String())
	}

	// A loads again without ci: B's ci and copy are no longer clashing.
	writeTokenFile(t, a, keep)
	f.poll()
	if spec := f.as("secret-ci-b"); spec.Name != "ci" || spec.Role != RoleAdmin {
		t.Fatalf("B's ci after A dropped it: %+v", spec)
	}
	if spec := f.as("secret-ci-a"); spec.Name != "copy" {
		t.Fatalf("ci's old secret after A dropped it: %+v, want B's copy", spec)
	}
	if len(f.store.warnings()) != 0 || f.count("admin token conflict resolved") != 1 {
		t.Fatalf("warnings %q after the clash ended\n%s", f.store.warnings(), f.logs.String())
	}

	// Two healthy files: a newcomer clashing with a token in use is
	// refused, the token in use keeps working.
	writeTokenFile(t, a, keep, tokDef{name: "fresh", secret: "secret-fresh-a", role: RoleAdmin})
	f.poll()
	if f.valid("secret-fresh-a") || f.as("secret-fresh").Name != "fresh" {
		t.Fatal("A's newcomer named like B's token in use was not refused, or B's lost its name")
	}
	// Two newcomers claiming the same name in one round: neither is used.
	writeTokenFile(t, a, keep, tokDef{name: "twin", secret: "secret-twin-a", role: RoleAdmin})
	writeTokenFile(t, b, ciB, sameSecret, fresh, tokDef{name: "twin", secret: "secret-twin-b", role: RoleAdmin})
	f.poll()
	if f.valid("secret-twin-a") || f.valid("secret-twin-b") {
		t.Fatal("a name two files claimed at once was granted")
	}
	if n := len(f.warning(WarnTokensConflict)); n != 2 {
		t.Fatalf("conflict lines %q, want both twins", f.warning(WarnTokensConflict))
	}
}

// TestTokenReloadLimit: a reload that would take the files past MaxTokens
// applies what each file removed (revocations) and holds back what it
// added, reporting the file stale until the total allows it.
func TestTokenReloadLimit(t *testing.T) {
	dir := t.TempDir()
	many := func(prefix string, n int) []tokDef {
		out := make([]tokDef, n)
		for i := range out {
			out[i] = tokDef{name: fmt.Sprintf("%s%d", prefix, i), secret: fmt.Sprintf("secret-%s%d", prefix, i), role: RoleViewer}
		}
		return out
	}
	aToks, bToks := many("a", 600), many("b", 300)
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), aToks...)
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), bToks...)
	f := newReloadFixture(t, a, b)
	// B drops b0 and adds 200: 1099 in all.
	writeTokenFile(t, b, append(slices.Clone(bToks[1:]), many("n", 200)...)...)
	f.poll()
	if f.valid("secret-b0") {
		t.Fatal("b0, removed from B, is still valid: the limit held a revocation back")
	}
	if f.valid("secret-n0") || !f.valid("secret-b1") || f.store.Len() != 899 {
		t.Fatalf("over the limit: n0 %v, b1 %v, %d tokens; want B's additions held back", f.valid("secret-n0"), f.valid("secret-b1"), f.store.Len())
	}
	if w := f.warning(WarnTokensStale); len(w) != 1 || !strings.Contains(w[0], b) || !strings.Contains(w[0], "more than 1000 tokens") {
		t.Fatalf("status lines %q", f.store.warnings())
	}
	f.poll() // still over: nothing new to log
	if n := f.count(staleError); n != 1 {
		t.Fatalf("%d stale ERROR lines, want 1:\n%s", n, f.logs.String())
	}
	// A shrinks: B is read again (it is stale) and loads in full.
	writeTokenFile(t, a, aToks[:400]...)
	f.poll()
	if !f.valid("secret-n199") || f.valid("secret-a400") || f.store.Len() != 899 || len(f.store.warnings()) != 0 {
		t.Fatalf("after A shrank: n199 %v, a400 %v, %d tokens, warnings %q", f.valid("secret-n199"), f.valid("secret-a400"), f.store.Len(), f.store.warnings())
	}
}

// TestTokenStoreStartWithoutTokens: one rule at start and at reload. Files
// that are present and parse but hold no token (comments only, blank or
// empty) start the store (WARN, admin_tokens_empty), as a reload to zero is
// accepted; so a restart after every token was revoked does not turn the
// lockout into an outage. A missing, malformed or non-regular file and no
// file at all still fail the start.
func TestTokenStoreStartWithoutTokens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens")
	if err := os.WriteFile(path, []byte("# every token revoked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := newReloadFixture(t, path)
	if f.store.Len() != 0 {
		t.Fatalf("%d tokens", f.store.Len())
	}
	if !strings.Contains(f.logs.String(), `level=WARN msg="the admin token files hold no token`) || !strings.Contains(f.logs.String(), WarnTokensEmpty) {
		t.Fatalf("no admin_tokens_empty WARN at start:\n%s", f.logs.String())
	}
	if w := f.store.warnings(); len(w) != 1 || !strings.Contains(w[0], WarnTokensEmpty) {
		t.Fatalf("status lines %q", w)
	}
	// A token added: the state clears.
	writeTokenFile(t, path, tokDef{name: "a", secret: "secret-a", role: RoleAdmin})
	f.poll()
	if !f.valid("secret-a") || len(f.store.warnings()) != 0 {
		t.Fatalf("after adding a token: valid %v, warnings %q", f.valid("secret-a"), f.store.warnings())
	}
	// Revoked again by a reload: the same state as at start...
	if err := os.WriteFile(path, []byte("# revoked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.poll()
	if f.valid("secret-a") || len(f.warning(WarnTokensEmpty)) != 1 {
		t.Fatalf("after the reload to zero: valid %v, warnings %q", f.valid("secret-a"), f.store.warnings())
	}
	// ...and a restart on the same files starts.
	again, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatalf("restart after a reload to zero: %v", err)
	}
	if again.Len() != 0 || len(again.warnings()) != 1 {
		t.Fatalf("restart: %d tokens, warnings %q", again.Len(), again.warnings())
	}

	// An empty and a blank file hold no token either.
	empty, blank := filepath.Join(dir, "empty"), filepath.Join(dir, "blank")
	_ = os.WriteFile(empty, nil, 0o600)
	_ = os.WriteFile(blank, []byte(" \n\n"), 0o600)
	again, err = NewTokenStore([]string{path, empty, blank}, 0, nil, quietLogger())
	if err != nil {
		t.Fatalf("start on comments-only, empty and blank files: %v", err)
	}
	if again.Len() != 0 || len(again.warnings()) != 1 || !strings.Contains(again.warnings()[0], WarnTokensEmpty) {
		t.Fatalf("start on empty files: %d tokens, warnings %q", again.Len(), again.warnings())
	}

	// What still fails a start.
	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, []byte(`{"name":"x"}`+"\n"), 0o600)
	for _, c := range []struct {
		files []string
		err   string
	}{
		{nil, "no admin token file"},
		{[]string{path, filepath.Join(dir, "missing")}, "no such file"},
		{[]string{path, bad}, "line 1"},
		{[]string{dir}, "not a regular file"},
	} {
		if _, err := NewTokenStore(c.files, 0, nil, quietLogger()); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("NewTokenStore(%v) = %v, want an error containing %q", c.files, err, c.err)
		}
	}
}

// TestTokenWarningsInConfigStatus: the token store's state shows in GET
// /api/v1/config/status (warnings) for whoever may read it, without the
// file's content.
func TestTokenWarningsInConfigStatus(t *testing.T) {
	e := newAPI(t)
	dir := t.TempDir()
	a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), tokDef{name: "ops", secret: "secret-ops", role: RoleViewer})
	b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), tokDef{name: "ci", secret: "secret-ci", role: RoleViewer})
	store, err := NewTokenStore([]string{a, b}, time.Hour, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	api := e.withOptions(t, Options{TokenStore: store})
	status := func() []string {
		t.Helper()
		var st struct {
			Warnings []string `json:"warnings"`
		}
		api.as(t, "secret-ci", "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &st)
		return st.Warnings
	}
	for _, w := range status() {
		if strings.Contains(w, "admin_tokens") {
			t.Fatalf("healthy files report %q", w)
		}
	}
	if err := os.WriteFile(a, []byte(`{"name":"ops","sha256":"plt_SuperSecretValue","role":"viewer"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store.poll()
	var stale []string
	for _, w := range status() {
		if strings.Contains(w, WarnTokensStale) {
			stale = append(stale, w)
		}
	}
	if len(stale) != 1 || !strings.Contains(stale[0], a) || strings.Contains(stale[0], "SuperSecret") {
		t.Fatalf("status warnings %q, want one admin_tokens_stale line naming %s without the file's content", stale, a)
	}
}

// TestTokenReloadEmptiedFileRevokes: removing the only token of a file
// revokes it at the next poll, whatever the file's format, as commenting it
// out does: a v2 file of one line and no header (as `platform token new`
// prints it) left blank, and a legacy file truncated to 0 bytes. Neither
// is a load failure (no admin_tokens_stale): an empty file holds no token.
// A restart on those files starts, and a token written back works again.
func TestTokenReloadEmptiedFileRevokes(t *testing.T) {
	dir := t.TempDir()
	line, err := TokenLine("ops", "secret-ops", RoleAdmin, nil, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	v2 := filepath.Join(dir, "v2.jsonl")
	legacy := filepath.Join(dir, "legacy")
	const legacyTok = "plt_0123456789abcdef0123456789abcdef"
	other := writeTokenFile(t, filepath.Join(dir, "other.jsonl"), tokDef{name: "o", secret: "secret-o", role: RoleViewer})
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(v2, append(line, '\n'))
	write(legacy, []byte(legacyTok+"\n"))
	f := newReloadFixture(t, v2, legacy, other)
	if !f.valid("secret-ops") || !f.valid(legacyTok) || f.store.Len() != 3 {
		t.Fatalf("start: %d tokens", f.store.Len())
	}

	write(v2, []byte("\n"))
	write(legacy, nil)
	f.poll()
	if f.valid("secret-ops") || f.valid(legacyTok) {
		t.Fatalf("one poll after their only line was removed: v2 ops valid %v, legacy valid %v; want both revoked",
			f.valid("secret-ops"), f.valid(legacyTok))
	}
	if !f.valid("secret-o") || f.store.Len() != 1 {
		t.Fatalf("the other file's token: valid %v, %d tokens", f.valid("secret-o"), f.store.Len())
	}
	if w := f.store.warnings(); len(w) != 0 {
		t.Fatalf("status lines %q, want none (an empty file is no failure, and a token is in use)", w)
	}
	if n := f.count(staleError); n != 0 {
		t.Fatalf("an emptied file was reported as failing:\n%s", f.logs.String())
	}
	for _, path := range []string{v2, legacy} {
		warned := slices.ContainsFunc(strings.Split(f.logs.String(), "\n"), func(l string) bool {
			return strings.Contains(l, `level=WARN msg="admin token file holds no token: its tokens are revoked"`) &&
				strings.Contains(l, "file="+path+" revoked=1")
		})
		if !warned {
			t.Errorf("no revocation WARN for %s:\n%s", path, f.logs.String())
		}
	}
	if got := strings.Join(f.auditKinds(), " "); got != "token_reload" {
		t.Fatalf("audit kinds %q, want the reload", got)
	}

	// A restart on the same files starts; without the other file it starts
	// with no token (admin_tokens_empty).
	again, err := NewTokenStore([]string{v2, legacy, other}, 0, nil, quietLogger())
	if err != nil {
		t.Fatalf("restart on the emptied files: %v", err)
	}
	if again.Len() != 1 {
		t.Fatalf("restart: %d tokens", again.Len())
	}
	empty, err := NewTokenStore([]string{v2, legacy}, 0, nil, quietLogger())
	if err != nil {
		t.Fatalf("restart on the emptied files alone: %v", err)
	}
	if empty.Len() != 0 || len(empty.warnings()) != 1 || !strings.Contains(empty.warnings()[0], WarnTokensEmpty) {
		t.Fatalf("restart on the emptied files alone: %d tokens, warnings %q", empty.Len(), empty.warnings())
	}

	// Written back: valid at the next poll.
	write(v2, append(line, '\n'))
	write(legacy, []byte(legacyTok))
	f.poll()
	if !f.valid("secret-ops") || !f.valid(legacyTok) {
		t.Fatalf("written back: v2 ops valid %v, legacy valid %v", f.valid("secret-ops"), f.valid(legacyTok))
	}
	if spec := f.as(legacyTok); spec.Name != "token:1" || spec.Role != RoleAdmin {
		t.Fatalf("the legacy token is %+v", spec)
	}
}

// TestTokenReloadClashOutlivesDamage: a name or digest that two files claim
// stays refused while one of them fails to load or is held back by the
// limit: such a file still claims what it listed when it last loaded, so
// its damage never grants the other file's token (here an admin token
// whose name or secret a viewer token of the other file also has). The
// clash is not reported as resolved, nor logged again; it stays refused
// when the file loads again still listing it, and ends only when the file
// drops it.
func TestTokenReloadClashOutlivesDamage(t *testing.T) {
	many := func(prefix string, n int) []tokDef {
		out := make([]tokDef, n)
		for i := range out {
			out[i] = tokDef{name: fmt.Sprintf("%s%d", prefix, i), secret: fmt.Sprintf("secret-%s%d", prefix, i), role: RoleViewer}
		}
		return out
	}
	for _, how := range []string{"damaged", "over the limit"} {
		for _, what := range []string{"name", "sha256"} {
			t.Run(how+"/"+what, func(t *testing.T) {
				dir := t.TempDir()
				aToks := []tokDef{{name: "ta", secret: "secret-ta", role: RoleViewer}}
				bToks := []tokDef{{name: "tb", secret: "secret-tb", role: RoleViewer}}
				if how == "over the limit" {
					aToks, bToks = many("a", 600), many("b", 390)
				}
				// twinA (viewer) and twinB (admin) share a name, or a secret.
				twinA := tokDef{name: "twin", secret: "secret-twin-a", role: RoleViewer}
				twinB := tokDef{name: "twin", secret: "secret-twin-b", role: RoleAdmin}
				if what == "sha256" {
					twinA = tokDef{name: "s-viewer", secret: "secret-shared", role: RoleViewer}
					twinB = tokDef{name: "s-admin", secret: "secret-shared", role: RoleAdmin}
				}
				a := writeTokenFile(t, filepath.Join(dir, "a.jsonl"), aToks...)
				b := writeTokenFile(t, filepath.Join(dir, "b.jsonl"), bToks...)
				f := newReloadFixture(t, a, b)
				withTwin := append(slices.Clone(aToks), twinA)
				writeTokenFile(t, a, withTwin...)
				writeTokenFile(t, b, append(slices.Clone(bToks), twinB)...)
				f.poll()
				refusedB := `"` + twinB.name + `" of ` + b + " is refused: its " + what + " is also held by " + a
				check := func(when string) {
					t.Helper()
					if f.valid(twinB.secret) {
						spec := f.as(twinB.secret)
						t.Fatalf("%s: B's %s authenticates as %s (%s): a %s two files claim was granted", when, twinB.secret, spec.Name, spec.Role, what)
					}
					if f.valid(twinA.secret) {
						t.Fatalf("%s: A's %s is valid", when, twinA.secret)
					}
					if !slices.ContainsFunc(f.warning(WarnTokensConflict), func(w string) bool { return strings.Contains(w, refusedB) }) {
						t.Fatalf("%s: conflict lines %q, want one with %q", when, f.warning(WarnTokensConflict), refusedB)
					}
					if !f.valid(aToks[0].secret) || !f.valid(bToks[0].secret) {
						t.Fatalf("%s: a token without a clash is not valid", when)
					}
				}
				check("both files list it")

				if how == "damaged" {
					breakFile(t, a)
				} else {
					writeTokenFile(t, a, append(slices.Clone(withTwin), many("n", 20)...)...) // 1012 tokens
				}
				f.poll()
				check("A " + how)
				if w := f.warning(WarnTokensStale); len(w) != 1 || !strings.Contains(w[0], a) {
					t.Fatalf("stale lines %q, want A", w)
				}
				if f.count("admin token conflict resolved") != 0 {
					t.Fatalf("the clash was reported resolved while A is %s:\n%s", how, f.logs.String())
				}
				if n := f.count(`level=ERROR msg="admin tokens refused`); n != 1 {
					t.Fatalf("%d refusal ERROR lines, want 1 (the refusals did not change):\n%s", n, f.logs.String())
				}
				f.poll()
				check("A still " + how)

				// A loads again, still listing its twin: still refused.
				writeTokenFile(t, a, withTwin...)
				f.poll()
				check("A loads again")
				if len(f.warning(WarnTokensStale)) != 0 {
					t.Fatalf("stale lines %q after A loaded", f.warning(WarnTokensStale))
				}

				// A drops it: B's token is no longer in a clash.
				writeTokenFile(t, a, aToks...)
				f.poll()
				if spec := f.as(twinB.secret); spec.Name != twinB.name || spec.Role != RoleAdmin {
					t.Fatalf("after A dropped its twin, B's authenticates as %+v", spec)
				}
				if len(f.store.warnings()) != 0 || f.count("admin token conflict resolved") != 1 {
					t.Fatalf("warnings %q after the clash ended\n%s", f.store.warnings(), f.logs.String())
				}
			})
		}
	}
}
