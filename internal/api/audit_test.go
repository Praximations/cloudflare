package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
)

// readAudit verifies the audit log at path from the start of a chain and
// returns its entries.
func readAudit(t *testing.T, path string) []AuditEntry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditLog(bytes.NewReader(raw), [sha256.Size]byte{}); err != nil {
		t.Fatalf("audit log %s does not verify: %v\n%s", path, err, raw)
	}
	var out []AuditEntry
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		e, _, err := checkAuditLine(line)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func openTestAudit(t *testing.T, path string, o AuditOptions) *AuditLog {
	t.Helper()
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	a, err := OpenAuditLog(path, o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// faultyFile wraps the audit log's file and injects write faults.
type faultyFile struct {
	f         *os.File
	mode      string // "", "fail", "partial", "sync", "after1" (fail after one more good write)
	goodLeft  int
	truncated int
}

var errDiskFull = errors.New("no space left on device (test)")

func (f *faultyFile) Write(b []byte) (int, error) {
	switch f.mode {
	case "fail":
		return 0, errDiskFull
	case "partial":
		n, _ := f.f.Write(b[:len(b)/2])
		return n, errDiskFull
	case "after1":
		if f.goodLeft <= 0 {
			return 0, errDiskFull
		}
		f.goodLeft--
	}
	return f.f.Write(b)
}

func (f *faultyFile) Sync() error {
	if f.mode == "sync" {
		return errDiskFull
	}
	return f.f.Sync()
}

func (f *faultyFile) Truncate(n int64) error {
	if f.mode == "fail" || f.mode == "after1" {
		return errDiskFull
	}
	f.truncated++
	return f.f.Truncate(n)
}

func (f *faultyFile) Close() error { return f.f.Close() }

// fault switches a's file to a faultyFile (once) and sets its mode.
func fault(a *AuditLog, mode string) *faultyFile {
	a.mu.Lock()
	defer a.mu.Unlock()
	ff, ok := a.f.(*faultyFile)
	if !ok {
		ff = &faultyFile{f: a.f.(*os.File)}
		a.f = ff
	}
	ff.mode, ff.goodLeft = mode, 1
	return ff
}

// TestAuditMutationIntentOutcome: a change writes an intent before and an
// outcome after, with the X-Request-ID; reads write nothing; bodies and
// tokens are never written.
func TestAuditMutationIntentOutcome(t *testing.T) {
	e := newAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{})})

	r := a.do(t, "POST", "/api/v1/zones?note=1", map[string]any{"name": "a.test", "settings": map[string]any{"auto_certificates": false}}).write(t, http.StatusCreated)
	var z model.Zone
	r.decode(t, &z)
	id := r.header.Get("X-Request-ID")
	if len(id) != 16 {
		t.Fatalf("X-Request-ID %q, want 16 hex characters", id)
	}
	if rr := a.do(t, "GET", "/api/v1/zones", nil).want(t, http.StatusOK); rr.header.Get("X-Request-ID") != "" {
		t.Error("a read got a request ID (reads are not audited)")
	}
	a.do(t, "GET", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusOK)
	const marker = "body-secret-marker-0123"
	a.do(t, "POST", "/api/v1/zones/"+z.ID+"/dns_records", map[string]any{"name": "t", "type": "TXT", "content": marker}).write(t, http.StatusCreated)
	a.do(t, "POST", "/api/v1/zones/"+z.ID+"/dns_records", map[string]any{"name": "t", "type": "BOGUS"}).want(t, http.StatusUnprocessableEntity)

	entries := readAudit(t, path)
	if len(entries) != 6 {
		t.Fatalf("%d entries, want 6 (3 changes x intent+outcome): %+v", len(entries), entries)
	}
	in, out := entries[0], entries[1]
	if in.Kind != AuditIntent || in.Status != 0 || in.Principal != "token:0" || in.Role != "admin" || in.Method != "POST" ||
		in.Path != "/api/v1/zones?note=1" || in.Remote != "127.0.0.1" || in.RequestID != id || in.Seq != 1 || in.Prev != strings.Repeat("0", 64) {
		t.Errorf("intent %+v", in)
	}
	if out.Kind != AuditOutcome || out.Status != http.StatusCreated || out.RequestID != id || out.Seq != 2 || out.Prev != in.Hash {
		t.Errorf("outcome %+v", out)
	}
	if entries[5].Kind != AuditOutcome || entries[5].Status != http.StatusUnprocessableEntity {
		t.Errorf("failed change's outcome %+v", entries[5])
	}
	raw, _ := os.ReadFile(path)
	for _, s := range []string{marker, testToken, sha256Hex(testToken)} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the audit log holds %q", s)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("audit log mode %v, want 0600", fi.Mode().Perm())
	}
}

// TestAuditUnwritableRefusesChanges: when the intent cannot be written the
// change is refused with 503 and not applied, reads keep working, and the
// log recovers (repairing a partial line) once writes succeed again.
func TestAuditUnwritableRefusesChanges(t *testing.T) {
	e := newAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var logs logBuffer
	audit := openTestAudit(t, path, AuditOptions{})
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: audit, Logger: logs.logger()})
	zone := func(name string) map[string]any {
		return map[string]any{"name": name, "settings": map[string]any{"auto_certificates": false}}
	}
	names := func() []string {
		var out []string
		for _, z := range decodeList[model.Zone](t, a.do(t, "GET", "/api/v1/zones", nil).want(t, http.StatusOK)) {
			out = append(out, z.Name)
		}
		return out
	}

	for _, mode := range []string{"fail", "partial", "sync"} {
		fault(audit, mode)
		r := a.do(t, "POST", "/api/v1/zones", zone(mode+".test")).want(t, http.StatusServiceUnavailable)
		if code := r.errCode(t); code != "audit_unavailable" {
			t.Fatalf("%s: code %q", mode, code)
		}
		if got := names(); len(got) != 0 {
			t.Fatalf("%s: the refused change was applied: %v", mode, got)
		}
		a.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK) // reads work
	}
	ff := fault(audit, "")
	a.do(t, "POST", "/api/v1/zones", zone("ok.test")).write(t, http.StatusCreated)
	audit.mu.Lock()
	repaired := ff.truncated
	audit.mu.Unlock()
	if repaired == 0 {
		t.Error("the log was not repaired before the next write")
	}
	if got := names(); len(got) != 1 || got[0] != "ok.test" {
		t.Fatalf("zones %v", got)
	}
	if !strings.Contains(logs.String(), "audit log write failed: refusing the change") {
		t.Errorf("refusal not logged:\n%s", logs.String())
	}

	// The outcome cannot be written: the change happened (it ran), the
	// failure is logged, and the next change is refused until a write
	// succeeds.
	fault(audit, "after1")
	a.do(t, "POST", "/api/v1/zones", zone("outcome.test")).write(t, http.StatusCreated)
	if !strings.Contains(logs.String(), "the outcome of a change could not be written") {
		t.Errorf("outcome failure not logged:\n%s", logs.String())
	}
	a.do(t, "POST", "/api/v1/zones", zone("after.test")).want(t, http.StatusServiceUnavailable)
	fault(audit, "")
	a.do(t, "POST", "/api/v1/zones", zone("after.test")).write(t, http.StatusCreated)

	entries := readAudit(t, path) // the chain verifies: partial and unsynced lines were removed
	var kinds []string
	for _, x := range entries {
		kinds = append(kinds, x.Kind)
	}
	if got := strings.Join(kinds, " "); got != "intent outcome intent intent outcome" {
		t.Fatalf("entries %s", got)
	}
}

// TestAuditAuthFailureRateLimit: authentication failures are written at
// most 20 at once, then 10 per second; the rest are counted in the next
// entry's dropped. A 403 is recorded too.
func TestAuditAuthFailureRateLimit(t *testing.T) {
	e := newAPI(t)
	clk := newFakeClock()
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	tokens := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"), tokDef{name: "viewer", secret: "s-viewer", role: RoleViewer})
	store, err := NewTokenStore([]string{tokens}, 0, clk.Now, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	a := e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store, Audit: openTestAudit(t, path, AuditOptions{Now: clk.Now})})
	for i := range 30 {
		a.doAuth(t, fmt.Sprintf("Bearer guess-%d", i), "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
	}
	if n := len(readAudit(t, path)); n != AuditFailureBurst {
		t.Fatalf("%d entries after 30 failures, want the burst %d", n, AuditFailureBurst)
	}
	clk.Advance(time.Second)
	a.as(t, "s-viewer", "POST", "/api/v1/zones", map[string]any{"name": "x.test"}).want(t, http.StatusForbidden)
	a.doAuth(t, "", "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
	entries := readAudit(t, path)
	if len(entries) != AuditFailureBurst+2 {
		t.Fatalf("%d entries", len(entries))
	}
	for i, x := range entries[:AuditFailureBurst] {
		if x.Kind != AuditAuthFailure || x.Reason != "invalid_token" || x.Status != 401 || x.Dropped != 0 {
			t.Errorf("entry %d: %+v", i, x)
		}
	}
	forbidden, missing := entries[AuditFailureBurst], entries[AuditFailureBurst+1]
	if forbidden.Reason != "forbidden" || forbidden.Status != 403 || forbidden.Principal != "viewer" || forbidden.Role != "viewer" || forbidden.Dropped != 10 {
		t.Errorf("403 entry %+v, want dropped 10", forbidden)
	}
	if missing.Reason != "missing_token" || missing.Dropped != 0 {
		t.Errorf("missing token entry %+v", missing)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("guess-")) || bytes.Contains(raw, []byte("s-viewer")) {
		t.Error("the audit log holds a presented token")
	}
}

// writeEntries writes n entries of assorted kinds.
func writeEntries(t *testing.T, a *AuditLog, n int) {
	t.Helper()
	kinds := []AuditEntry{
		{Kind: AuditIntent, Principal: "ci", Role: "editor", Method: "PATCH", Path: "/api/v1/zones/zn_a/settings?x=<&>", Remote: "192.0.2.1", RequestID: "0123456789abcdef"},
		{Kind: AuditOutcome, Principal: "ci", Role: "editor", Method: "PATCH", Path: "/api/v1/zones/zn_a/settings", Status: 200, RequestID: "0123456789abcdef"},
		{Kind: AuditTokenReload, Counts: map[string]int{"viewer": 2, "admin": 1}},
		{Kind: AuditTokenReloadFailed, Reason: "line 3: \"quoted\"   \xff bad utf-8"},
		{Kind: AuditEnroll, Principal: "join:jt_abc", Node: "nd_xyz", Status: 201},
	}
	for i := range n {
		if err := a.write(kinds[i%len(kinds)]); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAuditTamperEveryByte: changing any byte of the log makes the
// verifier fail at that byte's line; so do removing and inserting a line.
func TestAuditTamperEveryByte(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := openTestAudit(t, path, AuditOptions{})
	writeEntries(t, a, 5)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := VerifyAuditLog(bytes.NewReader(raw), [sha256.Size]byte{})
	if err != nil || res.Entries != 5 || res.FirstSeq != 1 || res.LastSeq != 5 {
		t.Fatalf("intact log: %+v, %v", res, err)
	}
	if seq, h := a.Head(); seq != 5 || h != res.LastHash {
		t.Fatalf("Head %d %s, verifier %s", seq, h, res.LastHash)
	}
	line := 1
	for i := range raw {
		bad := bytes.Clone(raw)
		bad[i] ^= 0x01
		_, err := VerifyAuditLog(bytes.NewReader(bad), [sha256.Size]byte{})
		var ce *AuditChainError
		if !errors.As(err, &ce) || ce.Line != line {
			t.Fatalf("byte %d (%q, line %d) changed: err = %v, want a break at line %d", i, raw[i], line, err, line)
		}
		if raw[i] == '\n' {
			line++
		}
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	removed := bytes.Join(append(append([][]byte{}, lines[:1]...), lines[2:]...), nil)
	inserted := bytes.Join(append(append(append([][]byte{}, lines[:2]...), lines[0]), lines[2:]...), nil)
	for name, c := range map[string]struct {
		data []byte
		line int
	}{"line 2 removed": {removed, 2}, "line 1 copied after line 2": {inserted, 3}} {
		_, err := VerifyAuditLog(bytes.NewReader(c.data), [sha256.Size]byte{})
		var ce *AuditChainError
		if !errors.As(err, &ce) || ce.Line != c.line {
			t.Errorf("%s: %v, want a break at line %d", name, err, c.line)
		}
	}
	// Removing the last entries leaves a shorter valid chain: only an
	// anchor (the last hash kept elsewhere) shows it.
	res2, err := VerifyAuditLog(bytes.NewReader(bytes.Join(lines[:4], nil)), [sha256.Size]byte{})
	if err != nil || res2.LastHash == res.LastHash || res2.LastSeq != 4 {
		t.Errorf("truncated log: %+v, %v", res2, err)
	}
	// A wrong start: a log verified from another prev breaks at line 1.
	var other [sha256.Size]byte
	other[0] = 1
	if _, err := VerifyAuditLog(bytes.NewReader(raw), other); err == nil || !strings.Contains(err.Error(), "line 1: prev") {
		t.Errorf("verified from a wrong prev: %v", err)
	}
}

// TestAuditRotation: past MaxBytes the log moves to .1 and the new file
// continues the chain; all verify, across two rotations (the operator
// archives .1 in between: the log never overwrites it).
func TestAuditRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	a := openTestAudit(t, path, AuditOptions{MaxBytes: 2000})
	size := func() int64 {
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.size
	}
	var heads []string // the last hash before each rotation
	for i := 0; len(heads) < 2; i++ {
		if i > 200 {
			t.Fatal("no rotation")
		}
		before := size()
		_, h := a.Head()
		writeEntries(t, a, 1)
		if size() < before {
			heads = append(heads, h)
			if len(heads) == 1 {
				// Right after the first rotation, .1 starts the chain.
				res, err := verifyFile(path+".1", [sha256.Size]byte{})
				if err != nil || res.LastHash != h || res.FirstSeq != 1 {
					t.Fatalf("first .1: %+v, %v", res, err)
				}
				if err := os.Rename(path+".1", path+".archived"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	h1, _ := hex.DecodeString(heads[0])
	h2, _ := hex.DecodeString(heads[1])
	old, err := verifyFile(path+".1", [sha256.Size]byte(h1))
	if err != nil || old.LastHash != heads[1] {
		t.Fatalf(".1 after the second rotation: %+v, %v", old, err)
	}
	cur, err := verifyFile(path, [sha256.Size]byte(h2))
	if err != nil || cur.FirstSeq != old.LastSeq+1 || cur.Entries != 1 {
		t.Fatalf("current file: %+v, %v", cur, err)
	}
	if _, err := verifyFile(path, [sha256.Size]byte{}); err == nil {
		t.Error("the continued file verified from zeros")
	}
	for _, p := range []string{path, path + ".1"} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() > 2000 {
			t.Errorf("%s: %v %v", p, fi, err)
		}
	}
	if seq, _ := a.Head(); seq != cur.LastSeq {
		t.Errorf("Head seq %d, verifier %d", seq, cur.LastSeq)
	}
}

// TestAuditRotationNeverOverwrites: a rotation never replaces a .1 that
// has not been archived, so no flood of entries (unauthenticated failures
// included) can flush the history. Until .1 is gone a full log refuses
// changes (503, not applied); once it is archived the log rotates and the
// chain runs unbroken across the three files.
func TestAuditRotationNeverOverwrites(t *testing.T) {
	e := newAPI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var logs logBuffer
	audit := openTestAudit(t, path, AuditOptions{MaxBytes: 4000, Logger: logs.logger()})
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: audit, Logger: quietLogger()})
	zone := func(name string) map[string]any {
		return map[string]any{"name": name, "settings": map[string]any{"auto_certificates": false}}
	}
	// The change to keep: it lands in what becomes .1.
	a.do(t, "POST", "/api/v1/zones", zone("keep.test")).write(t, http.StatusCreated)
	for i := 0; ; i++ {
		if _, err := os.Stat(path + ".1"); err == nil {
			break
		}
		if i > 500 {
			t.Fatal("no rotation")
		}
		a.doAuth(t, "Bearer guess", "GET", "/api/v1/"+strings.Repeat("x", 3000)+"?q="+strings.Repeat("y", 3000), nil).want(t, http.StatusUnauthorized)
		writeEntries(t, audit, 1)
	}
	if !strings.Contains(logs.String(), "audit log rotated") || !strings.Contains(logs.String(), "never overwrites it") {
		t.Errorf("the rotation does not tell the operator to archive .1:\n%s", logs.String())
	}
	first, err := os.ReadFile(path + ".1")
	if err != nil || !bytes.Contains(first, []byte(`"path":"/api/v1/zones"`)) {
		t.Fatalf(".1 lacks the change: %v\n%s", err, first)
	}
	// Fill the new file: the write that would rotate again fails.
	var werr error
	for i := 0; werr == nil; i++ {
		if i > 500 {
			t.Fatal("the log never filled up")
		}
		werr = audit.write(AuditEntry{Kind: AuditTokenReload, Counts: map[string]int{"admin": i}})
		if again, _ := os.ReadFile(path + ".1"); !bytes.Equal(again, first) {
			t.Fatalf("write %d replaced .1: the change in it is gone", i)
		}
	}
	if !strings.Contains(werr.Error(), ".1 is still there: archive or remove it") {
		t.Fatalf("full log: %v", werr)
	}
	// Floods change nothing now: failures are dropped, changes refused.
	for range 30 {
		a.doAuth(t, "Bearer guess", "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
	}
	if code := a.do(t, "POST", "/api/v1/zones", zone("refused.test")).want(t, http.StatusServiceUnavailable).errCode(t); code != "audit_unavailable" {
		t.Fatalf("change on a full log: %q", code)
	}
	if zs := decodeList[model.Zone](t, a.do(t, "GET", "/api/v1/zones", nil).want(t, http.StatusOK)); len(zs) != 1 {
		t.Fatalf("the refused change was applied: %d zones", len(zs))
	}
	if again, _ := os.ReadFile(path + ".1"); !bytes.Equal(again, first) {
		t.Fatal(".1 was overwritten")
	}
	stuck, err := verifyFile(path, sha256FromHex(t, mustVerify(t, path+".1", [sha256.Size]byte{}).LastHash))
	if err != nil {
		t.Fatal(err)
	}

	// The operator archives .1: the next change rotates and is applied.
	if err := os.Rename(path+".1", path+".archived"); err != nil {
		t.Fatal(err)
	}
	a.do(t, "POST", "/api/v1/zones", zone("after.test")).write(t, http.StatusCreated)
	archived := mustVerify(t, path+".archived", [sha256.Size]byte{})
	middle := mustVerify(t, path+".1", sha256FromHex(t, archived.LastHash))
	cur := mustVerify(t, path, sha256FromHex(t, middle.LastHash))
	if middle.LastHash != stuck.LastHash || cur.Entries != 2 || cur.FirstSeq != middle.LastSeq+1 || middle.FirstSeq != archived.LastSeq+1 {
		t.Fatalf("chain across the files: archived %+v, .1 %+v, current %+v", archived, middle, cur)
	}
	// The dropped failures are counted in the first entry written after.
	raw, _ := os.ReadFile(path)
	if !bytes.Contains(raw, []byte(`"dropped":`)) {
		t.Errorf("the failures dropped while full are not counted:\n%s", raw)
	}
}

// TestAuditFailurePathBounded: an auth_failure entry, which anyone can
// cause, keeps the path without its query and at most maxFailurePath
// bytes; a change keeps its full path.
func TestAuditFailurePathBounded(t *testing.T) {
	e := newAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{})})
	long := "/api/v1/" + strings.Repeat("x", 3000)
	a.doAuth(t, "Bearer guess", "GET", long+"?q="+strings.Repeat("y", 1000), nil).want(t, http.StatusUnauthorized)
	a.doAuth(t, "Bearer guess", "GET", "/api/v1/zones?secret=1", nil).want(t, http.StatusUnauthorized)
	entries := readAudit(t, path)
	if len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	if p := entries[0].Path; len(p) > maxFailurePath+len("...(truncated)") || !strings.HasPrefix(p, "/api/v1/xxx") || strings.Contains(p, "y") {
		t.Errorf("long failure path kept %d bytes: %.80q", len(p), p)
	}
	if p := entries[1].Path; p != "/api/v1/zones" {
		t.Errorf("failure path %q, want it without the query", p)
	}
}

// TestAuditFleetReadsNotAudited: the fleet reads need the fleet permission
// but change nothing: they are not audited and keep working when the audit
// log cannot be written, while fleet changes are refused (503).
func TestAuditFleetReadsNotAudited(t *testing.T) {
	fe := newFleetAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	audit := openTestAudit(t, path, AuditOptions{})
	a := fe.withOptions(t, Options{Tokens: []string{testToken}, Audit: audit})
	var jt struct {
		JoinToken *model.JoinToken `json:"join_token"`
	}
	a.do(t, "POST", "/api/v1/join_tokens", map[string]any{}).write(t, http.StatusCreated).decode(t, &jt)
	reads := []string{"/api/v1/nodes", "/api/v1/join_tokens", "/api/v1/join_tokens/" + jt.JoinToken.ID, "/api/v1/fleet/plan", "/api/v1/fleet/feed"}
	check := func(stage string) {
		t.Helper()
		for _, p := range reads {
			r := a.do(t, "GET", p, nil)
			if r.status == http.StatusServiceUnavailable || r.status == http.StatusForbidden || r.header.Get("X-Request-ID") != "" {
				t.Errorf("%s: GET %s: %d %s (X-Request-ID %q), want a read that is not audited", stage, p, r.status, r.body, r.header.Get("X-Request-ID"))
			}
		}
	}
	check("healthy log")
	if n := len(readAudit(t, path)); n != 2 {
		t.Fatalf("%d entries, want the join token's intent and outcome only", n)
	}
	fault(audit, "fail")
	check("unwritable log")
	a.do(t, "GET", "/api/v1/nodes", nil).want(t, http.StatusOK)
	a.do(t, "POST", "/api/v1/join_tokens", map[string]any{}).want(t, http.StatusServiceUnavailable)
}

// mustVerify verifies the audit file at path from prev.
func mustVerify(t *testing.T, path string, prev [sha256.Size]byte) AuditVerifyResult {
	t.Helper()
	res, err := verifyFile(path, prev)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return res
}

func sha256FromHex(t *testing.T, s string) [sha256.Size]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		t.Fatalf("hash %q: %v", s, err)
	}
	return [sha256.Size]byte(b)
}

func verifyFile(path string, prev [sha256.Size]byte) (AuditVerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return AuditVerifyResult{}, err
	}
	defer f.Close()
	return VerifyAuditLog(f, prev)
}

// TestAuditResume: reopening continues the chain; an incomplete last line
// (a crash mid-write) is removed; an invalid last entry is an error.
func TestAuditResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	a, err := OpenAuditLog(path, AuditOptions{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	writeEntries(t, a, 3)
	_, h := a.Head()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.write(AuditEntry{Kind: AuditIntent}); err == nil {
		t.Fatal("a closed log accepted a write")
	}
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`{"seq":4,"time":"2026`)
	_ = f.Close()

	var logs logBuffer
	b, err := OpenAuditLog(path, AuditOptions{Logger: logs.logger()})
	if err != nil {
		t.Fatal(err)
	}
	if seq, h2 := b.Head(); seq != 3 || h2 != h {
		t.Fatalf("resumed at %d %s, want 3 %s", seq, h2, h)
	}
	if !strings.Contains(logs.String(), "removing an incomplete last entry") {
		t.Errorf("not logged:\n%s", logs.String())
	}
	writeEntries(t, b, 2)
	_ = b.Close()
	if entries := readAudit(t, path); len(entries) != 5 || entries[4].Seq != 5 {
		t.Fatalf("entries %+v", entries)
	}

	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("{}\n")
	_ = f.Close()
	if _, err := OpenAuditLog(path, AuditOptions{Logger: quietLogger()}); err == nil || !strings.Contains(err.Error(), "last entry is not valid") {
		t.Fatalf("open with an invalid last entry: %v", err)
	}
	if _, err := OpenAuditLog(dir, AuditOptions{Logger: quietLogger()}); err == nil {
		t.Fatal("a directory opened as the audit log")
	}
	if _, err := OpenAuditLog(filepath.Join(dir, "missing", "audit.jsonl"), AuditOptions{Logger: quietLogger()}); err == nil {
		t.Fatal("opened in a missing directory")
	}
	// Only a partial line: the file becomes empty, the chain starts over.
	only := filepath.Join(dir, "partial.jsonl")
	_ = os.WriteFile(only, []byte(`{"seq":1`), 0o600)
	c, err := OpenAuditLog(only, AuditOptions{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if seq, _ := c.Head(); seq != 0 {
		t.Fatalf("seq %d", seq)
	}
	_ = c.Close()
}

// TestAuditResumeAfterRotation: a log whose current file holds no entry
// (the rotation renamed it, then the first write to the new file never
// completed) continues the chain of its .1 file at reopen, instead of
// starting a new chain that would cut the link to .1.
func TestAuditResumeAfterRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	a, err := OpenAuditLog(path, AuditOptions{MaxBytes: 2000, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; ; i++ {
		if _, err := os.Stat(path + ".1"); err == nil {
			break
		}
		if i > 200 {
			t.Fatal("no rotation")
		}
		writeEntries(t, a, 1)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	old, err := verifyFile(path+".1", [sha256.Size]byte{})
	if err != nil {
		t.Fatal(err)
	}
	for name, cut := range map[string]string{"empty": "", "a partial first entry": `{"seq":`} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(cut), 0o600); err != nil {
				t.Fatal(err)
			}
			b, err := OpenAuditLog(path, AuditOptions{MaxBytes: 2000, Logger: quietLogger()})
			if err != nil {
				t.Fatal(err)
			}
			if seq, h := b.Head(); seq != old.LastSeq || h != old.LastHash {
				t.Fatalf("resumed at %d %s, want the last entry of .1: %d %s", seq, h, old.LastSeq, old.LastHash)
			}
			writeEntries(t, b, 1)
			_ = b.Close()
			prev, _ := hex.DecodeString(old.LastHash)
			cur, err := verifyFile(path, [sha256.Size]byte(prev))
			if err != nil || cur.FirstSeq != old.LastSeq+1 || cur.Entries != 1 {
				t.Fatalf("the new file does not continue .1: %+v, %v", cur, err)
			}
		})
	}
	// A .1 whose last entry is not valid cannot be continued: a start error.
	_ = os.WriteFile(path, nil, 0o600)
	_ = os.WriteFile(path+".1", []byte("{}\n"), 0o600)
	if _, err := OpenAuditLog(path, AuditOptions{Logger: quietLogger()}); err == nil || !strings.Contains(err.Error(), ".1: the last entry is not valid") {
		t.Fatalf("open with an invalid .1: %v", err)
	}
	// No .1: an empty file starts a chain.
	_ = os.Remove(path + ".1")
	c, err := OpenAuditLog(path, AuditOptions{Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if seq, h := c.Head(); seq != 0 || h != strings.Repeat("0", 64) {
		t.Fatalf("a new chain starts at %d %s", seq, h)
	}
	_ = c.Close()
}

// TestAuditEdgeEnrollRotate: enrollments and rotations are recorded with
// the join token's ID and the node's ID, never a token; refused ones are
// auth failures.
func TestAuditEdgeEnrollRotate(t *testing.T) {
	fe := newFleetAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := fe.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{})})

	r := a.do(t, "POST", "/api/v1/join_tokens", map[string]any{}).write(t, http.StatusCreated)
	var jt struct {
		Token     string           `json:"token"`
		JoinToken *model.JoinToken `json:"join_token"`
	}
	r.decode(t, &jt)
	id, err := configsync.Enroll(t.Context(), a.srv.Client(), a.srv.URL, configsync.EnrollRequest{JoinToken: jt.Token, Name: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := configsync.Rotate(t.Context(), a.srv.Client(), a.srv.URL, *id)
	if err != nil {
		t.Fatal(err)
	}
	// Refused: a join token with a wrong secret; a rotation with a wrong token.
	bad := jt.JoinToken.ID + ".wrong-secret"
	a.doAuth(t, "", "POST", configsync.EnrollPath, map[string]any{"join_token": bad, "name": "edge-2"}).want(t, http.StatusUnauthorized)
	a.doAuth(t, "Bearer nope", "POST", configsync.RotatePath, map[string]any{"edge_id": id.NodeID}).want(t, http.StatusUnauthorized)

	entries := readAudit(t, path)
	if len(entries) != 6 {
		t.Fatalf("%d entries: %+v", len(entries), entries)
	}
	enroll, rotate, badEnroll, badRotate := entries[2], entries[3], entries[4], entries[5]
	if enroll.Kind != AuditEnroll || enroll.Principal != "join:"+jt.JoinToken.ID || enroll.Node != id.NodeID || enroll.Status != 201 || enroll.RequestID == "" {
		t.Errorf("enroll %+v", enroll)
	}
	if rotate.Kind != AuditRotate || rotate.Principal != "node:"+id.NodeID || rotate.Status != 200 {
		t.Errorf("rotate %+v", rotate)
	}
	if badEnroll.Kind != AuditAuthFailure || badEnroll.Reason != "enroll_refused" || badEnroll.Principal != "join:"+jt.JoinToken.ID || badEnroll.Status != 401 {
		t.Errorf("refused enroll %+v", badEnroll)
	}
	if badRotate.Kind != AuditAuthFailure || badRotate.Reason != "rotate_refused" || badRotate.Principal != "node:"+id.NodeID {
		t.Errorf("refused rotate %+v", badRotate)
	}
	raw, _ := os.ReadFile(path)
	_, joinSecret, _ := strings.Cut(jt.Token, ".")
	for _, s := range []string{joinSecret, id.Token, next.Token, "wrong-secret"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("the audit log holds a secret %q", s)
		}
	}
}

func TestEdgePrincipals(t *testing.T) {
	for in, want := range map[string]string{
		"jt_abc.secret": "join:jt_abc", "jt_abc": "join:?", "xx_abc.s": "join:?", "": "join:?",
		"jt_ABC.s": "join:?", "jt_" + strings.Repeat("a", 70) + ".s": "join:?",
	} {
		if got := joinPrincipal(in); got != want {
			t.Errorf("joinPrincipal(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"nd_abc": "node:nd_abc", "": "node:?", "a b": "node:?", strings.Repeat("a", 65): "node:?"} {
		if got := nodePrincipal(in); got != want {
			t.Errorf("nodePrincipal(%q) = %q, want %q", in, got, want)
		}
	}
}
