package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// adminAnswer is an API answer to a request made with some token.
type adminAnswer struct {
	status int
	header http.Header
	body   []byte
}

// callAs sends a request to env's API with the bearer token.
func callAs(t *testing.T, env *testenv.Env, token, method, path string, body any) adminAnswer {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, env.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	return adminAnswer{status: resp.StatusCode, header: resp.Header, body: b}
}

// newScopedToken returns a random token and its v2 token file line.
func newScopedToken(t *testing.T, name string, role api.Role, zones ...string) (string, string) {
	t.Helper()
	var b [32]byte
	_, _ = rand.Read(b[:])
	token := "plt_" + hex.EncodeToString(b[:])
	line, err := api.TokenLine(name, token, role, zones, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return token, string(line)
}

// TestAdminAuthScopedEditor runs the platform with a v2 admin token file
// and an audit log. An editor token for zone A, added to the file while
// the control plane runs, changes zone A (the record reaches the edge's
// DNS) and nothing else: zone B, zone creation and deletion and the global
// routes answer 403. Removing it from the file revokes it. The audit log
// verifies, attributes the change to the token's name and holds the
// edges' enrollments, never a token.
func TestAdminAuthScopedEditor(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "tokens.jsonl")
	auditPath := filepath.Join(dir, "audit.jsonl")
	viewer, viewerLine := newScopedToken(t, "viewer", api.RoleViewer)
	writeTokens := func(lines ...string) {
		t.Helper()
		if err := os.WriteFile(tokenFile, []byte("# admin tokens\n"+strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeTokens(viewerLine)
	env := testenv.Start(t, testenv.Options{HTTPSync: true, AdminAuth: func(c *assemble.ControlConfig) {
		c.AdminTokenFiles = []string{tokenFile}
		c.TokenReload = 20 * time.Millisecond
		c.AuditLog = auditPath
	}})
	za, _ := env.CreateZone("a.test", nil)
	zb, _ := env.CreateZone("b.test", nil)
	for _, z := range []*model.Zone{za, zb} {
		env.Call("POST", "/api/v1/zones/"+z.ID+"/activate", nil, nil)
	}
	zoneA, zoneB := "/api/v1/zones/"+za.ID, "/api/v1/zones/"+zb.ID
	record := map[string]any{"name": "www", "type": "A", "content": "192.0.2.10"}

	// The global viewer reads everything and changes nothing.
	if r := callAs(t, env, viewer, "GET", zoneB+"/dns_records", nil); r.status != http.StatusOK {
		t.Fatalf("viewer GET: %d %s", r.status, r.body)
	}
	if r := callAs(t, env, viewer, "POST", zoneB+"/dns_records", record); r.status != http.StatusForbidden {
		t.Fatalf("viewer POST: %d %s", r.status, r.body)
	}

	// An editor of zone A, added while the control plane runs.
	editor, editorLine := newScopedToken(t, "ci-editor", api.RoleEditor, za.ID)
	if r := callAs(t, env, editor, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("editor before it is in the file: %d", r.status)
	}
	writeTokens(viewerLine, editorLine)
	env.Eventually("the editor token is loaded", func() error {
		if r := callAs(t, env, editor, "GET", "/api/v1/zones", nil); r.status != http.StatusOK {
			return fmt.Errorf("status %d", r.status)
		}
		return nil
	})
	created := callAs(t, env, editor, "POST", zoneA+"/dns_records", record)
	if created.status != http.StatusCreated {
		t.Fatalf("editor POST zone A record: %d %s", created.status, created.body)
	}
	requestID := created.header.Get("X-Request-ID")
	var rev uint64
	if _, err := fmt.Sscan(created.header.Get("X-Config-Revision"), &rev); err != nil {
		t.Fatalf("X-Config-Revision: %v", err)
	}
	env.WaitApplied(rev)
	ns := env.DNS(0)
	if m := ns.Query("www.a.test", dns.TypeA); m.Rcode != dns.RcodeSuccess || !slices.Equal(answers(m), []string{"192.0.2.10"}) {
		t.Fatalf("www.a.test at the edge: %s %v", dns.RcodeToString[m.Rcode], answers(m))
	}

	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", zoneB + "/dns_records", record},
		{"PATCH", zoneB + "/settings", map[string]any{"ssl_mode": "flexible"}},
		{"GET", zoneB, nil},
		{"DELETE", zoneB, nil},
		{"DELETE", zoneA, nil}, // deleting a zone is a global write
		{"POST", "/api/v1/zones", map[string]any{"name": "c.test"}},
		{"GET", "/api/v1/pools", nil},
		{"GET", "/api/v1/config/status", nil},
		{"POST", "/api/v1/join_tokens", map[string]any{}},
	} {
		r := callAs(t, env, editor, c.method, c.path, c.body)
		if r.status != http.StatusForbidden || !bytes.Contains(r.body, []byte(`"forbidden"`)) {
			t.Errorf("editor %s %s: %d %s, want 403 forbidden", c.method, c.path, r.status, r.body)
		}
	}
	var list struct {
		Items []model.Zone `json:"items"`
	}
	if r := callAs(t, env, editor, "GET", "/api/v1/zones", nil); json.Unmarshal(r.body, &list) != nil || len(list.Items) != 1 || list.Items[0].ID != za.ID {
		t.Errorf("the editor lists %s, want zone A only", r.body)
	}
	// Zone B is unchanged, at the API and at the edge.
	var recs struct {
		Items []model.Record `json:"items"`
	}
	env.Call("GET", zoneB+"/dns_records", nil, &recs)
	if len(recs.Items) != 0 {
		t.Errorf("zone B has records: %+v", recs.Items)
	}
	if m := ns.Query("www.b.test", dns.TypeA); m.Rcode != dns.RcodeNameError {
		t.Errorf("www.b.test at the edge: %s %v, want NXDOMAIN", dns.RcodeToString[m.Rcode], answers(m))
	}

	// Revoked by removing its line.
	writeTokens(viewerLine)
	env.Eventually("the editor token is revoked", func() error {
		if r := callAs(t, env, editor, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
			return fmt.Errorf("status %d", r.status)
		}
		return nil
	})

	// The audit log, once the control plane has stopped.
	env.StopControl()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	res, err := api.VerifyAuditLog(bytes.NewReader(raw), [sha256.Size]byte{})
	if err != nil {
		t.Fatalf("the audit log does not verify: %v", err)
	}
	var entries []api.AuditEntry
	for _, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		var e api.AuditEntry
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	if res.Entries != len(entries) {
		t.Fatalf("verified %d entries of %d", res.Entries, len(entries))
	}
	has := func(what string, match func(e api.AuditEntry) bool) {
		t.Helper()
		if !slices.ContainsFunc(entries, match) {
			t.Errorf("the audit log lacks %s:\n%s", what, raw)
		}
	}
	recordPath := zoneA + "/dns_records"
	has("the edge's enrollment", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditEnroll && strings.HasPrefix(e.Principal, "join:jt_") && e.Node == env.Edge(0).ID() && e.Status == http.StatusCreated
	})
	has("the editor's intent", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditIntent && e.Principal == "ci-editor" && e.Role == "editor" && e.Method == "POST" && e.Path == recordPath && e.RequestID == requestID
	})
	has("the editor's outcome", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditOutcome && e.Principal == "ci-editor" && e.Status == http.StatusCreated && e.RequestID == requestID
	})
	has("a refusal of the editor", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditAuthFailure && e.Principal == "ci-editor" && e.Reason == "forbidden" && e.Status == http.StatusForbidden
	})
	has("the reload that added the editor", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditTokenReload && e.Counts["editor"] == 1 && e.Counts["viewer"] == 1
	})
	has("the reload that revoked it", func(e api.AuditEntry) bool {
		return e.Kind == api.AuditTokenReload && e.Counts["editor"] == 0 && e.Counts["viewer"] == 1
	})
	zoneBChanged := func(e api.AuditEntry) bool {
		return e.Principal == "ci-editor" && strings.HasPrefix(e.Path, zoneB) && e.Kind != api.AuditAuthFailure
	}
	if slices.ContainsFunc(entries, zoneBChanged) {
		t.Error("the audit log records a change of zone B by the editor")
	}
	for _, secret := range []string{editor, viewer, env.AdminToken, strings.TrimPrefix(editor, "plt_")} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("the audit log holds a token")
		}
	}
	if fi, err := os.Stat(auditPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("audit log mode: %v %v", fi, err)
	}
}

// writeTokenLines writes a v2 token file of lines.
func writeTokenLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("# admin tokens\n"+strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// tokenWarnings returns the warnings of GET /api/v1/config/status
// (statusWarnings, read with the in-code admin token) that hold marker.
func tokenWarnings(t *testing.T, env *testenv.Env, marker string) []string {
	t.Helper()
	var out []string
	for _, w := range statusWarnings(t, env) {
		if strings.Contains(w, marker) {
			out = append(out, w)
		}
	}
	return out
}

// readAuditEntries stops env's control plane and returns its audit log's
// lines and entries, failing unless the chain verifies.
func readAuditEntries(t *testing.T, env *testenv.Env, path string) ([]string, []api.AuditEntry) {
	t.Helper()
	env.StopControl()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.VerifyAuditLog(bytes.NewReader(raw), [sha256.Size]byte{}); err != nil {
		t.Fatalf("the audit log does not verify: %v", err)
	}
	lines := strings.SplitAfter(strings.TrimSuffix(string(raw), "\n"), "\n")
	entries := make([]api.AuditEntry, len(lines))
	for i, l := range lines {
		if err := json.Unmarshal([]byte(l), &entries[i]); err != nil {
			t.Fatal(err)
		}
	}
	return lines, entries
}

// TestAdminAuthStaleTokenFile runs the platform with two token files. One
// is damaged while a token is removed from the other: the removal applies
// at once (the token gets 401) while the damaged file keeps its tokens,
// and the damaged file shows in GET /api/v1/config/status
// (admin_tokens_stale) and in the audit log until it loads again.
func TestAdminAuthStaleTokenFile(t *testing.T) {
	dir := t.TempDir()
	fileA, fileB := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "b.jsonl")
	auditPath := filepath.Join(dir, "audit.jsonl")
	ta, lineA := newScopedToken(t, "ta", api.RoleViewer)
	tb, lineB := newScopedToken(t, "tb", api.RoleViewer)
	tc, lineC := newScopedToken(t, "tc", api.RoleAdmin)
	writeTokenLines(t, fileA, lineA)
	writeTokenLines(t, fileB, lineB, lineC)
	env := testenv.Start(t, testenv.Options{AdminAuth: func(c *assemble.ControlConfig) {
		c.AdminTokenFiles = []string{fileA, fileB}
		c.TokenReload = 20 * time.Millisecond
		c.AuditLog = auditPath
	}})
	if r := callAs(t, env, tc, "GET", "/api/v1/zones", nil); r.status != http.StatusOK {
		t.Fatalf("tc at start: %d", r.status)
	}

	// A damaged (a JSON array: never a legacy token), tc removed from B.
	if err := os.WriteFile(fileA, []byte("["+lineA+"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeTokenLines(t, fileB, lineB)
	env.Eventually("tc is revoked although A is damaged", func() error {
		if r := callAs(t, env, tc, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
			return fmt.Errorf("status %d", r.status)
		}
		return nil
	})
	for name, tok := range map[string]string{"ta (kept by the damaged file)": ta, "tb": tb} {
		if r := callAs(t, env, tok, "GET", "/api/v1/zones", nil); r.status != http.StatusOK {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	env.Eventually("A is reported stale", func() error {
		if w := tokenWarnings(t, env, api.WarnTokensStale); len(w) != 1 || !strings.Contains(w[0], fileA) {
			return fmt.Errorf("warnings %q", w)
		}
		return nil
	})

	// A fixed (ta removed meanwhile): ta is revoked, the state clears.
	writeTokenLines(t, fileA)
	env.Eventually("A loads again", func() error {
		if r := callAs(t, env, ta, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
			return fmt.Errorf("ta: status %d", r.status)
		}
		if w := tokenWarnings(t, env, "admin_tokens"); len(w) != 0 {
			return fmt.Errorf("warnings %q", w)
		}
		return nil
	})

	_, entries := readAuditEntries(t, env, auditPath)
	failed := 0
	for _, e := range entries {
		if e.Kind == api.AuditTokenReloadFailed {
			failed++
			if !strings.Contains(e.Reason, fileA) {
				t.Errorf("token_reload_failed %q does not name %s", e.Reason, fileA)
			}
		}
	}
	if failed != 1 {
		t.Errorf("%d token_reload_failed entries, want 1 (the damage, not every poll)", failed)
	}
	raw, _ := os.ReadFile(auditPath)
	for _, secret := range []string{ta, tb, tc} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("the audit log holds a token")
		}
	}
}

// TestAdminAuthTokenFilesWithoutToken: token files that parse but hold no
// token start the control plane (a restart after every token was revoked
// is no outage): every call with a file token gets 401, GET
// /api/v1/config/status says admin_tokens_empty, and a token added to a
// file works at the next poll.
func TestAdminAuthTokenFilesWithoutToken(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "tokens.jsonl")
	writeTokenLines(t, tokenFile, "# every token revoked")
	env := testenv.Start(t, testenv.Options{AdminAuth: func(c *assemble.ControlConfig) {
		c.AdminTokenFiles = []string{tokenFile}
		c.TokenReload = 20 * time.Millisecond
	}})
	if w := tokenWarnings(t, env, api.WarnTokensEmpty); len(w) != 1 {
		t.Fatalf("warnings %q, want admin_tokens_empty", w)
	}
	tok, line := newScopedToken(t, "ops", api.RoleViewer)
	if r := callAs(t, env, tok, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("a token not in the file: %d", r.status)
	}
	writeTokenLines(t, tokenFile, line)
	env.Eventually("the added token works", func() error {
		if r := callAs(t, env, tok, "GET", "/api/v1/zones", nil); r.status != http.StatusOK {
			return fmt.Errorf("status %d", r.status)
		}
		return nil
	})
	if w := tokenWarnings(t, env, "admin_tokens"); len(w) != 0 {
		t.Fatalf("warnings %q after a token was added", w)
	}
}

// TestAdminAuthFailureEntriesBounded: refusals an unauthenticated caller
// causes through the control plane's listener, with a method of 3000 '&'
// and a path of 400 '&' (once a 14 KB line each), are audit lines of at
// most 1 KiB with the method "OTHER", and the log verifies.
func TestAdminAuthFailureEntriesBounded(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	env := testenv.Start(t, testenv.Options{AdminAuth: func(c *assemble.ControlConfig) { c.AuditLog = auditPath }})
	method := strings.Repeat("&", 3000)
	if r := callAs(t, env, "guess", method, "/api/v1/"+strings.Repeat("&", 400), nil); r.status != http.StatusUnauthorized {
		t.Fatalf("API: %d", r.status)
	}
	if r := callAs(t, env, "guess", method, "/edge/v1/enroll?"+strings.Repeat("&", 3000), nil); r.status != http.StatusMethodNotAllowed {
		t.Fatalf("enroll: %d", r.status)
	}
	lines, entries := readAuditEntries(t, env, auditPath)
	refusals := 0
	for i, e := range entries {
		if e.Kind != api.AuditAuthFailure {
			continue
		}
		refusals++
		if len(lines[i]) > 1024 || e.Method != "OTHER" {
			t.Errorf("auth_failure line of %d bytes, method %.20q: %.200s", len(lines[i]), e.Method, lines[i])
		}
	}
	if refusals != 2 {
		t.Fatalf("%d auth_failure entries, want 2", refusals)
	}
}

// TestAdminAuthEmptiedTokenFile: removing the only token of a file revokes
// it within a poll, whatever the file's format: a legacy file truncated to
// 0 bytes and a v2 file of one line (as `platform token new` prints it, no
// header) left blank. An empty file holds no token: it is not reported as
// failing (admin_tokens_stale), and with no token left the status says
// admin_tokens_empty.
func TestAdminAuthEmptiedTokenFile(t *testing.T) {
	dir := t.TempDir()
	legacy, v2 := filepath.Join(dir, "legacy"), filepath.Join(dir, "v2.jsonl")
	legacyTok, _ := newScopedToken(t, "unused", api.RoleViewer)
	tok, line := newScopedToken(t, "ops", api.RoleAdmin)
	for path, data := range map[string]string{legacy: legacyTok + "\n", v2: line + "\n"} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env := testenv.Start(t, testenv.Options{AdminAuth: func(c *assemble.ControlConfig) {
		c.AdminTokenFiles = []string{legacy, v2}
		c.TokenReload = 20 * time.Millisecond
	}})
	for _, secret := range []string{legacyTok, tok} {
		if r := callAs(t, env, secret, "GET", "/api/v1/zones", nil); r.status != http.StatusOK {
			t.Fatalf("at start: %d %s", r.status, r.body)
		}
	}

	if err := os.WriteFile(legacy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v2, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env.Eventually("both tokens are revoked", func() error {
		for name, secret := range map[string]string{"the legacy token": legacyTok, "ops": tok} {
			if r := callAs(t, env, secret, "GET", "/api/v1/zones", nil); r.status != http.StatusUnauthorized {
				return fmt.Errorf("%s: status %d", name, r.status)
			}
		}
		return nil
	})
	if w := tokenWarnings(t, env, api.WarnTokensStale); len(w) != 0 {
		t.Fatalf("an emptied file is reported as failing: %q", w)
	}
	if w := tokenWarnings(t, env, api.WarnTokensEmpty); len(w) != 1 {
		t.Fatalf("warnings %q, want admin_tokens_empty", tokenWarnings(t, env, "admin_tokens"))
	}
}
