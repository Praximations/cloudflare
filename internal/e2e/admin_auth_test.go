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
