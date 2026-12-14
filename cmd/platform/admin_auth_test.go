package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
)

// newToken runs `platform token new` and returns the token and its line.
func newToken(t *testing.T, args ...string) (token, line string) {
	t.Helper()
	code, out, errOut := runCmd(append([]string{"token", "new"}, args...)...)
	if code != exitOK {
		t.Fatalf("token new %v: exit %d\n%s", args, code, errOut)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("token new printed %d lines, want 2:\n%s", len(lines), out)
	}
	if strings.Contains(errOut, lines[0]) {
		t.Fatal("token new wrote the token to stderr")
	}
	return lines[0], lines[1]
}

// TestTokenNew: the token is "plt_" and 32 random bytes; the second line
// is a valid v2 token file line for it; bad arguments are usage errors.
func TestTokenNew(t *testing.T) {
	before := time.Now()
	tok, line := newToken(t, "-name", "ci-deploy", "-role", "editor", "-zones", "zn_a, zn_b", "-expires", "720h")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, "plt_"))
	if !strings.HasPrefix(tok, "plt_") || err != nil || len(raw) != 32 {
		t.Fatalf("token %q: want plt_ + 32 bytes base64url without padding (%v)", tok, err)
	}
	specs, err := api.ParseTokenFile([]byte(line + "\n"))
	if err != nil || len(specs) != 1 {
		t.Fatalf("line %s: %v", line, err)
	}
	s := specs[0]
	if s.Name != "ci-deploy" || s.Role != api.RoleEditor || !slices.Equal(s.Zones, []string{"zn_a", "zn_b"}) || s.SHA256 != sha256.Sum256([]byte(tok)) {
		t.Fatalf("spec %+v", s)
	}
	if want := before.Add(720 * time.Hour); s.Expires.Before(want.Add(-time.Second)) || s.Expires.After(want.Add(time.Minute)) {
		t.Fatalf("expires %v, want about %v", s.Expires, want)
	}
	if strings.Contains(line, tok) || strings.Contains(line, strings.TrimPrefix(tok, "plt_")) {
		t.Fatal("the file line holds the token")
	}
	tok2, line2 := newToken(t, "-name", "admin", "-role", "admin")
	if tok2 == tok {
		t.Fatal("two tokens are equal")
	}
	if specs, err := api.ParseTokenFile([]byte(line2)); err != nil || !specs[0].Expires.IsZero() || specs[0].Zones != nil {
		t.Fatalf("admin line %s: %+v %v", line2, specs, err)
	}

	for _, c := range []struct {
		args  []string
		inErr string
	}{
		{[]string{"-role", "admin"}, "-name is required"},
		{[]string{"-name", "x"}, "-role is required"},
		{[]string{"-name", "x", "-role", "root"}, "role: want viewer"},
		{[]string{"-name", "x", "-role", "editor"}, "empty selector never means all"},
		{[]string{"-name", "x", "-role", "admin", "-zones", "zn_a"}, "only viewer and editor"},
		{[]string{"-name", "x", "-role", "viewer", "-zones", "zn_a,,zn_b"}, "zones[1]"},
		{[]string{"-name", "CI", "-role", "admin"}, "name: want"},
		{[]string{"-name", "x", "-role", "admin", "-expires", "-1h"}, "must not be negative"},
		{[]string{"-name", "x", "-role", "admin", "extra"}, "unexpected arguments"},
	} {
		code, out, errOut := runCmd(append([]string{"token", "new"}, c.args...)...)
		if code != exitUsage || out != "" || !strings.Contains(errOut, c.inErr) {
			t.Errorf("token new %v: exit %d, stdout %q, stderr %q; want exit 2 and %q", c.args, code, out, errOut, c.inErr)
		}
	}
	if code, out, _ := runCmd("help", "token", "new"); code != exitOK || !strings.Contains(out, "-zones") {
		t.Errorf("help token new: %d %s", code, out)
	}
	if code, out, _ := runCmd("help", "audit", "verify"); code != exitOK || !strings.Contains(out, "-prev") {
		t.Errorf("help audit verify: %d %s", code, out)
	}
	if code, out, _ := runCmd("help"); code != exitOK || !strings.Contains(out, "token new") || !strings.Contains(out, "audit verify") {
		t.Errorf("help: %d %s", code, out)
	}
}

// adminCall sends a request with a bearer token and returns the status
// and body.
func adminCall(t *testing.T, base, token, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// waitStatus polls until a request answers want.
func waitStatus(t *testing.T, base, token, method, path string, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body := adminCall(t, base, token, method, path, nil)
		if code == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s %s: %d %s, want %d", method, path, code, body, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestControlScopedTokensAndAudit runs `platform control` with a legacy
// admin token file and a v2 file: a scoped editor token, added to the file
// while the control plane runs, changes only its zone; removing it revokes
// it; the default audit log next to the store records the changes and
// verifies with `platform audit verify`, which fails on a tampered copy.
func TestControlScopedTokensAndAudit(t *testing.T) {
	dir := t.TempDir()
	const admin = "legacy-admin-token-0123456789abcdef"
	adminFile := writeFile(t, filepath.Join(dir, "admin-token"), admin+"\n", 0o600)
	viewerTok, viewerLine := newToken(t, "-name", "viewer", "-role", "viewer")
	v2File := writeFile(t, filepath.Join(dir, "tokens.jsonl"), "# scoped tokens\n"+viewerLine+"\n", 0o600)
	storeDir := filepath.Join(dir, "state")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cp := start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(storeDir, "store.json"), "-dev-mode",
		"-admin-token-file", adminFile, "-admin-token-file", v2File, "-admin-token-reload", "20ms")
	m := cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+) .* audit_log=(\S+)`))
	base, auditPath := m[1], m[2]
	if want := filepath.Join(storeDir, "audit.jsonl"); auditPath != want {
		t.Fatalf("audit log %s, want %s", auditPath, want)
	}
	c := apiClient{t: t, base: base, token: admin}
	zoneA, _ := c.id("POST", "/api/v1/zones", map[string]any{"name": "a.test", "settings": map[string]any{"auto_certificates": false}})
	zoneB, _ := c.id("POST", "/api/v1/zones", map[string]any{"name": "b.test", "settings": map[string]any{"auto_certificates": false}})
	if code, _ := adminCall(t, base, viewerTok, "GET", "/api/v1/zones/"+zoneB, nil); code != http.StatusOK {
		t.Fatalf("viewer GET: %d", code)
	}
	if code, _ := adminCall(t, base, viewerTok, "POST", "/api/v1/zones", map[string]any{"name": "v.test"}); code != http.StatusForbidden {
		t.Fatalf("viewer POST: %d", code)
	}

	// Add an editor of zone A while the control plane runs.
	editorTok, editorLine := newToken(t, "-name", "ci-editor", "-role", "editor", "-zones", zoneA)
	writeFile(t, v2File, "# scoped tokens\n"+viewerLine+"\n"+editorLine+"\n", 0o600)
	waitStatus(t, base, editorTok, "GET", "/api/v1/zones", http.StatusOK)
	if code, b := adminCall(t, base, editorTok, "PATCH", "/api/v1/zones/"+zoneA+"/settings", map[string]any{"ssl_mode": "flexible"}); code != http.StatusOK {
		t.Fatalf("editor PATCH zone A: %d %s", code, b)
	}
	for _, c := range []struct{ method, path string }{
		{"PATCH", "/api/v1/zones/" + zoneB + "/settings"},
		{"POST", "/api/v1/zones"},
		{"GET", "/api/v1/pools"},
	} {
		if code, b := adminCall(t, base, editorTok, c.method, c.path, map[string]any{"ssl_mode": "flexible"}); code != http.StatusForbidden || !strings.Contains(string(b), `"forbidden"`) {
			t.Errorf("editor %s %s: %d %s, want 403 forbidden", c.method, c.path, code, b)
		}
	}
	_, b := adminCall(t, base, editorTok, "GET", "/api/v1/zones", nil)
	if !strings.Contains(string(b), zoneA) || strings.Contains(string(b), zoneB) {
		t.Errorf("editor lists %s", b)
	}
	var za, zb struct {
		Settings struct {
			SSLMode string `json:"ssl_mode"`
		} `json:"settings"`
	}
	c.do("GET", "/api/v1/zones/"+zoneA, nil, &za)
	c.do("GET", "/api/v1/zones/"+zoneB, nil, &zb)
	if za.Settings.SSLMode != "flexible" || zb.Settings.SSLMode == "flexible" {
		t.Fatalf("ssl_mode of zone A %q (changed by the editor), of zone B %q (must not change)", za.Settings.SSLMode, zb.Settings.SSLMode)
	}

	// Revoke it: the next poll drops it.
	writeFile(t, v2File, "# scoped tokens\n"+viewerLine+"\n", 0o600)
	waitStatus(t, base, editorTok, "GET", "/api/v1/zones", http.StatusUnauthorized)
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}

	fi, err := os.Stat(auditPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("audit log: %v %v", fi, err)
	}
	logBytes, _ := os.ReadFile(auditPath)
	for _, s := range []string{admin, viewerTok, editorTok, strings.TrimPrefix(editorTok, "plt_")} {
		if bytes.Contains(logBytes, []byte(s)) {
			t.Fatalf("the audit log holds a token")
		}
	}
	for _, s := range []string{`"principal":"ci-editor","role":"editor","method":"PATCH"`, `"principal":"token:0","role":"admin","method":"POST"`,
		`"kind":"token_reload"`, `"reason":"forbidden"`} {
		if !bytes.Contains(logBytes, []byte(s)) {
			t.Errorf("the audit log lacks %s:\n%s", s, logBytes)
		}
	}
	code, out, errOut := runCmd("audit", "verify", "-file", auditPath)
	if code != exitOK || !regexp.MustCompile(`^ok entries=\d+ first_seq=1 last_seq=\d+ last_hash=[0-9a-f]{64}\n$`).MatchString(out) {
		t.Fatalf("audit verify: exit %d\n%s%s", code, out, errOut)
	}

	// Tampering with one byte breaks the chain at its line: exit 1.
	lines := bytes.SplitAfter(logBytes, []byte("\n"))
	tampered := bytes.Clone(logBytes)
	at := len(lines[0]) + len(lines[1]) + 10 // on line 3
	tampered[at] ^= 0x01
	badPath := writeFile(t, filepath.Join(dir, "tampered.jsonl"), string(tampered), 0o600)
	code, _, errOut = runCmd("audit", "verify", "-file", badPath)
	if code != exitFail || !strings.Contains(errOut, "chain broken at line 3") {
		t.Fatalf("tampered: exit %d %s", code, errOut)
	}
	// A wrong -prev breaks at line 1; a malformed one is a usage error; a
	// missing file is a failure.
	code, _, errOut = runCmd("audit", "verify", "-file", auditPath, "-prev", strings.Repeat("ab", 32))
	if code != exitFail || !strings.Contains(errOut, "line 1") {
		t.Fatalf("wrong -prev: exit %d %s", code, errOut)
	}
	if code, _, errOut := runCmd("audit", "verify", "-file", auditPath, "-prev", "xyz"); code != exitUsage || !strings.Contains(errOut, "-prev") {
		t.Fatalf("bad -prev: exit %d %s", code, errOut)
	}
	if code, _, _ := runCmd("audit", "verify", "-file", filepath.Join(dir, "missing")); code != exitFail {
		t.Fatalf("missing file: exit %d", code)
	}
}

// TestControlAdminAuthFlags: bad values are usage errors; a malformed
// token file or an audit log that cannot be opened is a start error.
func TestControlAdminAuthFlags(t *testing.T) {
	for _, c := range []struct {
		args  []string
		inErr string
	}{
		{[]string{"-admin-token-reload", "-1s"}, "-admin-token-reload -1s: must not be negative"},
		{[]string{"-audit-log-max-bytes", "1000"}, "-audit-log-max-bytes 1000: at least 1048576"},
	} {
		args := append([]string{"control", "-store-file", "x", "-admin-token-file", "y"}, c.args...)
		code, _, errOut := runCmd(args...)
		if code != exitUsage || !strings.Contains(errOut, c.inErr) {
			t.Errorf("%v: exit %d %s", c.args, code, errOut)
		}
	}
	dir := t.TempDir()
	good := writeFile(t, filepath.Join(dir, "admin"), "legacy-admin-token-0123456789abcdef", 0o600)
	bad := writeFile(t, filepath.Join(dir, "bad"), `{"name":"x","sha256":"00","role":"admin"}`+"\n", 0o600)
	store := filepath.Join(dir, "store.json")
	for _, c := range []struct {
		args  []string
		inErr string
	}{
		{[]string{"-admin-token-file", bad}, "line 1"},
		{[]string{"-admin-token-file", good, "-audit-log", filepath.Join(dir, "no", "audit.jsonl")}, "audit log"},
		{[]string{"-admin-token-file", good, "-audit-log", dir}, "audit log"},
	} {
		args := append([]string{"control", "-listen", "127.0.0.1:0", "-store-file", store}, c.args...)
		code, _, errOut := runCmd(args...)
		if code != exitFail || !strings.Contains(errOut, c.inErr) {
			t.Errorf("%v: exit %d, want 1 with %q:\n%s", c.args, code, c.inErr, errOut)
		}
	}
	if s := fmt.Sprint(api.DefaultAuditMaxBytes); s != "268435456" {
		t.Errorf("default audit size %s", s)
	}
}

// TestControlRestartsAfterEveryTokenRevoked: revoking every token of the
// token files (a lockout, every call 401) no longer turns a restart into an
// outage: `platform control` starts on files that parse but hold no token,
// with a WARN admin_tokens_empty, and a token added later works.
func TestControlRestartsAfterEveryTokenRevoked(t *testing.T) {
	dir := t.TempDir()
	tok, line := newToken(t, "-name", "ops", "-role", "admin")
	tokens := writeFile(t, filepath.Join(dir, "tokens.jsonl"), "# admin tokens\n"+line+"\n", 0o600)
	storeDir := filepath.Join(dir, "state")
	if err := os.Mkdir(storeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	args := []string{"control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(storeDir, "store.json"), "-dev-mode",
		"-admin-token-file", tokens, "-admin-token-reload", "20ms"}
	serving := regexp.MustCompile(`msg="control plane serving" url=(\S+)`)
	cp := start(t, args...)
	base := cp.waitFor(cp.err, serving)[1]
	waitStatus(t, base, tok, "GET", "/api/v1/zones", http.StatusOK)
	writeFile(t, tokens, "# admin tokens\n# revoked: "+strings.SplitN(line, ",", 2)[0]+"\n", 0o600)
	waitStatus(t, base, tok, "GET", "/api/v1/zones", http.StatusUnauthorized)
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}

	cp = start(t, args...)
	base = cp.waitFor(cp.err, serving)[1]
	if !strings.Contains(cp.err.String(), "level=WARN") || !strings.Contains(cp.err.String(), "admin_tokens_empty") {
		t.Errorf("no admin_tokens_empty WARN at start:\n%s", cp.err.String())
	}
	if code, _ := adminCall(t, base, tok, "GET", "/api/v1/zones", nil); code != http.StatusUnauthorized {
		t.Fatalf("a revoked token after the restart: %d", code)
	}
	writeFile(t, tokens, "# admin tokens\n"+line+"\n", 0o600)
	waitStatus(t, base, tok, "GET", "/api/v1/zones", http.StatusOK)
	_, b := adminCall(t, base, tok, "GET", "/api/v1/config/status", nil)
	if strings.Contains(string(b), "admin_tokens_empty") {
		t.Errorf("admin_tokens_empty is still reported once a token is back: %s", b)
	}
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d", code)
	}
}
