package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// tokDef is one token of a test token file.
type tokDef struct {
	name, secret string
	role         Role
	zones        []string
	expires      time.Time
}

// tokenFileText returns the v2 lines of toks.
func tokenFileText(t *testing.T, toks ...tokDef) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("# test tokens\n\n")
	for _, d := range toks {
		line, err := TokenLine(d.name, d.secret, d.role, d.zones, d.expires)
		if err != nil {
			t.Fatalf("token line %s: %v", d.name, err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// writeTokenFile writes toks as a v2 token file and returns its path.
func writeTokenFile(t *testing.T, path string, toks ...tokDef) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(tokenFileText(t, toks...)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// logBuffer collects log lines (safe for concurrent writers).
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) logger() *slog.Logger {
	return slog.New(slog.NewTextHandler(l, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestParseTokenFile(t *testing.T) {
	h := sha256Hex("secret-one")
	h2 := sha256Hex("secret-two")
	line := func(fields string) string { return "{" + fields + "}\n" }
	tests := []struct {
		name    string
		file    string
		want    []TokenSpec // checked when err is ""
		err     string      // substring of the error
		secrets []string    // must not appear in the error
	}{
		{name: "legacy", file: "  legacy-admin-token-0123456789abcdef \n", want: []TokenSpec{{SHA256: sha256.Sum256([]byte("legacy-admin-token-0123456789abcdef")), Role: RoleAdmin}}},
		{name: "a lone '#' line is a comment, not a token", file: "#not-a-token\n", want: []TokenSpec{}},
		{name: "v2 every role", file: "# comment\n\n" +
			line(`"name":"view","sha256":"`+h+`","role":"viewer"`) +
			line(`"name":"ed.it_1-x","sha256":"`+h2+`","role":"editor","zones":["zn_a","zn_b"],"expires":"2027-06-30T00:00:00Z"`),
			want: []TokenSpec{
				{Name: "view", SHA256: sha256.Sum256([]byte("secret-one")), Role: RoleViewer},
				{Name: "ed.it_1-x", SHA256: sha256.Sum256([]byte("secret-two")), Role: RoleEditor, Zones: []string{"zn_a", "zn_b"},
					Expires: time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)},
			}},
		{name: "comments only: no token", file: "# all revoked\n# ci-deploy\n", want: []TokenSpec{}},
		// No token line: no token (removing a file's last line revokes it).
		{name: "blank: no token", file: " \n\n", want: []TokenSpec{}},
		{name: "empty: no token", file: "", want: []TokenSpec{}},
		{name: "byte order mark only: no token", file: utf8BOM + "\n", want: []TokenSpec{}},
		{name: "legacy two lines", file: "abc\ndef\n", err: "one line", secrets: []string{"abc", "def"}},
		{name: "legacy too long", file: strings.Repeat("x", MaxLegacyTokenLen+1), err: "exceeds"},
		{name: "too large", file: strings.Repeat("#", MaxTokenFileBytes+1), err: "exceeds"},
		{name: "unknown field", file: line(`"name":"a","sha256":"` + h + `","role":"admin","scope":"all"`), err: "line 1: unknown field"},
		{name: "raw token in a v2 file", file: line(`"name":"a","sha256":"`+h+`","role":"admin"`) + "plt_SuperSecretValue\n", err: "line 2: not a JSON object", secrets: []string{"SuperSecret"}},
		{name: "token pasted as sha256", file: line(`"name":"a","sha256":"plt_SuperSecretValue","role":"admin"`), err: "sha256", secrets: []string{"SuperSecret"}},
		{name: "token pasted as name", file: line(`"name":"plt_SuperSecretValue","sha256":"` + h + `","role":"admin"`), err: "name:", secrets: []string{"SuperSecret"}},
		{name: "malformed JSON", file: line(`"name":"a",`), err: "malformed JSON"},
		{name: "trailing data", file: `{"name":"a","sha256":"` + h + `","role":"admin"} {}` + "\n", err: "after the JSON object"},
		{name: "uppercase name", file: line(`"name":"CI","sha256":"` + h + `","role":"admin"`), err: "name:"},
		{name: "empty name", file: line(`"sha256":"` + h + `","role":"admin"`), err: "name:"},
		{name: "long name", file: line(`"name":"` + strings.Repeat("a", 65) + `","sha256":"` + h + `","role":"admin"`), err: "name:"},
		{name: "uppercase sha256", file: line(`"name":"a","sha256":"` + strings.ToUpper(h) + `","role":"admin"`), err: "lowercase hex"},
		{name: "short sha256", file: line(`"name":"a","sha256":"` + h[:62] + `","role":"admin"`), err: "lowercase hex"},
		{name: "non-hex sha256", file: line(`"name":"a","sha256":"` + strings.Repeat("g", 64) + `","role":"admin"`), err: "lowercase hex"},
		{name: "unknown role", file: line(`"name":"a","sha256":"` + h + `","role":"root"`), err: "role:"},
		{name: "missing role", file: line(`"name":"a","sha256":"` + h + `"`), err: "role:"},
		{name: "zones on operator", file: line(`"name":"a","sha256":"` + h + `","role":"operator","zones":["zn_a"]`), err: "only viewer and editor"},
		{name: "zones on admin", file: line(`"name":"a","sha256":"` + h + `","role":"admin","zones":["zn_a"]`), err: "only viewer and editor"},
		{name: "editor without zones", file: line(`"name":"a","sha256":"` + h + `","role":"editor"`), err: "empty selector never means all"},
		{name: "editor with empty zones", file: line(`"name":"a","sha256":"` + h + `","role":"editor","zones":[]`), err: "empty selector never means all"},
		{name: "duplicate zone", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":["zn_a","zn_a"]`), err: "listed twice"},
		{name: "bad zone id", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":["ZN A"]`), err: "zones[0]"},
		{name: "too many zones", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":[` + zoneList(MaxTokenZones+1) + `]`), err: "at most 100"},
		{name: "bad expires", file: line(`"name":"a","sha256":"` + h + `","role":"admin","expires":"tomorrow"`), err: "RFC 3339"},
		{name: "duplicate name", file: line(`"name":"a","sha256":"`+h+`","role":"admin"`) + line(`"name":"a","sha256":"`+h2+`","role":"admin"`), err: "line 2: the name \"a\" is used twice"},
		{name: "duplicate sha256", file: line(`"name":"a","sha256":"`+h+`","role":"admin"`) + line(`"name":"b","sha256":"`+h+`","role":"admin"`), err: "line 2: this sha256 is used twice"},
		{name: "too many tokens", file: manyTokens(MaxTokens + 1), err: "more than 1000 tokens"},

		// Fail closed: a byte order mark does not hide a v2 file, and the
		// text of a damaged v2 file never becomes a legacy admin token.
		{name: "BOM before a v2 line", file: "\xef\xbb\xbf" + line(`"name":"view","sha256":"`+h+`","role":"viewer"`),
			want: []TokenSpec{{Name: "view", SHA256: sha256.Sum256([]byte("secret-one")), Role: RoleViewer}}},
		{name: "BOM before a comment and a v2 line", file: "\xef\xbb\xbf# tokens\r\n" + line(`"name":"view","sha256":"`+h+`","role":"viewer"`),
			want: []TokenSpec{{Name: "view", SHA256: sha256.Sum256([]byte("secret-one")), Role: RoleViewer}}},
		{name: "BOM before a legacy token", file: "\xef\xbb\xbflegacy-admin-token-0123456789abcdef\n",
			want: []TokenSpec{{SHA256: sha256.Sum256([]byte("legacy-admin-token-0123456789abcdef")), Role: RoleAdmin}}},
		{name: "base64 legacy token", file: "q8Zk+/0aN1x2Yb3c4D5e6F7g8H9i0J1k2L3m4N5o6P8=\n",
			want: []TokenSpec{{SHA256: sha256.Sum256([]byte("q8Zk+/0aN1x2Yb3c4D5e6F7g8H9i0J1k2L3m4N5o6P8=")), Role: RoleAdmin}}},
		{name: "a JSON array is not a legacy token", file: "[" + strings.TrimSuffix(line(`"name":"view","sha256":"`+h+`","role":"viewer"`), "\n") + "]\n",
			err: "damaged v2 file", secrets: []string{h}},
		{name: "a quoted line is not a legacy token", file: `"plt_SuperSecretValue"` + "\n", err: "damaged v2 file", secrets: []string{"SuperSecret"}},
		{name: "an invisible character before the first {", file: "\xe2\x80\x8b" + line(`"name":"view","sha256":"`+h+`","role":"viewer"`), err: "printable ASCII"},
		{name: "legacy token with a space", file: "two words-0123456789abcdef0123456789\n", err: "printable ASCII", secrets: []string{"words"}},
		{name: "legacy token not ASCII", file: "t\xc3\xb6ken-0123456789abcdef0123456789\n", err: "printable ASCII"},

		// An empty selector never means all: a present but empty zone list
		// is an error for every role (a global viewer leaves zones out).
		{name: "viewer with empty zones", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":[]`), err: "the list is empty"},
		{name: "viewer with null zones", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":null`), err: "the list is empty"},
		{name: "operator with empty zones", file: line(`"name":"a","sha256":"` + h + `","role":"operator","zones":[]`), err: "the list is empty"},
		{name: "zones not a list", file: line(`"name":"a","sha256":"` + h + `","role":"viewer","zones":"zn_a"`), err: "zones a list of strings"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTokenFile([]byte(tc.file))
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want one containing %q", err, tc.err)
				}
				for _, s := range tc.secrets {
					if strings.Contains(err.Error(), s) {
						t.Errorf("the error quotes the file's content %q: %v", s, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if tc.want == nil {
				return
			}
			if len(got) != len(tc.want) {
				t.Fatalf("got %d tokens %+v, want %+v", len(got), got, tc.want)
			}
			for i := range got {
				g, w := got[i], tc.want[i]
				if g.Name != w.Name || g.SHA256 != w.SHA256 || g.Role != w.Role || strings.Join(g.Zones, ",") != strings.Join(w.Zones, ",") || !g.Expires.Equal(w.Expires) {
					t.Errorf("token %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}
	// MaxTokens tokens are fine.
	if got, err := ParseTokenFile([]byte(manyTokens(MaxTokens))); err != nil || len(got) != MaxTokens {
		t.Fatalf("%d tokens: %d, %v", MaxTokens, len(got), err)
	}
}

func zoneList(n int) string {
	z := make([]string, n)
	for i := range z {
		z[i] = fmt.Sprintf(`"zn_%d"`, i)
	}
	return strings.Join(z, ",")
}

func manyTokens(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `{"name":"t%d","sha256":"%s","role":"viewer"}`+"\n", i, sha256Hex(fmt.Sprint(i)))
	}
	return b.String()
}

func TestTokenLine(t *testing.T) {
	exp := time.Date(2027, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	b, err := TokenLine("ci", "plt_secret", RoleEditor, []string{"zn_a"}, exp)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"name":"ci","sha256":"` + sha256Hex("plt_secret") + `","role":"editor","zones":["zn_a"],"expires":"2027-01-02T02:04:05Z"}`
	if string(b) != want {
		t.Fatalf("line %s, want %s", b, want)
	}
	if strings.Contains(string(b), "plt_secret") {
		t.Fatal("the line holds the token")
	}
	if _, err := TokenLine("ci", "x", RoleEditor, nil, time.Time{}); err == nil {
		t.Fatal("an editor without zones was accepted")
	}
	// No zones (nil or empty): the field is left out, a global viewer.
	for _, zones := range [][]string{nil, {}} {
		b, err := TokenLine("v", "x", RoleViewer, zones, time.Time{})
		if err != nil || strings.Contains(string(b), "zones") {
			t.Fatalf("viewer with zones %#v: %s, %v", zones, b, err)
		}
	}
}

// TestTokenFileFailsClosed: a v2 file saved with a byte order mark is read
// as v2, and a damaged v2 file is a start error, never a legacy admin token
// whose secret is the file's (non-secret) text.
func TestTokenFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	text := tokenFileText(t, tokDef{name: "ci-viewer", secret: "viewer-secret", role: RoleViewer})
	line := strings.TrimSpace(strings.TrimPrefix(text, "# test tokens\n"))
	bom := filepath.Join(dir, "bom")
	if err := os.WriteFile(bom, []byte("\xef\xbb\xbf"+line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := NewTokenStore([]string{bom}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if spec, ok := s.Lookup("viewer-secret"); !ok || spec.Name != "ci-viewer" || spec.Role != RoleViewer {
		t.Fatalf("the intended token: %+v, %v", spec, ok)
	}
	for _, guess := range []string{line, "\xef\xbb\xbf" + line} {
		if spec, ok := s.Lookup(guess); ok {
			t.Fatalf("the file's text is a token: %+v", spec)
		}
	}
	for name, content := range map[string]string{
		"array":  "[" + line + "]\n",
		"quoted": `"` + strings.ReplaceAll(line, `"`, `\"`) + `"` + "\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewTokenStore([]string{p}, 0, nil, quietLogger()); err == nil || !strings.Contains(err.Error(), "damaged v2 file") {
			t.Errorf("%s: NewTokenStore = %v, want a start error", name, err)
		}
	}
}

func TestRoleAllows(t *testing.T) {
	perms := []Permission{PermRead, PermZoneWrite, PermGlobalWrite, PermFleet, PermRollout, permUnmapped}
	want := map[Role]string{
		RoleViewer:   "read",
		RoleEditor:   "read zone_write",
		RoleOperator: "read zone_write global_write",
		RoleApprover: "read rollout",
		RoleAdmin:    "read zone_write global_write fleet rollout unmapped",
		"":           "",
		"root":       "",
	}
	for role, w := range want {
		var got []string
		for _, p := range perms {
			if role.Allows(p) {
				got = append(got, string(p))
			}
		}
		if strings.Join(got, " ") != w {
			t.Errorf("%q allows %v, want %s", role, got, w)
		}
	}
}

func TestTokenStoreNames(t *testing.T) {
	dir := t.TempDir()
	legacy0 := filepath.Join(dir, "a")
	if err := os.WriteFile(legacy0, []byte("legacy-token-number-zero-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2 := writeTokenFile(t, filepath.Join(dir, "b"), tokDef{name: "ci", secret: "ci-secret", role: RoleViewer})
	legacy2 := filepath.Join(dir, "c")
	if err := os.WriteFile(legacy2, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs logBuffer
	s, err := NewTokenStore([]string{legacy0, v2, legacy2}, 0, nil, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		token, name string
		role        Role
	}{
		{"legacy-token-number-zero-0123456789", "token:0", RoleAdmin},
		{"ci-secret", "ci", RoleViewer},
		{"short", "token:2", RoleAdmin},
	} {
		spec, ok := s.Lookup(c.token)
		if !ok || spec.Name != c.name || spec.Role != c.role {
			t.Errorf("Lookup(%s) = %+v, %v; want %s %s", c.token, spec, ok, c.name, c.role)
		}
	}
	if _, ok := s.Lookup("nope"); ok {
		t.Error("an unknown token matched")
	}
	if s.Len() != 3 {
		t.Errorf("Len = %d", s.Len())
	}
	if l := logs.String(); !strings.Contains(l, "admin token is short") || !strings.Contains(l, "length=5") || strings.Contains(l, "short\"") {
		t.Errorf("the short legacy token was not warned about (or was logged):\n%s", l)
	}
	if strings.Count(logs.String(), "admin token is short") != 1 {
		t.Errorf("only the short token is warned about:\n%s", logs.String())
	}

	// Start errors: no file, a missing file, a malformed one, a name or
	// digest in two files, a directory. Files without a token (empty,
	// blank or comments only) start (TestTokenStoreStartWithoutTokens).
	dup := writeTokenFile(t, filepath.Join(dir, "dup"), tokDef{name: "ci", secret: "other", role: RoleViewer})
	sameSum := writeTokenFile(t, filepath.Join(dir, "same"), tokDef{name: "other", secret: "ci-secret", role: RoleViewer})
	bad := filepath.Join(dir, "bad")
	_ = os.WriteFile(bad, []byte(`{"name":"x"}`), 0o600)
	for _, c := range []struct {
		files []string
		err   string
	}{
		{nil, "no admin token file"},
		{[]string{filepath.Join(dir, "missing")}, "no such file"},
		{[]string{bad}, "line 1"},
		{[]string{v2, dup}, `the name "ci" is also used in`},
		{[]string{v2, sameSum}, "same sha256"},
		{[]string{dir}, "not a regular file"},
	} {
		if _, err := NewTokenStore(c.files, 0, nil, quietLogger()); err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("NewTokenStore(%v) = %v, want an error containing %q", c.files, err, c.err)
		}
	}
}

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestTokenStoreReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tokens")
	a := tokDef{name: "a", secret: "secret-a", role: RoleViewer}
	b := tokDef{name: "b", secret: "secret-b", role: RoleEditor, zones: []string{"zn_x"}}
	writeTokenFile(t, path, a)
	var logs logBuffer
	clk := newFakeClock()
	s, err := NewTokenStore([]string{path}, time.Hour, clk.Now, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	audit, err := OpenAuditLog(filepath.Join(dir, "audit.jsonl"), AuditOptions{Now: clk.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	s.audit.Store(audit)
	valid := func(tok string) bool { _, ok := s.Lookup(tok); return ok }

	// Nothing changed: nothing happens.
	s.poll()
	if !valid("secret-a") || valid("secret-b") {
		t.Fatal("initial set")
	}
	// Adding a token makes it valid at the next poll.
	writeTokenFile(t, path, a, b)
	s.poll()
	if !valid("secret-a") || !valid("secret-b") {
		t.Fatal("the added token is not valid after a poll")
	}
	// Removing one makes it invalid.
	writeTokenFile(t, path, b)
	s.poll()
	if valid("secret-a") || !valid("secret-b") {
		t.Fatal("the removed token is still valid after a poll")
	}
	// A broken file keeps the previous set, logged and audited.
	if err := os.WriteFile(path, []byte(`{"name":"b","sha256":"broken"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.poll()
	if !valid("secret-b") {
		t.Fatal("a broken file dropped the previous tokens")
	}
	if !strings.Contains(logs.String(), "level=ERROR msg=\"admin token file cannot be loaded") {
		t.Errorf("the failed reload was not logged:\n%s", logs.String())
	}
	// A deleted file revokes its tokens (deleting is how people revoke in
	// a hurry); at start a missing file is an error (TestTokenStoreNames).
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.poll()
	if valid("secret-b") || s.Len() != 0 {
		t.Fatal("a deleted file's token is still valid")
	}
	if !strings.Contains(logs.String(), "admin token file is gone: its tokens are revoked") {
		t.Errorf("the revocation was not logged:\n%s", logs.String())
	}
	// Fixed again: reloaded.
	writeTokenFile(t, path, a)
	s.poll()
	if !valid("secret-a") || valid("secret-b") {
		t.Fatal("the fixed file was not reloaded")
	}
	// Comments only: no token (how to revoke every token of a file).
	if err := os.WriteFile(path, []byte("# revoked\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.poll()
	if valid("secret-a") || s.Len() != 0 {
		t.Fatal("a comments-only file kept a token")
	}

	entries := readAudit(t, filepath.Join(dir, "audit.jsonl"))
	var kinds []string
	for _, e := range entries {
		kinds = append(kinds, e.Kind)
		if e.Kind == AuditTokenReloadFailed && e.Reason == "" {
			t.Errorf("token_reload_failed without its error: %+v", e)
		}
	}
	want := "token_reload token_reload token_reload_failed token_reload token_reload token_reload"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("audit kinds %v, want %s", kinds, want)
	}
	if c := entries[0].Counts; c["viewer"] != 1 || c["editor"] != 1 || len(c) != 2 {
		t.Errorf("first reload counts %v, want viewer 1 editor 1", c)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	for _, secret := range []string{"secret-a", "secret-b", sha256Hex("secret-a")} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("the audit log holds %q", secret)
		}
	}
}

// TestTokenStoreRun: the poll loop picks a change up within one interval.
func TestTokenStoreRun(t *testing.T) {
	dir := t.TempDir()
	path := writeTokenFile(t, filepath.Join(dir, "tokens"), tokDef{name: "a", secret: "secret-a", role: RoleAdmin})
	s, err := NewTokenStore([]string{path}, 10*time.Millisecond, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	defer func() { cancel(); <-done }()
	writeTokenFile(t, path, tokDef{name: "a", secret: "secret-a", role: RoleAdmin}, tokDef{name: "b", secret: "secret-b", role: RoleAdmin})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := s.Lookup("secret-b"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the new token never became valid")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// reload 0: Run returns at once.
	s0, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	ran := make(chan struct{})
	go func() { s0.Run(context.Background()); close(ran) }()
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("Run with reload 0 did not return")
	}
}

// TestTokenExpiry: a token expiring in a second works, then answers 401
// token_expired, recorded in the audit log.
func TestTokenExpiry(t *testing.T) {
	e := newAPI(t)
	clk := newFakeClock()
	dir := t.TempDir()
	path := writeTokenFile(t, filepath.Join(dir, "tokens"),
		tokDef{name: "short-lived", secret: "secret-exp", role: RoleViewer, expires: clk.Now().Add(time.Second)})
	var logs logBuffer
	store, err := NewTokenStore([]string{path}, 0, clk.Now, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "audit.jsonl")
	audit, err := OpenAuditLog(auditPath, AuditOptions{Now: clk.Now, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	a := e.withOptions(t, Options{TokenStore: store, Audit: audit})

	a.doAuth(t, "Bearer secret-exp", "GET", "/api/v1/zones", nil).want(t, http.StatusOK)
	if !strings.Contains(logs.String(), "admin token expires soon") || !strings.Contains(logs.String(), "name=short-lived") {
		t.Errorf("no expiry warning:\n%s", logs.String())
	}
	clk.Advance(time.Second)
	r := a.doAuth(t, "Bearer secret-exp", "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized)
	if code := r.errCode(t); code != "token_expired" {
		t.Fatalf("code %q, want token_expired", code)
	}
	if r.header.Get("WWW-Authenticate") == "" || r.header.Get("X-Request-ID") == "" {
		t.Errorf("401 headers %v", r.header)
	}
	// An unknown token is still plain unauthorized.
	if code := a.doAuth(t, "Bearer nope", "GET", "/api/v1/zones", nil).want(t, http.StatusUnauthorized).errCode(t); code != "unauthorized" {
		t.Fatalf("unknown token: code %q", code)
	}
	entries := readAudit(t, auditPath)
	if len(entries) != 2 {
		t.Fatalf("audit entries %+v, want the two failures", entries)
	}
	if x := entries[0]; x.Kind != AuditAuthFailure || x.Reason != "token_expired" || x.Principal != "short-lived" || x.Status != 401 || x.RequestID != r.header.Get("X-Request-ID") {
		t.Errorf("expired entry %+v", x)
	}
	if x := entries[1]; x.Kind != AuditAuthFailure || x.Reason != "invalid_token" || x.Principal != "" {
		t.Errorf("unknown token entry %+v", x)
	}
}

func TestExpiryWarningOncePerDay(t *testing.T) {
	dir := t.TempDir()
	clk := newFakeClock()
	path := writeTokenFile(t, filepath.Join(dir, "tokens"),
		tokDef{name: "soon", secret: "s1", role: RoleAdmin, expires: clk.Now().Add(3 * 24 * time.Hour)},
		tokDef{name: "later", secret: "s2", role: RoleAdmin, expires: clk.Now().Add(30 * 24 * time.Hour)})
	var logs logBuffer
	s, err := NewTokenStore([]string{path}, time.Hour, clk.Now, logs.logger())
	if err != nil {
		t.Fatal(err)
	}
	count := func() int { return strings.Count(logs.String(), "admin token expires soon") }
	if count() != 1 || !strings.Contains(logs.String(), "name=soon") || strings.Contains(logs.String(), "name=later") {
		t.Fatalf("at load:\n%s", logs.String())
	}
	spec, _ := s.Lookup("s1")
	s.noteUse(spec, clk.Now())
	s.poll()
	clk.Advance(23 * time.Hour)
	s.noteUse(spec, clk.Now())
	s.poll()
	if count() != 1 {
		t.Fatalf("warned again within a day:\n%s", logs.String())
	}
	clk.Advance(time.Hour)
	s.poll()
	if count() != 2 {
		t.Fatalf("not warned again after a day:\n%s", logs.String())
	}
}
