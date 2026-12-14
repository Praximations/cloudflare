package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// auditLines returns the lines of the audit log at path, newlines included.
func auditLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.SplitAfter(strings.TrimSuffix(string(raw), "\n"), "\n")
}

// TestAuditFailureReproBounded is the reproduction of the auth_failure
// amplification: a method of 3000 '&' and a path of 400 '&' made a 14 KB
// line (json.Marshal writes '&' as 6 bytes, and the method was kept up to
// 2048 bytes). Now every refusal an unauthenticated caller can cause, of
// the API and of the edge endpoints, is a line of at most maxFailureEntry
// bytes, with the method "OTHER" and the path bounded as written.
func TestAuditFailureReproBounded(t *testing.T) {
	e := newFleetAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{})})
	method := strings.Repeat("&", 3000)
	a.doAuth(t, "Bearer guess", method, "/api/v1/"+strings.Repeat("&", 400), nil).want(t, http.StatusUnauthorized)
	a.doAuth(t, "", method, configsync.EnrollPath+"?"+strings.Repeat("&", 3000), nil).want(t, http.StatusMethodNotAllowed)
	a.doAuth(t, "", "POST", configsync.EnrollPath, map[string]any{"join_token": "jt_" + strings.Repeat("&", 3000) + ".x", "name": "e"}).want(t, http.StatusUnauthorized)
	a.doAuth(t, "Bearer x", "POST", configsync.RotatePath, map[string]any{"edge_id": strings.Repeat("&", 3000)}).want(t, http.StatusUnauthorized)
	a.doAuth(t, "Bearer guess", "GET", "/api/v1/zones/"+strings.Repeat("%E2%80%A8", 300), nil).want(t, http.StatusUnauthorized)

	entries := readAudit(t, path) // the chain verifies
	lines := auditLines(t, path)
	if len(entries) != 5 || len(lines) != 5 {
		t.Fatalf("%d entries, want 5", len(entries))
	}
	for i, l := range lines {
		x := entries[i]
		if len(l) > maxFailureEntry || x.Kind != AuditAuthFailure {
			t.Errorf("line %d: %d bytes (kind %s), want an auth_failure of at most %d: %.200s", i+1, len(l), x.Kind, maxFailureEntry, l)
		}
		if p, _ := json.Marshal(x.Path); len(p)-2 > maxFailurePath || strings.Contains(x.Path, "?") {
			t.Errorf("line %d: path written in %d bytes, want at most %d and no query", i+1, len(p)-2, maxFailurePath)
		}
	}
	if x := entries[0]; x.Method != "OTHER" || x.Reason != "invalid_token" || !strings.HasPrefix(x.Path, "/api/v1/&&&") || !strings.HasSuffix(x.Path, auditTruncated) {
		t.Errorf("API refusal %+v", x)
	}
	if x := entries[1]; x.Method != "OTHER" || x.Reason != "enroll_refused" || x.Path != configsync.EnrollPath || x.Status != http.StatusMethodNotAllowed {
		t.Errorf("edge refusal %+v", x)
	}
	if x := entries[2]; x.Principal != "join:?" || x.Method != "POST" {
		t.Errorf("enrollment refusal %+v", x)
	}
	if x := entries[3]; x.Principal != "node:?" || x.Reason != "rotate_refused" {
		t.Errorf("rotation refusal %+v", x)
	}
	if x := entries[4]; !strings.HasSuffix(x.Path, auditTruncated) {
		t.Errorf("escaped path %+v", x)
	}
}

// TestAuditFailureEntryBound: whatever the strings of an auth_failure
// entry (the largest escapes, control characters, invalid UTF-8, huge) and
// with the largest seq, dropped and status, its line stays within
// maxFailureEntry and is a canonical entry whose hash matches.
func TestAuditFailureEntryBound(t *testing.T) {
	a := openTestAudit(t, filepath.Join(t.TempDir(), "audit.jsonl"), AuditOptions{})
	for _, fill := range []string{"&", "<", ">", "\u2028", "\u2029", "\x00", "\x1f", "\"", "\\", "\n", "\xff", "\xe2\x80", "\xed\xa0\x80",
		"\u00e9", "\u65e5", "\U0001F600", "a", "&\xff<\u2028\x01\"", "\xef\xbb\xbf"} {
		a.mu.Lock()
		a.seq, a.dropped, a.tokens = math.MaxUint64-1, math.MaxUint64, AuditFailureBurst
		before := a.size
		a.mu.Unlock()
		big := strings.Repeat(fill, 5000)
		ok, err := a.authFailure(AuditEntry{
			Kind: AuditAuthFailure, Principal: big, Role: big, Method: big, Path: big, Remote: big, RequestID: big,
			Status: 999, Node: big, Reason: big, Counts: map[string]int{big: math.MaxInt},
		})
		if !ok || err != nil {
			t.Fatalf("%q: written %v, %v", fill, ok, err)
		}
		a.mu.Lock()
		n := a.size - before
		a.mu.Unlock()
		if n > maxFailureEntry {
			t.Errorf("fill %q: a line of %d bytes, want at most %d", fill, n, maxFailureEntry)
		}
	}
	for i, l := range auditLines(t, a.path) {
		x, _, err := checkAuditLine([]byte(strings.TrimSuffix(l, "\n")))
		if err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		if x.Method != "OTHER" || x.Counts != nil || x.Seq != math.MaxUint64 || x.Dropped != math.MaxUint64 {
			t.Errorf("line %d: %+v", i+1, x)
		}
	}
	// The fixed fields and the bounds add up to less than maxFailureEntry
	// with room to spare: a status of 3 digits, seq and dropped of 20, an
	// RFC 3339 time with nanoseconds.
	c := failureCaps
	worst := AuditEntry{Seq: math.MaxUint64, Time: "2026-12-14T10:00:00.123456789Z", Kind: AuditAuthFailure,
		Principal: strings.Repeat("a", c.principal), Role: strings.Repeat("a", c.role), Method: "CONNECT",
		Path: strings.Repeat("a", c.path), Remote: strings.Repeat("a", c.remote), RequestID: strings.Repeat("a", c.requestID),
		Status: 999, Dropped: math.MaxUint64, Node: strings.Repeat("a", c.node), Reason: strings.Repeat("a", c.reason)}
	line, _, err := encodeAuditEntry(&worst, [sha256.Size]byte{})
	if err != nil {
		t.Fatal(err)
	}
	if len(line) > maxFailureEntry {
		t.Fatalf("the largest auth_failure line is %d bytes, more than %d", len(line), maxFailureEntry)
	}
	t.Logf("the largest auth_failure line: %d bytes", len(line))
}

// TestAuditFailureRawRequest: a request that net/http would not parse (an
// invalid UTF-8 method, a remote address that is no host:port), handed to
// the handler directly, still writes a bounded, valid entry.
func TestAuditFailureRawRequest(t *testing.T) {
	e := newAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	h := New(Options{Service: e.svc, Hub: e.hub, Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{}), Logger: quietLogger()})
	r := &http.Request{
		Method:     strings.Repeat("\xff&<", 1000),
		URL:        &url.URL{Path: "/api/v1/" + strings.Repeat("\xff&\u2028", 500)},
		Header:     http.Header{"Authorization": {"Bearer " + strings.Repeat("\xff", 100)}},
		RemoteAddr: strings.Repeat("\xfe&\x00", 1000),
		Proto:      "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
	}
	r = r.WithContext(t.Context())
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status %d", w.Code)
	}
	entries := readAudit(t, path)
	lines := auditLines(t, path)
	if len(entries) != 1 || len(lines[0]) > maxFailureEntry {
		t.Fatalf("%d entries, line of %d bytes", len(entries), len(lines[0]))
	}
	x := entries[0]
	if x.Method != "OTHER" || !utf8.ValidString(x.Remote) || !strings.HasSuffix(x.Remote, auditTruncated) || !utf8.ValidString(x.Path) {
		t.Fatalf("entry %+v", x)
	}
}

// TestAuditChangePathBounded: a change keeps its request URI with the
// query, bounded by maxAuditField bytes as written.
func TestAuditChangePathBounded(t *testing.T) {
	e := newAPI(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, path, AuditOptions{})})
	a.do(t, "POST", "/api/v1/zones?q="+strings.Repeat("&", 3000), map[string]any{"name": "a.test", "settings": map[string]any{"auto_certificates": false}}).write(t, http.StatusCreated)
	entries := readAudit(t, path)
	if len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	for i, x := range entries {
		p, _ := json.Marshal(x.Path)
		if len(p)-2 > maxAuditField || !strings.HasPrefix(x.Path, "/api/v1/zones?q=&&&") || !strings.HasSuffix(x.Path, auditTruncated) || x.Method != "POST" {
			t.Errorf("entry %d: path written in %d bytes: %.80q", i, len(p)-2, x.Path)
		}
	}
}

func TestAuditMethod(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "GET": "GET", "HEAD": "HEAD", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE",
		"CONNECT": "CONNECT", "OPTIONS": "OPTIONS", "TRACE": "TRACE",
		"get": "OTHER", "PROPFIND": "OTHER", "&&&": "OTHER", "GET ": "OTHER", "\xff": "OTHER",
	} {
		if got := auditMethod(in); got != want {
			t.Errorf("auditMethod(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestJSONRuneLen: jsonRuneLen is the size json.Marshal writes a rune in.
func TestJSONRuneLen(t *testing.T) {
	check := func(r rune) {
		if r >= 0xD800 && r <= 0xDFFF {
			return // surrogates are not valid runes
		}
		if got, want := jsonRuneLen(r), encodedLen(string(r)); got != want {
			t.Errorf("jsonRuneLen(%U) = %d, json.Marshal writes %d", r, got, want)
		}
	}
	for r := rune(0); r < 0x3000; r++ {
		check(r)
	}
	for _, r := range []rune{0xD7FF, 0xE000, 0xFEFF, 0xFFFD, 0xFFFE, 0xFFFF, 0x10000, 0x1F600, 0x10FFFF} {
		check(r)
	}
	for r := rune(0x3000); r <= utf8.MaxRune; r += 251 {
		check(r)
	}
}

// TestCapJSON: the result is valid UTF-8 written in at most the bound; an
// input that fits is kept (made valid), one that does not is its longest
// prefix that fits with the truncation mark.
func TestCapJSON(t *testing.T) {
	for _, c := range []struct {
		in    string
		bound int
		want  string
	}{
		{"abc", 20, "abc"},
		{"\xffab\xfe\xfdc", 20, "?ab?c"},
		{"&&&", 18, "&&&"},
		{"&&&&", 20, "&" + auditTruncated},
		{strings.Repeat("a", 30), 20, "aaaaaa" + auditTruncated},
		{"aaaaa\u2028b", 20, "aaaaa\u2028b"},
		{"aaaaa\u2028\u2028\u2028", 20, "aaaaa" + auditTruncated},
		{"", 20, ""},
	} {
		if got := capJSON(c.in, c.bound); got != c.want {
			t.Errorf("capJSON(%q, %d) = %q, want %q", c.in, c.bound, got, c.want)
		}
	}
	alphabet := []string{"a", "&", "<", "\u2028", "\x00", "\n", "\"", "\\", "\xff", "\xe2\x80", "\u00e9", "\u65e5", "\U0001F600", "/", "%"}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		var b strings.Builder
		for n := rng.IntN(400); n > 0; n-- {
			b.WriteString(alphabet[rng.IntN(len(alphabet))])
		}
		in, bound := b.String(), len(auditTruncated)+1+rng.IntN(300)
		out := capJSON(in, bound)
		if !utf8.ValidString(out) || encodedLen(out) > bound {
			t.Fatalf("capJSON(%q, %d) = %q: valid %v, written in %d bytes", in, bound, out, utf8.ValidString(out), encodedLen(out))
		}
		valid := strings.ToValidUTF8(in, "?")
		if encodedLen(valid) <= bound {
			if out != valid {
				t.Fatalf("capJSON(%q, %d) = %q, want %q (it fits)", in, bound, out, valid)
			}
			continue
		}
		kept, ok := strings.CutSuffix(out, auditTruncated)
		if !ok || !strings.HasPrefix(valid, kept) {
			t.Fatalf("capJSON(%q, %d) = %q: not a prefix of %q with the mark", in, bound, out, valid)
		}
		if r, size := utf8.DecodeRuneInString(valid[len(kept):]); size > 0 && encodedLen(kept+string(r)+auditTruncated) <= bound {
			t.Fatalf("capJSON(%q, %d) = %q: cut short, %q would fit", in, bound, out, r)
		}
	}
	// Hostile sizes are not walked whole.
	huge := strings.Repeat("&", 1<<20)
	if out := capJSON(huge, maxFailurePath); encodedLen(out) > maxFailurePath || !strings.HasSuffix(out, auditTruncated) {
		t.Fatalf("1 MiB of '&': %d bytes as written", encodedLen(out))
	}
}

// auditLogBefore is an audit log written by the platform before entry
// strings were bounded by their encoded size and methods normalized (built
// at commit c47774b): a change with a query holding '<', '&' and '>', a
// refusal whose method of 120 '&' and path of 300 '&' were kept as sent (a
// line of 2552 bytes), and an edge refusal with a method of 40 '&'.
const auditLogBefore = `{"seq":1,"time":"2026-12-01T09:00:01Z","kind":"intent","principal":"token:0","role":"admin","method":"POST","path":"/api/v1/zones?note=\u003c\u0026\u003e","remote":"127.0.0.1","request_id":"d590e14e45b93710","prev":"0000000000000000000000000000000000000000000000000000000000000000","hash":"1b56b7680c8a0f848c9ca558f218624d85d5aaa22f33e6856e46f5e18e8a5250"}
{"seq":2,"time":"2026-12-01T09:00:01Z","kind":"outcome","principal":"token:0","role":"admin","method":"POST","path":"/api/v1/zones?note=\u003c\u0026\u003e","remote":"127.0.0.1","request_id":"d590e14e45b93710","status":201,"prev":"1b56b7680c8a0f848c9ca558f218624d85d5aaa22f33e6856e46f5e18e8a5250","hash":"a57d148151350a5940a9263ea4eb6ee553d817fd4121253a60a5a42756546692"}
{"seq":3,"time":"2026-12-01T09:00:02Z","kind":"auth_failure","method":"\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026","path":"/api/v1/\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026...(truncated)","remote":"127.0.0.1","request_id":"75ad0d5cd1e8fefa","status":401,"reason":"invalid_token","prev":"a57d148151350a5940a9263ea4eb6ee553d817fd4121253a60a5a42756546692","hash":"4936f152cabf1f331c88b47ce2b66ac3fd6427487c8afca2a94627c4db5fc498"}
{"seq":4,"time":"2026-12-01T09:00:03Z","kind":"auth_failure","method":"\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026\u0026","path":"/edge/v1/enroll","remote":"127.0.0.1","request_id":"8803e7ee8a385515","status":405,"reason":"enroll_refused","prev":"4936f152cabf1f331c88b47ce2b66ac3fd6427487c8afca2a94627c4db5fc498","hash":"9024e7edcb3b4159f8f7139b421ba23a217f2c0e51a60c4c864a3c8d3cc8d57e"}
`

// TestAuditVerifiesLogWrittenBefore: a log written before the bounds still
// verifies (`platform audit verify` re-marshals every entry), the log
// resumes its chain, and the file with old and new entries verifies.
func TestAuditVerifiesLogWrittenBefore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(auditLogBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	old, err := VerifyAuditLog(strings.NewReader(auditLogBefore), [sha256.Size]byte{})
	if err != nil || old.Entries != 4 {
		t.Fatalf("the old log: %+v, %v", old, err)
	}
	if l := auditLines(t, path)[2]; len(l) != 2553 || !strings.Contains(l, `"method":"\u0026\u0026`) {
		t.Fatalf("the fixture's long line is %d bytes", len(l))
	}
	audit := openTestAudit(t, path, AuditOptions{})
	if seq, h := audit.Head(); seq != 4 || h != old.LastHash {
		t.Fatalf("resumed at %d %s, want 4 %s", seq, h, old.LastHash)
	}
	e := newAPI(t)
	a := e.withOptions(t, Options{Tokens: []string{testToken}, Audit: audit})
	a.doAuth(t, "Bearer guess", strings.Repeat("&", 3000), "/api/v1/"+strings.Repeat("&", 400), nil).want(t, http.StatusUnauthorized)
	entries := readAudit(t, path) // old and new, one chain
	if len(entries) != 5 || entries[4].Seq != 5 || entries[4].Method != "OTHER" {
		t.Fatalf("entries %d, last %+v", len(entries), entries[len(entries)-1])
	}
	if l := auditLines(t, path)[4]; len(l) > maxFailureEntry {
		t.Fatalf("the new refusal is %d bytes", len(l))
	}
	raw, _ := os.ReadFile(path)
	if !bytes.HasPrefix(raw, []byte(auditLogBefore)) {
		t.Fatal("the old entries changed")
	}
	h, _ := hex.DecodeString(old.LastHash)
	if res, err := VerifyAuditLog(bytes.NewReader(raw[len(auditLogBefore):]), [sha256.Size]byte(h)); err != nil || res.FirstSeq != 5 {
		t.Fatalf("the new entries from the old last hash: %+v, %v", res, err)
	}
}
