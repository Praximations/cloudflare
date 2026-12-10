package configsync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var testIdentity = Identity{
	NodeID:    "nd_aaaaaaaaaaaaaaaaaaaa",
	Token:     "node-token",
	IssuedAt:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	ExpiresAt: time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC),
}

// captured records the last request a fake enrollment server received.
type captured struct {
	mu     sync.Mutex
	path   string
	auth   string
	body   []byte
	method string
}

func (c *captured) get() (path, method, auth string, body []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.path, c.method, c.auth, c.body
}

// identityServer answers every request with status, content type and body,
// recording the request.
func identityServer(t *testing.T, status int, ctype, body string) (*captured, string) {
	t.Helper()
	c := &captured{}
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.path, c.method, c.auth, c.body = r.URL.Path, r.Method, r.Header.Get("Authorization"), b
		c.mu.Unlock()
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	})
	return c, srv.URL
}

func identityJSON(t *testing.T, id Identity) string {
	t.Helper()
	b, err := json.Marshal(id)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestEnroll(t *testing.T) {
	c, url := identityServer(t, http.StatusCreated, "application/json", identityJSON(t, testIdentity))
	req := EnrollRequest{
		JoinToken: "jt_x.secret", Name: "edge-1", Region: "eu", Addrs: []string{"192.0.2.1"},
		Labels: map[string]string{"k": "v"}, Version: "1.2.3",
	}
	id, err := Enroll(context.Background(), nil, url, req)
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !reflect.DeepEqual(*id, testIdentity) {
		t.Fatalf("identity = %+v, want %+v", *id, testIdentity)
	}
	path, method, auth, body := c.get()
	if path != EnrollPath || method != http.MethodPost || auth != "" {
		t.Fatalf("request %s %s auth=%q", method, path, auth)
	}
	var got EnrollRequest
	if err := json.Unmarshal(body, &got); err != nil || !reflect.DeepEqual(got, req) {
		t.Fatalf("body = %s (%v), want %+v", body, err, req)
	}
}

func TestRotate(t *testing.T) {
	next := testIdentity
	next.Token = "new-token"
	c, url := identityServer(t, http.StatusOK, "application/json", identityJSON(t, next))
	id, err := Rotate(context.Background(), nil, url, testIdentity)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if id.Token != "new-token" {
		t.Fatalf("token = %q", id.Token)
	}
	path, _, auth, body := c.get()
	if path != RotatePath || auth != "Bearer node-token" || strings.TrimSpace(string(body)) != `{"edge_id":"nd_aaaaaaaaaaaaaaaaaaaa"}` {
		t.Fatalf("request path=%s auth=%q body=%s", path, auth, body)
	}

	other := next
	other.NodeID = "nd_other"
	_, url = identityServer(t, http.StatusOK, "application/json", identityJSON(t, other))
	if _, err := Rotate(context.Background(), nil, url, testIdentity); err == nil || !strings.Contains(err.Error(), "not") {
		t.Fatalf("Rotate with a foreign node ID = %v, want error", err)
	}
	if _, err := Rotate(context.Background(), nil, url, Identity{NodeID: "x"}); err == nil {
		t.Fatal("Rotate without a token must fail before any request")
	}
}

func TestEnrollResponses(t *testing.T) {
	good := identityJSON(t, testIdentity)
	noToken := identityJSON(t, Identity{NodeID: "nd_x", ExpiresAt: testIdentity.ExpiresAt})
	noExpiry := identityJSON(t, Identity{NodeID: "nd_x", Token: "t"})
	tests := []struct {
		name       string
		status     int
		ctype      string
		body       string
		wantStatus int    // for *StatusError
		wantErr    string // substring otherwise
	}{
		{"unauthorized", 401, "application/json", `{"error":{"code":"unauthorized"}}`, 401, ""},
		{"rate limited", 429, "application/json", `{}`, 429, ""},
		{"server error", 500, "text/plain", "boom", 500, ""},
		{"redirect not followed", 307, "", "", 307, ""},
		{"wrong content type", 201, "text/html", good, 0, "content type"},
		{"malformed", 201, "application/json", "{", 0, "decode"},
		{"oversized", 201, "application/json", `{"pad":"` + strings.Repeat("x", maxIdentityBody) + `"}`, 0, "exceeds"},
		{"missing token", 201, "application/json", noToken, 0, "token"},
		{"missing expiry", 201, "application/json", noExpiry, 0, "expires_at"},
		{"missing node id", 201, "application/json", `{"token":"t","expires_at":"2026-01-01T00:00:00Z"}`, 0, "edge ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, url := identityServer(t, tt.status, tt.ctype, tt.body)
			_, err := Enroll(context.Background(), nil, url, EnrollRequest{JoinToken: "jt", Name: "n"})
			if err == nil {
				t.Fatal("Enroll succeeded")
			}
			var se *StatusError
			if tt.wantStatus != 0 {
				if !errors.As(err, &se) || se.StatusCode != tt.wantStatus || se.Op != "enroll" {
					t.Fatalf("err = %v, want StatusError %d", err, tt.wantStatus)
				}
				return
			}
			if errors.As(err, &se) || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

// roundTripFunc lets tests answer requests without a network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEnrollURLSafety(t *testing.T) {
	var hits int
	var mu sync.Mutex
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		hits++
		mu.Unlock()
		return &http.Response{
			StatusCode: http.StatusCreated,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(identityJSON(t, testIdentity))),
			Request:    r,
		}, nil
	})}
	req := EnrollRequest{JoinToken: "jt", Name: "n"}
	tests := []struct {
		name string
		url  string
		opts []ClientOption
		ok   bool
	}{
		{"https", "https://cp.example.net", nil, true},
		{"http loopback", "http://127.0.0.1:1", nil, true},
		{"http remote refused", "http://cp.example.net", nil, false},
		{"http remote allowed explicitly", "http://cp.example.net", []ClientOption{AllowInsecureHTTP()}, true},
		{"other scheme", "ftp://cp.example.net", nil, false},
		{"no host", "https://", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mu.Lock()
			hits = 0
			mu.Unlock()
			_, err := Enroll(context.Background(), client, tt.url, req, tt.opts...)
			if (err == nil) != tt.ok {
				t.Fatalf("Enroll(%s) = %v, want ok=%v", tt.url, err, tt.ok)
			}
			mu.Lock()
			defer mu.Unlock()
			if !tt.ok && hits != 0 {
				t.Fatal("a refused URL was contacted")
			}
		})
	}
	if _, err := Enroll(context.Background(), client, "https://cp.example.net", EnrollRequest{Name: "n"}); err == nil {
		t.Fatal("Enroll without a join token must fail")
	}
}

func TestIdentityFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "identity.json")
	if err := SaveIdentity(path, &testIdentity); err != nil {
		t.Fatalf("SaveIdentity: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", fi.Mode().Perm())
	}
	got, err := LoadIdentity(path)
	if err != nil || !reflect.DeepEqual(*got, testIdentity) {
		t.Fatalf("LoadIdentity = %+v, %v", got, err)
	}

	// Overwriting replaces the file and leaves no temporary files behind.
	next := testIdentity
	next.Token = "rotated"
	if err := SaveIdentity(path, &next); err != nil {
		t.Fatal(err)
	}
	if got, err := LoadIdentity(path); err != nil || got.Token != "rotated" {
		t.Fatalf("after overwrite: %+v, %v", got, err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("directory holds %d entries, want 1", len(entries))
	}

	if err := SaveIdentity(path, nil); err == nil {
		t.Error("SaveIdentity(nil) succeeded")
	}
	if err := SaveIdentity(path, &Identity{NodeID: "n"}); err == nil {
		t.Error("SaveIdentity of an identity without token succeeded")
	}
	if err := SaveIdentity(filepath.Join(dir, "missing", "id.json"), &testIdentity); err == nil {
		t.Error("SaveIdentity into a missing directory succeeded")
	}
}

func TestLoadIdentityErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := LoadIdentity(filepath.Join(dir, "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: %v, want fs.ErrNotExist", err)
	}
	for name, content := range map[string]string{
		"malformed": "{",
		"invalid":   `{"node_id":"","token":"t"}`,
		"oversized": `{"pad":"` + strings.Repeat("x", maxIdentityBody) + `"}`,
	} {
		if _, err := LoadIdentity(write(name, content)); err == nil {
			t.Errorf("%s: LoadIdentity succeeded", name)
		}
	}
}

func TestIdentityRotateAfter(t *testing.T) {
	id := testIdentity
	if got, want := id.RotateAfter(), time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("RotateAfter = %v, want half-life %v", got, want)
	}
	id.IssuedAt = time.Time{}
	if got, want := id.RotateAfter(), id.ExpiresAt.Add(-24*time.Hour); !got.Equal(want) {
		t.Errorf("RotateAfter without IssuedAt = %v, want %v", got, want)
	}
}

// TestRotateRequestID: Rotate sends the identity's pending request ID, so
// that a retry (after a restart too) proves it comes from the rotation's
// sender; the identity it returns has none pending. Request IDs are
// random, bounded and survive SaveIdentity and LoadIdentity.
func TestRotateRequestID(t *testing.T) {
	rid, err := NewRotateRequestID()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewRotateRequestID()
	if len(rid) != 43 || rid == other || strings.ContainsAny(rid, "+/=") {
		t.Fatalf("request IDs %q, %q: want 43 distinct base64url characters", rid, other)
	}

	next := testIdentity
	next.Token = "new-token"
	next.RotateRequestID = "echoed by a confused server"
	c, url := identityServer(t, http.StatusOK, "application/json", identityJSON(t, next))
	pending := testIdentity
	pending.RotateRequestID = rid
	got, err := Rotate(context.Background(), nil, url, pending)
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != "new-token" || got.RotateRequestID != "" {
		t.Fatalf("rotated identity %+v: want the new token and no pending request ID", got)
	}
	_, _, _, body := c.get()
	var req RotateRequest
	if err := json.Unmarshal(body, &req); err != nil || req.RequestID != rid || req.EdgeID != testIdentity.NodeID {
		t.Fatalf("request body %s (%v): want request_id %q", body, err, rid)
	}

	path := filepath.Join(t.TempDir(), "identity.json")
	if err := SaveIdentity(path, &pending); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadIdentity(path); err != nil || loaded.RotateRequestID != rid {
		t.Fatalf("loaded %+v, %v: the pending request ID was not kept", loaded, err)
	}
	pending.RotateRequestID = strings.Repeat("r", MaxRequestIDLen+1)
	if err := SaveIdentity(path, &pending); err == nil {
		t.Fatal("an oversized request ID was saved")
	}
	if _, err := Rotate(context.Background(), nil, url, pending); err == nil {
		t.Fatal("Rotate sent an oversized request ID")
	}
}
