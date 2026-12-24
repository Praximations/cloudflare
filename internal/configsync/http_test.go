package configsync

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const testToken = "s3cret-edge-token"

// startHub serves a new Hub's Handler on 127.0.0.1. wrap, if non-nil, wraps
// the handler (e.g. to count requests).
func startHub(t *testing.T, o HubOptions, wrap func(http.Handler) http.Handler) (*Hub, *httptest.Server) {
	t.Helper()
	o.Logger = quietLogger()
	h := NewHub(o)
	var handler = h.Handler()
	if wrap != nil {
		handler = wrap(handler)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return h, srv
}

func newTestSource(t *testing.T, srv *httptest.Server, token string, wait time.Duration) *HTTPSource {
	t.Helper()
	src, err := NewHTTPSource(HTTPSourceOptions{
		BaseURL: srv.URL, EdgeID: "edge-1", Token: token, Client: srv.Client(), Wait: wait,
	})
	if err != nil {
		t.Fatalf("NewHTTPSource: %v", err)
	}
	return src
}

// rawPoll POSTs body to the poll endpoint with the given Authorization
// header ("" for none).
func rawPoll(t *testing.T, srv *httptest.Server, method, auth, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+PollPath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip") // keep the transport from decompressing
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, PollPath, err)
	}
	t.Cleanup(func() { drainClose(resp.Body) })
	return resp
}

func pollBody(t *testing.T, req pollRequest) string {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertSameConfig(t *testing.T, got, want *edgeconfig.Config) {
	t.Helper()
	if got == nil {
		t.Fatal("got nil config")
	}
	if got == want {
		t.Fatal("config was not decoded from the wire (same pointer)")
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("config mismatch:\n got %+v\nwant %+v", got, want)
	}
}

func TestHTTPEndToEnd(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken, MaxWait: 10 * time.Second}, nil)
	src := newTestSource(t, srv, testToken, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c1 := testConfig("e1", 1, "a")
	h.Publish(c1)
	got, err := src.Next(ctx, Version{})
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	assertSameConfig(t, got, c1)

	// The long-poll is held open and woken by Publish, well before Wait.
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(ctx, Of(c1)) })
	assertPending(t, ch)
	c2 := testConfig("e1", 2, "b")
	h.Publish(c2)
	r := await(t, ch, 5*time.Second)
	if r.err != nil {
		t.Fatalf("Next after Publish: %v", r.err)
	}
	assertSameConfig(t, r.v, c2)
}

func TestHTTPResponseFormat(t *testing.T) {
	h, srv := startHub(t, HubOptions{}, nil)
	c := testConfig("e1", 7, "a")
	h.Publish(c)

	resp := rawPoll(t, srv, http.MethodPost, "", `{"edge_id":"edge-1"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	for k, want := range map[string]string{
		"Content-Type":     edgeconfig.ContentType,
		"Content-Encoding": "gzip",
		"Cache-Control":    "no-store",
		"X-Config-Epoch":   "e1",
		"X-Config-Rev":     "7",
	} {
		if got := resp.Header.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatalf("body is not gzip: %v", err)
	}
	got, err := edgeconfig.Decode(zr)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	assertSameConfig(t, got, c)
}

func TestHTTPNoContent(t *testing.T) {
	c := testConfig("e1", 3, "a")
	tests := []struct {
		name    string
		publish bool
		req     pollRequest
	}{
		{"up to date, no wait", true, pollRequest{EdgeID: "e", Have: Of(c)}},
		{"up to date, short wait", true, pollRequest{EdgeID: "e", Have: Of(c), WaitMS: 20}},
		{"negative wait", true, pollRequest{EdgeID: "e", Have: Of(c), WaitMS: -5}},
		{"nothing published", false, pollRequest{EdgeID: "e", WaitMS: 20}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, srv := startHub(t, HubOptions{}, nil)
			if tt.publish {
				h.Publish(c)
			}
			resp := rawPoll(t, srv, http.MethodPost, "", pollBody(t, tt.req))
			if resp.StatusCode != http.StatusNoContent {
				t.Fatalf("status = %d, want 204", resp.StatusCode)
			}
		})
	}
}

func TestHTTPMaxWaitCapsLongPoll(t *testing.T) {
	_, srv := startHub(t, HubOptions{MaxWait: 50 * time.Millisecond}, nil)
	start := time.Now()
	resp := rawPoll(t, srv, http.MethodPost, "", pollBody(t, pollRequest{EdgeID: "e", WaitMS: 1 << 62}))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("poll held for %v despite MaxWait", d)
	}
}

func TestHTTPAuth(t *testing.T) {
	tests := []struct {
		name string
		auth string
		want int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong token", "Bearer nope", http.StatusUnauthorized},
		{"token prefix", "Bearer " + testToken[:4], http.StatusUnauthorized},
		{"wrong scheme", "Basic " + testToken, http.StatusUnauthorized},
		{"no scheme", testToken, http.StatusUnauthorized},
		{"valid", "Bearer " + testToken, http.StatusOK},
		{"scheme case-insensitive", "bearer " + testToken, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, srv := startHub(t, HubOptions{EdgeToken: testToken}, nil)
			h.Publish(testConfig("e1", 1, "a"))
			resp := rawPoll(t, srv, http.MethodPost, tt.auth, `{"edge_id":"edge-1","status":{"edge_id":"edge-1"}}`)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if tt.want == http.StatusUnauthorized {
				if resp.Header.Get("WWW-Authenticate") == "" {
					t.Error("401 without WWW-Authenticate")
				}
				if len(h.Edges()) != 0 {
					t.Error("unauthenticated poll recorded a status")
				}
			}
		})
	}
}

func TestHTTPSourceWrongToken(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken}, nil)
	h.Publish(testConfig("e1", 1, "a"))
	src := newTestSource(t, srv, "wrong", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := src.Next(ctx, Version{})
	if err == nil || !strings.Contains(err.Error(), "401") || ctx.Err() != nil {
		t.Fatalf("Next = %v, want a prompt 401 error", err)
	}
}

func TestHTTPMethodAndPath(t *testing.T) {
	_, srv := startHub(t, HubOptions{}, nil)
	for _, m := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		resp := rawPoll(t, srv, m, "", "")
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
			t.Errorf("%s: status = %d, Allow = %q; want 405, POST", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	resp, err := srv.Client().Post(srv.URL+"/edge/v1/other", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	drainClose(resp.Body)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown path: status = %d, want 404", resp.StatusCode)
	}
}

func TestHTTPBadRequests(t *testing.T) {
	tests := []struct {
		name string
		body string
		want int
	}{
		{"empty body", "", http.StatusBadRequest},
		{"malformed json", "{", http.StatusBadRequest},
		{"wrong type", `{"edge_id":5}`, http.StatusBadRequest},
		{"missing edge id", `{"have":{"epoch":"e","rev":1}}`, http.StatusBadRequest},
		{"edge id too long", `{"edge_id":"` + strings.Repeat("x", MaxEdgeIDLen+1) + `"}`, http.StatusBadRequest},
		{"edge id with a line break", `{"edge_id":"a\nb","status":{}}`, http.StatusBadRequest},
		{"status for another edge", `{"edge_id":"a","status":{"edge_id":"b"}}`, http.StatusBadRequest},
		{"body too large", `{"edge_id":"a","pad":"` + strings.Repeat("x", MaxRequestBody) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, srv := startHub(t, HubOptions{}, nil)
			resp := rawPoll(t, srv, http.MethodPost, "", tt.body)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if len(h.Edges()) != 0 {
				t.Fatal("rejected request recorded a status")
			}
		})
	}
}

func TestHTTPEdgeTableFull(t *testing.T) {
	h, srv := startHub(t, HubOptions{}, nil)
	for i := range MaxEdges {
		mustReport(t, h, Status{EdgeID: fmt.Sprintf("edge-%05d", i)})
	}
	resp := rawPoll(t, srv, http.MethodPost, "", `{"edge_id":"late","status":{}}`)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", resp.StatusCode)
	}
}

func TestHTTPStatusPiggyback(t *testing.T) {
	h, srv := startHub(t, HubOptions{MaxWait: 10 * time.Second}, nil)
	c1 := testConfig("e1", 1, "a")
	h.Publish(c1)
	src := newTestSource(t, srv, "", 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := src.Report(ctx, Status{Applied: Of(c1), Unhealthy: []string{"p1/o1"}}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if len(h.Edges()) != 0 {
		t.Fatal("HTTPSource.Report should only queue the status")
	}
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(ctx, Of(c1)) })

	// WaitApplied returns at once while no edge is live, so first wait for
	// the poll to arrive.
	waitFor(t, func() bool { return len(h.Edges()) > 0 })
	wctx, wcancel := context.WithTimeout(ctx, 5*time.Second)
	defer wcancel()
	if err := h.WaitApplied(wctx, 1); err != nil {
		t.Fatalf("WaitApplied: %v", err)
	}
	edges := h.Edges()
	if len(edges) != 1 || edges[0].EdgeID != "edge-1" || !edges[0].Live ||
		edges[0].Applied != Of(c1) || !reflect.DeepEqual(edges[0].Unhealthy, []string{"p1/o1"}) {
		t.Fatalf("Edges() = %+v", edges)
	}

	cancel()
	if r := await(t, ch, 5*time.Second); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("Next after cancel = %v, %v; want context.Canceled", r.v, r.err)
	}
}

func TestHTTPPollWithoutStatusRefreshesLiveness(t *testing.T) {
	h := NewHub(HubOptions{Logger: quietLogger(), LiveWindow: time.Minute})
	clk := newFakeClock()
	h.now = clk.Now
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)

	mustReport(t, h, Status{EdgeID: "known"})
	clk.Advance(50 * time.Second)
	for _, id := range []string{"known", "unknown"} {
		resp := rawPoll(t, srv, http.MethodPost, "", pollBody(t, pollRequest{EdgeID: id}))
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status = %d, want 204", resp.StatusCode)
		}
	}
	clk.Advance(50 * time.Second) // 100s after the report, 50s after the poll
	edges := h.Edges()
	if len(edges) != 1 || edges[0].EdgeID != "known" || !edges[0].Live {
		t.Fatalf("Edges() = %+v, want only a live %q", edges, "known")
	}
}

func TestHTTPSourceSpacesEmptyPolls(t *testing.T) {
	var polls atomic.Int32
	count := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			polls.Add(1)
			next.ServeHTTP(w, r)
		})
	}
	// The server answers 204 almost at once, so only the client's pacing
	// keeps it from spinning.
	h, srv := startHub(t, HubOptions{MaxWait: time.Millisecond}, count)
	h.Publish(testConfig("e1", 1, "a"))
	src := newTestSource(t, srv, "", 100*time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	_, err := src.Next(ctx, Of(h.Current()))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Next = %v, want deadline exceeded", err)
	}
	if n := polls.Load(); n < 1 || n > 6 {
		t.Fatalf("%d polls in 350ms with 100ms spacing", n)
	}
}

func TestHTTPSourceContextCancelDuringPoll(t *testing.T) {
	h, srv := startHub(t, HubOptions{MaxWait: time.Minute}, nil)
	h.Publish(testConfig("e1", 1, "a"))
	src := newTestSource(t, srv, "", time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(ctx, Of(h.Current())) })
	assertPending(t, ch)
	cancel()
	if r := await(t, ch, 5*time.Second); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("Next = %v, want context.Canceled", r.err)
	}
}

// fakeCP serves fixed poll responses.
func fakeCP(t *testing.T, fn http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(fn)
	t.Cleanup(srv.Close)
	return srv
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHTTPSourceResponses(t *testing.T) {
	good := testConfig("e1", 2, "a")
	var plain bytes.Buffer
	if err := edgeconfig.Encode(&plain, good); err != nil {
		t.Fatal(err)
	}
	tampered := *good
	tampered.Zones = nil // content no longer matches the digest
	var tamperedJSON bytes.Buffer
	if err := edgeconfig.Encode(&tamperedJSON, &tampered); err != nil {
		t.Fatal(err)
	}
	stale := testConfig("e1", 1, "a")
	staleGz, err := edgeconfig.EncodeGzip(stale)
	if err != nil {
		t.Fatal(err)
	}

	respond := func(code int, ctype, cenc string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if ctype != "" {
				w.Header().Set("Content-Type", ctype)
			}
			if cenc != "" {
				w.Header().Set("Content-Encoding", cenc)
			}
			w.WriteHeader(code)
			_, _ = w.Write(body)
		}
	}
	have := Version{Epoch: "e1", Rev: 1}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string // "" means success
	}{
		{"gzip", respond(200, edgeconfig.ContentType, "gzip", gzipBytes(t, plain.Bytes())), ""},
		{"uncompressed", respond(200, edgeconfig.ContentType+"; charset=utf-8", "", plain.Bytes()), ""},
		{"server error", respond(500, "text/plain", "", []byte("boom")), "500"},
		{"wrong content type", respond(200, "text/html", "", []byte("<html>")), "content type"},
		{"unsupported encoding", respond(200, edgeconfig.ContentType, "br", plain.Bytes()), "content encoding"},
		{"corrupt gzip", respond(200, edgeconfig.ContentType, "gzip", []byte("not gzip")), "gunzip"},
		{"truncated gzip", respond(200, edgeconfig.ContentType, "gzip", gzipBytes(t, plain.Bytes())[:40]), "decode"},
		{"digest mismatch", respond(200, edgeconfig.ContentType, "", tamperedJSON.Bytes()), "digest"},
		{"same version", respond(200, edgeconfig.ContentType, "gzip", staleGz), "already has"},
		{"redirect not followed", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		}, "307"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeCP(t, tt.handler)
			src := newTestSource(t, srv, "", time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got, err := src.Next(ctx, have)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Next: %v", err)
				}
				assertSameConfig(t, got, good)
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || ctx.Err() != nil {
				t.Fatalf("Next = %v, want prompt error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestHTTPSourceRequest(t *testing.T) {
	var got pollRequest
	var hdr http.Header
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusInternalServerError)
	})
	src := newTestSource(t, srv, testToken, 1500*time.Millisecond)
	sent := time.Date(2026, 12, 20, 10, 0, 0, 123456789, time.UTC)
	src.now = func() time.Time { return sent } // the send time stamped on the poll
	if err := src.Report(context.Background(), Status{EdgeID: "edge-1", Applied: Version{Epoch: "e", Rev: 4}}); err != nil {
		t.Fatal(err)
	}
	_, _ = src.Next(context.Background(), Version{Epoch: "e", Rev: 4})

	want := pollRequest{
		EdgeID: "edge-1", Have: Version{Epoch: "e", Rev: 4}, WaitMS: 1500,
		Status: &Status{EdgeID: "edge-1", Applied: Version{Epoch: "e", Rev: 4}},
		Sent:   sent,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("request = %+v, want %+v", got, want)
	}
	if hdr.Get("Authorization") != "Bearer "+testToken || hdr.Get("Accept-Encoding") != "gzip" {
		t.Fatalf("headers = %v", hdr)
	}
}

func TestHTTPSourceUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	src := newTestSource(t, srv, "", time.Second)
	srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := src.Next(ctx, Version{}); err == nil || ctx.Err() != nil {
		t.Fatalf("Next = %v, want a prompt transport error", err)
	}
}

func TestHTTPSourceReport(t *testing.T) {
	src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: "https://cp.example", EdgeID: "edge-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Report(context.Background(), Status{EdgeID: "edge-2"}); err == nil {
		t.Fatal("Report for another edge succeeded")
	}
	unhealthy := []string{"x"}
	if err := src.Report(context.Background(), Status{Unhealthy: unhealthy}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	unhealthy[0] = "mutated"
	if src.status.EdgeID != "edge-1" || src.status.Unhealthy[0] != "x" {
		t.Fatalf("queued status = %+v", src.status)
	}
}

func TestNewHTTPSourceValidation(t *testing.T) {
	tests := []struct {
		name     string
		url      string
		edgeID   string
		insecure bool
		ok       bool
		wantURL  string
	}{
		{name: "https", url: "https://cp.example.net", ok: true, wantURL: "https://cp.example.net/edge/v1/poll"},
		{name: "https with prefix", url: "https://cp.example.net/base/", ok: true, wantURL: "https://cp.example.net/base/edge/v1/poll"},
		{name: "http loopback v4", url: "http://127.0.0.1:8080", ok: true},
		{name: "http loopback v4 other", url: "http://127.1.2.3:8080", ok: true},
		{name: "http loopback v6", url: "http://[::1]:8080", ok: true},
		{name: "http localhost", url: "http://LOCALHOST:8080", ok: true},
		{name: "http remote refused", url: "http://cp.example.net"},
		{name: "http remote ip refused", url: "http://192.0.2.1:8080"},
		{name: "http remote insecure", url: "http://cp.example.net", insecure: true, ok: true},
		{name: "other scheme", url: "ftp://cp.example.net"},
		{name: "no host", url: "https://"},
		{name: "empty", url: ""},
		{name: "unparseable", url: "https://cp example net/%zz"},
		{name: "missing edge id", url: "https://cp.example.net", edgeID: "-"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id := "edge-1"
			if tt.edgeID == "-" {
				id = ""
			}
			src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: tt.url, EdgeID: id, AllowInsecure: tt.insecure})
			if (err == nil) != tt.ok {
				t.Fatalf("NewHTTPSource(%q) error = %v, want ok=%v", tt.url, err, tt.ok)
			}
			if err == nil && tt.wantURL != "" && src.pollURL != tt.wantURL {
				t.Fatalf("poll URL = %q, want %q", src.pollURL, tt.wantURL)
			}
			if err == nil && (src.wait != defaultPollWait || src.minGap != time.Second) {
				t.Fatalf("defaults: wait=%v minGap=%v", src.wait, src.minGap)
			}
		})
	}
}

func TestHTTPSourceLastContact(t *testing.T) {
	var fail atomic.Bool
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	src := newTestSource(t, srv, "", 50*time.Millisecond)
	if !src.LastContact().IsZero() {
		t.Fatal("LastContact must be zero before any poll")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _ = src.Next(ctx, Version{Epoch: "e1", Rev: 1})
	first := src.LastContact()
	if first.IsZero() {
		t.Fatal("LastContact not set after a 204")
	}
	fail.Store(true)
	if _, err := src.Next(context.Background(), Version{Epoch: "e1", Rev: 1}); err == nil {
		t.Fatal("want error from failing server")
	}
	if !src.LastContact().Equal(first) {
		t.Fatal("a failed poll must not advance LastContact")
	}
	var _ ContactReporter = src
}
