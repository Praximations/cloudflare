package configsync

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func testFeed(epoch string, seq uint64, down ...string) *Feed {
	return &Feed{
		Epoch:     epoch,
		Seq:       seq,
		Generated: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		MaxStale:  edgeconfig.Duration(5 * time.Minute),
		Down:      down,
	}
}

func TestHubPublishFeed(t *testing.T) {
	tests := []struct {
		name    string
		first   *Feed
		second  *Feed
		wantSeq uint64
		wantEp  string
	}{
		{"newer seq replaces", testFeed("e1", 1), testFeed("e1", 2), 2, "e1"},
		{"same seq ignored", testFeed("e1", 2), testFeed("e1", 2, "x"), 2, "e1"},
		{"older seq ignored", testFeed("e1", 5), testFeed("e1", 4), 5, "e1"},
		{"new epoch replaces even with lower seq", testFeed("e1", 5), testFeed("e2", 1), 1, "e2"},
		{"nil ignored", testFeed("e1", 1), nil, 1, "e1"},
		{"invalid down id ignored", testFeed("e1", 1), testFeed("e1", 2, ""), 1, "e1"},
		{"too long down id ignored", testFeed("e1", 1), testFeed("e1", 2, strings.Repeat("x", MaxEdgeIDLen+1)), 1, "e1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			if h.CurrentFeed() != nil {
				t.Fatal("CurrentFeed before PublishFeed must be nil")
			}
			h.PublishFeed(tt.first)
			h.PublishFeed(tt.second)
			got := h.CurrentFeed()
			if got == nil || got.Seq != tt.wantSeq || got.Epoch != tt.wantEp {
				t.Fatalf("CurrentFeed = %+v, want %s/%d", got, tt.wantEp, tt.wantSeq)
			}
		})
	}
}

func TestHubPublishFeedCopiesSortsAndDedupes(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	f := testFeed("e1", 1, "nd_b", "nd_a", "nd_b")
	h.PublishFeed(f)
	f.Down[0] = "mutated"
	got := h.CurrentFeed()
	if !reflect.DeepEqual(got.Down, []string{"nd_a", "nd_b"}) {
		t.Fatalf("Down = %v, want sorted, de-duplicated and unaffected by caller mutation", got.Down)
	}
	got.Down[0] = "mutated"
	if h.CurrentFeed().Down[0] != "nd_a" {
		t.Fatal("CurrentFeed must return a copy")
	}
}

func TestHubNextFeed(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	ch := async(func() (*Feed, error) { return h.NextFeed(context.Background(), FeedVersion{}) })
	assertPending(t, ch)
	h.PublishFeed(testFeed("e1", 1, "nd_a"))
	r := await(t, ch, 5*time.Second)
	if r.err != nil || r.v.Seq != 1 || !reflect.DeepEqual(r.v.Down, []string{"nd_a"}) {
		t.Fatalf("NextFeed = %+v, %v", r.v, r.err)
	}

	tests := []struct {
		name  string
		have  FeedVersion
		ready bool
	}{
		{"same version waits", FeedVersion{Epoch: "e1", Seq: 1}, false},
		{"older seq", FeedVersion{Epoch: "e1", Seq: 0}, true},
		{"higher seq differs too", FeedVersion{Epoch: "e1", Seq: 9}, true},
		{"other epoch", FeedVersion{Epoch: "e0", Seq: 1}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			f, err := h.NextFeed(ctx, tt.have)
			if tt.ready != (err == nil) {
				t.Fatalf("NextFeed = %+v, %v; want ready=%v", f, err, tt.ready)
			}
			if !tt.ready && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want deadline exceeded", err)
			}
		})
	}
	var _ FeedSource = h
}

func TestHTTPFeedEndToEnd(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken, MaxWait: 10 * time.Second}, nil)
	src := newTestSource(t, srv, testToken, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	h.PublishFeed(testFeed("e1", 1, "nd_x"))
	f, err := src.NextFeed(ctx, FeedVersion{})
	if err != nil {
		t.Fatalf("NextFeed: %v", err)
	}
	if want := h.CurrentFeed(); !reflect.DeepEqual(f, want) {
		t.Fatalf("feed = %+v, want %+v", f, want)
	}

	// The long-poll is held open and woken by PublishFeed.
	ch := async(func() (*Feed, error) { return src.NextFeed(ctx, FeedOf(f)) })
	assertPending(t, ch)
	h.PublishFeed(testFeed("e1", 2))
	r := await(t, ch, 5*time.Second)
	if r.err != nil || r.v.Seq != 2 || len(r.v.Down) != 0 {
		t.Fatalf("NextFeed after PublishFeed = %+v, %v", r.v, r.err)
	}
	if !src.LastContact().IsZero() {
		t.Fatal("feed polls must not count as config contact")
	}
	var _ FeedSource = src
}

func TestHTTPFeedEndpoint(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken, MaxWait: time.Second}, nil)
	h.PublishFeed(testFeed("e1", 3, "nd_a"))
	feedPost := func(method, auth, body string) *http.Response {
		req, err := http.NewRequest(method, srv.URL+FeedPath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { drainClose(resp.Body) })
		return resp
	}
	bearer := "Bearer " + testToken
	tests := []struct {
		name, method, auth, body string
		want                     int
	}{
		{"fresh edge gets the feed", "POST", bearer, `{"edge_id":"e"}`, 200},
		{"up to date, no wait", "POST", bearer, `{"edge_id":"e","have":{"epoch":"e1","seq":3}}`, 204},
		{"up to date, short wait", "POST", bearer, `{"edge_id":"e","have":{"epoch":"e1","seq":3},"wait_ms":20}`, 204},
		{"missing token", "POST", "", `{"edge_id":"e"}`, 401},
		{"wrong token", "POST", "Bearer nope", `{"edge_id":"e"}`, 401},
		{"wrong method", "GET", bearer, ``, 405},
		{"malformed", "POST", bearer, `{`, 400},
		{"missing edge id", "POST", bearer, `{}`, 400},
		{"too large", "POST", bearer, `{"edge_id":"e","pad":"` + strings.Repeat("x", MaxRequestBody) + `"}`, 413},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := feedPost(tt.method, tt.auth, tt.body)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if tt.want == 200 {
				if ct := resp.Header.Get("Content-Type"); ct != FeedContentType {
					t.Errorf("Content-Type = %q", ct)
				}
				var f Feed
				if err := json.NewDecoder(resp.Body).Decode(&f); err != nil || f.Seq != 3 || f.Down[0] != "nd_a" {
					t.Fatalf("body = %+v, %v", f, err)
				}
			}
		})
	}
	if len(h.Edges()) != 0 {
		t.Fatal("feed polls must not create edge records")
	}
}

func TestHTTPSourceNextFeedResponses(t *testing.T) {
	good, _ := json.Marshal(testFeed("e1", 2, "nd_a"))
	same, _ := json.Marshal(testFeed("e1", 1))
	badID, _ := json.Marshal(testFeed("e1", 2, ""))
	huge := `{"epoch":"e1","seq":2,"pad":"` + strings.Repeat("x", MaxFeedResponse) + `"}`
	respond := func(code int, ctype, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != FeedPath {
				http.NotFound(w, r)
				return
			}
			if ctype != "" {
				w.Header().Set("Content-Type", ctype)
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}
	}
	tests := []struct {
		name    string
		handler http.HandlerFunc
		wantErr string
	}{
		{"ok", respond(200, "application/json; charset=utf-8", string(good)), ""},
		{"server error", respond(500, "text/plain", "boom"), "500"},
		{"unauthorized", respond(401, "text/plain", "no"), "401"},
		{"wrong content type", respond(200, "text/html", "<html>"), "content type"},
		{"malformed", respond(200, "application/json", "{"), "decode"},
		{"oversized", respond(200, "application/json", huge), "exceeds"},
		{"invalid down id", respond(200, "application/json", string(badID)), "edge ID"},
		{"same version", respond(200, "application/json", string(same)), "already has"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeCP(t, tt.handler)
			src := newTestSource(t, srv, "", time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			f, err := src.NextFeed(ctx, FeedVersion{Epoch: "e1", Seq: 1})
			if tt.wantErr == "" {
				if err != nil || f.Seq != 2 || f.Down[0] != "nd_a" {
					t.Fatalf("NextFeed = %+v, %v", f, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || ctx.Err() != nil {
				t.Fatalf("NextFeed = %v, want prompt error containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestHTTPSourceNextFeedPacingAndCancel(t *testing.T) {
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
	h.PublishFeed(testFeed("e1", 1))
	src := newTestSource(t, srv, "", 100*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := src.NextFeed(ctx, FeedVersion{Epoch: "e1", Seq: 1})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("NextFeed = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("NextFeed overran its deadline: %v", d)
	}
	if n := polls.Load(); n < 1 || n > 5 {
		t.Fatalf("%d feed polls in 250ms with 100ms spacing", n)
	}
}

func TestHTTPSourceSetToken(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken}, nil)
	h.Publish(testConfig("e1", 1, "a"))
	h.PublishFeed(testFeed("e1", 1))
	src := newTestSource(t, srv, "old", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := src.Next(ctx, Version{}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("Next with the old token = %v, want 401", err)
	}
	src.SetToken(testToken)
	if _, err := src.Next(ctx, Version{}); err != nil {
		t.Fatalf("Next after SetToken: %v", err)
	}
	if _, err := src.NextFeed(ctx, FeedVersion{}); err != nil {
		t.Fatalf("NextFeed after SetToken: %v", err)
	}
}

func TestRoundTripNextFeed(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.PublishFeed(testFeed("e1", 4, "nd_a"))
	fs, ok := RoundTrip(h).(FeedSource)
	if !ok {
		t.Fatal("RoundTrip result must implement FeedSource")
	}
	f, err := fs.NextFeed(context.Background(), FeedVersion{})
	if err != nil || f.Seq != 4 || !reflect.DeepEqual(f.Down, []string{"nd_a"}) {
		t.Fatalf("NextFeed = %+v, %v", f, err)
	}

	// A source without feeds never delivers one.
	noFeed := RoundTrip(NewFileSource(t.TempDir()+"/none.json", time.Hour)).(FeedSource)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := noFeed.NextFeed(ctx, FeedVersion{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("NextFeed without a feed source = %v, want deadline exceeded", err)
	}
}

// ---- per-edge authorization -------------------------------------------------

func TestHubAuthorizePerEdge(t *testing.T) {
	tokens := map[string]string{"tok-a": "nd_a", "tok-b": "nd_b"}
	authz := func(token, edgeID string) bool { return tokens[token] == edgeID && edgeID != "" }
	tests := []struct {
		name   string
		path   string
		auth   string
		edgeID string
		want   int
	}{
		{"poll ok", PollPath, "Bearer tok-a", "nd_a", 200},
		{"poll other node's token", PollPath, "Bearer tok-b", "nd_a", 401},
		{"poll unknown token", PollPath, "Bearer nope", "nd_a", 401},
		{"poll shared token ignored", PollPath, "Bearer " + testToken, "nd_a", 401},
		{"poll no token", PollPath, "", "nd_a", 401},
		{"poll empty bearer", PollPath, "Bearer ", "nd_a", 401},
		{"feed ok", FeedPath, "Bearer tok-b", "nd_b", 200},
		{"feed wrong edge", FeedPath, "Bearer tok-b", "nd_a", 401},
		{"feed no token", FeedPath, "", "nd_b", 401},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, srv := startHub(t, HubOptions{EdgeToken: testToken, Authorize: authz}, nil)
			h.Publish(testConfig("e1", 1, "a"))
			h.PublishFeed(testFeed("e1", 1))
			body := `{"edge_id":"` + tt.edgeID + `","status":{"edge_id":"` + tt.edgeID + `"}}`
			req, err := http.NewRequest(http.MethodPost, srv.URL+tt.path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept-Encoding", "gzip")
			if tt.auth != "" {
				req.Header.Set("Authorization", tt.auth)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			drainClose(resp.Body)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			if tt.want == 401 {
				if resp.Header.Get("WWW-Authenticate") == "" {
					t.Error("401 without WWW-Authenticate")
				}
				if len(h.Edges()) != 0 {
					t.Error("unauthorized request recorded a status")
				}
			}
		})
	}
}

func TestHubAuthorizeHTTPSource(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	authz := func(token, edgeID string) bool {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, token+"|"+edgeID)
		return token == "node-token" && edgeID == "edge-1"
	}
	h := NewHub(HubOptions{Logger: quietLogger(), Authorize: authz})
	srv := httptest.NewServer(h.Handler())
	t.Cleanup(srv.Close)
	h.Publish(testConfig("e1", 1, "a"))
	src := newTestSource(t, srv, "node-token", time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := src.Next(ctx, Version{}); err != nil {
		t.Fatalf("Next: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Once when the request arrives and once before the config is written.
	if len(calls) != 2 || calls[0] != "node-token|edge-1" || calls[1] != calls[0] {
		t.Fatalf("Authorize calls = %v", calls)
	}
}

// An edge revoked while its long poll is held (disabling a node is itself
// a store write, whose publish wakes the poll) must not receive what the
// wake-up would deliver.
func TestHubReauthorizesAfterWait(t *testing.T) {
	tests := []struct {
		name string
		path string
		have string
		next func(h *Hub)
	}{
		{"poll", PollPath, `{"epoch":"e1","rev":1}`, func(h *Hub) { h.Publish(testConfig("e1", 2, "b")) }},
		{"feed", FeedPath, `{"epoch":"e1","seq":1}`, func(h *Hub) { h.PublishFeed(testFeed("e1", 2, "nd_x")) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var allowed atomic.Bool
			allowed.Store(true)
			authz := func(token, edgeID string) bool { return allowed.Load() && token == "tok-a" && edgeID == "nd_a" }
			h, srv := startHub(t, HubOptions{Authorize: authz}, nil)
			h.Publish(testConfig("e1", 1, "a"))
			h.PublishFeed(testFeed("e1", 1))
			ch := async(func() (*http.Response, error) {
				body := `{"edge_id":"nd_a","have":` + tt.have + `,"wait_ms":10000}`
				req, err := http.NewRequest(http.MethodPost, srv.URL+tt.path, strings.NewReader(body))
				if err != nil {
					return nil, err
				}
				req.Header.Set("Authorization", "Bearer tok-a")
				resp, err := srv.Client().Do(req)
				if err == nil {
					drainClose(resp.Body)
				}
				return resp, err
			})
			assertPending(t, ch) // held: nothing newer yet
			allowed.Store(false) // the node is revoked...
			tt.next(h)           // ...and the write's publish wakes the poll
			r := await(t, ch, 5*time.Second)
			if r.err != nil {
				t.Fatal(r.err)
			}
			if r.v.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 for an edge revoked during the wait", r.v.StatusCode)
			}
		})
	}
}
