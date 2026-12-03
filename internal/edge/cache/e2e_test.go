package cache

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestCollapsedFollowersServeStaleWhenLeaderFails(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleIfError: dur(time.Hour)})
	h.origin.set(respond(200, "good", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/f")
	h.clock.Advance(20 * time.Second)

	release := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		<-release
		respond(503, "down")(w, r)
	})
	const n = 5
	results := make([]result, n)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); results[0] = doReq(h.h, "GET", "http://example.com/f") }()
	waitFor(t, "leader at origin", func() bool { return h.origin.count() == 2 })
	for i := 1; i < n; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); results[i] = doReq(h.h, "GET", "http://example.com/f") }(i)
	}
	key := "z1|http|example.com|/f||ae=identity"
	waitFor(t, "followers waiting", func() bool { return h.rt.flights.waiting(key) == n-1 })
	close(release)
	wg.Wait()
	for _, res := range results {
		expect(t, res, 200, StatusStale, "good")
	}
	if h.origin.count() != 2 {
		t.Errorf("origin hits = %d, want 2: followers must not pile onto a failing origin", h.origin.count())
	}
	if s := h.rt.Stats(); s.Collapsed != n-1 || s.Stale != n {
		t.Errorf("stats = %+v", s)
	}
}

func TestBackgroundRefreshIgnoresVisitorValidators(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10")) // no validators
	h.do("GET", "http://example.com/bv")
	h.clock.Advance(20 * time.Second)
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
			w.WriteHeader(http.StatusNotModified) // would answer the visitor, not the entry
			return
		}
		respond(200, "v2", "Cache-Control", "max-age=10")(w, r)
	})
	expect(t, h.do("GET", "http://example.com/bv", withHeader("If-None-Match", `"browser"`),
		withHeader("If-Modified-Since", "Mon, 02 Jan 2006 15:04:05 GMT")), 200, StatusStale, "v1")
	h.rt.bg.Wait()
	expect(t, h.do("GET", "http://example.com/bv"), 200, StatusHit, "v2")
}

// failingWriter is a visitor connection that breaks after the first write.
type failingWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *failingWriter) Write(b []byte) (int, error) {
	if w.writes++; w.writes > 1 {
		return 0, errors.New("connection reset")
	}
	return w.ResponseRecorder.Write(b)
}

func TestClientWriteErrorAbandonsStore(t *testing.T) {
	h := newHarness(t, defaultCache())
	var gotErr error
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = io.WriteString(w, "part1")
		_, gotErr = io.WriteString(w, "part2")
	})
	r := httptest.NewRequest("GET", "http://example.com/cut", nil)
	info := &reqctx.Info{ZoneID: testZone}
	h.h.ServeHTTP(&failingWriter{ResponseRecorder: httptest.NewRecorder()}, r.WithContext(reqctx.With(r.Context(), info)))
	if gotErr == nil {
		t.Error("visitor write error not reported to the origin handler")
	}
	if h.rt.store.Len() != 0 || h.rt.buffered.Load() != 0 {
		t.Errorf("stored %d buffered %d after a broken visitor connection", h.rt.store.Len(), h.rt.buffered.Load())
	}
	expect(t, h.do("GET", "http://example.com/cut"), 200, StatusMiss, "part1part2")
}

// TestEndToEnd runs the stage inside a real HTTP server in front of a real
// origin reached through httputil.ReverseProxy.
func TestEndToEnd(t *testing.T) {
	var hits atomic.Int32
	big := strings.Repeat("B", 64<<10)
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/gz":
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Vary", "Accept-Encoding")
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				_, _ = io.WriteString(zw, "compressed")
				_ = zw.Close()
				return
			}
			_, _ = io.WriteString(w, "compressed")
		case "/big":
			w.Header().Set("Cache-Control", "max-age=60")
			for i := 0; i < 4; i++ { // chunked, flushed
				_, _ = io.WriteString(w, big[:16<<10])
				w.(http.Flusher).Flush()
			}
		default:
			w.Header().Set("Cache-Control", "public, max-age=60")
			w.Header().Set("Cache-Tag", "home")
			w.Header().Set("ETag", `"h1"`)
			_, _ = io.WriteString(w, "hello")
		}
	}))
	defer originSrv.Close()

	u, _ := url.Parse(originSrv.URL)
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ErrorLog = log.New(io.Discard, "", 0)
	rt := NewRuntime(Options{Logger: quietLogger()})
	view, err := rt.Build(testConfig(&edgeconfig.Cache{MaxObjectSize: 32 << 10}))
	if err != nil {
		t.Fatal(err)
	}
	stage := view.Stage(rp)
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqctx.Info{ID: "e2e", ZoneID: testZone, Host: "example.com"}
		stage.ServeHTTP(w, r.WithContext(reqctx.With(r.Context(), info)))
	}))
	defer edge.Close()

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	get := func(method, path string, hdr ...string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, edge.URL+path, nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}

	res, body := get("GET", "/")
	if body != "hello" || res.Header.Get(HeaderCacheStatus) != StatusMiss || res.Header.Get("Cache-Tag") != "" {
		t.Fatalf("miss: %q %v", body, res.Header)
	}
	res, body = get("GET", "/")
	if body != "hello" || res.Header.Get(HeaderCacheStatus) != StatusHit || res.ContentLength != 5 || res.Header.Get("Age") == "" {
		t.Fatalf("hit: %q %v", body, res.Header)
	}
	res, body = get("HEAD", "/")
	if body != "" || res.Header.Get(HeaderCacheStatus) != StatusHit || res.ContentLength != 5 {
		t.Fatalf("head: %q %d %v", body, res.ContentLength, res.Header)
	}
	res, _ = get("GET", "/", "If-None-Match", `"h1"`)
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional hit: %d", res.StatusCode)
	}

	res, body = get("GET", "/gz", "Accept-Encoding", "gzip, deflate")
	if res.Header.Get("Content-Encoding") != "gzip" || res.Header.Get(HeaderCacheStatus) != StatusMiss {
		t.Fatalf("gzip miss: %v", res.Header)
	}
	zr, err := gzip.NewReader(bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != "compressed" {
		t.Errorf("gunzipped %q", plain)
	}
	res, _ = get("GET", "/gz", "Accept-Encoding", "gzip")
	if res.Header.Get(HeaderCacheStatus) != StatusHit {
		t.Errorf("gzip variant not shared: %v", res.Header)
	}
	res, body = get("GET", "/gz")
	if res.Header.Get("Content-Encoding") != "" || body != "compressed" || res.Header.Get(HeaderCacheStatus) != StatusMiss {
		t.Errorf("identity variant: %q %v", body, res.Header)
	}

	for i := 0; i < 2; i++ {
		res, body = get("GET", "/big")
		if body != big[:64<<10] || res.Header.Get(HeaderCacheStatus) != StatusMiss {
			t.Fatalf("big %d: len %d %v", i, len(body), res.Header)
		}
	}
	if got := hits.Load(); got != 5 {
		t.Errorf("origin hits = %d, want 5", got)
	}
	if rt.buffered.Load() != 0 {
		t.Errorf("buffer budget leaked: %d", rt.buffered.Load())
	}
}
