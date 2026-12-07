package cache

import (
	"context"
	"io"
	"log"
	"net"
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

func TestStaleWhileRevalidateSingleBackgroundRefresh(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Minute)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10"))
	expect(t, h.do("GET", "http://example.com/swr"), 200, StatusMiss, "v1")
	h.clock.Advance(20 * time.Second) // expired 10s ago, within the 60s window

	release := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		reqctx.From(r.Context()).PoolID = "bg-pool" // must not touch the visitor's Info
		<-release
		respond(200, "v2", "Cache-Control", "max-age=10")(w, r)
	})
	var infos []*reqctx.Info
	for i := 0; i < 5; i++ {
		res := h.do("GET", "http://example.com/swr")
		expect(t, res, 200, StatusStale, "v1")
		if res.Header().Get("Age") != "20" {
			t.Errorf("stale Age = %q", res.Header().Get("Age"))
		}
		infos = append(infos, res.info)
	}
	waitFor(t, "background request", func() bool { return h.origin.count() == 2 })
	close(release)
	h.rt.bg.Wait()
	if h.origin.count() != 2 {
		t.Fatalf("origin hits = %d, want 2 (one background refresh)", h.origin.count())
	}
	bg := h.origin.last()
	if bg.method != "GET" || bg.info.ID != "rid-swr" || bg.info.ZoneID != testZone {
		t.Errorf("background request: %s %+v", bg.method, bg.info)
	}
	for _, info := range infos {
		if info.PoolID != "" {
			t.Error("background fetch wrote to the visitor's Info")
		}
	}
	expect(t, h.do("GET", "http://example.com/swr"), 200, StatusHit, "v2")
	if s := h.rt.Stats(); s.Stale != 5 || s.Stores != 2 || s.Errors != 0 {
		t.Errorf("stats = %+v", s)
	}

	// Past the window, revalidation is synchronous.
	h.clock.Advance(80 * time.Second)
	h.origin.set(respond(200, "v3", "Cache-Control", "max-age=10"))
	expect(t, h.do("GET", "http://example.com/swr"), 200, StatusExpired, "v3")
}

func TestStaleWhileRevalidateOutcomes(t *testing.T) {
	tests := []struct {
		name       string
		bg         http.HandlerFunc
		thenStatus string // next request after the background refresh
		thenBody   string
	}{
		{"304 refreshes", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("If-None-Match") != `"e1"` {
				t.Errorf("background request not conditional: %v", r.Header)
			}
			w.Header().Set("Cache-Control", "max-age=100")
			w.WriteHeader(304)
		}, StatusHit, "v1"},
		{"origin error keeps entry", respond(503, "down"), StatusStale, "v1"},
		{"uncacheable response drops entry", respond(200, "private", "Cache-Control", "private"), StatusMiss, "next"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
			h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10", "ETag", `"e1"`))
			h.do("GET", "http://example.com/o")
			h.clock.Advance(20 * time.Second)
			h.origin.set(tt.bg)
			expect(t, h.do("GET", "http://example.com/o"), 200, StatusStale, "v1")
			h.rt.bg.Wait()
			h.origin.set(respond(200, "next", "Cache-Control", "max-age=10"))
			res := h.do("GET", "http://example.com/o")
			if res.status() != tt.thenStatus || res.Body.String() != tt.thenBody {
				t.Errorf("then: %s %q, want %s %q", res.status(), res.Body.String(), tt.thenStatus, tt.thenBody)
			}
			h.rt.bg.Wait()
		})
	}
}

func TestStaleWhileRevalidateFromHeadUsesGet(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/hd")
	h.clock.Advance(20 * time.Second)
	h.origin.set(respond(200, "v2", "Cache-Control", "max-age=10"))
	expect(t, h.do("HEAD", "http://example.com/hd"), 200, StatusStale, "")
	h.rt.bg.Wait()
	if got := h.origin.last().method; got != "GET" {
		t.Errorf("background method %s", got)
	}
	expect(t, h.do("GET", "http://example.com/hd"), 200, StatusHit, "v2")
}

func TestStaleDisabledByMustRevalidate(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour), StaleIfError: dur(time.Hour)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10, must-revalidate"))
	h.do("GET", "http://example.com/mr")
	h.clock.Advance(20 * time.Second)
	h.origin.set(respond(503, "down"))
	expect(t, h.do("GET", "http://example.com/mr"), 503, StatusExpired, "down")
}

func TestStaleIfErrorStatuses(t *testing.T) {
	for _, code := range []int{500, 502, 503, 504} {
		h := newHarness(t, &edgeconfig.Cache{StaleIfError: dur(time.Hour)})
		h.origin.set(respond(200, "good", "Cache-Control", "max-age=10"))
		h.do("GET", "http://example.com/e")
		h.clock.Advance(20 * time.Second)
		h.origin.set(respond(code, "broken"))
		expect(t, h.do("GET", "http://example.com/e"), 200, StatusStale, "good")
		// Beyond the window the error passes through.
		h.clock.Advance(2 * time.Hour)
		expect(t, h.do("GET", "http://example.com/e"), code, StatusExpired, "broken")
		if s := h.rt.Stats(); s.Stale != 1 || s.Expired != 1 {
			t.Errorf("%d: stats %+v", code, s)
		}
	}
	// A 404 is an answer, not a failure: no stale.
	h := newHarness(t, &edgeconfig.Cache{StaleIfError: dur(time.Hour)})
	h.origin.set(respond(200, "good", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/e")
	h.clock.Advance(20 * time.Second)
	h.origin.set(respond(404, "gone"))
	expect(t, h.do("GET", "http://example.com/e"), 404, StatusExpired, "gone")
}

func TestStaleIfErrorResponseDirective(t *testing.T) {
	h := newHarness(t, defaultCache()) // no zone setting: the response's directive applies
	h.origin.set(respond(200, "good", "Cache-Control", "max-age=10, stale-if-error=60"))
	h.do("GET", "http://example.com/d")
	h.clock.Advance(30 * time.Second)
	h.origin.set(respond(502, "bad"))
	expect(t, h.do("GET", "http://example.com/d"), 200, StatusStale, "good")
	h.clock.Advance(60 * time.Second)
	expect(t, h.do("GET", "http://example.com/d"), 502, StatusExpired, "bad")
}

// closedAddr returns a loopback address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func TestStaleIfErrorOnTransportError(t *testing.T) {
	good := httptest.NewServer(respond(200, "from-origin", "Cache-Control", "max-age=10"))
	defer good.Close()
	proxyTo := func(raw string) *httputil.ReverseProxy {
		u, _ := url.Parse(raw)
		rp := httputil.NewSingleHostReverseProxy(u)
		rp.ErrorLog = log.New(io.Discard, "", 0)
		return rp
	}
	var broken atomic.Bool
	up, down := proxyTo(good.URL), proxyTo("http://"+closedAddr(t))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken.Load() {
			down.ServeHTTP(w, r)
			return
		}
		up.ServeHTTP(w, r)
	})

	clock := newClock()
	rt := NewRuntime(Options{Logger: quietLogger(), Now: clock.Now})
	view, err := rt.Build(testConfig(&edgeconfig.Cache{StaleIfError: dur(time.Hour)}))
	if err != nil {
		t.Fatal(err)
	}
	stage := view.Stage(next)
	expect(t, doReq(stage, "GET", "http://example.com/t"), 200, StatusMiss, "from-origin")
	clock.Advance(20 * time.Second)
	broken.Store(true)
	expect(t, doReq(stage, "GET", "http://example.com/t"), 200, StatusStale, "from-origin")
	// Without a stale entry, the transport error reaches the visitor.
	res := doReq(stage, "GET", "http://example.com/never-cached")
	if res.Code != http.StatusBadGateway || res.status() != StatusMiss {
		t.Errorf("uncached failure: %d %s", res.Code, res.status())
	}
}

func TestRevalidation304(t *testing.T) {
	h := newHarness(t, defaultCache())
	lm := "Mon, 02 Jan 2006 15:04:05 GMT"
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10", "ETag", `"e1"`, "Last-Modified", lm, "X-Version", "1"))
	h.do("GET", "http://example.com/r")
	h.clock.Advance(20 * time.Second)
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"e1"` && r.Header.Get("If-Modified-Since") == lm {
			w.Header().Set("Cache-Control", "max-age=30")
			w.Header().Set("X-Version", "2")
			w.Header().Set("Content-Length", "999") // must not replace the stored length
			w.WriteHeader(http.StatusNotModified)
			return
		}
		respond(200, "full")(w, r)
	})
	// The visitor's own validator is replaced by the entry's.
	res := h.do("GET", "http://example.com/r", withHeader("If-None-Match", `"visitor"`))
	expect(t, res, 200, StatusRevalidated, "v1")
	if got := h.origin.last().header.Values("If-None-Match"); len(got) != 1 || got[0] != `"e1"` {
		t.Errorf("origin If-None-Match = %q", got)
	}
	if res.Header().Get("X-Version") != "2" || res.Header().Get("Cache-Control") != "max-age=30" || res.Header().Get("Content-Length") != "2" {
		t.Errorf("merged header = %v", res.Header())
	}
	h.clock.Advance(25 * time.Second) // within the refreshed 30s
	expect(t, h.do("GET", "http://example.com/r"), 200, StatusHit, "v1")

	// A visitor's matching validator gets a 304 on revalidation too.
	h.clock.Advance(10 * time.Second)
	res = h.do("GET", "http://example.com/r", withHeader("If-None-Match", `"e1"`))
	expect(t, res, 304, StatusRevalidated, "")
	if s := h.rt.Stats(); s.Revalidated != 2 || s.Hits != 1 {
		t.Errorf("stats = %+v", s)
	}
}

func TestRevalidation304NoLongerStorable(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10", "ETag", `"e1"`))
	h.do("GET", "http://example.com/r")
	h.clock.Advance(20 * time.Second)
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=1")
		w.WriteHeader(http.StatusNotModified)
	})
	res := h.do("GET", "http://example.com/r")
	expect(t, res, 200, StatusRevalidated, "v1")
	if res.Header().Get("Set-Cookie") != "session=1" {
		t.Error("Set-Cookie of the 304 not passed to the visitor")
	}
	if h.rt.store.Len() != 0 {
		t.Error("entry kept although its refreshed form is not storable")
	}
}

func TestRevalidationWithoutValidatorsForwardsVisitorConditionals(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/nv")
	h.clock.Advance(20 * time.Second)
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"mine"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		respond(200, "v2", "Cache-Control", "max-age=10")(w, r)
	})
	// The origin's 304 answers the visitor's validator, not the entry.
	res := h.do("GET", "http://example.com/nv", withHeader("If-None-Match", `"mine"`))
	expect(t, res, 304, StatusExpired, "")
	expect(t, h.do("GET", "http://example.com/nv"), 200, StatusExpired, "v2")
}

func TestRequestCollapsing(t *testing.T) {
	h := newHarness(t, defaultCache())
	release := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		<-release
		respond(200, "shared", "Cache-Control", "max-age=60")(w, r)
	})
	const n = 10
	results := make([]result, n)
	var wg sync.WaitGroup
	run := func(i int) {
		defer wg.Done()
		results[i] = doReq(h.h, "GET", "http://example.com/c")
	}
	wg.Add(1)
	go run(0)
	waitFor(t, "leader at origin", func() bool { return h.origin.count() == 1 })
	for i := 1; i < n; i++ {
		wg.Add(1)
		go run(i)
	}
	key := "z1|http|example.com|/c||ae=identity"
	waitFor(t, "followers waiting", func() bool { return h.rt.flights.waiting(key) == n-1 })
	close(release)
	wg.Wait()

	if h.origin.count() != 1 {
		t.Fatalf("origin hits = %d, want 1", h.origin.count())
	}
	statuses := map[string]int{}
	for _, res := range results {
		if res.Code != 200 || res.Body.String() != "shared" {
			t.Errorf("result %d %q", res.Code, res.Body.String())
		}
		statuses[res.status()]++
	}
	if statuses[StatusMiss] != 1 || statuses[StatusHit] != n-1 {
		t.Errorf("statuses = %v", statuses)
	}
	if s := h.rt.Stats(); s.Collapsed != n-1 || s.Misses != 1 {
		t.Errorf("stats = %+v", s)
	}
	if h.rt.flights.m[key] != nil {
		t.Error("flight not removed")
	}
}

func TestCollapsingUncacheableReleasesEarly(t *testing.T) {
	h := newHarness(t, defaultCache())
	var calls atomic.Int32
	leaderBody := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private")
		w.WriteHeader(200)
		if calls.Add(1) == 1 {
			w.(http.Flusher).Flush()
			<-leaderBody // the leader's body is slow
		}
		_, _ = io.WriteString(w, "mine")
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); doReq(h.h, "GET", "http://example.com/u") }()
	waitFor(t, "leader at origin", func() bool { return calls.Load() == 1 })
	// The leader already knows the response is not cacheable: later requests
	// neither wait for it nor for each other.
	for i := 0; i < 3; i++ {
		expect(t, h.do("GET", "http://example.com/u"), 200, StatusMiss, "mine")
	}
	close(leaderBody)
	wg.Wait()
	if calls.Load() != 4 || h.rt.Stats().Collapsed != 0 {
		t.Errorf("calls %d stats %+v", calls.Load(), h.rt.Stats())
	}
	key := "z1|http|example.com|/u||ae=identity"
	if f, _ := h.rt.flights.join(key, h.clock.Now(), time.Second); f != nil {
		t.Error("uncacheable key still collapses")
	}
	h.clock.Advance(noCollapseTTL + time.Second)
	f, leader := h.rt.flights.join(key, h.clock.Now(), time.Second)
	if f == nil || !leader {
		t.Error("no-collapse memo did not expire")
	}
	h.rt.flights.finish(key, f, outcomeNone, h.clock.Now())
}

func TestCollapseTimeoutAndStuckLeader(t *testing.T) {
	h := newHarness(t, defaultCache(), func(o *Options) { o.CollapseTimeout = 30 * time.Millisecond })
	var calls atomic.Int32
	stuck := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			<-stuck
			respond(200, "leader", "Cache-Control", "max-age=60")(w, r)
			return
		}
		respond(200, "own", "Cache-Control", "no-store")(w, r) // keeps the key uncached
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); doReq(h.h, "GET", "http://example.com/slow") }()
	waitFor(t, "leader at origin", func() bool { return calls.Load() == 1 })
	key := "z1|http|example.com|/slow||ae=identity"
	h.rt.flights.mu.Lock()
	stuckFlight := h.rt.flights.m[key]
	h.rt.flights.mu.Unlock()

	// A follower gives up at the flight's deadline and fetches on its own.
	expect(t, h.do("GET", "http://example.com/slow"), 200, StatusMiss, "own")
	if !time.Now().After(stuckFlight.deadline) {
		t.Error("follower returned before the deadline")
	}
	// After the deadline nobody waits on the stuck flight: the next request
	// leads a new one.
	expect(t, h.do("GET", "http://example.com/slow"), 200, StatusMiss, "own")
	h.rt.flights.mu.Lock()
	cur := h.rt.flights.m[key]
	h.rt.flights.mu.Unlock()
	if cur == stuckFlight {
		t.Error("overdue flight was not replaced")
	}
	close(stuck)
	wg.Wait()
	if calls.Load() != 3 {
		t.Errorf("origin calls = %d, want 3", calls.Load())
	}
}

func TestCollapseFollowerVisitorGone(t *testing.T) {
	h := newHarness(t, defaultCache())
	stuck := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		<-stuck
		respond(200, "late", "Cache-Control", "max-age=60")(w, r)
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); doReq(h.h, "GET", "http://example.com/gone") }()
	waitFor(t, "leader at origin", func() bool { return h.origin.count() == 1 })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result)
	go func() {
		done <- doReq(h.h, "GET", "http://example.com/gone", func(r *http.Request, _ *reqctx.Info) {
			*r = *r.WithContext(ctx)
		})
	}()
	key := "z1|http|example.com|/gone||ae=identity"
	waitFor(t, "follower waiting", func() bool { return h.rt.flights.waiting(key) == 1 })
	cancel()
	res := <-done
	if res.info.EdgeError != edgeErrClientClosed || res.Body.Len() != 0 || res.info.CacheStatus != "" {
		t.Errorf("gone visitor: edge error %q body %q status %q", res.info.EdgeError, res.Body.String(), res.info.CacheStatus)
	}
	close(stuck)
	wg.Wait()
	if h.origin.count() != 1 {
		t.Errorf("origin hits = %d", h.origin.count())
	}
}

// notifyWriter signals when the visitor has received bytes.
type notifyWriter struct {
	*httptest.ResponseRecorder
	got chan struct{}
	n   int
}

func (w *notifyWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(b)
	if w.n++; w.n == 1 {
		close(w.got)
	}
	return n, err
}

func TestMaxObjectSizeStreamsWithoutStoring(t *testing.T) {
	const limit = 10
	t.Run("declared length too large", func(t *testing.T) {
		h := newHarness(t, &edgeconfig.Cache{MaxObjectSize: limit})
		body := strings.Repeat("x", 20)
		h.origin.set(respond(200, body, "Cache-Control", "max-age=60", "Content-Length", "20"))
		expect(t, h.do("GET", "http://example.com/big"), 200, StatusMiss, body)
		expect(t, h.do("GET", "http://example.com/big"), 200, StatusMiss, body)
	})
	t.Run("streamed body outgrows the limit", func(t *testing.T) {
		h := newHarness(t, &edgeconfig.Cache{MaxObjectSize: limit})
		w := &notifyWriter{ResponseRecorder: httptest.NewRecorder(), got: make(chan struct{})}
		h.origin.set(func(ow http.ResponseWriter, r *http.Request) {
			ow.Header().Set("Cache-Control", "max-age=60")
			_, _ = io.WriteString(ow, "0123456")
			ow.(http.Flusher).Flush()
			select { // the visitor must get the first chunk before the origin finishes
			case <-w.got:
			case <-time.After(5 * time.Second):
				t.Error("first chunk not streamed to the visitor")
			}
			_, _ = io.WriteString(ow, "789abcdef")
		})
		r := httptest.NewRequest("GET", "http://example.com/stream", nil)
		info := &reqctx.Info{ZoneID: testZone}
		h.h.ServeHTTP(w, r.WithContext(reqctx.With(r.Context(), info)))
		if w.Body.String() != "0123456789abcdef" || info.CacheStatus != StatusMiss {
			t.Errorf("visitor got %q (%s)", w.Body.String(), info.CacheStatus)
		}
		if h.rt.store.Len() != 0 || h.rt.buffered.Load() != 0 {
			t.Errorf("stored %d, buffered %d", h.rt.store.Len(), h.rt.buffered.Load())
		}
	})
	t.Run("exactly the limit is stored", func(t *testing.T) {
		h := newHarness(t, &edgeconfig.Cache{MaxObjectSize: limit})
		h.origin.set(respond(200, "0123456789", "Cache-Control", "max-age=60"))
		h.do("GET", "http://example.com/fit")
		expect(t, h.do("GET", "http://example.com/fit"), 200, StatusHit, "0123456789")
	})
	t.Run("truncated body is not stored", func(t *testing.T) {
		h := newHarness(t, defaultCache())
		h.origin.set(respond(200, "short", "Cache-Control", "max-age=60", "Content-Length", "50"))
		h.do("GET", "http://example.com/trunc")
		if h.rt.store.Len() != 0 {
			t.Error("body shorter than Content-Length stored")
		}
	})
}

func TestBufferBudget(t *testing.T) {
	h := newHarness(t, defaultCache(), func(o *Options) { o.MaxBufferedBytes = 8 << 10 })
	body := strings.Repeat("b", 10<<10)
	h.origin.set(respond(200, body, "Cache-Control", "max-age=60"))
	expect(t, h.do("GET", "http://example.com/budget"), 200, StatusMiss, body)
	if h.rt.store.Len() != 0 || h.rt.buffered.Load() != 0 {
		t.Errorf("stored %d, buffered %d", h.rt.store.Len(), h.rt.buffered.Load())
	}
	small := strings.Repeat("s", 1<<10)
	h.origin.set(respond(200, small, "Cache-Control", "max-age=60"))
	h.do("GET", "http://example.com/small")
	expect(t, h.do("GET", "http://example.com/small"), 200, StatusHit, small)
	if h.rt.buffered.Load() != 0 {
		t.Errorf("budget leaked: %d", h.rt.buffered.Load())
	}
}

// faultyStorage panics on selected operations.
type faultyStorage struct {
	Storage
	get, set, del atomic.Bool
}

func (s *faultyStorage) Get(k string) (*Entry, bool) {
	if s.get.Load() {
		panic("disk on fire")
	}
	return s.Storage.Get(k)
}

func (s *faultyStorage) Set(k string, e *Entry) {
	if s.set.Load() {
		panic("disk full")
	}
	s.Storage.Set(k, e)
}

func (s *faultyStorage) Delete(k string) {
	if s.del.Load() {
		panic("disk gone")
	}
	s.Storage.Delete(k)
}

func TestStoragePanicBypassesToOrigin(t *testing.T) {
	fs := &faultyStorage{Storage: NewMemoryStorage(1 << 20)}
	h := newHarness(t, defaultCache(), func(o *Options) { o.Storage = fs })

	fs.get.Store(true)
	expect(t, h.do("GET", "http://example.com/p"), 200, StatusBypass, "origin")
	if s := h.rt.Stats(); s.Errors != 1 || s.Bypass != 1 {
		t.Errorf("after get panic: %+v", s)
	}
	fs.get.Store(false)

	fs.set.Store(true)
	expect(t, h.do("GET", "http://example.com/p"), 200, StatusMiss, "origin")
	if s := h.rt.Stats(); s.Errors != 2 || s.Stores != 0 {
		t.Errorf("after set panic: %+v", s)
	}
	fs.set.Store(false)

	h.do("GET", "http://example.com/p")
	fs.del.Store(true)
	h.origin.set(respond(200, "posted"))
	expect(t, h.do("POST", "http://example.com/p"), 200, "", "posted")
	if s := h.rt.Stats(); s.Errors < 3 {
		t.Errorf("after delete panic: %+v", s)
	}
	// The view that served the requests counts the same errors.
	if vs, s := h.view.Stats(), h.rt.Stats(); vs.Errors != s.Errors {
		t.Errorf("view errors %d, runtime errors %d", vs.Errors, s.Errors)
	}
}

func TestInternalPanicBypasses(t *testing.T) {
	// A fault in the cache's own code (here: the clock) before anything was
	// sent becomes a bypass to origin, counted as an error.
	var fail atomic.Bool
	clock := newClock()
	h := newHarness(t, defaultCache(), func(o *Options) {
		o.Now = func() time.Time {
			if fail.Load() {
				panic("clock broke")
			}
			return clock.Now()
		}
	})
	fail.Store(true)
	expect(t, h.do("GET", "http://example.com/c"), 200, StatusBypass, "origin")
	if s := h.rt.Stats(); s.Errors != 1 || s.Bypass != 1 {
		t.Errorf("stats = %+v", s)
	}
	if vs := h.view.Stats(); vs.Errors != 1 {
		t.Errorf("view stats = %+v", vs)
	}
	// A POST that has not been forwarded yet is forwarded once.
	h.origin.set(respond(201, "created"))
	expect(t, h.do("POST", "http://example.com/c"), 201, StatusBypass, "created")
	if h.origin.count() != 2 {
		t.Errorf("origin hits = %d, want 2", h.origin.count())
	}
	fail.Store(false)
	h.origin.set(respond(200, "ok", "Cache-Control", "max-age=60"))
	expect(t, h.do("GET", "http://example.com/c"), 200, StatusMiss, "ok")
}

func TestLaterStagePanicsPropagate(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		opts   []reqOpt
	}{
		{"miss", "GET", nil},
		{"bypass", "GET", []reqOpt{withDirective(reqctx.CacheDirective{Bypass: true})}},
		{"post", "POST", nil},
		{"head", "HEAD", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(func(http.ResponseWriter, *http.Request) { panic("origin boom") })
			func() {
				defer func() {
					if p := recover(); p != "origin boom" {
						t.Errorf("recovered %v, want the original panic", p)
					}
				}()
				h.do(tc.method, "http://example.com/boom", tc.opts...)
				t.Error("panic swallowed")
			}()
			if s := h.rt.Stats(); s.Errors != 0 {
				t.Errorf("a later stage's panic counted as a cache error: %+v", s)
			}
			// The flight was released: a new request does not wait.
			h.origin.set(respond(200, "ok", "Cache-Control", "max-age=60"))
			if tc.method == "GET" && tc.opts == nil {
				expect(t, h.do("GET", "http://example.com/boom"), 200, StatusMiss, "ok")
			}
		})
	}
}

func TestBackgroundPanicContained(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/bp")
	h.clock.Advance(20 * time.Second)
	h.origin.set(func(http.ResponseWriter, *http.Request) { panic("bg boom") })
	expect(t, h.do("GET", "http://example.com/bp"), 200, StatusStale, "v1")
	// A swap while the revalidation runs: its fault is the old view's.
	old := h.view
	h.rebuild(&edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
	h.rt.bg.Wait()
	if s := h.rt.Stats(); s.Errors != 1 {
		t.Errorf("stats %+v", s)
	}
	if vs := old.Stats(); vs.Errors != 1 {
		t.Errorf("old view stats %+v, want 1 error", vs)
	}
	if vs := h.view.Stats(); vs.Errors != 0 {
		t.Errorf("new view stats %+v, want none", vs)
	}
	var nilView *View
	if nilView.Stats() != (ViewStats{}) {
		t.Error("nil view stats")
	}
	// The slot was released: another refresh can start.
	h.origin.set(respond(200, "v2", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/bp")
	h.rt.bg.Wait()
	expect(t, h.do("GET", "http://example.com/bp"), 200, StatusHit, "v2")
}

func TestBackgroundConcurrencyCap(t *testing.T) {
	rt := NewRuntime(Options{Logger: quietLogger()})
	for i := 0; i < maxBackground; i++ {
		if !rt.startBackground(string(rune('a' + i))) {
			t.Fatalf("slot %d refused", i)
		}
	}
	if rt.startBackground("over") {
		t.Error("cap not enforced")
	}
	if rt.startBackground("a") {
		t.Error("second refresh for one key")
	}
	for i := 0; i < maxBackground; i++ {
		rt.endBackground(string(rune('a' + i)))
	}
	rt.bg.Wait()
}

// Runtime.Wait (used at edge shutdown) returns once the background
// revalidations have finished, or when its context ends first.
func TestRuntimeWaitForBackground(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleWhileRevalidate: dur(time.Hour)})
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=10"))
	h.do("GET", "http://example.com/w")
	h.clock.Advance(20 * time.Second)
	release := make(chan struct{})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		<-release
		respond(200, "v2", "Cache-Control", "max-age=10")(w, r)
	})
	expect(t, h.do("GET", "http://example.com/w"), 200, StatusStale, "v1")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.rt.Wait(ctx); err == nil {
		t.Fatal("Wait returned before the background revalidation finished")
	}
	close(release)
	if err := h.rt.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	expect(t, h.do("GET", "http://example.com/w"), 200, StatusHit, "v2")
}
