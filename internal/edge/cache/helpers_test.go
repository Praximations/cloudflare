package cache

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const testZone = "z1"

// fakeClock is an injectable, manually advanced clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testConfig(c *edgeconfig.Cache) *edgeconfig.Config {
	return &edgeconfig.Config{
		Schema: edgeconfig.SchemaVersion,
		Rev:    7,
		Zones: []edgeconfig.Zone{
			{ID: testZone, Name: "example.com", Cache: c},
			{ID: "nocache", Name: "other.test"},
		},
	}
}

// origin is a "next" handler stub that records what reached it.
type origin struct {
	mu      sync.Mutex
	reqs    []recorded
	handler http.HandlerFunc
}

type recorded struct {
	method string
	uri    string
	header http.Header
	info   *reqctx.Info
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	o.reqs = append(o.reqs, recorded{method: r.Method, uri: r.URL.RequestURI(), header: r.Header.Clone(), info: reqctx.From(r.Context())})
	h := o.handler
	o.mu.Unlock()
	h(w, r)
}

func (o *origin) set(h http.HandlerFunc) {
	o.mu.Lock()
	o.handler = h
	o.mu.Unlock()
}

func (o *origin) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return len(o.reqs)
}

func (o *origin) last() recorded {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.reqs[len(o.reqs)-1]
}

// respond returns a handler answering status, body and header pairs. Like
// net/http, it sends no body to HEAD requests.
func respond(status int, body string, kv ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(kv); i += 2 {
			w.Header().Add(kv[i], kv[i+1])
		}
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, body)
		}
	}
}

type harness struct {
	t      *testing.T
	clock  *fakeClock
	rt     *Runtime
	view   *View
	origin *origin
	h      http.Handler
}

func newHarness(t *testing.T, zc *edgeconfig.Cache, mods ...func(*Options)) *harness {
	t.Helper()
	clock := newClock()
	o := Options{Logger: quietLogger(), Now: clock.Now, Storage: NewMemoryStorage(64 << 20)}
	for _, m := range mods {
		m(&o)
	}
	rt := NewRuntime(o)
	view, err := rt.Build(testConfig(zc))
	if err != nil {
		t.Fatal(err)
	}
	org := &origin{handler: respond(200, "origin", "Cache-Control", "max-age=60")}
	return &harness{t: t, clock: clock, rt: rt, view: view, origin: org, h: view.Stage(org)}
}

// rebuild swaps in a view built from a new zone config (same runtime).
func (h *harness) rebuild(zc *edgeconfig.Cache) {
	h.t.Helper()
	view, err := h.rt.Build(testConfig(zc))
	if err != nil {
		h.t.Fatal(err)
	}
	h.view, h.h = view, view.Stage(h.origin)
}

type result struct {
	*httptest.ResponseRecorder
	info *reqctx.Info
}

func (r result) status() string { return r.Header().Get(HeaderCacheStatus) }

type reqOpt func(r *http.Request, info *reqctx.Info)

func withHeader(k, v string) reqOpt {
	return func(r *http.Request, _ *reqctx.Info) { r.Header.Add(k, v) }
}

func withDirective(d reqctx.CacheDirective) reqOpt {
	return func(_ *http.Request, info *reqctx.Info) { info.Cache = &d }
}

func withZone(id string) reqOpt {
	return func(_ *http.Request, info *reqctx.Info) { info.ZoneID = id }
}

func (h *harness) do(method, target string, opts ...reqOpt) result {
	h.t.Helper()
	return doReq(h.h, method, target, opts...)
}

func doReq(handler http.Handler, method, target string, opts ...reqOpt) result {
	var body io.Reader
	r := httptest.NewRequest(method, target, body)
	info := &reqctx.Info{ID: "rid", ZoneID: testZone, Host: normalizeHost(r.Host)}
	for _, o := range opts {
		o(r, info)
	}
	r = r.WithContext(reqctx.With(r.Context(), info))
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return result{ResponseRecorder: w, info: info}
}

// expect checks status code, cache status and body of a result.
func expect(t *testing.T, res result, code int, cacheStatus, body string) {
	t.Helper()
	if res.Code != code {
		t.Errorf("code = %d, want %d (body %q)", res.Code, code, res.Body.String())
	}
	if got := res.status(); got != cacheStatus {
		t.Errorf("%s = %q, want %q", HeaderCacheStatus, got, cacheStatus)
	}
	if res.info.CacheStatus != cacheStatus {
		t.Errorf("Info.CacheStatus = %q, want %q", res.info.CacheStatus, cacheStatus)
	}
	if got := res.Body.String(); got != body {
		t.Errorf("body = %q, want %q", got, body)
	}
}

// waitFor polls cond until it holds or a generous deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// waiting returns how many requests wait on key's flight.
func (g *flightGroup) waiting(key string) int32 {
	g.mu.Lock()
	defer g.mu.Unlock()
	if f := g.m[key]; f != nil {
		return f.waiters.Load()
	}
	return 0
}

func defaultCache() *edgeconfig.Cache {
	return &edgeconfig.Cache{QueryString: "include"}
}

func dur(d time.Duration) edgeconfig.Duration { return edgeconfig.Duration(d) }
