package cache

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestPassThroughWithoutCache(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "o", "Cache-Control", "max-age=60", "Cache-Tag", "t"))
	for _, zone := range []string{"nocache", "unknown", ""} {
		for i := 0; i < 2; i++ {
			res := h.do("GET", "http://other.test/x", withZone(zone))
			expect(t, res, 200, "", "o")
			if res.Header().Get("Cache-Tag") != "t" {
				t.Error("untouched response lost Cache-Tag")
			}
		}
	}
	if h.origin.count() != 6 {
		t.Errorf("origin hits = %d, want 6", h.origin.count())
	}
	if s := h.rt.Stats(); s != (Stats{}) {
		t.Errorf("stats changed: %+v", s)
	}
}

func TestHitMissExpired(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "v1", "Cache-Control", "max-age=60", "Content-Type", "text/plain", "X-Edge-Request-ID", "origin-rid"))

	expect(t, h.do("GET", "http://example.com/a"), 200, StatusMiss, "v1")
	h.clock.Advance(30 * time.Second)
	res := h.do("GET", "http://example.com/a")
	expect(t, res, 200, StatusHit, "v1")
	if got := res.Header().Get("Age"); got != "30" {
		t.Errorf("Age = %q, want 30", got)
	}
	if got := res.Header().Get("Content-Length"); got != "2" {
		t.Errorf("Content-Length = %q", got)
	}
	if got := res.Header().Get("Content-Type"); got != "text/plain" {
		t.Errorf("Content-Type = %q", got)
	}
	if got := res.Header().Get(headerEdgeRequestID); got != "rid" {
		t.Errorf("hit carries request ID %q, want this request's", got)
	}
	if h.origin.count() != 1 {
		t.Fatalf("origin hits = %d, want 1", h.origin.count())
	}

	h.clock.Advance(31 * time.Second)
	h.origin.set(respond(200, "v2", "Cache-Control", "max-age=60"))
	expect(t, h.do("GET", "http://example.com/a"), 200, StatusExpired, "v2")
	expect(t, h.do("GET", "http://example.com/a"), 200, StatusHit, "v2")

	s := h.rt.Stats()
	if s.Hits != 2 || s.Misses != 1 || s.Expired != 1 || s.Stores != 2 || s.Errors != 0 {
		t.Errorf("stats = %+v", s)
	}
	// The stored entry holds no per-request headers.
	e, _ := h.rt.store.Get("z1|http|example.com|/a||")
	if e == nil || e.Header.Get(headerEdgeRequestID) != "" || e.Header.Get("Content-Length") != "" {
		t.Errorf("stored header = %v", e)
	}
}

func TestFreshnessSources(t *testing.T) {
	tests := []struct {
		name      string
		headers   func(now time.Time) []string
		freshFor  time.Duration // still HIT at freshFor-1s, EXPIRED at freshFor+1s
		notStored bool
	}{
		{name: "s-maxage beats max-age", headers: func(time.Time) []string { return []string{"Cache-Control", "max-age=100, s-maxage=10"} }, freshFor: 10 * time.Second},
		{name: "max-age beats Expires", headers: func(now time.Time) []string {
			return []string{"Cache-Control", "max-age=10", "Expires", now.Add(time.Hour).Format(http.TimeFormat)}
		}, freshFor: 10 * time.Second},
		{name: "Expires minus Date", headers: func(now time.Time) []string {
			return []string{"Expires", now.Add(20 * time.Second).Format(http.TimeFormat), "Date", now.Format(http.TimeFormat)}
		}, freshFor: 20 * time.Second},
		{name: "no explicit freshness", headers: func(time.Time) []string { return []string{"Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT"} }, notStored: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(respond(200, "x", tt.headers(h.clock.Now())...))
			expect(t, h.do("GET", "http://example.com/f"), 200, StatusMiss, "x")
			if tt.notStored {
				expect(t, h.do("GET", "http://example.com/f"), 200, StatusMiss, "x")
				return
			}
			h.clock.Advance(tt.freshFor - time.Second)
			expect(t, h.do("GET", "http://example.com/f"), 200, StatusHit, "x")
			h.clock.Advance(2 * time.Second)
			expect(t, h.do("GET", "http://example.com/f"), 200, StatusExpired, "x")
		})
	}
}

func TestNotStored(t *testing.T) {
	tests := []struct {
		name   string
		status int
		kv     []string
		dir    *reqctx.CacheDirective
	}{
		{"no-store", 200, []string{"Cache-Control", "max-age=60, no-store"}, nil},
		{"private", 200, []string{"Cache-Control", "private, max-age=60"}, nil},
		{"set-cookie", 200, []string{"Cache-Control", "max-age=60", "Set-Cookie", "s=1"}, nil},
		{"set-cookie with edge ttl", 200, []string{"Set-Cookie", "s=1"}, &reqctx.CacheDirective{EdgeTTL: time.Hour}},
		{"no-store with edge ttl", 200, []string{"Cache-Control", "no-store"}, &reqctx.CacheDirective{EdgeTTL: time.Hour}},
		{"vary cookie", 200, []string{"Cache-Control", "max-age=60", "Vary", "Cookie"}, nil},
		{"redirect 302", 302, []string{"Cache-Control", "max-age=60", "Location", "/x"}, nil},
		{"server error", 500, []string{"Cache-Control", "max-age=60"}, nil},
		{"edge error", 404, []string{"Cache-Control", "max-age=60", "X-Edge-Error", "no_route"}, nil},
		{"no freshness", 200, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(respond(tt.status, "b", tt.kv...))
			var opts []reqOpt
			if tt.dir != nil {
				opts = append(opts, withDirective(*tt.dir))
			}
			for i := 0; i < 2; i++ {
				res := h.do("GET", "http://example.com/n", opts...)
				expect(t, res, tt.status, StatusMiss, "b")
				for j := 0; j+1 < len(tt.kv); j += 2 {
					if res.Header().Get(tt.kv[j]) != tt.kv[j+1] {
						t.Errorf("%s not passed to the visitor", tt.kv[j])
					}
				}
			}
			if h.origin.count() != 2 || h.rt.store.Len() != 0 {
				t.Errorf("origin hits %d, stored %d; want 2, 0", h.origin.count(), h.rt.store.Len())
			}
		})
	}
}

func TestCacheableStatuses(t *testing.T) {
	for _, code := range []int{200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501} {
		h := newHarness(t, defaultCache())
		h.origin.set(respond(code, "", "Cache-Control", "max-age=60"))
		h.do("GET", "http://example.com/s")
		res := h.do("GET", "http://example.com/s")
		if res.Code != code || res.status() != StatusHit {
			t.Errorf("%d: got %d %s", code, res.Code, res.status())
		}
		if code == 204 && res.Header().Get("Content-Length") != "" {
			t.Error("204 hit carries Content-Length")
		}
	}
}

// noBodyWriter refuses every body write after a status that allows no
// body, an empty one included, as httptest.ResponseRecorder does since Go
// 1.27 and net/http's HTTP/2 server does (its HTTP/1 server accepts an
// empty write).
type noBodyWriter struct{ *httptest.ResponseRecorder }

func (w noBodyWriter) Write(b []byte) (int, error) {
	if w.Code == http.StatusNoContent || w.Code == http.StatusNotModified {
		return 0, http.ErrBodyNotAllowed
	}
	return w.ResponseRecorder.Write(b)
}

// An origin's empty write after a 204 is not a visitor error: the response
// is stored and the next request is a hit, whatever the visitor's writer
// says about empty writes.
func TestEmptyWriteIsNotAClientError(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusNoContent)
		if n, err := w.Write(nil); n != 0 || err != nil {
			t.Errorf("empty write = %d, %v; want 0, nil", n, err)
		}
	})
	do := func() (int, string) {
		r := httptest.NewRequest("GET", "http://example.com/e", nil)
		r = r.WithContext(reqctx.With(r.Context(), &reqctx.Info{ID: "rid", ZoneID: testZone, Host: "example.com"}))
		w := noBodyWriter{httptest.NewRecorder()}
		h.h.ServeHTTP(w, r)
		return w.Code, w.Header().Get(HeaderCacheStatus)
	}
	if code, st := do(); code != http.StatusNoContent || st != StatusMiss {
		t.Fatalf("first request: %d %s, want 204 MISS", code, st)
	}
	if code, st := do(); code != http.StatusNoContent || st != StatusHit {
		t.Fatalf("second request: %d %s, want 204 HIT (the 204 was not stored)", code, st)
	}
	if h.origin.count() != 1 {
		t.Fatalf("origin hits = %d, want 1", h.origin.count())
	}
}

// TestEmptyWriteBehindHTTP2Server: the same through a real HTTP/2
// server, whose response writer refuses an empty write after a 204 (review
// finding tc-completeness-3: on every Go version, not only under Go 1.27's
// httptest recorder).
func TestEmptyWriteBehindHTTP2Server(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.WriteHeader(http.StatusNoContent)
		_, _ = w.Write(nil)
	})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(reqctx.With(r.Context(), &reqctx.Info{ID: "rid", ZoneID: testZone, Host: "example.com"}))
		r.Host = "example.com"
		h.h.ServeHTTP(w, r)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	do := func() (int, string) {
		t.Helper()
		resp, err := srv.Client().Get(srv.URL + "/e")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("served over %s, want HTTP/2", resp.Proto)
		}
		return resp.StatusCode, resp.Header.Get(HeaderCacheStatus)
	}
	if code, st := do(); code != http.StatusNoContent || st != StatusMiss {
		t.Fatalf("first request: %d %s, want 204 MISS", code, st)
	}
	if code, st := do(); code != http.StatusNoContent || st != StatusHit {
		t.Fatalf("second request: %d %s, want 204 HIT (the 204 was not stored)", code, st)
	}
	if h.origin.count() != 1 {
		t.Fatalf("origin hits = %d, want 1", h.origin.count())
	}
}

func TestAuthorization(t *testing.T) {
	auth := withHeader("Authorization", "Bearer x")

	t.Run("not stored without public or s-maxage", func(t *testing.T) {
		h := newHarness(t, defaultCache())
		expect(t, h.do("GET", "http://example.com/p", auth), 200, StatusMiss, "origin")
		expect(t, h.do("GET", "http://example.com/p", auth), 200, StatusMiss, "origin")
		if h.rt.store.Len() != 0 {
			t.Error("stored a response to an authorized request")
		}
	})
	for _, cc := range []string{"public, max-age=60", "s-maxage=60"} {
		t.Run("stored with "+cc, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(respond(200, "pub", "Cache-Control", cc))
			expect(t, h.do("GET", "http://example.com/p", auth), 200, StatusMiss, "pub")
			expect(t, h.do("GET", "http://example.com/p", auth), 200, StatusHit, "pub")
			expect(t, h.do("GET", "http://example.com/p"), 200, StatusHit, "pub")
		})
	}
	t.Run("anonymous entry not served to authorized request", func(t *testing.T) {
		h := newHarness(t, defaultCache())
		expect(t, h.do("GET", "http://example.com/p"), 200, StatusMiss, "origin")
		h.origin.set(respond(200, "personal", "Cache-Control", "max-age=60"))
		expect(t, h.do("GET", "http://example.com/p", auth), 200, StatusMiss, "personal")
		expect(t, h.do("GET", "http://example.com/p"), 200, StatusHit, "origin")
	})
}

func TestVaryAcceptEncoding(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "gz")
			return
		}
		_, _ = io.WriteString(w, "plain")
	})
	gz := withHeader("Accept-Encoding", "gzip, deflate")
	expect(t, h.do("GET", "http://example.com/v", gz), 200, StatusMiss, "gz")
	if got := h.origin.last().header.Get("Accept-Encoding"); got != "gzip" {
		t.Errorf("origin saw Accept-Encoding %q, want normalised gzip", got)
	}
	expect(t, h.do("GET", "http://example.com/v", withHeader("Accept-Encoding", "gzip")), 200, StatusHit, "gz")
	expect(t, h.do("GET", "http://example.com/v", withHeader("Accept-Encoding", "gzip, br")), 200, StatusMiss, "gz")
	if got := h.origin.last().header.Get("Accept-Encoding"); got != "br, gzip" {
		t.Errorf("origin saw Accept-Encoding %q", got)
	}
	expect(t, h.do("GET", "http://example.com/v"), 200, StatusMiss, "plain")
	if got := h.origin.last().header.Get("Accept-Encoding"); got != "identity" {
		t.Errorf("origin saw Accept-Encoding %q", got)
	}
	res := h.do("GET", "http://example.com/v")
	expect(t, res, 200, StatusHit, "plain")
	if res.Header().Get("Vary") != "Accept-Encoding" {
		t.Error("Vary not kept for downstream caches")
	}
	if h.origin.count() != 3 || h.rt.store.Len() != 3 {
		t.Errorf("origin %d, stored %d; want 3, 3", h.origin.count(), h.rt.store.Len())
	}

	// A response that does not vary is shared by every bucket.
	h.origin.set(respond(200, "same", "Cache-Control", "max-age=60"))
	expect(t, h.do("GET", "http://example.com/same", gz), 200, StatusMiss, "same")
	expect(t, h.do("GET", "http://example.com/same"), 200, StatusHit, "same")
	expect(t, h.do("GET", "http://example.com/same", withHeader("Accept-Encoding", "br, gzip")), 200, StatusHit, "same")

	// When a URL starts varying, the plain entry is replaced by variants.
	h.clock.Advance(2 * time.Minute)
	h.origin.set(respond(200, "now-varies", "Cache-Control", "max-age=60", "Vary", "accept-encoding"))
	expect(t, h.do("GET", "http://example.com/same", gz), 200, StatusExpired, "now-varies")
	if _, ok := h.rt.store.Get("z1|http|example.com|/same||"); ok {
		t.Error("plain entry kept next to a variant")
	}
	expect(t, h.do("GET", "http://example.com/same"), 200, StatusMiss, "now-varies")
}

func TestHeadRequests(t *testing.T) {
	h := newHarness(t, defaultCache())
	// A HEAD miss is forwarded as HEAD and not stored.
	expect(t, h.do("HEAD", "http://example.com/h"), 200, StatusMiss, "")
	if got := h.origin.last().method; got != "HEAD" {
		t.Errorf("origin method %q", got)
	}
	if h.rt.store.Len() != 0 {
		t.Error("HEAD response stored")
	}
	// GET stores; HEAD is answered from the GET entry, without a body.
	expect(t, h.do("GET", "http://example.com/h"), 200, StatusMiss, "origin")
	res := h.do("HEAD", "http://example.com/h")
	expect(t, res, 200, StatusHit, "")
	if res.Header().Get("Content-Length") != "6" {
		t.Errorf("HEAD hit Content-Length = %q", res.Header().Get("Content-Length"))
	}
	if h.origin.count() != 2 {
		t.Errorf("origin hits = %d", h.origin.count())
	}
	// HEAD of an expired entry goes to the origin as HEAD.
	h.clock.Advance(2 * time.Minute)
	expect(t, h.do("HEAD", "http://example.com/h"), 200, StatusExpired, "")
	if got := h.origin.last().method; got != "HEAD" {
		t.Errorf("origin method %q", got)
	}
}

func TestUnsafeMethodInvalidation(t *testing.T) {
	h := newHarness(t, defaultCache())
	store := func(path string, opts ...reqOpt) {
		t.Helper()
		h.origin.set(respond(200, "cached", "Cache-Control", "max-age=60"))
		h.do("GET", "http://example.com"+path, opts...)
		if res := h.do("GET", "http://example.com"+path, opts...); res.status() != StatusHit {
			t.Fatalf("%s not cached", path)
		}
	}
	tests := []struct {
		method     string
		status     int
		invalidate bool
	}{
		{"POST", 200, true},
		{"PUT", 201, true},
		{"PATCH", 204, true},
		{"DELETE", 302, true},
		{"POST", 404, false},
		{"POST", 500, false},
		{"OPTIONS", 200, false},
	}
	for _, tt := range tests {
		store("/item?id=1")
		h.origin.set(respond(tt.status, "done", "Cache-Tag", "secret"))
		res := h.do(tt.method, "http://example.com/item?id=1")
		if res.Code != tt.status || res.status() != "" || res.info.CacheStatus != "" {
			t.Errorf("%s: code %d status %q", tt.method, res.Code, res.status())
		}
		if res.Header().Get("Cache-Tag") != "" {
			t.Errorf("%s: Cache-Tag leaked", tt.method)
		}
		got := h.do("GET", "http://example.com/item?id=1").status()
		if want := map[bool]string{true: StatusMiss, false: StatusHit}[tt.invalidate]; got != want {
			t.Errorf("%s %d: GET after = %s, want %s", tt.method, tt.status, got, want)
		}
	}

	// Variants are invalidated too.
	h.origin.set(respond(200, "gz", "Cache-Control", "max-age=60", "Vary", "Accept-Encoding"))
	gz := withHeader("Accept-Encoding", "gzip")
	h.do("GET", "http://example.com/var", gz)
	if h.do("GET", "http://example.com/var", gz).status() != StatusHit {
		t.Fatal("variant not cached")
	}
	h.origin.set(respond(200, "ok"))
	h.do("POST", "http://example.com/var")
	h.origin.set(respond(200, "gz", "Cache-Control", "max-age=60", "Vary", "Accept-Encoding"))
	if got := h.do("GET", "http://example.com/var", gz).status(); got != StatusMiss {
		t.Errorf("variant survived POST: %s", got)
	}
	if s := h.rt.Stats(); s.Bypass != 0 {
		t.Errorf("non-GET methods counted as bypass: %+v", s)
	}
}

func TestBrowserTTL(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "b", "Cache-Control", "max-age=60"))
	dir := withDirective(reqctx.CacheDirective{RuleID: "r1", BrowserTTL: time.Hour})
	for _, want := range []string{StatusMiss, StatusHit} {
		res := h.do("GET", "http://example.com/b", dir)
		expect(t, res, 200, want, "b")
		if got := res.Header().Get("Cache-Control"); got != "max-age=3600" {
			t.Errorf("%s: Cache-Control = %q", want, got)
		}
	}
	if e, _ := h.rt.store.Get("z1|http|example.com|/b||"); e.Header.Get("Cache-Control") != "max-age=60" {
		t.Error("BrowserTTL rewrote the stored header")
	}
	// Without the rule, the origin's value is served.
	if got := h.do("GET", "http://example.com/b").Header().Get("Cache-Control"); got != "max-age=60" {
		t.Errorf("Cache-Control without rule = %q", got)
	}
	// no-store responses keep their Cache-Control.
	h.origin.set(respond(200, "p", "Cache-Control", "no-store"))
	if got := h.do("GET", "http://example.com/ns", dir).Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("no-store rewritten to %q", got)
	}
}

func TestAgeHeader(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "a", "Cache-Control", "max-age=60", "Age", "10"))
	if got := h.do("GET", "http://example.com/age").Header().Get("Age"); got != "10" {
		t.Errorf("miss Age = %q", got)
	}
	h.clock.Advance(5 * time.Second)
	if got := h.do("GET", "http://example.com/age").Header().Get("Age"); got != "15" {
		t.Errorf("hit Age = %q, want 15", got)
	}
	h.clock.Advance(44 * time.Second)
	res := h.do("GET", "http://example.com/age")
	if res.status() != StatusHit || res.Header().Get("Age") != "59" {
		t.Errorf("at age 59: %s Age %q", res.status(), res.Header().Get("Age"))
	}
	h.clock.Advance(2 * time.Second) // age 61 > max-age 60
	if got := h.do("GET", "http://example.com/age").status(); got != StatusExpired {
		t.Errorf("past freshness: %s", got)
	}
}

func TestQueryKeying(t *testing.T) {
	tests := []struct {
		name        string
		mode        string
		dir         *reqctx.CacheDirective
		first, then string
		shared      bool
	}{
		{"include distinguishes order", "include", nil, "/q?b=2&a=1", "/q?a=1&b=2", false},
		{"sort shares order", "sort", nil, "/q?b=2&a=1", "/q?a=1&b=2", true},
		{"sort keeps values", "sort", nil, "/q?a=1", "/q?a=2", false},
		{"ignore shares everything", "ignore", nil, "/q?x=1", "/q?y=2", true},
		{"ignore-query rule", "include", &reqctx.CacheDirective{IgnoreQuery: true}, "/q?x=1", "/q", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, &edgeconfig.Cache{QueryString: tt.mode})
			var opts []reqOpt
			if tt.dir != nil {
				opts = append(opts, withDirective(*tt.dir))
			}
			h.do("GET", "http://example.com"+tt.first, opts...)
			got := h.do("GET", "http://example.com"+tt.then, opts...).status()
			if want := map[bool]string{true: StatusHit, false: StatusMiss}[tt.shared]; got != want {
				t.Errorf("second request %s, want %s", got, want)
			}
		})
	}
	// Schemes are separate keys.
	h := newHarness(t, defaultCache())
	h.do("GET", "http://example.com/s")
	tlsInfo := func(_ *http.Request, info *reqctx.Info) { info.TLS = true }
	if got := h.do("GET", "http://example.com/s", tlsInfo).status(); got != StatusMiss {
		t.Errorf("https shared the http entry: %s", got)
	}
}

func TestBypassCases(t *testing.T) {
	long := "/" + strings.Repeat("x", MaxKeyLen)
	tests := []struct {
		name   string
		target string
		opts   []reqOpt
	}{
		{"rule bypass", "/b", []reqOpt{withDirective(reqctx.CacheDirective{RuleID: "r9", Bypass: true})}},
		{"range", "/b", []reqOpt{withHeader("Range", "bytes=0-1")}},
		{"body", "/b", []reqOpt{func(r *http.Request, _ *reqctx.Info) { r.ContentLength = 3 }}},
		{"key too long", long, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(respond(200, "o", "Cache-Control", "max-age=60", "Cache-Tag", "t1"))
			for i := 0; i < 2; i++ {
				res := h.do("GET", "http://example.com"+tt.target, tt.opts...)
				expect(t, res, 200, StatusBypass, "o")
				if res.Header().Get("Cache-Tag") != "" {
					t.Error("Cache-Tag leaked on bypass")
				}
			}
			if h.origin.count() != 2 || h.rt.store.Len() != 0 || h.rt.Stats().Bypass != 2 {
				t.Errorf("origin %d stored %d stats %+v", h.origin.count(), h.rt.store.Len(), h.rt.Stats())
			}
		})
	}
	// A rule bypass is traced with its rule ID.
	h := newHarness(t, defaultCache())
	res := h.do("GET", "http://example.com/b", func(_ *http.Request, info *reqctx.Info) {
		info.EnableTrace()
		info.Cache = &reqctx.CacheDirective{RuleID: "r9", Bypass: true}
	})
	if tr := res.info.TraceEntries(); len(tr) == 0 || !strings.Contains(tr[0].Detail, "r9") {
		t.Errorf("trace = %+v", tr)
	}
}

func TestUpgradePassesThrough(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "ws", "Cache-Control", "max-age=60", "Cache-Tag", "t"))
	res := h.do("GET", "http://example.com/ws", withHeader("Upgrade", "websocket"))
	expect(t, res, 200, "", "ws")
	if h.rt.store.Len() != 0 {
		t.Error("upgrade response stored")
	}
}

func TestCacheTagsAndPurges(t *testing.T) {
	type tc struct {
		name   string
		target string
		cache  func(at time.Time) *edgeconfig.Cache
		purged bool
	}
	purge := func(kind string, values ...string) func(time.Time) *edgeconfig.Cache {
		return func(at time.Time) *edgeconfig.Cache {
			return &edgeconfig.Cache{Purges: []edgeconfig.Purge{{Kind: kind, Values: values, At: at}}}
		}
	}
	tests := []tc{
		{"url", "/p/1?x=1", purge("url", "example.com/p/1?x=1"), true},
		{"url other", "/p/1?x=1", purge("url", "example.com/p/1"), false},
		{"prefix", "/p/1?x=1", purge("prefix", "example.com/p/"), true},
		{"prefix other", "/p/1", purge("prefix", "example.com/q/"), false},
		{"tag", "/p/1", purge("tag", "PRODUCT-1"), true},
		{"tag other", "/p/1", purge("tag", "product-2"), false},
		{"host", "/p/1", purge("host", "example.com"), true},
		{"host other", "/p/1", purge("host", "www.example.com"), false},
		{"purge everything", "/p/1", func(at time.Time) *edgeconfig.Cache { return &edgeconfig.Cache{PurgedBefore: at} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, defaultCache())
			h.origin.set(respond(200, "tagged", "Cache-Control", "max-age=600", "Cache-Tag", "product-1, Shelf"))
			for _, want := range []string{StatusMiss, StatusHit} {
				res := h.do("GET", "http://example.com"+tt.target)
				expect(t, res, 200, want, "tagged")
				if res.Header().Get("Cache-Tag") != "" {
					t.Errorf("%s: Cache-Tag leaked to the visitor", want)
				}
			}
			h.clock.Advance(time.Second)
			h.rebuild(tt.cache(h.clock.Now()))
			h.clock.Advance(time.Second)
			want := StatusHit
			if tt.purged {
				want = StatusMiss
			}
			if got := h.do("GET", "http://example.com"+tt.target).status(); got != want {
				t.Errorf("after purge: %s, want %s", got, want)
			}
			// Stored again after the purge: a purge does not block later entries.
			if got := h.do("GET", "http://example.com"+tt.target).status(); got != StatusHit {
				t.Errorf("after refill: %s", got)
			}
		})
	}
}

func TestPurgedEntryNotUsedForRevalidationOrStale(t *testing.T) {
	h := newHarness(t, &edgeconfig.Cache{StaleIfError: dur(time.Hour), StaleWhileRevalidate: dur(time.Hour)})
	h.origin.set(respond(200, "old", "Cache-Control", "max-age=10", "ETag", `"e"`))
	h.do("GET", "http://example.com/x")
	h.clock.Advance(20 * time.Second)
	h.rebuild(&edgeconfig.Cache{StaleIfError: dur(time.Hour), StaleWhileRevalidate: dur(time.Hour), PurgedBefore: h.clock.Now()})
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			t.Error("purged entry used for revalidation")
		}
		respond(503, "down")(w, r)
	})
	expect(t, h.do("GET", "http://example.com/x"), 503, StatusMiss, "down")
	if h.rt.store.Len() != 0 {
		t.Error("purged entry not deleted")
	}
}

func TestClientConditionalOnHit(t *testing.T) {
	h := newHarness(t, defaultCache())
	lm := "Mon, 02 Jan 2006 15:04:05 GMT"
	h.origin.set(respond(200, "body", "Cache-Control", "max-age=60", "ETag", `"v1"`, "Last-Modified", lm, "Content-Type", "text/plain", "X-Custom", "c"))
	h.do("GET", "http://example.com/c")
	for _, opt := range []reqOpt{withHeader("If-None-Match", `W/"v1"`), withHeader("If-Modified-Since", lm)} {
		res := h.do("GET", "http://example.com/c", opt)
		expect(t, res, 304, StatusHit, "")
		hd := res.Header()
		if hd.Get("Etag") != `"v1"` || hd.Get("Cache-Control") != "max-age=60" || hd.Get("Age") == "" {
			t.Errorf("304 header = %v", hd)
		}
		if hd.Get("Content-Length") != "" || hd.Get("Content-Type") != "" || hd.Get("X-Custom") != "" {
			t.Errorf("304 carries representation fields: %v", hd)
		}
	}
	res := h.do("GET", "http://example.com/c", withHeader("If-None-Match", `"v0"`))
	expect(t, res, 200, StatusHit, "body")
}

func TestLRUEvictionThroughStage(t *testing.T) {
	probe := &Entry{Status: 200, Body: []byte("0123456789")}
	size := probe.Size() + 200 // header, URL and key overhead
	h := newHarness(t, defaultCache(), func(o *Options) { o.Storage = NewMemoryStorage(2 * size) })
	h.origin.set(respond(200, "0123456789", "Cache-Control", "max-age=60"))
	for _, p := range []string{"/1", "/2", "/3"} {
		expect(t, h.do("GET", "http://example.com"+p), 200, StatusMiss, "0123456789")
	}
	if got := h.do("GET", "http://example.com/3").status(); got != StatusHit {
		t.Errorf("/3 = %s", got)
	}
	if got := h.do("GET", "http://example.com/1").status(); got != StatusMiss {
		t.Errorf("/1 = %s, want evicted", got)
	}
	if s := h.rt.Stats(); s.Evictions == 0 {
		t.Errorf("evictions not counted: %+v", s)
	}
}

func TestEntryResponseDoesNotAliasStorage(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(respond(200, "x", "Cache-Control", "max-age=60", "X-List", "a"))
	h.do("GET", "http://example.com/al")
	res := h.do("GET", "http://example.com/al")
	res.Header()["X-List"][0] = "mutated"
	res.Header().Add("X-List", "b")
	if got := h.do("GET", "http://example.com/al").Header().Values("X-List"); len(got) != 1 || got[0] != "a" {
		t.Errorf("stored header mutated through a response: %q", got)
	}
}

func TestTrailersPassThrough(t *testing.T) {
	h := newHarness(t, defaultCache())
	h.origin.set(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Trailer", "X-Sum")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "data")
		w.Header().Set("X-Sum", "abc")
		w.Header().Set(http.TrailerPrefix+"X-Late", "z")
	})
	res := h.do("GET", "http://example.com/tr")
	expect(t, res, 200, StatusMiss, "data")
	tr := res.Result().Trailer
	if tr.Get("X-Sum") != "abc" || tr.Get("X-Late") != "z" {
		t.Errorf("trailers = %v", tr)
	}
	if h.rt.store.Len() != 0 {
		t.Error("response with trailers stored")
	}
}

func TestStageWithoutIngressInfo(t *testing.T) {
	// No reqctx.Info at all: the stage must pass through (no zone).
	h := newHarness(t, defaultCache())
	r := httptest.NewRequest("GET", "http://example.com/", nil)
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get(HeaderCacheStatus) != "" || h.origin.count() != 1 {
		t.Errorf("code %d status %q", w.Code, w.Header().Get(HeaderCacheStatus))
	}
}
