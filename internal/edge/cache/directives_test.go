package cache

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

func TestParseCacheControl(t *testing.T) {
	tests := []struct {
		in   []string
		want cacheControl
	}{
		{nil, cacheControl{}},
		{[]string{"no-store"}, cacheControl{noStore: true}},
		{[]string{"No-Cache, PRIVATE"}, cacheControl{noCache: true, private: true}},
		{[]string{"public, max-age=60"}, cacheControl{public: true, maxAge: seconds{true, time.Minute}}},
		{[]string{"max-age=60", "s-maxage=10"}, cacheControl{maxAge: seconds{true, time.Minute}, sMaxAge: seconds{true, 10 * time.Second}}},
		{[]string{"max-age=10, max-age=99"}, cacheControl{maxAge: seconds{true, 10 * time.Second}}}, // first wins
		{[]string{`max-age="30"`}, cacheControl{maxAge: seconds{true, 30 * time.Second}}},
		{[]string{"max-age=abc"}, cacheControl{maxAge: seconds{true, 0}}},
		{[]string{"max-age=-5"}, cacheControl{maxAge: seconds{true, 0}}},
		{[]string{"max-age"}, cacheControl{maxAge: seconds{true, 0}}},
		{[]string{"max-age=99999999999999999999999"}, cacheControl{maxAge: seconds{true, maxLifetime}}},
		{[]string{"max-age=3000000000"}, cacheControl{maxAge: seconds{true, maxLifetime}}},
		{[]string{`private="Set-Cookie, X-Foo", max-age=5`}, cacheControl{private: true, maxAge: seconds{true, 5 * time.Second}}},
		{[]string{`no-cache="a\",b", public`}, cacheControl{noCache: true, public: true}},
		{[]string{"must-revalidate, proxy-revalidate"}, cacheControl{mustRevalidate: true, proxyRevalidate: true}},
		{[]string{"stale-while-revalidate=30, stale-if-error=600"}, cacheControl{swr: seconds{true, 30 * time.Second}, sie: seconds{true, 10 * time.Minute}}},
		{[]string{" , ,max-age = 7"}, cacheControl{maxAge: seconds{true, 7 * time.Second}}}, // whitespace around name and value
		{[]string{"unknown=1, x"}, cacheControl{}},
	}
	for _, tt := range tests {
		if got := parseCacheControl(tt.in); got != tt.want {
			t.Errorf("parseCacheControl(%q) = %+v, want %+v", tt.in, got, tt.want)
		}
	}
	// Bounded: directives beyond the limit are ignored.
	many := strings.Repeat("x, ", maxListElements) + "no-store"
	if parseCacheControl([]string{many}).noStore {
		t.Error("directive past the limit was honoured")
	}
}

func TestFreshness(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	date := now.Add(-10 * time.Second)
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			out.Add(kv[i], kv[i+1])
		}
		return out
	}
	tests := []struct {
		name     string
		h        http.Header
		want     time.Duration
		explicit bool
	}{
		{"none", h(), 0, false},
		{"s-maxage over max-age", h("Cache-Control", "max-age=100, s-maxage=10"), 10 * time.Second, true},
		{"max-age over expires", h("Cache-Control", "max-age=100", "Expires", now.Add(time.Hour).Format(http.TimeFormat)), 100 * time.Second, true},
		{"expires minus date", h("Expires", now.Add(time.Hour).Format(http.TimeFormat), "Date", date.Format(http.TimeFormat)), time.Hour + 10*time.Second, true},
		{"expires without date", h("Expires", now.Add(time.Hour).Format(http.TimeFormat)), time.Hour, true},
		{"expires in the past", h("Expires", now.Add(-time.Hour).Format(http.TimeFormat)), 0, true},
		{"invalid expires", h("Expires", "0"), 0, true},
		{"no-cache wins", h("Cache-Control", "no-cache, max-age=100"), 0, true},
	}
	for _, tt := range tests {
		got, explicit := freshness(parseCacheControl(tt.h.Values("Cache-Control")), tt.h, now)
		if got != tt.want || explicit != tt.explicit {
			t.Errorf("%s: freshness = %v, %v; want %v, %v", tt.name, got, explicit, tt.want, tt.explicit)
		}
	}
}

func TestPlan(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	zone := &zoneCache{id: "z1", maxObject: 1000, swr: time.Minute, sie: time.Hour}
	type tc struct {
		name    string
		status  int
		h       []string
		auth    bool
		dir     reqctx.CacheDirective
		zone    *zoneCache
		reason  string
		want    storePlan
		ignoreP bool
	}
	tests := []tc{
		{name: "max-age", status: 200, h: []string{"Cache-Control", "max-age=60"}, want: storePlan{lifetime: time.Minute, swr: time.Minute, sie: time.Hour}},
		{name: "every storable status", status: 410, h: []string{"Cache-Control", "max-age=60"}, ignoreP: true},
		{name: "302 not storable", status: 302, h: []string{"Cache-Control", "max-age=60"}, reason: reasonStatus},
		{name: "206 not storable", status: 206, h: []string{"Cache-Control", "max-age=60"}, reason: reasonStatus},
		{name: "500 not storable", status: 500, h: []string{"Cache-Control", "max-age=60"}, reason: reasonStatus},
		{name: "no-store", status: 200, h: []string{"Cache-Control", "max-age=60, no-store"}, reason: reasonNoStore},
		{name: "private", status: 200, h: []string{"Cache-Control", "private, max-age=60"}, reason: reasonPrivate},
		{name: "set-cookie", status: 200, h: []string{"Cache-Control", "max-age=60", "Set-Cookie", "a=b"}, reason: reasonSetCookie},
		{name: "set-cookie even with edge ttl", status: 200, h: []string{"Set-Cookie", "a=b"}, dir: reqctx.CacheDirective{EdgeTTL: time.Hour}, reason: reasonSetCookie},
		{name: "no-store even with edge ttl", status: 200, h: []string{"Cache-Control", "no-store"}, dir: reqctx.CacheDirective{EdgeTTL: time.Hour}, reason: reasonNoStore},
		{name: "authorization without public", status: 200, h: []string{"Cache-Control", "max-age=60"}, auth: true, reason: reasonAuthz},
		{name: "authorization with public", status: 200, h: []string{"Cache-Control", "public, max-age=60"}, auth: true, ignoreP: true},
		{name: "authorization with s-maxage", status: 200, h: []string{"Cache-Control", "s-maxage=60"}, auth: true, ignoreP: true},
		{name: "vary accept-encoding", status: 200, h: []string{"Cache-Control", "max-age=60", "Vary", "accept-encoding"}, want: storePlan{lifetime: time.Minute, swr: time.Minute, sie: time.Hour, vary: true}},
		{name: "vary cookie", status: 200, h: []string{"Cache-Control", "max-age=60", "Vary", "Accept-Encoding, Cookie"}, reason: reasonVary},
		{name: "vary star", status: 200, h: []string{"Cache-Control", "max-age=60", "Vary", "*"}, reason: reasonVary},
		{name: "content-encoding without vary", status: 200, h: []string{"Cache-Control", "max-age=60", "Content-Encoding", "gzip"}, want: storePlan{lifetime: time.Minute, swr: time.Minute, sie: time.Hour, vary: true}},
		{name: "identity encoding", status: 200, h: []string{"Cache-Control", "max-age=60", "Content-Encoding", "identity"}, want: storePlan{lifetime: time.Minute, swr: time.Minute, sie: time.Hour}},
		{name: "too large", status: 200, h: []string{"Cache-Control", "max-age=60", "Content-Length", "1001"}, reason: reasonTooLarge},
		{name: "fits exactly", status: 200, h: []string{"Cache-Control", "max-age=60", "Content-Length", "1000"}, ignoreP: true},
		{name: "trailer", status: 200, h: []string{"Cache-Control", "max-age=60", "Trailer", "X-Sum"}, reason: reasonTrailer},
		{name: "content-range", status: 200, h: []string{"Cache-Control", "max-age=60", "Content-Range", "bytes 0-1/2"}, reason: reasonPartial},
		{name: "edge error", status: 404, h: []string{"Cache-Control", "max-age=60", "X-Edge-Error", "no_route"}, reason: reasonEdgeError},
		{name: "no freshness", status: 200, h: []string{"ETag", `"x"`}, reason: reasonNoFreshness},
		{name: "edge ttl provides freshness", status: 200, dir: reqctx.CacheDirective{EdgeTTL: time.Hour}, want: storePlan{lifetime: time.Hour, swr: time.Minute, sie: time.Hour}},
		{name: "edge ttl overrides max-age", status: 200, h: []string{"Cache-Control", "max-age=5"}, dir: reqctx.CacheDirective{EdgeTTL: time.Hour}, want: storePlan{lifetime: time.Hour, swr: time.Minute, sie: time.Hour}},
		{name: "age reduces lifetime", status: 200, h: []string{"Cache-Control", "max-age=60", "Age", "15"}, want: storePlan{lifetime: 45 * time.Second, initialAge: 15 * time.Second, swr: time.Minute, sie: time.Hour}},
		{name: "older than lifetime without validator", status: 200, h: []string{"Cache-Control", "max-age=60", "Age", "90"}, reason: reasonStale},
		{name: "older than lifetime with validator", status: 200, h: []string{"Cache-Control", "max-age=60", "Age", "90", "ETag", `"v"`}, want: storePlan{initialAge: 90 * time.Second, swr: time.Minute, sie: time.Hour}},
		{name: "no-cache with validator", status: 200, h: []string{"Cache-Control", "no-cache", "Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT"}, want: storePlan{}},
		{name: "no-cache without validator", status: 200, h: []string{"Cache-Control", "no-cache"}, reason: reasonStale},
		{name: "must-revalidate disables stale", status: 200, h: []string{"Cache-Control", "max-age=60, must-revalidate"}, want: storePlan{lifetime: time.Minute}},
		{name: "proxy-revalidate disables stale", status: 200, h: []string{"Cache-Control", "max-age=60, proxy-revalidate"}, want: storePlan{lifetime: time.Minute}},
		{name: "stale directives take the minimum", status: 200, h: []string{"Cache-Control", "max-age=60, stale-while-revalidate=30, stale-if-error=7200"}, want: storePlan{lifetime: time.Minute, swr: 30 * time.Second, sie: time.Hour}},
		{name: "response stale directives without zone settings", status: 200, h: []string{"Cache-Control", "max-age=60, stale-while-revalidate=30, stale-if-error=90"}, zone: &zoneCache{id: "z1", maxObject: 1000},
			want: storePlan{lifetime: time.Minute, swr: 30 * time.Second, sie: 90 * time.Second}},
		{name: "explicit zero stale directive", status: 200, h: []string{"Cache-Control", "max-age=60, stale-while-revalidate=0"}, want: storePlan{lifetime: time.Minute, sie: time.Hour}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			for i := 0; i+1 < len(tt.h); i += 2 {
				h.Add(tt.h[i], tt.h[i+1])
			}
			z := zone
			if tt.zone != nil {
				z = tt.zone
			}
			rq := &request{z: z, now: now, dir: tt.dir, auth: tt.auth}
			got, reason := plan(rq, tt.status, h)
			if reason != tt.reason {
				t.Fatalf("reason = %q, want %q", reason, tt.reason)
			}
			if reason == "" && !tt.ignoreP && got != tt.want {
				t.Errorf("plan = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestStorableStatusSet(t *testing.T) {
	want := map[int]bool{200: true, 203: true, 204: true, 300: true, 301: true, 308: true, 404: true, 405: true, 410: true, 414: true, 501: true}
	for code := 100; code < 600; code++ {
		if storableStatus(code) != want[code] {
			t.Errorf("storableStatus(%d) = %v", code, !want[code])
		}
	}
}

func TestNotStoredOutcome(t *testing.T) {
	for _, tc := range []struct {
		status int
		reason string
		want   outcome
	}{
		{200, reasonPrivate, outcomeUncacheable},
		{200, reasonTooLarge, outcomeUncacheable},
		{302, reasonStatus, outcomeUncacheable},
		{503, reasonStatus, outcomeFailed},
		{502, reasonEdgeError, outcomeFailed},
		{304, reasonStatus, outcomeNone},
		{200, "", outcomeNone},
		{200, reasonBudget, outcomeNone},
		{200, reasonClientError, outcomeNone},
		{404, reasonEdgeError, outcomeNone},
		{200, reasonAuthz, outcomeNone},
		{200, reasonNotForwarded, outcomeNone},
	} {
		if got := notStoredOutcome(tc.status, tc.reason); got != tc.want {
			t.Errorf("notStoredOutcome(%d, %q) = %v, want %v", tc.status, tc.reason, got, tc.want)
		}
	}
}

func TestCleanHeader(t *testing.T) {
	h := http.Header{
		"Content-Type":      {"text/plain"},
		"Set-Cookie":        {"a=b"},
		"Cache-Tag":         {"t"},
		"Content-Length":    {"5"},
		"X-Edge-Request-Id": {"r"},
		"X-Edge-Error":      {"e"},
		"Age":               {"3"},
		"Edge-Cache-Status": {"HIT"},
		"Trailer":           {"X"},
		"Connection":        {"close"},
	}
	h[http.TrailerPrefix+"X"] = []string{"v"}
	got := cleanHeader(h, false)
	if len(got) != 1 || got.Get("Content-Type") != "text/plain" {
		t.Errorf("cleanHeader = %v", got)
	}
	if cleanHeader(h, true).Get("Set-Cookie") != "a=b" {
		t.Error("keepCookies dropped Set-Cookie")
	}
	st := storedHeader(h, 90*time.Second)
	if st.Get("Age") != "90" {
		t.Errorf("stored Age = %q", st.Get("Age"))
	}
	// The copy is deep.
	got["Content-Type"][0] = "changed"
	if h.Get("Content-Type") != "text/plain" {
		t.Error("cleanHeader shares value slices")
	}
}

func TestNotModified(t *testing.T) {
	lm := "Mon, 02 Jan 2006 15:04:05 GMT"
	e := &Entry{Status: 200, ETag: `"abc"`, LastModified: lm}
	tests := []struct {
		name string
		h    []string
		e    *Entry
		want bool
	}{
		{"no conditionals", nil, e, false},
		{"etag match", []string{"If-None-Match", `"abc"`}, e, true},
		{"weak etag match", []string{"If-None-Match", `W/"abc"`}, e, true},
		{"etag in list", []string{"If-None-Match", `"x", "abc"`}, e, true},
		{"star", []string{"If-None-Match", "*"}, e, true},
		{"etag mismatch", []string{"If-None-Match", `"zzz"`}, e, false},
		{"etag mismatch beats date", []string{"If-None-Match", `"zzz"`, "If-Modified-Since", lm}, e, false},
		{"ims equal", []string{"If-Modified-Since", lm}, e, true},
		{"ims later", []string{"If-Modified-Since", "Tue, 03 Jan 2006 15:04:05 GMT"}, e, true},
		{"ims earlier", []string{"If-Modified-Since", "Sun, 01 Jan 2006 15:04:05 GMT"}, e, false},
		{"ims invalid", []string{"If-Modified-Since", "yesterday"}, e, false},
		{"not a 200", []string{"If-None-Match", `"abc"`}, &Entry{Status: 404, ETag: `"abc"`}, false},
		{"entry without etag", []string{"If-None-Match", `"abc"`}, &Entry{Status: 200}, false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		for i := 0; i+1 < len(tt.h); i += 2 {
			r.Header.Add(tt.h[i], tt.h[i+1])
		}
		if got := notModified(r, tt.e); got != tt.want {
			t.Errorf("%s: notModified = %v", tt.name, got)
		}
	}
}

func TestApplyBrowserTTL(t *testing.T) {
	tests := []struct {
		name   string
		cc     string
		status int
		ttl    time.Duration
		want   string
	}{
		{"rewrites", "max-age=5", 200, time.Hour, "max-age=3600"},
		{"adds", "", 200, 90 * time.Second, "max-age=90"},
		{"zero ttl keeps origin", "max-age=5", 200, 0, "max-age=5"},
		{"no-store kept", "no-store", 200, time.Hour, "no-store"},
		{"private kept", "private, max-age=5", 200, time.Hour, "private, max-age=5"},
		{"error status kept", "max-age=5", 500, time.Hour, "max-age=5"},
		{"cacheable 404 rewritten", "", 404, time.Minute, "max-age=60"},
	}
	for _, tt := range tests {
		h := http.Header{}
		if tt.cc != "" {
			h.Set("Cache-Control", tt.cc)
		}
		applyBrowserTTL(h, tt.status, tt.ttl)
		if got := h.Get("Cache-Control"); got != tt.want {
			t.Errorf("%s: Cache-Control = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestVaryAE(t *testing.T) {
	for _, tc := range []struct {
		in       []string
		vary, ok bool
	}{
		{nil, false, true},
		{[]string{""}, false, true},
		{[]string{"Accept-Encoding"}, true, true},
		{[]string{"accept-encoding, ACCEPT-ENCODING"}, true, true},
		{[]string{"Accept-Encoding", "Origin"}, false, false},
		{[]string{"*"}, false, false},
		{[]string{strings.Repeat("Accept-Encoding,", maxListElements+1)}, false, false},
	} {
		vary, ok := varyAE(tc.in)
		if vary != tc.vary || ok != tc.ok {
			t.Errorf("varyAE(%q) = %v, %v", tc.in, vary, ok)
		}
	}
}

func TestEntryAge(t *testing.T) {
	stored := time.Unix(1000, 0)
	e := &Entry{Stored: stored, Header: http.Header{"Age": {"10"}}}
	if got := entryAge(e, stored.Add(5500*time.Millisecond)); got != 15 {
		t.Errorf("age = %d, want 15", got)
	}
	if got := entryAge(&Entry{Stored: stored}, stored.Add(-time.Hour)); got != 0 {
		t.Errorf("clock going backwards: age = %d", got)
	}
}
