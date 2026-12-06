package cache

import (
	"crypto/tls"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

func TestNormalizeQuery(t *testing.T) {
	tests := []struct {
		raw  string
		mode queryMode
		want string
	}{
		{"", queryInclude, ""},
		{"b=2&a=1", queryInclude, "b=2&a=1"},
		{"b=2&a=1", queryIgnore, ""},
		{"b=2&a=1", querySort, "a=1&b=2"},
		{"a=2&a=1", querySort, "a=1&a=2"},
		{"&&b=2&&a=1&", querySort, "a=1&b=2"},
		{"x", querySort, "x"},
		{"", querySort, ""},
		{"&", querySort, ""},
		{"q=%20&q=+", querySort, "q=%20&q=+"}, // not decoded
	}
	for _, tt := range tests {
		if got := normalizeQuery(tt.raw, tt.mode); got != tt.want {
			t.Errorf("normalizeQuery(%q, %d) = %q, want %q", tt.raw, tt.mode, got, tt.want)
		}
	}
}

func TestParseQueryMode(t *testing.T) {
	for in, want := range map[string]queryMode{"": queryInclude, "include": queryInclude, "sort": querySort, "ignore": queryIgnore} {
		if got, ok := parseQueryMode(in); !ok || got != want {
			t.Errorf("parseQueryMode(%q) = %d, %v", in, got, ok)
		}
	}
	if _, ok := parseQueryMode("SORT"); ok {
		t.Error("unknown mode accepted")
	}
}

func TestEncodingBucket(t *testing.T) {
	tests := []struct {
		in   []string
		want string
	}{
		{nil, aeIdentity},
		{[]string{""}, aeIdentity},
		{[]string{"gzip"}, aeGzip},
		{[]string{"GZIP"}, aeGzip},
		{[]string{"x-gzip"}, aeGzip},
		{[]string{"gzip, deflate"}, aeGzip},
		{[]string{"br"}, aeIdentity}, // br alone: the br bucket also needs gzip
		{[]string{"br, gzip"}, aeBrotli},
		{[]string{"gzip", "br"}, aeBrotli},
		{[]string{"gzip, deflate, br, zstd"}, aeBrotli},
		{[]string{"br;q=0.5, gzip;q=1.0"}, aeBrotli},
		{[]string{"gzip;q=0, br"}, aeIdentity},
		{[]string{"gzip, br;q=0"}, aeGzip},
		{[]string{"gzip;q=0.000"}, aeIdentity},
		{[]string{"*"}, aeBrotli},
		{[]string{"*;q=0"}, aeIdentity},
		{[]string{"*, br;q=0"}, aeGzip},
		{[]string{"identity"}, aeIdentity},
		{[]string{"deflate"}, aeIdentity},
		{[]string{"gzip;q=bogus"}, aeGzip},
		{[]string{" gzip ; q=1 "}, aeGzip},
	}
	for _, tt := range tests {
		if got := encodingBucket(tt.in); got != tt.want {
			t.Errorf("encodingBucket(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
	// Bounded: a huge list is cut off, not fully scanned.
	long := strings.Repeat("deflate, ", 10000) + "gzip"
	if got := encodingBucket([]string{long}); got != aeIdentity {
		t.Errorf("bounded scan: got %q", got)
	}
	for b, want := range map[string]string{aeBrotli: "br, gzip", aeGzip: "gzip", aeIdentity: "identity"} {
		if got := outboundEncoding(b); got != want {
			t.Errorf("outboundEncoding(%q) = %q, want %q", b, got, want)
		}
	}
}

func TestNewRequestKeys(t *testing.T) {
	now := time.Unix(1000, 0)
	tests := []struct {
		name      string
		mode      queryMode
		target    string
		host      string // reqctx.Info.Host
		infoTLS   bool   // reqctx.Info.TLS
		dir       *reqctx.CacheDirective
		tls       bool
		ae        string
		wantPlain string
		wantVar   string
		wantURL   string
	}{
		{
			name: "include", mode: queryInclude, target: "http://Example.COM/a/b?b=2&a=1",
			wantPlain: "z1|http|example.com|/a/b|b=2&a=1|", wantVar: "z1|http|example.com|/a/b|b=2&a=1|ae=identity",
			wantURL: "example.com/a/b?b=2&a=1",
		},
		{
			name: "sort", mode: querySort, target: "http://example.com/a?b=2&a=1", ae: "gzip",
			wantPlain: "z1|http|example.com|/a|a=1&b=2|", wantVar: "z1|http|example.com|/a|a=1&b=2|ae=gzip",
			wantURL: "example.com/a?a=1&b=2",
		},
		{
			name: "ignore", mode: queryIgnore, target: "http://example.com/a?b=2", ae: "br, gzip",
			wantPlain: "z1|http|example.com|/a||", wantVar: "z1|http|example.com|/a||ae=br",
			wantURL: "example.com/a",
		},
		{
			name: "ignore query directive", mode: querySort, target: "http://example.com/a?b=2",
			dir:       &reqctx.CacheDirective{IgnoreQuery: true},
			wantPlain: "z1|http|example.com|/a||", wantVar: "z1|http|example.com|/a||ae=identity",
			wantURL: "example.com/a",
		},
		{
			name: "https from info", mode: queryInclude, target: "http://example.com/", infoTLS: true,
			wantPlain: "z1|https|example.com|/||", wantVar: "z1|https|example.com|/||ae=identity", wantURL: "example.com/",
		},
		{
			name: "https from connection", mode: queryInclude, target: "http://example.com/", tls: true,
			wantPlain: "z1|https|example.com|/||", wantVar: "z1|https|example.com|/||ae=identity", wantURL: "example.com/",
		},
		{
			name: "host from info wins", mode: queryInclude, target: "http://ignored.test/x", host: "www.example.com",
			wantPlain: "z1|http|www.example.com|/x||", wantVar: "z1|http|www.example.com|/x||ae=identity", wantURL: "www.example.com/x",
		},
		{
			name: "escaped path", mode: queryInclude, target: "http://example.com/a%20b/c|d",
			wantPlain: "z1|http|example.com|/a%20b/c%7Cd||", wantVar: "z1|http|example.com|/a%20b/c%7Cd||ae=identity",
			wantURL: "example.com/a%20b/c%7Cd",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tt.target, nil)
			if tt.ae != "" {
				r.Header.Set("Accept-Encoding", tt.ae)
			}
			if tt.tls {
				r.TLS = &tls.ConnectionState{}
			}
			info := &reqctx.Info{Host: tt.host, TLS: tt.infoTLS, Cache: tt.dir}
			rq, reason := newRequest(&zoneCache{id: "z1", query: tt.mode}, info, r, now)
			if reason != "" {
				t.Fatalf("reason %q", reason)
			}
			if rq.plainKey != tt.wantPlain || rq.varKey != tt.wantVar || rq.url != tt.wantURL {
				t.Errorf("got plain %q var %q url %q\nwant plain %q var %q url %q", rq.plainKey, rq.varKey, rq.url, tt.wantPlain, tt.wantVar, tt.wantURL)
			}
			if !rq.now.Equal(now) {
				t.Error("now not recorded")
			}
		})
	}
}

func TestNewRequestRejects(t *testing.T) {
	z := &zoneCache{id: "z1"}
	long := "http://example.com/?" + strings.Repeat("a", MaxKeyLen+1)
	longPath := "http://example.com/" + strings.Repeat("p", MaxKeyLen)
	for name, tc := range map[string]struct {
		target string
		host   string
	}{
		"long query":    {target: long},
		"long path":     {target: longPath},
		"pipe in host":  {target: "http://x/", host: "a|b.example.com"},
		"slash in host": {target: "http://x/", host: "a/b"},
	} {
		info := &reqctx.Info{Host: tc.host}
		if _, reason := newRequest(z, info, httptest.NewRequest("GET", tc.target, nil), time.Time{}); reason == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	// A long query is fine when the zone ignores queries.
	if _, reason := newRequest(&zoneCache{id: "z1", query: queryIgnore}, &reqctx.Info{}, httptest.NewRequest("GET", long, nil), time.Time{}); reason != "" {
		t.Errorf("ignored long query rejected: %s", reason)
	}
}

// The key layout must stay unambiguous although queries may contain "|".
func TestKeyLayoutUnambiguous(t *testing.T) {
	z := &zoneCache{id: "z1"}
	mk := func(target, ae string) *request {
		r := httptest.NewRequest("GET", target, nil)
		if ae != "" {
			r.Header.Set("Accept-Encoding", ae)
		}
		rq, reason := newRequest(z, &reqctx.Info{}, r, time.Time{})
		if reason != "" {
			t.Fatal(reason)
		}
		return rq
	}
	a := mk("http://example.com/p?x|ae=br", "")
	b := mk("http://example.com/p?x", "br, gzip")
	c := mk("http://example.com/p?x|", "")
	keys := map[string]string{}
	for name, k := range map[string]string{
		"a.plain": a.plainKey, "a.var": a.varKey, "b.plain": b.plainKey, "b.var": b.varKey, "c.plain": c.plainKey, "c.var": c.varKey,
	} {
		if prev, dup := keys[k]; dup {
			t.Errorf("%s and %s share key %q", prev, name, k)
		}
		keys[k] = name
	}
	if got := len(a.allKeys()); got != 4 {
		t.Errorf("allKeys = %d, want 4", got)
	}
}

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"Example.COM":             "example.com",
		"example.com:8080":        "example.com",
		"example.com.":            "example.com",
		"[2001:db8::1]:443":       "2001:db8::1",
		"[2001:db8::1":            "",
		"2001:db8::1":             "2001:db8::1",
		"":                        "",
		".":                       "",
		strings.Repeat("a", 2000): "",
	} {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitPurgeURL(t *testing.T) {
	tests := []struct {
		in                string
		host, path, query string
		hasQuery, ok      bool
	}{
		{in: "example.com/a/b", host: "example.com", path: "/a/b", ok: true},
		{in: "Example.com", host: "example.com", path: "/", ok: true},
		{in: "https://example.com/x?b=1&a=2", host: "example.com", path: "/x", query: "b=1&a=2", hasQuery: true, ok: true},
		{in: "example.com:8443/a b", host: "example.com", path: "/a%20b", ok: true},
		{in: "example.com/a?", host: "example.com", path: "/a", hasQuery: true, ok: true},
		// "://" is a scheme separator only before the first '/' or '?'.
		{in: "example.com/redirect?to=https://other.test/x", host: "example.com", path: "/redirect", query: "to=https://other.test/x", hasQuery: true, ok: true},
		{in: "https://example.com/redirect?to=https://other.test/x", host: "example.com", path: "/redirect", query: "to=https://other.test/x", hasQuery: true, ok: true},
		{in: "example.com/proxy/http://other.test/", host: "example.com", path: "/proxy/http://other.test/", ok: true},
		{in: "example.com?u=http://other.test/", host: "example.com", path: "/", query: "u=http://other.test/", hasQuery: true, ok: true},
		{in: "", ok: false},
		{in: "/path-only", ok: false},
		{in: "example.com/%zz", ok: false},
		{in: strings.Repeat("x", MaxKeyLen+1), ok: false},
	}
	for _, tt := range tests {
		host, path, query, hasQuery, ok := splitPurgeURL(tt.in)
		if ok != tt.ok || host != tt.host || path != tt.path || query != tt.query || hasQuery != tt.hasQuery {
			t.Errorf("splitPurgeURL(%q) = %q %q %q %v %v", tt.in, host, path, query, hasQuery, ok)
		}
	}
}

func TestParseTags(t *testing.T) {
	got := parseTags([]string{"A, b ,,a", "C", " " + strings.Repeat("x", maxTagLen+1)})
	if strings.Join(got, ",") != "a,b,c" {
		t.Errorf("parseTags = %q", got)
	}
	many := make([]string, 0, maxTags+10)
	for i := 0; i < maxTags+10; i++ {
		many = append(many, "t"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26))
	}
	if n := len(parseTags([]string{strings.Join(many, ",")})); n != maxTags {
		t.Errorf("tags not bounded: %d", n)
	}
	if parseTags(nil) != nil {
		t.Error("no tags should be nil")
	}
}
