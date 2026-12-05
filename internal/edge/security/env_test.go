package security

import (
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// envFor builds an env for r against zone z1 of cfg.
func envFor(t *testing.T, o Options, cfg *edgeconfig.Config, r *http.Request, info *reqctx.Info) *env {
	t.Helper()
	te := newTestEnv(t, o, cfg)
	z := te.view.zones[testZoneID]
	if z == nil {
		t.Fatal("zone not built")
	}
	if info == nil {
		info = testInfo(r)
	}
	return newEnv(te.view, z, info, r)
}

func get(t *testing.T, e *env, field string) policy.Value {
	t.Helper()
	ref, err := policy.ParseFieldRef(field)
	if err != nil {
		t.Fatalf("ParseFieldRef(%s): %v", field, err)
	}
	return e.Get(ref)
}

func TestEnvFields(t *testing.T) {
	str := policy.StringValue
	unknownS := policy.UnknownValue(policy.TString)
	tests := []struct {
		name  string
		build func() (*http.Request, *reqctx.Info)
		opts  Options
		field string
		want  policy.Value
	}{
		{"host from ingress", nil, Options{}, "http.host", str("example.com")},
		{"host without ingress", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.Host = "WWW.Example.COM.:8443"
			return r, &reqctx.Info{ZoneID: testZoneID}
		}, Options{}, "http.host", str("www.example.com")},
		{"method", nil, Options{}, "http.method", str("GET")},
		{"scheme http", nil, Options{}, "http.scheme", str("http")},
		{"scheme https", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			return r, nil
		}, Options{}, "http.scheme", str("https")},
		{"version", nil, Options{}, "http.version", str("HTTP/1.1")},
		{"version h2", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
			return r, nil
		}, Options{}, "http.version", str("HTTP/2.0")},
		{"path normalised", func() (*http.Request, *reqctx.Info) {
			return req("GET", "/a/%2e%2e/b/./c%20d?x=1", ""), nil
		}, Options{}, "http.path", str("/b/c d")},
		{"path raw", func() (*http.Request, *reqctx.Info) {
			return req("GET", "/a/%2e%2e/b?x=1", ""), nil
		}, Options{}, "http.path.raw", str("/a/%2e%2e/b")},
		{"path of an absolute-form target", func() (*http.Request, *reqctx.Info) {
			return req("GET", "http://example.com/p/q?x=1", ""), nil
		}, Options{}, "http.path.raw", str("/p/q")},
		{"query", func() (*http.Request, *reqctx.Info) { return req("GET", "/p?a=1&b=%20", ""), nil }, Options{}, "http.query", str("a=1&b=%20")},
		{"uri with query", func() (*http.Request, *reqctx.Info) { return req("GET", "/p?a=1", ""), nil }, Options{}, "http.uri", str("/p?a=1")},
		{"uri without query", func() (*http.Request, *reqctx.Info) { return req("GET", "/p", ""), nil }, Options{}, "http.uri", str("/p")},
		{"user agent", withHeader("User-Agent", "ua/1"), Options{}, "http.user_agent", str("ua/1")},
		{"user agent absent", nil, Options{}, "http.user_agent", str("")},
		{"referer", withHeader("Referer", "https://r.example/"), Options{}, "http.referer", str("https://r.example/")},
		{"cookie header joined", withHeader("Cookie", "a=1", "b=2"), Options{}, "http.cookie", str("a=1; b=2")},
		{"header joined", withHeader("X-Forwarded-For", "192.0.2.1", "192.0.2.2"), Options{}, `http.request.headers["x-forwarded-for"]`, str("192.0.2.1, 192.0.2.2")},
		{"header case-insensitive", withHeader("X-Api-Key", "k1"), Options{}, `http.request.headers["X-API-KEY"]`, str("k1")},
		{"header absent", nil, Options{}, `http.request.headers["x-nope"]`, str("")},
		{"host header", nil, Options{}, `http.request.headers["host"]`, str("example.com")},
		{"cookie by name, every value", withHeader("Cookie", "a=1; sess=xyz", "sess=second"), Options{}, `http.request.cookies["sess"]`, str("xyz, second")},
		{"cookie kept by lenient parsing", withHeader("Cookie", `q=a"b\c`), Options{}, `http.request.cookies["q"]`, str(`a"b\c`)},
		{"cookie absent", withHeader("Cookie", "a=1"), Options{}, `http.request.cookies["sess"]`, str("")},
		{"arg decoded and joined", func() (*http.Request, *reqctx.Info) { return req("GET", "/?a=1&a=x%20y&b=%3Cs%3E", ""), nil }, Options{}, `http.request.args["a"]`, str("1, x y")},
		{"arg decoded", func() (*http.Request, *reqctx.Info) { return req("GET", "/?a=1&b=%3Cs%3E", ""), nil }, Options{}, `http.request.args["b"]`, str("<s>")},
		{"arg absent", nil, Options{}, `http.request.args["a"]`, str("")},
		{"arg next to a malformed pair", func() (*http.Request, *reqctx.Info) { return req("GET", "/?bad=%zz&a=ok", ""), nil }, Options{}, `http.request.args["a"]`, str("ok")},
		{"arg with an invalid escape kept", func() (*http.Request, *reqctx.Info) { return req("GET", "/?bad=%zz&a=ok", ""), nil }, Options{}, `http.request.args["bad"]`, str("%zz")},
		{"arg with ';' is one value", func() (*http.Request, *reqctx.Info) { return req("GET", "/?a=1;b=2", ""), nil }, Options{}, `http.request.args["a"]`, str("1;b=2")},
		{"content type", withHeader("Content-Type", "application/json"), Options{}, "http.request.content_type", str("application/json")},
		{"content length undeclared", nil, Options{}, "http.request.content_length", policy.IntValue(-1)},
		{"content length declared", func() (*http.Request, *reqctx.Info) { return req("POST", "/", "abc"), nil }, Options{}, "http.request.content_length", policy.IntValue(3)},
		{"content length chunked", func() (*http.Request, *reqctx.Info) {
			r := req("POST", "/", "abc")
			r.ContentLength = -1
			r.Header.Del("Content-Length")
			return r, nil
		}, Options{}, "http.request.content_length", policy.IntValue(-1)},
		{"ip.src", nil, Options{}, "ip.src", policy.IPValue(netip.MustParseAddr("198.51.100.7"))},
		{"ip.src from RemoteAddr", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.RemoteAddr = "[::ffff:203.0.113.9]:443"
			return r, &reqctx.Info{ZoneID: testZoneID}
		}, Options{}, "ip.src", policy.IPValue(netip.MustParseAddr("203.0.113.9"))},
		{"country unknown without geo", nil, Options{}, "ip.src.country", unknownS},
		{"country", nil, Options{Country: func(netip.Addr) string { return "de" }}, "ip.src.country", str("DE")},
		{"country invalid answer", nil, Options{Country: func(netip.Addr) string { return "Germany" }}, "ip.src.country", unknownS},
		{"country empty answer", nil, Options{Country: func(netip.Addr) string { return "" }}, "ip.src.country", unknownS},
		{"ssl false", nil, Options{}, "ssl", policy.BoolValue(false)},
		{"ssl from ingress", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			info := testInfo(r)
			info.TLS = true
			return r, info
		}, Options{}, "ssl", policy.BoolValue(true)},
		{"tls version plain", nil, Options{}, "tls.version", str("")},
		{"tls version 1.3", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
			return r, nil
		}, Options{}, "tls.version", str("TLSv1.3")},
		{"tls version 1.2", func() (*http.Request, *reqctx.Info) {
			r := req("GET", "/", "")
			r.TLS = &tls.ConnectionState{Version: tls.VersionTLS12}
			return r, nil
		}, Options{}, "tls.version", str("TLSv1.2")},
		{"zone name", nil, Options{}, "zone.name", str("example.com")},
		{"bot score off", nil, Options{}, "bot.score", policy.UnknownValue(policy.TInt)},
		{"bot verified", nil, Options{}, "bot.verified", policy.BoolValue(false)},
		{"bot cleared without cookie", nil, Options{}, "bot.cleared", policy.BoolValue(false)},
		// Without an Access section (or client CAs) nothing can verify: the
		// access signals are known and negative, never unknown (fail closed).
		{"auth without access", nil, Options{}, "auth.valid", policy.BoolValue(false)},
		{"auth method without access", nil, Options{}, "auth.method", str("")},
		{"auth claims without access", nil, Options{}, `auth.claims["sub"]`, str("")},
		{"client cert without client CAs", nil, Options{}, "tls.client.verified", policy.BoolValue(false)},
		{"client subject without client CAs", nil, Options{}, "tls.client.subject", str("")},
		{"client fingerprint without client CAs", nil, Options{}, "tls.client.fingerprint", str("")},
		{"body of a GET", nil, Options{}, "http.request.body", str("")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r *http.Request
			var info *reqctx.Info
			if tc.build != nil {
				r, info = tc.build()
			} else {
				r = req("GET", "/", "")
			}
			e := envFor(t, tc.opts, config(pol()), r, info)
			got := get(t, e, tc.field)
			if got.Type == policy.TInvalid {
				got.Type = tc.want.Type
			}
			if got != tc.want {
				t.Errorf("%s = %+v, want %+v", tc.field, got, tc.want)
			}
		})
	}
}

func withHeader(name string, values ...string) func() (*http.Request, *reqctx.Info) {
	return func() (*http.Request, *reqctx.Info) {
		r := req("GET", "/", "")
		for _, v := range values {
			r.Header.Add(name, v)
		}
		return r, nil
	}
}

func TestBotScoreSignal(t *testing.T) {
	p := pol()
	p.Bot = &edgeconfig.BotConfig{Version: "1", BadUserAgents: []string{"curl/"}}
	r := req("GET", "/", "")
	r.Header.Set("User-Agent", "curl/8")
	info := testInfo(r)
	e := envFor(t, Options{}, config(p), r, info)
	if got := get(t, e, "bot.score"); got != policy.IntValue(1) {
		t.Errorf("bot.score = %+v", got)
	}
	// Memoised as a signal other stages can read.
	if v, ok := info.Signal(SignalBotScore, func() any { return nil }).(policy.Value); !ok || v != policy.IntValue(1) {
		t.Errorf("signal = %+v", v)
	}
}

func TestNormalizePath(t *testing.T) {
	tests := map[string]string{
		"/":                       "/",
		"":                        "",
		"*":                       "*",
		"/a/b":                    "/a/b",
		"/a/./b":                  "/a/b",
		"/a/../b":                 "/b",
		"/a/b/..":                 "/a/",
		"/a/b/.":                  "/a/b/",
		"/..":                     "/",
		"/../../etc/passwd":       "/etc/passwd",
		"/a//b":                   "/a//b",
		"/a//../b":                "/a/b",
		"/a%2Fb":                  "/a/b",
		"/public/..%2fadmin":      "/admin",
		"/%2e%2e/%2E%2E/x":        "/x",
		"/a/%2e/b":                "/a/b",
		"/caf%C3%A9":              "/café",
		"/a%zz/../b":              "/b",
		"/a%":                     "/a%",
		"/a%4":                    "/a%4",
		"/%252e%252e/x":           "/%2e%2e/x",
		"/a/.b/..c/...":           "/a/.b/..c/...",
		"/a/b/../../../c/./d/../": "/c/",
		"/p%00x":                  "/p\x00x",
	}
	for in, want := range tests {
		if got := normalizePath(in); got != want {
			t.Errorf("normalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBodyInspection(t *testing.T) {
	big := strings.Repeat("a", 100<<10) + "evil"
	tests := []struct {
		name     string
		body     string
		ct       string
		ce       string
		cl       int64 // 0 = len(body)
		max      int
		blocked  bool // `http.request.body contains "evil"`
		unknown  bool // `not known(http.request.body)`
		readFail bool
	}{
		{"text body", "x evil y", "text/plain", "", 0, 0, true, false, false},
		{"json body", `{"q":"evil"}`, "application/json; charset=utf-8", "", 0, 0, true, false, false},
		{"vendor json", `{"q":"evil"}`, "application/vnd.api+json", "", 0, 0, true, false, false},
		{"form body", "q=evil", "application/x-www-form-urlencoded", "", 0, 0, true, false, false},
		{"no content type", "evil", "", "", 0, 0, true, false, false},
		{"clean body", "fine", "text/plain", "", 0, 0, false, false, false},
		{"needle beyond the inspected prefix", big, "text/plain", "", 0, 0, false, false, false},
		{"small MaxBodyInspect", "0123456789evil", "text/plain", "", 0, 10, false, false, false},
		{"binary type", "evil", "application/octet-stream", "", 0, 0, false, true, false},
		{"image", "evil", "image/png", "", 0, 0, false, true, false},
		{"compressed", "evil", "text/plain", "gzip", 0, 0, false, true, false},
		{"identity encoding", "evil", "text/plain", "identity", 0, 0, true, false, false},
		// The prefix of a body declared larger than anything buffered is
		// still inspected.
		{"declared very large", "evil", "text/plain", "", 11 << 20, 0, true, false, false},
		{"unrecognised encoding inspected raw", "evil", "text/plain", "x-custom", 0, 0, true, false, false},
		{"read error", "evil", "text/plain", "", -1, 0, false, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := pol(phase("firewall",
				rule("unknown-body", "not known(http.request.body)", "log"),
				rule("evil-body", `http.request.body contains "evil"`, "block"),
			))
			te := newTestEnv(t, Options{MaxBodyInspect: tc.max}, config(p))
			r := req("POST", "/upload", tc.body)
			if tc.ct != "" {
				r.Header.Set("Content-Type", tc.ct)
			}
			if tc.ce != "" {
				r.Header.Set("Content-Encoding", tc.ce)
			}
			if tc.cl != 0 {
				r.ContentLength = tc.cl
			}
			if tc.readFail {
				r.Body = io.NopCloser(io.MultiReader(strings.NewReader("ev"), errReader{}))
			}
			rec, info := te.do(r)
			if blocked := rec.Code == http.StatusForbidden; blocked != tc.blocked {
				t.Fatalf("blocked = %v (status %d), want %v", blocked, rec.Code, tc.blocked)
			}
			unknown := false
			for _, d := range decisions(info) {
				if d.RuleID == "unknown-body" {
					unknown = true
				}
			}
			if unknown != tc.unknown {
				t.Errorf("body unknown = %v, want %v", unknown, tc.unknown)
			}
			if tc.blocked {
				return
			}
			// The origin received the whole body, the buffered prefix included.
			want := tc.body
			if tc.readFail {
				want = "read error: boom"
			}
			if got := te.origin.lastBody(); got != want {
				t.Errorf("origin body = %.40q... (%d bytes), want %d bytes", got, len(got), len(want))
			}
		})
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestBodyReadOnceAcrossStages(t *testing.T) {
	// A firewall rule and a cache rule both read the body: it is buffered
	// once and the origin still gets all of it.
	p := pol(
		phase("firewall", rule("fw", `http.request.body contains "zzz"`, "block")),
		phase("cache", withParams(rule("c", `http.request.body contains "abc"`, "cache"), edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{Bypass: true}})),
	)
	te := newTestEnv(t, Options{MaxBodyInspect: 4}, config(p))
	r := req("POST", "/", "abcdefgh")
	r.Header.Set("Content-Type", "text/plain")
	rec, _ := te.do(r)
	if rec.Code != http.StatusOK || te.origin.lastBody() != "abcdefgh" {
		t.Fatalf("status %d, origin body %q", rec.Code, te.origin.lastBody())
	}
	if c := te.origin.lastCache(); c == nil || !c.Bypass || c.RuleID != "c" {
		t.Errorf("cache directive = %+v", c)
	}
}
