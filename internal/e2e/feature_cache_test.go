package e2e

import (
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// cacheOrigin answers every request with a body naming the request and a
// per-URL fetch number, so a cached answer is recognisable; the path
// prefix picks the caching headers.
type cacheOrigin struct {
	*testenv.Origin
	fetches counter
	total   atomic.Int64
}

func newCacheOrigin(env *testenv.Env) *cacheOrigin {
	o := &cacheOrigin{}
	o.Origin = env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.total.Add(1)
		n := o.fetches.add(r.Host + r.URL.RequestURI())
		h := w.Header()
		switch p := r.URL.Path; {
		case strings.HasPrefix(p, "/static/"), strings.HasPrefix(p, "/browser/"), strings.HasPrefix(p, "/bypass/"), strings.HasPrefix(p, "/short/"):
			h.Set("Cache-Control", "public, max-age=3600")
			h.Set("Cache-Tag", "static, asset-"+path.Base(p))
		case strings.HasPrefix(p, "/private/"):
			h.Set("Cache-Control", "private, max-age=3600")
		case strings.HasPrefix(p, "/nostore/"):
			h.Set("Cache-Control", "no-store")
		}
		// /api/, /search/ and /plain/ carry no freshness information.
		fmt.Fprintf(w, "%s%s#%d", r.Host, r.URL.RequestURI(), n)
	}))
	return o
}

// TestFeatureCache drives the edge cache through cache-phase rules, zone
// cache settings and purges, all through the API: explicit freshness is
// stored (MISS, then HIT without an origin fetch); a rule's edge TTL makes
// a response without freshness cacheable and overrides the origin's
// lifetime, but never makes a private or no-store response storable; a
// bypass rule skips the cache; a browser TTL rewrites Cache-Control; purges
// by URL, prefix, tag, host and everything each turn exactly the matching
// entries into a MISS; the query string is part of the key, sorted, or
// ignored as the zone setting or a rule says.
func TestFeatureCache(t *testing.T) {
	clock := &offsetClock{}
	env := testenv.Start(t, testenv.Options{
		// Purges are stamped request time + MaxClockSkew; with 1ms an entry
		// refetched after a purge is applied is not purged again.
		Control: func(o *control.Options) { o.MaxClockSkew = time.Millisecond },
		Edge:    tuneEdges(func(_ int, o *edge.Options) { o.Now = clock.Now }),
	})
	origin := newCacheOrigin(env)
	zone := webSite(t, env, "cache.test", nil, origin.Origin, "www", "img")
	base := "/api/v1/zones/" + zone.ID
	cacheRule := func(id, prefix string, p model.CacheParams) model.Rule {
		return model.Rule{ID: id, Expression: `http.path starts_with "` + prefix + `"`, Action: "cache", Params: &model.RuleParams{Cache: &p}}
	}
	env.WaitApplied(putRules(t, env, zone.ID, "cache",
		cacheRule("api-ttl", "/api/", model.CacheParams{EdgeTTL: model.Duration(time.Minute)}),
		cacheRule("private-ttl", "/private/", model.CacheParams{EdgeTTL: model.Duration(time.Minute)}),
		cacheRule("nostore-ttl", "/nostore/", model.CacheParams{EdgeTTL: model.Duration(time.Minute)}),
		cacheRule("bypass", "/bypass/", model.CacheParams{Bypass: true}),
		cacheRule("browser-ttl", "/browser/", model.CacheParams{BrowserTTL: model.Duration(30 * time.Second)}),
		cacheRule("short-ttl", "/short/", model.CacheParams{EdgeTTL: model.Duration(10 * time.Second)}),
		cacheRule("search-ignore-query", "/search/", model.CacheParams{EdgeTTL: model.Duration(time.Minute), IgnoreQuery: true}),
	))

	c := env.HTTPClient(0)
	// fetch requests u and checks the cache status; a HIT must not reach
	// the origin, anything else must (exactly once). It returns the body.
	fetch := func(what, u, status string) string {
		t.Helper()
		before := origin.total.Load()
		r := send(t, c, visit{url: u})
		fetched := origin.total.Load() - before
		if r.status != http.StatusOK || r.header.Get(hdrCacheStatus) != status {
			t.Errorf("%s: GET %s: %s; want 200 %s", what, u, r.describe(), status)
		} else if want := int64(1); status == "HIT" && fetched != 0 || status != "HIT" && fetched != want {
			t.Errorf("%s: GET %s: %s with %d origin fetches", what, u, status, fetched)
		}
		return r.body
	}
	hit := func(what, u, body string) {
		t.Helper()
		if got := fetch(what, u, "HIT"); got != body {
			t.Errorf("%s: GET %s: HIT body %q, want the stored %q", what, u, got, body)
		}
	}
	const www, img = "http://www.cache.test", "http://img.cache.test"

	// Origin freshness, rule eligibility and TTL overrides.
	a := fetch("static, first", www+"/static/a", "MISS")
	hit("static, second", www+"/static/a", a)
	if r := send(t, c, visit{method: "HEAD", url: www + "/static/a"}); r.status != http.StatusOK || r.header.Get(hdrCacheStatus) != "HIT" {
		t.Errorf("HEAD of a stored GET: %s", r.describe())
	}
	fetch("no freshness, no rule", www+"/plain/x", "MISS")
	fetch("no freshness, no rule, again", www+"/plain/x", "MISS")
	api := fetch("edge TTL rule makes it cacheable", www+"/api/data", "MISS")
	hit("edge TTL rule, second", www+"/api/data", api)
	fetch("private despite an edge TTL", www+"/private/me", "MISS")
	fetch("private despite an edge TTL, again", www+"/private/me", "MISS")
	fetch("no-store despite an edge TTL", www+"/nostore/x", "MISS")
	fetch("no-store despite an edge TTL, again", www+"/nostore/x", "MISS")
	fetch("bypass rule", www+"/bypass/x", "BYPASS")
	fetch("bypass rule, again", www+"/bypass/x", "BYPASS")
	fetch("browser TTL", www+"/browser/x", "MISS")
	if r := send(t, c, visit{url: www + "/browser/x"}); r.header.Get(hdrCacheStatus) != "HIT" || r.header.Get("Cache-Control") != "max-age=30" {
		t.Errorf("browser TTL: %s Cache-Control %q; want a HIT with max-age=30", r.describe(), r.header.Get("Cache-Control"))
	}
	if r := send(t, c, visit{url: www + "/static/a"}); r.header.Get("Cache-Tag") != "" || r.header.Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("static answer: Cache-Tag %q (want it stripped), Cache-Control %q (want the origin's)", r.header.Get("Cache-Tag"), r.header.Get("Cache-Control"))
	}

	// Query strings: part of the key by default (include); a rule can
	// ignore them.
	q := fetch("query, first", www+"/static/q?a=1&b=2", "MISS")
	hit("query, same", www+"/static/q?a=1&b=2", q)
	fetch("query, reordered (include)", www+"/static/q?b=2&a=1", "MISS")
	s := fetch("rule ignoring the query", www+"/search/?q=one", "MISS")
	hit("rule ignoring the query, other query", www+"/search/?q=two", s)

	// Purges, each through the API and applied with the next snapshot.
	b := fetch("static b", www+"/static/b", "MISS")
	ia := fetch("other host", img+"/static/a", "MISS")
	purge := func(what string, body map[string]any, kind string) {
		t.Helper()
		var res control.PurgeResult
		rev := env.Call("POST", base+"/purge_cache", body, &res)
		if rev == 0 || res.Kind != kind || res.ZoneID != zone.ID {
			t.Fatalf("purge %s: rev %d, result %+v", what, rev, res)
		}
		env.WaitApplied(rev)
	}
	purge("url", map[string]any{"urls": []string{"https://www.cache.test/static/a"}}, "url")
	a = fetch("purged URL", www+"/static/a", "MISS")
	hit("purged URL, refetched", www+"/static/a", a)
	hit("other URL", www+"/static/b", b)
	hit("same path on another host", img+"/static/a", ia)
	hit("API entry", www+"/api/data", api)

	purge("tag", map[string]any{"tags": []string{"ASSET-B"}}, "tag")
	b = fetch("purged tag", www+"/static/b", "MISS")
	hit("purged tag, refetched", www+"/static/b", b)
	hit("other tag", www+"/static/a", a)

	purge("prefix", map[string]any{"prefixes": []string{"www.cache.test/static/"}}, "prefix")
	a = fetch("purged prefix (a)", www+"/static/a", "MISS")
	b = fetch("purged prefix (b)", www+"/static/b", "MISS")
	hit("outside the prefix", www+"/api/data", api)
	hit("prefix on another host", img+"/static/a", ia)

	purge("host", map[string]any{"hosts": []string{"img.cache.test"}}, "host")
	ia = fetch("purged host", img+"/static/a", "MISS")
	hit("purged host, refetched", img+"/static/a", ia)
	hit("other host", www+"/static/a", a)

	purge("everything", map[string]any{"purge_everything": true}, "everything")
	fetch("purge everything (www)", www+"/static/a", "MISS")
	fetch("purge everything (img)", img+"/static/a", "MISS")
	fetch("purge everything (api)", www+"/api/data", "MISS")

	if r := env.Do("POST", base+"/purge_cache", map[string]any{"urls": []string{"www.cache.test/x"}, "tags": []string{"x"}}); r.Status < 400 || r.Status > 499 {
		t.Errorf("purge with two selectors: %d %s; want a 4xx", r.Status, r.Body)
	}

	// Zone query-string modes.
	patchSettings(t, env, zone.ID, map[string]any{"cache": map[string]any{"query_string": "sort"}})
	so := fetch("sorted query, first", www+"/static/s?a=1&b=2", "MISS")
	hit("sorted query, reordered", www+"/static/s?b=2&a=1", so)
	fetch("sorted query, other value", www+"/static/s?a=1&b=3", "MISS")
	patchSettings(t, env, zone.ID, map[string]any{"cache": map[string]any{"query_string": "ignore"}})
	ig := fetch("ignored query, first", www+"/static/i?v=1", "MISS")
	hit("ignored query, other value", www+"/static/i?v=2", ig)
	hit("ignored query, none", www+"/static/i", ig)

	// The edge TTL also shortens the origin's lifetime (10s instead of an
	// hour): once the edge's clock passes it the entry is expired.
	sh := fetch("short edge TTL", www+"/short/x", "MISS")
	hit("short edge TTL, fresh", www+"/short/x", sh)
	st := fetch("origin lifetime", www+"/static/long", "MISS")
	clock.Advance(11 * time.Second)
	fetch("short edge TTL, expired", www+"/short/x", "EXPIRED")
	hit("origin lifetime, still fresh", www+"/static/long", st)
}
