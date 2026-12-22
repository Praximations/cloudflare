package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// originHSTS is the Strict-Transport-Security the HSTS tests' origin sends.
const originHSTS = "max-age=5"

// hstsOrigin answers every request with originHSTS; /cached/ answers are
// cacheable and count their fetches.
func hstsOrigin(env *testenv.Env, fetches *atomic.Int64) *testenv.Origin {
	return env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", originHSTS)
		if strings.HasPrefix(r.URL.Path, "/cached/") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			fmt.Fprintf(w, "cached#%d", fetches.Add(1))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
}

func wantHSTS(t *testing.T, what string, r response, status int, want ...string) {
	t.Helper()
	if got := r.header.Values("Strict-Transport-Security"); r.status != status || !slices.Equal(got, want) {
		t.Errorf("%s: %s with Strict-Transport-Security %q; want %d with %q", what, r.describe(), got, status, want)
	}
}

// TestHSTSEdge: with -zone-hsts, a zone's policy is the only
// Strict-Transport-Security of its HTTPS answers (proxied, cache hits,
// firewall blocks and challenges), and no plain HTTP answer carries one
// (not even the origin's); the edge's value is never stored in the cache;
// a zone without a policy passes the origin's header on both schemes.
func TestHSTSEdge(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Control: func(o *control.Options) { o.Platform.ZoneHSTS = true }})
	var fetches atomic.Int64
	origin := hstsOrigin(env, &fetches)
	zone := webSite(t, env, "hsts.test", nil, origin)
	webSite(t, env, "other.test", nil, origin)
	env.WaitApplied(putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "block-admin", Expression: `http.path starts_with "/admin"`, Action: "block"},
		model.Rule{ID: "challenge-login", Expression: `http.path starts_with "/login"`, Action: "challenge"}))
	env.WaitCertificate(zone.ID, "www.hsts.test")
	c := env.HTTPClient(0)
	const (
		https = "https://www.hsts.test"
		plain = "http://www.hsts.test"
	)

	// No policy: the origin's header on both schemes.
	wantHSTS(t, "disabled, HTTPS", get(t, c, https+"/"), 200, originHSTS)
	wantHSTS(t, "disabled, HTTP", get(t, c, plain+"/"), 200, originHSTS)

	const p = "max-age=31536000; includeSubDomains"
	patchSettings(t, env, zone.ID, map[string]any{"hsts": map[string]any{"enabled": true, "include_subdomains": true}})
	wantHSTS(t, "enabled, HTTPS", get(t, c, https+"/"), 200, p)
	wantHSTS(t, "enabled, HTTPS, other path", get(t, c, https+"/sts"), 200, p)
	wantHSTS(t, "enabled, HTTP", get(t, c, plain+"/"), 200)

	// Cache: an entry stored from the origin's answer, served as a HIT.
	miss := get(t, c, https+"/cached/a")
	wantHSTS(t, "cache fill, HTTPS", miss, 200, p)
	hit := get(t, c, https+"/cached/a")
	if hit.header.Get(hdrCacheStatus) != "HIT" || hit.body != miss.body {
		t.Fatalf("second HTTPS fetch: %s; want a HIT of %q", hit.describe(), miss.body)
	}
	wantHSTS(t, "cache HIT, HTTPS", hit, 200, p)
	// The scheme is part of the cache key: HTTP has its own entry.
	wantHSTS(t, "cache fill, HTTP", get(t, c, plain+"/cached/a"), 200)
	if r := get(t, c, plain+"/cached/a"); r.header.Get(hdrCacheStatus) != "HIT" {
		t.Fatalf("second HTTP fetch of the cached path: %s; want a HIT", r.describe())
	} else {
		wantHSTS(t, "cache HIT, HTTP", r, 200)
	}

	// Edge answers: a firewall block and a challenge.
	b := get(t, c, https+"/admin")
	expectBlocked(t, "block over HTTPS", b, http.StatusForbidden, "block-admin")
	wantHSTS(t, "block, HTTPS", b, http.StatusForbidden, p)
	wantHSTS(t, "block, HTTP", get(t, c, plain+"/admin"), http.StatusForbidden)
	ch := get(t, c, https+"/login")
	if ch.header.Get(hdrEdgeError) != "challenged" {
		t.Fatalf("challenge over HTTPS: %s", ch.describe())
	}
	wantHSTS(t, "challenge, HTTPS", ch, http.StatusForbidden, p)
	wantHSTS(t, "challenge, HTTP", get(t, c, plain+"/login"), http.StatusForbidden)

	// A Host of another zone on this zone's connection: 421, no header.
	wantHSTS(t, "misdirected", send(t, c, visit{url: https + "/", header: map[string]string{"Host": "www.other.test"}}),
		http.StatusMisdirectedRequest)
	// The other zone has no policy: its origin's header.
	wantHSTS(t, "other zone, HTTP", get(t, c, "http://www.other.test/"), 200, originHSTS)

	// The redirect to HTTPS carries no header; HTTPS still does.
	patchSettings(t, env, zone.ID, map[string]any{"always_use_https": true})
	wantHSTS(t, "redirect", get(t, c, plain+"/x"), http.StatusMovedPermanently)
	wantHSTS(t, "after the redirect, HTTPS", get(t, c, https+"/x"), 200, p)

	// Disabled again: the origin's header, also from the entry cached
	// while the policy was on.
	patchSettings(t, env, zone.ID, map[string]any{"always_use_https": false, "hsts": map[string]any{"enabled": false}})
	wantHSTS(t, "disabled again, HTTPS", get(t, c, https+"/"), 200, originHSTS)
	before := fetches.Load()
	r := get(t, c, https+"/cached/a")
	if r.header.Get(hdrCacheStatus) != "HIT" || fetches.Load() != before {
		t.Fatalf("cached entry after disabling: %s; want a HIT without a fetch", r.describe())
	}
	wantHSTS(t, "cache HIT stored under the policy, now disabled", r, 200, originHSTS)
}

// TestHSTSNotPublished: without -zone-hsts a zone can store an enabled
// policy; the API warns hsts_not_published, no edge sends it, and the
// published config carries no hsts key (byte-compatible with edges that
// predate it).
func TestHSTSNotPublished(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var fetches atomic.Int64
	zone := webSite(t, env, "hsts.test", nil, hstsOrigin(env, &fetches))
	env.WaitCertificate(zone.ID, "www.hsts.test")
	r := env.Do("PATCH", "/api/v1/zones/"+zone.ID+"/settings", map[string]any{
		"always_use_https": true, "hsts": map[string]any{"enabled": true, "include_subdomains": true, "preload": true},
	})
	if r.Status != http.StatusOK || r.Rev == 0 {
		t.Fatalf("PATCH: %d %s", r.Status, r.Body)
	}
	var zr struct {
		Settings model.ZoneSettings    `json:"settings"`
		Warnings []control.ZoneWarning `json:"warnings"`
	}
	r.Decode(t, &zr)
	if !zr.Settings.HSTS.Enabled || !zr.Settings.HSTS.Preload {
		t.Fatalf("stored %+v", zr.Settings.HSTS)
	}
	var kinds []string
	for _, w := range zr.Warnings {
		kinds = append(kinds, w.Kind)
	}
	if !slices.Contains(kinds, control.WarnHSTSNotPublished) || !slices.Contains(kinds, control.WarnHSTSPreload) {
		t.Fatalf("warnings %v", kinds)
	}
	env.WaitApplied(r.Rev)

	c := env.HTTPClient(0)
	wantHSTS(t, "HTTPS", get(t, c, "https://www.hsts.test/"), 200, originHSTS)
	cfg := env.Control.Hub.Current()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Rev < r.Rev || strings.Contains(string(raw), `"hsts"`) {
		t.Fatalf("published config rev %d (write %d) carries an hsts key", cfg.Rev, r.Rev)
	}
}
