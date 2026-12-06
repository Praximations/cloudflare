package conformance

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Every URL and prefix purge the control plane accepts invalidates, at the
// edge, exactly the cached responses of the URLs it names, however the
// value was written (with or without a scheme, with "://" in the path or
// query, with characters that need escaping).
func TestPurgeValuesRoundTripThroughEdgeCache(t *testing.T) {
	c := newCP(t)
	c.zone(t, "example.com", nil) // new zones cache by default
	cfg := c.published(t)
	if zoneOf(t, cfg, "example.com").Cache == nil {
		t.Fatal("the zone has no cache section")
	}

	urls := []struct {
		purge  string // as written in the purge request
		target string // as visitors request it
	}{
		{"https://example.com/a", "/a"},
		{"http://example.com/b?x=1&y=2", "/b?x=1&y=2"},
		{"https://example.com/redirect?to=https://other.test/x", "/redirect?to=https://other.test/x"},
		{"example.com/redirect2?to=https://other.test/x", "/redirect2?to=https://other.test/x"},
		{"https://example.com/proxy/http://other.test/", "/proxy/http://other.test/"},
		{"example.com/proxy2/https://other.test/y?z=ftp://w", "/proxy2/https://other.test/y?z=ftp://w"},
		{"https://example.com/caf%C3%A9?q=a%20b", "/caf%C3%A9?q=a%20b"},
		{"https://example.com/über", "/%C3%BCber"},
		{"https://example.com/with%20space", "/with%20space"},
		{"https://EXAMPLE.com/Upper", "/Upper"},
		{"https://example.com/forced?", "/forced?"},
	}
	prefixes := []struct{ purge, target string }{
		{"https://example.com/static/", "/static/app.js"},
		{"example.com/assets/v2?", "/assets/v2?build=7"},
		{"example.com/mirror/http://other.test/", "/mirror/http://other.test/file"},
	}
	keep := []string{"/keep", "/static-other/app.js", "/redirect?to=https://other.test/y", "/b?x=1"}

	rt := cache.NewRuntime(cache.Options{Logger: quietLogger(), Now: c.clock.Now})
	o := &origin{}
	view, err := rt.Build(cfg)
	if err != nil || len(view.Warnings()) != 0 {
		t.Fatalf("cache Build: %v %q", err, view.Warnings())
	}
	get := func(cfg *edgeconfig.Config, v *cache.View, target string) {
		t.Helper()
		rec := serve(v.Stage(o), cfg, zoneOf(t, cfg, "example.com"), newRequest(http.MethodGet, "example.com", target, "", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", target, rec.Code)
		}
	}
	var all []string
	for _, u := range urls {
		all = append(all, u.target)
	}
	for _, p := range prefixes {
		all = append(all, p.target)
	}
	all = append(all, keep...)
	for _, target := range all {
		get(cfg, view, target)
		n := o.count()
		get(cfg, view, target)
		if o.count() != n {
			t.Fatalf("GET %s is not served from the cache before the purge", target)
		}
	}

	// Purge a while later.
	c.clock.Advance(10 * time.Second)
	req := control.PurgeRequest{}
	for _, u := range urls {
		req.URLs = append(req.URLs, u.purge)
	}
	if _, _, err := c.svc.PurgeCache(context.Background(), "", req); err == nil {
		t.Fatal("PurgeCache without a zone succeeded")
	}
	zones, err := c.svc.ListZones(context.Background())
	if err != nil || len(zones) != 1 {
		t.Fatalf("ListZones = %v, %v", zones, err)
	}
	res, _, err := c.svc.PurgeCache(context.Background(), zones[0].ID, req)
	if err != nil {
		t.Fatalf("URL purge: %v", err)
	}
	t.Logf("normalised URL purges: %q", res.Values)
	req = control.PurgeRequest{}
	for _, p := range prefixes {
		req.Prefixes = append(req.Prefixes, p.purge)
	}
	if res, _, err = c.svc.PurgeCache(context.Background(), zones[0].ID, req); err != nil {
		t.Fatalf("prefix purge: %v", err)
	}
	t.Logf("normalised prefix purges: %q", res.Values)

	cfg2 := c.published(t)
	if got := len(zoneOf(t, cfg2, "example.com").Cache.Purges); got != 2 {
		t.Fatalf("published purges = %d, want 2", got)
	}
	view2, err := rt.Build(cfg2)
	if err != nil || len(view2.Warnings()) != 0 {
		t.Fatalf("cache Build: %v %q", err, view2.Warnings())
	}
	for _, target := range all {
		n := o.count()
		get(cfg2, view2, target)
		purged := o.count() != n
		want := true
		for _, k := range keep {
			if k == target {
				want = false
			}
		}
		if purged != want {
			t.Errorf("GET %s after the purge: fetched from origin = %v, want %v", target, purged, want)
		}
	}
}
