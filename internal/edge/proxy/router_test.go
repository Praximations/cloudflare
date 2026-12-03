package proxy

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestPathMatch(t *testing.T) {
	tests := []struct {
		prefix, path string
		want         bool
	}{
		{"/", "/", true},
		{"/", "/anything/at/all", true},
		{"/", "", true},
		{"/api", "/api", true},
		{"/api", "/api/", true},
		{"/api", "/api/x", true},
		{"/api", "/api/x/y", true},
		{"/api", "/apix", false},
		{"/api", "/ap", false},
		{"/api", "/", false},
		{"/api", "/API", false},
		{"/api/v1", "/api/v1/users", true},
		{"/api/v1", "/api/v10", false},
		{"/api/v1", "/api", false},
	}
	for _, tt := range tests {
		if got := pathMatch(tt.prefix, tt.path); got != tt.want {
			t.Errorf("pathMatch(%q, %q) = %v, want %v", tt.prefix, tt.path, got, tt.want)
		}
	}
}

func routerConfig() *edgeconfig.Config {
	o := edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}
	return baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "full",
			// Final match order as compiled: more specific first.
			hostCfg("www.example.com",
				routeCfg("v2", "/api/v2", "p2"),
				routeCfg("api", "/api/", "p1", "p2"), // trailing slash normalised
				routeCfg("static", "/static", "p3"),
				routeCfg("all", "/", "p0"),
			),
			hostCfg("noroot.example.com", routeCfg("only-api", "/api", "p1")),
			hostCfg("*.example.com", routeCfg("wild", "/", "p0")),
		),
	}, poolCfg("p0", "", o), poolCfg("p1", "", o), poolCfg("p2", "", o), poolCfg("p3", "", o))
}

func TestRouter(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), routerConfig())
	tests := []struct {
		host, path string
		route      string // "" = 404
		pools      []string
	}{
		{"www.example.com", "/", "all", []string{"p0"}},
		{"www.example.com", "/api", "api", []string{"p1", "p2"}},
		{"www.example.com", "/api/users", "api", []string{"p1", "p2"}},
		{"www.example.com", "/api/v2", "v2", []string{"p2"}},
		{"www.example.com", "/api/v2/x", "v2", []string{"p2"}},
		{"www.example.com", "/api/v20", "api", []string{"p1", "p2"}},
		{"www.example.com", "/apix", "all", []string{"p0"}},
		{"www.example.com", "/static/app.js", "static", []string{"p3"}},
		{"noroot.example.com", "/api/x", "only-api", []string{"p1"}},
		{"noroot.example.com", "/other", "", nil},
		{"anything.example.com", "/x", "wild", []string{"p0"}},
	}
	for _, tt := range tests {
		var got *reqctx.Info
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = reqctx.From(r.Context()) })
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "http://"+tt.host+tt.path, nil)
		v.Ingress(v.Router(next)).ServeHTTP(w, r)
		if tt.route == "" {
			if got != nil {
				t.Errorf("%s%s: routed to %s, want 404", tt.host, tt.path, got.RouteID)
			}
			assertEdgeError(t, w, http.StatusNotFound, "no_route")
			continue
		}
		if got == nil {
			t.Errorf("%s%s: not routed (status %d)", tt.host, tt.path, w.Code)
			continue
		}
		if got.RouteID != tt.route || !slices.Equal(got.Pools, tt.pools) {
			t.Errorf("%s%s: route %s pools %v, want %s %v", tt.host, tt.path, got.RouteID, got.Pools, tt.route, tt.pools)
		}
		if cap(got.Pools) != len(got.Pools) {
			t.Errorf("Info.Pools is not clipped; appends would clobber the snapshot")
		}
	}
}

func TestRouterWithoutIngress(t *testing.T) {
	// Stages are usable in isolation: the router resolves the host itself.
	v := mustBuild(t, newRT(Options{}), routerConfig())
	var got *reqctx.Info
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = reqctx.From(r.Context()) })
	info := &reqctx.Info{}
	r := httptest.NewRequest(http.MethodGet, "http://WWW.example.com/api", nil)
	r = r.WithContext(reqctx.With(r.Context(), info))
	v.Router(next).ServeHTTP(httptest.NewRecorder(), r)
	if got != info || info.RouteID != "api" || info.HostMatch != "www.example.com" || info.ZoneName != "example.com" {
		t.Fatalf("info = %+v", info)
	}
	w := httptest.NewRecorder()
	v.Router(next).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://nope.test/", nil))
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host: %d", w.Code)
	}
}
