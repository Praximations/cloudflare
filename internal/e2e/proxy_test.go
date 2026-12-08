package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// seen records what an origin received.
type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) handler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Clone(r.Context()))
		s.mu.Unlock()
		_, _ = io.WriteString(w, body)
	})
}

func (s *seen) last(t *testing.T) *http.Request {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		t.Fatal("the origin received nothing")
	}
	return s.reqs[len(s.reqs)-1]
}

// TestHTTPAndHTTPSProxying sends visitors through an edge to origins
// chosen by route and path: over HTTP and over HTTPS with the zone's
// certificate from the dev CA (selected by SNI), with the forwarding
// headers the origin relies on.
func TestHTTPAndHTTPSProxying(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var web, api seen
	// ssl_mode full (the default): the edge talks HTTPS to the origins.
	webOrigin := env.TLSOrigin(web.handler("web"))
	apiOrigin := env.TLSOrigin(api.handler("api"))

	zone, _ := env.CreateZone("example.test", nil)
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	webPool, _ := env.CreatePool(model.Pool{Name: "web", Origins: []model.Origin{webOrigin.PoolOrigin("web-1")}})
	apiPool, _ := env.CreatePool(model.Pool{Name: "api", Origins: []model.Origin{apiOrigin.PoolOrigin("api-1")}})
	env.CreateRoute(zone.ID, model.Route{Host: "www.example.test", Pools: []string{webPool.ID}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.example.test", PathPrefix: "/api", Pools: []string{apiPool.ID}})
	env.WaitApplied(rev)
	cert := env.WaitCertificate(zone.ID, "www.example.test")
	client := env.HTTPClient(0)

	for _, tc := range []struct {
		url, want, proto string
		origin           *seen
	}{
		{"http://www.example.test/", "web", "http", &web},
		{"http://www.example.test/api/users", "api", "http", &api},
		{"http://www.example.test/apix", "web", "http", &web}, // prefixes match whole segments
		{"https://www.example.test/", "web", "https", &web},
		{"https://www.example.test/api", "api", "https", &api},
	} {
		r := get(t, client, tc.url)
		if r.status != http.StatusOK || r.body != tc.want {
			t.Errorf("GET %s: %d %q (%s); want 200 %q", tc.url, r.status, r.body, r.header.Get("X-Edge-Error"), tc.want)
			continue
		}
		in := tc.origin.last(t)
		for h, want := range map[string]string{
			"Host":              "www.example.test", // the visitor's Host
			"X-Forwarded-Proto": tc.proto,
			"X-Forwarded-Host":  "www.example.test",
			"X-Forwarded-For":   "127.0.0.1",
			"X-Edge-Client-IP":  "127.0.0.1",
			"CDN-Loop":          "platform",
		} {
			got := in.Header.Get(h)
			if h == "Host" {
				got = in.Host
			}
			if got != want {
				t.Errorf("GET %s: the origin got %s %q, want %q", tc.url, h, got, want)
			}
		}
		if in.Header.Get("X-Edge-Request-ID") == "" {
			t.Errorf("GET %s: no X-Edge-Request-ID at the origin", tc.url)
		}
	}

	// The HTTPS listener presents the zone's certificate from the dev CA
	// for the SNI name (the client trusts only the dev CA).
	resp, err := client.Get("https://www.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	leaf := resp.TLS.PeerCertificates[0]
	if !slices.Contains(leaf.DNSNames, "*.example.test") || resp.TLS.ServerName != "www.example.test" {
		t.Fatalf("certificate names %v for SNI %q", leaf.DNSNames, resp.TLS.ServerName)
	}
	if sum := sha256.Sum256(leaf.Raw); hex.EncodeToString(sum[:]) != cert.SHA256 {
		t.Fatalf("served certificate %x, the zone's is %s", sum, cert.SHA256)
	}

	// No zone for the SNI name: no certificate, the handshake fails.
	if _, err := client.Get("https://www.unknown.test/"); err == nil {
		t.Fatal("HTTPS for a name without a zone succeeded")
	}
	// A Host of another zone than the SNI name is misdirected (421), and
	// so is a host without a route.
	req, _ := http.NewRequest("GET", "https://www.example.test/", nil)
	req.Host = "other.test"
	if r := mustDo(t, client, req); r.status != http.StatusMisdirectedRequest {
		t.Fatalf("Host other than SNI: %d, want 421", r.status)
	}
	if r := get(t, client, "http://nothing.test/"); r.status != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host: %d, want 421", r.status)
	}

	// Plain HTTP is redirected once always_use_https is set.
	rev = env.Call("PATCH", "/api/v1/zones/"+zone.ID+"/settings", map[string]any{"always_use_https": true}, nil)
	env.WaitApplied(rev)
	r := get(t, client, "http://www.example.test/x?y=1")
	if r.status != http.StatusMovedPermanently || r.header.Get("Location") != "https://www.example.test/x?y=1" {
		t.Fatalf("always_use_https: %d Location %q", r.status, r.header.Get("Location"))
	}
}

// TestLoadBalancing spreads requests over a pool's two origins.
func TestLoadBalancing(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	a, b := env.Origin(text("a")), env.Origin(text("b"))
	zone, _ := env.CreateZone("lb.test", map[string]any{"ssl_mode": "flexible"})
	pool, _ := env.CreatePool(model.Pool{
		Name:     "web",
		Strategy: model.LBRoundRobin,
		Origins:  []model.Origin{a.PoolOrigin("a"), b.PoolOrigin("b")},
	})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.lb.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)

	const n = 40
	counts := map[string]int{}
	for range n {
		r := get(t, env.HTTPClient(0), "http://www.lb.test/")
		if r.status != http.StatusOK {
			t.Fatalf("GET: %d %s", r.status, r.header.Get("X-Edge-Error"))
		}
		counts[r.body]++
	}
	// Round robin alternates; allow for the odd skew.
	if counts["a"] < n/4 || counts["b"] < n/4 || counts["a"]+counts["b"] != n {
		t.Fatalf("requests per origin %v; want both well used", counts)
	}
}

// TestFailoverActiveHealth fails a route over from its primary pool to its
// backup pool when the active health checks see the primary's origin go
// down, and back when it recovers. The control plane learns the origin's
// health from the edge's reports.
func TestFailoverActiveHealth(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Edge: reportEvery(100 * time.Millisecond)})
	var down atomic.Bool
	primary := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" && down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "primary")
	}))
	backup := env.Origin(text("backup"))
	zone, _ := env.CreateZone("failover.test", map[string]any{"ssl_mode": "flexible"})
	check := &model.HealthCheck{
		Type: "http", Path: "/health", ExpectStatus: "200",
		Interval: model.Duration(time.Second), Timeout: model.Duration(500 * time.Millisecond), Rise: 1, Fall: 1,
	}
	p1, _ := env.CreatePool(model.Pool{Name: "primary", Origins: []model.Origin{primary.PoolOrigin("p")}, HealthCheck: check})
	p2, _ := env.CreatePool(model.Pool{Name: "backup", Origins: []model.Origin{backup.PoolOrigin("b")}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.failover.test", Pools: []string{p1.ID, p2.ID}})
	env.WaitApplied(rev)
	client := env.HTTPClient(0)
	served := func(want string) func() error {
		return func() error {
			if r := get(t, client, "http://www.failover.test/"); r.body != want {
				return fmt.Errorf("served %d %q", r.status, r.body)
			}
			return nil
		}
	}
	env.Eventually("the primary pool serves", served("primary"))

	down.Store(true)
	env.Eventually("failover to the backup pool", served("backup"))
	for range 5 {
		if err := served("backup")(); err != nil {
			t.Fatalf("after failover: %v", err)
		}
	}
	env.Eventually("the control plane reports the primary origin unhealthy", func() error {
		var health struct {
			Items []struct {
				Key         string   `json:"key"`
				Healthy     bool     `json:"healthy"`
				UnhealthyOn []string `json:"unhealthy_on"`
			} `json:"items"`
		}
		env.Call("GET", "/api/v1/pools/"+p1.ID+"/health", nil, &health)
		if len(health.Items) != 1 || health.Items[0].Healthy || !slices.Equal(health.Items[0].UnhealthyOn, []string{env.Edge(0).ID()}) {
			return fmt.Errorf("pool health %+v", health.Items)
		}
		return nil
	})

	down.Store(false)
	env.Eventually("back to the primary pool", served("primary"))
}

// TestFailoverPassive takes an origin that stops answering out of
// rotation without active health checks: visitors' requests are retried on
// the other origin after the failed connection, and passive health ejects
// the dead origin, so requests that cannot be retried (with a body) no
// longer reach it.
func TestFailoverPassive(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	a, b := env.Origin(text("a")), env.Origin(text("b"))
	zone, _ := env.CreateZone("passive.test", map[string]any{"ssl_mode": "flexible"})
	pool, _ := env.CreatePool(model.Pool{
		Name:    "web",
		Origins: []model.Origin{a.PoolOrigin("a"), b.PoolOrigin("b")},
		Outlier: &model.OutlierDetection{ConsecutiveFailures: 1, BaseEjection: model.Duration(time.Minute)},
	})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.passive.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)
	client := env.HTTPClient(0)
	bodies := map[string]bool{}
	for range 4 {
		bodies[get(t, client, "http://www.passive.test/").body] = true
	}
	if !bodies["a"] || !bodies["b"] {
		t.Fatalf("both origins should serve before the failure: %v", bodies)
	}

	a.Close()
	// Requests without a body are retried on the other origin after a
	// failed connection: visitors see no error, and the failure ejects a.
	for i := range 6 {
		if r := get(t, client, "http://www.passive.test/"); r.status != http.StatusOK || r.body != "b" {
			t.Fatalf("GET %d after the origin died: %d %q %s", i, r.status, r.body, r.header.Get("X-Edge-Error"))
		}
	}
	// Requests with a body are never retried; they still all succeed
	// because the dead origin is ejected.
	for i := range 6 {
		if r := do(t, client, "POST", "http://www.passive.test/form", "k=v"); r.status != http.StatusOK || r.body != "b" {
			t.Fatalf("POST %d after the ejection: %d %q %s", i, r.status, r.body, r.header.Get("X-Edge-Error"))
		}
	}
}

// TestCacheHit caches a cacheable response at the edge: the second request
// is a HIT served without the origin, and the Edge-Cache-Status header says
// so; responses the origin marks private are never stored.
func TestCacheHit(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var hits atomic.Int64
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasPrefix(r.URL.Path, "/private") {
			w.Header().Set("Cache-Control", "private, max-age=60")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=60")
		}
		_, _ = fmt.Fprintf(w, "content of %s", r.URL.Path)
	}))
	zone, _ := env.CreateZone("cache.test", map[string]any{"ssl_mode": "flexible"})
	pool, _ := env.CreatePool(model.Pool{Name: "web", Origins: []model.Origin{origin.PoolOrigin("o")}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.cache.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)
	client := env.HTTPClient(0)

	for i, want := range []string{"MISS", "HIT", "HIT"} {
		r := get(t, client, "http://www.cache.test/logo.png")
		if r.status != http.StatusOK || r.body != "content of /logo.png" || r.header.Get("Edge-Cache-Status") != want {
			t.Fatalf("request %d: %d %q Edge-Cache-Status %q; want %s", i, r.status, r.body, r.header.Get("Edge-Cache-Status"), want)
		}
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("the origin saw %d requests, want 1", n)
	}
	for i := range 2 {
		r := get(t, client, "http://www.cache.test/private/me")
		if st := r.header.Get("Edge-Cache-Status"); r.status != http.StatusOK || st == "HIT" {
			t.Fatalf("private request %d: %d Edge-Cache-Status %q", i, r.status, st)
		}
	}
	if n := hits.Load(); n != 3 {
		t.Fatalf("the origin saw %d requests, want 3 (private responses are not cached)", n)
	}
}

// TestStrictOrigin checks ssl_mode strict end to end: the edge verifies
// the origin's certificate (for the visitor's host name) with its origin
// CAs (assemble.EdgeConfig.OriginRootCAs). An edge given the CA that
// signed the origin's certificate proxies; an edge without it (the system
// pool) refuses the origin.
func TestStrictOrigin(t *testing.T) {
	caPEM, caKey, err := certs.GenerateCA("origin test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := certs.NewDevCA(caPEM, caKey, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := assemble.DevTLSConfig(context.Background(), ca, "www.strict.test")
	if err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewUnstartedServer(text("verified origin"))
	origin.TLS = tlsConfig
	origin.StartTLS()
	t.Cleanup(origin.Close)
	oaddr := netip.MustParseAddrPort(origin.Listener.Addr().String())

	env := testenv.Start(t, testenv.Options{Edges: 2, Edge: func(i int, c *assemble.EdgeConfig) {
		if i == 0 {
			c.OriginRootCAs = ca.Pool()
		}
	}})
	zone, _ := env.CreateZone("strict.test", map[string]any{"ssl_mode": "strict"})
	pool, _ := env.CreatePool(model.Pool{Name: "strict", Origins: []model.Origin{{Name: "o", Address: oaddr.Addr().String(), Port: oaddr.Port()}}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.strict.test", Pools: []string{pool.ID}})
	env.WaitApplied(rev)

	if r := get(t, env.HTTPClient(0), "http://www.strict.test/"); r.status != http.StatusOK || r.body != "verified origin" {
		t.Fatalf("edge with the origin CA: %d %q %s", r.status, r.body, r.header.Get("X-Edge-Error"))
	}
	if r := get(t, env.HTTPClient(1), "http://www.strict.test/"); r.status != http.StatusBadGateway {
		t.Fatalf("edge without the origin CA: %d %q, want 502 (certificate not verified)", r.status, r.body)
	}
}

// reportEvery makes edges report their status every d (default 15s), so
// that the control plane sees health changes quickly.
func reportEvery(d time.Duration) func(int, *assemble.EdgeConfig) {
	return func(_ int, c *assemble.EdgeConfig) {
		base := c.Tune
		c.Tune = func(o *edge.Options) {
			if base != nil {
				base(o)
			}
			o.ReportInterval = d
		}
	}
}

// mustDo sends req and fails the test on a transport error.
func mustDo(t *testing.T, client *http.Client, req *http.Request) response {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return response{status: resp.StatusCode, header: resp.Header, body: string(b)}
}
