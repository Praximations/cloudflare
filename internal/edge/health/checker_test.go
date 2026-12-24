package health

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newTestChecker(t *testing.T, o Options) *Checker {
	t.Helper()
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	c := NewChecker(o)
	t.Cleanup(c.Close)
	return c
}

// stateOf returns the published state of key, and whether key is monitored.
func (c *Checker) stateOf(key string) (state, bool) {
	t := (*c.targets.Load())[key]
	if t == nil {
		return stateUnknown, false
	}
	return t.load(), true
}

func (c *Checker) targetOf(key string) *target { return (*c.targets.Load())[key] }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitState(t *testing.T, c *Checker, key string, want state) {
	t.Helper()
	waitFor(t, key+" to become "+want.String(), func() bool {
		s, _ := c.stateOf(key)
		return s == want
	})
}

func hostPort(t *testing.T, rawURL string) (string, uint16) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return h, uint16(n)
}

func fastCheck(typ string) *edgeconfig.HealthCheck {
	return &edgeconfig.HealthCheck{
		Type:     typ,
		Path:     "/healthz",
		ExpectLo: 200,
		ExpectHi: 299,
		Interval: edgeconfig.Duration(5 * time.Millisecond),
		Timeout:  edgeconfig.Duration(2 * time.Second),
		Rise:     2,
		Fall:     2,
	}
}

func poolWith(id string, hc *edgeconfig.HealthCheck, origins ...edgeconfig.Origin) edgeconfig.Pool {
	for i := range origins {
		origins[i].Key = id + "/" + origins[i].Name
		if origins[i].Weight == 0 {
			origins[i].Weight = 1
		}
	}
	return edgeconfig.Pool{ID: id, Name: id, Strategy: "round_robin", MinHealthy: 1, Origins: origins, HealthCheck: hc}
}

// statusServer answers with a settable status and records what it saw.
type statusServer struct {
	*httptest.Server
	status atomic.Int32
	mu     sync.Mutex
	hosts  []string
	paths  []string
	hits   atomic.Int64
}

func newStatusServer(t *testing.T, tlsServer bool) *statusServer {
	s := &statusServer{}
	s.status.Store(200)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		s.hosts = append(s.hosts, r.Host)
		s.paths = append(s.paths, r.URL.RequestURI())
		s.mu.Unlock()
		if code := int(s.status.Load()); code >= 300 && code < 400 {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(int(s.status.Load()))
		_, _ = w.Write([]byte("ok"))
	})
	s.Server = httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // expected handshake failures
	if tlsServer {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

func (s *statusServer) lastHostPath() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hosts) == 0 {
		return "", ""
	}
	return s.hosts[len(s.hosts)-1], s.paths[len(s.paths)-1]
}

func TestHTTPProbeTransitions(t *testing.T) {
	srv := newStatusServer(t, false)
	addr, port := hostPort(t, srv.URL)
	c := newTestChecker(t, Options{})
	c.Reconcile([]edgeconfig.Pool{poolWith("p", fastCheck("http"), edgeconfig.Origin{Name: "a", Address: addr, Port: port})})

	const key = "p/a"
	waitState(t, c, key, stateHealthy)
	if !c.Healthy(key) || len(c.Unhealthy()) != 0 {
		t.Fatalf("healthy origin reported down: %v", c.Unhealthy())
	}

	srv.status.Store(500)
	waitState(t, c, key, stateUnhealthy)
	if c.Healthy(key) {
		t.Fatal("Healthy = true for an unhealthy origin")
	}
	if got := c.Unhealthy(); !slices.Equal(got, []string{key}) {
		t.Fatalf("Unhealthy() = %v", got)
	}

	srv.status.Store(204)
	waitState(t, c, key, stateHealthy)
	if got := c.Unhealthy(); len(got) != 0 {
		t.Fatalf("Unhealthy() = %v after recovery", got)
	}
}

func TestHTTPProbeRequest(t *testing.T) {
	tests := []struct {
		name      string
		checkHost string
		path      string
		wantHost  func(addr string, port uint16) string
		wantPath  string
	}{
		{"host header from check", "health.example.com", "/healthz?full=1", func(string, uint16) string { return "health.example.com" }, "/healthz?full=1"},
		{"host header defaults to origin address", "", "/", func(a string, _ uint16) string { return a }, "/"},
		{"empty path probes root", "", "", func(a string, _ uint16) string { return a }, "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newStatusServer(t, false)
			addr, port := hostPort(t, srv.URL)
			hc := fastCheck("http")
			hc.Host, hc.Path = tt.checkHost, tt.path
			c := newTestChecker(t, Options{})
			c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
			waitState(t, c, "p/a", stateHealthy)
			host, path := srv.lastHostPath()
			if want := tt.wantHost(addr, port); host != want {
				t.Errorf("Host = %q, want %q", host, want)
			}
			if path != tt.wantPath {
				t.Errorf("path = %q, want %q", path, tt.wantPath)
			}
		})
	}
}

func TestHTTPProbeExpectedStatus(t *testing.T) {
	tests := []struct {
		name   string
		lo, hi int
		status int
		want   state
	}{
		{"in range", 200, 299, 204, stateHealthy},
		{"below range", 300, 399, 204, stateUnhealthy},
		{"above range", 200, 299, 404, stateUnhealthy},
		{"redirect not followed and rejected", 200, 299, 302, stateUnhealthy},
		{"redirect accepted by range", 200, 399, 301, stateHealthy},
		{"exact status", 418, 418, 418, stateHealthy},
		{"zero range defaults to 200-399", 0, 0, 307, stateHealthy},
		{"zero range rejects 5xx", 0, 0, 503, stateUnhealthy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newStatusServer(t, false)
			srv.status.Store(int32(tt.status))
			addr, port := hostPort(t, srv.URL)
			hc := fastCheck("http")
			hc.ExpectLo, hc.ExpectHi = tt.lo, tt.hi
			c := newTestChecker(t, Options{})
			c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
			waitState(t, c, "p/a", tt.want)
		})
	}
}

func TestHTTPSProbe(t *testing.T) {
	srv := newStatusServer(t, true)
	addr, port := hostPort(t, srv.URL)
	trusted := x509.NewCertPool()
	trusted.AddCert(srv.Certificate())

	tests := []struct {
		name       string
		roots      *x509.CertPool
		host       string
		skipVerify bool
		want       state
	}{
		{"verified against RootCAs by IP", trusted, "", false, stateHealthy},
		{"verified with server name from check host", trusted, "example.com", false, stateHealthy},
		{"wrong server name fails verification", trusted, "other.test", false, stateUnhealthy},
		{"untrusted (system roots) fails", nil, "", false, stateUnhealthy},
		{"untrusted but skip_verify", nil, "", true, stateHealthy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hc := fastCheck("https")
			hc.Host, hc.SkipVerify = tt.host, tt.skipVerify
			c := newTestChecker(t, Options{RootCAs: tt.roots})
			c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
			waitState(t, c, "p/a", tt.want)
		})
	}
}

func TestTCPProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			conn.Close()
		}
	}()
	upAddr, upPort := hostPort(t, "tcp://"+ln.Addr().String())

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	downAddr, downPort := hostPort(t, "tcp://"+closed.Addr().String())
	closed.Close()

	hc := fastCheck("tcp")
	hc.Path = ""
	c := newTestChecker(t, Options{DialTimeout: time.Second})
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc,
		edgeconfig.Origin{Name: "up", Address: upAddr, Port: upPort},
		edgeconfig.Origin{Name: "down", Address: downAddr, Port: downPort},
	)})
	waitState(t, c, "p/up", stateHealthy)
	waitState(t, c, "p/down", stateUnhealthy)
	if accepted.Load() == 0 {
		t.Fatal("tcp probe never connected")
	}
	if got := c.Unhealthy(); !slices.Equal(got, []string{"p/down"}) {
		t.Fatalf("Unhealthy() = %v", got)
	}

	// Stop listening: the healthy origin goes down.
	ln.Close()
	waitState(t, c, "p/up", stateUnhealthy)
	if got := c.Unhealthy(); !slices.Equal(got, []string{"p/down", "p/up"}) {
		t.Fatalf("Unhealthy() = %v, want sorted keys", got)
	}
}

// A check of a type this build does not know runs as a tcp check, so that a
// pool still fails over when its origins are down, and every such pool has a
// warning.
func TestUnknownCheckTypeRunsAsTCP(t *testing.T) {
	up := newStatusServer(t, false)
	up.status.Store(500) // only the connection counts
	addr, port := hostPort(t, up.URL)
	origins := func() []edgeconfig.Origin {
		return []edgeconfig.Origin{{Name: "up", Address: addr, Port: port}, {Name: "down", Address: "127.0.0.1", Port: 1}}
	}
	pools := []edgeconfig.Pool{poolWith("p", fastCheck("x-test-check"), origins()...), poolWith("known", fastCheck("tcp"), origins()...), poolWith("nocheck", nil, origins()...)}
	c := newTestChecker(t, Options{})
	c.Reconcile(pools)
	waitState(t, c, "p/up", stateHealthy)
	waitState(t, c, "p/down", stateUnhealthy)
	waitState(t, c, "known/down", stateUnhealthy)
	want := []string{`pool p: unknown health check type "x-test-check": it runs as a tcp check, which only sees whether an origin accepts connections; upgrade this edge`}
	if got := Warnings(pools); !slices.Equal(got, want) {
		t.Fatalf("warnings %q, want %q", got, want)
	}
	if got := Warnings(slices.Repeat(pools, 1000)); len(got) != 1000 {
		t.Fatalf("%d warnings for 1000 pools", len(got))
	}
}

// A tcp check of an origin without a port passes when port 80 or port 443
// accepts a connection: the proxy uses either, by the zone's ssl_mode. Each has
// the whole timeout, and the check takes no longer than that. A check of an
// origin with a port dials that one.
func TestTCPProbePorts(t *testing.T) {
	const timeout = 3 * time.Second
	accept := func(ctx context.Context) error { return ctx.Err() }
	refuse := func(context.Context) error { return errors.New("refused") }
	drop := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() } // a firewall
	slow := func(ctx context.Context) error { time.Sleep(timeout - 1); return ctx.Err() }
	for _, tc := range []struct {
		name          string
		port          uint16
		on80, on443   func(context.Context) error
		dialed, fails string
		took          time.Duration
	}{
		{"http", 0, accept, refuse, "o.test:443 o.test:80", "", 0},
		{"http, a firewall drops port 443", 0, accept, drop, "o.test:443 o.test:80", "", 0},
		{"https only", 0, refuse, accept, "o.test:443 o.test:80", "", 0},
		{"https only, a firewall drops port 80", 0, drop, accept, "o.test:443 o.test:80", "", 0},
		{"https only and slow, a firewall drops port 80", 0, drop, slow, "o.test:443 o.test:80", "", timeout - 1},
		{"dead", 0, refuse, refuse, "o.test:443 o.test:80", "refused; refused", 0},
		{"dead behind a firewall", 0, drop, drop, "o.test:443 o.test:80", "context deadline exceeded; context deadline exceeded", timeout},
		{"port 80 given", 80, refuse, accept, "o.test:80", "refused", 0},
		{"port 443 given", 443, accept, refuse, "o.test:443", "refused", 0},
	} {
		for _, typ := range []string{"tcp", "x-test-check"} {
			t.Run(tc.name+"/"+typ, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					hc := fastCheck(typ)
					hc.Timeout = edgeconfig.Duration(timeout)
					p := newProber("p/a", spec{address: "o.test", port: tc.port, check: *hc}, Options{})
					var mu sync.Mutex
					var dialed []string
					p.dial = func(ctx context.Context, _, addr string) (net.Conn, error) {
						mu.Lock()
						dialed = append(dialed, addr)
						mu.Unlock()
						answer := tc.on80
						if strings.HasSuffix(addr, ":443") {
							answer = tc.on443
						}
						if err := answer(ctx); err != nil {
							return nil, err
						}
						c, _ := net.Pipe()
						return c, nil
					}
					start, got := time.Now(), ""
					if err := p.probe(t.Context()); err != nil {
						got = err.Error()
					}
					took := time.Since(start)
					slices.Sort(dialed)
					if got != tc.fails || strings.Join(dialed, " ") != tc.dialed || took != tc.took {
						t.Fatalf("probe error %q after dialing %q and %s; want %q, %q, %s", got, dialed, took, tc.fails, tc.dialed, tc.took)
					}
				})
			})
		}
	}
}

func TestUnmonitoredOriginsAreHealthy(t *testing.T) {
	c := newTestChecker(t, Options{})
	c.Reconcile([]edgeconfig.Pool{
		poolWith("tun", fastCheck("http"), edgeconfig.Origin{Name: "t", Address: "tunnel:abc"}),
		poolWith("nocheck", nil, edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}),
	})
	for _, key := range []string{"tun/t", "nocheck/a", "never/configured"} {
		if _, monitored := c.stateOf(key); monitored {
			t.Errorf("%s is monitored", key)
		}
		if !c.Healthy(key) {
			t.Errorf("Healthy(%s) = false", key)
		}
	}
	if n := c.running.Load(); n != 0 {
		t.Fatalf("%d probe goroutines running, want 0", n)
	}
}

func TestUnknownIsHealthy(t *testing.T) {
	// A probe that never completes (interval 1h, jitter delays the first
	// probe) leaves the origin unknown, which counts as healthy.
	hc := fastCheck("tcp")
	hc.Interval = edgeconfig.Duration(time.Hour)
	c := newTestChecker(t, Options{Jitter: true})
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1})})
	if s, ok := c.stateOf("p/a"); !ok || s != stateUnknown {
		t.Fatalf("state = %v (monitored %v), want unknown", s, ok)
	}
	if !c.Healthy("p/a") {
		t.Fatal("unknown origin reported unhealthy")
	}
	// Close must not wait for the jitter delay.
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close blocked on a jittered probe")
	}
}

func TestReconcileLifecycle(t *testing.T) {
	base := runtime.NumGoroutine()
	srv := newStatusServer(t, false)
	addr, port := hostPort(t, srv.URL)
	c := NewChecker(Options{Logger: quietLogger()})

	a := edgeconfig.Origin{Name: "a", Address: addr, Port: port}
	b := edgeconfig.Origin{Name: "b", Address: addr, Port: port}
	hc := fastCheck("http")
	hc.Rise, hc.Fall = 1, 1

	// Start two.
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, a, b)})
	if n := c.running.Load(); n != 2 {
		t.Fatalf("running = %d, want 2", n)
	}
	waitState(t, c, "p/a", stateHealthy)
	waitState(t, c, "p/b", stateHealthy)
	ta := c.targetOf("p/a")

	// Unchanged spec (weight changes do not matter) keeps the target and its state.
	b2 := b
	b2.Weight = 7
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, a, b2)})
	if c.targetOf("p/a") != ta {
		t.Fatal("unchanged origin was restarted")
	}
	if s, _ := c.stateOf("p/a"); s != stateHealthy {
		t.Fatalf("state lost across a no-op reconcile: %v", s)
	}

	// Remove one.
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, a)})
	if n := c.running.Load(); n != 1 {
		t.Fatalf("running = %d after removal, want 1", n)
	}
	if _, ok := c.stateOf("p/b"); ok {
		t.Fatal("removed origin still monitored")
	}

	// Make it unhealthy, then change the check: the target restarts with its
	// state reset to unknown (fall 5 and a 1h interval keep it there).
	srv.status.Store(500)
	waitState(t, c, "p/a", stateUnhealthy)
	changed := *hc
	changed.Fall = 5
	changed.Interval = edgeconfig.Duration(time.Hour)
	c.Reconcile([]edgeconfig.Pool{poolWith("p", &changed, a)})
	if c.targetOf("p/a") == ta {
		t.Fatal("changed check did not restart the target")
	}
	if s, _ := c.stateOf("p/a"); s != stateUnknown {
		t.Fatalf("state after restart = %v, want unknown", s)
	}
	if !c.Healthy("p/a") {
		t.Fatal("restarted (unknown) origin reported unhealthy")
	}

	// Address/port change also restarts.
	ta = c.targetOf("p/a")
	moved := a
	moved.Port = port + 1
	c.Reconcile([]edgeconfig.Pool{poolWith("p", &changed, moved)})
	if c.targetOf("p/a") == ta {
		t.Fatal("changed port did not restart the target")
	}
	if n := c.running.Load(); n != 1 {
		t.Fatalf("running = %d, want 1", n)
	}

	// Removing the check stops probing.
	c.Reconcile([]edgeconfig.Pool{poolWith("p", nil, a)})
	if n := c.running.Load(); n != 0 {
		t.Fatalf("running = %d after removing the check, want 0", n)
	}

	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, a, b)})
	c.Close()
	if n := c.running.Load(); n != 0 {
		t.Fatalf("running = %d after Close, want 0", n)
	}
	c.Close() // idempotent
	c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, a, b)})
	if n := c.running.Load(); n != 0 {
		t.Fatalf("Reconcile after Close started %d probes", n)
	}
	if !c.Healthy("p/a") || len(c.Unhealthy()) != 0 {
		t.Fatal("closed checker reports unhealthy origins")
	}
	srv.Close()

	waitFor(t, "goroutines to exit", func() bool { return runtime.NumGoroutine() <= base+2 })
}

func TestConcurrentReadsDuringReconcile(t *testing.T) {
	srv := newStatusServer(t, false)
	addr, port := hostPort(t, srv.URL)
	c := newTestChecker(t, Options{})
	hc := fastCheck("http")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = c.Healthy("p/a")
					_ = c.Unhealthy()
				}
			}
		}()
	}
	for i := 0; i < 50; i++ {
		o := edgeconfig.Origin{Name: "a", Address: addr, Port: port}
		h := *hc
		h.Rise = 1 + i%3
		c.Reconcile([]edgeconfig.Pool{poolWith("p", &h, o)})
	}
	close(stop)
	wg.Wait()
}

func TestDuplicateKeysKeepFirst(t *testing.T) {
	c := newTestChecker(t, Options{Jitter: true})
	hc := fastCheck("tcp")
	hc.Interval = edgeconfig.Duration(time.Hour)
	p1 := poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1})
	p2 := poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: "127.0.0.2", Port: 2})
	c.Reconcile([]edgeconfig.Pool{p1, p2})
	if got := c.targetOf("p/a").spec.address; got != "127.0.0.1" {
		t.Fatalf("address = %s, want the first", got)
	}
	if n := c.running.Load(); n != 1 {
		t.Fatalf("running = %d", n)
	}
}
