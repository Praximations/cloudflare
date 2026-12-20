package assemble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// adminGet sends GET path to an admin base URL with client c (header h
// added) and returns the status and body; status 0 when no answer came.
func adminGet(c *http.Client, base, path string, h http.Header) (int, string) {
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		return 0, err.Error()
	}
	for k, v := range h {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// enrollingEdge starts NewEdge in the background; the result arrives on
// the returned channel (the edge closed unless keep).
type newEdgeResult struct {
	e   *Edge
	err error
	at  time.Time
}

func startNewEdge(ctx context.Context, cfg EdgeConfig) <-chan newEdgeResult {
	out := make(chan newEdgeResult, 1)
	go func() {
		e, err := NewEdge(ctx, cfg)
		out <- newEdgeResult{e, err, time.Now()}
	}()
	return out
}

// TestEnrollStatusRefused: an edge that must enroll, with -control-kex
// require, against a control plane that refuses the hybrid handshake,
// serves its admin listener meanwhile: /livez 200, /readyz 503 with the
// class of the failure, /metrics (edge_ready 0, the failures by class, the
// alarms), /status behind the admin token with control_kex_refused and
// enrollment_failed:kex_refused and the last error; a request through an
// edge proxy is refused. The data-plane listener is not served, nothing
// reaches the control plane, the failure is logged with its class, and a
// stop (SIGTERM) ends NewEdge at once and closes the listeners.
func TestEnrollStatusRefused(t *testing.T) {
	f := newFakeControl(t, false, tls.X25519, tls.CurveP256)
	lns, err := Listen(ListenAddrs{HTTP: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	cfg := EdgeConfig{EdgeID: "e", ControlURL: f.URL, HTTPClient: f.client(), JoinToken: "jt_x.secret", StateDir: t.TempDir(),
		ControlKexRequire: true, KexSelfTest: func(context.Context) error { return nil },
		AdminToken: "admin-token", Listeners: lns, Logger: slog.New(slog.NewTextHandler(&logs, nil))}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := startNewEdge(ctx, cfg)

	c := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer c.CloseIdleConnections()
	admin := "http://" + lns.Admin.Addr().String()
	waitFor(t, "/readyz to report the refusal", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "the last one: kex_refused")
	})
	if code, body := adminGet(c, admin, "/livez", nil); code != http.StatusOK || !strings.Contains(body, `"live": true`) {
		t.Errorf("/livez: %d %s", code, body)
	}
	code, metrics := adminGet(c, admin, "/metrics", nil)
	for _, want := range []string{"\nedge_ready 0\n", "\nedge_alarms 2\n", "\nedge_enrolling 1\n", "\nedge_enrollment_attempts_total ",
		"\nedge_enrollment_failures_total{class=\"kex_refused\"} ", "# TYPE edge_tls_handshakes_total counter\n"} {
		if code != http.StatusOK || !strings.Contains(metrics, want) {
			t.Errorf("/metrics: %d, no %q:\n%s", code, want, metrics)
		}
	}
	if code, _ := adminGet(c, admin, "/status", nil); code != http.StatusUnauthorized {
		t.Errorf("/status without the token: %d", code)
	}
	code, body := adminGet(c, admin, "/status", http.Header{"Authorization": {"Bearer admin-token"}})
	var doc enrollStatusDoc
	if err := json.Unmarshal([]byte(body), &doc); err != nil || code != http.StatusOK {
		t.Fatalf("/status: %d %s %v", code, body, err)
	}
	if want := []string{edge.AlarmControlKexRefused, edge.AlarmEnrollmentFailedPrefix + enrollKexRefused}; !slices.Equal(doc.Alarms, want) {
		t.Errorf("alarms %v, want %v", doc.Alarms, want)
	}
	if doc.Phase != "enrolling" || doc.Ready || doc.Enrollment.ControlKex != "require" || doc.Enrollment.Attempts == 0 ||
		doc.Enrollment.Failures[enrollKexRefused] == 0 || !strings.Contains(doc.Enrollment.LastError, "handshake") || doc.Enrollment.NextAttempt.IsZero() {
		t.Errorf("/status %+v", doc)
	}
	if code, _ := adminGet(c, admin, "/readyz", http.Header{"Cdn-Loop": {"edge"}}); code != http.StatusForbidden {
		t.Errorf("a request through an edge proxy: %d, want 403", code)
	}
	if code, _ := adminGet(c, admin, "/debug/config", nil); code != http.StatusNotFound {
		t.Errorf("/debug/config while enrolling: %d, want 404", code)
	}
	// The data plane is not served.
	if code, body := adminGet(&http.Client{Timeout: 300 * time.Millisecond}, "http://"+lns.HTTP.Addr().String(), "/", nil); code != 0 {
		t.Errorf("the HTTP listener answered while enrolling: %d %s", code, body)
	}
	if f.hits.Load() != 0 {
		t.Errorf("%d requests reached the classical control plane", f.hits.Load())
	}
	if l := logs.String(); !strings.Contains(l, "enrollment failed; retrying") || !strings.Contains(l, "class=kex_refused") ||
		!strings.Contains(l, "alarm="+edge.AlarmControlKexRefused) || !strings.Contains(l, "serving the enrollment status") {
		t.Errorf("logs:\n%s", l)
	}

	stopped := time.Now()
	cancel()
	select {
	case r := <-res:
		if r.e != nil || !errors.Is(r.err, context.Canceled) {
			t.Fatalf("NewEdge: %v %v, want context.Canceled", r.e, r.err)
		}
		if d := r.at.Sub(stopped); d > 2*time.Second {
			t.Errorf("NewEdge returned %s after the stop", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("NewEdge did not return after the stop")
	}
	for _, ln := range []net.Listener{lns.Admin, lns.HTTP} {
		if conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
			conn.Close()
			t.Errorf("listener %s still open after NewEdge failed", ln.Addr())
		}
	}
}

// switchControl is a control plane over TLS that refuses the hybrid
// (X25519 and P-256 only) while refuse is set, and enrolls (answers an
// identity) otherwise; every other request is answered 503.
type switchControl struct {
	*httptest.Server
	refuse atomic.Bool
	pool   *x509.CertPool
}

func newSwitchControl(t *testing.T) *switchControl {
	t.Helper()
	s := &switchControl{}
	s.refuse.Store(true)
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == configsync.EnrollPath {
			now := time.Now()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(configsync.Identity{NodeID: "nd_e", Token: "node-token", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
			return
		}
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	s.Config.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError)
	s.TLS = &tls.Config{}
	s.StartTLS()
	base := s.TLS.Clone()
	s.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		c := base.Clone()
		if s.refuse.Load() {
			c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
		}
		return c, nil
	}
	s.pool = x509.NewCertPool()
	s.pool.AddCert(s.Certificate())
	t.Cleanup(s.Close)
	return s
}

// TestEnrollStatusHandover: the enrollment status server serves the admin
// listener with the admin TLS config, and once the control plane accepts
// the hybrid and enrollment completes, the same listener (never closed:
// same address) is served by the edge's own admin server.
func TestEnrollStatusHandover(t *testing.T) {
	s := newSwitchControl(t)
	lns, err := Listen(ListenAddrs{Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	adminTLS := &tls.Config{Certificates: s.TLS.Certificates} // httptest's certificate: 127.0.0.1
	dir := t.TempDir()
	cfg := EdgeConfig{EdgeID: "e", ControlURL: s.URL, HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.pool}}},
		JoinToken: "jt_x.secret", StateDir: dir, ControlKexRequire: true, KexSelfTest: func(context.Context) error { return nil },
		AdminTLS: adminTLS, Listeners: lns, Logger: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := startNewEdge(ctx, cfg)

	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.pool}}, Timeout: 5 * time.Second}
	defer c.CloseIdleConnections()
	admin := "https://" + lns.Admin.Addr().String()
	waitFor(t, "the enrollment status over TLS", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "kex_refused")
	})
	s.refuse.Store(false)
	var e *Edge
	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("NewEdge: %v", r.err)
		}
		e = r.e
	case <-time.After(20 * time.Second):
		t.Fatal("enrollment did not complete")
	}
	if id := e.Identity(); id == nil || id.NodeID != "nd_e" {
		t.Fatalf("identity %+v", id)
	}
	if _, err := os.Stat(cfg.IdentityPath()); err != nil {
		t.Fatalf("identity not saved: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	waitFor(t, "the edge's own admin server on the same address", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "no configuration loaded")
	})
	if code, metrics := adminGet(c, admin, "/metrics", nil); code != http.StatusOK || !strings.Contains(metrics, "edge_config_rev") || strings.Contains(metrics, "edge_enrolling") {
		t.Errorf("/metrics after the handover: %d\n%s", code, metrics)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
	if conn, err := net.DialTimeout("tcp", lns.Admin.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Error("the admin listener is still open after Run")
	}
}

// TestEnrollStatusFinal: a final enrollment error (the self-test fails
// under ControlKexRequire; a refusal) still ends NewEdge at once, with the
// admin listener closed. The self-test runs before anything is served:
// the enrollment status server never starts (no answer on the admin
// listener while the self-test runs, no "serving the enrollment status"
// line), and the failure is logged once.
func TestEnrollStatusFinal(t *testing.T) {
	f := newFakeControl(t, false)
	lns, err := Listen(ListenAddrs{Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	var (
		logs     syncBuffer
		runs     atomic.Int32
		answered atomic.Int32
	)
	selfTest := func(context.Context) error {
		runs.Add(1)
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 300 * time.Millisecond}
		if code, _ := adminGet(c, "http://"+lns.Admin.Addr().String(), "/readyz", nil); code != 0 {
			answered.Add(1)
		}
		return fmt.Errorf("%w: test", tlskex.ErrPQUnavailable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = NewEdge(ctx, EdgeConfig{EdgeID: "e", ControlURL: f.URL, HTTPClient: f.client(), JoinToken: "jt_x.secret", StateDir: t.TempDir(),
		ControlKexRequire: true, Listeners: lns, Logger: slog.New(slog.NewTextHandler(&logs, nil)), KexSelfTest: selfTest})
	if !errors.Is(err, errControlKexGated) || ctx.Err() != nil {
		t.Fatalf("NewEdge: %v (ctx %v); want a final errControlKexGated", err, ctx.Err())
	}
	if conn, err := net.DialTimeout("tcp", lns.Admin.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Error("the admin listener is still open")
	}
	if runs.Load() != 1 || answered.Load() != 0 || f.hits.Load() != 0 {
		t.Errorf("self-test ran %d times, the admin listener answered %d times during it, %d requests reached the control plane; want 1, 0, 0",
			runs.Load(), answered.Load(), f.hits.Load())
	}
	l := logs.String()
	if strings.Contains(l, "serving the enrollment status") || strings.Contains(l, "enrollment failed; retrying") || strings.Count(l, "control plane not contacted") != 1 {
		t.Errorf("logs:\n%s", l)
	}
}

// TestEnrollStatusAdminToken: the enrollment status server checks the
// admin token as the edge's own admin server does (surrounding white
// space ignored, as edge.New): the same request is accepted before and
// after the hand-over, a wrong token is refused.
func TestEnrollStatusAdminToken(t *testing.T) {
	s := newSwitchControl(t)
	lns, err := Listen(ListenAddrs{Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := EdgeConfig{EdgeID: "e", ControlURL: s.URL, HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: s.pool}}},
		JoinToken: "jt_x.secret", StateDir: t.TempDir(), ControlKexRequire: true, KexSelfTest: func(context.Context) error { return nil },
		AdminToken: " admin-token\n", Listeners: lns, Logger: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := startNewEdge(ctx, cfg)

	c := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer c.CloseIdleConnections()
	admin := "http://" + lns.Admin.Addr().String()
	good, bad := http.Header{"Authorization": {"Bearer admin-token"}}, http.Header{"Authorization": {"Bearer admin-token-x"}}
	waitFor(t, "the enrollment status", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "kex_refused")
	})
	if code, body := adminGet(c, admin, "/status", good); code != http.StatusOK || !strings.Contains(body, `"phase": "enrolling"`) {
		t.Errorf("/status while enrolling, with the token: %d %s", code, body)
	}
	if code, _ := adminGet(c, admin, "/status", bad); code != http.StatusUnauthorized {
		t.Errorf("/status while enrolling, with a wrong token: %d", code)
	}
	s.refuse.Store(false)
	var e *Edge
	select {
	case r := <-res:
		if r.err != nil {
			t.Fatalf("NewEdge: %v", r.err)
		}
		e = r.e
	case <-time.After(20 * time.Second):
		t.Fatal("enrollment did not complete")
	}
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	waitFor(t, "the edge's own admin server", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "no configuration loaded")
	})
	if code, body := adminGet(c, admin, "/status", good); code != http.StatusOK || strings.Contains(body, `"phase": "enrolling"`) {
		t.Errorf("the edge's /status with the same token: %d %s", code, body)
	}
	if code, _ := adminGet(c, admin, "/status", bad); code != http.StatusUnauthorized {
		t.Errorf("the edge's /status with a wrong token: %d", code)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// TestEnrollLogRateLimit: failures of one class are logged at most once
// per enrollLogEvery (the next line counts the others); a new class is
// logged at once.
func TestEnrollLogRateLimit(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	s := &enrollStatus{now: func() time.Time { return now }, failures: map[string]uint64{}}
	step := func(class string, d time.Duration, wantLog bool, wantUnlogged int) {
		t.Helper()
		now = now.Add(d)
		logIt, n := s.failed(errors.New("x"), class, now.Add(time.Second))
		if logIt != wantLog || n != wantUnlogged {
			t.Fatalf("%s after %s: log %v (%d unlogged), want %v (%d)", class, d, logIt, n, wantLog, wantUnlogged)
		}
	}
	step(enrollConnect, 0, true, 0)
	step(enrollConnect, time.Second, false, 0)
	step(enrollConnect, 2*time.Second, false, 0)
	step(enrollConnect, enrollLogEvery, true, 2)
	step(enrollKexRefused, time.Second, true, 0)
	step(enrollKexRefused, time.Second, false, 0)
	step(enrollConnect, time.Second, true, 1)
	if s.failures[enrollConnect] != 5 || s.failures[enrollKexRefused] != 2 || s.lastClass != enrollConnect {
		t.Errorf("state %+v", s)
	}
	s.mu.Lock()
	alarms := s.alarmsLocked()
	s.mu.Unlock()
	if !slices.Equal(alarms, []string{edge.AlarmEnrollmentFailedPrefix + enrollConnect}) {
		t.Errorf("alarms %v", alarms)
	}
}

// TestEnrollErrorClass: the classes of enrollment failures.
func TestEnrollErrorClass(t *testing.T) {
	refusedHS := &url.Error{Op: "Post", URL: "https://cp", Err: &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}}
	for _, c := range []struct {
		err     error
		require bool
		want    string
	}{
		{&configsync.StatusError{StatusCode: 503}, true, enrollHTTPStatus},
		{refusedHS, true, enrollKexRefused},
		{refusedHS, false, enrollTLS},
		{&url.Error{Op: "Post", URL: "https://cp", Err: &tls.CertificateVerificationError{Err: errors.New("x509: unknown authority")}}, true, enrollCertificate},
		{&url.Error{Op: "Post", URL: "https://cp", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: fmt.Errorf("%w (p:443): tls: bad", tlskex.ErrProxyHandshake)}}, true, enrollProxy},
		{&url.Error{Op: "Post", URL: "https://cp", Err: &net.OpError{Op: "proxyconnect", Net: "tcp", Err: errors.New("connection refused")}}, false, enrollProxy},
		{&url.Error{Op: "Post", URL: "https://cp", Err: &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "cp"}}}, false, enrollDNS},
		{&url.Error{Op: "Post", URL: "https://cp", Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}}, false, enrollConnect},
		{&url.Error{Op: "Post", URL: "https://cp", Err: context.DeadlineExceeded}, false, enrollTimeout},
		{io.ErrUnexpectedEOF, false, enrollOther},
	} {
		if got := enrollErrorClass(c.err, c.require); got != c.want {
			t.Errorf("enrollErrorClass(%v, %v) = %s, want %s", c.err, c.require, got, c.want)
		}
	}
}

// TestAdminHandoff: one listener served by two servers in turn, never
// closed in between: a connection made while neither serves is answered
// by the second; closing the first view leaves the listener open, closing
// the second closes it.
func TestAdminHandoff(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := newAdminHandoff(ln)
	first, second := h.view(false), h.view(true)
	if first.Addr().String() != ln.Addr().String() {
		t.Fatalf("view address %s", first.Addr())
	}
	serve := func(l net.Listener, name string) *http.Server {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) })}
		go func() { _ = srv.Serve(l) }()
		return srv
	}
	base := "http://" + ln.Addr().String()
	get := func() string {
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
		_, body := adminGet(c, base, "/", nil)
		return body
	}
	a := serve(first, "first")
	if got := get(); got != "first" {
		t.Fatalf("got %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Accept on a closed view: %v", err)
	}
	pending := make(chan string, 1)
	go func() { pending <- get() }() // connects while no server serves
	time.Sleep(50 * time.Millisecond)
	b := serve(second, "second")
	if got := <-pending; got != "second" {
		t.Fatalf("pending request got %q", got)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		conn.Close()
		t.Fatal("the listener is open after the final view closed")
	}
	if err := second.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("second Close: %v", err)
	}
}
