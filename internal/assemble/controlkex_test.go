package assemble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// fakeControl is a control plane that answers every request 503; it
// counts the requests that reached its handler.
type fakeControl struct {
	*httptest.Server
	hits atomic.Int64
	pool *x509.CertPool
}

// newFakeControl serves over TLS restricted to groups (nil: Go's
// defaults), or over plain HTTP when plain.
func newFakeControl(t *testing.T, plain bool, groups ...tls.CurveID) *fakeControl {
	t.Helper()
	f := &fakeControl{}
	f.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	f.Config.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError) // expected handshake failures
	if plain {
		f.Start()
	} else {
		f.TLS = &tls.Config{CurvePreferences: groups}
		f.StartTLS()
		f.pool = x509.NewCertPool()
		f.pool.AddCert(f.Certificate())
	}
	t.Cleanup(f.Close)
	return f
}

// client returns a client trusting f.
func (f *fakeControl) client() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.pool}}}
}

// kexEdge builds an edge in shared-token mode polling f (not run).
func kexEdge(t *testing.T, f *fakeControl, tweak func(*EdgeConfig)) *Edge {
	t.Helper()
	cfg := EdgeConfig{EdgeID: "e", ControlURL: f.URL, Token: "t", Logger: quiet(), KexSelfTest: func(context.Context) error { return nil }}
	if f.pool != nil {
		cfg.HTTPClient = f.client()
	}
	if tweak != nil {
		tweak(&cfg)
	}
	e, err := NewEdge(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewEdge: %v", err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// report sends one report to the control plane (answered 503 by a fake)
// and returns the error of the flush.
func report(t *testing.T, e *Edge) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.HTTPSource.Report(ctx, configsync.Status{EdgeID: "e"}); err != nil {
		return err
	}
	return e.HTTPSource.Flush(ctx)
}

func hasAlarm(e *Edge, a string) bool { return slices.Contains(e.Edge.Status().Alarms, a) }

// TestControlLinkObserved: every request to ControlURL is recorded under
// control_client: through the caller's *http.Transport (https), a client
// with a nil Transport (a clone of http.DefaultTransport, which stays
// untouched) and no client at all (plain http:// to loopback). A
// control plane restricted to X25519 raises control_link_classical in
// prefer mode, and requests still go through.
func TestControlLinkObserved(t *testing.T) {
	dt := http.DefaultTransport.(*http.Transport)
	dial := reflect.ValueOf(dt.DialContext).Pointer()

	t.Run("caller's transport, https", func(t *testing.T) {
		f := newFakeControl(t, false)
		given := f.client()
		tr := given.Transport
		e := kexEdge(t, f, func(c *EdgeConfig) { c.HTTPClient = given })
		_ = report(t, e)
		mon := e.Edge.TLSKex()
		if mon.Count(tlskex.PathControlClient, tlskex.LabelX25519MLKEM768) == 0 || f.hits.Load() == 0 {
			t.Fatalf("control_client %+v, hits %d", mon.Snapshot().Paths[tlskex.PathControlClient], f.hits.Load())
		}
		if given.Transport != tr {
			t.Error("the caller's http.Client was modified")
		}
		if hasAlarm(e, edge.AlarmControlLinkClassical) || hasAlarm(e, edge.AlarmControlLinkPlaintext) {
			t.Errorf("alarms %v", e.Edge.Status().Alarms)
		}
	})
	t.Run("nil transport and no client, http loopback", func(t *testing.T) {
		f := newFakeControl(t, true)
		for _, c := range []*http.Client{{}, nil} {
			e := kexEdge(t, f, func(cfg *EdgeConfig) { cfg.HTTPClient = c })
			_ = report(t, e)
			if n := e.Edge.TLSKex().Count(tlskex.PathControlClient, tlskex.LabelPlaintext); n == 0 {
				t.Fatalf("client %v: no plaintext control_client connection recorded", c)
			}
			if hasAlarm(e, edge.AlarmControlLinkPlaintext) || hasAlarm(e, edge.AlarmControlLinkClassical) {
				t.Errorf("loopback http alarms %v", e.Edge.Status().Alarms)
			}
		}
		if reflect.ValueOf(dt.DialContext).Pointer() != dial { // (Transport.Clone itself sets the original's HTTP/2 TLS defaults)
			t.Error("http.DefaultTransport was modified")
		}
	})
	t.Run("classical control plane, prefer", func(t *testing.T) {
		f := newFakeControl(t, false, tls.X25519)
		e := kexEdge(t, f, nil)
		_ = report(t, e)
		if f.hits.Load() == 0 {
			t.Fatal("prefer mode did not reach a classical control plane")
		}
		if last, _ := e.Edge.TLSKex().Last(tlskex.PathControlClient); last.Label != tlskex.LabelX25519 {
			t.Fatalf("last control_client %+v", last)
		}
		if !hasAlarm(e, edge.AlarmControlLinkClassical) {
			t.Fatalf("alarms %v, want %s", e.Edge.Status().Alarms, edge.AlarmControlLinkClassical)
		}
	})
	t.Run("other RoundTripper", func(t *testing.T) {
		f := newFakeControl(t, true)
		var logs syncBuffer
		e := kexEdge(t, f, func(c *EdgeConfig) {
			c.HTTPClient = &http.Client{Transport: roundTripFunc(http.DefaultTransport.RoundTrip)}
			c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		})
		_ = report(t, e)
		if f.hits.Load() == 0 || len(e.Edge.TLSKex().Snapshot().Paths[tlskex.PathControlClient].Counts) != 0 {
			t.Fatalf("hits %d, recorded %+v", f.hits.Load(), e.Edge.TLSKex().Snapshot().Paths[tlskex.PathControlClient])
		}
		if !strings.Contains(logs.String(), "cannot be observed") {
			t.Errorf("no log line about the unobserved transport:\n%s", logs.String())
		}
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestControlLinkPlaintextAlarm: http:// to a non-loopback host
// (AllowInsecure) raises control_link_plaintext.
func TestControlLinkPlaintextAlarm(t *testing.T) {
	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "e", ControlURL: "http://192.0.2.1:8000", Token: "t", AllowInsecure: true, Logger: quiet(),
		KexSelfTest: func(context.Context) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if !hasAlarm(e, edge.AlarmControlLinkPlaintext) {
		t.Fatalf("alarms %v", e.Edge.Status().Alarms)
	}
}

// TestControlKexRequire: with ControlKexRequire the edge refuses a
// classical control plane at the handshake (no request reaches it; alarm
// control_kex_refused, cleared by a later success), talks to a hybrid
// one, does not count a certificate failure as a key-exchange refusal,
// and is refused with http://, another RoundTripper or no ControlURL.
func TestControlKexRequire(t *testing.T) {
	require := func(c *EdgeConfig) { c.ControlKexRequire = true }

	classical := newFakeControl(t, false, tls.X25519, tls.CurveP256)
	e := kexEdge(t, classical, require)
	if hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatal("control_kex_refused before any request")
	}
	if err := report(t, e); err == nil || !tlskex.HandshakeFailed(err) {
		t.Fatalf("report to a classical control plane: %v, want a handshake failure", err)
	}
	if classical.hits.Load() != 0 {
		t.Fatalf("%d requests reached the classical control plane", classical.hits.Load())
	}
	if !hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("alarms %v, want %s", e.Edge.Status().Alarms, edge.AlarmControlKexRefused)
	}

	hybrid := newFakeControl(t, false)
	e = kexEdge(t, hybrid, require)
	_ = report(t, e)
	if hybrid.hits.Load() == 0 || hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("hybrid control plane: hits %d, alarms %v", hybrid.hits.Load(), e.Edge.Status().Alarms)
	}
	if last, _ := e.Edge.TLSKex().Last(tlskex.PathControlClient); !last.Hybrid() {
		t.Fatalf("last control_client %+v", last)
	}

	// A certificate the edge does not trust is not a key-exchange refusal.
	e = kexEdge(t, hybrid, func(c *EdgeConfig) {
		require(c)
		c.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
	})
	if err := report(t, e); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("a certificate failure raised %s", edge.AlarmControlKexRefused)
	}

	for _, c := range []struct {
		name string
		cfg  EdgeConfig
		want string
	}{
		{"http", EdgeConfig{ControlURL: "http://127.0.0.1:1"}, "https://"},
		{"other RoundTripper", EdgeConfig{ControlURL: hybrid.URL, HTTPClient: &http.Client{Transport: roundTripFunc(http.DefaultTransport.RoundTrip)}}, "*http.Transport"},
		{"hub", EdgeConfig{Hub: configsync.NewHub(configsync.HubOptions{Logger: quiet()})}, "needs ControlURL"},
	} {
		c.cfg.EdgeID, c.cfg.Token, c.cfg.Logger, c.cfg.ControlKexRequire = "e", "t", quiet(), true
		if c.cfg.Hub != nil {
			c.cfg.Token = ""
		}
		if e, err := NewEdge(context.Background(), c.cfg); err == nil || !strings.Contains(err.Error(), c.want) {
			if e != nil {
				e.Close()
			}
			t.Errorf("%s: NewEdge error %v, want one mentioning %q", c.name, err, c.want)
		}
	}
}

// TestControlKexRefusedCancelled: a request cancelled in flight gives no
// verdict: after a refused handshake raised control_kex_refused, a request
// whose context ends while it waits for the control plane keeps the alarm
// (it neither sets nor clears it).
func TestControlKexRefusedCancelled(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
	cert.Close()
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	classical := &tls.Config{Certificates: cert.TLS.Certificates, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
	// The control plane's address: it refuses the handshake as a
	// classical-only server until hang is set, then accepts connections
	// and never answers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hang atomic.Bool
	held := make(chan net.Conn, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if hang.Load() {
				held <- c
				continue
			}
			go func() {
				_ = tls.Server(c, classical).Handshake()
				_ = c.Close()
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		for {
			select {
			case c := <-held:
				_ = c.Close()
			default:
				return
			}
		}
	})

	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "e", ControlURL: "https://" + ln.Addr().String(), Token: "t", Logger: quiet(),
		ControlKexRequire: true, KexSelfTest: func(context.Context) error { return nil },
		HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	if err := report(t, e); !tlskex.HandshakeFailed(err) || !hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("refused handshake: %v, alarms %v", err, e.Edge.Status().Alarms)
	}

	hang.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		c := <-held // the request reached the control plane's address: cancel it there
		held <- c
		cancel()
	}()
	if err := e.HTTPSource.Flush(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled report: %v, want context.Canceled", err)
	}
	if !hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("a cancelled request cleared %s: alarms %v", edge.AlarmControlKexRefused, e.Edge.Status().Alarms)
	}
}

// closeOnRead is a client connection that closes itself at its first
// Read: the client sends its ClientHello and goes away.
type closeOnRead struct{ net.Conn }

func (c closeOnRead) Read([]byte) (int, error) {
	_ = c.Conn.Close()
	return 0, io.EOF
}

// TestControlKexRequireSelfTest: with ControlKexRequire and a self-test
// that fails (beyond only the defaults being classical), nothing is sent
// to the control plane: requests fail at once (alarm control_kex_refused,
// one error log line) and enrollment fails without retrying. When only the
// defaults are classical (ErrDefaultClassical) the Require'd link works.
// The self-test runs once per edge.
func TestControlKexRequireSelfTest(t *testing.T) {
	f := newFakeControl(t, false)
	var runs atomic.Int64
	failing := func(context.Context) error {
		runs.Add(1)
		return fmt.Errorf("%w: test", tlskex.ErrPQUnavailable)
	}
	var logs syncBuffer
	e := kexEdge(t, f, func(c *EdgeConfig) {
		c.ControlKexRequire, c.KexSelfTest = true, failing
		c.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	for range 2 {
		if err := report(t, e); !errors.Is(err, errControlKexGated) {
			t.Fatalf("report: %v, want errControlKexGated", err)
		}
	}
	if f.hits.Load() != 0 {
		t.Fatalf("%d requests reached the control plane", f.hits.Load())
	}
	if !hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("alarms %v", e.Edge.Status().Alarms)
	}
	if n := strings.Count(logs.String(), "control plane not contacted"); n != 1 {
		t.Errorf("%d error log lines, want 1:\n%s", n, logs.String())
	}
	if err := e.Edge.Run(canceledCtx()); err != nil { // the edge's own self-test reuses the result
		t.Fatalf("Run: %v", err)
	}
	if runs.Load() != 1 || !hasAlarm(e, edge.AlarmPQUnavailable) {
		t.Fatalf("self-test ran %d times; alarms %v", runs.Load(), e.Edge.Status().Alarms)
	}

	// Enrollment is not retried: the self-test will not pass later.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := NewEdge(ctx, EdgeConfig{EdgeID: "e", ControlURL: f.URL, HTTPClient: f.client(), JoinToken: "jt_x.secret", StateDir: t.TempDir(),
		ControlKexRequire: true, KexSelfTest: failing, Logger: quiet()})
	if !errors.Is(err, errControlKexGated) || ctx.Err() != nil {
		t.Fatalf("enrollment: %v (ctx %v); want a final errControlKexGated", err, ctx.Err())
	}

	// Only the defaults classical: the Require'd link is post-quantum.
	e = kexEdge(t, f, func(c *EdgeConfig) {
		c.ControlKexRequire = true
		c.KexSelfTest = func(context.Context) error {
			return fmt.Errorf("%w: %w: test", tlskex.ErrPQUnavailable, tlskex.ErrDefaultClassical)
		}
	})
	_ = report(t, e)
	if f.hits.Load() == 0 || hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("ErrDefaultClassical: hits %d, alarms %v", f.hits.Load(), e.Edge.Status().Alarms)
	}
}

func canceledCtx() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// TestControlServerKex: the API listener records its handshakes
// (control_server, served by GET /api/v1/tls); KexRequire refuses a
// classical client at the handshake, needs a TLS listener, and a failing
// self-test makes it a start error (without KexRequire: recorded, no
// error).
func TestControlServerKex(t *testing.T) {
	ctx := context.Background()
	cert := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
	cert.Close()
	serverTLS := &tls.Config{Certificates: cert.TLS.Certificates}
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	clientFor := func(groups ...tls.CurveID) *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, CurvePreferences: groups}}}
	}
	base := func() ControlConfig {
		return ControlConfig{AdminTokens: []string{adminToken}, Logger: quiet(), Options: control.Options{DevMode: true, Platform: testPlatform()},
			KexSelfTest: func(context.Context) error { return nil }}
	}
	serve := func(t *testing.T, cfg ControlConfig) (*Control, string) {
		t.Helper()
		ctl, err := NewControl(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- ctl.Run(rctx, ln, serverTLS) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Run: %v", err)
			}
			_ = ctl.Close()
		})
		return ctl, "https://" + ln.Addr().String()
	}
	get := func(c *http.Client, url string) (*http.Response, error) {
		req, _ := http.NewRequest(http.MethodGet, url+"/api/v1/tls", nil)
		req.Header.Set("Authorization", "Bearer "+adminToken)
		return c.Do(req)
	}

	t.Run("prefer", func(t *testing.T) {
		ctl, url := serve(t, base())
		for _, c := range []*http.Client{clientFor(), clientFor(tls.X25519)} {
			resp, err := get(c, url)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/tls: %d", resp.StatusCode)
			}
		}
		m := ctl.TLSKex
		if m.Count(tlskex.PathControlServer, tlskex.LabelX25519MLKEM768) != 1 || m.Count(tlskex.PathControlServer, tlskex.LabelX25519) != 1 {
			t.Fatalf("control_server %+v", m.Snapshot().Paths[tlskex.PathControlServer])
		}
		if !m.SelfTest().OK {
			t.Fatalf("self-test %+v", m.SelfTest())
		}
	})
	t.Run("aborted handshakes", func(t *testing.T) {
		// Clients that reject the certificate (they abort after the
		// server's Finished) or send only a ClientHello are not counted:
		// only completed handshakes are.
		var logs syncBuffer
		cfg := base()
		cfg.Logger = slog.New(slog.NewTextHandler(&logs, nil))
		ctl, url := serve(t, cfg)
		addr := strings.TrimPrefix(url, "https://")
		const rejecting = 3
		for range rejecting {
			if _, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: x509.NewCertPool(), CurvePreferences: []tls.CurveID{tls.CurveP256}}); err == nil {
				t.Fatal("a client without the CA completed the handshake")
			}
		}
		raw, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = tls.Client(closeOnRead{raw}, &tls.Config{InsecureSkipVerify: true}).Handshake() //nolint:gosec // never completes
		_ = raw.Close()
		deadline := time.Now().Add(5 * time.Second)
		for strings.Count(logs.String(), "TLS handshake error") < rejecting+1 {
			if time.Now().After(deadline) {
				t.Fatalf("the server's handshake errors were not logged:\n%s", logs.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := ctl.TLSKex.Snapshot().Paths[tlskex.PathControlServer]; got.Total != 0 {
			t.Fatalf("aborted handshakes counted: %+v", got)
		}
		resp, err := get(clientFor(), url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if got := ctl.TLSKex.Snapshot().Paths[tlskex.PathControlServer]; got.Total != 1 || got.Hybrid != 1 {
			t.Fatalf("control_server %+v, want one hybrid handshake", got)
		}
	})
	t.Run("require", func(t *testing.T) {
		cfg := base()
		cfg.KexRequire = true
		ctl, url := serve(t, cfg)
		if _, err := get(clientFor(tls.X25519, tls.CurveP256), url); err == nil || !tlskex.HandshakeFailed(err) {
			t.Fatalf("classical client: %v, want a handshake failure", err)
		}
		resp, err := get(clientFor(), url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if last, _ := ctl.TLSKex.Last(tlskex.PathControlServer); !last.Hybrid() {
			t.Fatalf("last control_server %+v", last)
		}
		if serverTLS.CurvePreferences != nil {
			t.Fatal("the caller's TLS config was modified")
		}
	})
	t.Run("require without TLS", func(t *testing.T) {
		cfg := base()
		cfg.KexRequire = true
		ctl, err := NewControl(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ctl.Close()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if err := ctl.Run(ctx, ln, nil); err == nil || !strings.Contains(err.Error(), "TLS") {
			t.Fatalf("Run: %v", err)
		}
	})
	t.Run("self-test failure", func(t *testing.T) {
		cfg := base()
		cfg.KexSelfTest = func(context.Context) error { return fmt.Errorf("%w: test", tlskex.ErrPQUnavailable) }
		ctl, err := NewControl(ctx, cfg)
		if err != nil {
			t.Fatalf("prefer: %v", err)
		}
		if st := ctl.TLSKex.SelfTest(); !st.Ran || st.OK {
			t.Fatalf("self-test %+v", st)
		}
		_ = ctl.Close()
		cfg.KexRequire = true
		if ctl, err := NewControl(ctx, cfg); err == nil {
			_ = ctl.Close()
			t.Fatal("require: NewControl started with a failing self-test")
		}
		cfg.KexSelfTest = func(context.Context) error {
			return fmt.Errorf("%w: %w: test", tlskex.ErrPQUnavailable, tlskex.ErrDefaultClassical)
		}
		ctl, err = NewControl(ctx, cfg)
		if err != nil {
			t.Fatalf("require, only the defaults classical: %v", err)
		}
		_ = ctl.Close()
	})
}

// TestObserveACME: the ACME client records its handshakes under acme
// (plaintext for an http:// directory); the caller's ACMEConfig is not
// modified and a nil HTTPClient becomes the default ACME client.
func TestObserveACME(t *testing.T) {
	mon := tlskex.NewMonitor(nil)
	in := &ACMEConfig{DirectoryURL: "https://acme.invalid/dir"}
	out := observeACME(in, mon)
	if in.HTTPClient != nil || out.HTTPClient == nil {
		t.Fatalf("in %v, out %v", in.HTTPClient, out.HTTPClient)
	}
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	defer tlsSrv.Close()
	plainSrv := httptest.NewServer(http.NotFoundHandler())
	defer plainSrv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())
	for _, c := range []struct{ url, label string }{{tlsSrv.URL, tlskex.LabelX25519MLKEM768}, {plainSrv.URL, tlskex.LabelPlaintext}} {
		given := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		tr := given.Transport.(*http.Transport)
		a := observeACME(&ACMEConfig{DirectoryURL: c.url + "/dir", HTTPClient: given}, mon)
		if given.Transport != tr || tr.TLSClientConfig.VerifyConnection != nil || tr.DialContext != nil {
			t.Fatal("the caller's ACME client was modified")
		}
		resp, err := a.HTTPClient.Get(c.url + "/dir")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if mon.Count(tlskex.PathACME, c.label) != 1 {
			t.Fatalf("%s: acme %+v", c.url, mon.Snapshot().Paths[tlskex.PathACME])
		}
	}
}
