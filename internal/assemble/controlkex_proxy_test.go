package assemble

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// startTLSConnectProxy is an https:// proxy (httptest's certificate, the
// one the fake control planes present) with server config conf that
// pipes every CONNECT to the host asked; it returns its URL and its
// CONNECT count.
func startTLSConnectProxy(t *testing.T, conf *tls.Config) (*url.URL, *atomic.Int32) {
	t.Helper()
	var connects atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, brw.Reader); _ = up.Close() }()
		go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
	}))
	srv.Config.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError)
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u, &connects
}

// TestControlKexRequireProxy (TP-4): with ControlKexRequire, an edge whose
// control-plane client goes through a classical https:// proxy reaches a
// hybrid control plane: the requirement applies to the control plane's
// handshake inside the CONNECT tunnel, recorded once (the proxy's never);
// no control_kex_refused. A proxy whose own handshake fails (TLS 1.1 only)
// fails the request as a proxy-hop failure, without control_kex_refused.
func TestControlKexRequireProxy(t *testing.T) {
	f := newFakeControl(t, false)
	viaProxy := func(pu *url.URL) func(*EdgeConfig) {
		return func(c *EdgeConfig) {
			c.ControlKexRequire = true
			c.HTTPClient = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: f.pool}}}
		}
	}

	classical, connects := startTLSConnectProxy(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}})
	e := kexEdge(t, f, viaProxy(classical))
	_ = report(t, e) // answered 503 by the fake
	if f.hits.Load() == 0 || connects.Load() == 0 {
		t.Fatalf("through a classical https:// proxy: %d requests reached the control plane, %d CONNECTs", f.hits.Load(), connects.Load())
	}
	if hasAlarm(e, edge.AlarmControlKexRefused) {
		t.Fatalf("alarms %v", e.Edge.Status().Alarms)
	}
	mon := e.Edge.TLSKex()
	if got := mon.Snapshot().Paths[tlskex.PathControlClient]; got.Hybrid == 0 || got.Hybrid != got.Total {
		t.Fatalf("control_client %+v: want the control plane's hybrid handshakes only", got)
	}

	old, _ := startTLSConnectProxy(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11})
	hits := f.hits.Load()
	e = kexEdge(t, f, viaProxy(old))
	err := report(t, e)
	if !errors.Is(err, tlskex.ErrProxyHandshake) {
		t.Fatalf("through a TLS 1.1 proxy: %v, want a proxy-hop handshake failure", err)
	}
	if hasAlarm(e, edge.AlarmControlKexRefused) || f.hits.Load() != hits {
		t.Fatalf("a proxy-hop failure: alarms %v, hits %d", e.Edge.Status().Alarms, f.hits.Load()-hits)
	}
}

// refusingProxy is an http:// proxy (an https:// one with httptest's
// certificate when overTLS) that answers every CONNECT with status.
func refusingProxy(t *testing.T, status int, overTLS bool) *url.URL {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if status == http.StatusProxyAuthRequired {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
		}
		http.Error(w, "refused", status)
	}))
	srv.Config.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError)
	if overTLS {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// refusingSOCKS5 is a SOCKS5 proxy (no authentication) that refuses every
// connection it is asked for (reply 2: not allowed by its rules).
func refusingSOCKS5(t *testing.T) *url.URL {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		b := make([]byte, 262)
		if _, err := io.ReadFull(c, b[:2]); err != nil { // VER NMETHODS
			return
		}
		if _, err := io.ReadFull(c, b[:b[1]]); err != nil { // METHODS
			return
		}
		if _, err := c.Write([]byte{5, 0}); err != nil { // no authentication
			return
		}
		if _, err := io.ReadFull(c, b[:4]); err != nil { // VER CMD RSV ATYP
			return
		}
		n := map[byte]int{1: 4 + 2, 4: 16 + 2}[b[3]]
		if b[3] == 3 { // a name: its length, then it
			if _, err := io.ReadFull(c, b[:1]); err != nil {
				return
			}
			n = int(b[0]) + 2
		}
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			return
		}
		_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return &url.URL{Scheme: "socks5", Host: ln.Addr().String()}
}

// TestEnrollErrorClassProxy: a proxy that refuses the control plane's
// CONNECT (an http:// or an https:// proxy answering 403, 407 or 502),
// or a SOCKS5 proxy that refuses the connection, fails enrollment with
// class proxy in prefer and require modes, retried and never taken for a
// refused key exchange, also when the proxy's status text names TLS
// (net/http alone returns a bare error with the status text: class
// other). An enrolling edge reports it on /readyz, /metrics and /status.
func TestEnrollErrorClassProxy(t *testing.T) {
	f := newFakeControl(t, false)
	viaProxy := func(pu *url.URL, require bool) *EdgeConfig {
		return &EdgeConfig{ControlURL: f.URL, ControlKexRequire: require,
			HTTPClient: &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), TLSClientConfig: &tls.Config{RootCAs: f.pool}}}}
	}
	tlsText := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = brw.WriteString("HTTP/1.1 502 tls: handshake failure upstream\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = brw.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(tlsText.Close)
	tlsTextURL, _ := url.Parse(tlsText.URL)
	for _, p := range []struct {
		name string
		u    *url.URL
		want string // in the error
	}{
		{"http proxy 407", refusingProxy(t, http.StatusProxyAuthRequired, false), "the proxy refused CONNECT: 407 Proxy Authentication Required"},
		{"http proxy 403", refusingProxy(t, http.StatusForbidden, false), "the proxy refused CONNECT: 403 Forbidden"},
		{"https proxy 407", refusingProxy(t, http.StatusProxyAuthRequired, true), "the proxy refused CONNECT: 407 Proxy Authentication Required"},
		{"https proxy 502", refusingProxy(t, http.StatusBadGateway, true), "the proxy refused CONNECT: 502 Bad Gateway"},
		{"http proxy 502 tls: text", tlsTextURL, "the proxy refused CONNECT: 502 tls: handshake failure upstream"},
		{"socks5", refusingSOCKS5(t), "socks connect"},
	} {
		for _, require := range []bool{false, true} {
			cfg := viaProxy(p.u, require)
			e := &Edge{log: quiet()}
			if _, err := e.observeControl(cfg, tlskex.NewMonitor(nil), func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, err := configsync.Enroll(ctx, cfg.HTTPClient, f.URL, configsync.EnrollRequest{JoinToken: "jt_x.secret", Name: "e"})
			cancel()
			if err == nil || !strings.Contains(err.Error(), p.want) {
				t.Errorf("%s (require %v): %v, want %q", p.name, require, err, p.want)
			}
			if !retryable(err) || enrollErrorClass(err, require) != enrollProxy || kexRefusal(err) {
				t.Errorf("%s (require %v): retryable %v, class %s, a refused key exchange %v; want retried, class proxy, not refused: %v",
					p.name, require, retryable(err), enrollErrorClass(err, require), kexRefusal(err), err)
			}
		}
	}
	if f.hits.Load() != 0 {
		t.Fatalf("%d requests reached the control plane", f.hits.Load())
	}

	// The caller's own OnProxyConnectResponse runs first, and its error wins.
	hookErr := errors.New("the caller's hook")
	cfg := viaProxy(refusingProxy(t, http.StatusForbidden, false), false)
	cfg.HTTPClient.Transport.(*http.Transport).OnProxyConnectResponse = func(context.Context, *url.URL, *http.Request, *http.Response) error { return hookErr }
	if _, err := (&Edge{log: quiet()}).observeControl(cfg, tlskex.NewMonitor(nil), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := configsync.Enroll(context.Background(), cfg.HTTPClient, f.URL, configsync.EnrollRequest{JoinToken: "jt_x.secret", Name: "e"}); !errors.Is(err, hookErr) {
		t.Fatalf("with the caller's hook: %v", err)
	}

	// An enrolling edge behind a proxy that refuses its CONNECT.
	lns, err := Listen(ListenAddrs{Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	ecfg := *viaProxy(refusingProxy(t, http.StatusProxyAuthRequired, false), true)
	ecfg.EdgeID, ecfg.JoinToken, ecfg.StateDir, ecfg.Listeners, ecfg.Logger = "e", "jt_x.secret", t.TempDir(), lns, quiet()
	ecfg.KexSelfTest = func(context.Context) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res := startNewEdge(ctx, ecfg)
	c := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer c.CloseIdleConnections()
	admin := "http://" + lns.Admin.Addr().String()
	waitFor(t, "/readyz to report the proxy", func() bool {
		code, body := adminGet(c, admin, "/readyz", nil)
		return code == http.StatusServiceUnavailable && strings.Contains(body, "the last one: proxy")
	})
	if _, metrics := adminGet(c, admin, "/metrics", nil); !strings.Contains(metrics, "\nedge_enrollment_failures_total{class=\"proxy\"} ") ||
		strings.Contains(metrics, "class=\"other\"") || strings.Contains(metrics, "class=\"kex_refused\"") {
		t.Errorf("/metrics:\n%s", metrics)
	}
	_, body := adminGet(c, admin, "/status", nil)
	var doc enrollStatusDoc
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatalf("/status: %s %v", body, err)
	}
	if want := []string{edge.AlarmEnrollmentFailedPrefix + enrollProxy}; !slices.Equal(doc.Alarms, want) || !strings.Contains(doc.Enrollment.LastError, "407") {
		t.Errorf("/status: alarms %v (want %v), last error %q", doc.Alarms, want, doc.Enrollment.LastError)
	}
	cancel()
	if r := <-res; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("NewEdge: %v", r.err)
	}
}
