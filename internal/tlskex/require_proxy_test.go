package tlskex

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// connectProxy answers CONNECT by piping to target, whatever host was
// asked (403 without the Proxy-Authorization auth when auth is set), and
// any other request itself ("from the proxy").
type connectProxy struct {
	target   string
	auth     string
	connects atomic.Int32
}

func (p *connectProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		_, _ = io.WriteString(w, "from the proxy")
		return
	}
	p.connects.Add(1)
	if p.auth != "" && r.Header.Get("Proxy-Authorization") != p.auth {
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	up, err := net.Dial("tcp", p.target)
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
	pipe(conn, brw.Reader, up)
}

// pipe copies between a client connection (read through r) and up until
// either side ends.
func pipe(conn net.Conn, r io.Reader, up net.Conn) {
	go func() { _, _ = io.Copy(up, r); _ = up.Close() }()
	go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
}

// startConnectProxy starts p as an http:// proxy, or as an https:// one
// whose server config is conf (it presents the self-test certificate).
func startConnectProxy(t *testing.T, p *connectProxy, conf *tls.Config) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(p)
	srv.Config.ErrorLog = discardLog()
	if conf != nil {
		srv.TLS = conf
		srv.StartTLS()
	} else {
		srv.Start()
	}
	t.Cleanup(srv.Close)
	return srv.URL
}

// startSOCKS5 starts a SOCKS5 proxy (RFC 1928, no authentication, CONNECT
// only) that connects every request to target; it returns its URL and its
// request count.
func startSOCKS5(t *testing.T, target string) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int32
	serve := func(c net.Conn) error {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
			return fmt.Errorf("greeting %v %v", hdr, err)
		}
		if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
			return err
		}
		if _, err := c.Write([]byte{5, 0}); err != nil {
			return err
		}
		var req [4]byte
		if _, err := io.ReadFull(c, req[:]); err != nil || req[1] != 1 {
			return fmt.Errorf("request %v %v", req, err)
		}
		var skip int
		switch req[3] {
		case 1:
			skip = 4
		case 4:
			skip = 16
		case 3:
			var l [1]byte
			if _, err := io.ReadFull(c, l[:]); err != nil {
				return err
			}
			skip = int(l[0])
		}
		if _, err := io.ReadFull(c, make([]byte, skip+2)); err != nil {
			return err
		}
		up, err := net.Dial("tcp", target)
		if err != nil {
			_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
			return err
		}
		n.Add(1)
		reply := []byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(up.LocalAddr().(*net.TCPAddr).Port))
		if _, err := c.Write(reply); err != nil {
			_ = up.Close()
			return err
		}
		_ = c.SetDeadline(time.Time{})
		pipe(c, c, up)
		return nil
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if serve(c) != nil {
					_ = c.Close()
				}
			}()
		}
	}()
	return "socks5://" + ln.Addr().String(), &n
}

// kexTarget is an HTTPS server presenting the self-test certificate with
// HTTP/2, restricted to curves (nil: the defaults); it counts the
// requests its handler ran.
type kexTarget struct {
	srv     *httptest.Server
	handled atomic.Int32
	mon     *Monitor
}

func startKexTarget(t *testing.T, curves []tls.CurveID) *kexTarget {
	t.Helper()
	_, scfg := testConfigs(t)
	scfg.CurvePreferences = curves
	k := &kexTarget{mon: NewMonitor(nil)}
	k.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.handled.Add(1)
		_, _ = io.WriteString(w, "target")
	}))
	k.srv.EnableHTTP2 = true
	k.srv.TLS = scfg
	k.srv.Config.ErrorLog = discardLog()
	ObserveServer(k.srv.Config, PathVisitor, k.mon)
	k.srv.StartTLS()
	t.Cleanup(k.srv.Close)
	return k
}

// proxyKind starts a proxy of one kind to target and returns its URL ("":
// none) and its CONNECT (or SOCKS request) count.
type proxyKind struct {
	name  string
	start func(t *testing.T, target string) (string, func() int32)
}

var proxyKinds = []proxyKind{
	{"no proxy", func(*testing.T, string) (string, func() int32) { return "", nil }},
	{"http proxy", func(t *testing.T, target string) (string, func() int32) {
		p := &connectProxy{target: target}
		return startConnectProxy(t, p, nil), p.connects.Load
	}},
	{"https proxy classical", func(t *testing.T, target string) (string, func() int32) {
		_, scfg := testConfigs(t)
		scfg.CurvePreferences = []tls.CurveID{tls.X25519}
		p := &connectProxy{target: target}
		return startConnectProxy(t, p, scfg), p.connects.Load
	}},
	{"https proxy classical tls12", func(t *testing.T, target string) (string, func() int32) {
		_, scfg := testConfigs(t)
		scfg.MaxVersion = tls.VersionTLS12
		p := &connectProxy{target: target}
		return startConnectProxy(t, p, scfg), p.connects.Load
	}},
	{"https proxy hybrid", func(t *testing.T, target string) (string, func() int32) {
		_, scfg := testConfigs(t)
		p := &connectProxy{target: target}
		return startConnectProxy(t, p, scfg), p.connects.Load
	}},
	{"socks5 proxy", func(t *testing.T, target string) (string, func() int32) {
		u, n := startSOCKS5(t, target)
		return u, n.Load
	}},
}

// requiredClient returns a Require'd transport that sends every request
// through proxyURL ("" none) and an observed client of it (path
// control_client), observed before RequireTransport as the edge's
// control-plane client is.
func requiredClient(t *testing.T, proxyURL string, m *Monitor, tweak func(*http.Transport)) (*http.Transport, *http.Client) {
	t.Helper()
	cli, _ := testConfigs(t)
	tr := &http.Transport{TLSClientConfig: cli, TLSHandshakeTimeout: 5 * time.Second}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	if tweak != nil {
		tweak(tr)
	}
	c := &http.Client{Transport: ObservedTransport(tr, PathControlClient, m), Timeout: 10 * time.Second}
	RequireTransport(tr)
	t.Cleanup(tr.CloseIdleConnections)
	return tr, c
}

func getBody(c *http.Client, u string) (string, int, error) {
	resp, err := c.Get(u)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), resp.ProtoMajor, err
}

// TestRequireTransportProxies (TP-4): RequireTransport restricts the
// handshake with the target only. Without a proxy and through http://,
// https:// (classical, TLS 1.2 only, or hybrid) and socks5 proxies, a
// hybrid target is reached with a hybrid group, recorded once (never the
// proxy's handshake); a classical target is refused at the handshake
// (HandshakeFailed, not a proxy-hop failure) before its handler runs.
func TestRequireTransportProxies(t *testing.T) {
	const u = "https://" + selfTestName + "/"
	for _, pk := range proxyKinds {
		t.Run(pk.name, func(t *testing.T) {
			hybrid := startKexTarget(t, nil)
			proxyURL, count := pk.start(t, hybrid.srv.Listener.Addr().String())
			target := u
			if proxyURL == "" {
				target = "https://" + selfTestName + ":" + portOf(t, hybrid.srv.URL) + "/"
				// selfTestName does not resolve: dial the target.
			}
			m := NewMonitor(nil)
			_, c := requiredClient(t, proxyURL, m, func(tr *http.Transport) {
				if proxyURL == "" {
					tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, hybrid.srv.Listener.Addr().String())
					}
				}
			})
			for range 3 {
				body, _, err := getBody(c, target)
				if err != nil || body != "target" {
					t.Fatalf("hybrid target: %q %v", body, err)
				}
			}
			got := m.Snapshot().Paths[PathControlClient]
			if m.Count(PathControlClient, LabelX25519MLKEM768) != 1 || got.Total != 1 {
				t.Errorf("recorded %+v, want the target's hybrid handshake once", got)
			}
			if count != nil && count() != 1 {
				t.Errorf("%d proxy requests, want 1", count())
			}
			if n := hybrid.mon.Count(PathVisitor, LabelX25519MLKEM768); n != 1 {
				t.Errorf("the target recorded %d hybrid handshakes, want 1", n)
			}

			classical := startKexTarget(t, []tls.CurveID{tls.X25519})
			proxyURL, _ = pk.start(t, classical.srv.Listener.Addr().String())
			m = NewMonitor(nil)
			_, c = requiredClient(t, proxyURL, m, func(tr *http.Transport) {
				if proxyURL == "" {
					tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
						return (&net.Dialer{}).DialContext(ctx, network, classical.srv.Listener.Addr().String())
					}
				}
			})
			_, _, err := getBody(c, target)
			switch {
			case err == nil:
				t.Fatal("a classical target was reached")
			case !HandshakeFailed(err) || errors.Is(err, ErrProxyHandshake):
				t.Errorf("classical target: %v (HandshakeFailed %v, proxy hop %v); want a refused handshake with the target",
					err, HandshakeFailed(err), errors.Is(err, ErrProxyHandshake))
			}
			if classical.handled.Load() != 0 || len(m.Snapshot().Paths) != 0 {
				t.Errorf("handler ran %d times, recorded %+v", classical.handled.Load(), m.Snapshot().Paths)
			}
		})
	}
}

func portOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// TestRequireTransportTLSProxyHop: through an https:// proxy of a
// Require'd transport, HTTP/2 with the target works on one connection
// (one CONNECT, one record); the proxy gets the URL's credentials as
// Proxy-Authorization; GetProxyConnectHeader and OnProxyConnectResponse
// see the https:// proxy URL; an http:// request is answered by the
// proxy; a proxy whose certificate does not verify fails the request with
// ErrProxyHandshake (a certificate error); a second RequireTransport
// changes nothing; past 16 proxies Proxy fails.
func TestRequireTransportTLSProxyHop(t *testing.T) {
	target := startKexTarget(t, nil)
	_, scfg := testConfigs(t)
	scfg.CurvePreferences = []tls.CurveID{tls.X25519}
	const auth = "Basic dXNlcjpwYXNz" // user:pass
	p := &connectProxy{target: target.srv.Listener.Addr().String(), auth: auth}
	pu, err := url.Parse(startConnectProxy(t, p, scfg))
	if err != nil {
		t.Fatal(err)
	}
	pu.User = url.UserPassword("user", "pass")

	var seenHeader, seenResponse atomic.Value
	m := NewMonitor(nil)
	tr, c := requiredClient(t, pu.String(), m, func(tr *http.Transport) {
		tr.ForceAttemptHTTP2 = true
		tr.GetProxyConnectHeader = func(_ context.Context, proxyURL *url.URL, target string) (http.Header, error) {
			seenHeader.Store(proxyURL.Scheme + "://" + proxyURL.Host)
			return http.Header{"X-Test": {"1"}}, nil
		}
		tr.OnProxyConnectResponse = func(_ context.Context, proxyURL *url.URL, _ *http.Request, resp *http.Response) error {
			seenResponse.Store(fmt.Sprintf("%s://%s %d", proxyURL.Scheme, proxyURL.Host, resp.StatusCode))
			return nil
		}
	})
	RequireTransport(tr) // twice: no change
	if body, proto, err := getBody(c, "https://"+selfTestName+"/"); err != nil || body != "target" || proto != 2 {
		t.Fatalf("first request: %q HTTP/%d %v", body, proto, err)
	}
	errs := make(chan error, 5)
	for range 5 {
		go func() {
			_, proto, err := getBody(c, "https://"+selfTestName+"/")
			if err == nil && proto != 2 {
				err = fmt.Errorf("HTTP/%d", proto)
			}
			errs <- err
		}()
	}
	for range 5 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if p.connects.Load() != 1 || m.Count(PathControlClient, LabelX25519MLKEM768) != 1 || m.Snapshot().Paths[PathControlClient].Total != 1 {
		t.Errorf("%d CONNECTs, recorded %+v; want one of each", p.connects.Load(), m.Snapshot().Paths[PathControlClient])
	}
	if got := seenHeader.Load(); got != "https://"+pu.Host {
		t.Errorf("GetProxyConnectHeader saw %v, want https://%s", got, pu.Host)
	}
	if got := seenResponse.Load(); got != "https://"+pu.Host+" 200" {
		t.Errorf("OnProxyConnectResponse saw %v", got)
	}
	if body, _, err := getBody(c, "http://"+selfTestName+"/"); err != nil || body != "from the proxy" {
		t.Errorf("http:// through the proxy: %q %v", body, err)
	}

	// A proxy whose certificate the client does not trust.
	other := httptest.NewUnstartedServer(&connectProxy{target: target.srv.Listener.Addr().String()})
	other.Config.ErrorLog = discardLog()
	other.StartTLS() // httptest's own certificate
	t.Cleanup(other.Close)
	m = NewMonitor(nil)
	_, c = requiredClient(t, other.URL, m, nil)
	_, _, err = getBody(c, "https://"+selfTestName+"/")
	var cve *tls.CertificateVerificationError
	if !errors.Is(err, ErrProxyHandshake) || !errors.As(err, &cve) {
		t.Errorf("untrusted proxy: %v; want ErrProxyHandshake with a certificate error", err)
	}
	if target.handled.Load() != 6 || len(m.Snapshot().Paths) != 0 {
		t.Errorf("handled %d, recorded %+v", target.handled.Load(), m.Snapshot().Paths)
	}

	// The aliases are bounded.
	var i atomic.Int32
	tr2 := &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return &url.URL{Scheme: "https", Host: fmt.Sprintf("proxy%d.example:443", i.Add(1))}, nil
	}}
	RequireTransport(tr2)
	req, _ := http.NewRequest(http.MethodGet, "https://"+selfTestName+"/", nil)
	for n := 1; n <= maxTLSProxies+1; n++ {
		u, err := tr2.Proxy(req)
		if n <= maxTLSProxies && (err != nil || u.Scheme != "http" || !strings.HasSuffix(u.Hostname(), aliasDomain)) {
			t.Fatalf("proxy %d: %v %v", n, u, err)
		}
		if n > maxTLSProxies && err == nil {
			t.Fatalf("proxy %d: aliased beyond the bound", n)
		}
	}
}

// TestRequireTransportDialer: the proxy hop uses the transport's own
// dialer (DialContext, else Dial) and its handshake timeout.
func TestRequireTransportDialer(t *testing.T) {
	target := startKexTarget(t, nil)
	_, scfg := testConfigs(t)
	p := &connectProxy{target: target.srv.Listener.Addr().String()}
	pu := startConnectProxy(t, p, scfg)
	var dials atomic.Int32
	m := NewMonitor(nil)
	_, c := requiredClient(t, pu, m, func(tr *http.Transport) {
		tr.Dial = func(network, addr string) (net.Conn, error) {
			dials.Add(1)
			return net.Dial(network, addr)
		}
	})
	if body, _, err := getBody(c, "https://"+selfTestName+"/"); err != nil || body != "target" {
		t.Fatalf("%q %v", body, err)
	}
	if dials.Load() != 1 {
		t.Errorf("%d dials through the transport's Dial, want 1", dials.Load())
	}

	// A proxy that never answers the handshake: the transport's timeout.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	_, c = requiredClient(t, "https://"+ln.Addr().String(), NewMonitor(nil), func(tr *http.Transport) {
		tr.TLSHandshakeTimeout = 100 * time.Millisecond
	})
	start := time.Now()
	_, _, err = getBody(c, "https://"+selfTestName+"/")
	if !errors.Is(err, ErrProxyHandshake) || !strings.Contains(err.Error(), "TLS handshake timeout") || time.Since(start) > 5*time.Second {
		t.Errorf("silent proxy: %v after %s", err, time.Since(start))
	}
}
