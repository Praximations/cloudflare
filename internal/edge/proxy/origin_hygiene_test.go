package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Origin hygiene: client-IP headers, origin TLS error codes and per-pool
// origin CA bundles. These tests use only what the proxy had before the
// change (plus the new edgeconfig fields), so they also run against the
// previous forward.go/runtime.go/view.go (go test -overlay), where they fail.

// newTLSOriginWith serves the echo handler over TLS with conf (httptest's
// certificate unless conf has one).
func newTLSOriginWith(t testing.TB, name string, conf *tls.Config) *echoServer {
	t.Helper()
	s := &echoServer{}
	s.Server = httptest.NewUnstartedServer(echoHandler(name, &s.hits))
	s.Config.ErrorLog = log.New(io.Discard, "", 0) // expected handshake failures
	s.TLS = conf
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// hangUpOrigin accepts connections, reads what the client sends first (a
// TLS ClientHello) and closes them; it returns its URL.
func hangUpOrigin(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = c.Read(make([]byte, 4096))
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	return "http://" + ln.Addr().String()
}

// caPEM is ca's certificate as a one-block bundle.
func (ca *testCA) caPEM() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// withCA gives p the origin CA bundle pemText, with its OriginCAID.
func withCA(p edgeconfig.Pool, pemText string) edgeconfig.Pool {
	sum := sha256.Sum256([]byte(pemText))
	p.OriginCAPEM, p.OriginCAID = pemText, hex.EncodeToString(sum[:8])
	return p
}

func TestClientIPHeadersOverwritten(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))

	raw := "GET / HTTP/1.1\r\n" +
		"Host: www.example.com\r\n" +
		"X-Forwarded-For: 1.1.1.1\r\n" +
		"X-Real-IP: 6.6.6.6\r\n" +
		"X-Real-IP: 7.7.7.7\r\n" +
		"True-Client-IP: 6.6.6.6\r\n" +
		"X-Edge-Client-IP: 6.6.6.6\r\n" +
		"\r\n"
	resp, body := rawExchange(t, edge.Listener.Addr().String(), raw)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	h := http.Header(decodeEcho(t, response{status: 200, body: body}).Header)
	for _, c := range []struct{ name, got, want string }{
		{"X-Real-IP", strings.Join(h.Values("X-Real-IP"), ","), "127.0.0.1"},
		{"True-Client-IP", strings.Join(h.Values("True-Client-IP"), ","), "127.0.0.1"},
		{"X-Edge-Client-IP", strings.Join(h.Values("X-Edge-Client-IP"), ","), "127.0.0.1"},
		{"X-Forwarded-For", strings.Join(h.Values("X-Forwarded-For"), ","), "1.1.1.1, 127.0.0.1"},
	} {
		if c.got != c.want {
			t.Errorf("origin saw %s %q, want %q", c.name, c.got, c.want)
		}
	}

	// Without a valid client IP (here: no ingress stage to set one, and an
	// unparsable remote address, which a real listener never produces),
	// neither header reaches the origin.
	v := mustBuild(t, newRT(Options{}), cfg)
	req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	req.RemoteAddr = "not-an-address"
	req.Header.Set("X-Real-IP", "6.6.6.6")
	req.Header.Set("True-Client-IP", "6.6.6.6")
	req = req.WithContext(reqctx.With(req.Context(), &reqctx.Info{}))
	w := httptest.NewRecorder()
	v.Router(v.Forwarder()).ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("invalid client IP: status %d: %s", w.Code, w.Body.String())
	}
	h = http.Header(decodeEcho(t, response{status: 200, body: w.Body.String()}).Header)
	for _, name := range []string{"X-Real-IP", "True-Client-IP", "X-Edge-Client-IP"} {
		if vs := h.Values(name); len(vs) != 0 {
			t.Errorf("invalid client IP: origin saw %s %q, want none", name, vs)
		}
	}
}

// TestClientIPHeaderAliasesStripped: CGI-style origin servers read "_" as
// "-" (both X_Real_IP and X-Real-IP become HTTP_X_REAL_IP), so a visitor's
// underscore spelling of a header the edge sets would reach such an origin
// next to the edge's value and, with last-wins or joining semantics,
// override or pollute it. Go sends headers sorted and "_" sorts after "-":
// the spoofed copy would come last. Only aliases of headers the edge sets
// go; other underscore headers pass.
func TestClientIPHeaderAliasesStripped(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))

	raw := "GET / HTTP/1.1\r\n" +
		"Host: www.example.com\r\n" +
		"X_Real_IP: 6.6.6.6\r\n" +
		"x_real-ip: 6.6.6.6\r\n" +
		"True_Client_IP: 6.6.6.6\r\n" +
		"X_Edge_Client_IP: 6.6.6.6\r\n" +
		"X-Edge_Request_ID: spoofed\r\n" +
		"X_Forwarded_For: 6.6.6.6\r\n" +
		"X_Forwarded_Host: evil.example\r\n" +
		"X_Forwarded_Proto: https\r\n" +
		"X_App_Token: keep\r\n" +
		"X_Real_IP_Extra: keep\r\n" +
		"\r\n"
	resp, body := rawExchange(t, edge.Listener.Addr().String(), raw)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	h := decodeEcho(t, response{status: 200, body: body}).Header
	edgeSet := map[string]bool{"x-real-ip": true, "true-client-ip": true, "x-forwarded-for": true, "x-forwarded-host": true, "x-forwarded-proto": true}
	for k, vs := range h {
		folded := strings.ToLower(strings.ReplaceAll(k, "_", "-"))
		if strings.Contains(k, "_") && (edgeSet[folded] || strings.HasPrefix(folded, "x-edge-")) {
			t.Errorf("origin saw the visitor's %s %q", k, vs)
		}
	}
	for _, c := range []struct{ name, want string }{
		{"X-Real-Ip", "127.0.0.1"},
		{"True-Client-Ip", "127.0.0.1"},
		{"X-Edge-Client-Ip", "127.0.0.1"},
		{"X-Forwarded-For", "127.0.0.1"},
		{"X_app_token", "keep"},
		{"X_real_ip_extra", "keep"},
	} {
		if got := strings.Join(h[c.name], ","); got != c.want {
			t.Errorf("origin saw %s %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOriginTLSErrorCodes(t *testing.T) {
	tls12 := func(c *tls.Config) *tls.Config { c.MaxVersion = tls.VersionTLS12; return c }
	tests := []struct {
		name   string
		mode   string
		origin func(t *testing.T) string // origin URL
		status int
		code   string
	}{
		{
			// The hybrid exists only in TLS 1.3, so an origin capped at 1.2
			// that accepts only it has no group in common with anyone.
			name: "no common key-exchange group", mode: "full",
			origin: func(t *testing.T) string {
				return newTLSOriginWith(t, "o", tls12(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})).URL
			},
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "no common key-exchange group, strict", mode: "strict",
			origin: func(t *testing.T) string {
				return newTLSOriginWith(t, "o", tls12(&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})).URL
			},
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "no common protocol version", mode: "full",
			origin: func(t *testing.T) string {
				return newTLSOriginWith(t, "o", &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}).URL
			},
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "client certificate required (TLS 1.3)", mode: "full",
			origin: func(t *testing.T) string {
				return newTLSOriginWith(t, "o", &tls.Config{ClientAuth: tls.RequireAnyClientCert}).URL
			},
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "client certificate required (TLS 1.2)", mode: "full",
			origin: func(t *testing.T) string {
				return newTLSOriginWith(t, "o", tls12(&tls.Config{ClientAuth: tls.RequireAnyClientCert})).URL
			},
			status: 502, code: "origin_tls_invalid",
		},
		{
			// Go reports this as a bare io.EOF: only the handshake trace
			// tells it from a failure after the handshake.
			name: "origin hangs up during the handshake", mode: "full",
			origin: func(t *testing.T) string { return hangUpOrigin(t) },
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "plain HTTP on the HTTPS port", mode: "full",
			origin: func(t *testing.T) string { return newEchoOrigin(t, "o").URL },
			status: 502, code: "origin_tls_invalid",
		},
		{
			name: "closed port", mode: "full",
			origin: func(t *testing.T) string { return closedPortURL(t) },
			status: 502, code: "origin_unreachable",
		},
		{
			name: "closed port, flexible", mode: "flexible",
			origin: func(t *testing.T) string { return closedPortURL(t) },
			status: 502, code: "origin_unreachable",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pv := newFakePassive()
			cfg := simpleConfig(tt.mode, routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", tt.origin(t))))
			edge := newEdge(t, mustBuild(t, newRT(Options{Passive: pv}), cfg))
			r := get(t, edge.URL, "www.example.com", "/")
			if r.status != tt.status || r.header.Get("X-Edge-Error") != tt.code {
				t.Fatalf("got %d %q, want %d %q", r.status, r.header.Get("X-Edge-Error"), tt.status, tt.code)
			}
			if recs := pv.records(); len(recs) != 1 || recs[0].ok {
				t.Fatalf("passive records %v, want one failure", recs)
			}
		})
	}
}

// TestOriginTLSFailureRetryUnchanged: the new codes change no retry
// decision. A TLS failure is not a dial failure, so it is not retried
// (only the code changed, from origin_unreachable); a dial failure is
// still retried on https origins, which carry the handshake trace.
func TestOriginTLSFailureRetryUnchanged(t *testing.T) {
	weighted := func(o edgeconfig.Origin, w int) edgeconfig.Origin { o.Weight = w; return o }

	t.Run("TLS failure: not retried", func(t *testing.T) {
		broken := newEchoOrigin(t, "broken") // plain HTTP on the HTTPS port
		live := newTLSEchoOrigin(t, "live", nil)
		cfg := simpleConfig("full", routeCfg("r1", "/", "p1"),
			poolCfg("p1", "round_robin", weighted(originAt(t, "broken", broken.URL), 10), originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_tls_invalid" || live.hits.Load() != 0 {
			t.Fatalf("got %d %q, live hits %d; want 502 origin_tls_invalid and no retry", r.status, r.header.Get("X-Edge-Error"), live.hits.Load())
		}
	})

	t.Run("dial failure: retried", func(t *testing.T) {
		live := newTLSEchoOrigin(t, "live", nil)
		cfg := simpleConfig("full", routeCfg("r1", "/", "p1"),
			poolCfg("p1", "round_robin", weighted(originAt(t, "dead", closedPortURL(t)), 10), originAt(t, "live", live.URL)))
		edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
		r := get(t, edge.URL, "www.example.com", "/")
		if r.status != 200 || r.header.Get("X-Origin") != "live" {
			t.Fatalf("got %d %q from %q, want 200 from live", r.status, r.header.Get("X-Edge-Error"), r.header.Get("X-Origin"))
		}
	})
}

func TestPoolOriginCA(t *testing.T) {
	privateCA := newTestCA(t, "private origin ca")
	edgeCA := newTestCA(t, "process-wide origin ca") // Options.OriginRootCAs
	otherCA := newTestCA(t, "other ca")
	leaf := func(ca *testCA) *tls.Certificate {
		c := ca.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
		return &c
	}
	tests := []struct {
		name   string
		mode   string
		cert   *tls.Certificate // the origin's
		bundle string           // the pool's; "" = none
		status int
		code   string
	}{
		{name: "strict: private CA verified with the bundle", mode: "strict", cert: leaf(privateCA), bundle: privateCA.caPEM(), status: 200},
		{name: "strict: private CA fails without the bundle", mode: "strict", cert: leaf(privateCA), status: 502, code: "origin_tls_invalid"},
		{name: "strict: wrong bundle", mode: "strict", cert: leaf(privateCA), bundle: otherCA.caPEM(), status: 502, code: "origin_tls_invalid"},
		{name: "strict: the bundle replaces the process-wide roots", mode: "strict", cert: leaf(edgeCA), bundle: privateCA.caPEM(), status: 502, code: "origin_tls_invalid"},
		{name: "strict: several certificates in the bundle", mode: "strict", cert: leaf(privateCA), bundle: otherCA.caPEM() + "\n" + privateCA.caPEM(), status: 200},
		{name: "strict: process-wide roots without a bundle", mode: "strict", cert: leaf(edgeCA), status: 200},
		{name: "full: the bundle does not matter", mode: "full", cert: leaf(otherCA), bundle: privateCA.caPEM(), status: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			origin := newTLSEchoOrigin(t, "o", tt.cert)
			pool := poolCfg("p1", "", originAt(t, "a", origin.URL))
			if tt.bundle != "" {
				pool = withCA(pool, tt.bundle)
			}
			v := mustBuild(t, newRT(Options{OriginRootCAs: edgeCA.pool}), simpleConfig(tt.mode, routeCfg("r1", "/", "p1"), pool))
			r := get(t, newEdge(t, v).URL, "www.example.com", "/")
			if r.status != tt.status || r.header.Get("X-Edge-Error") != tt.code {
				t.Fatalf("got %d %q, want %d %q: %s", r.status, r.header.Get("X-Edge-Error"), tt.status, tt.code, r.body)
			}
		})
	}
}

// TestPoolOriginCAsDoNotShareTransports: two pools behind the same host
// (same SNI, same verify flag) with different CA bundles each verify their
// own origin. A transport shared between them would verify one origin
// against the other pool's bundle, whichever transport came first.
func TestPoolOriginCAsDoNotShareTransports(t *testing.T) {
	caA, caB := newTestCA(t, "ca a"), newTestCA(t, "ca b")
	certA := caA.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
	certB := caB.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
	originA, originB := newTLSEchoOrigin(t, "a", &certA), newTLSEchoOrigin(t, "b", &certB)
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "strict",
		hostCfg("www.example.com", routeCfg("ra", "/a", "pa"), routeCfg("rb", "/b", "pb")))},
		withCA(poolCfg("pa", "", originAt(t, "a", originA.URL)), caA.caPEM()),
		withCA(poolCfg("pb", "", originAt(t, "b", originB.URL)), caB.caPEM()))
	edge := newEdge(t, mustBuild(t, newRT(Options{}), cfg))
	for _, path := range []string{"/a", "/b", "/a", "/b"} {
		r := get(t, edge.URL, "www.example.com", path)
		if want := path[1:]; r.status != 200 || r.header.Get("X-Origin") != want {
			t.Fatalf("GET %s: %d %q from %q, want 200 from %s", path, r.status, r.header.Get("X-Edge-Error"), r.header.Get("X-Origin"), want)
		}
	}
}

// TestBadOriginCAConfinedToPool: a bundle the control plane should never
// have let through (it does not parse, breaks a limit, or its ID does not
// match) fails only its own pool, closed: the config loads with a warning
// naming the pool, strict requests to that pool fail verification (no
// root is trusted, not even a valid certificate inside the bad bundle, and
// never the process-wide roots), and every other pool keeps working.
// Rejecting the whole config instead would freeze every tenant on every
// edge on its last good config, e.g. after a store restore or on an edge
// whose x509 parser is stricter than the one that accepted the bundle.
func TestBadOriginCAConfinedToPool(t *testing.T) {
	ca := newTestCA(t, "ca")
	good := ca.caPEM()
	_, keyPEM := ca.issue(t, leafOpts{dns: []string{"x.test"}})
	cert := ca.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
	origin := newTLSEchoOrigin(t, "o", &cert)
	cfgWith := func(p edgeconfig.Pool) *edgeconfig.Config {
		return baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "strict",
			hostCfg("www.example.com", routeCfg("ra", "/a", "p1"), routeCfg("rb", "/b", "p2")))},
			p, withCA(poolCfg("p2", "", originAt(t, "b", origin.URL)), good))
	}
	p1 := func() edgeconfig.Pool { return poolCfg("p1", "", originAt(t, "a", origin.URL)) }
	mismatch := withCA(p1(), good)
	mismatch.OriginCAID = "0000000000000000"
	idOnly := p1()
	idOnly.OriginCAID = "0000000000000000"
	for name, p := range map[string]edgeconfig.Pool{
		"garbage":         withCA(p1(), "not a certificate"),
		"private key":     withCA(p1(), good+keyPEM),
		"corrupt der":     withCA(p1(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}))),
		"21 certificates": withCA(p1(), strings.Repeat(good, 21)),
		"over 64 KiB":     withCA(p1(), good+strings.Repeat(" ", 64<<10)),
		"id mismatch":     mismatch,
		"id without pem":  idOnly,
	} {
		t.Run(name, func(t *testing.T) {
			rt := newRT(Options{OriginRootCAs: ca.pool})
			var v *View
			for range 2 { // an unusable bundle is not cached: every load warns
				v = mustBuild(t, rt, cfgWith(p))
				if ws := v.Warnings(); !slices.ContainsFunc(ws, func(w string) bool { return strings.HasPrefix(w, "pool p1: origin CA bundle unusable") }) {
					t.Errorf("warnings %q, want one about pool p1's origin CA bundle", ws)
				}
			}
			edge := newEdge(t, v)
			if r := get(t, edge.URL, "www.example.com", "/a"); r.status != 502 || r.header.Get("X-Edge-Error") != "origin_tls_invalid" {
				t.Errorf("pool with the bad bundle: %d %q, want 502 origin_tls_invalid", r.status, r.header.Get("X-Edge-Error"))
			}
			if r := get(t, edge.URL, "www.example.com", "/b"); r.status != 200 {
				t.Errorf("other pool: %d %q, want 200", r.status, r.header.Get("X-Edge-Error"))
			}
		})
	}
	// The limits themselves are accepted, without a warning.
	v := mustBuild(t, newRT(Options{}), cfgWith(withCA(p1(), strings.Repeat(good, 20))))
	if ws := v.Warnings(); slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, "origin CA") }) {
		t.Fatalf("20 certificates: warnings %q", ws)
	}
	if r := get(t, newEdge(t, v).URL, "www.example.com", "/a"); r.status != 200 {
		t.Fatalf("20 certificates: %d %q, want 200", r.status, r.header.Get("X-Edge-Error"))
	}
}

// ---- allocation cost of the handshake trace ------------------------------------

// benchmarkForward sends GET requests through a View to one origin and
// reports allocations per request (origin side included: same process).
func benchmarkForward(b *testing.B, mode string, srv *httptest.Server) {
	cfg := simpleConfig(mode, routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(b, "a", srv.URL)))
	h := mustBuild(b, newRT(Options{}), cfg).Handler()
	var failed atomic.Int64
	b.ReportAllocs()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			failed.Add(1)
		}
	}
	if n := failed.Load(); n > 0 {
		b.Fatalf("%d requests failed", n)
	}
}

func okOrigin(b *testing.B, tlsServer bool) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if tlsServer {
		s.StartTLS()
	} else {
		s.Start()
	}
	b.Cleanup(s.Close)
	return s
}

func BenchmarkForwardHTTPSOrigin(b *testing.B) { benchmarkForward(b, "full", okOrigin(b, true)) }
func BenchmarkForwardHTTPOrigin(b *testing.B)  { benchmarkForward(b, "flexible", okOrigin(b, false)) }
