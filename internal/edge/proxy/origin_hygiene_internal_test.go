package proxy

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Origin hygiene tests that use the new internals (transportKey.ca,
// classifyError's handshake argument, the CA cache), so they cannot run
// against the previous code; see origin_hygiene_test.go for those that can.

func TestTransportKeyCarriesOriginCA(t *testing.T) {
	edgeRoots := x509.NewCertPool()
	rt := newRT(Options{OriginRootCAs: edgeRoots})
	rootsA, rootsB := x509.NewCertPool(), x509.NewCertPool()
	base := transportKey{scheme: "https", sni: "www.example.com", verify: true}
	kA, kB := base, base
	kA.ca, kB.ca = "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"

	tA, tB, tEdge := rt.transport(kA, rootsA), rt.transport(kB, rootsB), rt.transport(base, nil)
	if tA == tB || tA == tEdge || tB == tEdge {
		t.Fatal("pools with different CA bundles share a transport")
	}
	if rt.transport(kA, rootsB) != tA {
		t.Fatal("the same CA ID got a new transport")
	}
	for _, c := range []struct {
		name string
		tr   *http.Transport
		want *x509.CertPool
	}{{"pool a", tA, rootsA}, {"pool b", tB, rootsB}, {"no bundle", tEdge, edgeRoots}} {
		if got := c.tr.TLSClientConfig.RootCAs; got != c.want || c.tr.TLSClientConfig.InsecureSkipVerify {
			t.Errorf("%s: RootCAs %p (skip verify %v), want %p", c.name, got, c.tr.TLSClientConfig.InsecureSkipVerify, c.want)
		}
	}
	// A bundle missing at the transport fails verification; it never
	// falls back to the process-wide or system roots.
	kC := base
	kC.ca = "cccccccccccccccc"
	if got := rt.transport(kC, nil).TLSClientConfig.RootCAs; got == nil || got == edgeRoots {
		t.Fatalf("missing bundle: RootCAs %p, want a fresh empty pool", got)
	}
}

func TestOriginCAPoolsReusedAcrossBuilds(t *testing.T) {
	ca1, ca2 := newTestCA(t, "one"), newTestCA(t, "two")
	origin := edgeconfig.Origin{Name: "a", Address: "192.0.2.1"}
	cfg := func(pools ...edgeconfig.Pool) *edgeconfig.Config {
		return simpleConfig("strict", routeCfg("r1", "/", "p1"), pools...)
	}
	rt := newRT(Options{})
	v1 := mustBuild(t, rt, cfg(withCA(poolCfg("p1", "", origin), ca1.caPEM()), withCA(poolCfg("p2", "", origin), ca1.caPEM())))
	p1, p2 := v1.pools["p1"].ca, v1.pools["p2"].ca
	if p1.key == "" || p1.key != p2.key || p1.roots != p2.roots {
		t.Fatalf("one bundle in two pools: %+v %+v, want one shared CA pool", p1, p2)
	}
	if sum := sha256.Sum256([]byte(ca1.caPEM())); p1.key != hex.EncodeToString(sum[:]) {
		t.Fatalf("CA key %q, want the bundle's full SHA-256 %x", p1.key, sum)
	}
	v2 := mustBuild(t, rt, cfg(withCA(poolCfg("p1", "", origin), ca1.caPEM()), withCA(poolCfg("p2", "", origin), ca2.caPEM())))
	if v2.pools["p1"].ca.roots != p1.roots {
		t.Fatal("an unchanged bundle was parsed again on the next Build")
	}
	if v2.pools["p2"].ca.roots == p1.roots || v2.pools["p2"].ca.key == p1.key {
		t.Fatal("a changed bundle kept the old CA pool")
	}
	if n := len(*rt.originCAs.Load()); n != 2 {
		t.Fatalf("%d CA pools cached, want 2 (one per bundle of the latest config)", n)
	}
	mustBuild(t, rt, cfg(poolCfg("p1", "", origin)))
	if n := len(*rt.originCAs.Load()); n != 0 {
		t.Fatalf("%d CA pools cached after the bundles went away, want 0", n)
	}
	if v2.pools["p1"].ca.roots == nil {
		t.Fatal("an older View lost its CA pool")
	}
}

// TestOriginCACachesKeyedByFullDigest: the edge's CA-pool cache and its
// transport cache key a bundle by its full SHA-256, not by its 64-bit
// OriginCAID. Otherwise a pool owner who found a bundle with another
// pool's ID (a second preimage of 64 bits, with plenty of free bytes in a
// certificate to vary) would make that pool verify its origins against
// the attacker's roots, whichever pool was built or dialled first. The
// test plants what such a bundle would leave in each cache under the
// victim's ID; the victim's origin path is then intercepted by a server
// with a certificate of the attacker's CA, which must be refused.
func TestOriginCACachesKeyedByFullDigest(t *testing.T) {
	victimCA, attackerCA := newTestCA(t, "victim"), newTestCA(t, "attacker")
	mitmCert := attackerCA.tlsCert(t, leafOpts{dns: []string{"www.example.com"}})
	mitm := newTLSEchoOrigin(t, "mitm", &mitmCert)
	cfg := simpleConfig("strict", routeCfg("r1", "/", "p1"), withCA(poolCfg("p1", "", originAt(t, "a", mitm.URL)), victimCA.caPEM()))
	id := cfg.Pools[0].OriginCAID
	check := func(t *testing.T, rt *Runtime) {
		t.Helper()
		r := get(t, newEdge(t, mustBuild(t, rt, cfg)).URL, "www.example.com", "/")
		if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_tls_invalid" {
			t.Fatalf("got %d %q from %q, want 502 origin_tls_invalid: the pool trusted another bundle's roots",
				r.status, r.header.Get("X-Edge-Error"), r.header.Get("X-Origin"))
		}
	}
	t.Run("CA pool cache", func(t *testing.T) {
		rt := newRT(Options{})
		rt.originCAs.Store(&map[string]*x509.CertPool{id: attackerCA.pool})
		check(t, rt)
	})
	t.Run("transport cache", func(t *testing.T) {
		rt := newRT(Options{})
		rt.transport(transportKey{scheme: "https", sni: "www.example.com", verify: true, ca: id}, attackerCA.pool)
		check(t, rt)
	})
}

// TestOriginTLSHandshakeTimeout: an origin that accepts the connection and
// never answers the handshake is a timeout (504), not a TLS failure.
func TestOriginTLSHandshakeTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu    sync.Mutex
		conns []net.Conn
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c) // held open, never read
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})

	pv := newFakePassive()
	rt := newRT(Options{Passive: pv})
	// The production handshake timeout is 10s; shorten it on the
	// transport the request will use.
	rt.transport(transportKey{scheme: "https", sni: "www.example.com"}, nil).TLSHandshakeTimeout = 200 * time.Millisecond
	cfg := simpleConfig("full", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", "http://"+ln.Addr().String())))
	edge := newEdge(t, mustBuild(t, rt, cfg))
	start := time.Now()
	r := get(t, edge.URL, "www.example.com", "/")
	if r.status != 504 || r.header.Get("X-Edge-Error") != "origin_timeout" {
		t.Fatalf("got %d %q, want 504 origin_timeout", r.status, r.header.Get("X-Edge-Error"))
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
	if recs := pv.records(); len(recs) != 1 || recs[0].ok {
		t.Fatalf("passive records %v, want one failure", recs)
	}
}

func TestClassifyOriginTLSErrors(t *testing.T) {
	alert := &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}
	local := errors.New("tls: server selected unsupported group")
	tests := []struct {
		name   string
		err    error
		tunnel bool
		hsErr  error
		status int
		code   string
	}{
		{"recorded handshake error", local, false, local, 502, "origin_tls_invalid"},
		{"alert", alert, false, alert, 502, "origin_tls_invalid"},
		{"alert after the handshake (TLS 1.3 client auth)", fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", alert), false, nil, 502, "origin_tls_invalid"},
		{"not TLS", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, false, nil, 502, "origin_tls_invalid"},
		{"handshake timeout", timeoutErr{}, false, timeoutErr{}, 504, "origin_timeout"},
		{"timeout after a stale handshake error", timeoutErr{}, false, local, 504, "origin_timeout"},
		{"verification still first", &tls.CertificateVerificationError{Err: errors.New("x")}, false, &tls.CertificateVerificationError{Err: errors.New("x")}, 502, "origin_tls_invalid"},
		{"dial refused", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, false, nil, 502, "origin_unreachable"},
		{"reset mid-response", &net.OpError{Op: "read", Err: errors.New("connection reset by peer")}, false, nil, 502, "origin_unreachable"},
		{"tunnel dial", &net.OpError{Op: "dial", Net: "tunnel", Err: errNotConnected}, true, nil, 502, "tunnel_unavailable"},
	}
	for _, tt := range tests {
		if s, c := classifyError(tt.err, tt.tunnel, tt.hsErr); s != tt.status || c != tt.code {
			t.Errorf("%s: %d %s, want %d %s", tt.name, s, c, tt.status, tt.code)
		}
	}
	if isDialError(alert) || isDialError(tls.RecordHeaderError{}) {
		t.Fatal("a TLS failure counts as a dial failure (it would be retried)")
	}
}

func TestHandshakeTrace(t *testing.T) {
	var nilTrace *handshakeTrace
	nilTrace.reset()
	if nilTrace.failed() != nil {
		t.Fatal("nil trace reports an error")
	}
	h := newHandshakeTrace()
	h.trace.TLSHandshakeDone(tls.ConnectionState{}, nil)
	if h.failed() != nil {
		t.Fatal("a successful handshake recorded an error")
	}
	want := errors.New("tls: boom")
	h.trace.TLSHandshakeDone(tls.ConnectionState{}, want)
	h.trace.TLSHandshakeDone(tls.ConnectionState{}, nil) // a later success does not hide it
	if h.failed() != want {
		t.Fatalf("failed() = %v, want %v", h.failed(), want)
	}
	h.reset()
	if h.failed() != nil {
		t.Fatal("reset kept the error")
	}
}
