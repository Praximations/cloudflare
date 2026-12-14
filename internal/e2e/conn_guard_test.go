package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// The connection guard end to end (edge.Options.MaxConns and the fields
// after it): per-IP connection caps on the visitor listeners, the
// response write-idle timeout against slow-read and HTTP/2 zero-window
// clients (also in front of a collapsed cache fill), the metrics and the
// conn_limited alarm, and the admin listener over TLS.

// streamOrigin is an origin whose /stream answers forever (until the edge
// goes away), counting the requests it is serving.
type streamOrigin struct {
	*testenv.Origin
	inflight atomic.Int32
	started  atomic.Int32
}

func newStreamOrigin(env *testenv.Env) *streamOrigin {
	o := &streamOrigin{}
	o.Origin = env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/stream" {
			io.WriteString(w, "ok")
			return
		}
		o.inflight.Add(1)
		o.started.Add(1)
		defer o.inflight.Add(-1)
		buf := bytes.Repeat([]byte("s"), 32<<10)
		for r.Context().Err() == nil {
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	return o
}

// metricValue scrapes the edge's admin /metrics for the sample named
// (with its labels), 0 if absent.
func metricValue(t *testing.T, ed *testenv.Edge, sample string) float64 {
	t.Helper()
	resp, err := http.Get("http://" + ed.Addrs().Admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), sample+" "); ok {
			f, err := strconv.ParseFloat(v, 64)
			if err != nil {
				t.Fatalf("%s: %v", sample, err)
			}
			return f
		}
	}
	return 0
}

// waitUntil polls cond until it holds, failing after d.
func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", d, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// dialFrom opens a TCP connection to addr from the loopback address src.
func dialFrom(t *testing.T, addr string, src netip.Addr) (net.Conn, error) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
	return d.Dial("tcp", addr)
}

// TestConnGuardPerIPCapHTTPS: with MaxConnsPerIP 2, a third HTTPS
// connection from one address is reset before its TLS handshake while
// the first two keep working and other addresses are served; the refusal
// is counted.
func TestConnGuardPerIPCapHTTPS(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.MaxConnsPerIP = 2 })})
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") }))
	zone := webSite(t, env, "cg.test", nil, origin)
	env.WaitCertificate(zone.ID, "www.cg.test")
	ed := env.Edge(0)
	a, b := netip.MustParseAddr("127.0.1.1"), netip.MustParseAddr("127.0.1.2")
	expectOrigin(t, "a request from another address", send(t, env.HTTPClientFrom(0, b), visit{url: "https://www.cg.test/"}), "hello")

	tlsConf := &tls.Config{RootCAs: env.Control.DevCA.Pool(), ServerName: "www.cg.test", MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	get := func(c net.Conn) error {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: www.cg.test\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "hello" {
			return fmt.Errorf("body %q", body)
		}
		return nil
	}
	var held []net.Conn
	for i := range 2 {
		raw, err := dialFrom(t, ed.Addrs().HTTPS, a)
		if err != nil {
			t.Fatal(err)
		}
		c := tls.Client(raw, tlsConf)
		defer c.Close()
		if err := get(c); err != nil {
			t.Fatalf("connection %d within the cap: %v", i+1, err)
		}
		held = append(held, c)
	}
	raw, err := dialFrom(t, ed.Addrs().HTTPS, a)
	if err == nil {
		c := tls.Client(raw, tlsConf)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if err := c.Handshake(); err == nil {
			t.Fatal("a third HTTPS connection from one address completed its handshake")
		}
		c.Close()
	}
	for i, c := range held {
		if err := get(c); err != nil {
			t.Fatalf("held connection %d after the refusal: %v", i+1, err)
		}
	}
	expectOrigin(t, "another address meanwhile", send(t, env.HTTPClientFrom(0, b), visit{url: "https://www.cg.test/"}), "hello")
	if n := metricValue(t, ed, `edge_conn_refused_total{listener="https",reason="per_ip"}`); n != 1 {
		t.Fatalf("edge_conn_refused_total https per_ip = %v, want 1", n)
	}
	if n := metricValue(t, ed, "edge_conns_open"); n < 2 {
		t.Fatalf("edge_conns_open = %v, want at least the 2 held", n)
	}
}

// h2Stall is a raw HTTP/2 client that sets SETTINGS_INITIAL_WINDOW_SIZE=0
// and never sends WINDOW_UPDATE: no response DATA can reach it.
type h2Stall struct {
	conn *tls.Conn
	fr   *http2.Framer
	wmu  sync.Mutex
	done chan struct{}
}

func dialStall(t *testing.T, addr, host string, pool *x509.CertPool) *h2Stall {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		RootCAs: pool, ServerName: host, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := conn.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q, want h2", p)
	}
	s := &h2Stall{conn: conn, fr: http2.NewFramer(conn, conn), done: make(chan struct{})}
	t.Cleanup(func() { conn.Close(); <-s.done })
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	s.locked(t, func() error { return s.fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}) })
	acked := make(chan struct{})
	go func() {
		defer close(s.done)
		var once sync.Once
		for {
			f, err := s.fr.ReadFrame()
			if err != nil {
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					s.wmu.Lock()
					_ = s.fr.WriteSettingsAck()
					s.wmu.Unlock()
					once.Do(func() { close(acked) })
				}
			case *http2.PingFrame:
				if !f.IsAck() {
					s.wmu.Lock()
					_ = s.fr.WritePing(true, f.Data)
					s.wmu.Unlock()
				}
			}
		}
	}()
	select {
	case <-acked:
	case <-time.After(10 * time.Second):
		t.Fatal("no SETTINGS from the edge")
	}
	return s
}

func (s *h2Stall) locked(t *testing.T, f func() error) {
	t.Helper()
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if err := f(); err != nil {
		t.Fatal(err)
	}
}

// get opens n GET streams for https://host+path.
func (s *h2Stall) get(t *testing.T, host, path string, n int) {
	t.Helper()
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for i := range n {
		hb.Reset()
		for _, f := range []hpack.HeaderField{{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: host}, {Name: ":path", Value: path}} {
			_ = enc.WriteField(f)
		}
		s.locked(t, func() error {
			return s.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true})
		})
	}
}

// TestConnGuardZeroWindowReleased: 2 HTTP/2 connections of 50 streams that
// never open their flow-control window pin 100 proxied requests; the
// write-idle timeout (1s here) releases all of them, and their origin
// requests, within d+2s.
func TestConnGuardZeroWindowReleased(t *testing.T) {
	const d = time.Second
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.ResponseWriteIdleTimeout = d })})
	origin := newStreamOrigin(env)
	zone := webSite(t, env, "stall.test", nil, origin.Origin)
	env.WaitCertificate(zone.ID, "www.stall.test")
	ed := env.Edge(0)

	for range 2 {
		dialStall(t, ed.Addrs().HTTPS, "www.stall.test", env.Control.DevCA.Pool()).get(t, "www.stall.test", "/stream", 50)
	}
	waitUntil(t, 10*time.Second, "100 origin requests", func() bool { return origin.started.Load() == 100 })
	start := time.Now()
	waitUntil(t, d+5*time.Second, "the stalled requests to be released", func() bool { return origin.inflight.Load() == 0 })
	if took := time.Since(start); took > d+2*time.Second {
		t.Fatalf("released after %v, want at most %v", took, d+2*time.Second)
	}
	waitUntil(t, 5*time.Second, "the write timeouts to be counted", func() bool {
		return metricValue(t, ed, "edge_response_write_timeouts_total") == 100
	})
}

// TestConnGuardZeroWindowSmallResponse: HTTP/2 visitors that never open
// their flow-control window, each with one stream for a small response
// (1000 bytes: it stays in the stream's buffer until the final flush),
// fill MaxConns. They lose their streams, and so their connections and
// slots, once the final flush has stalled for d: another visitor is
// served, and the stalled connections close.
func TestConnGuardZeroWindowSmallResponse(t *testing.T) {
	const (
		d        = time.Second
		maxConns = 8
	)
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) {
		o.ResponseWriteIdleTimeout = d
		o.MaxConns = maxConns
	})})
	var served atomic.Int32
	body := strings.Repeat("s", 1000)
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		io.WriteString(w, body)
	}))
	zone := webSite(t, env, "small.test", nil, origin)
	env.WaitCertificate(zone.ID, "www.small.test")
	ed := env.Edge(0)
	waitUntil(t, 10*time.Second, "no visitor connection open", func() bool { return metricValue(t, ed, "edge_conns_open") == 0 })

	for range maxConns {
		dialStall(t, ed.Addrs().HTTPS, "www.small.test", env.Control.DevCA.Pool()).get(t, "www.small.test", "/small", 1)
	}
	waitUntil(t, 10*time.Second, "the stalled requests to reach the origin", func() bool { return served.Load() == maxConns })
	start := time.Now()
	client := &http.Client{Transport: env.HTTPClient(0).Transport, Timeout: d + 5*time.Second}
	expectOrigin(t, "a visitor after the stalled ones", send(t, client, visit{url: "https://www.small.test/"}), body)
	t.Logf("the visitor was served after %v", time.Since(start))
	waitUntil(t, d+5*time.Second, "the stalled connections to close", func() bool { return metricValue(t, ed, "edge_conns_open") == 0 })
}

// TestConnGuardSlowReadReleased: an HTTP/1 client that requests an
// endless response and reads nothing is cut off once a write stalls for
// d, releasing the origin request.
func TestConnGuardSlowReadReleased(t *testing.T) {
	const d = time.Second
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.ResponseWriteIdleTimeout = d })})
	origin := newStreamOrigin(env)
	webSite(t, env, "slow.test", nil, origin.Origin)
	ed := env.Edge(0)

	c, err := net.DialTimeout("tcp", ed.Addrs().HTTP, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.(*net.TCPConn).SetReadBuffer(16 << 10)
	if _, err := io.WriteString(c, "GET /stream HTTP/1.1\r\nHost: www.slow.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the origin request", func() bool { return origin.started.Load() == 1 })
	// The edge's socket buffers fill within moments; then one write
	// stalls for d.
	waitUntil(t, d+10*time.Second, "the slow reader to be cut off", func() bool { return origin.inflight.Load() == 0 })
	waitUntil(t, 5*time.Second, "the write timeout to be counted", func() bool {
		return metricValue(t, ed, "edge_response_write_timeouts_total") == 1
	})
}

// TestConnGuardCollapsedFillNotHeldBySlowLeader: a request that collapses
// onto another's cache fill is not held by that leader's slow reader for
// the whole collapse timeout (10s): the leader's stalled write fails
// after d, its fill is abandoned, and the follower fetches the object
// itself.
func TestConnGuardCollapsedFillNotHeldBySlowLeader(t *testing.T) {
	const (
		d    = time.Second
		size = 8 << 20
	)
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) { o.ResponseWriteIdleTimeout = d })})
	var fetches atomic.Int32
	body := bytes.Repeat([]byte("b"), size)
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		time.Sleep(300 * time.Millisecond) // the follower arrives meanwhile
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(size))
		_, _ = w.Write(body)
	}))
	webSite(t, env, "fill.test", nil, origin)
	ed := env.Edge(0)

	leader, err := net.DialTimeout("tcp", ed.Addrs().HTTP, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer leader.Close()
	_ = leader.(*net.TCPConn).SetReadBuffer(16 << 10)
	// The same Accept-Encoding as the follower's Go client: the same
	// cache key, so the follower collapses onto this fill.
	if _, err := io.WriteString(leader, "GET /big HTTP/1.1\r\nHost: www.fill.test\r\nAccept-Encoding: gzip\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the leader's fetch", func() bool { return fetches.Load() == 1 })

	start := time.Now()
	r := send(t, env.HTTPClient(0), visit{url: "http://www.fill.test/big"})
	took := time.Since(start)
	if r.status != http.StatusOK || len(r.body) != size {
		t.Fatalf("follower: %d with %d bytes", r.status, len(r.body))
	}
	if took > 6*time.Second {
		t.Fatalf("the follower took %v: held by the stalled leader's fill (collapse timeout 10s)", took)
	}
	if took < d {
		t.Fatalf("the follower took %v, less than d: it did not wait on the leader's fill", took)
	}
	t.Logf("the follower was served after %v", took)
	if n := fetches.Load(); n != 2 {
		t.Fatalf("%d origin fetches, want 2 (the abandoned fill and the follower's own)", n)
	}
}

// TestConnGuardConnLimitedAlarm: refusals every second for a minute (on
// the edge's clock) raise conn_limited:http in the status, with the
// refusals in the metrics; a minute without one clears it.
func TestConnGuardConnLimitedAlarm(t *testing.T) {
	clock := &offsetClock{}
	env := testenv.Start(t, testenv.Options{Edge: tuneEdges(func(_ int, o *edge.Options) {
		o.Now = clock.Now
		o.MaxConnsPerIP = 1
	})})
	ed := env.Edge(0)
	src := netip.MustParseAddr("127.0.1.7")
	env.HTTPClientFrom(0, src) // skips the test where src cannot be bound
	held, err := dialFrom(t, ed.Addrs().HTTP, src)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	waitUntil(t, 5*time.Second, "the held connection", func() bool { return metricValue(t, ed, "edge_conns_open") == 1 })

	const sample = `edge_conn_refused_total{listener="http",reason="per_ip"}`
	limited := func() bool { return slices.Contains(ed.Status().Alarms, edge.AlarmConnLimitedPrefix+"http") }
	for s := 0; s <= 60; s++ {
		if c, err := dialFrom(t, ed.Addrs().HTTP, src); err == nil {
			defer c.Close()
		}
		waitUntil(t, 5*time.Second, "the refusal to be counted", func() bool { return metricValue(t, ed, sample) == float64(s+1) })
		if s < 60 {
			if limited() {
				t.Fatalf("conn_limited:http after %ds of refusals", s)
			}
			clock.Advance(time.Second)
		}
	}
	if !limited() {
		t.Fatalf("alarms %v after a minute of refusals, want conn_limited:http", ed.Status().Alarms)
	}
	clock.Advance(edge.DefaultReportInterval)
	if !limited() {
		t.Fatal("conn_limited:http cleared within a minute of the last refusal")
	}
	clock.Advance(time.Minute)
	if limited() {
		t.Fatalf("alarms %v a minute after the last refusal", ed.Status().Alarms)
	}
}

// adminCert is a self-signed certificate of the admin listener
// (127.0.0.1) and a pool trusting it.
func adminCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "edge admin"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// TestConnGuardAdminTLS: with EdgeConfig.AdminTLS the admin listener
// serves its endpoints over HTTPS only; on loopback no admin_plaintext
// alarm is raised either way.
func TestConnGuardAdminTLS(t *testing.T) {
	cert, pool := adminCert(t)
	env := testenv.Start(t, testenv.Options{Edges: 2, Edge: func(i int, cfg *assemble.EdgeConfig) {
		if i == 0 {
			cfg.AdminTLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		}
	}})
	tlsEdge, plainEdge := env.Edge(0), env.Edge(1)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + tlsEdge.Addrs().Admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || !regexp.MustCompile(`(?m)^edge_conns_open `).Match(b) {
		t.Fatalf("GET https /metrics: %d (TLS %v)", resp.StatusCode, resp.TLS != nil)
	}
	if plain, err := http.Get("http://" + tlsEdge.Addrs().Admin + "/metrics"); err == nil {
		plain.Body.Close()
		if plain.StatusCode == http.StatusOK {
			t.Fatal("the TLS admin listener answered plain HTTP")
		}
	}
	for _, ed := range []*testenv.Edge{tlsEdge, plainEdge} {
		if slices.Contains(ed.Status().Alarms, edge.AlarmAdminPlaintext) {
			t.Fatalf("admin_plaintext on a loopback admin listener: %v", ed.Status().Alarms)
		}
	}
}
