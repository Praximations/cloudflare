package edge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// t0 is the fake clock's start.
var t0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// ---- sources ----------------------------------------------------------------------

// fakeSource is a programmable configsync.Source. next == nil blocks until
// ctx ends. It records the versions Next was asked with and every report.
type fakeSource struct {
	mu        sync.Mutex
	next      func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error)
	haves     []configsync.Version
	reports   []configsync.Status
	reportErr error
}

func (s *fakeSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	s.mu.Lock()
	if len(s.haves) < 1000 {
		s.haves = append(s.haves, have)
	}
	next := s.next
	s.mu.Unlock()
	if next == nil {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return next(ctx, have)
}

func (s *fakeSource) Report(_ context.Context, st configsync.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reports) < 1000 {
		s.reports = append(s.reports, st)
	}
	return s.reportErr
}

func (s *fakeSource) lastReport() (configsync.Status, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reports) == 0 {
		return configsync.Status{}, false
	}
	return s.reports[len(s.reports)-1], true
}

func (s *fakeSource) nReports() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.reports)
}

func (s *fakeSource) firstHave() (configsync.Version, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.haves) == 0 {
		return configsync.Version{}, false
	}
	return s.haves[0], true
}

// contactSource is a fakeSource that reports when it last confirmed the
// config (configsync.ContactReporter).
type contactSource struct {
	fakeSource
	cmu  sync.Mutex
	last time.Time
}

func (s *contactSource) LastContact() time.Time {
	s.cmu.Lock()
	defer s.cmu.Unlock()
	return s.last
}

func (s *contactSource) setContact(t time.Time) {
	s.cmu.Lock()
	s.last = t
	s.cmu.Unlock()
}

// ---- edges ------------------------------------------------------------------------

// newTestEdge returns an Edge with test defaults (quiet logger, fake source,
// fake clock, fast loops) for zero fields of o. Test origins listen on
// 127.0.0.1, so unless o sets an origin dial policy of its own the edge
// opts in to loopback origins (newStrictTestEdge keeps the production
// default). It is closed at the end of the test.
func newTestEdge(t testing.TB, o Options) *Edge {
	t.Helper()
	if p := o.Origins; !p.AllowPrivate && !p.AllowLoopback && len(p.AllowCIDRs) == 0 && len(p.DenyCIDRs) == 0 {
		o.Origins.AllowLoopback = true
	}
	return newStrictTestEdge(t, o)
}

// newStrictTestEdge is newTestEdge with o.Origins as given (the zero value
// is the production default, which refuses loopback origins).
func newStrictTestEdge(t testing.TB, o Options) *Edge {
	t.Helper()
	if o.EdgeID == "" {
		o.EdgeID = "edge-1"
	}
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	if o.Source == nil {
		o.Source = &fakeSource{}
	}
	if o.Now == nil {
		o.Now = newClock().Now
	}
	e, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.wdInterval = 10 * time.Millisecond
	e.backoffMin = 5 * time.Millisecond
	e.backoffMax = 20 * time.Millisecond
	e.shutdownTimeout = 3 * time.Second
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// mustLoad loads cfg or fails the test.
func mustLoad(t testing.TB, e *Edge, cfg *edgeconfig.Config) {
	t.Helper()
	if err := e.Load(cfg); err != nil {
		t.Fatalf("Load rev %d: %v", cfg.Rev, err)
	}
}

// markGood ends the live generation's watchdog window cleanly.
func markGood(t testing.TB, e *Edge, clock *fakeClock) {
	t.Helper()
	clock.Advance(e.o.Watchdog.Window)
	e.checkWatchdog()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.good == nil || e.good != e.cur.gen {
		t.Fatal("the live generation did not become good after a clean window")
	}
}

// ---- origins ----------------------------------------------------------------------

type testOrigin struct {
	*httptest.Server
	hits atomic.Int64
}

// newOrigin starts an origin that answers "origin:<name>".
func newOrigin(t testing.TB, name string) *testOrigin {
	t.Helper()
	o := &testOrigin{}
	o.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		o.hits.Add(1)
		w.Header().Set("X-Origin", name)
		_, _ = io.WriteString(w, "origin:"+name)
	}))
	o.Config.ErrorLog = log.New(io.Discard, "", 0)
	o.Start()
	t.Cleanup(o.Close)
	return o
}

// hostPort splits an origin URL.
func hostPort(t testing.TB, rawURL string) (string, uint16) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	return h, uint16(port)
}

// ---- configs ----------------------------------------------------------------------

const (
	testEpoch    = "epoch-1"
	testZoneID   = "z1"
	testZoneName = "example.com"
	testHost     = "www.example.com"
	challengeKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
)

func soa(zone string) string {
	return zone + ". 3600 IN SOA ns1." + zone + ". hostmaster." + zone + ". 1 7200 3600 1209600 300"
}

// testConfig is a signed-less, sealed config of revision rev: zone
// example.com with a proxied www host routed to the origin at originURL
// (pool p1), four edge addresses n1..n4 and an unproxied api record. mods
// adjust it before the digest is computed.
func testConfig(t testing.TB, rev uint64, originURL string, mods ...func(*edgeconfig.Config)) *edgeconfig.Config {
	t.Helper()
	h, p := hostPort(t, originURL)
	cfg := &edgeconfig.Config{
		Schema:    edgeconfig.SchemaVersion,
		Epoch:     testEpoch,
		Rev:       rev,
		Generated: t0,
		Platform: edgeconfig.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{
				{IP: "198.51.100.1", NodeID: "n1"},
				{IP: "198.51.100.2", NodeID: "n2"},
				{IP: "198.51.100.3", NodeID: "n3"},
				{IP: "198.51.100.4", NodeID: "n4"},
			},
			ProxiedTTL:   60,
			CDNLoopToken: "platform",
		},
		Zones: []edgeconfig.Zone{{
			ID:       testZoneID,
			Name:     testZoneName,
			Settings: edgeconfig.ZoneSettings{SSLMode: "flexible", MinTLSVersion: "1.2"},
			Records: []string{
				soa(testZoneName),
				testZoneName + ". 3600 IN NS ns1." + testZoneName + ".",
				"ns1." + testZoneName + ". 3600 IN A 192.0.2.53",
				"api." + testZoneName + ". 300 IN A 192.0.2.10",
			},
			Proxied: []edgeconfig.ProxiedName{{Name: testHost}},
			Hosts: []edgeconfig.Host{{Name: testHost, Routes: []edgeconfig.Route{
				{ID: "r1", PathPrefix: "/", Pools: []string{"p1"}},
			}}},
		}},
		Pools: []edgeconfig.Pool{testPool("p1", h, p)},
	}
	for _, m := range mods {
		m(cfg)
	}
	cfg.Digest = edgeconfig.ComputeDigest(cfg)
	return cfg
}

func testPool(id, addr string, port uint16) edgeconfig.Pool {
	return edgeconfig.Pool{
		ID: id, Name: id, Strategy: "round_robin", MinHealthy: 1,
		Origins: []edgeconfig.Origin{{Key: id + "/a", Name: "a", Address: addr, Port: port, Weight: 1}},
		Outlier: edgeconfig.Outlier{ConsecutiveFailures: 5, BaseEjection: edgeconfig.Duration(30 * time.Second), MaxEjectedPercent: 50},
	}
}

// failClosedPolicy is a zone policy whose only rule does not compile, in a
// zone that fails closed: every request is answered 503
// policy_unavailable (an edge error).
func failClosedPolicy(c *edgeconfig.Config) {
	c.Zones[0].Policy = &edgeconfig.Policy{
		FailMode:     "closed",
		ChallengeKey: challengeKey,
		Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "bad", Expression: `http.hots == "x"`, Action: "block"},
		}}},
	}
}

func hashHex(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// ---- requests ---------------------------------------------------------------------

// do serves one request through h (as from 198.51.100.7).
func do(h http.Handler, method, target string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = "198.51.100.7:40000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// ---- certificates -----------------------------------------------------------------

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
	pem  string
}

var certSerial atomic.Int64

func newCA(t testing.TB, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(certSerial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

// issue returns a PEM chain (leaf, CA) and PKCS#8 key for a leaf valid
// [notBefore, notAfter]; client selects client-auth usage.
func (ca *testCA) issue(t testing.TB, names []string, notBefore, notAfter time.Time, client bool) (chainPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eku := x509.ExtKeyUsageServerAuth
	if client {
		eku = x509.ExtKeyUsageClientAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(certSerial.Add(1)),
		Subject:      pkix.Name{CommonName: "leaf"},
		DNSNames:     names,
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + ca.pem
	return chain, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// edgeCert is a config certificate for names valid until notAfter.
func (ca *testCA) edgeCert(t testing.TB, id string, names []string, notBefore, notAfter time.Time) edgeconfig.Cert {
	t.Helper()
	chain, key := ca.issue(t, names, notBefore, notAfter, false)
	return edgeconfig.Cert{ID: id, ZoneID: testZoneID, Hostnames: names, ChainPEM: chain, KeyPEM: key,
		NotBefore: notBefore, NotAfter: notAfter, Priority: 1}
}

// tlsCert is a tls.Certificate (server or client) issued by ca.
func (ca *testCA) tlsCert(t testing.TB, names []string, client bool) tls.Certificate {
	t.Helper()
	chain, key := ca.issue(t, names, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), client)
	c, err := tls.X509KeyPair([]byte(chain), []byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ---- waiting ----------------------------------------------------------------------

// waitFor polls cond until it holds or d elapses.
func waitFor(t testing.TB, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// listen opens a TCP listener on 127.0.0.1:0.
func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// runEdge runs e.Run in the background; the returned stop cancels it and
// returns Run's result (failing the test if Run does not return in time).
func runEdge(t testing.TB, e *Edge) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(15 * time.Second):
				result = errors.New("Run did not return within 15s of cancel")
				t.Error(result)
			}
		})
		return result
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}
