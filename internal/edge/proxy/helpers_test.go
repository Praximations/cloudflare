package proxy

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- certificates -------------------------------------------------------------

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	pool *x509.CertPool
}

var serial atomic.Int64

func newTestCA(t testing.TB, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-24 * 365 * time.Hour),
		NotAfter:              time.Now().Add(24 * 365 * time.Hour),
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
	return &testCA{cert: cert, key: key, pool: pool}
}

var rsaKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

type leafOpts struct {
	dns       []string
	ips       []net.IP
	rsa       bool
	notBefore time.Time
	notAfter  time.Time
}

// issue returns PEM chain (leaf, CA) and key.
func (ca *testCA) issue(t testing.TB, o leafOpts) (chainPEM, keyPEM string) {
	t.Helper()
	var key crypto.Signer
	if o.rsa {
		key = rsaKey()
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(30 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)),
		Subject:      pkix.Name{CommonName: "leaf"},
		DNSNames:     o.dns,
		IPAddresses:  o.ips,
		NotBefore:    o.notBefore,
		NotAfter:     o.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	return string(chain), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func (ca *testCA) tlsCert(t testing.TB, o leafOpts) tls.Certificate {
	t.Helper()
	c, k := ca.issue(t, o)
	kp, err := tls.X509KeyPair([]byte(c), []byte(k))
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func (ca *testCA) edgeCert(t testing.TB, id string, prio int, o leafOpts) edgeconfig.Cert {
	t.Helper()
	c, k := ca.issue(t, o)
	return edgeconfig.Cert{ID: id, Hostnames: o.dns, ChainPEM: c, KeyPEM: k, NotBefore: o.notBefore, NotAfter: o.notAfter, Priority: prio}
}

// ---- config builders ------------------------------------------------------------

func zoneCfg(id, name, mode string, hosts ...edgeconfig.Host) edgeconfig.Zone {
	return edgeconfig.Zone{
		ID:       id,
		Name:     name,
		Settings: edgeconfig.ZoneSettings{SSLMode: mode, MinTLSVersion: "1.2", WebSockets: true},
		Hosts:    hosts,
	}
}

func hostCfg(name string, routes ...edgeconfig.Route) edgeconfig.Host {
	return edgeconfig.Host{Name: name, Routes: routes}
}

func routeCfg(id, prefix string, pools ...string) edgeconfig.Route {
	return edgeconfig.Route{ID: id, PathPrefix: prefix, Pools: pools}
}

func poolCfg(id, strategy string, origins ...edgeconfig.Origin) edgeconfig.Pool {
	for i := range origins {
		origins[i].Key = id + "/" + origins[i].Name
		if origins[i].Weight == 0 {
			origins[i].Weight = 1
		}
	}
	return edgeconfig.Pool{ID: id, Name: id, Strategy: strategy, MinHealthy: 1, Origins: origins,
		Outlier: edgeconfig.Outlier{ConsecutiveFailures: 5, BaseEjection: edgeconfig.Duration(30 * time.Second), MaxEjectedPercent: 50}}
}

// originAt points an origin at a test server URL ("http://127.0.0.1:1234").
func originAt(t testing.TB, name, rawURL string) edgeconfig.Origin {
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
	return edgeconfig.Origin{Name: name, Address: h, Port: uint16(port), Weight: 1}
}

func baseConfig(zones []edgeconfig.Zone, pools ...edgeconfig.Pool) *edgeconfig.Config {
	return &edgeconfig.Config{
		Schema:   edgeconfig.SchemaVersion,
		Rev:      42,
		Platform: edgeconfig.Platform{CDNLoopToken: "platform", ProxiedTTL: 300},
		Zones:    zones,
		Pools:    pools,
	}
}

// ---- runtime / fakes ------------------------------------------------------------

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

func newRT(o Options) *Runtime {
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	return NewRuntime(o)
}

func mustBuild(t testing.TB, rt *Runtime, cfg *edgeconfig.Config) *View {
	t.Helper()
	v, err := rt.Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return v
}

type fakeHealth struct {
	mu   sync.Mutex
	down map[string]bool
}

func newFakeHealth(down ...string) *fakeHealth {
	h := &fakeHealth{down: map[string]bool{}}
	for _, k := range down {
		h.down[k] = true
	}
	return h
}

func (h *fakeHealth) Healthy(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.down[key]
}

type recordCall struct {
	poolSize int
	key      string
	ok       bool
}

type fakePassive struct {
	mu      sync.Mutex
	ejected map[string]bool
	calls   []recordCall
}

func newFakePassive(ejected ...string) *fakePassive {
	p := &fakePassive{ejected: map[string]bool{}}
	for _, k := range ejected {
		p.ejected[k] = true
	}
	return p
}

func (p *fakePassive) Ejected(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ejected[key]
}

func (p *fakePassive) Record(poolSize int, key string, _ edgeconfig.Outlier, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, recordCall{poolSize, key, ok})
}

func (p *fakePassive) records() []recordCall {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]recordCall(nil), p.calls...)
}

// ---- origins and clients -----------------------------------------------------------

// echo is what echoOrigin reports about a request it received.
type echo struct {
	Origin string              `json:"origin"`
	Method string              `json:"method"`
	Host   string              `json:"host"`
	URI    string              `json:"uri"`
	Header map[string][]string `json:"header"`
	SNI    string              `json:"sni"`
	TLS    bool                `json:"tls"`
}

type echoServer struct {
	*httptest.Server
	hits atomic.Int64
}

func echoHandler(name string, hits *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		e := echo{Origin: name, Method: r.Method, Host: r.Host, URI: r.RequestURI, Header: r.Header, TLS: r.TLS != nil}
		if r.TLS != nil {
			e.SNI = r.TLS.ServerName
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Origin", name)
		w.Header().Set("X-Edge-Spoofed", "from-origin")
		_ = json.NewEncoder(w).Encode(e)
	})
}

func newEchoOrigin(t testing.TB, name string) *echoServer {
	t.Helper()
	s := &echoServer{}
	s.Server = httptest.NewUnstartedServer(echoHandler(name, &s.hits))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// newTLSEchoOrigin serves with cert; nil cert means httptest's own.
func newTLSEchoOrigin(t testing.TB, name string, cert *tls.Certificate) *echoServer {
	t.Helper()
	s := &echoServer{}
	s.Server = httptest.NewUnstartedServer(echoHandler(name, &s.hits))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if cert != nil {
		s.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func newEdge(t testing.TB, v *View) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(v.Handler())
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Start()
	t.Cleanup(s.Close)
	return s
}

func newTLSEdge(t testing.TB, v *View) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(v.Handler())
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.TLS = &tls.Config{GetConfigForClient: v.GetConfigForClient}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

var plainClient = &http.Client{
	Transport: &http.Transport{DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Timeout: 10 * time.Second,
}

func tlsClient(roots *x509.CertPool, sni string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: sni},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

type response struct {
	status int
	header http.Header
	body   string
}

func do(t testing.TB, c *http.Client, method, rawURL, host string, hdr http.Header, body io.Reader) response {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, body)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		req.Host = host
	}
	for k, vs := range hdr {
		req.Header[k] = vs
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return response{status: resp.StatusCode, header: resp.Header, body: string(b)}
}

func get(t testing.TB, edgeURL, host, path string) response {
	t.Helper()
	return do(t, plainClient, http.MethodGet, edgeURL+path, host, nil, nil)
}

func decodeEcho(t testing.TB, r response) echo {
	t.Helper()
	var e echo
	if err := json.Unmarshal([]byte(r.body), &e); err != nil {
		t.Fatalf("not an echo response (status %d): %q", r.status, r.body)
	}
	return e
}

// rawExchange writes raw to addr and parses one response.
func rawExchange(t testing.TB, addr, raw string) (*http.Response, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// closedPortURL returns the URL of a port that refuses connections.
func closedPortURL(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return "http://" + addr
}

// logBuffer is a concurrency-safe slog sink.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newJSONLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// accessLines returns the decoded access-log records (msg "http") in buf.
func accessLines(t testing.TB, buf string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range bytes.Split([]byte(buf), []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		if m["msg"] == "http" {
			out = append(out, m)
		}
	}
	return out
}
