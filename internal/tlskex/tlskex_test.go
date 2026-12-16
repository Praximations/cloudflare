package tlskex

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGroupNames(t *testing.T) {
	for _, c := range []struct {
		id     tls.CurveID
		label  string
		hybrid bool
	}{
		{tls.X25519MLKEM768, LabelX25519MLKEM768, true},
		{4587, LabelSecP256r1MLKEM768, true},
		{4589, LabelSecP384r1MLKEM1024, true},
		{tls.X25519, LabelX25519, false},
		{tls.CurveP256, LabelP256, false},
		{tls.CurveP384, LabelP384, false},
		{tls.CurveP521, LabelP521, false},
		{tls.MLKEM1024, LabelOther, false},
		{0, LabelUnknown, false},
		{0xfafa, LabelOther, false},
	} {
		if got := GroupName(c.id); got != c.label {
			t.Errorf("GroupName(%d) = %q, want %q", c.id, got, c.label)
		}
		if got := IsHybrid(c.id); got != c.hybrid {
			t.Errorf("IsHybrid(%d) = %v, want %v", c.id, got, c.hybrid)
		}
	}
	if CurveSecP256r1MLKEM768 != tls.SecP256r1MLKEM768 || CurveSecP384r1MLKEM1024 != tls.SecP384r1MLKEM1024 {
		t.Error("codepoints differ from crypto/tls")
	}
	if got := HybridGroups(); !slices.Equal(got, []tls.CurveID{4588, 4587, 4589}) {
		t.Errorf("HybridGroups() = %v", got)
	}
	// The label set is the metric's bounded label set: fixed and unique.
	paths, labels := Paths(), Labels()
	if len(paths) != numPaths || len(labels) != numLabels {
		t.Fatalf("%d paths, %d labels; want %d and %d", len(paths), len(labels), numPaths, numLabels)
	}
	for i, p := range paths {
		if pathIndex(p) != i {
			t.Errorf("pathIndex(%s) = %d, want %d", p, pathIndex(p), i)
		}
	}
	for i, l := range labels {
		if labelIndex(l) != i {
			t.Errorf("labelIndex(%s) = %d, want %d", l, labelIndex(l), i)
		}
		if (i <= 2) != IsHybridLabel(l) {
			t.Errorf("label %s at %d: the hybrid labels must come first", l, i)
		}
	}
}

// IsHybridLabel reports whether l names a hybrid group (test helper).
func IsHybridLabel(l string) bool {
	return l == LabelX25519MLKEM768 || l == LabelSecP256r1MLKEM768 || l == LabelSecP384r1MLKEM1024
}

func TestResultOf(t *testing.T) {
	for _, c := range []struct {
		cs                tls.ConnectionState
		label             string
		hybrid, classical bool
	}{
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519MLKEM768}, LabelX25519MLKEM768, true, false},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.X25519}, LabelX25519, false, true},
		{tls.ConnectionState{Version: tls.VersionTLS12, CurveID: tls.CurveP384}, LabelTLS12, false, true},
		{tls.ConnectionState{Version: tls.VersionTLS13}, LabelUnknown, false, false},
		{tls.ConnectionState{}, LabelUnknown, false, false},
		{tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024}, LabelOther, false, true},
	} {
		r := ResultOf(c.cs)
		if r.Label != c.label || r.Hybrid() != c.hybrid || r.Classical() != c.classical {
			t.Errorf("ResultOf(%x, %d) = %+v hybrid %v classical %v; want %s %v %v", c.cs.Version, c.cs.CurveID, r, r.Hybrid(), r.Classical(), c.label, c.hybrid, c.classical)
		}
	}
	if plaintext.Classical() || plaintext.Hybrid() {
		t.Error("plaintext is neither classical nor hybrid")
	}
}

// pair is one way to connect a client and a server.
type pair struct {
	name string
	conn func(t *testing.T) (client, server net.Conn)
}

var pairs = []pair{
	{"mempipe", func(*testing.T) (net.Conn, net.Conn) { a, b := memPipe(); return b, a }},
	{"tcp", func(t *testing.T) (net.Conn, net.Conn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c, s
	}},
}

// handshake runs one handshake between cli and srv over p (5s bound) and
// returns the client's and the server's connection states.
func handshake(t *testing.T, p pair, cli, srv *tls.Config) (tls.ConnectionState, tls.ConnectionState, error) {
	t.Helper()
	c, s, err := handshakeConns(t, p, cli, srv)
	if err != nil {
		return tls.ConnectionState{}, tls.ConnectionState{}, err
	}
	return c.ConnectionState(), s.ConnectionState(), nil
}

// handshakeConns is handshake returning the (closed) connections, also
// after a failure: the client's error and the server's are joined.
func handshakeConns(t *testing.T, p pair, cli, srv *tls.Config) (c, s *tls.Conn, err error) {
	t.Helper()
	cc, sc := p.conn(t)
	defer cc.Close()
	defer sc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, s = tls.Client(cc, cli), tls.Server(sc, srv)
	errc := make(chan error, 1)
	go func() { errc <- s.HandshakeContext(ctx) }()
	cerr := cliHandshake(ctx, c, cc)
	serr := <-errc
	return c, s, errors.Join(cerr, serr)
}

func cliHandshake(ctx context.Context, c *tls.Conn, raw net.Conn) error {
	err := c.HandshakeContext(ctx)
	if err != nil {
		_ = raw.Close() // a client that fails before sending lets the server go
	}
	return err
}

func testConfigs(t *testing.T) (cli, srv *tls.Config) {
	t.Helper()
	cert, pool, err := selfTestCert()
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{ServerName: selfTestName, RootCAs: pool}, &tls.Config{Certificates: []tls.Certificate{cert}}
}

// TestObserveMatrix: over a matrix of client groups x server groups x TLS
// versions, on an in-memory pipe and on TCP, what is recorded on each side
// (Observe on the client, RecordConn on the server after its Handshake)
// equals what the connection negotiated (ConnectionState.CurveID), and the
// label is the expected one. A failed handshake records nothing.
func TestObserveMatrix(t *testing.T) {
	groups := map[string][]tls.CurveID{
		"default":   nil,
		"x25519":    {tls.X25519},
		"p256":      {tls.CurveP256},
		"hybrid":    {tls.X25519MLKEM768},
		"secp256h":  {tls.SecP256r1MLKEM768},
		"hybrid+cl": {tls.X25519MLKEM768, tls.X25519},
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for k := range groups {
			if !yield(k) {
				return
			}
		}
	})
	for _, p := range pairs {
		for _, cn := range names {
			for _, sn := range names {
				for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
					name := fmt.Sprintf("%s/cli=%s/srv=%s/max=%x", p.name, cn, sn, maxV)
					t.Run(name, func(t *testing.T) {
						cli, srv := testConfigs(t)
						cli.CurvePreferences, srv.CurvePreferences = groups[cn], groups[sn]
						cli.MaxVersion, srv.MaxVersion = maxV, maxV
						mc, ms := NewMonitor(nil), NewMonitor(nil)
						Observe(cli, PathOrigin, mc)
						c, s, err := handshakeConns(t, p, cli, srv)
						if recorded := RecordConn(s, PathVisitor, ms); recorded == (err != nil) {
							t.Errorf("RecordConn after a handshake with error %v: %v", err, recorded)
						}
						if err != nil {
							if got := mc.Snapshot().Paths; len(got) != 0 {
								t.Errorf("failed handshake (%v) recorded %v", err, got)
							}
							if got := ms.Snapshot().Paths; len(got) != 0 {
								t.Errorf("failed handshake (%v) recorded %v", err, got)
							}
							return
						}
						scs := s.ConnectionState()
						truth := ResultOf(c.ConnectionState())
						if ResultOf(scs) != truth {
							t.Fatalf("client %+v, server %+v", truth, ResultOf(scs))
						}
						for _, c := range []struct {
							m *Monitor
							p Path
						}{{mc, PathOrigin}, {ms, PathVisitor}} {
							want := truth
							if c.p == PathOrigin && truth.Version < tls.VersionTLS13 {
								// A TLS 1.2 client verifies the connection
								// before the ServerKeyExchange: no group yet.
								want.Group = 0
							}
							last, ok := c.m.Last(c.p)
							if !ok || last != want || c.m.Count(c.p, truth.Label) != 1 {
								t.Errorf("%s recorded %+v (ok %v, count %d); negotiated %+v", c.p, last, ok, c.m.Count(c.p, truth.Label), truth)
							}
						}
						want := LabelTLS12
						if maxV == tls.VersionTLS13 {
							want = GroupName(scs.CurveID)
						}
						if truth.Label != want {
							t.Errorf("label %s, want %s", truth.Label, want)
						}
						// The defaults negotiate the hybrid on TLS 1.3.
						if cn == "default" && sn == "default" && maxV == tls.VersionTLS13 && truth.Label != LabelX25519MLKEM768 {
							t.Errorf("default handshake negotiated %s, want %s", truth.Label, LabelX25519MLKEM768)
						}
					})
				}
			}
		}
	}
}

// TestObserveChains: Observe calls the previous VerifyConnection first and
// records only when it accepted the connection.
func TestObserveChains(t *testing.T) {
	for _, reject := range []bool{false, true} {
		cli, srv := testConfigs(t)
		var calls atomic.Int32
		srv.VerifyConnection = func(tls.ConnectionState) error {
			calls.Add(1)
			if reject {
				return errors.New("refused by the previous hook")
			}
			return nil
		}
		m := NewMonitor(nil)
		Observe(srv, PathTunnel, m)
		Observe(nil, PathTunnel, m) // no-op
		Observe(srv, PathTunnel, nil)
		_, _, err := handshake(t, pairs[0], cli, srv)
		if (err != nil) != reject || calls.Load() != 1 {
			t.Fatalf("reject %v: err %v, previous hook called %d times", reject, err, calls.Load())
		}
		if n := m.Count(PathTunnel, LabelX25519MLKEM768); (n == 1) == reject {
			t.Errorf("reject %v: recorded %d", reject, n)
		}
	}
}

// TestRequire: a Require'd server refuses a classical-only client, and a
// Require'd client refuses a classical-only server, at the handshake: the
// server's handler never runs, so no request byte crosses.
func TestRequire(t *testing.T) {
	cert, pool, err := selfTestCert()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name           string
		cliReq, srvReq bool
		cli, srv       []tls.CurveID
		ok             bool
	}{
		{"both required", true, true, nil, nil, true},
		{"server required, default client", false, true, nil, nil, true},
		{"server required, x25519 client", false, true, []tls.CurveID{tls.X25519}, nil, false},
		{"client required, x25519 server", true, false, nil, []tls.CurveID{tls.X25519}, false},
		{"client required, p256 server", true, false, nil, []tls.CurveID{tls.CurveP256}, false},
		{"client required, tls12 server", true, false, nil, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var handled atomic.Int32
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handled.Add(1)
				_, _ = io.WriteString(w, "secret")
			}))
			srv.Config.ErrorLog = discardLog()
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: c.srv}
			if c.name == "client required, tls12 server" {
				srv.TLS.MaxVersion = tls.VersionTLS12
			}
			if c.srvReq {
				Require(srv.TLS)
			}
			srv.StartTLS()
			defer srv.Close()
			cliConf := &tls.Config{ServerName: selfTestName, RootCAs: pool, CurvePreferences: c.cli}
			if c.cliReq {
				Require(cliConf)
			}
			m := NewMonitor(nil)
			Observe(cliConf, PathControlClient, m)
			client := &http.Client{Transport: &http.Transport{TLSClientConfig: cliConf}, Timeout: 5 * time.Second}
			defer client.CloseIdleConnections()
			req, _ := http.NewRequest("POST", srv.URL, strings.NewReader("Authorization: bearer token"))
			resp, err := client.Do(req)
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			if (err == nil) != c.ok {
				t.Fatalf("request error %v, want success %v", err, c.ok)
			}
			if !c.ok {
				if handled.Load() != 0 {
					t.Fatal("the handler ran on a refused handshake")
				}
				if !HandshakeFailed(err) {
					t.Errorf("HandshakeFailed(%v) = false", err)
				}
				return
			}
			if last, _ := m.Last(PathControlClient); !last.Hybrid() {
				t.Errorf("negotiated %+v, want a hybrid", last)
			}
		})
	}
}

// TestRequireGetConfigForClient: the configs GetConfigForClient returns are
// restricted too (cloned, the original left alone).
func TestRequireGetConfigForClient(t *testing.T) {
	cli, _ := testConfigs(t)
	cert, _, _ := selfTestCert()
	inner := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: []tls.CurveID{tls.X25519, tls.X25519MLKEM768}}
	outer := &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return inner, nil }}
	Require(outer)
	if outer.MinVersion != tls.VersionTLS13 || !slices.Equal(outer.CurvePreferences, HybridGroups()) {
		t.Fatalf("outer config not restricted: %+v", outer)
	}
	cli.CurvePreferences = []tls.CurveID{tls.X25519}
	if _, _, err := handshake(t, pairs[1], cli, outer); err == nil {
		t.Fatal("an x25519-only client passed a required GetConfigForClient config")
	}
	cli.CurvePreferences = nil
	ccs, _, err := handshake(t, pairs[1], cli, outer)
	if err != nil || !ResultOf(ccs).Hybrid() {
		t.Fatalf("default client: %v %+v", err, ResultOf(ccs))
	}
	if inner.MinVersion != 0 || len(inner.CurvePreferences) != 2 {
		t.Errorf("the returned config was modified: %+v", inner.CurvePreferences)
	}
	Require(nil) // no-op
}

func TestSelfTest(t *testing.T) {
	if err := SelfTest(context.Background()); err != nil {
		t.Fatalf("SelfTest: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := SelfTest(ctx); !errors.Is(err, ErrPQUnavailable) {
		t.Errorf("SelfTest with an ended context: %v", err)
	}
}

// TestMemPipeHRR: a HelloRetryRequest (the client's first key share is not
// one the server accepts) completes on the buffered in-memory pipe, where
// net.Pipe deadlocks (both sides write at once).
func TestMemPipeHRR(t *testing.T) {
	cli, srv := testConfigs(t)
	srv.CurvePreferences = []tls.CurveID{tls.X25519}
	ccs, _, err := handshake(t, pairs[0], cli, srv)
	if err != nil || ResultOf(ccs).Label != LabelX25519 {
		t.Fatalf("HRR handshake: %v %+v", err, ResultOf(ccs))
	}
	a, b := memPipe()
	_ = a.Close()
	if _, err := b.Write([]byte("x")); err == nil {
		t.Error("write after close succeeded")
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read after close: %v", err)
	}
	if _, err := a.Write(make([]byte, maxPipeBuf+1)); err == nil {
		t.Error("oversized write accepted")
	}
}

func TestMonitor(t *testing.T) {
	var hooked atomic.Int64
	m := NewMonitor(func(Path, string) {
		hooked.Add(1)
		panic("a broken hook") // recovered
	})
	m.Record("nonsense", Result{Label: LabelX25519})                                 // unknown path: dropped
	m.Record(PathOrigin, Result{Version: tls.VersionTLS13, Group: 29, Label: "bad"}) // label recomputed
	m.RecordPlaintext(PathOrigin)
	if m.Count(PathOrigin, LabelX25519) != 1 || m.Count(PathOrigin, LabelPlaintext) != 1 || hooked.Load() != 2 {
		t.Fatalf("counts %d %d, hook %d", m.Count(PathOrigin, LabelX25519), m.Count(PathOrigin, LabelPlaintext), hooked.Load())
	}
	if last, ok := m.Last(PathOrigin); !ok || last.Label != LabelPlaintext {
		t.Errorf("last %+v %v", last, ok)
	}
	if _, ok := m.Last(PathACME); ok {
		t.Error("a path never recorded has a last result")
	}

	// Concurrency: subscribers see every handshake exactly once, those
	// recorded before they subscribed included.
	var mu sync.Mutex
	seen := map[string]uint64{}
	sub := func(p Path, l string, n uint64) {
		mu.Lock()
		seen[string(p)+"/"+l] += n
		mu.Unlock()
	}
	var wg sync.WaitGroup
	paths, labels := Paths(), Labels()
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 500 {
				m.Record(paths[(g+i)%len(paths)], Result{Label: labels[i%len(labels)]})
				if g == 0 && i == 250 {
					m.Subscribe(sub)
				}
				_ = m.Snapshot()
			}
		}()
	}
	wg.Wait()
	rep := m.Snapshot()
	var total uint64
	for p, pr := range rep.Paths {
		for l, n := range pr.Counts {
			total += n
			if seen[string(p)+"/"+l] != n {
				t.Errorf("%s/%s: counter %d, subscriber saw %d", p, l, n, seen[string(p)+"/"+l])
			}
		}
		var sum uint64
		for _, n := range pr.Counts {
			sum += n
		}
		if sum != pr.Total || pr.Hybrid != pr.Counts[LabelX25519MLKEM768]+pr.Counts[LabelSecP256r1MLKEM768]+pr.Counts[LabelSecP384r1MLKEM1024] {
			t.Errorf("%s: total %d hybrid %d, counts %v", p, pr.Total, pr.Hybrid, pr.Counts)
		}
	}
	if total != 8*500+2 {
		t.Errorf("total %d, want %d", total, 8*500+2)
	}
	for range maxSubscribers {
		m.Subscribe(func(Path, string, uint64) {})
	}
	if m.Subscribe(func(Path, string, uint64) {}) {
		t.Error("a subscriber beyond the bound was accepted")
	}

	m.SetSelfTest(errors.New(strings.Repeat("x", 2000)))
	if st := m.SelfTest(); !st.Ran || st.OK || len(st.Error) != maxSelfTestError {
		t.Errorf("self-test %+v", st)
	}
	m.SetSelfTest(nil)
	b, err := json.Marshal(m.Snapshot())
	if err != nil || !strings.Contains(string(b), `"self_test":{"ran":true,"ok":true`) || !strings.Contains(string(b), `"origin":{"counts":{`) {
		t.Errorf("JSON %s %v", b, err)
	}

	var nilM *Monitor // every method is nil-safe
	nilM.Record(PathOrigin, Result{})
	nilM.RecordPlaintext(PathOrigin)
	nilM.SetSelfTest(nil)
	if nilM.Count(PathOrigin, LabelPlaintext) != 0 || len(nilM.Snapshot().Paths) != 0 || nilM.Subscribe(sub) || nilM.SelfTest().Ran {
		t.Error("nil monitor")
	}
}

func TestTransports(t *testing.T) {
	// A bare transport would enable HTTP/2 by itself: it keeps it.
	bare := &http.Transport{}
	m := NewMonitor(nil)
	ObserveTransport(bare, PathControlClient, m)
	if bare.TLSClientConfig == nil || bare.TLSClientConfig.VerifyConnection == nil || !bare.ForceAttemptHTTP2 {
		t.Errorf("bare transport: %+v", bare)
	}
	// One with its own TLS config did not: unchanged.
	own := &http.Transport{TLSClientConfig: &tls.Config{}}
	ObserveTransport(own, PathControlClient, m)
	if own.ForceAttemptHTTP2 || own.TLSClientConfig.VerifyConnection == nil {
		t.Errorf("transport with a TLS config: %+v", own)
	}
	ObserveTransport(nil, PathControlClient, m)

	// Plaintext: every successful dial is recorded.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	pt := &http.Transport{DisableKeepAlives: true}
	PlaintextTransport(pt, PathOrigin, m)
	for range 3 {
		resp, err := (&http.Client{Transport: pt}).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if n := m.Count(PathOrigin, LabelPlaintext); n != 3 {
		t.Errorf("plaintext dials recorded %d, want 3", n)
	}
	refused := PlaintextDial(nil, PathOrigin, m)
	if _, err := refused(context.Background(), "tcp", "127.0.0.1:1"); err == nil {
		t.Skip("something listens on port 1")
	}
	if n := m.Count(PathOrigin, LabelPlaintext); n != 3 {
		t.Errorf("a failed dial was recorded (%d)", n)
	}
	legacy := &http.Transport{Dial: func(n, a string) (net.Conn, error) { return net.Dial(n, a) }} //nolint:staticcheck // the deprecated field is handled
	PlaintextTransport(legacy, PathProbe, m)
	if resp, err := (&http.Client{Transport: legacy}).Get(srv.URL); err != nil {
		t.Fatal(err)
	} else {
		_ = resp.Body.Close()
	}
	if m.Count(PathProbe, LabelPlaintext) != 1 {
		t.Error("the Dial of a transport was not wrapped")
	}
}

func TestRequestResultAndConnGroup(t *testing.T) {
	var got atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, _ := RequestResult(r)
		got.Store(res)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	for _, client := range []*http.Client{
		{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}, // HTTP/1.1
		srv.Client(), // HTTP/2
	} {
		resp, err := client.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if res := got.Load().(Result); res.Label != LabelX25519MLKEM768 {
			t.Errorf("%s: %+v", resp.Proto, res)
		}
		client.CloseIdleConnections()
	}
	if r, ok := RequestResult(httptest.NewRequest("GET", "http://x/", nil)); !ok || r.Label != LabelPlaintext {
		t.Errorf("plain request: %+v %v", r, ok)
	}
	if _, ok := RequestResult(nil); ok {
		t.Error("nil request")
	}

	cli, scfg := testConfigs(t)
	a, b := memPipe()
	c, s := tls.Client(b, cli), tls.Server(a, scfg)
	if _, ok := ConnGroup(c); ok {
		t.Error("ConnGroup before the handshake")
	}
	go func() { _ = s.Handshake() }()
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if r, ok := ConnGroup(c); !ok || r.Label != LabelX25519MLKEM768 {
		t.Errorf("ConnGroup %+v %v", r, ok)
	}
	if _, ok := ConnGroup(nil); ok {
		t.Error("ConnGroup(nil)")
	}
	_ = a.Close()
}

func TestHandshakeFailed(t *testing.T) {
	// A server that knows no client CA's certificate: verification fails.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = discardLog()
	defer srv.Close()
	_, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}).Get(srv.URL)
	if !HandshakeFailed(err) {
		t.Errorf("unknown authority: HandshakeFailed(%v) = false", err)
	}
	// A refused connection and an ended context are not handshake failures.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	_, err = (&http.Client{}).Get("https://" + addr + "/")
	if err == nil || HandshakeFailed(err) {
		t.Errorf("refused: HandshakeFailed(%v) = true", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	_, err = srv.Client().Do(req)
	if err == nil || HandshakeFailed(err) {
		t.Errorf("cancelled: HandshakeFailed(%v) = true", err)
	}
	if HandshakeFailed(nil) || !HandshakeFailed(tls.AlertError(40)) || !HandshakeFailed(&net.OpError{Op: "remote error", Err: errors.New("x")}) {
		t.Error("HandshakeFailed basics")
	}
}
