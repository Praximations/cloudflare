package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// pathSwitch is the network path from new edges to the control plane: a
// TCP relay whose destination can be changed (a classical TLS middlebox
// first, the control plane itself once the middlebox is removed). A
// change closes the relayed connections.
type pathSwitch struct {
	ln     net.Listener
	mu     sync.Mutex
	to     string
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func startPathSwitch(t *testing.T, to string) *pathSwitch {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &pathSwitch{ln: ln, to: to, conns: map[net.Conn]struct{}{}}
	p.wg.Add(1)
	go p.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		p.mu.Lock()
		p.closed = true
		p.mu.Unlock()
		p.set("")
		p.wg.Wait()
	})
	return p
}

// URL is the control plane's URL through the path.
func (p *pathSwitch) URL() string { return "https://" + p.ln.Addr().String() }

// set routes new connections to addr and closes the current ones.
func (p *pathSwitch) set(addr string) {
	p.mu.Lock()
	p.to = addr
	conns := p.conns
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
}

// track registers c; false (c closed) once the path is gone.
func (p *pathSwitch) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *pathSwitch) serve() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		to := p.to
		p.mu.Unlock()
		if !p.track(c) {
			continue
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			defer c.Close()
			up, err := net.DialTimeout("tcp", to, 5*time.Second)
			if err != nil || !p.track(up) {
				return
			}
			defer up.Close()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, c)
				_ = up.Close()
				close(done)
			}()
			_, _ = io.Copy(c, up)
			_ = c.Close()
			<-done
		}()
	}
}

// classicalForwardProxy is an https:// forward proxy that speaks only
// X25519 to its clients and presents a dev CA certificate for
// "localhost"; it pipes every CONNECT to the host asked and counts them.
func classicalForwardProxy(t *testing.T, env *testenv.Env) (*url.URL, *atomic.Int32) {
	t.Helper()
	conf, err := assemble.DevTLSConfig(context.Background(), env.Control.DevCA, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	conf.CurvePreferences = []tls.CurveID{tls.X25519}
	var connects atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		connects.Add(1)
		up, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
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
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(func() {
		srv.CloseClientConnections()
		srv.Close()
	})
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u, &connects
}

// hostPort returns the host:port of URL s.
func hostPort(t *testing.T, s string) string {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

const enrollAdminToken = "enroll-kex-admin-token"

// newEdgeRun is a new edge (join token, no identity) with -control-kex
// require: NewEdge (enrollment) in the background, then Run once it
// returned an edge.
type newEdgeRun struct {
	lns    edge.Listeners
	admin  string // http://host:port
	logs   *logLines
	cancel context.CancelFunc
	built  chan error
	done   chan error

	mu sync.Mutex
	ae *assemble.Edge
}

// startEnrollingEdge starts a new edge enrolling at controlURL with join
// token token through transport tr (its TLS config verifies the control
// plane); it is stopped at the end of the test.
func startEnrollingEdge(t *testing.T, name, controlURL, token string, tr *http.Transport) *newEdgeRun {
	t.Helper()
	lns, err := assemble.Listen(assemble.ListenAddrs{HTTP: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	r := &newEdgeRun{lns: lns, admin: "http://" + lns.Admin.Addr().String(), logs: &logLines{},
		built: make(chan error, 1), done: make(chan error, 1)}
	cfg := assemble.EdgeConfig{
		EdgeID: name, StateDir: t.TempDir(), ControlURL: controlURL, JoinToken: token, Version: "e2e",
		ControlKexRequire: true, HTTPClient: &http.Client{Transport: tr}, PollWait: time.Second,
		AdminToken: enrollAdminToken, Listeners: lns, Origins: egress.Policy{AllowLoopback: true, AllowPrivate: true},
		Logger: slog.New(slog.NewTextHandler(r.logs, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() {
		ae, err := assemble.NewEdge(ctx, cfg)
		if err != nil {
			r.built <- err
			r.done <- nil
			return
		}
		r.mu.Lock()
		r.ae = ae
		r.mu.Unlock()
		r.built <- nil
		r.done <- ae.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-r.done:
			if err != nil {
				t.Errorf("edge %s: %v", name, err)
			}
		case <-time.After(testenv.WaitTimeout):
			t.Errorf("edge %s did not stop", name)
		}
		tr.CloseIdleConnections()
	})
	return r
}

// edge returns the assembled edge, nil while it enrolls.
func (r *newEdgeRun) edge() *assemble.Edge {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ae
}

// waitBuilt waits for NewEdge and returns its error.
func (r *newEdgeRun) waitBuilt(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.built:
		return err
	case <-time.After(testenv.WaitTimeout):
		t.Fatalf("NewEdge did not return within %v; logs:\n%s", testenv.WaitTimeout, logText(r.logs))
		return nil
	}
}

// get sends GET path to the admin address (with the admin token when
// auth); status 0 when nothing answered.
func (r *newEdgeRun) get(path string, auth bool) (int, string) {
	req, err := http.NewRequest(http.MethodGet, r.admin+path, nil)
	if err != nil {
		return 0, err.Error()
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+enrollAdminToken)
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// visitor returns a client whose requests go to the edge's HTTP listener,
// with timeout d.
func (r *newEdgeRun) visitor(d time.Duration) *http.Client {
	addr := r.lns.HTTP.Addr().String()
	return &http.Client{Timeout: d, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
	}}
}

// enrollStatus is the admin /status document while an edge enrolls.
type enrollStatus struct {
	Phase      string   `json:"phase"`
	Ready      bool     `json:"ready"`
	Alarms     []string `json:"alarms"`
	Enrollment struct {
		Attempts   uint64            `json:"attempts"`
		Failures   map[string]uint64 `json:"failures"`
		LastClass  string            `json:"last_class"`
		LastError  string            `json:"last_error"`
		ControlKex string            `json:"control_kex"`
	} `json:"enrollment"`
}

// joinTokenUses returns the uses of join token id.
func joinTokenUses(t *testing.T, env *testenv.Env, id string) int {
	t.Helper()
	var tokens struct {
		Items []model.JoinToken `json:"items"`
	}
	env.Call("GET", "/api/v1/join_tokens", nil, &tokens)
	for _, jt := range tokens.Items {
		if jt.ID == id {
			return jt.Uses
		}
	}
	t.Fatalf("join token %s not listed", id)
	return 0
}

// TestEnrollKexRequire covers new edges (join token, no identity) with
// -control-kex require against the real control plane over TLS.
//
// Behind a classical TLS middlebox the edge cannot enroll; meanwhile its
// admin address answers /livez 200, /readyz 503 with the class of the
// failure, /metrics (edge_enrolling, failures by class) and /status
// (admin token) with control_kex_refused and enrollment_failed:kex_refused;
// its data-plane listener is not served, the join token is not used and
// each failure is logged with its class. Once the middlebox is removed the
// edge enrolls, the same admin address is served by the edge's admin
// server, and the edge applies the current revision and serves its data
// plane, its control link hybrid and without key-exchange alarms.
//
// Through a classical https:// forward proxy (TP-4) a new edge enrolls
// and syncs: the requirement applies to the control plane's handshake
// inside CONNECT, never to the proxy's.
//
// Stopped (SIGTERM) while it cannot enroll, NewEdge returns at once and
// the admin address is closed.
func TestEnrollKexRequire(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Edges: 1, HTTPSync: true, ControlTLS: true})
	origin := env.Origin(text("served"))
	zone := webSite(t, env, "enroll.test", nil, origin)
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "v1", Type: "TXT", Content: "one"})
	env.WaitApplied(rev)

	var jt struct {
		Token     string          `json:"token"`
		JoinToken model.JoinToken `json:"join_token"`
	}
	env.Call("POST", "/api/v1/join_tokens", map[string]any{"description": "enroll-kex", "ttl": "10m", "max_uses": 3}, &jt)
	controlTLS := func() *http.Transport {
		return &http.Transport{TLSClientConfig: &tls.Config{RootCAs: env.Control.DevCA.Pool(), ServerName: "localhost"}}
	}
	middlebox := classicalProxy(t, env)

	t.Run("middlebox_then_direct", func(t *testing.T) {
		path := startPathSwitch(t, hostPort(t, middlebox))
		r := startEnrollingEdge(t, "enroll-kex-a", path.URL(), jt.Token, controlTLS())

		waitUntil(t, testenv.WaitTimeout, "/readyz to report the refused key exchange", func() bool {
			code, body := r.get("/readyz", false)
			return code == http.StatusServiceUnavailable && strings.Contains(body, "the last one: kex_refused")
		})
		if code, body := r.get("/livez", false); code != http.StatusOK {
			t.Errorf("/livez while enrolling: %d %s", code, body)
		}
		code, metrics := r.get("/metrics", false)
		for _, want := range []string{"\nedge_ready 0\n", "\nedge_enrolling 1\n", "\nedge_enrollment_failures_total{class=\"kex_refused\"} "} {
			if code != http.StatusOK || !strings.Contains(metrics, want) {
				t.Errorf("/metrics while enrolling: %d, no %q:\n%s", code, want, metrics)
			}
		}
		if code, _ := r.get("/status", false); code != http.StatusUnauthorized {
			t.Errorf("/status without the admin token: %d, want 401", code)
		}
		code, body := r.get("/status", true)
		var st enrollStatus
		if err := json.Unmarshal([]byte(body), &st); err != nil || code != http.StatusOK {
			t.Fatalf("/status: %d %s %v", code, body, err)
		}
		if want := []string{edge.AlarmControlKexRefused, edge.AlarmEnrollmentFailedPrefix + "kex_refused"}; !slices.Equal(st.Alarms, want) {
			t.Errorf("alarms while enrolling %v, want %v", st.Alarms, want)
		}
		if st.Phase != "enrolling" || st.Ready || st.Enrollment.ControlKex != "require" || st.Enrollment.LastClass != "kex_refused" ||
			st.Enrollment.Failures["kex_refused"] == 0 || st.Enrollment.LastError == "" {
			t.Errorf("/status while enrolling: %+v", st)
		}
		if code, body := send0(r.visitor(300*time.Millisecond), "http://www.enroll.test/"); code != 0 {
			t.Errorf("the data plane answered while enrolling: %d %s", code, body)
		}
		if n := joinTokenUses(t, env, jt.JoinToken.ID); n != 0 {
			t.Errorf("join token used %d times through the middlebox", n)
		}
		if r.logs.count("enrollment failed; retrying") == 0 || r.logs.count("class=kex_refused") == 0 {
			t.Errorf("logs:\n%s", logText(r.logs))
		}

		path.set(hostPort(t, env.URL)) // the middlebox is removed
		if err := r.waitBuilt(t); err != nil {
			t.Fatalf("NewEdge: %v", err)
		}
		ae := r.edge()
		waitUntil(t, testenv.WaitTimeout, "the enrolled edge to apply the current revision", func() bool {
			return ae.Edge.Status().Applied.Rev >= rev
		})
		waitUntil(t, testenv.WaitTimeout, "the edge's admin server on the same address to report ready", func() bool {
			code, _ := r.get("/readyz", false)
			return code == http.StatusOK
		})
		if _, metrics := r.get("/metrics", false); strings.Contains(metrics, "edge_enrolling") {
			t.Errorf("the enrollment status still answers after the handover:\n%s", metrics)
		}
		expectOrigin(t, "the enrolled edge", send(t, r.visitor(5*time.Second), visit{url: "http://www.enroll.test/"}), "served")
		if got := kexAlarms(ae.Edge.Status().Alarms); len(got) != 0 {
			t.Errorf("key-exchange alarms after enrollment: %v", got)
		}
		mon := ae.Edge.TLSKex()
		if mon.Count(tlskex.PathControlClient, tlskex.LabelX25519) != 0 || mon.Count(tlskex.PathControlClient, tlskex.LabelX25519MLKEM768) == 0 {
			t.Errorf("control_client handshakes: %+v", mon.Snapshot())
		}
		if n := joinTokenUses(t, env, jt.JoinToken.ID); n != 1 {
			t.Errorf("join token used %d times, want 1", n)
		}
	})

	t.Run("https_forward_proxy", func(t *testing.T) {
		proxy, connects := classicalForwardProxy(t, env)
		tr := controlTLS()
		tr.Proxy = http.ProxyURL(proxy)
		r := startEnrollingEdge(t, "enroll-kex-b", env.URL, jt.Token, tr)
		if err := r.waitBuilt(t); err != nil {
			t.Fatalf("NewEdge through a classical https:// proxy: %v; logs:\n%s", err, logText(r.logs))
		}
		ae := r.edge()
		waitUntil(t, testenv.WaitTimeout, "the edge to sync through the proxy", func() bool {
			return ae.Edge.Status().Applied.Rev >= rev
		})
		expectOrigin(t, "the edge enrolled through the proxy", send(t, r.visitor(5*time.Second), visit{url: "http://www.enroll.test/"}), "served")
		if connects.Load() == 0 {
			t.Errorf("no CONNECT reached the proxy")
		}
		if got := kexAlarms(ae.Edge.Status().Alarms); len(got) != 0 {
			t.Errorf("key-exchange alarms through a classical https:// proxy: %v", got)
		}
		mon := ae.Edge.TLSKex()
		if mon.Count(tlskex.PathControlClient, tlskex.LabelX25519) != 0 || mon.Count(tlskex.PathControlClient, tlskex.LabelX25519MLKEM768) == 0 {
			t.Errorf("control_client handshakes (the proxy's must not be recorded): %+v", mon.Snapshot())
		}
	})

	t.Run("stopped_while_enrolling", func(t *testing.T) {
		r := startEnrollingEdge(t, "enroll-kex-c", middlebox, jt.Token, controlTLS())
		waitUntil(t, testenv.WaitTimeout, "/readyz to report the refused key exchange", func() bool {
			code, body := r.get("/readyz", false)
			return code == http.StatusServiceUnavailable && strings.Contains(body, "kex_refused")
		})
		stopped := time.Now()
		r.cancel()
		err := r.waitBuilt(t)
		if took := time.Since(stopped); took > 3*time.Second {
			t.Errorf("NewEdge returned %v after the stop", took)
		}
		if !errors.Is(err, context.Canceled) {
			t.Errorf("NewEdge after the stop: %v, want context.Canceled", err)
		}
		if code, _ := r.get("/livez", false); code != 0 {
			t.Errorf("the admin address still answers after the stop: %d", code)
		}
	})
}

// send0 sends GET url through c; status 0 (and the error) when nothing
// answered.
func send0(c *http.Client, u string) (int, string) {
	resp, err := c.Get(u)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// logText returns what l collected.
func logText(l *logLines) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
