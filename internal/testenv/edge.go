package testenv

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/egress"
)

// anyPort asks for every listener of an edge on 127.0.0.1:0.
var anyPort = assemble.ListenAddrs{HTTP: "127.0.0.1:0", HTTPS: "127.0.0.1:0", DNS: "127.0.0.1:0", Tunnel: "127.0.0.1:0", Admin: "127.0.0.1:0"}

// originPolicy lets edges reach origins on loopback (Origin's servers)
// and private addresses; production edges refuse both.
var originPolicy = egress.Policy{AllowLoopback: true, AllowPrivate: true}

// lkgFile is the edge's last-known-good file in its state directory (see
// edge.Options.StateDir).
const lkgFile = "lkg.json"

// rebindFor is how long RestartEdge tries to bind an edge's previous
// addresses again before it takes new ones.
const rebindFor = time.Second

// Edge is one edge of an Env. It stays the same across RestartEdge, which
// replaces the running edge behind it.
type Edge struct {
	env      *Env
	index    int
	stateDir string

	mu     sync.Mutex
	cur    *assemble.Edge
	addrs  assemble.ListenAddrs
	cancel context.CancelFunc
	done   chan error
	client *http.Client
	// syncTr is the HTTP transport of the running edge's control-plane
	// client (HTTPSync); nil otherwise.
	syncTr *http.Transport
}

// start opens the listeners at addrs (new ports if addrs cannot be bound
// again), builds the edge and runs it.
func (e *Edge) start(addrs assemble.ListenAddrs) {
	t := e.env.t
	t.Helper()
	lns, err := assemble.Listen(addrs)
	for deadline := time.Now().Add(rebindFor); err != nil && addrs != anyPort && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
		lns, err = assemble.Listen(addrs)
	}
	if err != nil && addrs != anyPort {
		e.env.log.Warn("testenv: cannot bind the edge's previous addresses; it gets new ones", "edge", e.index, "err", err)
		lns, err = assemble.Listen(anyPort)
	}
	if err != nil {
		t.Fatalf("testenv: edge %d listeners: %v", e.index, err)
	}
	cfg := e.env.edgeConfig(e, lns)
	if e.env.o.Edge != nil {
		e.env.o.Edge(e.index, &cfg)
		cfg.Listeners = lns
	}
	// Its own transport, so that stopping the edge can close its idle
	// connections to the control plane: the API server's graceful
	// shutdown waits for a connection that never carried a request.
	var tr *http.Transport
	if cfg.ControlURL != "" && cfg.HTTPClient == nil {
		tr = &http.Transport{MaxIdleConnsPerHost: 4, TLSClientConfig: e.env.controlClientTLS()} // kex.go
		cfg.HTTPClient = &http.Client{Transport: tr}
	}
	// Enrollment (HTTPSync) is retried until this context ends.
	bctx, bcancel := context.WithTimeout(context.Background(), WaitTimeout)
	ae, err := assemble.NewEdge(bctx, cfg) // owns lns from here on
	bcancel()
	if err != nil {
		if tr != nil {
			tr.CloseIdleConnections()
		}
		t.Fatalf("testenv: edge %d: %v", e.index, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	e.mu.Lock()
	e.cur, e.addrs, e.cancel, e.done, e.syncTr = ae, assemble.Addrs(lns), cancel, done, tr
	e.mu.Unlock()
	go func() { done <- ae.Run(ctx) }()
}

// stop stops the running edge and waits for its shutdown. It is a no-op
// if the edge is not running.
func (e *Edge) stop() error {
	e.mu.Lock()
	cancel, done, tr := e.cancel, e.done, e.syncTr
	e.cancel, e.done, e.syncTr = nil, nil, nil
	e.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case err := <-done:
		if tr != nil {
			tr.CloseIdleConnections()
		}
		if err != nil {
			return fmt.Errorf("edge %d: %w", e.index, err)
		}
		return nil
	case <-time.After(stopTimeout):
		return fmt.Errorf("edge %d did not stop in time", e.index)
	}
}

// closeIdle closes the idle connections of the running edge's
// control-plane client, if any.
func (e *Edge) closeIdle() {
	e.mu.Lock()
	tr := e.syncTr
	e.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// running reports whether the edge runs.
func (e *Edge) running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cancel != nil
}

// Assembled returns the edge (the last one started): its data plane
// (Edge), source and node identity.
func (e *Edge) Assembled() *assemble.Edge {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cur
}

// ID returns the edge ID: "edge-<i>", or with HTTPSync the node ID the
// control plane assigned at enrollment.
func (e *Edge) ID() string { return e.Assembled().ID }

// Addrs returns the bound addresses of the edge's listeners.
func (e *Edge) Addrs() assemble.ListenAddrs {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.addrs
}

// StateDir returns the edge's state directory (last-known-good config,
// node identity).
func (e *Edge) StateDir() string { return e.stateDir }

// Status returns what the edge would report now (applied and rejected
// revisions, unhealthy origins, alarms, ...).
func (e *Edge) Status() configsync.Status { return e.Assembled().Edge.Status() }

// WaitApplied waits until the edge itself runs revision rev or a later
// one. Unlike Env.WaitApplied it asks the edge, so it works with the
// control plane stopped.
func (e *Edge) WaitApplied(rev uint64) {
	e.env.t.Helper()
	e.env.Eventually(fmt.Sprintf("edge %d runs revision %d", e.index, rev), func() error {
		if got := e.Status().Applied.Rev; got < rev {
			return fmt.Errorf("it runs revision %d", got)
		}
		return nil
	})
}

// LKGRev returns the revision of the edge's last-known-good file, or 0
// if there is none.
func (e *Edge) LKGRev() uint64 {
	cfg, err := configsync.ReadFile(filepath.Join(e.stateDir, lkgFile))
	if err != nil {
		return 0
	}
	return cfg.Rev
}

// WaitLKG waits until the edge has written revision rev or a later one as
// its last-known-good config (after a clean watchdog window).
func (e *Edge) WaitLKG(rev uint64) {
	e.env.t.Helper()
	e.env.Eventually(fmt.Sprintf("edge %d writes revision %d as last-known-good", e.index, rev), func() error {
		if got := e.LKGRev(); got < rev {
			return fmt.Errorf("its last-known-good revision is %d", got)
		}
		return nil
	})
}

// HTTPClient returns a client that sends every request to this edge,
// whatever its host name: https:// URLs (port 443) to the HTTPS listener,
// verifying the certificate with the dev CA (SNI from the URL), any other
// to the HTTP listener. It follows the edge across RestartEdge. Redirects
// are not followed and connections are not reused.
func (e *Edge) HTTPClient() *http.Client {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != nil {
		return e.client
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	e.client = &http.Client{
		Timeout:       WaitTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// No Proxy: requests go to the edge, never to an environment proxy.
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				a := e.Addrs()
				target := a.HTTP
				if port == "443" {
					target = a.HTTPS
				}
				if target == "" {
					return nil, fmt.Errorf("testenv: edge %d has no listener for %s", e.index, addr)
				}
				return dialer.DialContext(ctx, "tcp", target)
			},
			TLSClientConfig:   &tls.Config{RootCAs: e.env.Control.DevCA.Pool(), MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
	e.env.mu.Lock()
	e.env.clients = append(e.env.clients, e.client)
	e.env.mu.Unlock()
	return e.client
}

// DNS returns a client of the edge's DNS listener.
func (e *Edge) DNS() *DNSClient { return &DNSClient{e: e} }

// DNSClient queries one edge's authoritative DNS server.
type DNSClient struct{ e *Edge }

// Query asks the edge for name (absolute or not) and type qtype over UDP
// and returns the answer; a transport failure fails the test.
func (c *DNSClient) Query(name string, qtype uint16) *dns.Msg {
	c.e.env.t.Helper()
	return c.query("udp", name, qtype)
}

// QueryTCP is Query over TCP.
func (c *DNSClient) QueryTCP(name string, qtype uint16) *dns.Msg {
	c.e.env.t.Helper()
	return c.query("tcp", name, qtype)
}

func (c *DNSClient) query(network, name string, qtype uint16) *dns.Msg {
	c.e.env.t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false
	in, err := c.Exchange(network, m)
	if err != nil {
		c.e.env.t.Fatalf("testenv: DNS %s %s over %s from edge %d: %v", name, dns.TypeToString[qtype], network, c.e.index, err)
	}
	return in
}

// Exchange sends m over network ("udp" or "tcp") and returns the answer.
func (c *DNSClient) Exchange(network string, m *dns.Msg) (*dns.Msg, error) {
	addr := c.e.Addrs().DNS
	if addr == "" {
		return nil, errors.New("testenv: the edge has no DNS listener")
	}
	cl := &dns.Client{Net: network, Timeout: 2 * time.Second}
	in, _, err := cl.Exchange(m, addr)
	return in, err
}
