// Package connector is the tunnel connector (contract C10): a small agent
// that runs next to a customer service, dials OUT to edges and serves the
// requests they forward, so the service needs no inbound reachability.
//
// Run keeps one connection to every configured edge (attach to at least two
// edges in different cells, so losing one edge loses no traffic). Each
// connection is TLS with ALPN "platform-tunnel/1"; after the hello exchange
// the connector is the HTTP/2 SERVER and the edge the client, and every
// request is reverse-proxied to Service with Host and X-Forwarded-* kept as
// the edge sent them. Lost connections are re-established with jittered
// exponential backoff, forever: a rejected hello (for example a tunnel not
// yet in the edge's config) is retried too.
//
// Shutdown is graceful: when ctx ends the connector sends GOAWAY on every
// connection, so edges stop sending new requests, lets in-flight requests
// finish for a bounded grace period, then closes.
//
// Not supported in v1: websocket and other HTTP upgrades (HTTP/2 between
// edge and connector cannot carry them; the edge answers them with 501).
//
// The package imports no platform internals: it ships to customer hosts.
package connector

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// Version is the connector software version reported to edges. Release
// builds set it with -ldflags "-X …/internal/connector.Version=…".
var Version = "dev"

// Options configures Run.
type Options struct {
	// Edges are the edge tunnel endpoints ("host:port"). The connector
	// attaches to ALL of them; use at least two.
	Edges []string
	// ServerName is the TLS server name to present and verify. Empty means
	// the host part of each edge address.
	ServerName string
	// RootCAs verifies edge certificates; nil means the system pool.
	RootCAs *x509.CertPool
	// InsecureSkipVerify disables edge certificate verification. Development
	// only: it lets anyone impersonate an edge.
	InsecureSkipVerify bool

	TunnelID    string
	Secret      string
	ConnectorID string // empty: a random ID per Run

	// Service is the local origin, e.g. "http://127.0.0.1:8080". A path is
	// used as a prefix.
	Service string

	Logger *slog.Logger
	// MinBackoff and MaxBackoff bound the reconnect delay (defaults 1s and
	// 30s). Each delay is jittered within [d/2, d).
	MinBackoff, MaxBackoff time.Duration

	// ConfigureTLS, if set, adjusts the TLS client config of each edge
	// connection after the connector's defaults are set (the command
	// restricts the key exchange with it: platform connector -kex
	// require). It runs once per connection attempt on a fresh config.
	ConfigureTLS func(*tls.Config)
	// OnHandshake, if set, is called after each successful TLS handshake
	// with an edge, before the hello (the command logs the negotiated key
	// exchange). It must not block or use the connection; a panic in it
	// is recovered.
	OnHandshake func(*tls.Conn)
}

const (
	defaultMinBackoff = time.Second
	defaultMaxBackoff = 30 * time.Second
	maxEdges          = 64

	handshakeTimeout = 10 * time.Second // TCP + TLS + hello
	shutdownGrace    = 5 * time.Second  // in-flight requests at shutdown

	// HTTP/2 server side of the tunnel.
	maxConcurrentStreams = 250
	readIdleTimeout      = 45 * time.Second // edges ping every 15s; silence means a dead edge
	pingTimeout          = 15 * time.Second
	writeByteTimeout     = 30 * time.Second

	originDialTimeout = 5 * time.Second
)

// Run connects to every edge and serves tunnel requests until ctx ends. It
// returns an error only for invalid options; after ctx ends it drains and
// returns nil.
func Run(ctx context.Context, o Options) error {
	r, err := newRunner(o)
	if err != nil {
		return err
	}
	return r.run(ctx)
}

// runner is one Run invocation.
type runner struct {
	o       Options
	log     *slog.Logger
	edges   []string
	hello   []byte
	h1      *http.Server // carries graceful shutdown to the HTTP/2 server
	h2      *http2.Server
	handler http.Handler
	origin  *http.Transport

	// Test seams.
	randN func(int64) int64 // uniform in [0, n)
	dial  func(ctx context.Context, network, addr string) (net.Conn, error)
	grace time.Duration

	baseCtx context.Context // request contexts; cancelled after the drain
	kill    context.CancelFunc
}

func newRunner(o Options) (*runner, error) {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.MinBackoff <= 0 {
		o.MinBackoff = defaultMinBackoff
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = defaultMaxBackoff
	}
	if o.MaxBackoff < o.MinBackoff {
		o.MaxBackoff = o.MinBackoff
	}
	if o.ConnectorID == "" {
		var b [6]byte
		_, _ = rand.Read(b[:])
		o.ConnectorID = "c-" + hex.EncodeToString(b[:])
	}
	edges, err := validate(&o)
	if err != nil {
		return nil, err
	}
	target, _ := url.Parse(o.Service) // validated
	line, err := encodeHello(hello{
		V: protocolVersion, TunnelID: o.TunnelID, Secret: o.Secret,
		ConnectorID: o.ConnectorID, Version: helloVersion(Version),
	})
	if err != nil {
		return nil, err
	}

	log := o.Logger.With("component", "connector", "tunnel", o.TunnelID, "connector", o.ConnectorID)
	origin := &http.Transport{
		Proxy:                 nil, // never route the local service through an environment proxy
		DialContext:           (&net.Dialer{Timeout: originDialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass encodings through untouched
	}
	h1 := &http.Server{ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn)}
	h2 := &http2.Server{
		MaxConcurrentStreams: maxConcurrentStreams,
		ReadIdleTimeout:      readIdleTimeout,
		PingTimeout:          pingTimeout,
		WriteByteTimeout:     writeByteTimeout,
	}
	if err := http2.ConfigureServer(h1, h2); err != nil {
		return nil, fmt.Errorf("connector: %w", err)
	}
	baseCtx, kill := context.WithCancel(context.Background())
	r := &runner{
		o:       o,
		log:     log,
		edges:   edges,
		hello:   line,
		h1:      h1,
		h2:      h2,
		handler: newHandler(target, origin, log),
		origin:  origin,
		randN:   mathrand.Int64N,
		dial:    (&net.Dialer{KeepAlive: 15 * time.Second}).DialContext,
		grace:   shutdownGrace,
		baseCtx: baseCtx,
		kill:    kill,
	}
	if len(edges) < 2 {
		log.Warn("attached to a single edge; configure at least two for redundancy")
	}
	if o.InsecureSkipVerify {
		log.Warn("edge certificate verification is disabled (development only)")
	}
	return r, nil
}

// validate checks o and returns the deduplicated edge list.
func validate(o *Options) ([]string, error) {
	if len(o.Edges) == 0 {
		return nil, errors.New("connector: no edges configured")
	}
	var edges []string
	seen := map[string]bool{}
	for _, e := range o.Edges {
		host, port, err := net.SplitHostPort(e)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("connector: invalid edge address %q (want host:port)", e)
		}
		if !seen[e] {
			seen[e] = true
			edges = append(edges, e)
		}
	}
	if len(edges) > maxEdges {
		return nil, fmt.Errorf("connector: too many edges (%d > %d)", len(edges), maxEdges)
	}
	if o.TunnelID == "" || !printable(o.TunnelID, maxIDLen) {
		return nil, errors.New("connector: tunnel ID must be 1-128 printable ASCII characters")
	}
	if !printable(o.ConnectorID, maxIDLen) {
		return nil, errors.New("connector: connector ID must be at most 128 printable ASCII characters")
	}
	if o.Secret == "" || len(o.Secret) > maxSecretLen {
		return nil, errors.New("connector: secret must be 1-1024 bytes")
	}
	u, err := url.Parse(o.Service)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("connector: invalid service URL %q (want http(s)://host[:port][/path])", o.Service)
	}
	return edges, nil
}

func (r *runner) run(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, e := range r.edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.edgeLoop(ctx, e)
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	<-ctx.Done()
	// GOAWAY on every connection: edges stop sending new requests here, and
	// the HTTP/2 server closes each connection once its streams finish.
	// Repeated so a connection that finished its handshake just as ctx
	// ended is drained too (each connection sends GOAWAY once).
	deadline := time.NewTimer(r.grace)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for drained := false; !drained; {
		_ = r.h1.Shutdown(context.Background())
		select {
		case <-done:
			drained = true
		case <-tick.C:
		case <-deadline.C:
			r.log.Warn("shutdown grace period over; closing tunnel connections")
			drained = true
		}
	}
	r.kill()
	<-done
	r.origin.CloseIdleConnections()
	return nil
}

// edgeLoop keeps one connection to edge until ctx ends.
func (r *runner) edgeLoop(ctx context.Context, edge string) {
	log := r.log.With("edge", edge)
	attempt := 0
	for {
		established, err := r.session(ctx, edge, log)
		if ctx.Err() != nil {
			return
		}
		if established {
			attempt = 0
		}
		d := backoff(attempt, r.o.MinBackoff, r.o.MaxBackoff, r.randN)
		attempt = min(attempt+1, 62)
		if err != nil {
			log.Warn("tunnel connection failed", "error", err.Error(), "retry_in", d.String())
		} else {
			log.Info("tunnel connection closed; reconnecting", "retry_in", d.String())
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// backoff returns the delay before reconnect attempt n (0-based):
// exponential from lo to hi with "equal jitter", uniform in [d/2, d), so a
// fleet of connectors does not reconnect in lockstep after an edge restart.
func backoff(n int, lo, hi time.Duration, randN func(int64) int64) time.Duration {
	d := lo
	for i := 0; i < n && d < hi; i++ {
		d *= 2
	}
	d = min(d, hi)
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(randN(int64(half)))
}

// rejectedError is the edge's refusal of the hello.
type rejectedError struct{ reason string }

func (e *rejectedError) Error() string { return "edge rejected the connector: " + e.reason }

// session dials edge, authenticates and serves HTTP/2 until the connection
// ends. established reports whether the hello was accepted.
func (r *runner) session(ctx context.Context, edge string, log *slog.Logger) (established bool, err error) {
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	raw, err := r.dial(hctx, "tcp", edge)
	if err != nil {
		return false, err
	}
	stop := context.AfterFunc(hctx, func() { _ = raw.Close() }) // ctx end or timeout aborts the handshake
	fail := func(err error) (bool, error) {
		stop()
		_ = raw.Close()
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, err
	}
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))

	tc := tls.Client(raw, r.tlsConfig(edge))
	if err := tc.HandshakeContext(hctx); err != nil {
		return fail(fmt.Errorf("tls handshake: %w", err))
	}
	r.onHandshake(tc, log)
	if p := tc.ConnectionState().NegotiatedProtocol; p != ALPN {
		return fail(fmt.Errorf("edge did not negotiate %s", ALPN))
	}
	if _, err := tc.Write(r.hello); err != nil {
		return fail(fmt.Errorf("send hello: %w", err))
	}
	line, err := readLine(tc, maxLineSize)
	if err != nil {
		return fail(fmt.Errorf("read hello reply: %w", err))
	}
	rep, err := decodeReply(line)
	if err != nil {
		return fail(err)
	}
	if !rep.OK {
		return fail(&rejectedError{reason: rep.Error})
	}
	if !stop() {
		return fail(errors.New("handshake interrupted"))
	}
	_ = raw.SetDeadline(time.Time{})

	// Force-close at the end of the shutdown grace period.
	stopKill := context.AfterFunc(r.baseCtx, func() { _ = raw.Close() })
	defer stopKill()
	log.Info("tunnel connected")
	// No BaseConfig: ConfigureServer(h1, h2) already ties h2 to h1, and
	// that tie is what carries h1.Shutdown (GOAWAY, drain) to this
	// connection. With x/net v0.64.0 on Go 1.27, http2.Server wraps
	// net/http's HTTP/2 server, and a BaseConfig makes ServeConn serve
	// the connection under a one-off copy of h1 that h1.Shutdown never
	// reaches: in-flight requests were cut at the end of the grace period.
	r.h2.ServeConn(tc, &http2.ServeConnOpts{
		Context: r.baseCtx,
		Handler: r.handler,
	})
	_ = raw.Close()
	return true, nil
}

func (r *runner) tlsConfig(edge string) *tls.Config {
	name := r.o.ServerName
	if name == "" {
		name, _, _ = net.SplitHostPort(edge)
	}
	c := &tls.Config{
		ServerName:         name,
		RootCAs:            r.o.RootCAs,
		InsecureSkipVerify: r.o.InsecureSkipVerify, //nolint:gosec // explicit development option
		NextProtos:         []string{ALPN},
		MinVersion:         tls.VersionTLS12,
	}
	if f := r.o.ConfigureTLS; f != nil {
		f(c)
	}
	return c
}

// onHandshake calls Options.OnHandshake, recovering a panic.
func (r *runner) onHandshake(tc *tls.Conn, log *slog.Logger) {
	f := r.o.OnHandshake
	if f == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			log.Error("OnHandshake hook panicked", "panic", fmt.Sprint(p))
		}
	}()
	f(tc)
}
