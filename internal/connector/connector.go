// Package connector is the tunnel connector (contract C10): a small agent
// that runs next to a customer service, dials OUT to edges and serves the
// requests they forward, so the service needs no inbound reachability.
//
// Run keeps one connection to every configured edge (attach to at least two
// edges in different cells, so losing one edge loses no traffic). Each
// connection is TLS with ALPN "platform-tunnel/2" when the connector has a
// key and the edge supports it, else "platform-tunnel/1"; after the hello
// exchange the connector is the HTTP/2 SERVER (prior knowledge, net/http)
// and the edge the client, and every request is reverse-proxied to Service with
// Host and X-Forwarded-* kept as the edge sent them. The hello is sent only
// on TLS that HTTP/2 permits (TLS 1.2 or later; on TLS 1.2 an ECDHE suite
// with AES-GCM or ChaCha20-Poly1305, RFC 9113 §9.2). Lost connections are
// re-established with jittered exponential backoff, forever: a rejected
// hello (for example a tunnel not yet in the edge's config) is retried too.
//
// # Authentication
//
// With Options.Key the connector proves it holds a private key by signing a
// value bound to the TLS connection; nothing it sends can be used again by
// whoever sees it. With Options.Secret it sends the tunnel's secret.
//
// With both, the key is used with every edge that supports it, and the
// secret is sent only to an edge that does not (an older one, which
// negotiates "platform-tunnel/1"). An edge that supports keys and refuses
// this one never gets the secret: the refusal is logged as an error and
// retried. Configure both only while edges are being upgraded: until the
// secret is taken away, any holder of an edge certificate can ask for it by
// posing as an older edge.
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
	"log"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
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

	TunnelID string
	// Secret is the tunnel's secret. Optional with Key (package doc).
	Secret string
	// Key authenticates the connector with a private key registered on the
	// tunnel (edgeconfig.NewTunnelAuthSigner makes one).
	Key         KeySigner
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

// KeySigner signs with a connector's private key.
type KeySigner interface {
	// Alg is the signature algorithm: "ed25519" or "mldsa65".
	Alg() string
	// KeyID is the ID the control plane registers the public key under.
	KeyID() string
	// SignTunnelAuth signs a tunnel authentication message.
	SignTunnelAuth(msg []byte) ([]byte, error)
}

const (
	defaultMinBackoff = time.Second
	defaultMaxBackoff = 30 * time.Second
	maxEdges          = 64

	handshakeTimeout = 10 * time.Second // TCP + TLS + hello
	shutdownGrace    = 5 * time.Second  // in-flight requests at shutdown

	// HTTP/2 server side of the tunnel.
	maxConcurrentStreams = 250
	readIdleTimeout      = 45 * time.Second // edges ping a connection silent for 15s; 45s of silence means a dead edge
	pingTimeout          = 15 * time.Second
	writeByteTimeout     = 30 * time.Second
	prefaceTimeout       = 10 * time.Second // the edge's client preface, after the hello reply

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
	hello   []byte     // the v1 hello line; nil without a secret
	h2      h2Settings // HTTP/2 server settings of every tunnel connection
	errLog  *log.Logger
	handler http.Handler
	origin  *http.Transport

	mu      sync.Mutex
	servers map[*http.Server]*connListener // one per connection being served
	keyed   map[string]bool                // edges that negotiated ALPN2 before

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
	var line []byte
	if o.Secret != "" {
		line, err = encodeHello(hello{
			V: protocolVersion, TunnelID: o.TunnelID, Secret: o.Secret,
			ConnectorID: o.ConnectorID, Version: helloVersion(Version),
		})
		if err != nil {
			return nil, err
		}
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
	baseCtx, kill := context.WithCancel(context.Background())
	r := &runner{
		o:     o,
		log:   log,
		edges: edges,
		hello: line,
		h2: h2Settings{
			MaxConcurrentStreams: maxConcurrentStreams,
			ReadIdleTimeout:      readIdleTimeout,
			PingTimeout:          pingTimeout,
			WriteByteTimeout:     writeByteTimeout,
			PrefaceTimeout:       prefaceTimeout,
		},
		errLog:  slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		servers: map[*http.Server]*connListener{},
		keyed:   map[string]bool{},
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
	if (o.Secret == "" && o.Key == nil) || len(o.Secret) > maxSecretLen {
		return nil, errors.New("connector: secret must be 1-1024 bytes")
	}
	if k := o.Key; k != nil {
		if k.Alg() == "" || !printable(k.Alg(), maxAlgLen) || k.KeyID() == "" || !printable(k.KeyID(), maxKeyIDLen) {
			return nil, errors.New("connector: invalid key: it has no algorithm or key ID")
		}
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
		r.goAway()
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
	cs := tc.ConnectionState()
	if p := cs.NegotiatedProtocol; p != ALPN && (p != ALPN2 || r.o.Key == nil) {
		return fail(fmt.Errorf("edge did not negotiate %s", ALPN))
	}
	if err := h2TLSError(cs); err != nil {
		return fail(err) // before the hello: the secret is not sent either
	}
	hello, auth, err := r.helloFor(edge, &cs, log)
	if err != nil {
		return fail(err)
	}
	if _, err := tc.Write(hello); err != nil {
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
		if auth == authKey && rep.Error == rejAuth {
			msg := keyRefused
			if r.hello != nil {
				msg += keyRefusedNoFallback
			}
			log.Error(msg, "key_id", r.o.Key.KeyID(), "alg", r.o.Key.Alg(), "reason", rep.Error)
		}
		return fail(&rejectedError{reason: rep.Error})
	}
	if !stop() {
		return fail(errors.New("handshake interrupted"))
	}
	_ = raw.SetDeadline(time.Time{})

	// Force-close at the end of the shutdown grace period.
	stopKill := context.AfterFunc(r.baseCtx, func() { _ = raw.Close() })
	defer stopKill()
	log.Info("tunnel connected", "auth", auth)
	r.serveHTTP2(tc)
	_ = raw.Close()
	return true, nil
}

// What a connection authenticated with, in logs.
const (
	authSecret = "secret"
	authKey    = "key"
)

// What a refused key can mean, and what the operator of a connector that
// also holds the tunnel's secret must know: it is not sent instead, not even
// when the control plane was rolled back to a release that publishes no
// keys, after which the secret alone would work.
const (
	keyRefused = "edge refused the connector's key: register it on the tunnel, and check that the tunnel's auth is secret_or_key or key; " +
		"after a change of either, the edge may not have received it yet (GET /api/v1/tunnels/{id}: pending_edges)"
	keyRefusedNoFallback = ". The tunnel secret is not sent instead: to use it, restart the connector without its key (-key-file)"
)

// errKeyUnsupported is a key-only connector's answer to an older edge. It
// has sent nothing by then.
var errKeyUnsupported = errors.New("edge does not support key authentication (it is older than this connector): upgrade the edge, " +
	"or give the connector the tunnel secret too while the tunnel's auth is secret_or_key")

// helloFor returns the hello for the connection to edge with TLS state cs,
// and what it authenticates with. The negotiated protocol decides: the
// secret never goes to an edge that supports keys if the connector has one.
func (r *runner) helloFor(edge string, cs *tls.ConnectionState, log *slog.Logger) (line []byte, auth string, err error) {
	if cs.NegotiatedProtocol == ALPN2 {
		r.mu.Lock()
		r.keyed[edge] = true
		r.mu.Unlock()
		k := r.o.Key
		line, err = encodeKeyHello(cs, keyHello{
			V: keyProtocolVersion, TunnelID: r.o.TunnelID, ConnectorID: r.o.ConnectorID,
			Version: helloVersion(Version), Alg: k.Alg(), KeyID: k.KeyID(),
		}, k)
		return line, authKey, err
	}
	if r.o.Key == nil {
		return r.hello, authSecret, nil
	}
	if r.hello == nil {
		return nil, "", errKeyUnsupported
	}
	r.mu.Lock()
	before := r.keyed[edge]
	r.mu.Unlock()
	if before {
		log.Error("edge supported key authentication before and does not now: was it downgraded? If not, somebody else answers at its address. Sending the tunnel secret")
	} else {
		log.Warn("edge does not support key authentication: sending the tunnel secret")
	}
	return r.hello, authSecret, nil
}

// h2Settings are the HTTP/2 server settings of tunnel connections, read
// when a connection starts (tests adjust them before Run). Each maps to an
// http.HTTP2Config field.
type h2Settings struct {
	MaxConcurrentStreams int
	ReadIdleTimeout      time.Duration // SendPingTimeout: ping an edge silent this long
	PingTimeout          time.Duration // close the connection if the ping is not answered by then
	WriteByteTimeout     time.Duration
	PrefaceTimeout       time.Duration // Server.ReadHeaderTimeout: close if the client preface is not in by then
}

// serveHTTP2 serves tunnel requests on the authenticated connection tc
// until it ends: HTTP/2 with prior knowledge (the edge sends the client
// preface right after the hello reply), on an http.Server of its own so
// goAway can reach exactly the connections being served. Request contexts
// derive from baseCtx.
func (r *runner) serveHTTP2(tc *tls.Conn) {
	protos := new(http.Protocols)
	protos.SetUnencryptedHTTP2(true) // the connection is TLS, but its ALPN is ours, not "h2"
	srv := &http.Server{
		Handler:     r.handler,
		ErrorLog:    r.errLog,
		BaseContext: func(net.Listener) context.Context { return r.baseCtx },
		Protocols:   protos,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: r.h2.MaxConcurrentStreams,
			SendPingTimeout:      r.h2.ReadIdleTimeout,
			PingTimeout:          r.h2.PingTimeout,
			WriteByteTimeout:     r.h2.WriteByteTimeout,
		},
		// Bounds the wait for the client preface (the read deadline is
		// cleared once HTTP/2 starts), as x/net/http2's ServeConn did.
		ReadHeaderTimeout: r.h2.PrefaceTimeout,
		// No IdleTimeout, ReadTimeout or WriteTimeout: the connection
		// lives as long as the edge keeps it, and requests stream.
	}
	l := newConnListener(tc)
	r.mu.Lock()
	r.servers[srv] = l
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.servers, srv)
		r.mu.Unlock()
	}()
	_ = srv.Serve(l) // returns once the connection ends or goAway closed l
	if l.taken.Load() {
		<-l.done // the server closes the connection when it is done with it
	}
}

// goAway starts a graceful shutdown (GOAWAY, then close once the streams
// finish) of every connection being served. It does not wait; repeating it
// is harmless and reaches connections that started serving since.
func (r *runner) goAway() {
	r.mu.Lock()
	var srvs []*http.Server
	for srv, l := range r.servers {
		if l.taken.Load() { // a server shut down before it took its connection would never serve it
			srvs = append(srvs, srv)
		}
	}
	r.mu.Unlock()
	now, cancel := context.WithCancel(context.Background())
	cancel()
	for _, srv := range srvs {
		// Shutdown runs the HTTP/2 server's GracefulShutdown (GOAWAY on
		// its connections) and, with a done context, returns at once
		// instead of waiting for them to close.
		_ = srv.Shutdown(now)
	}
}

// connListener hands one connection to an http.Server: the first Accept
// returns it, later ones block until the connection or the listener is
// closed. So Serve keeps running while the connection is served.
type connListener struct {
	conn   *listenedConn
	taken  atomic.Bool   // the first Accept returned conn
	done   chan struct{} // conn was closed
	closed chan struct{} // the listener was closed
	once   sync.Once
}

func newConnListener(tc *tls.Conn) *connListener {
	l := &connListener{done: make(chan struct{}), closed: make(chan struct{})}
	l.conn = &listenedConn{Conn: tc, done: l.done}
	return l
}

func (l *connListener) Accept() (net.Conn, error) {
	if l.taken.CompareAndSwap(false, true) {
		return l.conn, nil
	}
	select {
	case <-l.done:
	case <-l.closed:
	}
	return nil, net.ErrClosed
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connListener) Addr() net.Addr { return l.conn.LocalAddr() }

// listenedConn is the tunnel connection as the http.Server sees it. It is
// not a *tls.Conn and has no ConnectionState, which is what makes the
// server speak HTTP/2 with prior knowledge on it (Protocols
// UnencryptedHTTP2). Close reports the end of the connection to its
// listener.
type listenedConn struct {
	net.Conn // the TLS connection
	once     sync.Once
	done     chan struct{}
}

func (c *listenedConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

// h2TLSError reports why TLS state cs cannot carry HTTP/2 (RFC 9113 §9.2,
// the checks net/http's HTTP/2 server makes on a connection it negotiated
// "h2" on): TLS older than 1.2, or a TLS 1.2 cipher suite without both
// an ephemeral key exchange and an AEAD cipher.
func h2TLSError(cs tls.ConnectionState) error {
	switch {
	case cs.Version < tls.VersionTLS12:
		return fmt.Errorf("edge negotiated %s; HTTP/2 requires TLS 1.2 or later", tls.VersionName(cs.Version))
	case cs.Version == tls.VersionTLS12 && !h2CipherSuites[cs.CipherSuite]:
		return fmt.Errorf("edge negotiated cipher suite %s, which HTTP/2 prohibits", tls.CipherSuiteName(cs.CipherSuite))
	}
	return nil
}

// h2CipherSuites are the TLS 1.2 cipher suites crypto/tls implements that
// HTTP/2 allows (RFC 9113 Appendix A prohibits every other one it has).
// TLS 1.3 suites are all allowed.
var h2CipherSuites = map[uint16]bool{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:       true,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:       true,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:         true,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:         true,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256: true,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:   true,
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
	if r.o.Key != nil {
		// ALPN is offered even without a secret: an older edge then says
		// what it is (errKeyUnsupported) instead of failing the handshake.
		c.NextProtos = []string{ALPN2, ALPN}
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
