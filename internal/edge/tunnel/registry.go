// Package tunnel terminates secure tunnels on the edge (contract C10).
//
// Connectors run next to customer services and dial OUT to edges, so a
// service needs no inbound reachability. Origins address a tunnel as
// "tunnel:<id>"; the proxy dispatches requests for them through
// Registry.RoundTripper, which multiplexes them as HTTP/2 streams over a
// connector's connection.
//
// # Protocol
//
//  1. The connector dials the edge tunnel listener over TLS and verifies the
//     edge certificate. ALPN selects how it authenticates:
//     "platform-tunnel/1" (v1) with the tunnel's secret,
//     "platform-tunnel/2" (v2) with a key registered on the tunnel. The
//     edge prefers v2 when both are offered.
//  2. It sends one JSON line, on v1 (at most 4 KiB)
//     {"v":1,"tunnel_id":…,"secret":…,"connector_id":…,"version":…}
//     and on v2 (at most 8 KiB)
//     {"v":2,"tunnel_id":…,"connector_id":…,"version":…,"alg":…,"key_id":…,"sig":…}
//  3. The edge authenticates it (below) and answers {"ok":true} or
//     {"ok":false,"error":…}, closing the connection on failure.
//  4. Roles then flip relative to the TCP direction: the EDGE is the HTTP/2
//     client and the CONNECTOR the HTTP/2 server, so the edge opens a stream
//     per proxied request.
//
// # Authentication
//
// The tunnel in the edge's current config says what it accepts
// (edgeconfig.Tunnel.Auth): its secret, a registered key, or either.
//
// A secret is compared, as SHA-256 and in constant time, with the tunnel's
// current secret and with the previous one, which a rotation keeps valid
// until an absolute time. An edge refuses the previous secret from one
// minute after that time by its own clock (graceSkew: so an edge whose
// clock is a little ahead does not cut connectors off early), and detaches
// the connections that use it at their next ping. A config without the
// previous secret (the grace was ended early, or the control plane
// published after its end) revokes it whatever the edge's clock says.
//
// A key never crosses the wire, nor does anything reusable: "sig" signs
// keying material exported from this TLS connection for this tunnel,
// connector ID, algorithm and key ID (authMessage). A hello captured or
// relayed by anyone, another edge included, opens no other connection.
//
// The edge pings every connection (HTTP/2 PING, default every 15s),
// whatever traffic it carries. A failed ping (no answer within
// min(max(PingInterval, 1s), 15s)) or a closed connection removes it at
// once; requests then use the tunnel's other connections. A connection
// that can no longer open streams goes, so its connector reconnects: after
// GOAWAY it closes once its last stream ends (at once if it has none), and
// one that exhausted its stream IDs (after ~1e9 requests) or refused a
// request is retired at the next ping tick. A connection at the
// connector's concurrency limit (250 streams) is not retired: further
// requests queue on it when the tunnel has no connection with a free
// stream.
//
// # Before authentication
//
// A connection is accepted at once; it then holds a pre-auth slot until
// its hello is authenticated: TLS handshake plus hello within
// PreAuthTimeout (default 5s), at most PreAuthMax such connections
// (default 1024), at most PreAuthPerIP from one client address (default
// 4; IPv4 /32, IPv6 /64) and at most 4 times that from one IPv6 /48 (16:
// so one IPv6 subscriber cannot take every slot with 64 of its /64s).
// Addresses in PreAuthExempt (connectors behind one NAT) skip the
// per-address and per-/48 bounds, never PreAuthMax nor fair eviction
// (below). A connection over the per-address or per-/48 bound is closed
// (reset) at once, so idle or slow connections from a few addresses
// cannot keep a connector from attaching; its connector retries.
//
// When all PreAuthMax slots are taken, a new connection whose client group
// (IPv4 address, IPv6 /48) holds n slots takes the oldest slot of the group
// holding the most, if that one holds at least n+2 (fair eviction; the
// evicted connection is reset), and is reset otherwise. So 64 IPv4
// addresses (or 16 IPv6 /48s) that keep every slot with idle connections
// redialled at once no longer keep a connector out: it takes one of their
// slots on arrival. Clients holding one slot each (a reconnect storm after
// an edge restart) are never evicted, so a storm still completes
// handshakes. Exempt addresses are grouped the same way (exemption skips
// only the per-address and per-/48 bounds), so one exempt address holding
// every slot cannot keep a connector out either: it loses its oldest slot
// to each newcomer. The bound left: PreAuthMax distinct groups (1024 IPv4
// addresses or IPv6 /48s by default) each holding one idle connection,
// redialled within PreAuthTimeout, keep new connectors out.
//
// Memory (Go heap and stack on the edge, go1.27.5 amd64): a pre-auth
// connection costs about 11 KiB idle and up to about 35 KiB in or after
// an ordinary TLS handshake. A client can make it cost about 570 KiB:
// once the version is negotiated, crypto/tls buffers a handshake message
// of type Certificate of up to 256 KiB before parsing it, even when no
// client certificate was requested, so a client that completes the
// ServerHello, sends all but the last byte of such a message and stalls
// until PreAuthTimeout holds that much (a 64 KiB ClientHello stalled one
// byte short costs about 175 KiB). So PreAuthMax slots take at most about
// 570 KiB each: about 570 MiB at the default 1024 (about 140 MiB at 256),
// plus kernel socket buffers.
//
// # Failure behaviour
//
// Authentication fails closed: before the first Update no tunnel exists and
// every connector is rejected, and a tunnel whose authentication this edge
// cannot read refuses every connector. Removing a tunnel, a key or a secret
// detaches the connections that used it (draining in-flight requests
// briefly). A tunnel
// with no usable connection is reported as not connected, so the proxy
// answers 502 (or tries another origin); the edge never waits for the
// control plane or for a connector to come back.
//
// Websocket and other HTTP upgrades are not supported over tunnels in v1
// (HTTP/2 cannot carry them without RFC 8441); such requests get 501.
package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/connguard"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Options configures a Registry.
type Options struct {
	Logger *slog.Logger
	// TLSConfig is the server config of the tunnel listener (certificates).
	// Serve requires it. NextProtos is replaced by ALPN2 and ALPN, also in
	// configs returned by GetConfigForClient, so the proxy's SNI-based config can be
	// shared.
	TLSConfig *tls.Config
	// PreAuthTimeout bounds the TLS handshake plus the hello exchange.
	// Default 5s.
	PreAuthTimeout time.Duration
	// HandshakeTimeout is the former name of PreAuthTimeout.
	//
	// Deprecated: use PreAuthTimeout. When both are set the larger wins.
	HandshakeTimeout time.Duration
	// PreAuthMax bounds the connections not yet authenticated (in their
	// TLS handshake or hello). One more takes the oldest slot of the
	// client group (IPv4 address, IPv6 /48) holding the most, if that
	// holds at least two more than its own group; else it is closed at
	// once (see the package doc). Default 1024.
	PreAuthMax int
	// PreAuthPerIP bounds them per client address (IPv4 /32, IPv6 /64).
	// Default 4. The addresses of one IPv6 /48 share PreAuthPerIP times
	// connguard.PrefixFactor (16).
	PreAuthPerIP int
	// PreAuthExempt lists client prefixes (connectors behind a shared
	// NAT) that skip the per-address and per-/48 bounds, not PreAuthMax:
	// with every slot taken, an exempt IPv4 address or IPv6 /48 holding
	// the most loses its oldest slot like any other (fair eviction). At
	// most connguard.MaxExempt entries are used.
	PreAuthExempt []netip.Prefix
	// OnRefuse, if set, is called with RefusedPreAuthGlobal,
	// RefusedPreAuthPerIP or RefusedPreAuthPerPrefix for each connection
	// closed by those bounds, and the client key that was over (the
	// address's connguard.Key, its /48 for RefusedPreAuthPerPrefix; the
	// client's key for RefusedPreAuthGlobal); and with
	// RefusedPreAuthEvicted for each connection closed by fair eviction,
	// with the group it belonged to (its IPv4 /32 or IPv6 /48). It is
	// called before the connection is reset. It must not block.
	OnRefuse func(reason string, key netip.Prefix)
	// PingInterval is how often each connection is pinged (and checked for
	// being retired). Default 15s. A ping that is not answered within
	// min(max(PingInterval, 1s), 15s) removes the connection.
	PingInterval time.Duration
	// MaxConnsPerTunnel bounds the connections of one tunnel. Default 16.
	MaxConnsPerTunnel int
	// ConfigKeys are the keys this edge trusts to sign its configs. One of
	// them registered on a tunnel is ignored there (and logged), and its
	// connector refused: the holder of a connector's key file must not be
	// able to sign configs.
	ConfigKeys edgeconfig.Keys
	// Now is the clock the end of a secret rotation's grace is compared
	// with, and of informational timestamps; network deadlines use the real
	// clock. Default time.Now.
	Now func() time.Time

	// OnAuth, if set, is called with the method (AuthMethods) of every
	// authenticated hello, and OnAuthFailure with the reason
	// (AuthFailureReasons) of every hello refused once TLS is up. A client
	// that sends no complete hello is neither. They must not block; a panic
	// in them is recovered.
	OnAuth        func(method string)
	OnAuthFailure func(reason string)
	// OnConnections, if set, is called with the live connections by what
	// they authenticated with whenever that may have changed: a connection
	// came or went, or a new config sees its credential differently. It
	// must not block nor call the registry; a panic in it is recovered.
	OnConnections func(AuthCounts)

	// TLSKex, if set, records the key exchange of every completed TLS
	// handshake of the listener (path tunnel; kex.go), once the client's
	// Finished was verified and before its hello is read: connectors that
	// then fail authentication are counted too.
	TLSKex *tlskex.Monitor
	// OnHandshake, if set, is called with the tunnel ID and the key
	// exchange of every connection once it is authenticated and
	// registered. It must not block; a panic in it is recovered.
	OnHandshake func(tunnelID string, r tlskex.Result)
	// KexRequire restricts the listener (also the configs TLSConfig's
	// GetConfigForClient returns) to TLS 1.3 and the hybrid post-quantum
	// groups (tlskex.Require): a connector without them fails the TLS
	// handshake, before its hello (and secret) is sent. Such failures are
	// logged at info.
	KexRequire bool
}

// Pre-auth bounds (Options).
const (
	DefaultPreAuthTimeout = 5 * time.Second
	DefaultPreAuthMax     = 1024
	DefaultPreAuthPerIP   = 4

	// Reasons given to Options.OnRefuse (RefusalReasons lists them).
	RefusedPreAuthGlobal    = "preauth_global"
	RefusedPreAuthPerIP     = "preauth_per_ip"
	RefusedPreAuthPerPrefix = "preauth_per_prefix"
	// RefusedPreAuthEvicted: a pre-auth connection was closed to give its
	// slot to a new one (fair eviction).
	RefusedPreAuthEvicted = "preauth_evicted"
)

// RefusalReasons returns every reason Options.OnRefuse is given, in a
// fixed order: a metric label built from them stays within this set.
func RefusalReasons() []string {
	return []string{RefusedPreAuthGlobal, RefusedPreAuthPerIP, RefusedPreAuthPerPrefix, RefusedPreAuthEvicted}
}

const (
	defaultPingInterval      = 15 * time.Second
	defaultMaxConnsPerTunnel = 16

	defaultResponseHeaderTimeout = 100 * time.Second // matches the proxy's origin default
	defaultDrainTimeout          = 5 * time.Second   // in-flight grace for revoked connections
	maxResponseHeaderBytes       = 1 << 20
	writeByteTimeout             = 30 * time.Second
)

// ErrClosed is returned by Serve after Close.
var ErrClosed = errors.New("tunnel: registry closed")

// Registry holds the tunnel connections of one edge. It is long-lived
// (outside config snapshots): Update feeds it each snapshot's tunnels, and
// connections survive snapshot swaps that keep their tunnel and secret.
type Registry struct {
	o   Options
	log *slog.Logger
	tls *tls.Config // derived listener config; nil when Options.TLSConfig is nil

	ctx    context.Context // cancelled by Close
	cancel context.CancelFunc
	hsSem  chan struct{} // pre-auth slots: connections not yet authenticated
	wg     sync.WaitGroup

	preMu       sync.Mutex
	preByKey    map[netip.Prefix]int // pre-auth connections per client address
	preByPrefix map[netip.Prefix]int // pre-auth connections per IPv6 /48
	preExempt   connguard.PrefixSet  // Options.PreAuthExempt
	// Fair eviction (preauth.go): the counted slots per client group, and
	// the groups by how many slots they hold (preLevels[n]; preTop is the
	// highest n in use).
	preGroups map[netip.Prefix]*preGroup
	preLevels []map[*preGroup]struct{}
	preTop    int

	pingTimeout   time.Duration // PING answer deadline (supervise)
	headerTimeout time.Duration // response header timeout per request
	drainTimeout  time.Duration

	// pools is the lock-free read side used on the request path: tunnel ID
	// -> immutable pool. Rebuilt under mu on every change.
	pools atomic.Pointer[map[string]*pool]

	mu        sync.Mutex
	closed    bool
	tunnels   map[string]*tunnelAuth // current config, by tunnel ID
	conns     map[string][]*conn     // live connections per tunnel
	byAuth    AuthCounts             // conns by their method
	pending   map[string]int         // authenticated handshakes not yet registered
	rr        map[string]*atomic.Uint64
	listeners map[net.Listener]struct{}
	nextID    uint64
}

// pool is an immutable view of one tunnel's connections. next is shared
// across rebuilds so round robin continues smoothly.
type pool struct {
	conns []*conn
	next  *atomic.Uint64
}

// NewRegistry returns a Registry with defaults applied to o. It accepts no
// connector until the first Update.
func NewRegistry(o Options) *Registry {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	// The pre-auth timeout: whichever of the two names is set, the larger
	// if both. handshake reads it as HandshakeTimeout.
	o.PreAuthTimeout = max(o.PreAuthTimeout, o.HandshakeTimeout)
	if o.PreAuthTimeout <= 0 {
		o.PreAuthTimeout = DefaultPreAuthTimeout
	}
	o.HandshakeTimeout = o.PreAuthTimeout
	if o.PreAuthMax <= 0 {
		o.PreAuthMax = DefaultPreAuthMax
	}
	if o.PreAuthPerIP <= 0 {
		o.PreAuthPerIP = DefaultPreAuthPerIP
	}
	if o.PingInterval <= 0 {
		o.PingInterval = defaultPingInterval
	}
	if o.MaxConnsPerTunnel <= 0 {
		o.MaxConnsPerTunnel = defaultMaxConnsPerTunnel
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Registry{
		o:             o,
		log:           o.Logger.With("component", "tunnel"),
		ctx:           ctx,
		cancel:        cancel,
		hsSem:         make(chan struct{}, o.PreAuthMax),
		preByKey:      map[netip.Prefix]int{},
		preByPrefix:   map[netip.Prefix]int{},
		preGroups:     map[netip.Prefix]*preGroup{},
		preExempt:     connguard.NewPrefixSet(o.PreAuthExempt),
		pingTimeout:   min(max(o.PingInterval, time.Second), 15*time.Second),
		headerTimeout: defaultResponseHeaderTimeout,
		drainTimeout:  defaultDrainTimeout,
		tunnels:       map[string]*tunnelAuth{},
		conns:         map[string][]*conn{},
		pending:       map[string]int{},
		rr:            map[string]*atomic.Uint64{},
		listeners:     map[net.Listener]struct{}{},
	}
	if o.TLSConfig != nil {
		r.tls = listenerConfig(o.TLSConfig)
		kexConfig(r.tls, o) // kex.go
	}
	empty := map[string]*pool{}
	r.pools.Store(&empty)
	return r
}

// listenerConfig derives the tunnel listener's TLS config from base: only
// ALPN2 and ALPN are negotiated, and TLS 1.2 is the floor.
func listenerConfig(base *tls.Config) *tls.Config {
	c := tunnelOnly(base)
	if get := base.GetConfigForClient; get != nil {
		c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			cc, err := get(hi)
			if cc == nil || err != nil {
				return cc, err
			}
			return tunnelOnly(cc), nil
		}
	}
	return c
}

func tunnelOnly(base *tls.Config) *tls.Config {
	c := base.Clone()
	c.NextProtos = []string{ALPN2, ALPN} // the first one the client offers too is chosen
	if c.MinVersion < tls.VersionTLS12 {
		c.MinVersion = tls.VersionTLS12
	}
	return c
}

// Update installs the tunnels of a new snapshot. Connections whose
// credential the new config no longer accepts (the tunnel or its key is
// gone, its secret was replaced without a grace, its mode changed) are
// detached immediately (no new requests) and closed after a short drain.
// Entries with an invalid ID, secret hash or authentication extension are
// ignored (and logged): their connectors are rejected.
func (r *Registry) Update(tunnels []edgeconfig.Tunnel) {
	r.mu.Lock()
	former := r.tunnels
	r.mu.Unlock()
	next := r.tunnelAuths(tunnels, former) // auth.go; parses outside the lock

	type revoked struct {
		c      *conn
		reason string
	}
	var kill []revoked
	now := r.o.Now()
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.tunnels = next
	r.byAuth = AuthCounts{}
	for id, cs := range r.conns {
		for _, c := range cs {
			method, reason := next[id].check(c.cred, now)
			if reason != "" {
				kill = append(kill, revoked{c, detachReason(reason)})
				continue
			}
			c.method = method // a rotation makes it AuthSecretPrevious
			r.byAuth.add(method, 1)
		}
	}
	for _, k := range kill {
		k.c.method = "" // no longer counted
		r.removeLocked(k.c)
	}
	if len(kill) > 0 {
		r.publishLocked()
	}
	r.reportCountsLocked()
	r.mu.Unlock()

	for _, k := range kill {
		k.c.kill(k.reason, true)
	}
}

// Serve accepts tunnel connections on ln until Close; it always closes ln.
// Each accepted connection takes a pre-auth slot (see the package doc) or
// is closed at once, and gets a TLS handshake and the hello exchange
// within PreAuthTimeout. Serve may be called for several listeners. It
// returns ErrClosed after Close.
func (r *Registry) Serve(ln net.Listener) error {
	if r.tls == nil {
		_ = ln.Close()
		return errors.New("tunnel: Options.TLSConfig is required")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		_ = ln.Close()
		return ErrClosed
	}
	r.listeners[ln] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.listeners, ln)
		r.mu.Unlock()
		_ = ln.Close()
	}()

	var delay time.Duration
	for {
		// Accept first, never waiting for a slot: a connection waiting in
		// the listen backlog cannot be told apart, so a few slow clients
		// would hold every connector back.
		nc, err := ln.Accept()
		if err != nil {
			if r.ctx.Err() != nil {
				return ErrClosed
			}
			if te, ok := err.(interface{ Temporary() bool }); ok && te.Temporary() {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				r.log.Warn("tunnel listener accept error; retrying", "error", err, "delay", delay)
				t := time.NewTimer(delay)
				select {
				case <-t.C:
				case <-r.ctx.Done():
					t.Stop()
					return ErrClosed
				}
				continue
			}
			return err
		}
		delay = 0
		pa, ok := r.admit(nc)
		if !ok {
			continue
		}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			_ = nc.Close()
			r.leave(pa)
			return ErrClosed
		}
		r.wg.Add(1)
		r.mu.Unlock()
		go r.serveConn(nc, pa)
	}
}

// serveConn owns one accepted connection for its whole life: handshake,
// registration, then the ping loop. Its pre-auth slot pa is given back
// once the hello is authenticated, or when the handshake ends otherwise
// (unless it was evicted). It recovers panics (D6): a fault on one
// connection closes that connection only.
func (r *Registry) serveConn(nc net.Conn, pa *preAuth) {
	defer r.wg.Done()
	defer r.leave(pa)
	defer func() {
		if p := recover(); p != nil {
			r.log.Error("tunnel connection panicked; closing it", "panic", fmt.Sprint(p), "remote", nc.RemoteAddr().String())
			_ = nc.Close()
		}
	}()

	c, err := r.handshake(nc, pa)
	r.leave(pa) // already given back (at authentication, or by a failed handshake); idempotent
	if err != nil {
		return
	}
	r.run(c)
}

// handshake runs TLS and the hello exchange, gives back the pre-auth slot
// pa once the hello is authenticated, then starts the HTTP/2 client
// connection and registers it. On error nc is closed and the cause logged.
//
// A failed handshake gives pa back before the client can see it end (the
// refusal line or the close): a client that dials again at once must find
// the slot free. leave is idempotent; serveConn calls it again.
func (r *Registry) handshake(nc net.Conn, pa *preAuth) (*conn, error) {
	remote := nc.RemoteAddr().String()
	stop := context.AfterFunc(r.ctx, func() { _ = nc.Close() }) // Close aborts handshakes
	fail := func(err error) (*conn, error) {
		stop()
		r.leave(pa)
		_ = nc.Close()
		return nil, err
	}
	refuse := func(tc *tls.Conn, why string) {
		r.leave(pa)
		reject(tc, why)
	}
	_ = nc.SetDeadline(time.Now().Add(r.o.HandshakeTimeout))

	tc := tls.Server(nc, r.tls)
	if err := tc.Handshake(); err != nil {
		lvl := slog.LevelDebug
		if r.o.KexRequire {
			lvl = slog.LevelInfo // a classical connector is refused here
		}
		r.log.Log(context.Background(), lvl, "tunnel tls handshake failed", "remote", remote, "error", err, "kex_require", r.o.KexRequire)
		return fail(err)
	}
	r.recordKex(tc) // kex.go
	in, reason, err := r.readHello(tc, remote)
	if err != nil {
		return fail(err)
	}
	if reason != "" {
		refuse(tc, refusals[reason].wire)
		return fail(errors.New(refusals[reason].wire))
	}
	log := in.log
	// From here a connection slot is reserved: register consumes it, every
	// other way out (a panic included) gives it back.
	reserved := true
	defer func() {
		if reserved {
			r.unreserve(in.tunnelID)
		}
	}()
	// Authenticated: the pre-auth slot is no longer needed, nor can it be
	// evicted from now on. One evicted meanwhile has been reset already.
	if !r.leave(pa) {
		log.Info("tunnel connection rejected", "reason", "pre-auth slot evicted")
		return fail(errEvicted)
	}
	if err := writeLine(tc, reply{OK: true}); err != nil {
		log.Info("tunnel hello reply failed", "error", err)
		return fail(err)
	}
	_ = nc.SetDeadline(time.Time{})

	wc := newWatchedConn(tc, nc)
	cc, err := r.newClientConn(wc) // conn.go
	if err != nil {
		log.Info("tunnel http2 setup failed", "error", err)
		return fail(err)
	}
	if !stop() { // Close raced with the handshake
		_ = cc.Close()
		return nil, ErrClosed
	}
	reserved = false // register consumes the reservation
	c := &conn{
		tunnelID:    in.tunnelID,
		connectorID: in.connectorID,
		version:     in.version,
		remote:      remote,
		cred:        in.cred,
		authed:      in.method,
		since:       r.o.Now(),
		cc:          cc,
		wc:          wc,
		stop:        make(chan struct{}),
	}
	if err := r.register(c); err != nil {
		log.Info("tunnel connection dropped before registration", "reason", err.Error())
		_ = cc.Close()
		return nil, err
	}
	r.onHandshake(c.tunnelID, tc) // kex.go
	return c, nil
}

// authenticated is an accepted hello: who the connector says it is, what it
// proved, and a reserved connection slot of its tunnel.
type authenticated struct {
	tunnelID, connectorID, version string
	cred                           credential
	method                         string // at the time of the hello
	log                            *slog.Logger
}

// readHello reads and authenticates the hello on tc, as the negotiated
// protocol requires. reason says why it is refused; it has been logged and
// reported. err is a failure to read one at all.
func (r *Registry) readHello(tc *tls.Conn, remote string) (in authenticated, reason string, err error) {
	cs := tc.ConnectionState()
	size := maxHelloSize
	switch cs.NegotiatedProtocol {
	case ALPN:
	case ALPN2:
		size = maxKeyHelloSize
	default:
		r.log.Info("tunnel connection rejected", "remote", remote, "reason", refusals[FailALPN].detail)
		r.refused(FailALPN)
		return in, FailALPN, nil
	}
	line, err := readLine(tc, size)
	if err != nil {
		r.log.Info("tunnel connection rejected", "remote", remote, "reason", "bad hello", "error", err)
		if errors.Is(err, errLineTooLong) {
			r.refused(FailMalformed)
			return in, FailMalformed, nil
		}
		return in, "", err
	}
	malformed := func(why string) (authenticated, string, error) {
		r.log.Info("tunnel connection rejected", "remote", remote, "reason", why)
		reason := FailMalformed
		if why == rejVersion {
			reason = FailVersion
		}
		r.refused(reason)
		return authenticated{}, reason, nil
	}
	if cs.NegotiatedProtocol == ALPN2 {
		h, why := parseKeyHello(line)
		if why != "" {
			return malformed(why)
		}
		in = authenticated{tunnelID: h.TunnelID, connectorID: h.ConnectorID, version: h.Version}
		in.log = r.log.With("tunnel", h.TunnelID, "connector", h.ConnectorID, "remote", remote, "alg", h.Alg, "key_id", h.KeyID)
		in.cred, in.method, reason = r.authenticateKey(&cs, h)
	} else {
		h, why := parseHello(line)
		if why != "" {
			return malformed(why)
		}
		in = authenticated{tunnelID: h.TunnelID, connectorID: h.ConnectorID, version: h.Version}
		in.log = r.log.With("tunnel", h.TunnelID, "connector", h.ConnectorID, "remote", remote)
		in.cred, in.method, reason = r.authenticateSecret(h)
	}
	if reason != "" {
		in.log.Warn("tunnel connection rejected", "reason", refusals[reason].detail)
		r.refused(reason)
		return in, reason, nil
	}
	r.accepted(in.method)
	return in, "", nil
}

func (r *Registry) unreserve(tunnelID string) {
	r.mu.Lock()
	r.unreserveLocked(tunnelID)
	r.mu.Unlock()
}

func (r *Registry) unreserveLocked(tunnelID string) {
	if r.pending[tunnelID] <= 1 {
		delete(r.pending, tunnelID)
	} else {
		r.pending[tunnelID]--
	}
}

var errRevoked = errors.New("tunnel removed or its credentials changed during handshake")

// register makes c available to requests, consuming its reservation. It
// re-checks the config: an Update may have revoked the credentials while
// the handshake was finishing.
func (r *Registry) register(c *conn) error {
	now := r.o.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unreserveLocked(c.tunnelID)
	if r.closed {
		return ErrClosed
	}
	method, reason := r.tunnels[c.tunnelID].check(c.cred, now)
	if reason != "" {
		return errRevoked
	}
	c.method = method
	r.byAuth.add(method, 1)
	r.nextID++
	c.id = r.nextID
	r.conns[c.tunnelID] = append(slices.Clip(r.conns[c.tunnelID]), c)
	r.publishLocked()
	r.reportCountsLocked()
	return nil
}

// remove detaches c from the request path. It is idempotent.
func (r *Registry) remove(c *conn) {
	r.mu.Lock()
	if r.removeLocked(c) {
		r.byAuth.add(c.method, -1)
		r.publishLocked()
		r.reportCountsLocked()
	}
	r.mu.Unlock()
}

func (r *Registry) removeLocked(c *conn) bool {
	cs := r.conns[c.tunnelID]
	i := slices.Index(cs, c)
	if i < 0 {
		return false
	}
	rest := make([]*conn, 0, len(cs)-1)
	rest = append(append(rest, cs[:i]...), cs[i+1:]...)
	if len(rest) == 0 {
		delete(r.conns, c.tunnelID)
	} else {
		r.conns[c.tunnelID] = rest
	}
	return true
}

// publishLocked rebuilds the lock-free request-path view.
func (r *Registry) publishLocked() {
	m := make(map[string]*pool, len(r.conns))
	for id, cs := range r.conns {
		ctr := r.rr[id]
		if ctr == nil {
			ctr = new(atomic.Uint64)
			r.rr[id] = ctr
		}
		m[id] = &pool{conns: slices.Clone(cs), next: ctr}
	}
	for id := range r.rr {
		if _, ok := m[id]; !ok {
			delete(r.rr, id)
		}
	}
	r.pools.Store(&m)
}

func (r *Registry) pool(tunnelID string) *pool { return (*r.pools.Load())[tunnelID] }

// Connected returns the IDs of tunnels with at least one live connection,
// sorted (for edge status reports).
func (r *Registry) Connected() []string {
	m := *r.pools.Load()
	out := make([]string, 0, len(m))
	for id, p := range m {
		if len(p.conns) > 0 {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Close stops every Serve loop, closes all tunnel connections (in-flight
// requests fail) and waits for the registry's goroutines to exit.
func (r *Registry) Close() error {
	r.mu.Lock()
	if !r.closed {
		r.closed = true
		r.cancel()
		for ln := range r.listeners {
			_ = ln.Close()
		}
		clear(r.conns)
		clear(r.pending)
		r.byAuth = AuthCounts{}
		r.publishLocked()
		r.reportCountsLocked()
	}
	r.mu.Unlock()
	r.wg.Wait()
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
