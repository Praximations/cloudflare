package edge

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/connguard"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
)

// Connection limits of the visitor listeners, the response write-idle
// timeout and HTTP/2 settings of the visitor servers, the pre-auth bounds
// of the tunnel listener, and the admin listener's TLS (package
// connguard; Options.MaxConns and the fields after it).

// Defaults and bounds of the connection guard's Options fields.
const (
	// DefaultMaxConns: see Options.MaxConns.
	DefaultMaxConns = connguard.DefaultMaxConns
	// DefaultMaxConnsPerIP: see Options.MaxConnsPerIP.
	DefaultMaxConnsPerIP = connguard.DefaultMaxPerKey
	// MaxConnLimitExempt bounds Options.ConnLimitExempt.
	MaxConnLimitExempt = connguard.MaxExempt
	// DefaultResponseWriteIdleTimeout: see Options.ResponseWriteIdleTimeout.
	DefaultResponseWriteIdleTimeout = 60 * time.Second
	// DefaultHTTP2MaxStreams and MaxHTTP2MaxStreams: see
	// Options.HTTP2MaxStreams.
	DefaultHTTP2MaxStreams = connguard.DefaultHTTP2MaxStreams
	MaxHTTP2MaxStreams     = connguard.MaxHTTP2MaxStreams
	// DefaultTunnelPreAuthMax and DefaultTunnelPreAuthPerIP: see
	// Options.TunnelPreAuthMax.
	DefaultTunnelPreAuthMax   = tunnel.DefaultPreAuthMax
	DefaultTunnelPreAuthPerIP = tunnel.DefaultPreAuthPerIP
)

// Connection guard alarms.
const (
	// AlarmConnLimitedPrefix: the listener named (http, https, tunnel) has
	// refused connections in every second of the last minute
	// (connguard.LimitedAfter, gaps of at most connguard.LimitedGap): one
	// client over MaxConnsPerIP, the edge at MaxConns (a wait for a slot
	// counts as refusing throughout), or tunnel connections over the
	// pre-auth bounds. It clears after a minute without a refusal
	// (connguard.LimitedClear). Options.Now is its clock. At most three
	// (one per listener).
	AlarmConnLimitedPrefix = "conn_limited:"
	// AlarmAdminPlaintext: the admin listener serves plain HTTP on a
	// non-loopback address (no Options.AdminTLS), so the admin token and
	// the status travel in the clear. Raised while serving, unless
	// Options.AdminInsecurePlaintext acknowledges it; a loopback bind never
	// raises it.
	AlarmAdminPlaintext = "admin_plaintext"
)

// Listener names of the connection guard (the listener label of
// edge_conn_refused_total, the AlarmConnLimitedPrefix suffix).
var connGuardListeners = []string{"http", "https", "tunnel"}

// Idle visitor connections under pressure: http.Server.SetKeepAlivesEnabled
// closes idle HTTP/1 connections only (Go issue 26303), and an HTTP/2
// connection with no stream open stays until IdleTimeout (120s). While
// under pressure, the guard closes visitor connections that have been idle
// (no request in flight) for idleGrace, checking every idleSweepEvery.
const (
	idleGrace      = time.Second
	idleSweepEvery = time.Second
)

// Refused clients are logged (WARN, with their key) at most once a
// minute each, at most refusalLogMax a minute, so an operator can find
// the prefixes to exempt.
const refusalLogMax = 16

// checkConnGuard validates the connection guard's Options fields.
func checkConnGuard(o Options) error {
	if len(o.ConnLimitExempt) > MaxConnLimitExempt {
		return fmt.Errorf("edge: ConnLimitExempt has %d prefixes, at most %d", len(o.ConnLimitExempt), MaxConnLimitExempt)
	}
	for _, p := range o.ConnLimitExempt {
		if !p.IsValid() {
			return errors.New("edge: ConnLimitExempt has an invalid prefix")
		}
	}
	if o.HTTP2MaxStreams < 0 || o.HTTP2MaxStreams > MaxHTTP2MaxStreams {
		return fmt.Errorf("edge: HTTP2MaxStreams %d outside 1..%d", o.HTTP2MaxStreams, MaxHTTP2MaxStreams)
	}
	if o.TunnelPreAuthMax < 0 || o.TunnelPreAuthPerIP < 0 {
		return errors.New("edge: TunnelPreAuthMax and TunnelPreAuthPerIP must not be negative")
	}
	if o.AdminTLS != nil && o.AdminInsecurePlaintext {
		return errors.New("edge: AdminInsecurePlaintext with AdminTLS")
	}
	return nil
}

// connGuard holds the connection guard of an edge.
type connGuard struct {
	e         *Edge
	limiter   *connguard.Limiter
	tunnel    connguard.Refusals // the tunnel listener's refusals (pre-auth)
	writeIdle time.Duration      // <= 0: no write-idle timeout
	h2Streams int

	// Counters, set by registerConnGuardMetrics (nil before: no-ops).
	refused       *telemetry.CounterVec // edge_conn_refused_total{listener, reason}
	writeTimeouts *telemetry.Counter
	h2Errors      *telemetry.CounterVec // edge_http2_errors_total{type}

	mu       sync.Mutex
	servers  []*http.Server // visitor servers: keep-alives off under pressure
	pressure bool
	sweep    *time.Timer // closes idle visitor connections while under pressure

	imu  sync.Mutex
	idle map[net.Conn]time.Time // visitor connections in StateIdle, since when

	rlMu     sync.Mutex
	rlSince  time.Time             // start of the current refusal-log minute
	rlLogged map[netip.Prefix]bool // keys logged this minute (refusalLogMax)
	rlCapped bool                  // the "more refused" line was logged

	adminPlaintext atomic.Bool // AlarmAdminPlaintext applies while serving
}

// newConnGuard creates e's connection guard from e.o (validated by
// checkConnGuard).
func newConnGuard(e *Edge) *connGuard {
	c := &connGuard{e: e, writeIdle: e.o.ResponseWriteIdleTimeout, h2Streams: e.o.HTTP2MaxStreams,
		idle: make(map[net.Conn]time.Time), rlLogged: make(map[netip.Prefix]bool)}
	if c.writeIdle == 0 {
		c.writeIdle = DefaultResponseWriteIdleTimeout
	}
	c.limiter = connguard.NewLimiter(connguard.Options{
		MaxConns:   e.o.MaxConns,
		MaxPerKey:  e.o.MaxConnsPerIP,
		Exempt:     e.o.ConnLimitExempt,
		OnPressure: c.setPressure,
		OnRefuse:   c.countRefusal,
		Now:        e.o.Now,
	})
	return c
}

// tunnelOptions adds the pre-auth bounds, the exempt prefixes
// (ConnLimitExempt) and the refusal hook to o.
func (c *connGuard) tunnelOptions(o tunnel.Options) tunnel.Options {
	o.PreAuthMax = c.e.o.TunnelPreAuthMax
	o.PreAuthPerIP = c.e.o.TunnelPreAuthPerIP
	o.PreAuthExempt = c.e.o.ConnLimitExempt
	o.OnRefuse = func(reason string, key netip.Prefix) {
		c.tunnel.Refuse(c.e.now())
		c.countRefusal("tunnel", reason, key)
	}
	return o
}

// countRefusal counts a refusal and logs the client refused (logRefusal).
func (c *connGuard) countRefusal(listener, reason string, key netip.Prefix) {
	if c.refused != nil {
		c.refused.With(listener, reason).Inc()
	}
	c.logRefusal(listener, reason, key)
}

// logRefusal logs, at WARN, a client refused for its own cap (not the
// global ones, which no client causes alone): each key at most once a
// minute (Options.Now), at most refusalLogMax keys a minute, then one line
// saying more were refused.
func (c *connGuard) logRefusal(listener, reason string, key netip.Prefix) {
	if reason == connguard.RefusedGlobal || reason == tunnel.RefusedPreAuthGlobal {
		return
	}
	now := c.e.now()
	c.rlMu.Lock()
	if now.Sub(c.rlSince) >= time.Minute || now.Before(c.rlSince) {
		c.rlSince, c.rlCapped = now, false
		clear(c.rlLogged)
	}
	logged, full := c.rlLogged[key], len(c.rlLogged) >= refusalLogMax
	capped := c.rlCapped
	switch {
	case logged:
	case full:
		c.rlCapped = true
	default:
		c.rlLogged[key] = true
	}
	c.rlMu.Unlock()
	switch {
	case logged:
	case full:
		if !capped {
			c.e.log.Warn("more clients refused over their connection caps this minute; not logged until the next", "max_logged", refusalLogMax)
		}
	default:
		c.e.log.Warn("connection refused: client over its connection cap; exempt its prefix (ConnLimitExempt, -conn-limit-exempt) if it is a NAT or a load balancer",
			"listener", listener, "reason", reason, "client", key.String(), "limit", c.capOf(reason))
	}
}

// capOf returns the cap in effect behind a refusal reason.
func (c *connGuard) capOf(reason string) int {
	_, perKey, perPrefix := c.limiter.Caps()
	preAuthPerIP := c.e.o.TunnelPreAuthPerIP
	if preAuthPerIP <= 0 {
		preAuthPerIP = tunnel.DefaultPreAuthPerIP
	}
	switch reason {
	case connguard.RefusedPerIP:
		return perKey
	case connguard.RefusedPerPrefix:
		return perPrefix
	case tunnel.RefusedPreAuthPerIP:
		return preAuthPerIP
	case tunnel.RefusedPreAuthPerPrefix:
		return preAuthPerIP * connguard.PrefixFactor
	case tunnel.RefusedPreAuthEvicted: // the pre-auth slots were all taken
		if n := c.e.o.TunnelPreAuthMax; n > 0 {
			return n
		}
		return tunnel.DefaultPreAuthMax
	}
	return 0
}

// logLimits logs the connection limits in effect, once at start
// (negative: no cap).
func (c *connGuard) logLimits() {
	maxConns, perKey, perPrefix := c.limiter.Caps()
	preAuthMax, preAuthPerIP := c.e.o.TunnelPreAuthMax, c.e.o.TunnelPreAuthPerIP
	if preAuthMax <= 0 {
		preAuthMax = tunnel.DefaultPreAuthMax
	}
	if preAuthPerIP <= 0 {
		preAuthPerIP = tunnel.DefaultPreAuthPerIP
	}
	h2 := c.h2Streams
	if h2 <= 0 {
		h2 = DefaultHTTP2MaxStreams
	}
	c.e.log.Info("connection limits",
		"max_conns", maxConns, "max_conns_per_ip", perKey, "max_conns_per_ipv6_48", perPrefix,
		"conn_limit_exempt", len(c.e.o.ConnLimitExempt), "response_write_idle_timeout", max(c.writeIdle, 0),
		"http2_max_streams", h2, "tunnel_preauth_max", preAuthMax, "tunnel_preauth_per_ip", preAuthPerIP,
		"tunnel_preauth_per_ipv6_48", preAuthPerIP*connguard.PrefixFactor)
}

// listener wraps a visitor listener (http, https) in the limiter.
func (c *connGuard) listener(name string, ln net.Listener) net.Listener {
	return c.limiter.Listener(name, ln)
}

// guardVisitor sets up a visitor server (not the admin server): the
// write-idle timeout outside its handler, the HTTP/2 settings, and
// keep-alives turned off (and idle connections closed) while the limiter
// is under pressure.
func (c *connGuard) guardVisitor(srv *http.Server) {
	if c.writeIdle > 0 {
		srv.Handler = connguard.WriteIdle(srv.Handler, c.writeIdle, func() { c.writeTimeouts.Inc() })
	}
	srv.HTTP2 = connguard.HTTP2Config(c.h2Streams, func(typ string) {
		if c.h2Errors != nil {
			c.h2Errors.With(typ).Inc()
		}
	})
	prev := srv.ConnState
	srv.ConnState = func(nc net.Conn, st http.ConnState) {
		c.connState(nc, st)
		if prev != nil {
			prev(nc, st)
		}
	}
	c.mu.Lock()
	c.servers = append(c.servers, srv)
	if c.pressure {
		srv.SetKeepAlivesEnabled(false)
	}
	c.mu.Unlock()
}

// connState tracks the visitor connections that are idle (HTTP/1 between
// requests, HTTP/2 with no stream open: net/http and its HTTP/2 server
// report both), for the sweep under pressure. The table holds at most the
// open connections: every connection ends with StateClosed (or
// StateHijacked).
func (c *connGuard) connState(nc net.Conn, st http.ConnState) {
	if st == http.StateNew {
		return
	}
	c.imu.Lock()
	if st == http.StateIdle {
		c.idle[nc] = time.Now()
	} else {
		delete(c.idle, nc)
	}
	c.imu.Unlock()
}

// sweepIdle closes the visitor connections idle for idleGrace, and runs
// again in idleSweepEvery while under pressure. A connection is closed
// underneath its server (the TCP connection, not the TLS one, whose close
// would wait on the client): the server notices at its next read.
func (c *connGuard) sweepIdle() {
	cutoff := time.Now().Add(-idleGrace)
	var stale []net.Conn
	c.imu.Lock()
	for nc, since := range c.idle {
		if !since.After(cutoff) {
			stale = append(stale, nc)
			delete(c.idle, nc)
		}
	}
	c.imu.Unlock()
	for _, nc := range stale {
		if tc, ok := nc.(*tls.Conn); ok {
			nc = tc.NetConn()
		}
		_ = nc.Close()
	}
	c.mu.Lock()
	if c.pressure {
		c.sweep.Reset(idleSweepEvery)
	}
	c.mu.Unlock()
}

// setPressure is the limiter's OnPressure: above high water the visitor
// servers stop keeping connections alive (closing their idle HTTP/1 ones)
// and the sweep closes idle connections (HTTP/2 too), so slots free up;
// below low water they resume.
func (c *connGuard) setPressure(high bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pressure = high
	for _, srv := range c.servers {
		srv.SetKeepAlivesEnabled(!high)
	}
	switch {
	case high && c.sweep == nil:
		c.sweep = time.AfterFunc(0, c.sweepIdle)
	case high:
		c.sweep.Reset(0)
	case c.sweep != nil:
		c.sweep.Stop()
	}
	if high {
		c.e.log.Warn("visitor connections near the cap; keep-alives off", "open", c.limiter.Open(), "max_conns", c.e.o.MaxConns)
	} else {
		c.e.log.Info("visitor connections below low water; keep-alives on", "open", c.limiter.Open())
	}
}

// serveAdmin returns the serve function of the admin server on ln: over
// TLS with Options.AdminTLS, else plain HTTP, warned about (and alarmed,
// AlarmAdminPlaintext) on a non-loopback address unless
// Options.AdminInsecurePlaintext.
func (c *connGuard) serveAdmin(srv *http.Server, ln net.Listener) func() error {
	o := c.e.o
	if o.AdminTLS != nil {
		tc := o.AdminTLS.Clone()
		tc.MinVersion = max(tc.MinVersion, tls.VersionTLS12)
		srv.TLSConfig = tc
		return func() error { return srv.ServeTLS(ln, "", "") }
	}
	if a := ipOf(ln.Addr()); a.IsValid() && !a.Unmap().IsLoopback() {
		if o.AdminInsecurePlaintext {
			c.e.log.Info("admin listener serves plain HTTP on a non-loopback address, as acknowledged (AdminInsecurePlaintext)", "addr", ln.Addr().String())
		} else {
			c.e.log.Warn("admin listener serves plain HTTP on a non-loopback address: the admin token and status travel in the clear; give it a certificate (AdminTLS) or acknowledge a TLS proxy in front (AdminInsecurePlaintext)", "addr", ln.Addr().String(), "alarm", AlarmAdminPlaintext)
			c.adminPlaintext.Store(true)
		}
	}
	return func() error { return srv.Serve(ln) }
}

// registerConnGuardMetrics registers the connection guard's metrics.
func (e *Edge) registerConnGuardMetrics() {
	c, r := e.cg, e.reg
	r.GaugeFunc("edge_conns_open", "Open connections of the HTTP and HTTPS listeners (capped by MaxConns).", func() float64 {
		return float64(c.limiter.Open())
	})
	c.refused = r.Counter("edge_conn_refused_total", "Connections refused: per_ip (closed at once, client over MaxConnsPerIP), per_prefix (closed at once, the client's IPv6 /48 over 4x MaxConnsPerIP), global (held until a slot freed, edge at MaxConns), preauth_global, preauth_per_ip and preauth_per_prefix (tunnel connections over the pre-auth bounds, closed at once), preauth_evicted (a tunnel connection in its handshake closed to give its pre-auth slot to a new one: fair eviction when every slot is taken, from the client IPv4 address or IPv6 /48 holding the most).", "listener", "reason").SetMaxSeries(16)
	c.writeTimeouts = r.Counter("edge_response_write_timeouts_total", "Responses failed because a write to the client stalled for the write-idle timeout (slow read, HTTP/2 zero window).").With()
	c.h2Errors = r.Counter("edge_http2_errors_total", "HTTP/2 protocol errors of visitor connections by type (net/http names; frame: malformed frames; other: the rest).", "type").SetMaxSeries(connguard.MaxHTTP2ErrorTypes + 1)
}

// connGuardAlarms returns the active AlarmAdminPlaintext and
// AlarmConnLimitedPrefix alarms, at most room of them.
func (e *Edge) connGuardAlarms(now time.Time, room int) []string {
	c := e.cg
	if c == nil || room <= 0 {
		return nil
	}
	var out []string
	if c.adminPlaintext.Load() && e.serving.Load() {
		out = append(out, AlarmAdminPlaintext)
	}
	for _, l := range connGuardListeners {
		limited := c.limiter.Limited(l, now)
		if l == "tunnel" {
			limited = c.tunnel.Limited(now)
		}
		if limited {
			out = append(out, AlarmConnLimitedPrefix+l)
		}
	}
	return out[:min(len(out), room)]
}
