package tunnel

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// conn is one authenticated connector connection.
type conn struct {
	id          uint64 // set by register
	tunnelID    string
	connectorID string
	version     string
	remote      string
	cred        credential // what the connector authenticated with
	authed      string     // the method at the hello (AuthMethods)
	method      string     // the method as the current config sees cred; guarded by Registry.mu
	since       time.Time

	cc *clientConn
	wc *watchedConn

	stopOnce sync.Once
	stop     chan struct{} // closed by kill
	reason   string        // written before stop is closed
	graceful bool          // written before stop is closed
}

// kill asks the connection's goroutine to close it. The caller has already
// detached it from the request path.
func (c *conn) kill(reason string, graceful bool) {
	c.stopOnce.Do(func() {
		c.reason, c.graceful = reason, graceful
		close(c.stop)
	})
}

// hasCapacity reports whether c has a free stream slot: a request sent now
// opens its stream at once instead of queueing.
func (c *conn) hasCapacity() bool { return c.cc.cc.Available() > 0 }

// run supervises c until it dies, fails a ping, stops accepting requests, is
// revoked or the registry closes. It always leaves c detached and closed.
func (r *Registry) run(c *conn) {
	log := r.log.With("tunnel", c.tunnelID, "connector", c.connectorID, "conn", c.id, "remote", c.remote)
	attrs := []any{"version", c.version, "auth", c.authed}
	if c.cred.keyID != "" {
		attrs = append(attrs, "key_id", c.cred.keyID)
	}
	log.Info("tunnel connector attached", attrs...)

	reason, graceful := r.supervise(c)
	r.remove(c) // detach before closing so no new request picks it
	if graceful {
		r.drain(c)
	}
	_ = c.cc.Close()
	log.Info("tunnel connector detached", "reason", reason, "uptime", r.o.Now().Sub(c.since).String())
}

// supervise waits until c must go and says why, and whether in-flight
// requests deserve a drain. Every PingInterval it pings c, whatever traffic
// c carries: a connector that still sends (a streaming response) but no
// longer answers is caught too, which a ping only after read silence
// (net/http's HTTP/2 health check) would miss. Each tick also checks that
// the credential c authenticated with is still good: nothing else happens
// when the grace of a previous secret ends.
func (r *Registry) supervise(c *conn) (reason string, graceful bool) {
	ticker := time.NewTicker(r.o.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return "edge shutting down", false
		case <-c.stop:
			return c.reason, c.graceful
		case <-c.wc.dead:
			return "connection closed", false
		case <-ticker.C:
			if why := r.recheck(c); why != "" {
				return detachReason(why), true
			}
			// A connection that can no longer open streams (stream IDs
			// exhausted, retired) stays useless forever: the connector
			// only reconnects once it is gone. Retire it.
			if !c.cc.CanTakeNewRequest() {
				return "connection no longer accepts requests", true
			}
			ctx, cancel := context.WithTimeout(r.ctx, r.pingTimeout)
			err := c.cc.Ping(ctx)
			cancel()
			if err == nil || r.ctx.Err() != nil {
				continue
			}
			select {
			case <-c.stop: // revoked meanwhile; report that instead
				return c.reason, c.graceful
			default:
			}
			return "ping failed: " + err.Error(), false
		}
	}
}

// drain waits for in-flight streams, for at most drainTimeout (or until the
// registry closes), refusing new ones. Hitting the bound closes the
// connection, which also unblocks a write stuck on a peer that does not
// read.
func (r *Registry) drain(c *conn) {
	ctx, cancel := context.WithTimeout(r.ctx, r.drainTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.cc.Close() })
	defer stop()
	_ = c.cc.Shutdown(ctx)
}

// h2Authority is the address given to net/http for a tunnel connection. No
// dial happens: newClientConn hands over the authenticated connection.
const h2Authority = "tunnel.invalid:80"

// h2HeaderListOverhead is what net/http adds to Transport.MaxResponseHeaderBytes
// to get the HTTP/2 SETTINGS_MAX_HEADER_LIST_SIZE it advertises (32 bytes
// per field for an assumed 10 fields). Subtracting it keeps the advertised
// limit at exactly maxResponseHeaderBytes, as with x/net/http2's
// Transport.MaxHeaderListSize; TestH2HeaderListSizeAdvertised pins it.
const h2HeaderListOverhead = 10 * 32

// errConnNotUsable refuses a request on a connection that takes no new
// ones. It reads like net/http's own refusal, so unprocessed matches both.
var errConnNotUsable = errors.New("http2: client conn not usable")

// clientConn is the edge's HTTP/2 client end of one tunnel connection: a
// net/http ClientConn, plus what the registry needs that net/http does not
// offer: retiring a connection for new requests (SetDoNotReuse) and
// waiting for its in-flight requests (Shutdown).
type clientConn struct {
	cc *http.ClientConn

	mu         sync.Mutex
	doNotReuse bool          // refuse new requests
	starting   int           // RoundTrip calls past the doNotReuse check, not yet returned
	idle       chan struct{} // made by Shutdown; closed once starting and InFlight are 0
	idleClosed bool
}

// newClientConn starts HTTP/2 (prior knowledge, client side) on the
// authenticated connection wc.
func (r *Registry) newClientConn(wc net.Conn) (*clientConn, error) {
	c := &clientConn{}
	var handed atomic.Bool
	protos := new(http.Protocols)
	protos.SetUnencryptedHTTP2(true) // HTTP/2 with prior knowledge on the TLS stream; the hello replaced ALPN "h2"
	tr := &http.Transport{
		Protocols: protos,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if !handed.CompareAndSwap(false, true) {
				return nil, errors.New("tunnel: connection already handed over")
			}
			return wc, nil
		},
		DisableCompression:     true, // pass Accept-Encoding/Content-Encoding through untouched
		MaxResponseHeaderBytes: maxResponseHeaderBytes - h2HeaderListOverhead,
		HTTP2: &http.HTTP2Config{
			StrictMaxConcurrentRequests: true, // queue on a full connection instead of failing
			WriteByteTimeout:            writeByteTimeout,
		},
		// No SendPingTimeout (health check) or IdleConnTimeout: the
		// registry pings every connection itself (supervise), and tunnel
		// connections are never idle-closed.
	}
	cc, err := tr.NewClientConn(context.Background(), "http", h2Authority)
	if err != nil {
		return nil, err
	}
	c.cc = cc
	cc.SetStateHook(func(*http.ClientConn) { c.checkIdle() })
	return c, nil
}

// RoundTrip sends req on the connection; it queues while the connection is
// at the connector's concurrency limit.
func (c *clientConn) RoundTrip(req *http.Request) (*http.Response, error) {
	c.mu.Lock()
	if c.doNotReuse {
		c.mu.Unlock()
		closeBody(req)
		return nil, errConnNotUsable
	}
	c.starting++
	c.mu.Unlock()
	res, err := c.cc.RoundTrip(req)
	c.mu.Lock()
	c.starting--
	c.mu.Unlock()
	if err != nil && connRefused(err) {
		// GOAWAY received, or the connection can open no more streams:
		// not visible otherwise (Available is 0 on a full connection too).
		c.SetDoNotReuse()
	}
	c.checkIdle()
	return res, err
}

// Ping sends an HTTP/2 PING and waits for its acknowledgement or for ctx.
// It needs no stream slot: a connection at its concurrency limit is pinged
// too. net/http's ClientConn has no Ping method; a request with Method
// ":ping" and no URL is its (undocumented) way to send one, and the call
// golang.org/x/net/http2's ClientConn.Ping makes on Go 1.27.
// TestClientConnPing pins it.
func (c *clientConn) Ping(ctx context.Context) error {
	_, err := c.cc.RoundTrip((&http.Request{Method: ":ping"}).WithContext(ctx))
	return err
}

// connRefused reports whether err says the connection itself refused the
// request (net/http's HTTP/2 client, errClientConnUnusable,
// errClientConnGotGoAway, errClientConnNotEstablished).
func connRefused(err error) bool {
	switch msg := err.Error(); {
	case strings.HasSuffix(msg, errConnNotUsable.Error()),
		strings.HasSuffix(msg, "http2: client conn could not be established"),
		strings.HasSuffix(msg, "http2: Transport received Server's graceful shutdown GOAWAY"):
		return true
	}
	return false
}

// CanTakeNewRequest reports whether the connection may be given a new
// request: it is open, not retired, and can open a stream now or once one
// of its streams ends (requests queue on a full connection). A connection
// that can open none and has none open has received GOAWAY or run out of
// stream IDs.
func (c *clientConn) CanTakeNewRequest() bool {
	c.mu.Lock()
	retired := c.doNotReuse
	c.mu.Unlock()
	if retired || c.cc.Err() != nil {
		return false
	}
	// Available and InFlight are separate snapshots: re-read Available so a
	// full connection whose streams all ended in between is not mistaken
	// for an unusable one.
	return c.cc.Available() > 0 || c.cc.InFlight() > 0 || c.cc.Available() > 0
}

// SetDoNotReuse refuses new requests on the connection; in-flight ones
// continue.
func (c *clientConn) SetDoNotReuse() {
	c.mu.Lock()
	c.doNotReuse = true
	c.mu.Unlock()
}

// Shutdown refuses new requests, waits until the in-flight ones end or ctx
// is done, then closes the connection. Like x/net/http2's ClientConn on Go
// 1.27 it sends no GOAWAY: closing is what the connector sees.
func (c *clientConn) Shutdown(ctx context.Context) error {
	c.mu.Lock()
	c.doNotReuse = true
	if c.idle == nil {
		c.idle = make(chan struct{})
	}
	idle := c.idle
	c.mu.Unlock()
	c.checkIdle()
	select {
	case <-idle:
	case <-ctx.Done():
		return ctx.Err()
	}
	return c.cc.Close()
}

// checkIdle wakes Shutdown once no request is starting or in flight. It is
// also the ClientConn's state hook; it must not call a ClientConn method
// that runs the hook (RoundTrip, Close, Reserve, Release).
func (c *clientConn) checkIdle() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.idle != nil && !c.idleClosed && c.starting == 0 && c.cc.InFlight() == 0 {
		c.idleClosed = true
		close(c.idle)
	}
}

// Close closes the connection; in-flight requests fail.
func (c *clientConn) Close() error { return c.cc.Close() }

// forceCloseDelay bounds how long closing a connection may wait for the TLS
// close_notify alert to be written before the socket is closed under it.
// (net/http's HTTP/2 client does the same for a *tls.Conn, but a
// watchedConn hides it.)
const forceCloseDelay = 250 * time.Millisecond

// watchedConn reports when the underlying connection fails or is closed, so
// a dead connection leaves the request path immediately rather than at the
// next ping. Tunnel connections carry no read deadline after the handshake,
// so any read error is terminal. It is not a *tls.Conn and has no
// ConnectionState, which is what makes net/http speak HTTP/2 with prior
// knowledge on it (http.Protocols UnencryptedHTTP2).
type watchedConn struct {
	net.Conn          // the TLS connection
	raw      net.Conn // the socket under it
	once     sync.Once
	dead     chan struct{}
}

func newWatchedConn(tc, raw net.Conn) *watchedConn {
	return &watchedConn{Conn: tc, raw: raw, dead: make(chan struct{})}
}

func (w *watchedConn) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err != nil {
		w.markDead()
	}
	return n, err
}

// Close closes the TLS connection. Writing close_notify can block on a peer
// that stopped reading, so the socket is closed after forceCloseDelay.
func (w *watchedConn) Close() error {
	w.markDead()
	t := time.AfterFunc(forceCloseDelay, func() { _ = w.raw.Close() })
	defer t.Stop()
	return w.Conn.Close()
}

func (w *watchedConn) markDead() { w.once.Do(func() { close(w.dead) }) }
