package tunnel

import (
	"context"
	"net"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// conn is one authenticated connector connection.
type conn struct {
	id          uint64 // set by register
	tunnelID    string
	connectorID string
	version     string
	remote      string
	secret      [32]byte // sha256 the connector authenticated with
	since       time.Time

	cc *http2.ClientConn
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

// hasCapacity reports whether c has a free stream slot (unknown limits count
// as free).
func (c *conn) hasCapacity() bool {
	st := c.cc.State()
	return st.MaxConcurrentStreams == 0 ||
		st.StreamsActive+st.StreamsReserved+st.StreamsPending < int(st.MaxConcurrentStreams)
}

// run supervises c until it dies, fails a ping, stops accepting requests, is
// revoked or the registry closes. It always leaves c detached and closed.
func (r *Registry) run(c *conn) {
	log := r.log.With("tunnel", c.tunnelID, "connector", c.connectorID, "conn", c.id, "remote", c.remote)
	log.Info("tunnel connector attached", "version", c.version)

	reason, graceful := r.supervise(c)
	r.remove(c) // detach before closing so no new request picks it
	if graceful {
		r.drain(c)
	}
	_ = c.cc.Close()
	log.Info("tunnel connector detached", "reason", reason, "uptime", r.o.Now().Sub(c.since).String())
}

// supervise waits until c must go and says why, and whether in-flight
// requests deserve a drain.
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
			// A connection that can no longer open streams (stream IDs
			// exhausted, GOAWAY received) stays useless forever: the
			// connector only reconnects once it is gone. Retire it.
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

// drain sends GOAWAY and waits for in-flight streams, for at most
// drainTimeout (or until the registry closes). Hitting the bound closes the
// connection, which also unblocks a GOAWAY write stuck on a peer that does
// not read.
func (r *Registry) drain(c *conn) {
	ctx, cancel := context.WithTimeout(r.ctx, r.drainTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = c.cc.Close() })
	defer stop()
	_ = c.cc.Shutdown(ctx)
}

// forceCloseDelay bounds how long closing a connection may wait for the TLS
// close_notify alert to be written before the socket is closed under it.
// (x/net/http2 does the same for *tls.Conn, but a watchedConn hides it.)
const forceCloseDelay = 250 * time.Millisecond

// watchedConn reports when the underlying connection fails or is closed, so
// a dead connection leaves the request path immediately rather than at the
// next ping. Tunnel connections carry no read deadline after the handshake,
// so any read error is terminal.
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
