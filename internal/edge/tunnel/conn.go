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

// run supervises c until it dies, fails a ping, is revoked or the registry
// closes. It always leaves c detached and closed.
func (r *Registry) run(c *conn) {
	log := r.log.With("tunnel", c.tunnelID, "connector", c.connectorID, "conn", c.id, "remote", c.remote)
	log.Info("tunnel connector attached", "version", c.version)
	defer func() {
		r.remove(c)
		_ = c.cc.Close()
	}()

	ticker := time.NewTicker(r.o.PingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			log.Info("tunnel connector detached", "reason", "edge shutting down")
			return
		case <-c.stop:
			if c.graceful {
				ctx, cancel := context.WithTimeout(r.ctx, r.drainTimeout)
				_ = c.cc.Shutdown(ctx) // GOAWAY, then wait for in-flight streams
				cancel()
			}
			log.Info("tunnel connector detached", "reason", c.reason, "uptime", r.o.Now().Sub(c.since).String())
			return
		case <-c.wc.dead:
			log.Info("tunnel connector detached", "reason", "connection closed", "uptime", r.o.Now().Sub(c.since).String())
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(r.ctx, r.pingTimeout)
			err := c.cc.Ping(ctx)
			cancel()
			if err == nil || r.ctx.Err() != nil {
				continue
			}
			select {
			case <-c.stop: // revoked meanwhile; handled above
				continue
			default:
			}
			r.remove(c) // detach before closing so no request picks it
			log.Warn("tunnel connector detached", "reason", "ping failed", "error", err.Error())
			return
		}
	}
}

// watchedConn reports when the underlying connection fails or is closed, so
// a dead connection leaves the request path immediately rather than at the
// next ping. Tunnel connections carry no read deadline after the handshake,
// so any read error is terminal.
type watchedConn struct {
	net.Conn
	once sync.Once
	dead chan struct{}
}

func (w *watchedConn) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if err != nil {
		w.markDead()
	}
	return n, err
}

func (w *watchedConn) Close() error {
	w.markDead()
	return w.Conn.Close()
}

func (w *watchedConn) markDead() { w.once.Do(func() { close(w.dead) }) }
