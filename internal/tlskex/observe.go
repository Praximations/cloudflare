package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Observe makes the handshakes of the client config c (or of a clone of
// it, such as the clone an http.Transport makes per connection) recorded
// in m under path p. It chains c.VerifyConnection: the previous one runs
// first, and the handshake is recorded only when it accepted the
// connection. VerifyConnection runs on every handshake that gets that
// far, resumptions included (in TLS 1.3 Go resumes with psk_dhe_ke only,
// so a resumption also negotiates a group).
//
// On a client, Go calls VerifyConnection once the server's certificate
// chain is accepted, before the server's CertificateVerify signature and
// Finished are checked: a handshake that fails after that point is still
// recorded (an on-path party that replays the server's public chain
// without its key can add one record). On a server Go calls it right after
// sending its own Finished, before reading the client's: a client that
// aborts there (or that rejects the server's certificate) would be
// recorded, so servers use ObserveServer or RecordConn instead, which
// record completed handshakes only.
//
// Observe never fails or alters a handshake. Configs returned by
// c.GetConfigForClient are not observed. A nil c or m is a no-op.
// Observing a config twice counts its handshakes twice.
func Observe(c *tls.Config, p Path, m *Monitor) {
	if c == nil || m == nil {
		return
	}
	prev := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if prev != nil {
			if err := prev(cs); err != nil {
				return err
			}
		}
		m.Record(p, ResultOf(cs))
		return nil
	}
}

// ObserveTransport observes the https connections of t (Observe on
// t.TLSClientConfig, created if nil). Creating the config would turn off
// the transport's automatic HTTP/2 (net/http is conservative with a custom
// TLS config), so a transport that had it gets ForceAttemptHTTP2 instead:
// it speaks the protocols it spoke before. A nil t or m is a no-op. For
// http:// links use PlaintextTransport.
func ObserveTransport(t *http.Transport, p Path, m *Monitor) {
	if t == nil || m == nil {
		return
	}
	keepAutoHTTP2(t, func() {
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{}
		}
		Observe(t.TLSClientConfig, p, m)
	})
}

// DialFunc is the signature of http.Transport.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// defaultDial is http.DefaultTransport's dialer.
var defaultDial DialFunc = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// PlaintextDial returns d (nil: a net.Dialer with http.DefaultTransport's
// timeouts) recording LabelPlaintext under path p in m for every
// connection it opens. A nil m returns d unchanged.
func PlaintextDial(d DialFunc, p Path, m *Monitor) DialFunc {
	if d == nil {
		d = defaultDial
	}
	if m == nil {
		return d
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d(ctx, network, addr)
		if err == nil {
			m.RecordPlaintext(p)
		}
		return c, err
	}
}

// PlaintextTransport makes t's dials (DialContext, else Dial, else a
// default dialer) record LabelPlaintext under path p in m: for a transport
// that serves http:// URLs only. A nil t or m is a no-op.
func PlaintextTransport(t *http.Transport, p Path, m *Monitor) {
	if t == nil || m == nil {
		return
	}
	keepAutoHTTP2(t, func() {
		d := DialFunc(t.DialContext)
		if d == nil && t.Dial != nil {
			dial := t.Dial
			d = func(_ context.Context, network, addr string) (net.Conn, error) { return dial(network, addr) }
		}
		t.DialContext = PlaintextDial(d, p, m)
	})
}

// keepAutoHTTP2 runs change on t and keeps t's protocols as they were: a
// transport that would have enabled HTTP/2 by itself (no custom TLS config
// or dialer, no Protocols, no TLSNextProto) gets ForceAttemptHTTP2, since
// change adds a TLS config or a dialer.
func keepAutoHTTP2(t *http.Transport, change func()) {
	auto := t.Protocols == nil && t.TLSNextProto == nil && !t.ForceAttemptHTTP2 && t.TLSClientConfig == nil &&
		t.Dial == nil && t.DialContext == nil && t.DialTLS == nil && t.DialTLSContext == nil
	change()
	if auto {
		t.ForceAttemptHTTP2 = true
	}
}

// RecordConn records the key exchange of c's completed handshake in m
// under path p and reports whether it did: nothing is recorded before the
// handshake completed (on a server: before the client's Finished was
// read and verified) or with a nil c or m. A server that runs the
// handshake itself (tls.Server, then Handshake) calls it once Handshake
// returned nil.
func RecordConn(c *tls.Conn, p Path, m *Monitor) bool {
	if m == nil {
		return false
	}
	r, ok := ConnGroup(c)
	if ok {
		m.Record(p, r)
	}
	return ok
}

// ObserveServer records in m, under path p, the key exchange of every TLS
// connection of srv whose handshake completed (RecordConn), once per
// connection: when net/http first reports it active or idle (the first
// bytes of an HTTP/1 request; for HTTP/2, the client's connection
// preface), or when it is closed or hijacked if it never got that far (a
// client that completed the handshake and sent nothing). Handshakes that
// did not complete (the client rejected the certificate, sent only a
// ClientHello, or aborted after the server's Finished) are never recorded.
// It chains srv.ConnState (the previous one runs first); call it before
// srv serves. Connections that are not *tls.Conn (plain HTTP) are
// ignored. It keeps one entry per open connection that it recorded,
// removed when the connection is closed or hijacked. A nil srv or m is a
// no-op.
func ObserveServer(srv *http.Server, p Path, m *Monitor) {
	if srv == nil || m == nil {
		return
	}
	var recorded sync.Map // net.Conn -> struct{}: open connections already recorded
	prev := srv.ConnState
	srv.ConnState = func(nc net.Conn, st http.ConnState) {
		if prev != nil {
			prev(nc, st)
		}
		tc, ok := nc.(*tls.Conn)
		if !ok {
			return
		}
		switch st {
		case http.StateActive, http.StateIdle: // reported only after a completed handshake
			if _, seen := recorded.LoadOrStore(nc, struct{}{}); !seen {
				RecordConn(tc, p, m)
			}
		case http.StateClosed, http.StateHijacked:
			if _, seen := recorded.LoadAndDelete(nc); !seen {
				RecordConn(tc, p, m) // completed and closed before any request: recorded now
			}
		}
	}
}

// ConnGroup returns the Result of c's handshake; ok is false before the
// handshake completed.
func ConnGroup(c *tls.Conn) (Result, bool) {
	if c == nil {
		return Result{}, false
	}
	cs := c.ConnectionState()
	if !cs.HandshakeComplete {
		return Result{}, false
	}
	return ResultOf(cs), true
}

// RequestResult returns the key exchange of the connection r arrived on: a
// Result with LabelPlaintext without TLS (r.TLS nil). ok is false for a
// nil r only.
func RequestResult(r *http.Request) (Result, bool) {
	if r == nil {
		return Result{}, false
	}
	if r.TLS == nil {
		return plaintext, true
	}
	return ResultOf(*r.TLS), true
}

// HandshakeFailed reports whether err (a request's error, through
// url.Error and net/http's wrapping) is the failure of a TLS handshake: a
// TLS alert received from the peer (a server without a common group
// answers handshake_failure), a local handshake error of crypto/tls (its
// messages start with "tls: "), a malformed record, a certificate that did
// not verify, or the handshake timeout of net/http. A refused or reset
// connection, a DNS failure or a context end are not.
func HandshakeFailed(err error) bool {
	if err == nil {
		return false
	}
	var (
		alert tls.AlertError
		rhe   tls.RecordHeaderError
		cve   *tls.CertificateVerificationError
		ech   *tls.ECHRejectionError
		oe    *net.OpError
	)
	switch {
	case errors.As(err, &alert), errors.As(err, &rhe), errors.As(err, &cve), errors.As(err, &ech):
		return true
	case errors.As(err, &oe) && oe.Op == "remote error": // an alert from the peer
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "tls: ") || strings.Contains(msg, "TLS handshake timeout")
}
