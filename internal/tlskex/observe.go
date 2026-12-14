package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

// Observe makes every handshake completed with c (or with a clone of it,
// such as the clone an http.Transport or http.Server makes) recorded in m
// under path p. It chains c.VerifyConnection: the previous one runs first,
// and the handshake is recorded only when it accepted the connection
// (VerifyConnection runs on every completed handshake, resumptions
// included, on clients and servers alike; in TLS 1.3 Go resumes with
// psk_dhe_ke only, so a resumption also negotiates a group). Observe never
// fails or alters a handshake. Configs returned by c.GetConfigForClient are
// not observed: observe them where they are built. A nil c or m is a
// no-op. Observing a config twice counts its handshakes twice.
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
