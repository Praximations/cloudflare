package tunnel

import (
	"crypto/tls"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// kexConfig applies Options.KexRequire to the derived listener config c
// (never to the caller's Options.TLSConfig): Require restricts c and the
// configs its GetConfigForClient returns. Handshakes are recorded by
// recordKex, not by c: a server's VerifyConnection runs before the
// client's Finished is read (tlskex.Observe).
func kexConfig(c *tls.Config, o Options) {
	if o.KexRequire {
		tlskex.Require(c)
	}
}

// recordKex records the key exchange of a completed TLS handshake of the
// listener (Options.TLSKex, path tunnel): handshake calls it once
// tc.Handshake returned nil, so a client that sent only a ClientHello, or
// that rejected the edge's certificate, is never counted.
func (r *Registry) recordKex(tc *tls.Conn) {
	tlskex.RecordConn(tc, tlskex.PathTunnel, r.o.TLSKex)
}

// onHandshake reports a registered connection's key exchange to
// Options.OnHandshake.
func (r *Registry) onHandshake(tunnelID string, tc *tls.Conn) {
	f := r.o.OnHandshake
	if f == nil {
		return
	}
	res, ok := tlskex.ConnGroup(tc)
	if !ok {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			r.log.Error("tunnel handshake hook panicked", "panic", p)
		}
	}()
	f(tunnelID, res)
}
