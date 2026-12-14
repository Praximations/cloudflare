package tunnel

import (
	"crypto/tls"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// kexConfig applies Options.KexRequire and Options.TLSKex to the derived
// listener config c (never to the caller's Options.TLSConfig): Require
// restricts c and the configs its GetConfigForClient returns; Observe
// records every completed handshake, of those returned configs too (each
// is a fresh clone made by tunnelOnly for the handshake).
func kexConfig(c *tls.Config, o Options) {
	if o.KexRequire {
		tlskex.Require(c)
	}
	m := o.TLSKex
	if m == nil {
		return
	}
	tlskex.Observe(c, tlskex.PathTunnel, m)
	if get := c.GetConfigForClient; get != nil {
		c.GetConfigForClient = func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			cc, err := get(hi)
			if cc == nil || err != nil {
				return cc, err
			}
			tlskex.Observe(cc, tlskex.PathTunnel, m)
			return cc, nil
		}
	}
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
