package proxy

import (
	"crypto/tls"
	"fmt"
)

// GetConfigForClient selects the per-zone TLS configuration for a handshake.
// The SNI is normalised and matched to a zone by longest suffix; no zone, or
// a zone with ssl_mode "off", fails the handshake. The returned config's
// GetCertificate picks a certificate from the snapshot's index.
//
// For a zone with Access.ClientCAs the config requests a client certificate
// (tls.VerifyClientCertIfGiven): a certificate that does not verify against
// the zone's CAs fails the handshake, no certificate is accepted, and a
// verified one reaches later stages as r.TLS.VerifiedChains (the
// tls.client.* policy signals). Other zones never request one.
func (v *View) GetConfigForClient(hello *tls.ClientHelloInfo) (cfg *tls.Config, err error) {
	defer func() {
		if p := recover(); p != nil {
			v.countPanic()
			v.rt.log.Error("panic selecting TLS config", "panic", fmt.Sprint(p))
			cfg, err = nil, fmt.Errorf("proxy: internal error")
		}
	}()
	if hello == nil {
		return nil, fmt.Errorf("proxy: no client hello")
	}
	sni := normalizeHost(hello.ServerName)
	if sni == "" {
		return nil, fmt.Errorf("proxy: TLS without a server name is not supported")
	}
	z := v.zoneFor(sni)
	if z == nil {
		return nil, fmt.Errorf("proxy: no zone for server name %q", sni)
	}
	if z.mode == sslOff {
		return nil, fmt.Errorf("proxy: TLS is off for zone %s", z.name)
	}
	if z.mtls {
		v.rotateTicketKeys(z)
	}
	return z.tls, nil
}

func (v *View) getCertificate(hello *tls.ClientHelloInfo) (cert *tls.Certificate, err error) {
	defer func() {
		if p := recover(); p != nil {
			v.countPanic()
			v.rt.log.Error("panic selecting certificate", "panic", fmt.Sprint(p))
			cert, err = nil, fmt.Errorf("proxy: internal error")
		}
	}()
	name := normalizeHost(hello.ServerName)
	c, expired, err := v.selectCert(name, hello)
	if err != nil {
		return nil, err
	}
	if expired != "" {
		v.rt.log.Warn("serving a certificate outside its validity window as a last resort",
			"server_name", name, "cert", expired)
	}
	return c, nil
}

// selectCert returns the certificate for name. Candidates are the exact SAN
// entries, then the parent wildcard's, each sorted by priority then NotAfter
// (both descending). The first candidate valid now and supported by the
// client wins; failing that, the first supported one outside its validity
// window is returned with its ID in expired.
func (v *View) selectCert(name string, hello *tls.ClientHelloInfo) (cert *tls.Certificate, expired string, err error) {
	if name == "" {
		return nil, "", fmt.Errorf("proxy: no server name")
	}
	lists := [2][]*certEntry{v.certExact[name]}
	if p := parentName(name); p != "" {
		lists[1] = v.certWild[p]
	}
	if len(lists[0]) == 0 && len(lists[1]) == 0 {
		return nil, "", fmt.Errorf("proxy: no certificate for %q", name)
	}
	now := v.rt.now()
	var fallback *certEntry
	for _, list := range lists {
		for _, e := range list {
			if hello.SupportsCertificate(e.cert) != nil {
				continue
			}
			if now.Before(e.notBefore) || now.After(e.notAfter) {
				if fallback == nil {
					fallback = e
				}
				continue
			}
			return e.cert, "", nil
		}
	}
	if fallback != nil {
		return fallback.cert, fallback.id, nil
	}
	return nil, "", fmt.Errorf("proxy: no certificate for %q supported by the client", name)
}
