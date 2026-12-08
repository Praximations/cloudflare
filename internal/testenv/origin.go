package testenv

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"

	"github.com/Praximations/cloudflare/internal/model"
)

// Origin is an origin server on 127.0.0.1 for pools (edges of an Env may
// dial loopback origins).
type Origin struct {
	srv  *httptest.Server
	addr netip.AddrPort
	once sync.Once
}

// Origin starts a plain HTTP origin serving h. Zones whose ssl_mode is
// "flexible" (or "off") talk to it; the default, "full", needs TLSOrigin.
// It is closed at teardown.
func (env *Env) Origin(h http.Handler) *Origin {
	return env.addOrigin(httptest.NewServer(h))
}

// TLSOrigin starts an HTTPS origin serving h with a self-signed
// certificate, for zones in ssl_mode "full" (HTTPS, not verified).
func (env *Env) TLSOrigin(h http.Handler) *Origin {
	return env.addOrigin(httptest.NewTLSServer(h))
}

func (env *Env) addOrigin(srv *httptest.Server) *Origin {
	o := &Origin{srv: srv, addr: netip.MustParseAddrPort(srv.Listener.Addr().String())}
	env.mu.Lock()
	env.origins = append(env.origins, o)
	env.mu.Unlock()
	return o
}

// URL is the origin's base URL (http://127.0.0.1:port or https://...).
func (o *Origin) URL() string { return o.srv.URL }

// Port is the origin's port.
func (o *Origin) Port() uint16 { return o.addr.Port() }

// PoolOrigin returns the origin as a pool member named name.
func (o *Origin) PoolOrigin(name string) model.Origin {
	return model.Origin{Name: name, Address: o.addr.Addr().String(), Port: o.addr.Port()}
}

// Close stops the origin (its port then refuses connections). It may be
// called more than once.
func (o *Origin) Close() {
	o.once.Do(func() {
		o.srv.CloseClientConnections()
		o.srv.Close()
	})
}
