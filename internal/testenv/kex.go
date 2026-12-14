package testenv

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// controlServerName is the name of the control plane's certificate with
// Options.ControlTLS (the dev CA issues no IP addresses).
const controlServerName = "localhost"

// controlTLS returns the control plane's server TLS config with
// Options.ControlTLS (and switches env.URL and the API client to https),
// else nil. On error ln is closed and the test fails.
func (env *Env) controlTLS(ctx context.Context, ln net.Listener) *tls.Config {
	if !env.o.ControlTLS {
		return nil
	}
	c, err := assemble.DevTLSConfig(ctx, env.Control.DevCA, controlServerName)
	if err != nil {
		_ = ln.Close()
		_ = env.Control.Close()
		env.t.Fatalf("testenv: control plane certificate: %v", err)
	}
	if env.o.ControlTLSConfig != nil {
		env.o.ControlTLSConfig(c)
	}
	env.URL = "https://" + ln.Addr().String()
	if tr, ok := env.api.Transport.(*http.Transport); ok {
		tr.TLSClientConfig = env.controlClientTLS()
	}
	return c
}

// controlClientTLS returns a fresh client TLS config that verifies the
// control plane with Options.ControlTLS, else nil.
func (env *Env) controlClientTLS() *tls.Config {
	if !env.o.ControlTLS {
		return nil
	}
	return &tls.Config{RootCAs: env.Control.DevCA.Pool(), ServerName: controlServerName, MinVersion: tls.VersionTLS12}
}

// ControlKex returns the control plane's key-exchange monitor (paths
// control_server and acme; GET /api/v1/tls).
func (env *Env) ControlKex() *tlskex.Monitor { return env.Control.TLSKex }

// EdgeKex returns the key-exchange monitor of edge i as it runs now
// (visitor, origin, probe, tunnel and control_client; a restarted edge
// has a new one).
func (env *Env) EdgeKex(i int) *tlskex.Monitor { return env.edges[i].Assembled().Edge.TLSKex() }
