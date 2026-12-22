package edge

import (
	"maps"
	"slices"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// maxTunnelAuthBytes bounds the encoding of Status.TunnelAuth, like
// maxTunnelsBytes for Status.Tunnels: 1000 tunnels, the most a control
// plane has, take about 80 KiB.
const maxTunnelAuthBytes = 128 << 10

// tunnelAuthOptions adds to the tunnel registry's options the keys that must
// not authenticate a connector and the hooks behind the metrics of connector
// authentication. Every series exists from the start, so that its first
// increase is seen.
func (e *Edge) tunnelAuthOptions(o tunnel.Options) tunnel.Options {
	o.ConfigKeys = e.o.TrustedKeys
	methods := tunnel.AuthMethods()
	ok := e.reg.Counter("edge_tunnel_auth_total",
		"Tunnel connector hellos authenticated, by method: secret, secret_previous (the one before the last rotation, in its grace) or key.", "method")
	failed := e.reg.Counter("edge_tunnel_auth_failures_total",
		"Tunnel connector hellos refused after the TLS handshake, by reason.", "reason")
	live := e.reg.Gauge("edge_tunnel_connections",
		"Live tunnel connections by what they authenticated with, as the current config sees it (secret_previous: they are detached when the grace ends).", "auth")
	for _, m := range methods {
		ok.With(m)
		live.With(m).Set(0)
	}
	for _, r := range tunnel.AuthFailureReasons() {
		failed.With(r)
	}
	o.OnAuth = func(method string) { ok.With(method).Inc() }
	o.OnAuthFailure = func(reason string) { failed.With(reason).Inc() }
	o.OnConnections = func(c tunnel.AuthCounts) {
		live.With(tunnel.AuthSecret).Set(float64(c.Secret))
		live.With(tunnel.AuthSecretPrevious).Set(float64(c.SecretPrevious))
		live.With(tunnel.AuthKey).Set(float64(c.Key))
	}
	return o
}

// tunnelAuthStatus returns Status.TunnelAuth, sorted by tunnel ID, and
// whether it was cut to its bounds.
func (e *Edge) tunnelAuthStatus() ([]configsync.TunnelAuthCount, bool) {
	return boundTunnelAuth(e.tunnels.ConnectedByAuth(), maxTunnels, maxTunnelAuthBytes)
}

// boundTunnelAuth is boundList for Status.TunnelAuth.
func boundTunnelAuth(m map[string]tunnel.AuthCounts, n, budget int) ([]configsync.TunnelAuthCount, bool) {
	if len(m) == 0 {
		return nil, false
	}
	// The members besides the ID, with counts of up to 7 digits (a tunnel
	// has at most MaxConnsPerTunnel connections), and a comma.
	const perEntry = len(`{"id":,"secret":1234567,"secret_previous":1234567,"key":1234567},`)
	out := make([]configsync.TunnelAuthCount, 0, min(len(m), n))
	budget -= 2 // brackets
	for _, id := range slices.Sorted(maps.Keys(m)) {
		budget -= perEntry + jsonStringLen(id)
		if len(out) == n || budget < 0 || len(id) > maxStatusEntryLen {
			return out, true
		}
		c := m[id]
		out = append(out, configsync.TunnelAuthCount{ID: id, Secret: c.Secret, SecretPrevious: c.SecretPrevious, Key: c.Key})
	}
	return out, false
}

// summarizeTunnel is t in /debug/config: how it authenticates, without the
// digests and keys its config entry carries.
func summarizeTunnel(t edgeconfig.Tunnel) tunnelSummary {
	s := tunnelSummary{ID: t.ID, Name: t.DisplayName()}
	a, err := t.Auth()
	switch {
	case err != nil:
		s.Auth = "unreadable" // the edge refuses its connectors
	case a.Mode != edgeconfig.TunnelAuthSecret:
		s.Auth = a.Mode
	}
	s.Keys = len(a.Keys)
	if a.PreviousSecretSHA256 != "" && !a.PreviousSecretExpiresAt.IsZero() {
		until := a.PreviousSecretExpiresAt
		s.PreviousSecretExpiresAt = &until
	}
	return s
}
