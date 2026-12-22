package compile

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// compileTunnel returns the config entry of t at now. A tunnel on its
// secret alone compiles to what it did before tunnels had authentication
// modes; everything else travels in an extension every former edge accepts
// (edgeconfig.Tunnel.SetAuth):
//
//   - on auth "key" the entry's secret_sha256 is the stored
//     model.NoTunnelSecret, which no secret matches on any edge;
//   - the previous secret ships only while its grace lasts, so any config
//     compiled after the end revokes it on every edge, whatever their
//     clocks say (edges also end the grace themselves);
//   - keys ship only in the modes that use them, and a stored key that
//     cannot be read is left out (TunnelKeyEntry): fewer keys is the
//     stricter config, and failing would stop every other change from being
//     published.
func compileTunnel(t *model.Tunnel, now time.Time) edgeconfig.Tunnel {
	out := edgeconfig.Tunnel{ID: t.ID, Name: t.Name, SecretSHA256: t.SecretSHA256}
	a := edgeconfig.TunnelAuth{Mode: t.AuthMode()}
	if t.InGrace(now) {
		a.PreviousSecretSHA256, a.PreviousSecretExpiresAt = t.PreviousSecretSHA256, t.PreviousSecretExpiresAt.UTC()
	}
	if a.Mode != edgeconfig.TunnelAuthSecret {
		for _, k := range t.Keys {
			if e, err := TunnelKeyEntry(k); err == nil {
				a.Keys = append(a.Keys, e)
			}
		}
	}
	if err := out.SetAuth(a); err != nil { // Validate bounds the mode and the keys
		out.SecretSHA256 = edgeconfig.NoTunnelSecret // no connector gets in
	}
	return out
}

// TunnelEntry returns the config entry of t at now, as Compile publishes it.
// extended reports that it differs from what a build without tunnel
// authentication modes compiles from the same record: it carries an auth
// mode, keys or a previous secret's grace.
func TunnelEntry(t *model.Tunnel, now time.Time) (entry edgeconfig.Tunnel, extended bool) {
	entry = compileTunnel(t, now)
	return entry, entry != edgeconfig.Tunnel{ID: t.ID, Name: t.Name, SecretSHA256: t.SecretSHA256}
}

// TunnelKeyEntry returns the config entry of a registered key. An error
// says why the key is not published: its stored public key is not a usable
// key of its algorithm and ID. (The control plane checks a key when it is
// registered; this is a damaged record.)
func TunnelKeyEntry(k model.TunnelKey) (edgeconfig.TunnelKey, error) {
	pub, err := edgeconfig.ParseTunnelKeyPEM([]byte(k.PublicKeyPEM))
	if err != nil {
		return edgeconfig.TunnelKey{}, err
	}
	e, err := edgeconfig.NewTunnelKey(pub)
	if err != nil {
		return edgeconfig.TunnelKey{}, err
	}
	if e.ID != k.ID || e.Alg != k.Alg {
		return edgeconfig.TunnelKey{}, fmt.Errorf("the stored key is %s %s", e.Alg, e.ID)
	}
	return e, nil
}

// checkTunnelRefs checks that every "tunnel:<id>" origin of the zone's
// compiled pools names an existing tunnel. Without a tunnel set
// (CompileZone) nothing is checked.
func (zc *zoneCompiler) checkTunnelRefs(pools map[string]edgeconfig.Pool) error {
	if zc.features.Tunnels == nil {
		return nil
	}
	for _, id := range slices.Sorted(maps.Keys(pools)) {
		for _, o := range pools[id].Origins {
			if tid, ok := model.TunnelRef(o.Address); ok && !zc.features.Tunnels[tid] {
				return zc.errorf("pool %s origin %s: unknown tunnel %q", id, o.Name, tid)
			}
		}
	}
	return nil
}
