package compile

import (
	"maps"
	"slices"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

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
