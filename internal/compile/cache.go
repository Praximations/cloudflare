package compile

import (
	"slices"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// compileCache returns the zone's cache configuration, or nil when caching
// is off. Purges come from the zone's PurgeState after retention is
// applied at the compile time (dropped purges are folded into
// PurgedBefore; see model.PurgeState.Pruned).
func (zc *zoneCompiler) compileCache(s model.ZoneSettings) (*edgeconfig.Cache, error) {
	if !s.Cache.Enabled {
		return nil, nil
	}
	c := &edgeconfig.Cache{
		MaxObjectSize:        s.Cache.MaxObjectSize,
		QueryString:          s.Cache.QueryString,
		StaleWhileRevalidate: edgeconfig.Duration(s.Cache.StaleWhileRevalidate),
		StaleIfError:         edgeconfig.Duration(s.Cache.StaleIfError),
	}
	var state *model.PurgeState
	for _, ps := range zc.features.PurgeStates {
		if ps == nil || ps.ZoneID != zc.zone.ID {
			continue
		}
		if state != nil {
			return nil, zc.errorf("more than one purge state (%s, %s)", state.ID, ps.ID)
		}
		state = ps
	}
	if state == nil {
		return c, nil
	}
	if err := state.Validate(); err != nil {
		return nil, zc.errorf("purge state: %w", err)
	}
	pruned := state.Pruned(zc.now)
	c.PurgedBefore = pruned.PurgedBefore
	for _, p := range pruned.Purges {
		c.Purges = append(c.Purges, edgeconfig.Purge{Kind: p.Kind, Values: slices.Clone(p.Values), At: p.At})
	}
	return c, nil
}
