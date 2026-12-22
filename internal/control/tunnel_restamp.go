package control

import (
	"slices"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// restampTunnels is the part of renumberLatest that concerns tunnels. A
// control plane built before tunnels had keys, auth modes and secret graces
// may have run in between (a rollback): what it compiled leaves them out, so
// the edges refuse connectors that need them. An edge never fetches a
// revision number again that it runs, so compiling the same revision anew
// would not reach it.
//
// The rollout state file says whether that may be the case
// (rolloutFile.Compiler). Then every tunnel that carries such a setting is
// written again in tx, unchanged; its new revision makes GET show the edges
// that do not run it yet (TunnelConnections.PendingEdges). A tunnel that
// saved, the state file's config, carries as this build compiles it is left
// alone when that config is the store's latest revision (no older one was
// compiled since). It returns the tunnels' IDs.
//
// Settings other than tunnels' are not published again: a restart does not
// roll out what a changed flag compiles to (zone_hsts.go), and a platform
// secret rotation begins its phase anew by itself (secretsTick).
func (s *Service) restampTunnels(tx store.Tx, saved *edgeconfig.Config) ([]string, error) {
	if !s.rollout.otherCompiler.Load() {
		return nil, nil
	}
	tunnels, err := store.List[*model.Tunnel](tx, model.KindTunnel, "")
	if err != nil {
		return nil, err
	}
	var ids []string
	current := saved != nil && saved.Epoch == s.store.Epoch() && saved.Rev+1 == uint64(tx.Rev())
	now := s.now()
	for _, t := range tunnels {
		entry, extended := compile.TunnelEntry(t, now)
		if !extended || current && slices.ContainsFunc(saved.Tunnels, func(e edgeconfig.Tunnel) bool { return e == entry }) {
			continue
		}
		if err := store.Update(tx, model.KindTunnel, t); err != nil {
			return nil, err
		}
		ids = append(ids, t.ID)
	}
	return ids, nil
}
