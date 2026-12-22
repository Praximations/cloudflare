package control

import (
	"context"
	"fmt"
	"slices"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// tunnelKeyWarnings names, for ConfigStatus, the config signing keys that
// are also registered as a connector key: whoever has that connector's key
// file can sign configs. AddTunnelKey refuses them, but a key can become a
// signing key after it was registered.
func (s *Service) tunnelKeyWarnings(ctx context.Context) []string {
	signing := s.signer.keyIDs()
	if len(signing) == 0 {
		return nil
	}
	on := map[string]int{}
	first := map[string]string{}
	err := s.store.View(ctx, func(tx store.Tx) error {
		tunnels, err := store.List[*model.Tunnel](tx, model.KindTunnel, "")
		for _, t := range tunnels {
			for _, k := range t.Keys {
				if slices.Contains(signing, k.ID) {
					if on[k.ID]++; on[k.ID] == 1 {
						first[k.ID] = t.ID
					}
				}
			}
		}
		return err
	})
	if err != nil {
		return []string{truncate("tunnel keys not checked: "+err.Error(), maxLastErrorLen)}
	}
	var out []string
	for _, id := range signing {
		if n := on[id]; n > 0 {
			more := ""
			if n > 1 {
				more = fmt.Sprintf(" and %d more", n-1)
			}
			out = append(out, truncate(fmt.Sprintf("tunnel_key_signs_configs: config signing key %s is also a connector key of tunnel %s%s: "+
				"whoever has the connector's key file can sign configs for every edge; give the connector a key of its own and replace the signing key", id, first[id], more), maxLastErrorLen))
		}
	}
	return out
}
