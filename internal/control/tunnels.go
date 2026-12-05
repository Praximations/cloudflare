package control

import (
	"context"
	"fmt"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// TunnelRequest is the input of CreateTunnel.
type TunnelRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// CreateTunnel creates a tunnel. It returns the tunnel without its secret
// hash and the connector secret, which is not stored and cannot be shown
// again. Names are unique.
func (s *Service) CreateTunnel(ctx context.Context, req TunnelRequest) (*model.Tunnel, string, model.Rev, error) {
	secret, err := newClientSecret()
	if err != nil {
		return nil, "", 0, err
	}
	t := &model.Tunnel{
		Meta:         model.Meta{ID: model.NewID(model.PrefixTunnel)},
		Name:         req.Name,
		Description:  req.Description,
		SecretSHA256: sha256Hex(secret),
	}
	t.Normalize()
	if err := t.Validate(); err != nil {
		return nil, "", 0, err
	}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		all, err := store.List[*model.Tunnel](tx, model.KindTunnel, "")
		if err != nil {
			return err
		}
		if len(all) >= model.MaxTunnels {
			return model.Invalid("", "there are already %d tunnels (the limit)", model.MaxTunnels)
		}
		for _, o := range all {
			if o.Name == t.Name {
				return fmt.Errorf("%w: a tunnel named %q exists (%s)", store.ErrExists, t.Name, o.ID)
			}
		}
		return store.Create(tx, model.KindTunnel, t)
	})
	if err != nil {
		return nil, "", 0, err
	}
	s.log.Info("tunnel created", "tunnel_id", t.ID, "name", t.Name)
	return t.Redacted(), secret, rev, nil
}

// GetTunnel returns tunnel id without its secret hash.
func (s *Service) GetTunnel(ctx context.Context, id string) (*model.Tunnel, error) {
	var out *model.Tunnel
	err := s.store.View(ctx, func(tx store.Tx) error {
		t, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err == nil {
			out = t.Redacted()
		}
		return err
	})
	return out, err
}

// ListTunnels returns every tunnel without secret hashes, ordered by ID.
func (s *Service) ListTunnels(ctx context.Context) ([]*model.Tunnel, error) {
	var out []*model.Tunnel
	err := s.store.View(ctx, func(tx store.Tx) error {
		all, err := store.List[*model.Tunnel](tx, model.KindTunnel, "")
		if err != nil {
			return err
		}
		out = make([]*model.Tunnel, len(all))
		for i, t := range all {
			out[i] = t.Redacted()
		}
		return nil
	})
	return out, err
}

// RotateTunnelSecret replaces the connector secret of tunnel id and returns
// the new secret (shown once). Connectors using the old secret are refused
// once the change reaches the edges. version is the expected version (0 =
// unconditional).
func (s *Service) RotateTunnelSecret(ctx context.Context, id string, version uint64) (*model.Tunnel, string, model.Rev, error) {
	secret, err := newClientSecret()
	if err != nil {
		return nil, "", 0, err
	}
	var out *model.Tunnel
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		t, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, t.Version); err != nil {
			return err
		}
		t.SecretSHA256 = sha256Hex(secret)
		if err := store.Update(tx, model.KindTunnel, t); err != nil {
			return err
		}
		out = t.Redacted()
		return nil
	})
	if err != nil {
		return nil, "", 0, err
	}
	s.log.Info("tunnel secret rotated", "tunnel_id", id)
	return out, secret, rev, nil
}

// DeleteTunnel deletes tunnel id. version is the expected version (0 =
// unconditional). A tunnel that a pool origin addresses as "tunnel:<id>"
// is ErrInUse.
func (s *Service) DeleteTunnel(ctx context.Context, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		t, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, t.Version); err != nil {
			return err
		}
		pools, err := store.List[*model.Pool](tx, model.KindPool, "")
		if err != nil {
			return err
		}
		for _, p := range pools {
			for _, o := range p.Origins {
				if ref, ok := model.TunnelRef(o.Address); ok && ref == id {
					return fmt.Errorf("%w: tunnel %s is the origin %s of pool %s", ErrInUse, id, o.Name, p.ID)
				}
			}
		}
		return store.Delete(tx, model.KindTunnel, id, t.Version)
	})
}

// checkPoolTunnels checks that every "tunnel:<id>" origin of p names an
// existing tunnel (pools.go calls it on every pool write).
func checkPoolTunnels(tx store.Tx, p *model.Pool) error {
	var ids map[string]bool
	ve := &model.ValidationError{}
	for i, o := range p.Origins {
		ref, ok := model.TunnelRef(o.Address)
		if !ok {
			continue
		}
		if ids == nil {
			var err error
			if ids, err = tunnelIDs(tx); err != nil {
				return err
			}
		}
		if !ids[ref] {
			ve.Add(fmt.Sprintf("origins[%d].address", i), "unknown tunnel %q", strings.TrimPrefix(o.Address, model.TunnelPrefix))
		}
	}
	return ve.Err()
}

// tunnelIDs returns the IDs of every tunnel (without decoding them).
func tunnelIDs(tx store.Tx) (map[string]bool, error) {
	docs, err := tx.List(model.KindTunnel, "")
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(docs))
	for _, d := range docs {
		out[d.ID] = true
	}
	return out, nil
}
