package control

import (
	"context"
	"fmt"
	"slices"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// CreateRoute adds rt to zone zoneID. Its Meta and ZoneID are ignored. The
// host must lie in the zone, every referenced pool must exist (for a
// zone-scoped call, be shared with the zone: sharing.go) and the zone must
// still compile.
func (s *Service) CreateRoute(ctx context.Context, zoneID string, rt *model.Route) (*model.Route, model.Rev, error) {
	if rt == nil {
		return nil, 0, model.Invalid("", "route is required")
	}
	id := model.NewID(model.PrefixRoute)
	var out *model.Route
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		r := cloneRoute(rt)
		r.Meta = model.Meta{ID: id}
		r.ZoneID = z.ID
		if err := prepareRoute(ctx, tx, z, r, nil); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindRoute, r); err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
		out = r
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	return out, rev, nil
}

// GetRoute returns route id of zone zoneID.
func (s *Service) GetRoute(ctx context.Context, zoneID, id string) (*model.Route, error) {
	var out *model.Route
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = getRoute(tx, zoneID, id)
		return err
	})
	return out, err
}

// ListRoutes returns the routes of zone zoneID, ordered by ID.
func (s *Service) ListRoutes(ctx context.Context, zoneID string) ([]*model.Route, error) {
	var out []*model.Route
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		var err error
		out, err = store.List[*model.Route](tx, model.KindRoute, zoneID)
		return err
	})
	return out, err
}

// UpdateRoute replaces route rt.ID of zone zoneID with rt. rt.Version is the
// expected version (0 = unconditional); other Meta fields and ZoneID are
// ignored. A zone-scoped call may keep the pools the route uses, and add
// only pools shared with the zone (sharing.go).
func (s *Service) UpdateRoute(ctx context.Context, zoneID string, rt *model.Route) (*model.Route, model.Rev, error) {
	if rt == nil {
		return nil, 0, model.Invalid("", "route is required")
	}
	var out *model.Route
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getRoute(tx, zoneID, rt.ID)
		if err != nil {
			return err
		}
		if err := checkVersion(rt.Version, cur.Version); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		r := cloneRoute(rt)
		r.Meta = cur.Meta
		r.ZoneID = z.ID
		if err := prepareRoute(ctx, tx, z, r, cur.Pools); err != nil {
			return err
		}
		if err := store.Update(tx, model.KindRoute, r); err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
		out = r
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	return out, rev, nil
}

// DeleteRoute deletes route id of zone zoneID. version is the expected
// version (0 = unconditional).
func (s *Service) DeleteRoute(ctx context.Context, zoneID, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getRoute(tx, zoneID, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		if err := store.Delete(tx, model.KindRoute, id, cur.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// getRoute loads route id and checks that it belongs to zone zoneID.
func getRoute(tx store.Tx, zoneID, id string) (*model.Route, error) {
	r, err := store.Get[*model.Route](tx, model.KindRoute, id)
	if err != nil {
		return nil, err
	}
	if r.ZoneID != zoneID {
		return nil, store.ErrNotFound
	}
	return r, nil
}

// prepareRoute normalises and validates r for zone z and checks that its
// host is in the zone and its pools exist. For a zone-scoped call a pool
// not shared with the zone, other than the pools kept (those the route
// already uses), is answered as a pool that does not exist, after the same
// lookup (sharing.go).
func prepareRoute(ctx context.Context, tx store.Tx, z *model.Zone, r *model.Route, kept []string) error {
	r.Normalize()
	if err := r.Validate(); err != nil {
		return err
	}
	if !model.InZone(r.Host, z.Name) {
		return model.Invalid("host", "%s is not inside zone %s", r.Host, z.Name)
	}
	for i, id := range r.Pools {
		p, err := store.Get[*model.Pool](tx, model.KindPool, id)
		if err == nil && !poolVisible(ctx, p, z.ID, kept) {
			err = store.ErrNotFound
		}
		if err != nil {
			return poolRefError(err, fmt.Sprintf("pools[%d]", i), id)
		}
	}
	return nil
}

// cloneRoute returns a copy of r that shares no memory with it.
func cloneRoute(r *model.Route) *model.Route {
	cp := *r
	cp.Pools = slices.Clone(r.Pools)
	return &cp
}
