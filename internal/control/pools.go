package control

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// OriginHealth is the health of one pool origin as reported by live edges.
type OriginHealth struct {
	Name string `json:"name"`
	// Key is the origin's stable key in compiled configs ("<pool>/<origin>").
	Key     string `json:"key"`
	Healthy bool   `json:"healthy"` // no live edge reports it unhealthy
	// UnhealthyOn lists the live edges that report the origin unhealthy.
	UnhealthyOn []string `json:"unhealthy_on"`
}

// CreatePool creates pool p. Its Meta is ignored. An origin no edge will
// ever dial is refused (origins.go); PoolWarnings lists those the edges
// refuse by default. It is shared with the zones p.Zones names (sharing.go;
// each must exist), with none when nil.
func (s *Service) CreatePool(ctx context.Context, p *model.Pool) (*model.Pool, model.Rev, error) {
	if p == nil {
		return nil, 0, model.Invalid("", "pool is required")
	}
	id := model.NewID(model.PrefixPool)
	var out *model.Pool
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		pl := clonePool(p)
		pl.Meta = model.Meta{ID: id}
		if pl.Zones == nil {
			pl.Zones = []string{}
		}
		pl.Normalize()
		if err := pl.Validate(); err != nil {
			return err
		}
		var err error
		if pl.Zones, err = nextShare(tx, nil, pl.Zones, nil, ""); err != nil {
			return err
		}
		if err := s.checkPoolOrigins(pl); err != nil { // origins.go
			return err
		}
		if err := checkPoolTunnels(tx, pl); err != nil { // tunnels.go
			return err
		}
		if err := store.Create(tx, model.KindPool, pl); err != nil {
			return err
		}
		out = pl
		return nil
	})
	if err != nil {
		return nil, 0, model.ShareZoneErrorsAt(err, p.Zones)
	}
	return out, rev, nil
}

// GetPool returns pool id.
func (s *Service) GetPool(ctx context.Context, id string) (*model.Pool, error) {
	var out *model.Pool
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = store.Get[*model.Pool](tx, model.KindPool, id)
		return err
	})
	return out, err
}

// ListPools returns every pool, ordered by ID.
func (s *Service) ListPools(ctx context.Context) ([]*model.Pool, error) {
	var out []*model.Pool
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = store.List[*model.Pool](tx, model.KindPool, "")
		return err
	})
	return out, err
}

// UpdatePool replaces pool p.ID with p. p.Version is the expected version
// (0 = unconditional); other Meta fields are ignored. Every zone with a
// route using the pool must still compile. p.Zones nil keeps the pool's
// sharing; otherwise it replaces it as SetPoolSharing does (sharing.go).
func (s *Service) UpdatePool(ctx context.Context, p *model.Pool) (*model.Pool, model.Rev, error) {
	if p == nil {
		return nil, 0, model.Invalid("", "pool is required")
	}
	var out *model.Pool
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.Pool](tx, model.KindPool, p.ID)
		if err != nil {
			return err
		}
		if err := checkVersion(p.Version, cur.Version); err != nil {
			return err
		}
		pl := clonePool(p)
		pl.Meta = cur.Meta
		pl.Normalize()
		if err := pl.Validate(); err != nil {
			return err
		}
		if err := s.checkPoolOrigins(pl); err != nil { // origins.go
			return err
		}
		if err := checkPoolTunnels(tx, pl); err != nil { // tunnels.go
			return err
		}
		routes, err := poolRoutes(tx, pl.ID)
		if err != nil {
			return err
		}
		if pl.Zones, err = nextShare(tx, cur.Zones, pl.Zones, routeZones(routes), poolWhat(cur)); err != nil {
			return err
		}
		if err := store.Update(tx, model.KindPool, pl); err != nil {
			return err
		}
		if err := s.dryRunPoolUsers(tx, pl.ID); err != nil {
			return err
		}
		out = pl
		return nil
	})
	if err != nil {
		return nil, 0, model.ShareZoneErrorsAt(err, p.Zones)
	}
	return out, rev, nil
}

// dryRunPoolUsers dry-runs every zone with a route that references pool id.
func (s *Service) dryRunPoolUsers(tx store.Tx, id string) error {
	routes, err := poolRoutes(tx, id)
	if err != nil {
		return err
	}
	zoneIDs := make(map[string]bool)
	for _, r := range routes {
		zoneIDs[r.ZoneID] = true
	}
	for _, zid := range slices.Sorted(maps.Keys(zoneIDs)) {
		z, err := getZone(tx, zid)
		if err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
	}
	return nil
}

// DeletePool deletes pool id. version is the expected version (0 =
// unconditional). A pool still referenced by a route is ErrInUse.
func (s *Service) DeletePool(ctx context.Context, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.Pool](tx, model.KindPool, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		routes, err := poolRoutes(tx, id)
		if err != nil {
			return err
		}
		if len(routes) > 0 {
			return fmt.Errorf("%w: pool %s is used by route %s in zone %s", ErrInUse, id, routes[0].ID, routes[0].ZoneID)
		}
		return store.Delete(tx, model.KindPool, id, cur.Version)
	})
}

// poolRoutes returns the routes, in any zone, that reference pool id.
func poolRoutes(tx store.Tx, id string) ([]*model.Route, error) {
	all, err := store.List[*model.Route](tx, model.KindRoute, "")
	if err != nil {
		return nil, err
	}
	var out []*model.Route
	for _, r := range all {
		if slices.Contains(r.Pools, id) {
			out = append(out, r)
		}
	}
	return out, nil
}

// PoolHealth returns the health of every origin of pool id, from the
// unhealthy origin keys live edges report to the Hub.
func (s *Service) PoolHealth(ctx context.Context, id string) ([]OriginHealth, error) {
	p, err := s.GetPool(ctx, id)
	if err != nil {
		return nil, err
	}
	edges := s.hub.EdgesWithoutSummary()
	out := make([]OriginHealth, 0, len(p.Origins))
	for _, o := range p.Origins {
		h := OriginHealth{Name: o.Name, Key: p.ID + "/" + o.Name, UnhealthyOn: []string{}}
		for _, e := range edges {
			if e.Live && slices.Contains(e.Unhealthy, h.Key) {
				h.UnhealthyOn = append(h.UnhealthyOn, e.EdgeID)
			}
		}
		h.Healthy = len(h.UnhealthyOn) == 0
		out = append(out, h)
	}
	return out, nil
}

// clonePool returns a deep copy of p.
func clonePool(p *model.Pool) *model.Pool {
	cp := *p
	cp.Zones = slices.Clone(p.Zones)
	cp.Origins = slices.Clone(p.Origins)
	if p.HealthCheck != nil {
		hc := *p.HealthCheck
		cp.HealthCheck = &hc
	}
	if p.Outlier != nil {
		o := *p.Outlier
		cp.Outlier = &o
	}
	return &cp
}
