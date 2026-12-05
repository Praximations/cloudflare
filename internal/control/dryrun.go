package control

import (
	"errors"
	"maps"
	"slices"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// dryRunZone compiles zone z from the transaction's view of its own records,
// routes, the pools those routes reference and its challenges. Proxied
// CNAMEs pointing into other zones are not followed; use dryRunRecords when
// a write can change what they resolve to.
func (s *Service) dryRunZone(tx store.Tx, z *model.Zone) error {
	recs, err := store.List[*model.Record](tx, model.KindRecord, z.ID)
	if err != nil {
		return err
	}
	return s.compileZone(tx, z, recs)
}

// dryRunRecords is the dry run after a write to an A, AAAA or CNAME record
// of zone z. Such a write can change, lengthen or loop the proxied CNAME
// chains of any zone, so it compiles z against every zone's records, and
// then every other zone that holds proxied CNAMEs (without its routes, which
// the write cannot affect). This is what keeps a cross-zone CNAME loop from
// ever reaching the publisher.
func (s *Service) dryRunRecords(tx store.Tx, z *model.Zone) error {
	all, err := store.List[*model.Record](tx, model.KindRecord, "")
	if err != nil {
		return err
	}
	if err := s.compileZone(tx, z, all); err != nil {
		return err
	}
	chained := make(map[string]bool)
	for _, r := range all {
		if r.Proxied && r.Type == model.TypeCNAME && r.ZoneID != z.ID {
			chained[r.ZoneID] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(chained)) {
		other, err := getZone(tx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue // orphaned records are not compiled
		}
		if err != nil {
			return err
		}
		if _, _, err := compile.CompileZone(s.platform, other, all, nil, nil, nil, s.now()); err != nil {
			return compileError(err)
		}
	}
	return nil
}

// compileZone runs compile.CompileZoneWith for z with recs and the zone's
// routes, pools, challenges and feature objects (rulesets, access, service
// tokens, purges, list kinds, tunnels) as seen by tx.
func (s *Service) compileZone(tx store.Tx, z *model.Zone, recs []*model.Record) error {
	_, _, err := s.compileZoneWith(tx, z, recs)
	return err
}

// compileZoneWith is compileZone returning the compiled zone and the
// feature input it was compiled with. A nil recs means the zone's own
// records.
func (s *Service) compileZoneWith(tx store.Tx, z *model.Zone, recs []*model.Record) (edgeconfig.Zone, compile.ZoneFeatures, error) {
	var err error
	if recs == nil {
		if recs, err = store.List[*model.Record](tx, model.KindRecord, z.ID); err != nil {
			return edgeconfig.Zone{}, compile.ZoneFeatures{}, err
		}
	}
	routes, err := store.List[*model.Route](tx, model.KindRoute, z.ID)
	if err != nil {
		return edgeconfig.Zone{}, compile.ZoneFeatures{}, err
	}
	pools, err := routePools(tx, routes)
	if err != nil {
		return edgeconfig.Zone{}, compile.ZoneFeatures{}, err
	}
	chs, err := store.List[*model.Challenge](tx, model.KindChallenge, z.ID)
	if err != nil {
		return edgeconfig.Zone{}, compile.ZoneFeatures{}, err
	}
	f, err := zoneFeatures(tx, z)
	if err != nil {
		return edgeconfig.Zone{}, compile.ZoneFeatures{}, err
	}
	cz, _, err := compile.CompileZoneWith(s.platform, z, recs, routes, pools, chs, s.now(), f)
	if err != nil {
		return edgeconfig.Zone{}, compile.ZoneFeatures{}, compileError(err)
	}
	return cz, f, nil
}

// routePools loads every pool referenced by routes. A missing pool is a
// validation error.
func routePools(tx store.Tx, routes []*model.Route) (map[string]*model.Pool, error) {
	pools := make(map[string]*model.Pool)
	for _, r := range routes {
		for _, id := range r.Pools {
			if _, ok := pools[id]; ok {
				continue
			}
			p, err := store.Get[*model.Pool](tx, model.KindPool, id)
			if err != nil {
				return nil, poolRefError(err, "pools", id)
			}
			pools[id] = p
		}
	}
	return pools, nil
}

// poolRefError turns a failed pool lookup into a validation error on field.
func poolRefError(err error, field, id string) error {
	if errors.Is(err, store.ErrNotFound) {
		return model.Invalid(field, "unknown pool %q", id)
	}
	return err
}

// compileError reports a failed dry run as a validation error.
func compileError(err error) error {
	return model.Invalid("", "the configuration would not compile: %v", err)
}
