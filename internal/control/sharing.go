package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// Sharing of global lists and pools with zones (model.List.Zones,
// model.Pool.Zones; the API side: docs/ARCHITECTURE.md §7).
//
// A call made for a token limited to zones (WithZoneScope) sees a list or
// pool from its zone only if the object is shared with that zone:
//   - PutRuleset compiles the new rules with the lists shared with the
//     zone, plus the lists the phase's stored rules already reference (an
//     operator's rule stays editable), so a rule naming any other list
//     fails exactly as a rule naming a list that does not exist ("unknown
//     list $name"), on the same lookups;
//   - CreateRoute and UpdateRoute answer a pool not shared with the zone
//     exactly as a pool that does not exist ("unknown pool"), except the
//     pools the updated route already uses;
//   - TestRules evaluates a rule naming a list not shared with the zone as
//     a rule naming an unknown list: result unknown, with the compiler's
//     error, whatever the sample request.
//
// Calls without WithZoneScope (global tokens, the platform itself) are not
// limited. New lists and pools are shared with no zone unless the write
// names zones. Unsharing a list or pool from a zone whose stored rules or
// routes use it is refused (ErrInUse, naming the zones), so a zone keeps
// every list and pool its configuration uses. Objects stored by an
// earlier version (Zones nil) are shared at start with the zones whose
// stored rules or routes use them (shareStoredObjects).

type zoneScopeKey struct{}

// WithZoneScope returns ctx marked as the context of a call made for a
// token limited to zones (the API marks the calls of viewers with zones
// and of editors): lists and pools are then visible from a zone only where
// shared with it.
func WithZoneScope(ctx context.Context) context.Context {
	return context.WithValue(ctx, zoneScopeKey{}, true)
}

// zoneScoped reports whether ctx is marked by WithZoneScope.
func zoneScoped(ctx context.Context) bool {
	v, _ := ctx.Value(zoneScopeKey{}).(bool)
	return v
}

// maxDroppedNamed bounds the zones an unsharing refusal names.
const maxDroppedNamed = 10

// SetListSharing replaces the sharing of list id with zones (zone IDs,
// [model.ShareAllZones] for every zone, or empty for none). version is the
// expected list version (0 = unconditional). A zone added by name must
// exist. Leaving out a zone the list is shared with while that zone's
// stored rules reference the list is ErrInUse. The result's UsedBy are the
// rules referencing the list; nothing is compiled (sharing does not reach
// the edges).
func (s *Service) SetListSharing(ctx context.Context, id string, zones []string, version uint64) (*ListResult, error) {
	zones, err := checkShareValue(zones)
	if err != nil {
		return nil, err
	}
	res := &ListResult{}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.List](tx, model.KindList, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		kinds, err := listKinds(tx)
		if err != nil {
			return err
		}
		uses, err := listUses(tx, cur.Name, kinds)
		if err != nil {
			return err
		}
		nl := cloneList(cur)
		if nl.Zones, err = nextShare(tx, cur.Zones, zones, listUseZones(uses), "list $"+cur.Name+" is referenced by the rules of"); err != nil {
			return err
		}
		res.List, res.UsedBy = nl, uses
		if slices.Equal(cur.Zones, nl.Zones) {
			return nil
		}
		return store.Update(tx, model.KindList, nl)
	})
	return finishListWrite(s, res, rev, err)
}

// SetPoolSharing replaces the sharing of pool id, as SetListSharing does
// for lists: leaving out a zone the pool is shared with while that zone's
// routes use the pool is ErrInUse.
func (s *Service) SetPoolSharing(ctx context.Context, id string, zones []string, version uint64) (*model.Pool, model.Rev, error) {
	zones, err := checkShareValue(zones)
	if err != nil {
		return nil, 0, err
	}
	var out *model.Pool
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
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
		pl := clonePool(cur)
		if pl.Zones, err = nextShare(tx, cur.Zones, zones, routeZones(routes), poolWhat(cur)); err != nil {
			return err
		}
		out = pl
		if slices.Equal(cur.Zones, pl.Zones) {
			return nil
		}
		return store.Update(tx, model.KindPool, pl)
	})
	if err != nil {
		return nil, 0, err
	}
	return out, rev, nil
}

// checkShareValue normalises and validates the zones of a sharing write.
func checkShareValue(zones []string) ([]string, error) {
	if zones == nil {
		return nil, model.Invalid("zones", "required: zone IDs, [%q] for every zone, or [] for none", model.ShareAllZones)
	}
	zones = model.NormalizeShareZones(zones)
	return zones, model.ValidateShareZones(zones)
}

// poolWhat names pool p in an unsharing refusal.
func poolWhat(p *model.Pool) string {
	return fmt.Sprintf("pool %s (%s) is used by the routes of", p.ID, p.Name)
}

// nextShare returns the sharing an object written with sharing next keeps:
//   - next nil (not given): cur; for an object stored by an earlier version
//     (cur nil too), the zones of users that exist, as at start;
//   - otherwise next, normalised and validated by the caller. A zone ID it
//     adds to cur must name a zone (validation error). Leaving out a zone
//     of users that cur shares the object with is ErrInUse: "what zone(s)
//     ..., which the new sharing leaves out". A zone of users that cur does
//     not share it with (a reference an unlimited token made) is not.
//
// users are the zones whose stored rules or routes use the object; cur nil
// counts as shared with them.
func nextShare(tx store.Tx, cur, next, users []string, what string) ([]string, error) {
	if next == nil {
		if cur != nil {
			return cur, nil
		}
		return existingZones(tx, users)
	}
	ve := &model.ValidationError{}
	for i, z := range next {
		if z == model.ShareAllZones || slices.Contains(cur, z) {
			continue
		}
		if _, err := getZone(tx, z); errors.Is(err, store.ErrNotFound) {
			ve.Add(fmt.Sprintf("zones[%d]", i), "unknown zone %q", z)
		} else if err != nil {
			return nil, err
		}
	}
	if err := ve.Err(); err != nil {
		return nil, err
	}
	var dropped []string
	for _, z := range users {
		if (cur == nil || model.SharedWith(cur, z)) && !model.SharedWith(next, z) {
			dropped = append(dropped, z)
		}
	}
	if len(dropped) == 0 {
		return next, nil
	}
	return nil, droppedZonesError(tx, what, dropped)
}

// droppedZonesError is the ErrInUse of an unsharing: it names the zones
// (ID and name, at most maxDroppedNamed). Only callers that may change
// sharing (global writes) see it.
func droppedZonesError(tx store.Tx, what string, dropped []string) error {
	names := make([]string, 0, min(len(dropped), maxDroppedNamed))
	for _, id := range dropped[:min(len(dropped), maxDroppedNamed)] {
		if z, err := getZone(tx, id); err == nil {
			names = append(names, fmt.Sprintf("%s (%s)", id, z.Name))
		} else {
			names = append(names, id)
		}
	}
	list := strings.Join(names, ", ")
	if more := len(dropped) - len(names); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	noun := "zone"
	if len(dropped) > 1 {
		noun = "zones"
	}
	return fmt.Errorf("%w: %s %s %s, which the new sharing leaves out; remove those references first, or keep sharing with the %s",
		ErrInUse, what, noun, list, noun)
}

// existingZones returns the zones of ids that exist, sorted and unique
// (never nil).
func existingZones(tx store.Tx, ids []string) ([]string, error) {
	out := []string{}
	for _, id := range ids {
		if _, err := getZone(tx, id); errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// listUseZones returns the zones of uses, sorted and unique.
func listUseZones(uses []ListUse) []string {
	out := make([]string, 0, len(uses))
	for _, u := range uses {
		out = append(out, u.ZoneID)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// routeZones returns the zones of routes, sorted and unique.
func routeZones(routes []*model.Route) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.ZoneID)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// legacyListZones returns the sharing of a list stored by an earlier
// version (Zones nil) as the start would set it: the existing zones whose
// rules reference it.
func legacyListZones(tx store.Tx, name string) ([]string, error) {
	kinds, err := listKinds(tx)
	if err != nil {
		return nil, err
	}
	uses, err := listUses(tx, name, kinds)
	if err != nil {
		return nil, err
	}
	return existingZones(tx, listUseZones(uses))
}

// ruleListKinds returns the list kinds (name -> kind) a ruleset write in
// zone zoneID checks rules and stored (the phase's stored rules) against:
// every list (listKindsFor), or for a zone-scoped call (WithZoneScope) the
// lists shared with the zone plus those the stored rules reference (their
// names are the zone's own configuration). A list outside them is unknown
// to the write, and the lookups are the same whether a named list exists
// or not. nil when no expression mentions "$".
func ruleListKinds(ctx context.Context, tx store.Tx, zoneID string, rules, stored []model.Rule) (map[string]string, error) {
	all := slices.Concat(rules, stored)
	if !zoneScoped(ctx) {
		return listKindsFor(tx, all)
	}
	if !slices.ContainsFunc(all, func(r model.Rule) bool { return strings.Contains(r.Expression, "$") }) {
		return nil, nil
	}
	heads, err := readListShares(tx)
	if err != nil {
		return nil, err
	}
	every := headerKinds(heads)
	out := make(map[string]string, len(heads))
	for _, h := range heads {
		if model.SharedWith(h.Zones, zoneID) {
			out[h.Name] = h.Kind
		}
	}
	for _, r := range stored {
		if !strings.Contains(r.Expression, "$") {
			continue
		}
		prog, err := policy.Compile(r.Expression, policy.Options{Lists: every, Stored: true})
		if err != nil {
			continue // fails the write as it does for an unlimited token
		}
		for _, n := range prog.Lists() {
			out[n] = every[n]
		}
	}
	return out, nil
}

// sharedListKinds returns the entries of kinds (name -> kind) whose lists
// are shared with zone zoneID; nil when kinds is nil.
func sharedListKinds(tx store.Tx, zoneID string, kinds map[string]string) (map[string]string, error) {
	if kinds == nil {
		return nil, nil
	}
	heads, err := readListShares(tx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(kinds))
	for _, h := range heads {
		if _, ok := kinds[h.Name]; ok && model.SharedWith(h.Zones, zoneID) {
			out[h.Name] = h.Kind
		}
	}
	return out, nil
}

// poolVisible reports whether a route of zone zoneID written by the call
// of ctx may use pool p: always, unless the call is zone-scoped; then only
// if p is shared with the zone or kept is a pool the route already uses.
func poolVisible(ctx context.Context, p *model.Pool, zoneID string, kept []string) bool {
	return !zoneScoped(ctx) || model.SharedWith(p.Zones, zoneID) || slices.Contains(kept, p.ID)
}

// sharedObject is a list or pool shareStoredObjects shared.
type sharedObject struct {
	kind, id, name string
	zones          []string
}

// shareStoredObjects shares every list and pool stored by an earlier
// version (Zones nil: the field did not exist) with the existing zones
// whose stored rules (lists) or routes (pools) use it, and logs one INFO
// line per object, so that every rule and route a zone-scoped token could
// write before keeps working. Stored rules and routes are not changed. New
// calls it before the service is used; with nothing to share it writes
// nothing.
func (s *Service) shareStoredObjects(ctx context.Context) error {
	var done []sharedObject
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		done = done[:0]
		heads, err := readListShares(tx)
		if err != nil {
			return err
		}
		kinds := headerKinds(heads)
		for _, h := range heads {
			if h.Zones != nil {
				continue
			}
			l, err := store.Get[*model.List](tx, model.KindList, h.ID)
			if err != nil {
				return err
			}
			uses, err := listUses(tx, l.Name, kinds)
			if err != nil {
				return err
			}
			if l.Zones, err = existingZones(tx, listUseZones(uses)); err != nil {
				return err
			}
			if err := store.Update(tx, model.KindList, l); err != nil {
				return err
			}
			done = append(done, sharedObject{"list", l.ID, l.Name, l.Zones})
		}
		pools, err := store.List[*model.Pool](tx, model.KindPool, "")
		if err != nil {
			return err
		}
		for _, p := range pools {
			if p.Zones != nil {
				continue
			}
			routes, err := poolRoutes(tx, p.ID)
			if err != nil {
				return err
			}
			if p.Zones, err = existingZones(tx, routeZones(routes)); err != nil {
				return err
			}
			if err := store.Update(tx, model.KindPool, p); err != nil {
				return err
			}
			done = append(done, sharedObject{"pool", p.ID, p.Name, p.Zones})
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("control: share the lists and pools of an earlier version with their zones: %w", err)
	}
	for _, o := range done {
		uses := "rules reference"
		if o.kind == "pool" {
			uses = "routes use"
		}
		s.log.Info(o.kind+" stored by an earlier version shared with the zones whose "+uses+" it", o.kind, o.id, "name", o.name, "zones", o.zones)
	}
	return nil
}
