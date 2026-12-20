package control

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// Sharing of global lists and pools with zones (model.List.Zones,
// model.Pool.Zones; the API side: docs/ARCHITECTURE.md §7).
//
// A call made for a token limited to zones (WithZoneScope) sees a list or
// pool from its zone only if the object is shared with that zone:
//   - PutRuleset compiles the rules it adds or changes with the lists
//     shared with the zone, so a rule naming any other list fails exactly
//     as a rule naming a list that does not exist ("unknown list $name"),
//     on the same lookups; a rule kept unchanged (ID and expression of a
//     stored rule: an operator's) keeps the lists it names
//     (validateRulesWrite);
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
	sent := zones
	zones, err := checkShareValue(zones)
	if err != nil {
		return nil, model.ShareZoneErrorsAt(err, sent)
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
	return finishListWrite(s, res, rev, model.ShareZoneErrorsAt(err, sent))
}

// SetPoolSharing replaces the sharing of pool id, as SetListSharing does
// for lists: leaving out a zone the pool is shared with while that zone's
// routes use the pool is ErrInUse.
func (s *Service) SetPoolSharing(ctx context.Context, id string, zones []string, version uint64) (*model.Pool, model.Rev, error) {
	sent := zones
	zones, err := checkShareValue(zones)
	if err != nil {
		return nil, 0, model.ShareZoneErrorsAt(err, sent)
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
		return nil, 0, model.ShareZoneErrorsAt(err, sent)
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
//     adds to cur must name a zone (validation error "zones[i]", i in
//     next: callers rename it with model.ShareZoneErrorsAt to the index
//     the request sent). Leaving out a zone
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

// validateRulesWrite checks a write of rules over stored (the phase's
// stored rules) in zone zoneID with compile.ValidateRulesUpdate, against
// the lists the call may use: every list, or for a zone-scoped call
// (WithZoneScope) the lists shared with the zone. A rule the write keeps
// unchanged (the ID and the expression of a stored rule) may also use the
// lists the stored rules reference, so an operator's rule naming a list
// not shared with the zone stays as it is while the rules around it change
// (the zone's tokens cannot change what it tests). A rule the write adds
// or changes sees only the shared lists: naming any other list fails
// exactly as naming a list that does not exist ("rule <id>: unknown list
// $name (line L, column C)"), and the answer is the one
// ValidateRulesUpdate gives when the kept rules see their lists and the
// other rules the shared ones. The lookups do not depend on the names the
// write uses, nor the work on whether a named list exists.
func validateRulesWrite(ctx context.Context, tx store.Tx, zoneID, phase string, stored, rules []model.Rule) error {
	all := slices.Concat(rules, stored)
	if !zoneScoped(ctx) {
		kinds, err := listKindsFor(tx, all)
		if err != nil {
			return err
		}
		_, err = compile.ValidateRulesUpdate(phase, stored, rules, kinds)
		return err
	}
	if !slices.ContainsFunc(all, namesList) {
		_, err := compile.ValidateRulesUpdate(phase, stored, rules, nil)
		return err
	}
	heads, err := readListShares(tx)
	if err != nil {
		return err
	}
	every := headerKinds(heads)
	shared := make(map[string]string, len(heads))
	for _, h := range heads {
		if model.SharedWith(h.Zones, zoneID) {
			shared[h.Name] = h.Kind
		}
	}
	// wide: the shared lists and those the stored rules reference (their
	// names are the zone's own configuration).
	wide := maps.Clone(shared)
	for _, r := range stored {
		if !namesList(r) {
			continue
		}
		prog, err := policy.Compile(r.Expression, policy.Options{Lists: every, Stored: true})
		if err != nil {
			continue // fails the write as it does for an unlimited token
		}
		for _, n := range prog.Lists() {
			wide[n] = every[n]
		}
	}
	if len(wide) == len(shared) {
		_, err := compile.ValidateRulesUpdate(phase, stored, rules, shared)
		return err
	}
	// Some stored rule names a list not shared with the zone. A rule the
	// write adds or changes whose expression checks differently with the
	// shared lists than with wide names one: it is checked with its
	// expression replaced by one that never compiles (so it counts for
	// nothing, as a rule naming an unknown list), and its expression error
	// is the one it has with the shared lists.
	var masked []model.Rule
	narrow := map[string]string{} // field -> expression error with the shared lists
	for i, r := range rules {
		if !namesList(r) || keptRule(stored, r) {
			continue
		}
		msg := ruleExpressionError(phase, r, shared)
		if msg == ruleExpressionError(phase, r, wide) {
			continue
		}
		if masked == nil {
			masked = slices.Clone(rules)
		}
		masked[i].Expression = neverCompiles
		narrow[ruleExpressionField(i)] = msg
	}
	if masked == nil {
		_, err := compile.ValidateRulesUpdate(phase, stored, rules, wide)
		return err
	}
	_, err = compile.ValidateRulesUpdate(phase, stored, masked, wide)
	var ve *model.ValidationError
	switch {
	case err == nil: // a masked rule never compiles
		return errors.New("control: a rule naming a list not shared with the zone was accepted")
	case !errors.As(err, &ve):
		return err
	}
	for i, fe := range ve.Errors {
		if msg, ok := narrow[fe.Field]; ok {
			ve.Errors[i].Message = msg
		}
	}
	return err
}

// neverCompiles is an expression policy.Compile always refuses.
const neverCompiles = "("

// namesList reports whether r's expression may name a list.
func namesList(r model.Rule) bool { return strings.Contains(r.Expression, "$") }

// keptRule reports whether r keeps the ID and the expression of a rule of
// stored.
func keptRule(stored []model.Rule, r model.Rule) bool {
	return slices.ContainsFunc(stored, func(s model.Rule) bool { return s.ID == r.ID && s.Expression == r.Expression })
}

// ruleExpressionField is the field of the expression of rules[i] in
// compile.ValidateRulesUpdate's errors.
func ruleExpressionField(i int) string { return fmt.Sprintf("rules[%d].expression", i) }

// ruleExpressionError returns the error compile.ValidateRulesUpdate
// reports for the expression of r, a rule a write adds or changes, with
// lists ("" if none).
func ruleExpressionError(phase string, r model.Rule, lists map[string]string) string {
	_, err := compile.ValidateRulesUpdate(phase, nil, []model.Rule{r}, lists)
	var ve *model.ValidationError
	if !errors.As(err, &ve) {
		return ""
	}
	for _, fe := range ve.Errors {
		if fe.Field == ruleExpressionField(0) {
			return fe.Message
		}
	}
	return ""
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
// nothing. It reads the rulesets and the routes once whatever the number
// of objects (listUserZones, poolUserZones): it runs in one transaction
// before anything is served.
func (s *Service) shareStoredObjects(ctx context.Context) error {
	var done []sharedObject
	_, err := s.store.Update(ctx, func(tx store.Tx) error {
		done = done[:0]
		exists := zoneExists(tx)
		heads, err := readListShares(tx)
		if err != nil {
			return err
		}
		var legacy []string
		for _, h := range heads {
			if h.Zones == nil {
				legacy = append(legacy, h.Name)
			}
		}
		if len(legacy) > 0 {
			listUsers, err := listUserZones(tx, headerKinds(heads), legacy)
			if err != nil {
				return err
			}
			for _, h := range heads {
				if h.Zones != nil {
					continue
				}
				l, err := store.Get[*model.List](tx, model.KindList, h.ID)
				if err != nil {
					return err
				}
				if l.Zones, err = exists(listUsers[l.Name]); err != nil {
					return err
				}
				if err := store.Update(tx, model.KindList, l); err != nil {
					return err
				}
				done = append(done, sharedObject{"list", l.ID, l.Name, l.Zones})
			}
		}
		pools, err := store.List[*model.Pool](tx, model.KindPool, "")
		if err != nil {
			return err
		}
		var poolUsers map[string][]string // read at the first pool to share
		for _, p := range pools {
			if p.Zones != nil {
				continue
			}
			if poolUsers == nil {
				if poolUsers, err = poolUserZones(tx); err != nil {
					return err
				}
			}
			if p.Zones, err = exists(poolUsers[p.ID]); err != nil {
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

// listUserZones returns, for each list name of names, the zones whose
// stored rules use the list as listUses counts a use (kinds: the kinds of
// all lists): a rule naming it, or a rule that does not compile and
// contains "$name". It reads every ruleset once and compiles each rule
// that may name a list once.
func listUserZones(tx store.Tx, kinds map[string]string, names []string) (map[string][]string, error) {
	all, err := store.List[*model.Ruleset](tx, model.KindRuleset, "")
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(names))
	for _, n := range names {
		want[n] = true
	}
	out := make(map[string][]string)
	for _, rs := range all {
		for _, r := range rs.Rules {
			if !namesList(r) {
				continue
			}
			used := names // a rule that does not compile: every "$name" it contains
			if prog, err := policy.Compile(r.Expression, policy.Options{Lists: kinds, Stored: true}); err == nil {
				used = prog.Lists()
			}
			for _, n := range used {
				if want[n] && strings.Contains(r.Expression, "$"+n) {
					out[n] = append(out[n], rs.ZoneID)
				}
			}
		}
	}
	return out, nil
}

// poolUserZones returns, by pool ID, the zones whose routes use the pool.
// It reads every route once.
func poolUserZones(tx store.Tx) (map[string][]string, error) {
	routes, err := store.List[*model.Route](tx, model.KindRoute, "")
	if err != nil {
		return nil, err
	}
	out := make(map[string][]string)
	for _, r := range routes {
		for _, p := range r.Pools {
			out[p] = append(out[p], r.ZoneID)
		}
	}
	return out, nil
}

// zoneExists returns a function that returns, as existingZones does, the
// zones of ids that exist, sorted and unique (never nil), looking each
// zone up once in tx.
func zoneExists(tx store.Tx) func(ids []string) ([]string, error) {
	known := make(map[string]bool)
	return func(ids []string) ([]string, error) {
		out := []string{}
		for _, id := range ids {
			ok, seen := known[id]
			if !seen {
				_, err := getZone(tx, id)
				switch {
				case errors.Is(err, store.ErrNotFound):
				case err != nil:
					return nil, err
				default:
					ok = true
				}
				known[id] = ok
			}
			if ok {
				out = append(out, id)
			}
		}
		slices.Sort(out)
		return slices.Compact(out), nil
	}
}
