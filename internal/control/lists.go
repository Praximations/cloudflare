package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// MaxTotalListBytes bounds the encoded size of all lists together, so the
// lists a snapshot can carry stay a bounded part of it.
const MaxTotalListBytes = 64 << 20

// ListUse is a rule whose expression references a list.
type ListUse struct {
	ZoneID string `json:"zone_id"`
	Phase  string `json:"phase"`
	RuleID string `json:"rule_id"`
}

// ListResult is the outcome of a list write.
type ListResult struct {
	List *model.List
	// UsedBy are the rules that reference the list (any zone, enabled or
	// not); the zones they belong to were dry-run compiled.
	UsedBy []ListUse
	// DryRun reports that nothing was committed.
	DryRun bool
	// Rev is the committed revision, or the current one after a dry run.
	Rev model.Rev
}

// CreateList creates list l (its Meta is ignored). Names are unique. It is
// shared with the zones l.Zones names (sharing.go; each must exist), with
// none when nil. With dryRun the list is validated but not stored.
func (s *Service) CreateList(ctx context.Context, l *model.List, dryRun bool) (*ListResult, error) {
	if l == nil {
		return nil, model.Invalid("", "list is required")
	}
	nl := cloneList(l)
	nl.Meta = model.Meta{ID: model.NewID(model.PrefixList)}
	if nl.Zones == nil {
		nl.Zones = []string{}
	}
	nl.Normalize()
	if err := nl.Validate(); err != nil {
		return nil, model.ShareZoneErrorsAt(err, l.Zones)
	}
	res := &ListResult{List: nl, UsedBy: []ListUse{}}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		heads, err := readListHeaders(tx)
		if err != nil {
			return err
		}
		if len(heads) >= model.MaxLists {
			return model.Invalid("", "there are already %d lists (the limit)", model.MaxLists)
		}
		if err := checkListName(heads, nl); err != nil {
			return err
		}
		if nl.Zones, err = nextShare(tx, nil, nl.Zones, nil, ""); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindList, nl); err != nil {
			return err
		}
		if err := checkListBytes(tx); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	return finishListWrite(s, res, rev, model.ShareZoneErrorsAt(err, l.Zones))
}

// GetList returns list id.
func (s *Service) GetList(ctx context.Context, id string) (*model.List, error) {
	var out *model.List
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = store.Get[*model.List](tx, model.KindList, id)
		return err
	})
	return out, err
}

// ListLists returns every list, ordered by ID.
func (s *Service) ListLists(ctx context.Context) ([]*model.List, error) {
	var out []*model.List
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = store.List[*model.List](tx, model.KindList, "")
		return err
	})
	return out, err
}

// UpdateList replaces list l.ID with l. l.Version is the expected version
// (0 = unconditional). While a rule references the list its kind and name
// cannot change (the rule would no longer compile, or would reference a
// different list); the zones of those rules are dry-run compiled. l.Zones
// nil keeps the list's sharing; otherwise it replaces it as
// SetListSharing does (sharing.go). With dryRun nothing is committed.
func (s *Service) UpdateList(ctx context.Context, l *model.List, dryRun bool) (*ListResult, error) {
	if l == nil {
		return nil, model.Invalid("", "list is required")
	}
	nl := cloneList(l)
	nl.Normalize()
	if err := nl.Validate(); err != nil {
		return nil, model.ShareZoneErrorsAt(err, l.Zones)
	}
	res := &ListResult{List: nl}
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.List](tx, model.KindList, l.ID)
		if err != nil {
			return err
		}
		if err := checkVersion(l.Version, cur.Version); err != nil {
			return err
		}
		nl.Meta = cur.Meta
		heads, err := readListHeaders(tx)
		if err != nil {
			return err
		}
		if err := checkListName(heads, nl); err != nil {
			return err
		}
		uses, err := listUses(tx, cur.Name, headerKinds(heads))
		if err != nil {
			return err
		}
		if len(uses) > 0 {
			ve := &model.ValidationError{}
			if nl.Kind != cur.Kind {
				ve.Add("kind", "cannot change from %s to %s while rule %s (zone %s, %s phase) references the list", cur.Kind, nl.Kind, uses[0].RuleID, uses[0].ZoneID, uses[0].Phase)
			}
			if nl.Name != cur.Name {
				ve.Add("name", "cannot rename $%s while rule %s (zone %s, %s phase) references it", cur.Name, uses[0].RuleID, uses[0].ZoneID, uses[0].Phase)
			}
			if err := ve.Err(); err != nil {
				return err
			}
		}
		res.UsedBy = uses
		if nl.Zones, err = nextShare(tx, cur.Zones, nl.Zones, listUseZones(uses), "list $"+cur.Name+" is referenced by the rules of"); err != nil {
			return err
		}
		if err := store.Update(tx, model.KindList, nl); err != nil {
			return err
		}
		if err := checkListBytes(tx); err != nil {
			return err
		}
		if err := s.dryRunListUsers(tx, uses); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	return finishListWrite(s, res, rev, model.ShareZoneErrorsAt(err, l.Zones))
}

// UpdateListItems adds and removes items of list id. Both are explicit
// item lists (an empty request is invalid); together they hold at most
// model.MaxListItemsChange items, and an item may not be in both. Items
// are normalised like the list's (an IP item "10.0.0.1/32" removes
// "10.0.0.1"); removing an absent item is not an error. version is the
// expected list version (0 = unconditional).
func (s *Service) UpdateListItems(ctx context.Context, id string, add, remove []string, version uint64) (*ListResult, error) {
	switch n := len(add) + len(remove); {
	case n == 0:
		return nil, model.Invalid("", "name at least one item to add or remove")
	case n > model.MaxListItemsChange:
		return nil, model.Invalid("", "%d items to add and remove; the limit per request is %d", n, model.MaxListItemsChange)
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
		ve := &model.ValidationError{}
		addN, err := model.NormalizeListItems(cur.Kind, add)
		ve.Merge("add", err)
		remN, err := model.NormalizeListItems(cur.Kind, remove)
		ve.Merge("remove", err)
		if err := ve.Err(); err != nil {
			return err
		}
		drop := make(map[string]bool, len(remN))
		for _, it := range remN {
			drop[it] = true
		}
		for _, it := range addN {
			if drop[it] {
				return model.Invalid("add", "%q is both added and removed", it)
			}
		}
		items := make([]string, 0, len(cur.Items)+len(addN))
		for _, it := range cur.Items {
			if !drop[it] {
				items = append(items, it)
			}
		}
		nl := cloneList(cur)
		nl.Items = append(items, addN...)
		if nl.Zones == nil { // stored by an earlier version (sharing.go)
			if nl.Zones, err = legacyListZones(tx, nl.Name); err != nil {
				return err
			}
		}
		nl.Normalize()
		if err := nl.Validate(); err != nil {
			return err
		}
		res.List = nl
		if err := store.Update(tx, model.KindList, nl); err != nil {
			return err
		}
		if err := checkListBytes(tx); err != nil {
			return err
		}
		heads, err := readListHeaders(tx)
		if err != nil {
			return err
		}
		if res.UsedBy, err = listUses(tx, nl.Name, headerKinds(heads)); err != nil {
			return err
		}
		return s.dryRunListUsers(tx, res.UsedBy)
	})
	return finishListWrite(s, res, rev, err)
}

// DeleteList deletes list id. version is the expected version (0 =
// unconditional). A list referenced by any rule, enabled or not, is
// ErrInUse.
func (s *Service) DeleteList(ctx context.Context, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.List](tx, model.KindList, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		heads, err := readListHeaders(tx)
		if err != nil {
			return err
		}
		uses, err := listUses(tx, cur.Name, headerKinds(heads))
		if err != nil {
			return err
		}
		if len(uses) > 0 {
			u := uses[0]
			return fmt.Errorf("%w: list $%s is referenced by rule %s (zone %s, %s phase) and %d other rule(s)", ErrInUse, cur.Name, u.RuleID, u.ZoneID, u.Phase, len(uses)-1)
		}
		return store.Delete(tx, model.KindList, id, cur.Version)
	})
}

// finishListWrite turns the outcome of a list write transaction into its
// result.
func finishListWrite(s *Service, res *ListResult, rev model.Rev, err error) (*ListResult, error) {
	switch {
	case errors.Is(err, errDryRun):
		res.DryRun, res.Rev = true, s.store.Rev()
	case err != nil:
		return nil, err
	default:
		res.Rev = rev
	}
	if res.UsedBy == nil {
		res.UsedBy = []ListUse{}
	}
	return res, nil
}

// dryRunListUsers dry-runs every zone with a rule in uses.
func (s *Service) dryRunListUsers(tx store.Tx, uses []ListUse) error {
	zones := make(map[string]bool)
	for _, u := range uses {
		zones[u.ZoneID] = true
	}
	for _, id := range slices.Sorted(maps.Keys(zones)) {
		z, err := getZone(tx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue // orphaned rulesets are not compiled
		}
		if err != nil {
			return err
		}
		if err := s.dryRunZone(tx, z); err != nil {
			return err
		}
	}
	return nil
}

// checkListName rejects a name used by another list.
func checkListName(heads []listHeader, l *model.List) error {
	for _, h := range heads {
		if h.Name == l.Name && h.ID != l.ID {
			return fmt.Errorf("%w: a list named %q exists (%s)", store.ErrExists, l.Name, h.ID)
		}
	}
	return nil
}

// checkListBytes enforces MaxTotalListBytes over the stored lists.
func checkListBytes(tx store.Tx) error {
	docs, err := tx.List(model.KindList, "")
	if err != nil {
		return err
	}
	total := 0
	for _, d := range docs {
		total += len(d.Data)
	}
	if total > MaxTotalListBytes {
		return model.Invalid("items", "all lists together would take %d bytes; the limit is %d", total, MaxTotalListBytes)
	}
	return nil
}

// listUses returns the rules of every zone that reference list name,
// ordered by zone, phase and rule position. kinds are the kinds of all
// lists. Rules compile as stored (policy.Options.Stored, as the publisher
// compiles them): a rule an earlier version admitted over today's write
// limits is a use only if it references the list. (Compiled with the write
// limits, such a rule failed and counted as a use of every list whose
// "$name" it merely contains, e.g. in a string, so those lists could not
// be renamed, change kind or be deleted.) A stored rule that does not
// compile even so counts as a use, so a list is never deleted from under a
// rule.
func listUses(tx store.Tx, name string, kinds map[string]string) ([]ListUse, error) {
	all, err := store.List[*model.Ruleset](tx, model.KindRuleset, "")
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b *model.Ruleset) int {
		if c := strings.Compare(a.ZoneID, b.ZoneID); c != 0 {
			return c
		}
		return policy.PhaseIndex(a.Phase) - policy.PhaseIndex(b.Phase)
	})
	var out []ListUse
	for _, rs := range all {
		for _, r := range rs.Rules {
			if !strings.Contains(r.Expression, "$"+name) {
				continue
			}
			prog, err := policy.Compile(r.Expression, policy.Options{Lists: kinds, Stored: true})
			if err == nil && !slices.Contains(prog.Lists(), name) {
				continue
			}
			out = append(out, ListUse{ZoneID: rs.ZoneID, Phase: rs.Phase, RuleID: r.ID})
		}
	}
	return out, nil
}

// listKinds returns the kind of every list by name.
func listKinds(tx store.Tx) (map[string]string, error) {
	heads, err := readListHeaders(tx)
	if err != nil {
		return nil, err
	}
	return headerKinds(heads), nil
}

func headerKinds(heads []listHeader) map[string]string {
	out := make(map[string]string, len(heads))
	for _, h := range heads {
		out[h.Name] = h.Kind
	}
	return out
}

// listHeader identifies a stored list.
type listHeader struct {
	ID, Name, Kind string
	// Zones is the list's sharing (readListShares only; nil for a list
	// stored by an earlier version).
	Zones []string
}

// readListHeaders returns the ID, name and kind of every list without
// decoding the items: the stored encoding has name and kind before the
// items, so the decoder stops early.
func readListHeaders(tx store.Tx) ([]listHeader, error) {
	return readHeaders(tx, false)
}

// readListShares is readListHeaders with each list's sharing (Zones), which
// the stored encoding has right after the kind. A list stored by an
// earlier version has none: its items are skipped to the end.
func readListShares(tx store.Tx) ([]listHeader, error) {
	return readHeaders(tx, true)
}

func readHeaders(tx store.Tx, zones bool) ([]listHeader, error) {
	docs, err := tx.List(model.KindList, "")
	if err != nil {
		return nil, err
	}
	out := make([]listHeader, 0, len(docs))
	for _, d := range docs {
		h, err := decodeListHeader(d.Data, zones)
		if err != nil {
			var l model.List // unexpected layout: decode it all
			if json.Unmarshal(d.Data, &l) != nil {
				return nil, fmt.Errorf("control: decode list %s: %w", d.ID, err)
			}
			h = listHeader{Name: l.Name, Kind: l.Kind}
			if zones {
				h.Zones = l.Zones
			}
		}
		h.ID = d.ID
		out = append(out, h)
	}
	return out, nil
}

// decodeListHeader reads "name" and "kind" (and with zones "zones") from
// an encoded list, stopping as soon as they are known.
func decodeListHeader(data []byte, zones bool) (listHeader, error) {
	var h listHeader
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return h, errors.New("not a JSON object")
	}
	var haveName, haveKind bool
	haveZones := !zones
	for dec.More() && !(haveName && haveKind && haveZones) {
		tok, err := dec.Token()
		if err != nil {
			return h, err
		}
		key, ok := tok.(string)
		if !ok {
			return h, errors.New("malformed object")
		}
		switch {
		case key == "name":
			err, haveName = dec.Decode(&h.Name), true
		case key == "kind":
			err, haveKind = dec.Decode(&h.Kind), true
		case key == "zones" && zones:
			err, haveZones = dec.Decode(&h.Zones), true
		default:
			var skip json.RawMessage
			err = dec.Decode(&skip)
		}
		if err != nil {
			return h, err
		}
	}
	if !haveName || !haveKind {
		return h, errors.New("name or kind missing")
	}
	return h, nil
}

// cloneList returns a deep copy of l.
func cloneList(l *model.List) *model.List {
	cp := *l
	cp.Zones = slices.Clone(l.Zones)
	cp.Items = slices.Clone(l.Items)
	return &cp
}
