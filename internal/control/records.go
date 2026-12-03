package control

import (
	"context"
	"strings"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// RecordFilter selects records in ListRecords. Empty fields match all.
type RecordFilter struct {
	Name string // "@", relative or absolute; resolved against the zone apex
	Type string // case-insensitive record type
}

// CreateRecord adds r to zone zoneID. Its Meta and ZoneID are ignored. The
// record is normalised, validated, checked against the zone's other records
// and dry-run compiled before it commits.
func (s *Service) CreateRecord(ctx context.Context, zoneID string, r *model.Record) (*model.Record, model.Rev, error) {
	if r == nil {
		return nil, 0, model.Invalid("", "record is required")
	}
	id := model.NewID(model.PrefixRecord)
	var out *model.Record
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		rec := *r
		rec.Meta = model.Meta{ID: id}
		rec.ZoneID = z.ID
		others, err := store.List[*model.Record](tx, model.KindRecord, z.ID)
		if err != nil {
			return err
		}
		if len(others) >= compile.MaxRecordsPerZone {
			return model.Invalid("", "the zone already holds the maximum of %d records", compile.MaxRecordsPerZone)
		}
		if err := prepareRecord(z, &rec, others); err != nil {
			return err
		}
		if err := store.Create(tx, model.KindRecord, &rec); err != nil {
			return err
		}
		if err := s.dryRunRecordWrite(tx, z, &rec, nil); err != nil {
			return err
		}
		out = &rec
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	return out, rev, nil
}

// GetRecord returns record id of zone zoneID.
func (s *Service) GetRecord(ctx context.Context, zoneID, id string) (*model.Record, error) {
	var out *model.Record
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		out, err = getRecord(tx, zoneID, id)
		return err
	})
	return out, err
}

// ListRecords returns the records of zone zoneID that match f, ordered by ID.
func (s *Service) ListRecords(ctx context.Context, zoneID string, f RecordFilter) ([]*model.Record, error) {
	var out []*model.Record
	err := s.store.View(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		recs, err := store.List[*model.Record](tx, model.KindRecord, z.ID)
		if err != nil {
			return err
		}
		name, typ := "", model.RecordType(strings.ToUpper(strings.TrimSpace(f.Type)))
		if strings.TrimSpace(f.Name) != "" {
			name = model.RelativeToAbsolute(f.Name, z.Name)
		}
		out = make([]*model.Record, 0, len(recs))
		for _, r := range recs {
			if (name == "" || r.Name == name) && (typ == "" || r.Type == typ) {
				out = append(out, r)
			}
		}
		return nil
	})
	return out, err
}

// UpdateRecord replaces record r.ID of zone zoneID with r. r.Version is the
// expected version (0 = unconditional); other Meta fields and ZoneID are
// ignored.
func (s *Service) UpdateRecord(ctx context.Context, zoneID string, r *model.Record) (*model.Record, model.Rev, error) {
	if r == nil {
		return nil, 0, model.Invalid("", "record is required")
	}
	var out *model.Record
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getRecord(tx, zoneID, r.ID)
		if err != nil {
			return err
		}
		if err := checkVersion(r.Version, cur.Version); err != nil {
			return err
		}
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		rec := *r
		rec.Meta = cur.Meta
		rec.ZoneID = z.ID
		others, err := store.List[*model.Record](tx, model.KindRecord, z.ID)
		if err != nil {
			return err
		}
		if err := prepareRecord(z, &rec, others); err != nil {
			return err
		}
		if err := store.Update(tx, model.KindRecord, &rec); err != nil {
			return err
		}
		if err := s.dryRunRecordWrite(tx, z, &rec, cur); err != nil {
			return err
		}
		out = &rec
		return touchZone(tx, z)
	})
	if err != nil {
		return nil, 0, err
	}
	return out, rev, nil
}

// DeleteRecord deletes record id of zone zoneID. version is the expected
// version (0 = unconditional). Removing a record cannot make a zone fail to
// compile (a CNAME chain that loses its target ends at a host name), so no
// dry run is needed.
func (s *Service) DeleteRecord(ctx context.Context, zoneID, id string, version uint64) (model.Rev, error) {
	return s.store.Update(ctx, func(tx store.Tx) error {
		cur, err := getRecord(tx, zoneID, id)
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
		if err := store.Delete(tx, model.KindRecord, id, cur.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// getRecord loads record id and checks that it belongs to zone zoneID.
func getRecord(tx store.Tx, zoneID, id string) (*model.Record, error) {
	r, err := store.Get[*model.Record](tx, model.KindRecord, id)
	if err != nil {
		return nil, err
	}
	if r.ZoneID != zoneID {
		return nil, store.ErrNotFound
	}
	return r, nil
}

// dryRunRecordWrite dry-runs the zone after rec was written (replacing old,
// if non-nil). Only A, AAAA and CNAME records take part in proxied CNAME
// chains, so only they need the cross-zone check.
func (s *Service) dryRunRecordWrite(tx store.Tx, z *model.Zone, rec, old *model.Record) error {
	if rec.Type.Proxiable() || (old != nil && old.Type.Proxiable()) {
		return s.dryRunRecords(tx, z)
	}
	return s.dryRunZone(tx, z)
}

// prepareRecord normalises and validates r for zone z and checks it against
// the zone's other records (others may include r itself, which is skipped).
func prepareRecord(z *model.Zone, r *model.Record, others []*model.Record) error {
	if err := r.Normalize(z.Name); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	return checkRecordRules(z, r, others)
}

// checkRecordRules enforces the zone-level record rules: the name lies in
// the zone; no user NS at the apex; an apex CNAME must be proxied; a CNAME
// is alone at its name; the A, AAAA and CNAME records at a name agree on
// Proxied; no exact duplicates; and at or below an NS delegation (other than
// at the apex) only the NS set itself and unproxied A/AAAA glue may exist.
// It reports the first violation.
func checkRecordRules(z *model.Zone, r *model.Record, others []*model.Record) error {
	if !model.InZone(r.Name, z.Name) {
		return model.Invalid("name", "%s is not inside zone %s", r.Name, z.Name)
	}
	if r.Name == z.Name {
		switch {
		case r.Type == model.TypeNS:
			return model.Invalid("type", "NS records at the zone apex are managed by the platform")
		case r.Type == model.TypeCNAME && !r.Proxied:
			return model.Invalid("type", "a CNAME at the zone apex must be proxied")
		}
	}
	for _, o := range others {
		if o.ID == r.ID {
			continue
		}
		if err := checkSameName(r, o); err != nil {
			return err
		}
		if err := checkDelegation(z, r, o); err != nil {
			return err
		}
	}
	return nil
}

// checkSameName checks r against another record o at the same name.
func checkSameName(r, o *model.Record) error {
	if o.Name != r.Name {
		return nil
	}
	switch {
	case r.Type == model.TypeCNAME && o.Type == model.TypeCNAME:
		return model.Invalid("type", "%s already has a CNAME record", r.Name)
	case r.Type == model.TypeCNAME || o.Type == model.TypeCNAME:
		return model.Invalid("type", "a CNAME cannot coexist with other records at %s", r.Name)
	case r.Type == o.Type && r.Content == o.Content:
		return model.Invalid("content", "an identical %s record already exists at %s", r.Type, r.Name)
	case r.Type.Proxiable() && o.Type.Proxiable() && r.Proxied != o.Proxied:
		return model.Invalid("proxied", "all A, AAAA and CNAME records at %s must agree on proxied", r.Name)
	}
	return nil
}

// checkDelegation checks r against another record o for the delegation
// rule, in both directions: r below o's cut, and o below r's cut.
func checkDelegation(z *model.Zone, r, o *model.Record) error {
	if isCut(z, o) && model.InZone(r.Name, o.Name) && !allowedAtCut(r, o.Name) {
		return model.Invalid("name", "%s is delegated by an NS record; only A and AAAA glue may exist below it", o.Name)
	}
	if isCut(z, r) && model.InZone(o.Name, r.Name) && !allowedAtCut(o, r.Name) {
		return model.Invalid("name", "cannot delegate %s: a %s record exists at or below it", r.Name, o.Type)
	}
	return nil
}

// isCut reports whether rec is an NS record delegating a name below the apex.
func isCut(z *model.Zone, rec *model.Record) bool {
	return rec.Type == model.TypeNS && rec.Name != z.Name
}

// allowedAtCut reports whether rec may exist at or below the delegation cut:
// it is part of the cut's NS set, or unproxied A/AAAA glue.
func allowedAtCut(rec *model.Record, cut string) bool {
	switch rec.Type {
	case model.TypeNS:
		return rec.Name == cut
	case model.TypeA, model.TypeAAAA:
		return !rec.Proxied
	}
	return false
}
