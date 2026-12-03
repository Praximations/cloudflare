package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

// ---- shared test helpers ---------------------------------------------------

func newZone(id, name string) *model.Zone {
	return &model.Zone{
		Meta:     model.Meta{ID: id},
		Name:     name,
		Status:   model.ZonePending,
		Settings: model.DefaultZoneSettings(),
	}
}

func newRecord(id, zoneID, name, content string) *model.Record {
	return &model.Record{
		Meta:    model.Meta{ID: id},
		ZoneID:  zoneID,
		Name:    name,
		Type:    model.TypeA,
		Content: content,
	}
}

func mustUpdate(t *testing.T, s Store, fn func(Tx) error) model.Rev {
	t.Helper()
	rev, err := s.Update(context.Background(), fn)
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	return rev
}

func mustView(t *testing.T, s Store, fn func(Tx) error) {
	t.Helper()
	if err := s.View(context.Background(), fn); err != nil {
		t.Fatalf("View: %v", err)
	}
}

func getZone(t *testing.T, s Store, id string) *model.Zone {
	t.Helper()
	var z *model.Zone
	mustView(t, s, func(tx Tx) error {
		var err error
		z, err = Get[*model.Zone](tx, model.KindZone, id)
		return err
	})
	return z
}

func createZone(t *testing.T, s Store, z *model.Zone) model.Rev {
	t.Helper()
	return mustUpdate(t, s, func(tx Tx) error { return Create(tx, model.KindZone, z) })
}

// ---- typed helpers ---------------------------------------------------------

func TestCreateAndGet(t *testing.T) {
	s := NewMemory()
	before := time.Now().UTC()
	z := newZone("zn_a", "example.com")
	rev := createZone(t, s, z)
	if rev != 1 {
		t.Fatalf("rev = %d, want 1", rev)
	}
	if z.Version != 1 || z.ModRev != 1 {
		t.Errorf("Create did not fill meta: version=%d modrev=%d", z.Version, z.ModRev)
	}

	got := getZone(t, s, "zn_a")
	if got.Name != "example.com" || got.Status != model.ZonePending || got.Settings != model.DefaultZoneSettings() {
		t.Errorf("got %+v", got)
	}
	if got.Version != 1 || got.ModRev != 1 {
		t.Errorf("version=%d modrev=%d, want 1/1", got.Version, got.ModRev)
	}
	if got.CreatedAt.Before(before) || !got.CreatedAt.Equal(got.UpdatedAt) {
		t.Errorf("timestamps: created=%v updated=%v (before=%v)", got.CreatedAt, got.UpdatedAt, before)
	}
}

func TestCreateErrors(t *testing.T) {
	s := NewMemory()
	createZone(t, s, newZone("zn_a", "example.com"))

	tests := []struct {
		name string
		zone *model.Zone
		want error // nil means "some non-sentinel error"
	}{
		{"duplicate", newZone("zn_a", "other.com"), ErrExists},
		{"empty id", newZone("", "other.com"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.Update(context.Background(), func(tx Tx) error {
				return Create(tx, model.KindZone, tc.zone)
			})
			if err == nil {
				t.Fatal("want error")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if s.Rev() != 1 {
				t.Fatalf("rev advanced to %d", s.Rev())
			}
		})
	}
	if got := getZone(t, s, "zn_a"); got.Name != "example.com" {
		t.Errorf("original zone overwritten: %q", got.Name)
	}
}

func TestUpdatePreservesCreatedAtAndBumpsMeta(t *testing.T) {
	s := NewMemory()
	createZone(t, s, newZone("zn_a", "example.com"))
	orig := getZone(t, s, "zn_a")

	// A caller-supplied CreatedAt must be ignored.
	z := getZone(t, s, "zn_a")
	z.CreatedAt = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	z.Status = model.ZoneActive
	rev := mustUpdate(t, s, func(tx Tx) error { return Update(tx, model.KindZone, z) })
	if rev != 2 {
		t.Fatalf("rev = %d, want 2", rev)
	}

	got := getZone(t, s, "zn_a")
	if !got.CreatedAt.Equal(orig.CreatedAt) {
		t.Errorf("CreatedAt = %v, want %v", got.CreatedAt, orig.CreatedAt)
	}
	if got.UpdatedAt.Before(orig.UpdatedAt) {
		t.Errorf("UpdatedAt went backwards: %v < %v", got.UpdatedAt, orig.UpdatedAt)
	}
	if got.Version != 2 || got.ModRev != 2 || got.Status != model.ZoneActive {
		t.Errorf("got version=%d modrev=%d status=%s", got.Version, got.ModRev, got.Status)
	}
}

func TestUpdateCAS(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		version uint64
		want    error
	}{
		{"unconditional", "zn_a", 0, nil},
		{"matching version", "zn_a", 1, nil},
		{"stale version", "zn_a", 7, ErrConflict},
		{"missing", "zn_missing", 0, ErrNotFound},
		{"missing with version", "zn_missing", 1, ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemory()
			createZone(t, s, newZone("zn_a", "example.com"))
			z := newZone(tc.id, "example.com")
			z.Version = tc.version
			z.LastCheck = "updated"
			_, err := s.Update(context.Background(), func(tx Tx) error {
				return Update(tx, model.KindZone, z)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			got := getZone(t, s, "zn_a")
			if tc.want == nil && (got.Version != 2 || got.LastCheck != "updated") {
				t.Errorf("update not applied: %+v", got)
			}
			if tc.want != nil && (got.Version != 1 || got.LastCheck != "") {
				t.Errorf("failed update changed state: %+v", got)
			}
		})
	}
}

func TestDeleteHelper(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		version uint64
		want    error
	}{
		{"unconditional", "zn_a", 0, nil},
		{"matching version", "zn_a", 1, nil},
		{"stale version", "zn_a", 2, ErrConflict},
		{"missing", "zn_missing", 0, ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewMemory()
			createZone(t, s, newZone("zn_a", "example.com"))
			_, err := s.Update(context.Background(), func(tx Tx) error {
				return Delete(tx, model.KindZone, tc.id, tc.version)
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			err = s.View(context.Background(), func(tx Tx) error {
				_, err := Get[*model.Zone](tx, model.KindZone, "zn_a")
				return err
			})
			if deleted := errors.Is(err, ErrNotFound); deleted != (tc.want == nil) {
				t.Errorf("deleted = %v, want %v", deleted, tc.want == nil)
			}
		})
	}
}

func TestListScopeAndOrder(t *testing.T) {
	s := NewMemory()
	mustUpdate(t, s, func(tx Tx) error {
		for _, z := range []*model.Zone{newZone("zn_b", "b.com"), newZone("zn_a", "a.com")} {
			if err := Create(tx, model.KindZone, z); err != nil {
				return err
			}
		}
		// Insert out of order across two zones.
		for _, r := range []*model.Record{
			newRecord("rr_3", "zn_a", "c.a.com", "192.0.2.3"),
			newRecord("rr_1", "zn_b", "a.b.com", "192.0.2.1"),
			newRecord("rr_2", "zn_a", "b.a.com", "192.0.2.2"),
			newRecord("rr_0", "zn_a", "a.a.com", "192.0.2.0"),
		} {
			if err := Create(tx, model.KindRecord, r); err != nil {
				return err
			}
		}
		return nil
	})

	ids := func(rs []*model.Record) []string {
		out := make([]string, len(rs))
		for i, r := range rs {
			out[i] = r.ID
		}
		return out
	}
	tests := []struct {
		scope string
		want  []string
	}{
		{"zn_a", []string{"rr_0", "rr_2", "rr_3"}},
		{"zn_b", []string{"rr_1"}},
		{"", []string{"rr_0", "rr_1", "rr_2", "rr_3"}},
		{"zn_none", []string{}},
	}
	for _, tc := range tests {
		t.Run("scope="+tc.scope, func(t *testing.T) {
			mustView(t, s, func(tx Tx) error {
				rs, err := List[*model.Record](tx, model.KindRecord, tc.scope)
				if err != nil {
					return err
				}
				if got := ids(rs); !slices.Equal(got, tc.want) {
					t.Errorf("ids = %v, want %v", got, tc.want)
				}
				for _, r := range rs {
					if r.Version != 1 || r.ModRev != 1 || r.ZoneID == "" {
						t.Errorf("bad record meta: %+v", r)
					}
				}
				return nil
			})
		})
	}

	mustView(t, s, func(tx Tx) error {
		zs, err := List[*model.Zone](tx, model.KindZone, "")
		if err != nil {
			return err
		}
		if len(zs) != 2 || zs[0].Name != "a.com" || zs[1].Name != "b.com" {
			t.Errorf("zones = %+v", zs)
		}
		return nil
	})
}

func TestTypedDecodeErrors(t *testing.T) {
	s := NewMemory()
	mustUpdate(t, s, func(tx Tx) error {
		return tx.Put(Doc{Kind: model.KindZone, ID: "zn_bad", Version: 1, Data: []byte(`{"name":5}`)}, 0)
	})
	mustView(t, s, func(tx Tx) error {
		if _, err := Get[*model.Zone](tx, model.KindZone, "zn_bad"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("Get err = %v, want decode error", err)
		}
		if _, err := List[*model.Zone](tx, model.KindZone, ""); err == nil {
			t.Error("List: want decode error")
		}
		if _, err := Get[*model.Zone](tx, model.KindZone, "zn_missing"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get missing err = %v, want ErrNotFound", err)
		}
		return nil
	})
}

func TestDocMetaIsAuthoritative(t *testing.T) {
	// Version and ModRev come from the Doc, not from the JSON body.
	s := NewMemory()
	mustUpdate(t, s, func(tx Tx) error {
		return tx.Put(Doc{
			Kind: model.KindZone, ID: "zn_a", Version: 3, ModRev: 1,
			Data: []byte(`{"id":"zn_a","version":99,"mod_rev":42,"name":"example.com"}`),
		}, 0)
	})
	got := getZone(t, s, "zn_a")
	if got.Version != 3 || got.ModRev != 1 {
		t.Errorf("version=%d modrev=%d, want 3/1", got.Version, got.ModRev)
	}
}

func TestRecordScopeFollowsZoneID(t *testing.T) {
	s := NewMemory()
	r := newRecord("rr_a", "zn_a", "www.example.com", "192.0.2.1")
	mustUpdate(t, s, func(tx Tx) error { return Create(tx, model.KindRecord, r) })

	// Moving the record to another zone changes its scope.
	r.ZoneID = "zn_b"
	mustUpdate(t, s, func(tx Tx) error { return Update(tx, model.KindRecord, r) })
	mustView(t, s, func(tx Tx) error {
		for scope, want := range map[string]int{"zn_a": 0, "zn_b": 1} {
			docs, err := tx.List(model.KindRecord, scope)
			if err != nil {
				return err
			}
			if len(docs) != want {
				t.Errorf("scope %s: %d docs, want %d", scope, len(docs), want)
			}
		}
		return nil
	})
}
