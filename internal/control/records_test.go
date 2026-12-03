package control

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

type rec struct {
	name    string
	typ     model.RecordType
	content string
	proxied bool
}

func TestCreateRecordRules(t *testing.T) {
	tests := []struct {
		name     string
		existing []rec
		add      rec
		want     string // "" = accepted; else a substring of the validation error
	}{
		{"plain A", nil, rec{"www", "A", "192.0.2.1", false}, ""},
		{"bad content", nil, rec{"www", "A", "not-an-ip", false}, "content"},
		{"unsupported type", nil, rec{"www", "PTR", "x.example.com.", false}, "unsupported record type"},
		{"SOA", nil, rec{"@", "SOA", "ns. host. 1 2 3 4 5", false}, "unsupported record type"},
		{"proxied TXT", nil, rec{"www", "TXT", "hi", true}, "only A, AAAA and CNAME"},
		{"apex NS", nil, rec{"@", "NS", "ns1.other.net.", false}, "managed by the platform"},
		{"apex CNAME unproxied", nil, rec{"@", "CNAME", "target.example.net.", false}, "must be proxied"},
		{"apex CNAME proxied", nil, rec{"@", "CNAME", "target.example.net.", true}, ""},
		{"CNAME next to A", []rec{{"www", "A", "192.0.2.1", false}}, rec{"www", "CNAME", "x.example.net.", false}, "cannot coexist"},
		{"A next to CNAME", []rec{{"www", "CNAME", "x.example.net.", false}}, rec{"www", "A", "192.0.2.1", false}, "cannot coexist"},
		{"TXT next to CNAME", []rec{{"www", "CNAME", "x.example.net.", false}}, rec{"www", "TXT", "hi", false}, "cannot coexist"},
		{"second CNAME", []rec{{"www", "CNAME", "x.example.net.", false}}, rec{"www", "CNAME", "y.example.net.", false}, "already has a CNAME"},
		{"CNAME elsewhere", []rec{{"www", "CNAME", "x.example.net.", false}}, rec{"api", "CNAME", "x.example.net.", false}, ""},
		{"proxied mismatch", []rec{{"www", "A", "192.0.2.1", true}}, rec{"www", "AAAA", "2001:db8::1", false}, "agree on proxied"},
		{"proxied agree", []rec{{"www", "A", "192.0.2.1", true}}, rec{"www", "AAAA", "2001:db8::1", true}, ""},
		{"TXT next to proxied", []rec{{"www", "A", "192.0.2.1", true}}, rec{"www", "TXT", "hi", false}, ""},
		{"duplicate", []rec{{"www", "A", "192.0.2.1", false}}, rec{"WWW.example.com.", "A", "192.0.2.1", false}, "identical"},
		{"duplicate canonical", []rec{{"@", "MX", "10 mail.example.com.", false}}, rec{"@", "MX", "10 MAIL.example.com.", false}, "identical"},
		{"same type other content", []rec{{"www", "A", "192.0.2.1", false}}, rec{"www", "A", "192.0.2.2", false}, ""},
		{"delegation", nil, rec{"sub", "NS", "ns1.other.net.", false}, ""},
		{"second NS at cut", []rec{{"sub", "NS", "ns1.other.net.", false}}, rec{"sub", "NS", "ns2.other.net.", false}, ""},
		{"glue below cut", []rec{{"sub", "NS", "ns.sub.example.com.", false}}, rec{"ns.sub", "A", "192.0.2.53", false}, ""},
		{"AAAA glue", []rec{{"sub", "NS", "ns.sub.example.com.", false}}, rec{"ns.sub", "AAAA", "2001:db8::53", false}, ""},
		{"proxied glue", []rec{{"sub", "NS", "ns.sub.example.com.", false}}, rec{"ns.sub", "A", "192.0.2.53", true}, "delegated"},
		{"TXT below cut", []rec{{"sub", "NS", "ns1.other.net.", false}}, rec{"x.sub", "TXT", "hi", false}, "delegated"},
		{"TXT at cut", []rec{{"sub", "NS", "ns1.other.net.", false}}, rec{"sub", "TXT", "hi", false}, "delegated"},
		{"nested NS", []rec{{"sub", "NS", "ns1.other.net.", false}}, rec{"deep.sub", "NS", "ns1.other.net.", false}, "delegated"},
		{"cut over TXT", []rec{{"x.sub", "TXT", "hi", false}}, rec{"sub", "NS", "ns1.other.net.", false}, "cannot delegate"},
		{"cut over MX", []rec{{"sub", "MX", "10 mail.example.com.", false}}, rec{"sub", "NS", "ns1.other.net.", false}, "cannot delegate"},
		{"cut over glue", []rec{{"ns.sub", "A", "192.0.2.53", false}}, rec{"sub", "NS", "ns.sub.example.com.", false}, ""},
		{"sibling of cut", []rec{{"sub", "NS", "ns1.other.net.", false}}, rec{"subway", "TXT", "hi", false}, ""},
		{"proxied CNAME loop", []rec{{"a", "CNAME", "b.example.com.", true}}, rec{"b", "CNAME", "a.example.com.", false}, "would not compile"},
		{"proxied wildcard", nil, rec{"*", "A", "192.0.2.1", true}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			z := e.zone(t, "example.com")
			for _, r := range tc.existing {
				e.record(t, z.ID, r.name, r.typ, r.content, r.proxied)
			}
			got, rev, err := e.svc.CreateRecord(context.Background(), z.ID,
				&model.Record{Name: tc.add.name, Type: tc.add.typ, Content: tc.add.content, Proxied: tc.add.proxied})
			if tc.want != "" {
				wantValidation(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatalf("CreateRecord: %v", err)
			}
			if got.ZoneID != z.ID || got.Version != 1 || got.ModRev != rev {
				t.Errorf("record = %+v, rev %d", got, rev)
			}
			if cr := e.zoneContentRev(t, z.ID); cr != rev {
				t.Errorf("zone content_rev = %d, want %d", cr, rev)
			}
		})
	}
}

func TestCheckRecordRulesOutsideZone(t *testing.T) {
	z := &model.Zone{Name: "example.com"}
	err := checkRecordRules(z, &model.Record{Name: "www.example.net", Type: model.TypeA, Content: "192.0.2.1"}, nil)
	wantValidation(t, err, "not inside zone")
}

func TestRecordCrossZoneCNAMELoop(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	com := e.zone(t, "example.com")
	net := e.zone(t, "example.net")
	e.record(t, com.ID, "a", model.TypeCNAME, "x.example.net.", true)
	// x.example.net -> a.example.com closes a loop that only compiling
	// example.com against every zone's records detects.
	_, _, err := e.svc.CreateRecord(ctx, net.ID, &model.Record{Name: "x", Type: model.TypeCNAME, Content: "a.example.com."})
	wantValidation(t, err, "loop")
	// The rejected write left nothing behind and the publisher still compiles.
	in, err := e.svc.loadInput(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := compile.Compile(in); err != nil {
		t.Fatalf("Compile after rejected write: %v", err)
	}
}

func TestRecordLimit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	_, err := e.store.Update(ctx, func(tx store.Tx) error {
		for i := range compile.MaxRecordsPerZone {
			r := &model.Record{
				Meta: model.Meta{ID: model.NewID(model.PrefixRecord)}, ZoneID: z.ID,
				Name: fmt.Sprintf("h%d.example.com", i), Type: model.TypeTXT, Content: `"x"`,
			}
			if err := store.Create(tx, model.KindRecord, r); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = e.svc.CreateRecord(ctx, z.ID, &model.Record{Name: "one-more", Type: model.TypeA, Content: "192.0.2.1"})
	wantValidation(t, err, "maximum")
}

func TestUpdateAndDeleteRecord(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	other := e.zone(t, "example.org")
	cname := e.record(t, z.ID, "www", model.TypeCNAME, "x.example.net.", false)
	a := e.record(t, z.ID, "api", model.TypeA, "192.0.2.1", false)

	// Updating the CNAME does not conflict with itself.
	upd := *cname
	upd.Content = "y.example.net."
	got, rev, err := e.svc.UpdateRecord(ctx, z.ID, &upd)
	if err != nil {
		t.Fatalf("UpdateRecord: %v", err)
	}
	if got.Content != "y.example.net." || got.Version != 2 || got.CreatedAt != cname.CreatedAt {
		t.Errorf("updated = %+v", got)
	}
	if cr := e.zoneContentRev(t, z.ID); cr != rev {
		t.Errorf("content_rev = %d, want %d", cr, rev)
	}

	tests := []struct {
		name    string
		zoneID  string
		mutate  func(r *model.Record)
		wantErr error
		wantVE  string
	}{
		{"stale version", z.ID, func(r *model.Record) { r.Version = 1 }, store.ErrConflict, ""},
		{"wrong zone", other.ID, func(r *model.Record) {}, store.ErrNotFound, ""},
		{"missing", z.ID, func(r *model.Record) { r.ID = "rr_missing" }, store.ErrNotFound, ""},
		{"rule violation", z.ID, func(r *model.Record) { r.Name = "api" }, nil, "cannot coexist"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := *got
			r.Name, r.Type, r.Content = "www", model.TypeCNAME, "z.example.net."
			r.Version = 0
			tc.mutate(&r)
			_, _, err := e.svc.UpdateRecord(ctx, tc.zoneID, &r)
			if tc.wantVE != "" {
				wantValidation(t, err, tc.wantVE)
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
	if _, err := e.svc.DeleteRecord(ctx, other.ID, a.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("delete in wrong zone: err = %v, want ErrNotFound", err)
	}
	if _, err := e.svc.DeleteRecord(ctx, z.ID, a.ID, a.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("delete stale: err = %v, want ErrConflict", err)
	}
	rev, err = e.svc.DeleteRecord(ctx, z.ID, a.ID, a.Version)
	if err != nil {
		t.Fatalf("DeleteRecord: %v", err)
	}
	if cr := e.zoneContentRev(t, z.ID); cr != rev {
		t.Errorf("content_rev after delete = %d, want %d", cr, rev)
	}
	if _, err := e.svc.GetRecord(ctx, z.ID, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRecord after delete: %v", err)
	}
}

func TestListRecordsFilter(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	e.record(t, z.ID, "@", model.TypeA, "192.0.2.1", false)
	e.record(t, z.ID, "@", model.TypeTXT, "hello", false)
	e.record(t, z.ID, "www", model.TypeA, "192.0.2.2", false)
	e.record(t, z.ID, "www", model.TypeAAAA, "2001:db8::2", false)
	tests := []struct {
		f    RecordFilter
		want int
	}{
		{RecordFilter{}, 4},
		{RecordFilter{Name: "@"}, 2},
		{RecordFilter{Name: "www"}, 2},
		{RecordFilter{Name: "WWW.example.com."}, 2},
		{RecordFilter{Type: "a"}, 2},
		{RecordFilter{Name: "www", Type: "AAAA"}, 1},
		{RecordFilter{Name: "nope"}, 0},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("%+v", tc.f), func(t *testing.T) {
			got, err := e.svc.ListRecords(ctx, z.ID, tc.f)
			if err != nil || len(got) != tc.want {
				t.Fatalf("ListRecords = %d records, %v; want %d", len(got), err, tc.want)
			}
		})
	}
	if _, err := e.svc.ListRecords(ctx, "zn_missing", RecordFilter{}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing zone: err = %v, want ErrNotFound", err)
	}
}
