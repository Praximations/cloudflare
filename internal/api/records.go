package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// Request bodies are decoded into the model types. Read-only fields (id,
// version, zone_id, timestamps) are accepted, so an object can be sent back
// as it was read, but they are ignored: the path names the object and
// If-Match carries the expected version.

func (s *server) listRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := control.RecordFilter{Name: q.Get("name"), Type: q.Get("type")}
	recs, err := s.svc.ListRecords(r.Context(), r.PathValue("zone_id"), f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, recs)
}

func (s *server) createRecord(w http.ResponseWriter, r *http.Request) {
	var rec model.Record
	if err := decodeJSON(w, r, &rec); err != nil {
		s.fail(w, r, err)
		return
	}
	out, rev, err := s.svc.CreateRecord(r.Context(), r.PathValue("zone_id"), &rec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, out.ID, rev, out.Version, out)
}

func (s *server) getRecord(w http.ResponseWriter, r *http.Request) {
	rec, err := s.svc.GetRecord(r.Context(), r.PathValue("zone_id"), r.PathValue("record_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, rec.Version, rec)
}

// putRecord replaces a record with the body.
func (s *server) putRecord(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var rec model.Record
	if err := decodeJSON(w, r, &rec); err != nil {
		s.fail(w, r, err)
		return
	}
	rec.ID, rec.Version = r.PathValue("record_id"), want
	out, rev, err := s.svc.UpdateRecord(r.Context(), r.PathValue("zone_id"), &rec)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, out.Version, out)
}

// patchRecord decodes the body onto a copy of the current record, so
// omitted fields keep their values.
func (s *server) patchRecord(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := readBody(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	zoneID, id := r.PathValue("zone_id"), r.PathValue("record_id")
	var (
		out *model.Record
		rev model.Rev
	)
	err = patchRetry(want, func() error {
		cur, err := s.svc.GetRecord(r.Context(), zoneID, id)
		if err != nil {
			return err
		}
		if want != 0 && cur.Version != want {
			return store.ErrConflict
		}
		rec := *cur
		if err := decodeStrict(body, &rec); err != nil {
			return err
		}
		rec.ID, rec.Version = cur.ID, cur.Version
		out, rev, err = s.svc.UpdateRecord(r.Context(), zoneID, &rec)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, out.Version, out)
}

func (s *server) deleteRecord(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteRecord(r.Context(), r.PathValue("zone_id"), r.PathValue("record_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}
