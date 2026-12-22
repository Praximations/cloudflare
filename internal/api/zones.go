package api

import (
	"errors"
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// maxPatchAttempts bounds how often a PATCH without If-Match is retried
// when a concurrent write changed the object between read and write.
const maxPatchAttempts = 3

// patchRetry runs attempt, the read-modify-write of a PATCH, until it
// succeeds or fails for another reason than a version conflict. With an
// If-Match version (want != 0) a conflict is the client's to handle, so it
// is not retried.
func patchRetry(want uint64, attempt func() error) error {
	for i := 1; ; i++ {
		err := attempt()
		if want != 0 || i >= maxPatchAttempts || !errors.Is(err, store.ErrConflict) {
			return err
		}
	}
}

// createZoneRequest is the body of POST /zones. Settings start from the
// defaults, so a partial settings object only changes what it names.
type createZoneRequest struct {
	Name     string              `json:"name"`
	Settings *model.ZoneSettings `json:"settings"`
}

func (s *server) createZone(w http.ResponseWriter, r *http.Request) {
	defaults := model.DefaultZoneSettings()
	req := createZoneRequest{Settings: &defaults}
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	z, rev, err := s.svc.CreateZone(r.Context(), req.Name, req.Settings)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// Only the hsts warnings (control.HSTSWarnings): a create without HSTS
	// answers the bare zone, as it always did.
	created(w, r, z.ID, rev, z.Version, zoneResponse{Zone: z, Warnings: s.svc.HSTSWarnings(r.Context(), z)})
}

func (s *server) listZones(w http.ResponseWriter, r *http.Request) {
	zones, err := s.svc.ListZones(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, visibleZones(r.Context(), zones)) // a zone-scoped token sees its zones only
}

// zoneResponse is the GET /zones/{zone_id} and PATCH
// /zones/{zone_id}/settings response: the zone plus, when there are any,
// its warnings (control.ZoneWarnings, e.g. origin_unverified on ssl_mode
// full, then control.HSTSWarnings; a PATCH then adds
// control.HSTSChangeWarnings). POST /zones answers it with the hsts
// warnings only.
type zoneResponse struct {
	*model.Zone
	Warnings []control.ZoneWarning `json:"warnings,omitempty"`
}

func (s *server) getZone(w http.ResponseWriter, r *http.Request) {
	z, err := s.svc.GetZone(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, z.Version, zoneResponse{Zone: z, Warnings: s.zoneWarnings(r, z)})
}

func (s *server) deleteZone(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteZone(r.Context(), r.PathValue("zone_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}

// patchZoneSettings decodes the body onto the zone's current settings, so
// omitted fields keep their values. If-Match applies to the zone.
func (s *server) patchZoneSettings(w http.ResponseWriter, r *http.Request) {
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
	id := r.PathValue("zone_id")
	var (
		out  *model.Zone
		rev  model.Rev
		prev model.ZoneSettings // the settings the update replaced (its version is checked)
	)
	err = patchRetry(want, func() error {
		cur, err := s.svc.GetZone(r.Context(), id)
		if err != nil {
			return err
		}
		if want != 0 && cur.Version != want {
			return store.ErrConflict
		}
		prev = cur.Settings
		st := cur.Settings
		if err := decodeStrict(body, &st); err != nil {
			return err
		}
		out, rev, err = s.svc.UpdateZoneSettings(r.Context(), id, st, cur.Version)
		return err
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	// A change that withdraws a published HSTS policy is only seen here
	// (control.HSTSChangeWarnings, after the zone's own warnings).
	ws := append(s.zoneWarnings(r, out), s.svc.HSTSChangeWarnings(prev, out)...)
	writeObject(w, http.StatusOK, out.Version, zoneResponse{Zone: out, Warnings: ws})
}

// zoneWarnings returns the warnings of zone z for its GET and PATCH
// responses: control.ZoneWarnings, then control.HSTSWarnings.
func (s *server) zoneWarnings(r *http.Request, z *model.Zone) []control.ZoneWarning {
	return append(s.svc.ZoneWarnings(z), s.svc.HSTSWarnings(r.Context(), z)...)
}

func (s *server) checkActivation(w http.ResponseWriter, r *http.Request) {
	z, err := s.svc.CheckActivation(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, z.ModRev)
	writeObject(w, http.StatusOK, z.Version, z)
}

func (s *server) activateZone(w http.ResponseWriter, r *http.Request) {
	z, rev, err := s.svc.ForceActivate(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, z.Version, z)
}
