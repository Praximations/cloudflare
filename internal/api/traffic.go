package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// ---- routes -------------------------------------------------------------------

func (s *server) listRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := s.svc.ListRoutes(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, routes)
}

func (s *server) createRoute(w http.ResponseWriter, r *http.Request) {
	var rt model.Route
	if err := decodeJSON(w, r, &rt); err != nil {
		s.fail(w, r, err)
		return
	}
	out, rev, err := s.svc.CreateRoute(r.Context(), r.PathValue("zone_id"), &rt)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, out.ID, rev, out.Version, out)
}

func (s *server) getRoute(w http.ResponseWriter, r *http.Request) {
	rt, err := s.svc.GetRoute(r.Context(), r.PathValue("zone_id"), r.PathValue("route_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, rt.Version, rt)
}

func (s *server) putRoute(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var rt model.Route
	if err := decodeJSON(w, r, &rt); err != nil {
		s.fail(w, r, err)
		return
	}
	rt.ID, rt.Version = r.PathValue("route_id"), want
	out, rev, err := s.svc.UpdateRoute(r.Context(), r.PathValue("zone_id"), &rt)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, out.Version, out)
}

func (s *server) deleteRoute(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteRoute(r.Context(), r.PathValue("zone_id"), r.PathValue("route_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}

// ---- pools --------------------------------------------------------------------

func (s *server) listPools(w http.ResponseWriter, r *http.Request) {
	pools, err := s.svc.ListPools(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, pools)
}

// poolResponse is the POST /pools and PUT /pools/{pool_id} response: the
// stored pool plus, when there are any, the origins the edges refuse to
// dial unless an edge option allows them (control.PoolWarnings). An origin
// no edge will ever dial is refused instead (422).
type poolResponse struct {
	*model.Pool
	Warnings []control.OriginWarning `json:"warnings,omitempty"`
}

func (s *server) createPool(w http.ResponseWriter, r *http.Request) {
	var p model.Pool
	if err := decodeJSON(w, r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	out, rev, err := s.svc.CreatePool(r.Context(), &p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, out.ID, rev, out.Version, poolResponse{Pool: out, Warnings: s.svc.PoolWarnings(out)})
}

func (s *server) getPool(w http.ResponseWriter, r *http.Request) {
	p, err := s.svc.GetPool(r.Context(), r.PathValue("pool_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, p.Version, p)
}

// putPool replaces a pool; "zones" absent (or null) keeps its sharing.
func (s *server) putPool(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var p model.Pool
	if err := decodeJSON(w, r, &p); err != nil {
		s.fail(w, r, err)
		return
	}
	p.ID, p.Version = r.PathValue("pool_id"), want
	out, rev, err := s.svc.UpdatePool(r.Context(), &p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, out.Version, poolResponse{Pool: out, Warnings: s.svc.PoolWarnings(out)})
}

// patchPool changes a pool's sharing ({"zones": [...]}, as PATCH
// /lists/{list_id}); If-Match applies to the pool. Unsharing a zone whose
// routes use the pool is 409 in_use naming the zones.
func (s *server) patchPool(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req sharingRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	out, rev, err := s.svc.SetPoolSharing(r.Context(), r.PathValue("pool_id"), req.Zones, want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, out.Version, poolResponse{Pool: out, Warnings: s.svc.PoolWarnings(out)})
}

func (s *server) deletePool(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeletePool(r.Context(), r.PathValue("pool_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}

func (s *server) poolHealth(w http.ResponseWriter, r *http.Request) {
	health, err := s.svc.PoolHealth(r.Context(), r.PathValue("pool_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, health)
}
