package api

import (
	"errors"
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// Fleet endpoints (ARCHITECTURE.md §6f): join tokens, nodes, the health
// feed and scaling plan dry runs under /api/v1 (admin token), and the
// edge-facing enrollment endpoints under /edge/v1 (fleet_edge.go), which
// authenticate with join and node tokens instead.

// fleetRoutes registers the node and enrollment endpoints.
func (s *server) fleetRoutes(mux *http.ServeMux) {
	s.handle(mux, "/api/v1/join_tokens", methods{"GET": s.listJoinTokens, "POST": s.createJoinToken})
	s.handle(mux, "/api/v1/join_tokens/{token_id}", methods{"GET": s.getJoinToken, "DELETE": s.deleteJoinToken})

	const node = "/api/v1/nodes/{node_id}"
	s.handle(mux, "/api/v1/nodes", methods{"GET": s.listNodes})
	s.handle(mux, node, methods{"GET": s.getNode, "PATCH": s.patchNode, "DELETE": s.deleteNode})
	s.handle(mux, node+"/drain", methods{"POST": s.drainNode})
	s.handle(mux, node+"/undrain", methods{"POST": s.undrainNode})
	s.handle(mux, node+"/rotate_token", methods{"POST": s.rotateNodeToken})

	s.handle(mux, "/api/v1/fleet/feed", methods{"GET": s.fleetFeed})
	s.handle(mux, "/api/v1/fleet/plan", methods{"GET": s.fleetPlan})
}

// fleetFail maps the fleet's errors, then falls back to fail.
func (s *server) fleetFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, control.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", `Bearer realm="edge"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error(), nil)
	case errors.Is(err, control.ErrRateLimited):
		// One attempt refills every 6s (10 per minute).
		w.Header().Set("Retry-After", "6")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts; retry later", nil)
	case errors.Is(err, control.ErrNotConfigured):
		writeError(w, http.StatusNotFound, "not_configured", err.Error(), nil)
	default:
		s.fail(w, r, err)
	}
}

// ---- join tokens -------------------------------------------------------------

// createJoinTokenRequest is the body of POST /join_tokens.
type createJoinTokenRequest struct {
	Description string             `json:"description"`
	TTL         model.Duration     `json:"ttl"`      // e.g. "30m"; default 1h, at most 168h
	MaxUses     int                `json:"max_uses"` // default 1, at most 1000
	Defaults    model.NodeDefaults `json:"defaults"`
}

// createJoinTokenResponse carries the plaintext token, shown only here.
type createJoinTokenResponse struct {
	Token     string           `json:"token"`
	JoinToken *model.JoinToken `json:"join_token"`
}

func (s *server) createJoinToken(w http.ResponseWriter, r *http.Request) {
	var req createJoinTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	plain, jt, rev, err := s.svc.CreateJoinToken(r.Context(), req.Description, req.TTL.D(), req.MaxUses, req.Defaults)
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	created(w, r, jt.ID, rev, jt.Version, createJoinTokenResponse{Token: plain, JoinToken: jt})
}

func (s *server) listJoinTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.svc.ListJoinTokens(r.Context())
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeList(w, tokens)
}

func (s *server) getJoinToken(w http.ResponseWriter, r *http.Request) {
	jt, err := s.svc.GetJoinToken(r.Context(), r.PathValue("token_id"))
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, jt.Version, jt)
}

func (s *server) deleteJoinToken(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteJoinToken(r.Context(), r.PathValue("token_id"), want)
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	deleted(w, rev)
}

// ---- health feed and scaling plan ----------------------------------------------

// fleetFeed returns the current health feed (contract C4).
func (s *server) fleetFeed(w http.ResponseWriter, r *http.Request) {
	f := s.svc.FleetFeed()
	if f == nil {
		writeError(w, http.StatusNotFound, "not_found", "no health feed has been published yet", nil)
		return
	}
	writeJSON(w, http.StatusOK, f)
}

// fleetPlan returns a scaling plan dry run; nothing is executed.
func (s *server) fleetPlan(w http.ResponseWriter, r *http.Request) {
	plan, err := s.svc.FleetPlan(r.Context())
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, plan)
}
