package api

import (
	"errors"
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
)

// Staged rollout endpoints (ARCHITECTURE.md §6e), admin token:
//
//	GET  /api/v1/config/rollout          the rollout state and every edge's target vs applied revision
//	POST /api/v1/config/rollout/approve  {"rev":N}: roll out the held candidate N in stages
//	POST /api/v1/config/rollout/abort    optional {"rev":N}: halt the candidate, every edge back to stable
//	POST /api/v1/config/preview          compile the desired state without publishing; guard stats and lane
//
// While the state says seeding with a seed_hold (after a restart the edges'
// reports could not tell which revision is stable, e.g. a first deployment
// whose edges run nothing), approve {"rev":N} with N the latest revision
// sends it to every edge at once.
//
// Approve and abort answer 409 rollout_conflict when the rollout is not in
// the state they need (nothing held, another revision, nothing in flight),
// and approve if edges know N with other content, from before the store was
// restored from a backup: the same data follows under a later number.
//
// The state (GET, and the answers of approve and abort) lists the key ids
// every published config is signed with in signing_keys and, in the same
// order, each key's signature algorithm ("ed25519", "mldsa65") in
// signing_key_algs; both are [] while configs are published unsigned.

// rolloutRoutes registers the rollout endpoints.
func (s *server) rolloutRoutes(mux *http.ServeMux) {
	s.handle(mux, "/api/v1/config/rollout", methods{"GET": s.rolloutStatus})
	s.handle(mux, "/api/v1/config/rollout/approve", methods{"POST": s.approveRollout})
	s.handle(mux, "/api/v1/config/rollout/abort", methods{"POST": s.abortRollout})
	s.handle(mux, "/api/v1/config/preview", methods{"POST": s.previewRollout})
}

// rolloutRequest is the body of approve (rev required) and abort (rev
// optional: when set, the abort only applies to that candidate).
type rolloutRequest struct {
	Rev uint64 `json:"rev"`
}

// rolloutFail maps ErrRolloutConflict to 409, then falls back to fail.
func (s *server) rolloutFail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, control.ErrRolloutConflict) {
		writeError(w, http.StatusConflict, "rollout_conflict", err.Error(), nil)
		return
	}
	s.fail(w, r, err)
}

func (s *server) rolloutStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.svc.RolloutStatus(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *server) approveRollout(w http.ResponseWriter, r *http.Request) {
	var req rolloutRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	if req.Rev == 0 {
		s.fail(w, r, badRequest(`rev is required: the held candidate's revision, as in {"rev":12}`))
		return
	}
	st, err := s.svc.ApproveRollout(r.Context(), req.Rev)
	if err != nil {
		s.rolloutFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *server) abortRollout(w http.ResponseWriter, r *http.Request) {
	b, err := readBody(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req rolloutRequest
	if len(b) > 0 {
		if err := decodeStrict(b, &req); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	st, err := s.svc.AbortRollout(r.Context(), req.Rev)
	if err != nil {
		s.rolloutFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// previewRollout compiles the current desired state and reports what the
// rollout guard says about it against the stable revision: the stats of
// both, the violations that would hold it and the lane it would take.
// Nothing is published.
func (s *server) previewRollout(w http.ResponseWriter, r *http.Request) {
	p, err := s.svc.PreviewRollout(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}
