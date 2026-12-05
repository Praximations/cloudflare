package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
)

// purgeCache records a cache purge. Purges reach the edges with the next
// config snapshot (rollout latency); the response reports the stored
// purge and the zone's watermark.
func (s *server) purgeCache(w http.ResponseWriter, r *http.Request) {
	var req control.PurgeRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	res, rev, err := s.svc.PurgeCache(r.Context(), r.PathValue("zone_id"), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeJSON(w, http.StatusOK, res)
}
