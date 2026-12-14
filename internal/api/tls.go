package api

import "net/http"

// getTLS serves GET /api/v1/tls: the control plane's key-exchange report
// (tlskex.Monitor.Snapshot): the start-up self-test and, per path
// (control_server: the API listener, edges and admin clients alike; acme:
// the ACME client), the handshakes counted by negotiated group, the hybrid
// total and the most recent result. Read permission, global.
func (s *server) getTLS(w http.ResponseWriter, _ *http.Request) {
	if s.kex == nil {
		writeError(w, http.StatusNotFound, "not_configured", "key-exchange monitoring is not configured", nil)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, s.kex.Snapshot())
}
