package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// tunnelSecretResponse carries a tunnel's connector secret, shown only in
// the response that issued it: create, rotate, or PATCH when the tunnel
// leaves auth "key". Omitted when none was issued.
type tunnelSecretResponse struct {
	TunnelID     string                  `json:"tunnel_id"`
	TunnelSecret string                  `json:"tunnel_secret,omitempty"`
	Tunnel       *model.Tunnel           `json:"tunnel"`
	Warnings     []control.TunnelWarning `json:"warnings,omitempty"`
}

func (s *server) listTunnels(w http.ResponseWriter, r *http.Request) {
	out, err := s.svc.ListTunnels(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, out)
}

// createTunnel creates a tunnel; the response is the only place its
// connector secret appears.
func (s *server) createTunnel(w http.ResponseWriter, r *http.Request) {
	var req control.TunnelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	t, secret, rev, err := s.svc.CreateTunnel(requestContext(w, r), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	resp := tunnelSecretResponse{TunnelID: t.ID, TunnelSecret: secret, Tunnel: t}
	if st, err := s.svc.TunnelStatus(r.Context(), t.ID); err == nil { // it can be gone already
		resp.Warnings = st.Warnings
	}
	created(w, r, t.ID, rev, t.Version, resp)
}

// getTunnel returns the tunnel with what its live connections authenticated
// with and its warnings (control.TunnelStatus).
func (s *server) getTunnel(w http.ResponseWriter, r *http.Request) {
	t, err := s.svc.TunnelStatus(r.Context(), r.PathValue("tunnel_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, t.Version, t)
}

func (s *server) deleteTunnel(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rev, err := s.svc.DeleteTunnel(r.Context(), r.PathValue("tunnel_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deleted(w, rev)
}
