package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// tunnelSecretResponse carries a tunnel's connector secret, shown only in
// the create and rotate responses.
type tunnelSecretResponse struct {
	TunnelID     string        `json:"tunnel_id"`
	TunnelSecret string        `json:"tunnel_secret"`
	Tunnel       *model.Tunnel `json:"tunnel"`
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
	t, secret, rev, err := s.svc.CreateTunnel(r.Context(), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, t.ID, rev, t.Version, tunnelSecretResponse{TunnelID: t.ID, TunnelSecret: secret, Tunnel: t})
}

func (s *server) getTunnel(w http.ResponseWriter, r *http.Request) {
	t, err := s.svc.GetTunnel(r.Context(), r.PathValue("tunnel_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, t.Version, t)
}

// rotateTunnelSecret replaces the tunnel's secret and returns the new one
// (shown once).
func (s *server) rotateTunnelSecret(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	t, secret, rev, err := s.svc.RotateTunnelSecret(r.Context(), r.PathValue("tunnel_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, t.Version, tunnelSecretResponse{TunnelID: t.ID, TunnelSecret: secret, Tunnel: t})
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
