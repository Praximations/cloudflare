package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// How a tunnel's connectors authenticate: its secret and the grace of its
// rotation, its mode, and the public keys registered for connectors.

// requestContext returns r's context with the request ID its audit entries
// carry (none without an audit log), for the control plane's log.
func requestContext(w http.ResponseWriter, r *http.Request) context.Context {
	return control.WithRequestID(r.Context(), w.Header().Get("X-Request-ID"))
}

// failTunnel is fail that also knows control.ErrTunnelGraceActive.
func (s *server) failTunnel(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, control.ErrTunnelGraceActive) {
		writeError(w, http.StatusConflict, "grace_active", err.Error(), nil)
		return
	}
	s.fail(w, r, err)
}

// setChangeRevision reports the revision of c, if it changed anything.
func setChangeRevision(w http.ResponseWriter, c *control.TunnelChange) {
	if c.Rev != 0 {
		setRevision(w, c.Rev)
	}
}

func (s *server) writeTunnelChange(w http.ResponseWriter, c *control.TunnelChange) {
	setChangeRevision(w, c)
	writeObject(w, http.StatusOK, c.Tunnel.Version, tunnelSecretResponse{TunnelID: c.Tunnel.ID, TunnelSecret: c.Secret, Tunnel: c.Tunnel, Warnings: c.Warnings})
}

// patchTunnel sets the tunnel's authentication mode.
func (s *server) patchTunnel(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		Auth string `json:"auth"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.svc.SetTunnelAuth(requestContext(w, r), r.PathValue("tunnel_id"), want, req.Auth)
	if err != nil {
		s.failTunnel(w, r, err)
		return
	}
	s.writeTunnelChange(w, c)
}

// rotateTunnelSecret replaces the tunnel's secret and returns the new one
// (shown once). The secret it replaces stays valid for the body's grace,
// model.DefaultTunnelSecretGrace without one; "0s" revokes it at once.
func (s *server) rotateTunnelSecret(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	grace, err := rotateGrace(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.svc.RotateTunnelSecretGrace(requestContext(w, r), r.PathValue("tunnel_id"), want, grace)
	if err != nil {
		s.failTunnel(w, r, err)
		return
	}
	s.writeTunnelChange(w, c)
}

// rotateGrace reads the optional body {"grace":"24h"}.
func rotateGrace(w http.ResponseWriter, r *http.Request) (time.Duration, error) {
	b, err := readBody(w, r)
	if err != nil {
		return 0, err
	}
	var req struct {
		Grace *string `json:"grace"`
	}
	if len(bytes.TrimSpace(b)) > 0 {
		if err := decodeStrict(b, &req); err != nil {
			return 0, err
		}
	}
	if req.Grace == nil {
		return model.DefaultTunnelSecretGrace, nil
	}
	d, err := time.ParseDuration(*req.Grace)
	if err != nil {
		return 0, model.Invalid("grace", `must be a duration such as "24h" or "0s"`)
	}
	return d, nil
}

// endTunnelSecretGrace revokes the secret that the last rotation replaced.
func (s *server) endTunnelSecretGrace(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.svc.EndTunnelSecretGrace(requestContext(w, r), r.PathValue("tunnel_id"), want)
	if err != nil {
		s.failTunnel(w, r, err)
		return
	}
	s.writeTunnelChange(w, c)
}

func (s *server) listTunnelKeys(w http.ResponseWriter, r *http.Request) {
	keys, err := s.svc.ListTunnelKeys(r.Context(), r.PathValue("tunnel_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeList(w, keys)
}

func (s *server) getTunnelKey(w http.ResponseWriter, r *http.Request) {
	k, err := s.svc.GetTunnelKey(r.Context(), r.PathValue("tunnel_id"), r.PathValue("key_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, k)
}

// tunnelKeyResponse is the answer to a registered key.
type tunnelKeyResponse struct {
	Key      *model.TunnelKey        `json:"key"`
	Tunnel   *model.Tunnel           `json:"tunnel"`
	Warnings []control.TunnelWarning `json:"warnings,omitempty"`
}

// addTunnelKey registers a connector's public key. If-Match and the ETag
// are the tunnel's version.
func (s *server) addTunnelKey(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req struct {
		PublicKeyPEM string `json:"public_key_pem"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	k, c, err := s.svc.AddTunnelKey(requestContext(w, r), r.PathValue("tunnel_id"), want, req.PublicKeyPEM)
	if err != nil {
		s.failTunnel(w, r, err)
		return
	}
	created(w, r, k.ID, c.Rev, c.Tunnel.Version, tunnelKeyResponse{Key: k, Tunnel: c.Tunnel, Warnings: c.Warnings})
}

// deleteTunnelKey answers 204, or 200 with the warnings the tunnel has
// after it.
func (s *server) deleteTunnelKey(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.svc.DeleteTunnelKey(requestContext(w, r), r.PathValue("tunnel_id"), r.PathValue("key_id"), want)
	if err != nil {
		s.failTunnel(w, r, err)
		return
	}
	if len(c.Warnings) == 0 {
		deleted(w, c.Rev)
		return
	}
	setChangeRevision(w, c)
	writeObject(w, http.StatusOK, c.Tunnel.Version, struct {
		Warnings []control.TunnelWarning `json:"warnings"`
	}{c.Warnings})
}
