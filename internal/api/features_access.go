package api

import (
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// maxAccessBody bounds PUT /zones/{zone_id}/access: up to 10 JWKS
// documents of 64 KiB plus a CA bundle.
const maxAccessBody = 2 << 20

// accessConfigResponse is the PUT /zones/{zone_id}/access response: the
// stored configuration plus the zone's rules that read access signals the
// zone cannot produce (they fail closed at the edge).
type accessConfigResponse struct {
	*model.AccessConfig
	Warnings []control.RuleWarning `json:"warnings"`
}

// serviceTokenList is the GET /zones/{zone_id}/service_tokens response:
// the list envelope plus the zone's rules that read access signals the
// zone cannot produce (for instance after the last token expired).
type serviceTokenList struct {
	Items      []*model.ServiceToken `json:"items"`
	NextCursor string                `json:"next_cursor"`
	Warnings   []control.RuleWarning `json:"warnings"`
}

// warningsResponse is the body of a delete that leaves rules reading
// access signals the zone can no longer produce.
type warningsResponse struct {
	Warnings []control.RuleWarning `json:"warnings"`
}

// deletedWarn writes a delete committed at rev: 204 No Content, or 200
// with the warnings when there are any.
func deletedWarn(w http.ResponseWriter, rev model.Rev, ws []control.RuleWarning) {
	if len(ws) == 0 {
		deleted(w, rev)
		return
	}
	setRevision(w, rev)
	writeJSON(w, http.StatusOK, warningsResponse{Warnings: ws})
}

// serviceTokenSecretResponse carries a service token's client secret,
// shown only in the create and rotate responses.
type serviceTokenSecretResponse struct {
	ClientID     string              `json:"client_id"`
	ClientSecret string              `json:"client_secret"`
	ServiceToken *model.ServiceToken `json:"service_token"`
}

func (s *server) getAccess(w http.ResponseWriter, r *http.Request) {
	ac, err := s.svc.GetAccessConfig(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, ac.Version, ac)
}

// putAccess creates or replaces the zone's access configuration (201 when
// created).
func (s *server) putAccess(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var ac model.AccessConfig
	if err := decodeJSONLimit(w, r, maxAccessBody, &ac); err != nil {
		s.fail(w, r, err)
		return
	}
	res, err := s.svc.PutAccessConfig(r.Context(), r.PathValue("zone_id"), &ac, want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	status := http.StatusOK
	if res.Created {
		status = http.StatusCreated
	}
	ws := res.Warnings
	if ws == nil {
		ws = []control.RuleWarning{}
	}
	setRevision(w, res.Rev)
	writeObject(w, status, res.Config.Version, accessConfigResponse{AccessConfig: res.Config, Warnings: ws})
}

func (s *server) deleteAccess(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ws, rev, err := s.svc.DeleteAccessConfig(r.Context(), r.PathValue("zone_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deletedWarn(w, rev, ws)
}

func (s *server) listServiceTokens(w http.ResponseWriter, r *http.Request) {
	out, ws, err := s.svc.ListServiceTokens(r.Context(), r.PathValue("zone_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := serviceTokenList{Items: out, Warnings: ws}
	if body.Items == nil {
		body.Items = []*model.ServiceToken{}
	}
	if body.Warnings == nil {
		body.Warnings = []control.RuleWarning{}
	}
	writeJSON(w, http.StatusOK, body)
}

// createServiceToken creates a token; the response is the only place its
// client secret appears.
func (s *server) createServiceToken(w http.ResponseWriter, r *http.Request) {
	var req control.ServiceTokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	t, secret, rev, err := s.svc.CreateServiceToken(r.Context(), r.PathValue("zone_id"), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	created(w, r, t.ID, rev, t.Version, serviceTokenSecretResponse{ClientID: t.ID, ClientSecret: secret, ServiceToken: t})
}

func (s *server) getServiceToken(w http.ResponseWriter, r *http.Request) {
	t, err := s.svc.GetServiceToken(r.Context(), r.PathValue("zone_id"), r.PathValue("token_id"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeObject(w, http.StatusOK, t.Version, t)
}

// rotateServiceToken replaces the token's secret and returns the new one
// (shown once).
func (s *server) rotateServiceToken(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	t, secret, rev, err := s.svc.RotateServiceToken(r.Context(), r.PathValue("zone_id"), r.PathValue("token_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeObject(w, http.StatusOK, t.Version, serviceTokenSecretResponse{ClientID: t.ID, ClientSecret: secret, ServiceToken: t})
}

func (s *server) deleteServiceToken(w http.ResponseWriter, r *http.Request) {
	want, err := ifMatch(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ws, rev, err := s.svc.DeleteServiceToken(r.Context(), r.PathValue("zone_id"), r.PathValue("token_id"), want)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	deletedWarn(w, rev, ws)
}
