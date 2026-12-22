package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
)

// Platform secret rotation and ACME account key endpoints. No answer ever
// holds a secret, a key or a digest of either; the ACME key's RFC 7638
// thumbprint is of its public key.
//
//	GET  /api/v1/platform_secret/rotation        the rotation in progress, the last one, the secret's age
//	POST /api/v1/platform_secret/rotation        start a rotation (admin; body empty or {}): 202
//	POST /api/v1/platform_secret/rotation/abort  abort it while in phase accept (admin; body empty or {})
//	GET  /api/v1/acme_account                    the ACME account: URL, key type and thumbprint, pending rollover
//	POST /api/v1/acme_account/rollover           replace the ACME account key (admin; body empty or
//	                                             {"expect_key_thumbprint":"..."})
//
// The admin-only routes need an admin token (permUnmapped); every call that
// changes something is audited (intent and outcome, no body).

// acmeRolloverTimeout bounds one account key rollover. It runs on, and
// ends, even if the client goes away: an abandoned key change would leave
// its outcome unknown.
const acmeRolloverTimeout = 2 * time.Minute

// secretRoutes registers the endpoints.
func (s *server) secretRoutes(mux *http.ServeMux) {
	s.handle(mux, "/api/v1/platform_secret/rotation", methods{"GET": s.secretRotationStatus, "POST": s.rotatePlatformSecret})
	s.handle(mux, "/api/v1/platform_secret/rotation/abort", methods{"POST": s.abortSecretRotation})
	s.handle(mux, "/api/v1/acme_account", methods{"GET": s.acmeAccount})
	s.handle(mux, "/api/v1/acme_account/rollover", methods{"POST": s.rolloverACMEAccount})
}

// secretRotationResponse is the answer of the rotation endpoints.
type secretRotationResponse struct {
	control.PlatformSecretStatus
	// RetireGrace and StallAfter are durations as Go writes them ("37m0s").
	RetireGrace string `json:"retire_grace"`
	StallAfter  string `json:"stall_after"`
	// Warnings is set by POST: what a rotation means for older edges.
	Warnings []string `json:"warnings,omitempty"`
}

func rotationResponse(st control.PlatformSecretStatus) secretRotationResponse {
	return secretRotationResponse{PlatformSecretStatus: st, RetireGrace: st.RetireGrace.String(), StallAfter: st.StallAfter.String()}
}

// rotationWarnings are POST's warnings: what edges built before rotation
// support do, and how long a rotation takes.
func rotationWarnings(st control.PlatformSecretStatus) []string {
	return []string{
		"edges built before platform secret rotation support ignore the keys a rotation adds: until they run phase sign they " +
			"re-challenge visitors whose clearance was signed with the new key (by edges already in phase sign), afterwards those " +
			"whose clearance was signed with the previous key, for up to " + st.RetireGrace.String(),
		"after a leak, clearances forged with the previous key pass until an edge stops accepting that key: when it runs phase sign " +
			"on edges built before rotation support, when it runs the revision that retires the key on others",
		"the rotation advances once each phase's revision reaches every live edge (and the rollout's stable revision), then keeps " +
			"the previous key accepted for " + st.RetireGrace.String() + "; a phase that waits longer than " + st.StallAfter.String() +
			" raises platform_secret_rotation_stalled (GET /api/v1/config/status)",
	}
}

// readEmptyBody accepts an empty body or {}.
func readEmptyBody(w http.ResponseWriter, r *http.Request) error {
	b, err := readBody(w, r)
	if err != nil || len(b) == 0 {
		return err
	}
	return decodeStrict(b, &struct{}{})
}

// secretFail maps the rotation and rollover errors, then falls back to
// fail.
func (s *server) secretFail(w http.ResponseWriter, r *http.Request, err error) {
	for _, m := range []struct {
		err    error
		status int
		code   string
	}{
		{control.ErrRotationInProgress, http.StatusConflict, "rotation_in_progress"},
		{control.ErrRotationUnreadable, http.StatusConflict, "rotation_unreadable"},
		{control.ErrNoRotation, http.StatusConflict, "no_rotation"},
		{control.ErrRotationNotAbortable, http.StatusConflict, "rotation_not_abortable"},
		{control.ErrNotConfigured, http.StatusNotFound, "not_configured"},
		{control.ErrACMERolloverBusy, http.StatusConflict, "acme_rollover_in_progress"},
		{control.ErrACMERolloverUnavailable, http.StatusConflict, "rollover_unavailable"},
		{control.ErrACMEKeyChanged, http.StatusConflict, "acme_key_changed"},
		{control.ErrACMERolloverRefused, http.StatusBadGateway, "acme_ca_error"},
		{control.ErrACMERolloverUnresolved, http.StatusServiceUnavailable, "acme_rollover_unresolved"},
	} {
		if errors.Is(err, m.err) {
			writeError(w, m.status, m.code, err.Error(), nil)
			return
		}
	}
	s.fail(w, r, err)
}

func (s *server) secretRotationStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.svc.PlatformSecretStatus(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, rotationResponse(st))
}

func (s *server) rotatePlatformSecret(w http.ResponseWriter, r *http.Request) {
	if err := readEmptyBody(w, r); err != nil {
		s.fail(w, r, err)
		return
	}
	st, rev, err := s.svc.RotatePlatformSecret(r.Context())
	if err != nil {
		s.secretFail(w, r, err)
		return
	}
	resp := rotationResponse(st)
	resp.Warnings = rotationWarnings(st)
	setRevision(w, rev)
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *server) abortSecretRotation(w http.ResponseWriter, r *http.Request) {
	if err := readEmptyBody(w, r); err != nil {
		s.fail(w, r, err)
		return
	}
	st, rev, err := s.svc.AbortPlatformSecretRotation(r.Context())
	if err != nil {
		s.secretFail(w, r, err)
		return
	}
	setRevision(w, rev)
	writeJSON(w, http.StatusOK, rotationResponse(st))
}

func (s *server) acmeAccount(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.ACMEAccountStatus())
}

// acmeRolloverRequest is the optional body of POST
// /api/v1/acme_account/rollover. ExpectKeyThumbprint, if set, must be the
// current key's thumbprint (GET /api/v1/acme_account): a retried request
// whose first attempt rolled the key over then answers 409
// acme_key_changed instead of rolling it over again.
type acmeRolloverRequest struct {
	ExpectKeyThumbprint string `json:"expect_key_thumbprint"`
}

func (s *server) rolloverACMEAccount(w http.ResponseWriter, r *http.Request) {
	b, err := readBody(w, r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req acmeRolloverRequest
	if len(b) > 0 {
		if err := decodeStrict(b, &req); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), acmeRolloverTimeout)
	defer cancel()
	res, err := s.svc.RolloverACMEAccountKey(ctx, req.ExpectKeyThumbprint)
	if err != nil {
		s.secretFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
