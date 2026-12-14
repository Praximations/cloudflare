package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// Edge-facing enrollment endpoints (contract C3). They need no admin
// token: enrollment authenticates with a join token in the body, rotation
// with the node's current token as a bearer token. Both answer with a
// configsync.Identity. Refusals are a uniform 401 whatever the reason, so
// the endpoints are no oracle. Bodies are decoded leniently (unknown fields
// are ignored) so that newer edges stay compatible.
//
// Enrollment attempts are rate limited per client address, taken from the
// connection (r.RemoteAddr). Behind a reverse proxy every edge would share
// the proxy's address; X-Forwarded-For is deliberately not trusted.

// edgeRoutes mounts EnrollPath and RotatePath on root. They are more
// specific than the Hub's "/edge/v1/" mount, so the Hub keeps serving
// PollPath and FeedPath. Without a Service there is nothing to mount.
func (s *server) edgeRoutes(root *http.ServeMux) {
	if s.svc == nil {
		return
	}
	root.HandleFunc(configsync.EnrollPath, s.auditEdge(AuditEnroll, s.edgeEnroll))
	root.HandleFunc(configsync.RotatePath, s.auditEdge(AuditRotate, s.edgeRotate))
}

// edgeEnroll answers POST EnrollPath: 201 Identity.
func (s *server) edgeEnroll(w http.ResponseWriter, r *http.Request) {
	if !postOnly(w, r) {
		return
	}
	var req configsync.EnrollRequest
	if err := decodeEdgeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	noteEdge(r, joinPrincipal(req.JoinToken), "") // the join token's ID, never its secret
	id, err := s.svc.Enroll(r.Context(), req, remoteIP(r))
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	noteEdge(r, "", id.NodeID)
	writeJSON(w, http.StatusCreated, id)
}

// edgeRotate answers POST RotatePath with "Authorization: Bearer <current
// node token>": 200 Identity with a new token. The previous token keeps
// working until the new one is first used (bounded by the control plane's
// rotate grace), and presenting it again meanwhile with the same
// request_id answers the same identity, so an edge that lost the answer
// retries safely; with a wrong or missing request_id it is 401
// (control.RotateNodeTokenFor).
func (s *server) edgeRotate(w http.ResponseWriter, r *http.Request) {
	if !postOnly(w, r) {
		return
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="edge"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "a node bearer token is required", nil)
		return
	}
	var req configsync.RotateRequest
	if err := decodeEdgeJSON(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	noteEdge(r, nodePrincipal(req.EdgeID), "")
	id, err := s.svc.RotateNodeTokenFor(r.Context(), req, token)
	if err != nil {
		s.fleetFail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, id)
}

// postOnly answers anything but POST with a JSON 405.
func postOnly(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodPost {
		return true
	}
	w.Header().Set("Allow", http.MethodPost)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method "+r.Method+" is not allowed here", nil)
	return false
}

// decodeEdgeJSON decodes one JSON value of at most configsync.MaxEnrollBody
// bytes into v. Unknown fields are ignored; trailing data is not.
func decodeEdgeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, configsync.MaxEnrollBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &requestError{status: http.StatusRequestEntityTooLarge, code: "too_large", msg: "the request body is too large"}
		}
		return badRequest("reading the request body failed")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return badRequest("the request body is empty")
		}
		return badRequest("malformed JSON body: " + err.Error())
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return badRequest("unexpected data after the JSON body")
	}
	return nil
}

// remoteIP returns the client address of the connection.
func remoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
