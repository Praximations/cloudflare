package configsync

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// PollPath is the URL path of the edge long-poll endpoint.
const PollPath = "/edge/v1/poll"

// ReportPath is the URL path of the report-only endpoint: the edge posts
// its status and the Hub records it and answers at once, without a config
// (see serveReport). It lets a status reach the control plane without
// waiting for the next long poll.
const ReportPath = "/edge/v1/report"

// MaxRequestBody bounds the size of a poll (or report) request body.
const MaxRequestBody = 1 << 20

// pollRequest is the JSON body of a poll.
type pollRequest struct {
	EdgeID string  `json:"edge_id"`
	Have   Version `json:"have"`
	Status *Status `json:"status,omitempty"`
	WaitMS int64   `json:"wait_ms"`
	// Sent is the edge's clock when it sent the request (HTTPSource stamps
	// every poll and report-only request); zero from edges that do not
	// stamp it. The Hub keeps it, as the edge sent it, with the summary
	// the request brings (EdgeSummary.Sent): with the Hub's receive time
	// it bounds the edge's clock offset more tightly than Status.Reported,
	// which is older by however long the status waited to be sent. By it
	// the Hub also tells that a later request of the edge came first
	// (Hub.report). It is outside the status: it does not count against
	// MaxSummaryBytes or any other reporting limit. Its value is never
	// checked here (an edge clock far off is not a reason to refuse a poll;
	// the reader judges it), but like any field it must decode: a value that
	// is not an RFC 3339 time makes the request malformed (400).
	Sent time.Time `json:"sent,omitzero"`
}

// reportRequest is the JSON body of a report-only request.
type reportRequest struct {
	EdgeID string  `json:"edge_id"`
	Status *Status `json:"status"`
	// Sent: as pollRequest.Sent.
	Sent time.Time `json:"sent,omitzero"`
}

// Handler returns the HTTP handler edges poll: POST PollPath for configs,
// POST ReportPath for report-only requests (see serveReport) and POST
// FeedPath for the observed-state feed (see serveFeed). A config poll
// records the piggybacked status, then holds the request open for up to
// min(wait_ms, MaxWait) until a config newer than the edge's is available:
// 200 with the gzip-encoded config, or 204 if none arrives in time. With
// HubOptions.Target the config is the edge's target instead, served as soon
// as it differs from the edge's (newer or older; see target.go), and a held
// edge gets 204. Every endpoint authenticates the same way
// (HubOptions.EdgeToken or HubOptions.Authorize) and answers 401 on
// failure. With Authorize, the edge is authorized again before a held
// request is answered, so an edge revoked during the wait (whose
// revocation's publish wakes the request) receives nothing. A status that
// breaks the reporting limits (see Hub.Report) is answered 400.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PollPath, h.servePoll)
	mux.HandleFunc(ReportPath, h.serveReport)
	mux.HandleFunc(FeedPath, h.serveFeed)
	return mux
}

// serveReport answers POST ReportPath: it authenticates and validates the
// request exactly like a poll (same body limit, same status checks),
// records the status and answers 204 at once. The status is required.
func (h *Hub) serveReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := h.preAuth(w, r)
	if !ok {
		return
	}
	var req reportRequest
	if code, err := decodeBody(w, r, &req, "report"); err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	if err := CheckEdgeID(req.EdgeID); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Status == nil {
		http.Error(w, "report request without a status", http.StatusBadRequest)
		return
	}
	if err := checkStatusOwner(req.EdgeID, req.Status); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if !h.edgeAuth(w, token, req.EdgeID) {
		return
	}
	if code, err := h.recordPoll(r.Context(), pollRequest{EdgeID: req.EdgeID, Status: req.Status, Sent: req.Sent}); err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) servePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := h.preAuth(w, r)
	if !ok {
		return
	}
	req, code, err := decodePoll(w, r)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	if !h.edgeAuth(w, token, req.EdgeID) {
		return
	}
	if code, err := h.recordPoll(r.Context(), req); err != nil {
		http.Error(w, err.Error(), code)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.pollWait(req.WaitMS))
	defer cancel()
	p, err := h.nextFor(ctx, req.EdgeID, req.Have)
	if err != nil {
		if r.Context().Err() != nil {
			return // the edge went away; nobody is listening
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if !h.edgeAuth(w, token, req.EdgeID) { // again: revoked during the wait?
		return
	}
	h.noteServed(req.EdgeID, p)
	writeConfig(w, p)
}

// preAuth runs the checks that need no request body: in shared-token mode
// the whole check, in per-edge mode only that a bearer token is present
// (edgeAuth completes it once the edge ID is known). On failure it answers
// 401 and reports false.
func (h *Hub) preAuth(w http.ResponseWriter, r *http.Request) (token string, ok bool) {
	token, hasBearer := bearerToken(r)
	switch {
	case h.authorize != nil:
		ok = hasBearer
	case h.tokenSum == nil:
		ok = true
	default:
		// Both sides are hashed first so the comparison takes the same
		// time whatever the token length.
		sum := sha256.Sum256([]byte(token))
		ok = hasBearer && subtle.ConstantTimeCompare(sum[:], h.tokenSum[:]) == 1
	}
	if !ok {
		unauthorized(w)
	}
	return token, ok
}

// edgeAuth completes per-edge authorization for edgeID. In shared-token
// mode it always succeeds (preAuth did the work).
func (h *Hub) edgeAuth(w http.ResponseWriter, token, edgeID string) bool {
	if h.authorize == nil || h.authorize(token, edgeID) {
		return true
	}
	unauthorized(w)
	return false
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="edge"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// bearerToken returns the token of an "Authorization: Bearer <token>"
// header (scheme case-insensitive) and whether there was a non-empty one.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// decodePoll parses and validates the request body. On failure it returns
// the HTTP status to answer with.
func decodePoll(w http.ResponseWriter, r *http.Request) (pollRequest, int, error) {
	var req pollRequest
	if code, err := decodeBody(w, r, &req, "poll"); err != nil {
		return req, code, err
	}
	if err := CheckEdgeID(req.EdgeID); err != nil {
		return req, http.StatusBadRequest, err
	}
	if err := edgeconfig.CheckEpoch(req.Have.Epoch); err != nil {
		return req, http.StatusBadRequest, errors.New("have: " + err.Error())
	}
	if st := req.Status; st != nil {
		if err := checkStatusOwner(req.EdgeID, st); err != nil {
			return req, http.StatusBadRequest, err
		}
	}
	return req, 0, nil
}

// decodeBody decodes a JSON request body of at most MaxRequestBody bytes
// into v. On failure it returns the HTTP status to answer with.
func decodeBody(w http.ResponseWriter, r *http.Request, v any, what string) (int, error) {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxRequestBody)).Decode(v); err != nil {
		if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
			return http.StatusRequestEntityTooLarge, errors.New("request body too large")
		}
		return http.StatusBadRequest, errors.New("malformed " + what + " request: " + err.Error())
	}
	return 0, nil
}

// checkStatusOwner fills in an empty st.EdgeID with edgeID and rejects a
// status that names another edge.
func checkStatusOwner(edgeID string, st *Status) error {
	if st.EdgeID == "" {
		st.EdgeID = edgeID
	}
	if st.EdgeID != edgeID {
		return errors.New("status edge_id does not match request edge_id")
	}
	return nil
}

// recordPoll records the piggybacked status, with the request's send time
// (pollRequest.Sent) for the summary it may bring, or refreshes the
// liveness of a known edge that sent none.
func (h *Hub) recordPoll(_ context.Context, req pollRequest) (int, error) {
	if req.Status == nil {
		h.touch(req.EdgeID)
		return 0, nil
	}
	if err := h.report(*req.Status, req.Sent, true); err != nil {
		if errors.Is(err, errTooManyEdges) {
			return http.StatusServiceUnavailable, err
		}
		return http.StatusBadRequest, err
	}
	return 0, nil
}

// pollWait converts the requested wait to a duration within [0, MaxWait].
func (h *Hub) pollWait(waitMS int64) time.Duration {
	switch {
	case waitMS <= 0:
		return 0
	case waitMS >= h.maxWait.Milliseconds():
		return h.maxWait
	default:
		return time.Duration(waitMS) * time.Millisecond
	}
}

func writeConfig(w http.ResponseWriter, p *published) {
	hdr := w.Header()
	hdr.Set("Content-Type", edgeconfig.ContentType)
	hdr.Set("Content-Encoding", "gzip")
	hdr.Set("Content-Length", strconv.Itoa(len(p.gz)))
	hdr.Set("Cache-Control", "no-store")
	hdr.Set(HeaderConfigEpoch, p.cfg.Epoch)
	hdr.Set(HeaderConfigRev, strconv.FormatUint(p.cfg.Rev, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(p.gz) // a failed write means the edge went away
}
