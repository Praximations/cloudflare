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

// MaxRequestBody bounds the size of a poll request body.
const MaxRequestBody = 1 << 20

// pollRequest is the JSON body of a poll.
type pollRequest struct {
	EdgeID string  `json:"edge_id"`
	Have   Version `json:"have"`
	Status *Status `json:"status,omitempty"`
	WaitMS int64   `json:"wait_ms"`
}

// Handler returns the HTTP handler edges poll (POST PollPath). It records the
// piggybacked status, then holds the request open for up to
// min(wait_ms, MaxWait) until a config newer than the edge's is available:
// 200 with the gzip-encoded config, or 204 if none arrives in time.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(PollPath, h.servePoll)
	return mux
}

func (h *Hub) servePoll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="edge"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	req, code, err := decodePoll(w, r)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	if code, err := h.recordPoll(r.Context(), req); err != nil {
		http.Error(w, err.Error(), code)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), h.pollWait(req.WaitMS))
	defer cancel()
	p, err := h.next(ctx, req.Have)
	if err != nil {
		if r.Context().Err() != nil {
			return // the edge went away; nobody is listening
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeConfig(w, p)
}

// authorized reports whether r carries the edge token. Both sides are hashed
// first so the comparison takes the same time whatever the token length.
func (h *Hub) authorized(r *http.Request) bool {
	if h.tokenSum == nil {
		return true
	}
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(sum[:], h.tokenSum[:]) == 1
}

// decodePoll parses and validates the request body. On failure it returns
// the HTTP status to answer with.
func decodePoll(w http.ResponseWriter, r *http.Request) (pollRequest, int, error) {
	var req pollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxRequestBody)).Decode(&req); err != nil {
		if tooBig := (*http.MaxBytesError)(nil); errors.As(err, &tooBig) {
			return req, http.StatusRequestEntityTooLarge, errors.New("request body too large")
		}
		return req, http.StatusBadRequest, errors.New("malformed poll request: " + err.Error())
	}
	if err := checkEdgeID(req.EdgeID); err != nil {
		return req, http.StatusBadRequest, err
	}
	if st := req.Status; st != nil {
		if st.EdgeID == "" {
			st.EdgeID = req.EdgeID
		}
		if st.EdgeID != req.EdgeID {
			return req, http.StatusBadRequest, errors.New("status edge_id does not match request edge_id")
		}
	}
	return req, 0, nil
}

// recordPoll records the piggybacked status, or refreshes the liveness of a
// known edge that sent none.
func (h *Hub) recordPoll(ctx context.Context, req pollRequest) (int, error) {
	if req.Status == nil {
		h.touch(req.EdgeID)
		return 0, nil
	}
	if err := h.Report(ctx, *req.Status); err != nil {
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
	hdr.Set("X-Config-Epoch", p.cfg.Epoch)
	hdr.Set("X-Config-Rev", strconv.FormatUint(p.cfg.Rev, 10))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(p.gz) // a failed write means the edge went away
}
