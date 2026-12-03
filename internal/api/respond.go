package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// maxBody bounds request bodies.
const maxBody = 1 << 20

// errorBody is the JSON error envelope.
type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string             `json:"code"`
	Message string             `json:"message"`
	Details []model.FieldError `json:"details"`
}

// listBody is the JSON list envelope.
type listBody[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor"`
}

// requestError is a problem with the request itself (HTTP 400 or 413).
type requestError struct {
	status int
	code   string
	msg    string
}

func (e *requestError) Error() string { return e.msg }

func badRequest(msg string) error {
	return &requestError{status: http.StatusBadRequest, code: "bad_request", msg: msg}
}

// writeJSON writes v as a JSON response with the given status.
func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // a failed write means the client went away
}

// writeError writes the JSON error envelope.
func writeError(w http.ResponseWriter, status int, code, msg string, details []model.FieldError) {
	if details == nil {
		details = []model.FieldError{}
	}
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: msg, Details: details}})
}

// writeObject writes a single object with its version as the ETag.
func writeObject(w http.ResponseWriter, status int, version uint64, v any) {
	w.Header().Set("ETag", strconv.Quote(strconv.FormatUint(version, 10)))
	writeJSON(w, status, v)
}

// writeList writes items in the list envelope (never null).
func writeList[T any](w http.ResponseWriter, items []T) {
	if items == nil {
		items = []T{}
	}
	writeJSON(w, http.StatusOK, listBody[T]{Items: items})
}

// setRevision reports the store revision a write committed at.
func setRevision(w http.ResponseWriter, rev model.Rev) {
	w.Header().Set("X-Config-Revision", strconv.FormatUint(uint64(rev), 10))
}

// created writes a 201 response for a new object at path base+"/"+id.
func created(w http.ResponseWriter, r *http.Request, id string, rev model.Rev, version uint64, v any) {
	w.Header().Set("Location", strings.TrimSuffix(r.URL.Path, "/")+"/"+id)
	setRevision(w, rev)
	writeObject(w, http.StatusCreated, version, v)
}

// deleted writes a 204 response for a delete committed at rev.
func deleted(w http.ResponseWriter, rev model.Rev) {
	setRevision(w, rev)
	w.WriteHeader(http.StatusNoContent)
}

// fail maps err to an HTTP error response. Unexpected errors are logged
// and reported without detail.
func (s *server) fail(w http.ResponseWriter, r *http.Request, err error) {
	status, code, msg, details := classify(err)
	if status == http.StatusInternalServerError {
		s.log.Error("request failed", "method", r.Method, "path", r.URL.Path, "err", err)
		msg = "internal error"
	} else if r.Context().Err() != nil {
		s.log.Log(r.Context(), slog.LevelDebug, "request abandoned by the client", "path", r.URL.Path)
	}
	writeError(w, status, code, msg, details)
}

// classify maps an error to status, code, message and field details.
func classify(err error) (int, string, string, []model.FieldError) {
	var (
		ve  *model.ValidationError
		re  *requestError
		rej *configsync.RejectedError
	)
	switch {
	case errors.As(err, &re):
		return re.status, re.code, re.msg, nil
	case errors.As(err, &ve):
		return http.StatusUnprocessableEntity, "validation_failed", ve.Error(), ve.Errors
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, "not_found", err.Error(), nil
	case errors.Is(err, store.ErrExists):
		return http.StatusConflict, "already_exists", err.Error(), nil
	case errors.Is(err, control.ErrInUse):
		return http.StatusConflict, "in_use", err.Error(), nil
	case errors.Is(err, store.ErrConflict):
		return http.StatusPreconditionFailed, "precondition_failed", "the object has changed (If-Match does not match its version)", nil
	case errors.Is(err, control.ErrForbidden):
		return http.StatusForbidden, "forbidden", err.Error(), nil
	case errors.As(err, &rej):
		return http.StatusBadGateway, "config_rejected", err.Error(), nil
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout", "timed out", nil
	case errors.Is(err, context.Canceled):
		return http.StatusServiceUnavailable, "canceled", "request canceled", nil
	}
	return http.StatusInternalServerError, "internal", err.Error(), nil
}

// readBody reads the request body, at most maxBody bytes.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &requestError{status: http.StatusRequestEntityTooLarge, code: "too_large", msg: "the request body exceeds 1 MiB"}
		}
		return nil, badRequest("reading the request body failed")
	}
	return b, nil
}

// decodeStrict decodes exactly one JSON value from b into v, rejecting
// unknown fields and trailing data.
func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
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

// decodeJSON reads and strictly decodes the request body into v.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	b, err := readBody(w, r)
	if err != nil {
		return err
	}
	return decodeStrict(b, v)
}

// ifMatch returns the version from the If-Match header ("\"3\"" or "3"); 0
// when absent or "*".
func ifMatch(r *http.Request) (uint64, error) {
	v := strings.TrimSpace(r.Header.Get("If-Match"))
	if v == "" || v == "*" {
		return 0, nil
	}
	v = strings.TrimPrefix(v, "W/")
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if err != nil || n == 0 {
		return 0, badRequest(`If-Match must be an ETag returned by the API, such as "3"`)
	}
	return n, nil
}
