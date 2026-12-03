package api

import (
	"context"
	"net/http"
	"strconv"
	"time"
)

// Bounds of GET /config/status?wait_rev=N&timeout=D.
const (
	defaultStatusWait = 30 * time.Second
	maxStatusWait     = 60 * time.Second
)

// configStatus returns control.ConfigStatus. With wait_rev=N it first waits
// until revision N is published and applied by every live edge, for at
// most timeout (default 30s, capped at 60s): 504 if that runs out, 502 if
// an edge rejected the config.
func (s *server) configStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if v := q.Get("wait_rev"); v != "" {
		rev, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			s.fail(w, r, badRequest("wait_rev must be a revision number"))
			return
		}
		wait, err := statusWait(q.Get("timeout"))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), wait)
		err = s.svc.WaitApplied(ctx, rev)
		cancel()
		if err != nil {
			s.fail(w, r, err)
			return
		}
	}
	st, err := s.svc.ConfigStatus(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// statusWait parses the timeout parameter.
func statusWait(v string) (time.Duration, error) {
	if v == "" {
		return defaultStatusWait, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, badRequest("timeout must be a positive duration such as 30s")
	}
	return min(d, maxStatusWait), nil
}
