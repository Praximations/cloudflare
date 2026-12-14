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

// configStatus returns control.ConfigStatus, its warnings followed by the
// admin token store's (TokenStore.warnings). With wait_rev=N it first waits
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
	if s.store != nil { // tokens.go: admin_tokens_stale, admin_tokens_conflict, admin_tokens_empty
		st.Warnings = append(st.Warnings, s.store.warnings()...)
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
