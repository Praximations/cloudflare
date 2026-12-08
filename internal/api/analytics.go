package api

import (
	"errors"
	"net/http"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// Network analytics endpoints (admin token) over the control plane's rolling
// window of edge telemetry summaries (control/analytics.go):
//
//	GET /api/v1/analytics?since=15m&until=0m&step=1m        platform totals, series, top zones/hosts/paths/IPs, ingestion counters
//	GET /api/v1/zones/{zone_id}/analytics?since=15m&step=1m  one zone: totals, series, its top hosts and paths
//
// since (default 15m) and until (default 0m) are durations in whole minutes
// before now; since is at most the window (control Options.AnalyticsWindow,
// default 60m) and until is less than since. step (default 1m) is 1m, 5m or
// 15m and must divide since minus until. An invalid parameter answers 400
// with a field error; an unknown zone 404. Results carry "window",
// "partial" (a summary in range was truncated, a minute is still open, or
// ingestion dropped data) and "edges_reporting".

// analyticsRoutes registers the analytics endpoints.
func (s *server) analyticsRoutes(mux *http.ServeMux) {
	s.handle(mux, "/api/v1/analytics", methods{"GET": s.platformAnalytics})
	s.handle(mux, "/api/v1/zones/{zone_id}/analytics", methods{"GET": s.zoneAnalytics})
}

func (s *server) platformAnalytics(w http.ResponseWriter, r *http.Request) {
	q, err := analyticsQuery(r)
	if err == nil {
		var res *control.PlatformAnalytics
		if res, err = s.svc.Analytics(r.Context(), q); err == nil {
			writeJSON(w, http.StatusOK, res)
			return
		}
	}
	s.analyticsFail(w, r, err)
}

func (s *server) zoneAnalytics(w http.ResponseWriter, r *http.Request) {
	q, err := analyticsQuery(r)
	if err == nil {
		var res *control.ZoneAnalytics
		if res, err = s.svc.ZoneAnalytics(r.Context(), r.PathValue("zone_id"), q); err == nil {
			writeJSON(w, http.StatusOK, res)
			return
		}
	}
	s.analyticsFail(w, r, err)
}

// analyticsQuery parses the since, until and step query parameters.
func analyticsQuery(r *http.Request) (control.AnalyticsQuery, error) {
	v := r.URL.Query()
	return control.ParseAnalyticsQuery(v.Get("since"), v.Get("until"), v.Get("step"))
}

// analyticsFail answers an invalid parameter with 400 and its field error,
// anything else as fail does.
func (s *server) analyticsFail(w http.ResponseWriter, r *http.Request, err error) {
	var pe *control.AnalyticsParamError
	if errors.As(err, &pe) {
		writeError(w, http.StatusBadRequest, "bad_request", pe.Error(), []model.FieldError{{Field: pe.Field, Message: pe.Message}})
		return
	}
	s.fail(w, r, err)
}
