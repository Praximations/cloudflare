package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// GET /api/v1/analytics reports the summaries edges' numbering shows
// missing ("missing_summaries") and the gaps analytics could not place in
// time ("unplaced_gaps") in "ingestion": an edge whose summary 2 never
// arrived is one gap and one missing summary.
func TestAnalyticsIngestionCountsMissingSummaries(t *testing.T) {
	e := newAPI(t)
	end := time.Now().UTC()
	report := func(seq uint64, start, end time.Time) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"schema": 1, "start": start, "end": end, "requests": 1, "bytes": 10,
			"boot": "0123456789abcdef", "seq": seq,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-1", Reported: end, Summary: raw}); err != nil {
			t.Fatal(err)
		}
	}
	report(1, end.Add(-30*time.Second), end.Add(-20*time.Second))
	report(3, end.Add(-10*time.Second), end) // number 2 never arrived
	e.svc.CollectAnalytics()

	r := e.do(t, "GET", "/api/v1/analytics?since=5m&until=0m&step=1m", nil).want(t, http.StatusOK)
	var body struct {
		Ingestion map[string]any `json:"ingestion"`
	}
	r.decode(t, &body)
	for k, want := range map[string]float64{"gaps": 1, "missing_summaries": 1, "unplaced_gaps": 0} {
		if got, ok := body.Ingestion[k].(float64); !ok || got != want {
			t.Errorf("ingestion %q = %v, want %v (%s)", k, body.Ingestion[k], want, r.body)
		}
	}
}
