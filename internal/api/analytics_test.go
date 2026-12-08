package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// reportSummary makes edge edgeID report a telemetry summary (schema 1,
// the edge's wire format) of the last 15s with the given zone entries,
// then runs one analytics pass.
func (e *apiEnv) reportSummary(t *testing.T, edgeID string, zones ...map[string]any) {
	t.Helper()
	end := time.Now().UTC()
	var req, bytes uint64
	for _, z := range zones {
		req += z["requests"].(uint64)
		bytes += z["bytes"].(uint64)
	}
	raw, err := json.Marshal(map[string]any{
		"schema": 1, "start": end.Add(-15 * time.Second), "end": end, "sample_rate": 0.01,
		"requests": req, "bytes": bytes, "zones": zones,
		"top_hosts":       []map[string]any{{"key": "www.a.test", "count": 3}, {"key": "b.test", "count": 2}},
		"top_paths":       []map[string]any{{"key": "www.a.test/x", "count": 3}},
		"top_client_ips":  []map[string]any{{"key": "192.0.2.1", "count": 5}},
		"unique_visitors": 1,
		"dns":             map[string]any{"queries": 4, "rcodes": map[string]uint64{"NOERROR": 4}},
		"future_field":    "ignored",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: edgeID, Reported: end, Summary: raw}); err != nil {
		t.Fatal(err)
	}
	e.svc.CollectAnalytics()
}

func zoneEntry(id string, requests uint64) map[string]any {
	return map[string]any{
		"id": id, "requests": requests, "bytes": 10 * requests,
		"status": map[string]uint64{"2xx": requests},
		"cache":  map[string]uint64{"hit": requests},
	}
}

func TestAnalyticsEndpoints(t *testing.T) {
	e := newAPI(t)
	za := e.createZone(t, "a.test")
	zb := e.createZone(t, "b.test")
	e.reportSummary(t, "edge-1", zoneEntry(za.ID, 3), zoneEntry(zb.ID, 2))
	e.reportSummary(t, "edge-2", zoneEntry(za.ID, 4))

	r := e.do(t, "GET", "/api/v1/analytics?since=5m&until=0m&step=1m", nil).want(t, http.StatusOK)
	var raw map[string]json.RawMessage
	r.decode(t, &raw)
	for _, k := range []string{"window", "partial", "edges_reporting", "totals", "series", "top_zones", "ingestion"} {
		if _, ok := raw[k]; !ok {
			t.Fatalf("response lacks %q: %s", k, r.body)
		}
	}
	var pa control.PlatformAnalytics
	r.decode(t, &pa)
	if pa.Window != "60m" || pa.Step != "1m" || !pa.Partial || pa.EdgesReporting != 2 || len(pa.Series) != 5 {
		t.Fatalf("range = %+v, %d points", pa.AnalyticsRange, len(pa.Series))
	}
	if pa.Totals.Requests != 9 || pa.Totals.Bytes != 90 || pa.Totals.DNS.Queries != 8 || pa.Totals.Summaries != 2 {
		t.Fatalf("totals = %+v", pa.Totals)
	}
	if pa.TopZones[0].ZoneID != za.ID || pa.TopZones[0].Requests != 7 || pa.TopHosts[0] != (control.TopItem{Key: "www.a.test", Count: 6}) {
		t.Fatalf("top lists: %+v %+v", pa.TopZones, pa.TopHosts)
	}
	if pa.Totals.UniqueVisitors.Method != control.VisitorsUpperBound || pa.Totals.UniqueVisitors.Estimate != 2 {
		t.Fatalf("visitors = %+v", pa.Totals.UniqueVisitors)
	}

	var zr control.ZoneAnalytics
	e.do(t, "GET", "/api/v1/zones/"+za.ID+"/analytics?since=15m&step=5m", nil).want(t, http.StatusOK).decode(t, &zr)
	if zr.ZoneID != za.ID || zr.Name != "a.test" || zr.Totals.Requests != 7 || zr.EdgesReporting != 2 || len(zr.Series) != 3 || !zr.Partial {
		t.Fatalf("zone analytics = %+v", zr)
	}
	if r := zr.Totals.CacheHitRatio; r == nil || *r != 1 {
		t.Fatalf("cache hit ratio = %v", r)
	}
	if len(zr.TopHosts) != 1 || zr.TopHosts[0].Key != "www.a.test" || len(zr.TopPaths) != 1 || zr.TopClientIPsScope != "platform" {
		t.Fatalf("zone top lists: %+v %+v %q", zr.TopHosts, zr.TopPaths, zr.TopClientIPsScope)
	}
	e.do(t, "GET", "/api/v1/zones/"+zb.ID+"/analytics", nil).want(t, http.StatusOK).decode(t, &zr)
	if zr.Totals.Requests != 2 || zr.EdgesReporting != 1 || len(zr.Series) != 15 || len(zr.TopHosts) != 1 || zr.TopHosts[0].Key != "b.test" {
		t.Fatalf("zone b analytics = %+v", zr)
	}
}

func TestAnalyticsParams(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "a.test")
	cases := []struct{ query, field string }{
		{"since=61m", "since"},
		{"since=2h", "since"},
		{"since=0m", "since"},
		{"since=soon", "since"},
		{"since=30s", "since"},
		{"since=10m&until=10m", "until"},
		{"until=-1m", "until"},
		{"step=2m", "step"},
		{"step=1h", "step"},
		{"since=14m&step=5m", "step"},
	}
	for _, path := range []string{"/api/v1/analytics", "/api/v1/zones/" + z.ID + "/analytics"} {
		for _, c := range cases {
			r := e.do(t, "GET", path+"?"+c.query, nil).want(t, http.StatusBadRequest)
			var body struct {
				Error struct {
					Code    string             `json:"code"`
					Details []model.FieldError `json:"details"`
				} `json:"error"`
			}
			r.decode(t, &body)
			if body.Error.Code != "bad_request" || len(body.Error.Details) != 1 || body.Error.Details[0].Field != c.field {
				t.Errorf("%s?%s: %s", path, c.query, r.body)
			}
		}
	}
}

func TestAnalyticsNotFoundAuthAndMethods(t *testing.T) {
	e := newAPI(t)
	if code := e.do(t, "GET", "/api/v1/zones/nope/analytics", nil).want(t, http.StatusNotFound).errCode(t); code != "not_found" {
		t.Fatalf("unknown zone: code %q", code)
	}
	for _, path := range []string{"/api/v1/analytics", "/api/v1/zones/nope/analytics"} {
		e.doAuth(t, "", "GET", path, nil).want(t, http.StatusUnauthorized)
		e.doAuth(t, "Bearer wrong", "GET", path, nil).want(t, http.StatusUnauthorized)
		r := e.do(t, "POST", path, nil).want(t, http.StatusMethodNotAllowed)
		if allow := r.header.Get("Allow"); allow != "GET, HEAD" {
			t.Fatalf("%s: Allow = %q", path, allow)
		}
	}
}
