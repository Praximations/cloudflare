package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/store"
)

// newAPIAnalyticsOff is newAPI with the analytics collector disabled (a
// negative AnalyticsInterval, the control plane's -analytics-interval).
func newAPIAnalyticsOff(t *testing.T) *apiEnv {
	t.Helper()
	st := store.NewMemory()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	svc, err := control.New(control.Options{
		Store: st, Hub: hub, Platform: compile.Platform{Zone: "platform.test"},
		DevMode: true, Logger: quietLogger(), AnalyticsInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = svc.Run(ctx)
	}()
	srv := httptest.NewServer(New(Options{Service: svc, Hub: hub, Tokens: []string{testToken}, Logger: quietLogger()}))
	t.Cleanup(func() {
		srv.Close()
		cancel()
		<-done
		st.Close()
	})
	return &apiEnv{srv: srv, svc: svc, hub: hub, store: st}
}

// With the collector disabled nothing is collected, and both analytics
// endpoints say so: 404 not_configured, as for any feature that is not set
// up. They answered 200 with a window of zeros (every minute partial) and
// zero gaps, which reads as no traffic and nothing lost, while an edge
// was reporting all along. Parameters are still checked first, and an
// unknown zone is still not_found.
func TestAnalyticsDisabledCollectorIsNotConfigured(t *testing.T) {
	e := newAPIAnalyticsOff(t)
	z := e.createZone(t, "a.test")
	end := time.Now().UTC()
	raw, err := json.Marshal(map[string]any{"schema": 1, "start": end.Add(-15 * time.Second), "end": end, "requests": 9, "bytes": 90,
		"zones": []map[string]any{zoneEntry(z.ID, 9)}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-1", Reported: end, Summary: raw}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/analytics", "/api/v1/zones/" + z.ID + "/analytics?since=5m"} {
		r := e.do(t, "GET", path, nil)
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		r.want(t, http.StatusNotFound).decode(t, &body)
		if body.Error.Code != "not_configured" || !strings.Contains(body.Error.Message, "not collected") {
			t.Errorf("%s: %s; want not_configured, saying analytics is not collected", path, r.body)
		}
		if strings.Contains(string(r.body), `"gaps"`) || strings.Contains(string(r.body), `"totals"`) {
			t.Errorf("%s: figures in the answer: %s", path, r.body)
		}
	}
	if code := e.do(t, "GET", "/api/v1/analytics?since=61m", nil).want(t, http.StatusBadRequest).errCode(t); code != "bad_request" {
		t.Errorf("an invalid parameter: %q, want bad_request", code)
	}
	if code := e.do(t, "GET", "/api/v1/zones/nope/analytics", nil).want(t, http.StatusNotFound).errCode(t); code != "not_found" {
		t.Errorf("an unknown zone: %q, want not_found", code)
	}
}
