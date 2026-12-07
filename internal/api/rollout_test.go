package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// newRolloutAPI starts a control plane in the normal lane whose Hub serves
// per-edge targets, behind the API. setup runs before the service starts,
// so its writes are the first revision (which completes at once).
func newRolloutAPI(t *testing.T, setup func(*control.Service)) *apiEnv {
	t.Helper()
	clk := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	st := store.NewMemory()
	var svc *control.Service
	hub := configsync.NewHub(configsync.HubOptions{
		Logger: quietLogger(), Now: clk.Now,
		Target: func(edgeID, cohort string) (uint64, bool) { return svc.RolloutTarget(edgeID, cohort) },
	})
	var err error
	svc, err = control.New(control.Options{
		Store: st, Hub: hub, Logger: quietLogger(), Now: clk.Now,
		Platform: compile.Platform{
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone: "platform.test",
		},
		RolloutTick:     10 * time.Millisecond,
		RolloutSeedWait: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(svc)
	}
	// A fresh edge: the rollout learns at its start that no edge runs an
	// older revision of this store, so the first revision completes at once.
	if err := hub.Report(context.Background(), configsync.Status{EdgeID: "edge-0"}); err != nil {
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

// rolloutBody is the subset of GET /config/rollout the tests read.
type rolloutBody struct {
	Phase       rollout.Phase       `json:"phase"`
	Candidate   uint64              `json:"candidate"`
	Stable      uint64              `json:"stable"`
	Lane        rollout.Lane        `json:"lane"`
	DefaultLane rollout.Lane        `json:"default_lane"`
	Held        []rollout.Violation `json:"held"`
	Halt        string              `json:"halt"`
	Enforced    bool                `json:"enforced"`
	SigningKeys []string            `json:"signing_keys"`
	Edges       []control.RolloutEdge
}

func (e *apiEnv) rolloutState(t *testing.T) rolloutBody {
	t.Helper()
	var out rolloutBody
	e.do(t, "GET", "/api/v1/config/rollout", nil).want(t, http.StatusOK).decode(t, &out)
	return out
}

// waitRollout polls GET /config/rollout until ok holds.
func (e *apiEnv) waitRollout(t *testing.T, what string, ok func(rolloutBody) bool) rolloutBody {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := e.rolloutState(t)
		if ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; rollout: %+v", what, st)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRolloutEndpoints(t *testing.T) {
	var zones []*model.Zone
	e := newRolloutAPI(t, func(svc *control.Service) {
		for i := range 12 {
			set := model.DefaultZoneSettings()
			set.AutoCertificates = false
			z, _, err := svc.CreateZone(context.Background(), fmt.Sprintf("z%d.test", i), &set)
			if err != nil {
				t.Fatal(err)
			}
			zones = append(zones, z)
		}
	})
	first := e.waitRollout(t, "the first revision", func(s rolloutBody) bool { return s.Phase == rollout.PhaseComplete })
	if !first.Enforced || first.Stable == 0 || first.Lane != rollout.LaneNormal || first.SigningKeys == nil {
		t.Fatalf("first state %+v", first)
	}
	raw := string(e.do(t, "GET", "/api/v1/config/rollout", nil).want(t, http.StatusOK).body)
	for _, field := range []string{`"edges":[{"edge_id":"edge-0"`, `"phase":"complete"`, `"default_lane":"normal"`, `"signing_keys":[]`} {
		if !strings.Contains(raw, field) {
			t.Errorf("GET /config/rollout lacks %s: %s", field, raw)
		}
	}

	// Nothing held, nothing in flight: 409.
	for _, c := range []struct {
		path string
		body any
	}{
		{"/api/v1/config/rollout/approve", map[string]uint64{"rev": first.Stable}},
		{"/api/v1/config/rollout/abort", nil},
		{"/api/v1/config/rollout/abort", map[string]uint64{"rev": first.Stable}},
	} {
		if code := e.do(t, "POST", c.path, c.body).want(t, http.StatusConflict).errCode(t); code != "rollout_conflict" {
			t.Errorf("POST %s: code %q", c.path, code)
		}
	}
	// Malformed requests: 400.
	for _, body := range []any{nil, `{}`, `{"rev":0}`, `{"rev":"x"}`, `{"rev":1,"force":true}`} {
		e.do(t, "POST", "/api/v1/config/rollout/approve", body).want(t, http.StatusBadRequest)
	}
	e.do(t, "POST", "/api/v1/config/rollout/abort", `{"rev":`).want(t, http.StatusBadRequest)

	// Preview of an unchanged state.
	var p control.RolloutPreview
	e.do(t, "POST", "/api/v1/config/preview", nil).want(t, http.StatusOK).decode(t, &p)
	if p.Changed || p.Stable != first.Stable || len(p.Violations) != 0 || p.StatsNext["zones"].Items < 12 {
		t.Fatalf("preview %+v", p)
	}
	nz := p.StatsNext["zones"].Items

	// Deleting most zones: the preview shows the violation; the publish is held.
	for _, z := range zones[:10] {
		e.do(t, "DELETE", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusNoContent)
	}
	latest := uint64(e.store.Rev())
	raw = string(e.do(t, "POST", "/api/v1/config/preview", nil).want(t, http.StatusOK).body)
	for _, field := range []string{`"stats_stable"`, `"stats_next"`, `"violations":[{`, `"lane":"normal"`, `"rule":"shrink"`} {
		if !strings.Contains(raw, field) {
			t.Errorf("preview lacks %s: %s", field, raw)
		}
	}
	e.do(t, "POST", "/api/v1/config/preview", nil).want(t, http.StatusOK).decode(t, &p)
	if !p.Changed || p.StatsStable["zones"].Items != nz || p.StatsNext["zones"].Items != nz-10 {
		t.Fatalf("preview after the deletes %+v", p)
	}
	held := e.waitRollout(t, "the held candidate", func(s rolloutBody) bool {
		return s.Phase == rollout.PhaseHeld && s.Candidate == latest
	})
	if len(held.Held) == 0 || held.Stable != first.Stable {
		t.Fatalf("held state %+v", held)
	}

	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest - 1}).want(t, http.StatusConflict)
	var approved rolloutBody
	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusOK).decode(t, &approved)
	if approved.Phase != rollout.PhaseRolling || approved.Candidate != latest {
		t.Fatalf("after approve %+v", approved)
	}
	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusConflict)

	e.do(t, "POST", "/api/v1/config/rollout/abort", map[string]uint64{"rev": latest + 1}).want(t, http.StatusConflict)
	var aborted rolloutBody
	e.do(t, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusOK).decode(t, &aborted)
	if aborted.Phase != rollout.PhaseHalted || aborted.Halt == "" || aborted.Stable != first.Stable {
		t.Fatalf("after abort %+v", aborted)
	}
	e.do(t, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusConflict)
	if s := e.rolloutState(t); s.Phase != rollout.PhaseHalted || s.Candidate != latest {
		t.Fatalf("state after abort %+v", s)
	}
	// The halted candidate is no edge's target.
	if rev, ok := e.svc.RolloutTarget("edge-1", ""); !ok || rev != first.Stable {
		t.Fatalf("target after abort = %d, %v; want %d", rev, ok, first.Stable)
	}
}

func TestRolloutEndpointsAuthAndMethods(t *testing.T) {
	e := newRolloutAPI(t, nil)
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/v1/config/rollout"},
		{"POST", "/api/v1/config/rollout/approve"},
		{"POST", "/api/v1/config/rollout/abort"},
		{"POST", "/api/v1/config/preview"},
	} {
		e.doAuth(t, "", c.method, c.path, `{"rev":1}`).want(t, http.StatusUnauthorized)
		e.doAuth(t, "Bearer wrong", c.method, c.path, `{"rev":1}`).want(t, http.StatusUnauthorized)
		other := "PUT"
		if r := e.do(t, other, c.path, nil).want(t, http.StatusMethodNotAllowed); !strings.Contains(r.header.Get("Allow"), c.method) {
			t.Errorf("%s %s: Allow %q", other, c.path, r.header.Get("Allow"))
		}
	}
}

// Without Target wiring (the dev control plane of newAPI) the rollout
// state says it is not enforced; dev mode defaults to the immediate lane.
func TestRolloutNotEnforcedInDev(t *testing.T) {
	e := newAPI(t)
	e.createZone(t, "example.com")
	st := e.waitRollout(t, "a stable revision", func(s rolloutBody) bool { return s.Stable != 0 })
	if st.Enforced || st.DefaultLane != rollout.LaneImmediate {
		t.Fatalf("dev state %+v", st)
	}
	var cs struct {
		Rollout *rolloutBody `json:"rollout"`
	}
	e.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &cs)
	if cs.Rollout == nil || cs.Rollout.Stable == 0 {
		t.Fatalf("config status rollout %+v", cs.Rollout)
	}
}
