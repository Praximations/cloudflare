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
// so its writes are the first revision. The only edge is fresh (it runs
// nothing), so no edge proves which revision is stable: the rollout holds
// the first revision for an operator (a seed hold), and approving it
// completes it at once. newRolloutAPI checks the hold and approves it.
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
		// Holds any change that deletes more than 5% of the zones, so each
		// zone deletion of TestRolloutEndpoints is held and supersedes the
		// previous one. With the default 20% the first deletion would roll
		// out, and the later ones would wait behind it (release train)
		// until edge-0, which never applies anything here, applied it.
		RolloutLimits: rollout.Limits{MaxShrinkPercent: 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	if setup != nil {
		setup(svc)
	}
	// A fresh edge: it reports before the service starts, so it is live
	// when the rollout decides the stable revision.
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
	e := &apiEnv{srv: srv, svc: svc, hub: hub, store: st}

	// The seed hold names the latest revision; approving any other is a
	// conflict, approving it sends it to every edge at once.
	const approve = "/api/v1/config/rollout/approve"
	// Wait until the stable revision is decided or held (before Run starts
	// the rollout, the state is idle and not seeding either).
	hold := e.waitRollout(t, "the seed hold", func(s rolloutBody) bool { return s.SeedHold != "" || s.Restored != "" || s.Stable != 0 })
	if !hold.Seeding || hold.Latest == 0 || hold.Phase != rollout.PhaseIdle || !strings.Contains(hold.SeedHold, "no live edge runs a revision") {
		t.Fatalf("a fresh fleet must hold the first revision for approval; rollout: %+v", hold)
	}
	if rev, ok := svc.RolloutTarget("edge-0", ""); !ok || rev != 0 {
		t.Fatalf("edge-0 target during the seed hold = %d, %v; want 0 (hold)", rev, ok)
	}
	e.do(t, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusConflict)
	e.do(t, "POST", approve, map[string]uint64{"rev": hold.Latest + 1}).want(t, http.StatusConflict)
	var approved rolloutBody
	e.do(t, "POST", approve, map[string]uint64{"rev": hold.Latest}).want(t, http.StatusOK).decode(t, &approved)
	if approved.Seeding || approved.Phase != rollout.PhaseComplete || approved.Stable != hold.Latest || approved.Restored != control.RestoredApproved {
		t.Fatalf("after approving the seed hold %+v", approved)
	}
	if got := edgeTarget(t, e.rolloutState(t), "edge-0"); got != hold.Latest {
		t.Fatalf("edge-0 target after approving the seed hold = %d, want %d", got, hold.Latest)
	}
	return e
}

// edgeTarget is the target GET /config/rollout reports for edge id (the
// approve and abort answers carry no edges).
func edgeTarget(t *testing.T, s rolloutBody, id string) uint64 {
	t.Helper()
	for _, e := range s.Edges {
		if e.EdgeID == id {
			return e.Target
		}
	}
	t.Fatalf("edge %s is not in the rollout state %+v", id, s)
	return 0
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
	Latest      uint64              `json:"latest"`
	Seeding     bool                `json:"seeding"`
	SeedHold    string              `json:"seed_hold"`
	Restored    string              `json:"restored"`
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
	for _, field := range []string{`"edges":[{"edge_id":"edge-0"`, `"phase":"complete"`, `"default_lane":"normal"`, `"signing_keys":[]`,
		`"budget":{"window":"1h0m0s","revisions":[`} {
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

	// While held, edge-0 keeps the stable revision.
	if got := edgeTarget(t, held, "edge-0"); got != first.Stable {
		t.Fatalf("edge-0 target while held = %d, want %d", got, first.Stable)
	}

	// An oversized body is refused before it is decoded (413), even when
	// it would otherwise be a valid approval of the held candidate.
	oversized := func(rev uint64) string {
		return fmt.Sprintf(`{"rev":%d%s}`, rev, strings.Repeat(" ", 1<<20))
	}
	if code := e.do(t, "POST", "/api/v1/config/rollout/approve", oversized(latest)).want(t, http.StatusRequestEntityTooLarge).errCode(t); code != "too_large" {
		t.Errorf("oversized approve: code %q", code)
	}
	if s := e.rolloutState(t); s.Phase != rollout.PhaseHeld {
		t.Fatalf("an oversized approve changed the rollout: %+v", s)
	}

	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest - 1}).want(t, http.StatusConflict)
	var approved rolloutBody
	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusOK).decode(t, &approved)
	if approved.Phase != rollout.PhaseRolling || approved.Candidate != latest {
		t.Fatalf("after approve %+v", approved)
	}
	// edge-0, the only edge, is in the first stage: the Hub serves it the
	// candidate.
	if got := edgeTarget(t, e.rolloutState(t), "edge-0"); got != latest {
		t.Fatalf("edge-0 target after approve = %d, want the candidate %d", got, latest)
	}
	if rev, ok := e.svc.RolloutTarget("edge-0", ""); !ok || rev != latest {
		t.Fatalf("RolloutTarget(edge-0) after approve = %d, %v; want %d", rev, ok, latest)
	}
	e.do(t, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusConflict)

	// Malformed aborts change nothing: an unknown field (400), an
	// oversized body (413).
	if code := e.do(t, "POST", "/api/v1/config/rollout/abort", `{"revision":5}`).want(t, http.StatusBadRequest).errCode(t); code != "bad_request" {
		t.Errorf("abort with an unknown field: code %q", code)
	}
	if code := e.do(t, "POST", "/api/v1/config/rollout/abort", oversized(latest)).want(t, http.StatusRequestEntityTooLarge).errCode(t); code != "too_large" {
		t.Errorf("oversized abort: code %q", code)
	}
	if s := e.rolloutState(t); s.Phase != rollout.PhaseRolling || edgeTarget(t, s, "edge-0") != latest {
		t.Fatalf("a malformed abort changed the rollout: %+v", s)
	}

	e.do(t, "POST", "/api/v1/config/rollout/abort", map[string]uint64{"rev": latest + 1}).want(t, http.StatusConflict)
	var aborted rolloutBody
	e.do(t, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusOK).decode(t, &aborted)
	if aborted.Phase != rollout.PhaseHalted || aborted.Halt == "" || aborted.Stable != first.Stable {
		t.Fatalf("after abort %+v", aborted)
	}
	// The halted candidate is no edge's target: edge-0 is sent the stable
	// revision again.
	if got := edgeTarget(t, e.rolloutState(t), "edge-0"); got != first.Stable {
		t.Fatalf("edge-0 target after abort = %d, want the stable revision %d", got, first.Stable)
	}
	if rev, ok := e.svc.RolloutTarget("edge-0", ""); !ok || rev != first.Stable {
		t.Fatalf("RolloutTarget(edge-0) after abort = %d, %v; want %d", rev, ok, first.Stable)
	}
	e.do(t, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusConflict)
	if s := e.rolloutState(t); s.Phase != rollout.PhaseHalted || s.Candidate != latest || edgeTarget(t, s, "edge-0") != first.Stable {
		t.Fatalf("state after abort %+v", s)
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
