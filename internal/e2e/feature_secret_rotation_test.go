package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// rotationView is GET /api/v1/platform_secret/rotation.
type rotationView struct {
	Rotation *struct {
		ID        string     `json:"id"`
		Phase     string     `json:"phase"`
		PhaseRev  uint64     `json:"phase_rev"`
		SettledAt *time.Time `json:"settled_at"`
	} `json:"rotation"`
	LastRotation *struct {
		ID          string    `json:"id"`
		CompletedAt time.Time `json:"completed_at"`
	} `json:"last_rotation"`
}

// TestFeatureSecretRotation rotates the platform secret with two edges: a
// visitor's clearance issued before the rotation keeps working on both
// edges through every phase (accept, sign, settled), a challenge issued in
// phase accept is solved in phase sign on the other edge, a second
// rotation is refused while one runs, and once the previous key retired
// the old clearance is refused on both edges while one issued with the new
// key keeps working.
func TestFeatureSecretRotation(t *testing.T) {
	env := testenv.Start(t, testenv.Options{
		Edges: 2, HTTPSync: true, LiveWindow: 5 * time.Second,
		Edge: func(_ int, cfg *assemble.EdgeConfig) { cfg.PollWait = time.Second },
		Control: func(o *control.Options) {
			o.SecretRotationTick = 50 * time.Millisecond
			o.SecretRotationSettleHold = 500 * time.Millisecond
			o.SecretRotationRetireGrace = 3 * time.Second
		},
	})
	origin := env.Origin(text("ok"))
	zone := webSite(t, env, "rotate.test", nil, origin)
	env.WaitApplied(putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "challenge-login", Expression: `http.path starts_with "/login"`, Action: "challenge"}))
	const page = "http://www.rotate.test/login"
	edges := []*http.Client{env.HTTPClient(0), env.HTTPClient(1)}

	challenge := func(i int) interstitial {
		t.Helper()
		r := send(t, edges[i], visit{url: page})
		if r.status != http.StatusForbidden || r.header.Get(hdrEdgeError) != "challenged" {
			t.Fatalf("edge %d: %s, want the challenge", i, r.describe())
		}
		return parseInterstitial(t, r.body)
	}
	solve := func(i int, ch interstitial) string {
		t.Helper()
		r := send(t, edges[i], visit{method: "POST", url: "http://www.rotate.test" + ch.action, body: ch.form(ch.solve(true)),
			header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
		for _, c := range (&http.Response{Header: r.header}).Cookies() {
			if c.Name == clearanceCookie {
				return c.Value
			}
		}
		t.Fatalf("edge %d: solving the challenge: %s, no clearance", i, r.describe())
		return ""
	}
	// passes reports whether clearance passes the challenge on edge i.
	passes := func(i int, clearance string) (bool, response) {
		r := send(t, edges[i], visit{url: page, header: map[string]string{"Cookie": clearanceCookie + "=" + clearance}})
		return r.status == http.StatusOK && r.body == "ok", r
	}
	status := func() rotationView {
		t.Helper()
		var v rotationView
		env.Call("GET", "/api/v1/platform_secret/rotation", nil, &v)
		return v
	}

	before := solve(0, challenge(0))
	for i := range edges {
		if ok, r := passes(i, before); !ok {
			t.Fatalf("edge %d: the clearance fails before any rotation: %s", i, r.describe())
		}
	}

	var started struct {
		Rotation struct {
			ID       string `json:"id"`
			PhaseRev uint64 `json:"phase_rev"`
		} `json:"rotation"`
		Warnings []string `json:"warnings"`
	}
	r := env.Do("POST", "/api/v1/platform_secret/rotation", nil)
	if r.Status != http.StatusAccepted || r.Rev == 0 {
		t.Fatalf("rotate: %d %s", r.Status, r.Body)
	}
	r.Decode(t, &started)
	if len(started.Warnings) == 0 {
		t.Fatal("no warnings about older edges")
	}
	env.WaitApplied(r.Rev)
	// A challenge issued now (phase accept, or sign if it already advanced
	// on edge 0) is solved later on the other edge.
	inAccept := challenge(0)
	if r := env.Do("POST", "/api/v1/platform_secret/rotation", nil); r.Status != http.StatusConflict || !strings.Contains(string(r.Body), "rotation_in_progress") {
		t.Fatalf("second rotation: %d %s", r.Status, r.Body)
	}

	// Through every phase, the old clearance passes on both edges. A
	// refusal only counts while the rotation is still in progress after it
	// (the previous key retires on the edges after the store says so).
	seen := map[string]bool{}
	solvedInSign := false
	var after string
	deadline := time.Now().Add(time.Minute)
	for {
		for i := range edges {
			ok, resp := passes(i, before)
			st := status()
			if st.Rotation == nil {
				break
			}
			if !ok {
				t.Fatalf("edge %d refused the pre-rotation clearance in phase %s: %s", i, st.Rotation.Phase, resp.describe())
			}
			// Phase sign settles as soon as both edges report it, often
			// between two polls: count it whether it is settled or not
			// (control's TestSecretRotationPhases checks the unsettled
			// state with a fake clock).
			seen[st.Rotation.Phase] = true
			if st.Rotation.SettledAt != nil {
				seen["settled"] = true
			}
			if st.Rotation.Phase == "sign" && !solvedInSign {
				env.WaitApplied(st.Rotation.PhaseRev)
				after = solve(1, inAccept)
				solvedInSign = true
			}
		}
		st := status()
		if st.Rotation == nil {
			if st.LastRotation == nil || st.LastRotation.ID != started.Rotation.ID || st.LastRotation.CompletedAt.IsZero() {
				t.Fatalf("rotation ended without completing: %+v", st.LastRotation)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the rotation did not complete within a minute: %+v", st.Rotation)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seen["sign"] || !seen["settled"] || !solvedInSign {
		t.Fatalf("phases observed %v, challenge solved in phase sign %v", seen, solvedInSign)
	}

	// Retired: every edge runs the revision without the previous key.
	var cs control.ConfigStatus
	env.Call("GET", "/api/v1/config/status", nil, &cs)
	env.WaitApplied(cs.StoreRev)
	for i := range edges {
		if ok, resp := passes(i, before); ok {
			t.Errorf("edge %d still accepts the pre-rotation clearance after retirement: %s", i, resp.describe())
		}
		if ok, resp := passes(i, after); !ok {
			t.Errorf("edge %d refuses the clearance issued with the new key: %s", i, resp.describe())
		}
	}
	// A new rotation may start.
	if r := env.Do("POST", "/api/v1/platform_secret/rotation", nil); r.Status != http.StatusAccepted {
		t.Fatalf("rotation after completion: %d %s", r.Status, r.Body)
	}
}
