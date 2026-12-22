package e2e

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// heldSource is an edge's config source that keeps the configs it fetches
// from the edge while held; the edge keeps polling and reporting.
type heldSource struct {
	configsync.Source
	held *atomic.Bool
}

func (s heldSource) Next(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
	for {
		cfg, err := s.Source.Next(ctx, have)
		if err != nil || !s.held.Load() {
			return cfg, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestFeatureSecretRotationFallBack: after a platform secret rotation's
// phase sign settled, an edge restarts from a last-known-good config from
// before the rotation and stays there: it signs with the previous key. The
// rotation does not retire that key at the time it had set, a clearance the
// edge issued meanwhile passes on the other edge, and the whole grace
// counts anew from when the edge is back on phase sign's config or a later
// one; then the previous key is refused.
func TestFeatureSecretRotationFallBack(t *testing.T) {
	const (
		grace = 4 * time.Second
		hold  = 300 * time.Millisecond
	)
	var held, neverGood atomic.Bool
	env := testenv.Start(t, testenv.Options{
		Edges: 2, HTTPSync: true, LiveWindow: 5 * time.Second,
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			cfg.PollWait = time.Second
			if i != 1 {
				return
			}
			base := cfg.Tune
			cfg.Tune = func(o *edge.Options) {
				if base != nil {
					base(o)
				}
				o.Source = heldSource{Source: o.Source, held: &held}
				if neverGood.Load() {
					o.Watchdog.Window = time.Hour // nothing becomes last-known-good
				}
			}
		},
		Control: func(o *control.Options) {
			o.SecretRotationTick = 50 * time.Millisecond
			o.SecretRotationSettleHold = hold
			o.SecretRotationRetireGrace = grace
		},
	})
	origin := env.Origin(text("ok"))
	zone := webSite(t, env, "fallback.test", nil, origin)
	rev := putRules(t, env, zone.ID, "firewall",
		model.Rule{ID: "challenge-login", Expression: `http.path starts_with "/login"`, Action: "challenge"})
	env.WaitApplied(rev)
	env.Edge(1).WaitLKG(rev)
	neverGood.Store(true)
	env.RestartEdge(1)
	const page = "http://www.fallback.test/login"
	edges := []*http.Client{env.HTTPClient(0), env.HTTPClient(1)}

	clearance := func(i int) string {
		t.Helper()
		r := send(t, edges[i], visit{url: page})
		if r.status != http.StatusForbidden || r.header.Get(hdrEdgeError) != "challenged" {
			t.Fatalf("edge %d: %s, want the challenge", i, r.describe())
		}
		ch := parseInterstitial(t, r.body)
		r = send(t, edges[i], visit{method: "POST", url: "http://www.fallback.test" + ch.action, body: ch.form(ch.solve(true)),
			header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}})
		for _, c := range (&http.Response{Header: r.header}).Cookies() {
			if c.Name == clearanceCookie {
				return c.Value
			}
		}
		t.Fatalf("edge %d: solving the challenge: %s, no clearance", i, r.describe())
		return ""
	}
	passes := func(i int, clearance string) bool {
		t.Helper()
		r := send(t, edges[i], visit{url: page, header: map[string]string{"Cookie": clearanceCookie + "=" + clearance}})
		return r.status == http.StatusOK && r.body == "ok"
	}
	type status struct {
		Rotation     *control.SecretRotationStatus `json:"rotation"`
		LastRotation *control.RotationRecord       `json:"last_rotation"`
	}
	get := func() (st status) {
		t.Helper()
		env.Call("GET", "/api/v1/platform_secret/rotation", nil, &st)
		return st
	}
	settled := func(what string) control.SecretRotationStatus {
		t.Helper()
		var r control.SecretRotationStatus
		env.Eventually(what, func() error {
			st := get()
			if st.Rotation == nil || st.Rotation.SettledAt == nil {
				return fmt.Errorf("rotation %+v", st.Rotation)
			}
			r = *st.Rotation
			return nil
		})
		return r
	}

	if r := env.Do("POST", "/api/v1/platform_secret/rotation", nil); r.Status != http.StatusAccepted {
		t.Fatalf("rotate: %d %s", r.Status, r.Body)
	}
	first := settled("phase sign settles")
	held.Store(true)
	env.RestartEdge(1)
	var fell control.SecretRotationStatus
	env.Eventually("the fall back is noticed", func() error {
		st := get()
		if st.Rotation == nil || st.Rotation.FellBackAt == nil {
			return fmt.Errorf("rotation %+v, last %+v", st.Rotation, st.LastRotation)
		}
		fell = *st.Rotation
		return nil
	})
	if fell.SettledAt != nil || fell.NextPhaseDue != nil || !strings.Contains(fell.WaitingFor, env.Edge(1).ID()+" (runs ") {
		t.Fatalf("after the fall back: %+v", fell)
	}
	old := clearance(1) // signed with the previous key
	if !passes(1, old) || !passes(0, old) {
		t.Fatal("the clearance of the edge that fell back is refused right away")
	}

	// Past the retire time that was set before.
	time.Sleep(time.Until(first.NextPhaseDue.Add(time.Second)))
	if st := get(); st.Rotation == nil || st.Rotation.SettledAt != nil {
		t.Fatalf("past the first retire time with an edge that signs with the previous key: %+v, last %+v", st.Rotation, st.LastRotation)
	}
	if !passes(0, old) {
		t.Fatal("the other edge refuses the clearance of the edge that fell back")
	}

	released := time.Now()
	held.Store(false)
	second := settled("phase sign settles again")
	if second.SettledAt.Before(released) || second.NextPhaseDue.Sub(*second.SettledAt) != grace {
		t.Fatalf("settled again at %v, retires at %v; the edge was held until %v", second.SettledAt, second.NextPhaseDue, released)
	}
	for i := range edges {
		if ok := passes(i, old); !ok && time.Now().Before(*second.NextPhaseDue) {
			t.Fatalf("edge %d refuses the clearance within the new grace", i)
		}
	}
	env.Eventually("the previous key retires", func() error {
		st := get()
		if st.LastRotation == nil {
			return fmt.Errorf("rotation %+v", st.Rotation)
		}
		if st.LastRotation.CompletedAt.Before(*second.NextPhaseDue) {
			t.Fatalf("retired at %v, before %v", st.LastRotation.CompletedAt, second.NextPhaseDue)
		}
		env.WaitApplied(st.LastRotation.Rev)
		return nil
	})
	for i := range edges {
		if passes(i, old) {
			t.Errorf("edge %d still accepts the previous key after it retired", i)
		}
	}
}
