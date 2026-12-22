package control

import (
	"context"
	"crypto/ed25519"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// graceEnded is a normal-lane control plane whose stable config carries the
// previous secret of a rotation whose grace has ended since.
func graceEnded(t *testing.T, keys bool) (*rolloutEnv, string) {
	t.Helper()
	e, id := tunnelEnv(t, "edge-a", "edge-b", "edge-c")
	if keys {
		if _, _, err := e.svc.AddTunnelKey(context.Background(), id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.RotateTunnelSecretGrace(context.Background(), id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	cfg := e.publish(t)
	e.tick()
	for range 4 {
		e.bake(t, 2*time.Minute)
	}
	e.wantPhase(t, rollout.PhaseComplete, cfg.Rev)
	if a, err := cfg.Tunnels[0].Auth(); err != nil || a.PreviousSecretSHA256 == "" {
		t.Fatalf("test bug: the stable config has no previous secret (%v)", err)
	}
	e.clk.Advance(2 * time.Hour)
	return e, id
}

// TestEndedGraceKeepsLane: the first revision after a grace leaves the
// previous secret out. That is no change, so what else the revision changes
// decides its lane.
func TestEndedGraceKeepsLane(t *testing.T) {
	ctx := context.Background()
	for _, keys := range []bool{false, true} {
		t.Run(map[bool]string{false: "secret", true: "with a key"}[keys], func(t *testing.T) {
			t.Run("challenge", func(t *testing.T) {
				e, _ := graceEnded(t, keys)
				start := e.clk.Now()
				done := e.presentAsync(t, "example.com")
				cfg := e.publish(t)
				if a, err := cfg.Tunnels[0].Auth(); err != nil || a.PreviousSecretSHA256 != "" {
					t.Fatalf("test bug: the ended grace is still published (%v)", err)
				}
				if st := e.wantPhase(t, rollout.PhaseRolling, cfg.Rev); st.Lane != rollout.LaneChallenge {
					t.Fatalf("lane %s", st.Lane)
				}
				if st := e.rollTo(t, cfg.Rev, 4); st.Phase != rollout.PhaseComplete {
					t.Fatalf("not on every edge without a bake: %+v", st)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if !e.clk.Now().Equal(start) {
					t.Fatal("test bug: the clock moved")
				}
			})
			t.Run("purge", func(t *testing.T) {
				e, _ := graceEnded(t, keys)
				zs, err := e.svc.ListZones(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := e.svc.PurgeCache(ctx, zs[0].ID, PurgeRequest{Tags: []string{"product"}}); err != nil {
					t.Fatal(err)
				}
				cfg := e.publish(t)
				if st := e.wantPhase(t, rollout.PhaseRolling, cfg.Rev); st.Lane != rollout.LaneEmergency {
					t.Fatalf("lane %s", st.Lane)
				}
			})
			t.Run("halt and revert", func(t *testing.T) {
				e, _ := graceEnded(t, keys)
				z := e.zone(t, "bad.example")
				e.publish(t)
				e.svc.rollout.ctrl.Abort()
				e.tick()
				if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
					t.Fatal(err)
				}
				cfg := e.publish(t)
				if st := e.wantPhase(t, rollout.PhaseRolling, cfg.Rev); len(st.Held) != 0 || st.Lane != rollout.LaneImmediate {
					t.Fatalf("a reverted change is held: lane %s, %+v", st.Lane, st.Held)
				}
			})
			t.Run("revert supersedes", func(t *testing.T) {
				e, _ := graceEnded(t, keys)
				z := e.zone(t, "bad.example")
				e.publish(t)
				e.tick()
				if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
					t.Fatal(err)
				}
				cfg := e.publish(t)
				e.wantPhase(t, rollout.PhaseRolling, cfg.Rev)
			})
		})
	}
}

// TestRunningGraceIsAChange: ending a grace early, while edges still accept
// the previous secret, and a change of a tunnel after an ended grace are
// changes like any other.
func TestRunningGraceIsAChange(t *testing.T) {
	ctx := context.Background()
	e, id := graceEnded(t, false)
	if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0); err != nil {
		t.Fatal(err)
	}
	cfg := e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, cfg.Rev); st.Lane != rollout.LaneNormal {
		t.Fatalf("a rotation: lane %s", st.Lane)
	}

	e, id = tunnelEnv(t, "edge-a", "edge-b", "edge-c")
	if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	e.publish(t)
	e.tick()
	for range 4 {
		e.bake(t, 2*time.Minute)
	}
	if _, err := e.svc.EndTunnelSecretGrace(ctx, id, 0); err != nil {
		t.Fatal(err)
	}
	cfg = e.publish(t)
	if st := e.wantPhase(t, rollout.PhaseRolling, cfg.Rev); st.Lane != rollout.LaneNormal {
		t.Fatalf("a grace ended early: lane %s", st.Lane)
	}
}

// TestWithoutEndedGraces: the config compared is not modified.
func TestWithoutEndedGraces(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tn := edgeconfig.Tunnel{ID: "tn_a", Name: "office", SecretSHA256: strings.Repeat("ab", 32)}
	if err := tn.SetAuth(edgeconfig.TunnelAuth{PreviousSecretSHA256: strings.Repeat("cd", 32), PreviousSecretExpiresAt: now}); err != nil {
		t.Fatal(err)
	}
	c := &edgeconfig.Config{Tunnels: []edgeconfig.Tunnel{tn, {ID: "tn_b", Name: "x\ntunnel-auth/9 {}"}}}
	c.Digest = edgeconfig.ComputeDigest(c)
	if got := withoutEndedGraces(c, now.Add(-time.Second)); got != c {
		t.Error("a running grace is dropped")
	}
	got := withoutEndedGraces(c, now)
	if got.Tunnels[0].Name != "office" || got.Tunnels[1] != c.Tunnels[1] || got.Digest == c.Digest || got.Digest != edgeconfig.ComputeDigest(got) {
		t.Errorf("%+v", got.Tunnels)
	}
	if c.Tunnels[0] != tn || c.Digest != edgeconfig.ComputeDigest(c) {
		t.Error("the argument was modified")
	}
}

// TestConfigStatusConnectorKey: the config status names a signing key that
// is registered as a connector key.
func TestConfigStatusConnectorKey(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id, _ := e.tunnel(t, "office", "")
	key, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 42))
	if err != nil {
		t.Fatal(err)
	}
	for seed, want := range map[byte]bool{42: true, 43: false} {
		svc, err := New(Options{Store: e.store, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}),
			Platform: testPlatform(), Logger: quietLogger(), SigningKeys: []ed25519.PrivateKey{ed25519.NewKeyFromSeed(slices.Repeat([]byte{seed}, 32))}})
		if err != nil {
			t.Fatal(err)
		}
		st, err := svc.ConfigStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := slices.ContainsFunc(st.Warnings, func(w string) bool {
			return strings.HasPrefix(w, "tunnel_key_signs_configs: ") && strings.Contains(w, key.ID) && strings.Contains(w, id)
		})
		if got != want {
			t.Errorf("seed %d: warnings %q", seed, st.Warnings)
		}
	}
}
