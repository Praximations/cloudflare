package control

import (
	"context"
	"encoding/json"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// asOlderBuild rewrites the rollout state file as a control plane from
// before tunnel authentication leaves it: without the members it does not
// know and, if it compiled the stable revision itself (compiled), with the
// tunnels' secrets alone.
func asOlderBuild(t *testing.T, s *Service, file string, compiled bool) {
	t.Helper()
	f, cfg, err := readRolloutFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if compiled {
		for i := range cfg.Tunnels {
			cfg.Tunnels[i].Name = cfg.Tunnels[i].DisplayName()
		}
		cfg.Digest = edgeconfig.ComputeDigest(cfg)
		if err := s.signer.sign(cfg); err != nil {
			t.Fatal(err)
		}
	}
	enc, err := encodeStable(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(map[string]any{"format": f.Format, "epoch": f.Epoch, "stable": f.Stable, "config": json.RawMessage(enc)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// tunnelEntry returns cfg's entry of tunnel id.
func tunnelEntry(t *testing.T, cfg *edgeconfig.Config, id string) edgeconfig.Tunnel {
	t.Helper()
	for _, tn := range cfg.Tunnels {
		if tn.ID == id {
			return tn
		}
	}
	t.Fatalf("revision %d has no tunnel %s", cfg.Rev, id)
	return edgeconfig.Tunnel{}
}

// TestTunnelRollForward: a control plane from before tunnel authentication
// ran in between (a rollback) and compiled a revision without the tunnels'
// keys, modes and graces. Edges do not fetch that revision number again, so
// the start of this build commits a new one that carries them; GET shows
// the edges that do not run it yet. Nothing is committed when the older
// build compiled nothing, when no tunnel carries such a setting, at a
// restart of this build, or without a state file.
func TestTunnelRollForward(t *testing.T) {
	ctx := context.Background()
	key := func(auth string) func(t *testing.T, e *rolloutEnv) string {
		return func(t *testing.T, e *rolloutEnv) string {
			id, _ := e.tunnel(t, "office", "")
			if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
				t.Fatal(err)
			}
			if _, err := e.svc.SetTunnelAuth(ctx, id, 0, auth); err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	grace := func(t *testing.T, e *rolloutEnv) string {
		id, _ := e.tunnel(t, "office", "")
		if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
		return id
	}
	secret := func(t *testing.T, e *rolloutEnv) string {
		id, _ := e.tunnel(t, "office", "")
		return id
	}
	none := func(*testing.T, *rolloutEnv, string) {}
	older := func(compiled bool) func(*testing.T, *rolloutEnv, string) {
		return func(t *testing.T, e *rolloutEnv, file string) { asOlderBuild(t, e.svc, file, compiled) }
	}
	for _, c := range []struct {
		name    string
		tunnel  func(*testing.T, *rolloutEnv) string
		between func(*testing.T, *rolloutEnv, string) // what happens to the file while this build is not running
		inWork  bool                                  // a candidate newer than the file's stable revision is on the canary
		noFile  bool
		want    bool
	}{
		{name: "key", tunnel: key(model.TunnelAuthKey), between: older(true), want: true},
		{name: "secret or key", tunnel: key(model.TunnelAuthSecretOrKey), between: older(true), want: true},
		{name: "grace", tunnel: grace, between: older(true), want: true},
		// The stable config is still this build's; the candidate is not.
		{name: "candidate in flight", tunnel: key(model.TunnelAuthKey), between: older(false), inWork: true, want: true},
		{name: "state file lost", tunnel: key(model.TunnelAuthKey), between: func(t *testing.T, _ *rolloutEnv, file string) {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}, want: true},
		{name: "older build without a write", tunnel: key(model.TunnelAuthKey), between: older(false)},
		{name: "secret alone", tunnel: secret, between: older(true)},
		{name: "restart", tunnel: key(model.TunnelAuthKey), between: none},
		{name: "restart with a candidate in flight", tunnel: key(model.TunnelAuthKey), between: none, inWork: true},
		{name: "no state file configured", tunnel: key(model.TunnelAuthKey), between: none, noFile: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "rollout.json")
			st := store.NewMemory()
			t.Cleanup(func() { st.Close() })
			withFile := func(o *Options) {
				if !c.noFile {
					o.RolloutStateFile = file
				}
			}
			a := newRolloutEnv(t, st, withFile)
			a.zone(t, "example.com")
			id := c.tunnel(t, a)
			stable := a.publish(t)
			edges := []string{"edge-a", "edge-b", "edge-c"}
			for _, ed := range edges {
				a.report(t, ed, "", stable.Rev)
			}
			a.tick()
			a.wantPhase(t, rollout.PhaseComplete, stable.Rev)
			latest, runs := stable, map[string]uint64{}
			if c.inWork {
				a.zone(t, "example.net")
				latest = a.publish(t)
				a.tick()
				a.applyTargets(t)
			}
			for _, es := range a.hub.Edges() {
				runs[es.EdgeID] = es.Applied.Rev
			}
			a.svc.persistRollout()
			c.between(t, a, file)
			before := a.storedTunnel(t, id)

			b := newRolloutEnv(t, st, withFile)
			for _, ed := range edges {
				b.report(t, ed, "", runs[ed])
			}
			b.run(t)
			waitFor(t, 5*time.Second, "the first publish", func() bool { cur := b.hub.Current(); return cur != nil && cur.Rev == uint64(st.Rev()) })
			waitFor(t, 5*time.Second, "the stable revision", func() bool { return !b.state().Seeding && b.state().Stable != 0 })
			tn := b.storedTunnel(t, id)
			if !c.want {
				if got := uint64(st.Rev()); got != latest.Rev || tn.Version != before.Version {
					t.Fatalf("revision %d (tunnel version %d), want %d (%d) as before the start", got, tn.Version, latest.Rev, before.Version)
				}
				return
			}
			cur := b.hub.Current()
			if cur.Rev != latest.Rev+1 || uint64(tn.ModRev) != cur.Rev {
				t.Fatalf("published revision %d, the tunnel's is %d, want %d", cur.Rev, tn.ModRev, latest.Rev+1)
			}
			if got, want := tunnelEntry(t, cur, id), tunnelEntry(t, stable, id); got != want || got.Name == got.DisplayName() {
				t.Fatalf("published entry %+v, want %+v", got, want)
			}
			tn.Meta = before.Meta
			got, _ := json.Marshal(tn)
			want, _ := json.Marshal(before)
			if string(got) != string(want) {
				t.Fatalf("the tunnel changed: %s, was %s", got, want)
			}
			s := b.tunnelStatus(t, id)
			if s.Connections == nil || s.Connections.PendingEdges != len(edges) {
				t.Fatalf("connections %+v, want %d pending edges", s.Connections, len(edges))
			}
			wantMessage(t, "after the start", s.Warnings, WarnTunnelEdgesPending, "3 of 3 live edges do not run")
			if b.state().Phase == rollout.PhaseHeld { // the edges disagree or their revision's config is not known
				if _, err := b.svc.ApproveRollout(ctx, cur.Rev); err != nil {
					t.Fatal(err)
				}
			}
			walkRollout(t, b, cur.Rev)
			if s := b.tunnelStatus(t, id); s.Connections != nil {
				t.Fatalf("connections %+v after every edge runs it", s.Connections)
			}

			// Once is enough: the state file now says who compiled it.
			waitFor(t, 5*time.Second, "the state file", func() bool { f, _, err := readRolloutFile(file); return err == nil && f.Stable == cur.Rev })
			d := newRolloutEnv(t, st, withFile)
			d.report(t, "edge-a", "", cur.Rev)
			d.run(t)
			waitFor(t, 5*time.Second, "the second start", func() bool { return !d.state().Seeding && d.state().Stable == cur.Rev })
			if got := uint64(st.Rev()); got != cur.Rev {
				t.Fatalf("revision %d after another restart, want %d", got, cur.Rev)
			}
		})
	}
}

// failingStore fails every Update.
type failingStore struct {
	*store.Memory
	err error
}

func (s failingStore) Update(context.Context, func(store.Tx) error) (model.Rev, error) {
	return 0, s.err
}

// TestTunnelRollForwardStoreFailure: when the start cannot commit the new
// revision it says what to do, publishes all the same, and the state file
// does not claim that the edges run what this build compiled.
func TestTunnelRollForwardStoreFailure(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st, func(o *Options) { o.RolloutStateFile = file })
	id, _ := a.tunnel(t, "office", "")
	if _, err := a.svc.RotateTunnelSecretGrace(ctx, id, 0, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	stable := a.publish(t)
	a.report(t, "edge-a", "", stable.Rev)
	a.tick()
	asOlderBuild(t, a.svc, file, true)

	var logs syncBuffer
	b := newRolloutEnv(t, st, func(o *Options) { o.RolloutStateFile, o.Logger = file, slog.New(slog.NewTextHandler(&logs, nil)) })
	b.svc.store = failingStore{st, fs.ErrPermission}
	b.report(t, "edge-a", "", stable.Rev)
	b.run(t)
	waitFor(t, 5*time.Second, "the stable revision", func() bool { return b.state().Stable == stable.Rev })
	if !strings.Contains(logs.String(), "level=ERROR msg=\"tunnels: the edges may run a config of another build") || !strings.Contains(logs.String(), "make any write") {
		t.Fatalf("log:\n%s", logs.String())
	}
	b.svc.persistRollout()
	if f, _, err := readRolloutFile(file); err != nil || f.Compiler != 0 {
		t.Fatalf("state file compiler %+v, %v", f, err)
	}
}
