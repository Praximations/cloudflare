package control

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// tunnelEnv is a control plane in the normal lane (default bakes) with live
// edges and one tunnel, all of them on its first revision.
func tunnelEnv(t *testing.T, edges ...string) (*rolloutEnv, string) {
	t.Helper()
	return tunnelEnvHub(t, nil, edges...)
}

// tunnelEnvHub is tunnelEnv with hubMod applied to the Hub's options.
func tunnelEnvHub(t *testing.T, hubMod func(*configsync.HubOptions), edges ...string) (*rolloutEnv, string) {
	t.Helper()
	e := newRolloutEnvHub(t, nil, hubMod)
	e.zone(t, "example.com")
	id, _ := e.tunnel(t, "office", "")
	first := e.publish(t)
	for _, ed := range edges {
		e.report(t, ed, "", first.Rev)
	}
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first.Rev)
	return e, id
}

// bake lets every edge apply what it is sent, d pass, and the edges of the
// stage that then begins apply it.
func (e *rolloutEnv) bake(t *testing.T, d time.Duration) {
	t.Helper()
	e.applyTargets(t)
	e.tick()
	e.clk.Advance(d)
	e.tick()
	e.applyTargets(t)
	e.tick()
}

func (e *rolloutEnv) tunnelStatus(t *testing.T, id string) *TunnelStatus {
	t.Helper()
	st, err := e.svc.TunnelStatus(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// message returns the warning of ws of kind, "" when there is none.
func message(ws []TunnelWarning, kind string) string {
	for _, w := range ws {
		if w.Kind == kind {
			return w.Message
		}
	}
	return ""
}

func wantMessage(t *testing.T, what string, ws []TunnelWarning, kind string, parts ...string) {
	t.Helper()
	m := message(ws, kind)
	if m == "" {
		t.Errorf("%s: no warning %s in %+v", what, kind, ws)
		return
	}
	for _, p := range parts {
		if !strings.Contains(m, p) {
			t.Errorf("%s: %s does not say %q: %s", what, kind, p, m)
		}
	}
}

func wantNoMessage(t *testing.T, what string, ws []TunnelWarning, kinds ...string) {
	t.Helper()
	for _, kind := range kinds {
		if m := message(ws, kind); m != "" {
			t.Errorf("%s: unexpected %s: %s", what, kind, m)
		}
	}
}

// TestTunnelPendingEdges: an edge the rollout has not reached refuses a
// connector that moved to its new key, so it has no connection to report.
// It is exactly the edge GET must show before the secret is turned off.
func TestTunnelPendingEdges(t *testing.T) {
	ctx := context.Background()
	e, id := tunnelEnv(t, "edge-a", "edge-b", "edge-c")
	if st := e.tunnelStatus(t, id); st.Connections != nil || len(st.Warnings) != 0 {
		t.Fatalf("every edge runs it: %+v, %+v", st.Connections, st.Warnings)
	}
	_, c, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1))
	if err != nil {
		t.Fatal(err)
	}
	wantMessage(t, "add key", c.Warnings, WarnTunnelEdgesPending, "3 of 3 live edges do not run", "GET /api/v1/tunnels/"+id)
	c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey)
	if err != nil {
		t.Fatal(err)
	}
	wantMessage(t, "auth", c.Warnings, WarnTunnelEdgesPending, "3 of 3 live edges do not run", "refuse a key")

	// The canary has it, and with it the connector; the other two refused
	// the connector and count nothing.
	cfg := e.publish(t)
	e.tick()
	canary := ""
	for _, es := range e.hub.Edges() {
		if es.Target == cfg.Rev {
			canary = es.EdgeID
		}
	}
	if err := e.hub.Report(ctx, configsync.Status{
		EdgeID: canary, Applied: configsync.Of(cfg),
		Tunnels: []string{id}, TunnelAuth: []configsync.TunnelAuthCount{{ID: id, Key: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	st := e.tunnelStatus(t, id)
	if st.Connections == nil || *st.Connections != (TunnelConnections{Edges: 1, Key: 1, PendingEdges: 2}) {
		t.Fatalf("during the rollout: connections %+v", st.Connections)
	}
	wantMessage(t, "during the rollout", st.Warnings, WarnTunnelEdgesPending, "2 of 3 live edges do not run")

	e.bake(t, 2*time.Minute) // 10% of 3 edges is the canary
	e.bake(t, 2*time.Minute)
	st = e.tunnelStatus(t, id)
	wantMessage(t, "at 50%", st.Warnings, WarnTunnelEdgesPending, "1 of 3 live edges does not run")
	e.bake(t, 2*time.Minute)
	if st = e.tunnelStatus(t, id); st.Connections != nil && st.Connections.PendingEdges != 0 {
		t.Errorf("rolled out: connections %+v", st.Connections)
	}
	wantNoMessage(t, "rolled out", st.Warnings, WarnTunnelEdgesPending)

	// A held rollout brings it nowhere: say so instead of "wait".
	e.zone(t, "other.example")
	e.publish(t)
	e.svc.rollout.ctrl.Abort()
	if c, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0); err != nil {
		t.Fatal(err)
	}
	wantMessage(t, "halted", c.Warnings, WarnTunnelEdgesPending, "was halted", "until an operator approves")
}

// TestTunnelGraceTooShort: the grace counts from the rotation, but an edge
// has an overlap only from when it gets it. Whoever rotates with a grace
// the rollout outlasts is told, at once and for as long as an edge lacks the
// rotation, the end of the grace included.
func TestTunnelGraceTooShort(t *testing.T) {
	ctx := context.Background()
	edges := []string{"edge-0", "edge-1", "edge-2", "edge-3", "edge-4", "edge-5", "edge-6", "edge-7", "edge-8", "edge-9"}
	rotate := func(t *testing.T, e *rolloutEnv, id string, grace time.Duration) *TunnelChange {
		t.Helper()
		c, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, grace)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	t.Run("normal lane", func(t *testing.T) {
		e, id := tunnelEnv(t, edges...)
		c := rotate(t, e, id, 5*time.Minute)
		end := c.Tunnel.PreviousSecretExpiresAt
		wantKinds(t, "5m", c.Warnings, WarnTunnelPreviousSecretValid, WarnTunnelGraceOldEdges, WarnTunnelGraceTooShort, WarnTunnelEdgesPending)
		wantMessage(t, "5m", c.Warnings, WarnTunnelGraceTooShort, "10 of 10 live edges have not received", "at least 6m0s more", "after "+stamp(end), "beside the running ones")
		e.publish(t)
		e.tick()
		e.bake(t, 2*time.Minute)
		wantMessage(t, "after 2m", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort, "at least 4m0s more")
		e.bake(t, 2*time.Minute)
		st := e.tunnelStatus(t, id)
		wantMessage(t, "after 4m", st.Warnings, WarnTunnelGraceTooShort, "5 of 10 live edges have not received", "at least 2m0s more")
		e.clk.Advance(30 * time.Second)
		wantMessage(t, "after 4m30s", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort, "at least 1m30s more")
		e.clk.Advance(time.Minute) // the grace is over, the last stage not begun
		st = e.tunnelStatus(t, id)
		if !st.PreviousSecretExpiresAt.IsZero() || st.PreviousSecretRev != 0 {
			t.Errorf("after the end: %+v", st.Tunnel)
		}
		wantMessage(t, "after the end", st.Warnings, WarnTunnelGraceTooShort, "the grace ended at "+stamp(end), "5 of 10 live edges have not received")
		e.bake(t, time.Minute)
		st = e.tunnelStatus(t, id)
		wantNoMessage(t, "rolled out", st.Warnings, WarnTunnelGraceTooShort, WarnTunnelEdgesPending)
	})

	t.Run("enough", func(t *testing.T) {
		e, id := tunnelEnv(t, edges...)
		c := rotate(t, e, id, 7*time.Minute)
		wantNoMessage(t, "7m", c.Warnings, WarnTunnelGraceTooShort)
		wantMessage(t, "7m", c.Warnings, WarnTunnelEdgesPending, "10 of 10")
		e.publish(t)
		e.tick()
		for range 3 {
			e.bake(t, 2*time.Minute)
			wantNoMessage(t, "during the rollout", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort)
		}
		// Every edge has the rotation: a later change of the tunnel, which
		// none has yet, does not put the overlap in doubt.
		_, c, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1))
		if err != nil {
			t.Fatal(err)
		}
		wantMessage(t, "a later change", c.Warnings, WarnTunnelEdgesPending, "10 of 10")
		wantNoMessage(t, "a later change", c.Warnings, WarnTunnelGraceTooShort)
		e.publish(t)
		e.svc.rollout.ctrl.Abort()
		ws := e.tunnelStatus(t, id).Warnings
		wantMessage(t, "a later change, halted", ws, WarnTunnelEdgesPending, "was halted")
		wantNoMessage(t, "a later change, halted", ws, WarnTunnelGraceTooShort)
	})

	// The rotation waits for the candidate in flight (6m), then takes 6m.
	t.Run("behind another candidate", func(t *testing.T) {
		e, id := tunnelEnv(t, edges...)
		e.zone(t, "other.example")
		e.publish(t)
		e.clk.Advance(time.Minute)
		c := rotate(t, e, id, 10*time.Minute)
		wantMessage(t, "10m", c.Warnings, WarnTunnelGraceTooShort, "at least 11m0s more")
		rotate(t, e, id, 0)
		wantNoMessage(t, "12m", rotate(t, e, id, 12*time.Minute).Warnings, WarnTunnelGraceTooShort)
	})

	t.Run("held rollout", func(t *testing.T) {
		e, id := tunnelEnv(t, edges...)
		e.zone(t, "other.example")
		e.publish(t)
		e.svc.rollout.ctrl.Abort()
		e.tick()
		c := rotate(t, e, id, 24*time.Hour)
		wantMessage(t, "halted", c.Warnings, WarnTunnelGraceTooShort, "was halted", "The grace goes on meanwhile", stamp(c.Tunnel.PreviousSecretExpiresAt))
		cfg := e.publish(t)
		e.wantPhase(t, rollout.PhaseHeld, cfg.Rev)
		wantMessage(t, "held", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort, "is held for approval")
		e.clk.Advance(26 * time.Hour)
		for _, ed := range edges {
			e.report(t, ed, "", e.state().Stable)
		}
		wantMessage(t, "26h later", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort, "the grace ended at", "10 of 10", "is held for approval")
		if _, err := e.svc.ApproveRollout(ctx, cfg.Rev); err != nil {
			t.Fatal(err)
		}
		for range 4 {
			e.bake(t, 2*time.Minute)
		}
		wantNoMessage(t, "rolled out", e.tunnelStatus(t, id).Warnings, WarnTunnelGraceTooShort, WarnTunnelEdgesPending)
	})

	// No stage delays the rotation in the immediate lane, and no halt where
	// the Hub sends every edge the latest revision.
	for name, env := range map[string]struct {
		new   func(t *testing.T) *rolloutEnv
		abort bool
	}{
		"immediate lane": {func(t *testing.T) *rolloutEnv {
			return newRolloutEnv(t, nil, func(o *Options) { o.RolloutLane = rollout.LaneImmediate })
		}, false},
		"no targets": {func(t *testing.T) *rolloutEnv {
			return newRolloutEnvHub(t, nil, func(o *configsync.HubOptions) { o.Target = nil })
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := env.new(t)
			id, _ := e.tunnel(t, "office", "")
			first := e.publish(t)
			e.report(t, "edge-0", "", first.Rev)
			e.tick()
			e.zone(t, "example.com")
			e.publish(t)
			if env.abort {
				e.svc.rollout.ctrl.Abort()
			}
			c := rotate(t, e, id, time.Minute)
			wantNoMessage(t, "1m", c.Warnings, WarnTunnelGraceTooShort)
			wantMessage(t, "1m", c.Warnings, WarnTunnelEdgesPending, "1 of 1 live edge does not run")
			if m := message(c.Warnings, WarnTunnelEdgesPending); strings.Contains(m, "operator") {
				t.Errorf("nothing holds the change: %s", m)
			}
		})
	}
}

// TestDeleteTunnelKeyWarnings: what a deletion cuts off, and that the
// tunnel's secret beside the key does not bring a running connector back,
// which never sends it to an edge that supports keys.
func TestDeleteTunnelKeyWarnings(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id, _ := e.tunnel(t, "office", "")
	var ids []string
	for seed := range byte(2) {
		k, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, seed+1))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, k.ID)
	}
	c, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey)
	if err != nil {
		t.Fatal(err)
	}
	report := func(rev model.Rev, n int) {
		t.Helper()
		if err := e.hub.Report(ctx, configsync.Status{
			EdgeID: "e1", Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: uint64(rev)},
			Tunnels: []string{id}, TunnelAuth: []configsync.TunnelAuthCount{{ID: id, Secret: 1, Key: n}},
		}); err != nil {
			t.Fatal(err)
		}
	}
	stays := []string{"even one that also holds the tunnel's secret", "restarted without its key"}

	report(c.Rev, 3)
	if c, err = e.svc.DeleteTunnelKey(ctx, id, ids[0], 0); err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "one of two keys", c.Warnings, WarnTunnelConnectionsCut, WarnTunnelSecretStillValid, WarnTunnelKeyAuthOldEdges, WarnTunnelEdgesPending)
	wantMessage(t, "one of two keys", c.Warnings, WarnTunnelConnectionsCut, append(stays, "3 live connections authenticated with one of the 2 keys", "edges do not report which")...)
	if m := message(c.Warnings, WarnTunnelSecretStillValid); strings.Contains(m, "a connector that also holds") || !strings.Contains(m, "without a key") {
		t.Errorf("secret_still_valid: %s", m)
	}

	report(c.Rev, 1)
	if c, err = e.svc.DeleteTunnelKey(ctx, id, ids[1], 0); err != nil {
		t.Fatal(err)
	}
	wantMessage(t, "the only key", c.Warnings, WarnTunnelConnectionsCut, append(stays, "1 live connection authenticated with the deleted key: ")...)

	// Without a connection on a key there is nothing to announce.
	k, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 9))
	if err != nil {
		t.Fatal(err)
	}
	report(e.storedTunnel(t, id).ModRev, 0)
	if c, err = e.svc.DeleteTunnelKey(ctx, id, k.ID, 0); err != nil {
		t.Fatal(err)
	}
	wantNoMessage(t, "an unused key", c.Warnings, WarnTunnelConnectionsCut)

	// Turning the keys off has the same effect on a connector with both.
	if _, _, err = e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
		t.Fatal(err)
	}
	report(e.storedTunnel(t, id).ModRev, 2)
	if c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecret); err != nil {
		t.Fatal(err)
	}
	wantMessage(t, "auth secret", c.Warnings, WarnTunnelConnectionsCut, append(stays, "2 live connections authenticated with a key: ")...)
	// No connection uses a key that auth does not accept, whatever the edge,
	// which does not run that change yet, still counts.
	if c, err = e.svc.DeleteTunnelKey(ctx, id, ids[0], 0); err != nil {
		t.Fatal(err)
	}
	wantNoMessage(t, "a key in mode secret", c.Warnings, WarnTunnelConnectionsCut, WarnTunnelSecretStillValid)
}

// TestTunnelJustStarted: the Hub learns its edges from their reports, so
// until they had a live window to report since the control plane started,
// GET says that the connections may be incomplete, and a change that revokes
// a credential that it may cut some, whatever is counted.
func TestTunnelJustStarted(t *testing.T) {
	ctx := context.Background()
	e, id := tunnelEnvHub(t, func(o *configsync.HubOptions) { o.LiveWindow = time.Minute }, "edge-a", "edge-b")
	if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	wantNoMessage(t, "loops not running", e.tunnelStatus(t, id).Warnings, WarnTunnelConnsIncomplete)

	// The control plane restarts. No edge has reported.
	b := newRolloutEnvHub(t, e.store, func(o *configsync.HubOptions) { o.LiveWindow = time.Minute })
	b.svc.markSecretsStarted()
	started := b.clk.Now()
	until := []string{"started at " + stamp(started), "until " + stamp(started.Add(time.Minute))}
	st := b.tunnelStatus(t, id)
	if st.Connections != nil {
		t.Fatalf("connections %+v without a report", st.Connections)
	}
	wantMessage(t, "GET", st.Warnings, WarnTunnelConnsIncomplete, append(until, "pending_edges")...)
	end := func(what string, change func() (*TunnelChange, error), parts ...string) {
		t.Helper()
		c, err := change()
		if err != nil {
			t.Fatal(err)
		}
		wantMessage(t, what, c.Warnings, WarnTunnelConnectionsCut, append(parts, "have not reported since the control plane started", "may have connections it does not know of: the edges detach")...)
		wantMessage(t, what, c.Warnings, WarnTunnelConnsIncomplete, until...)
	}
	end("end the grace", func() (*TunnelChange, error) { return b.svc.EndTunnelSecretGrace(ctx, id, 0) }, "every connection on the previous secret")

	// One of the two edges has reported: what it counts is not all there is.
	if err := b.hub.Report(ctx, configsync.Status{EdgeID: "edge-a", Applied: configsync.Version{Epoch: b.store.Epoch(), Rev: uint64(b.store.Rev())},
		Tunnels: []string{id}, TunnelAuth: []configsync.TunnelAuthCount{{ID: id, Secret: 1}}}); err != nil {
		t.Fatal(err)
	}
	end("auth key", func() (*TunnelChange, error) { return b.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthKey) },
		"1 live connection authenticated with a secret of the tunnel; edges that have")
	end("delete the key", func() (*TunnelChange, error) {
		return b.svc.DeleteTunnelKey(ctx, id, b.storedTunnel(t, id).Keys[0].ID, 0)
	}, "every connection on the deleted key")

	// Every live edge had its time.
	b.clk.Advance(time.Minute)
	wantNoMessage(t, "after the live window", b.tunnelStatus(t, id).Warnings, WarnTunnelConnsIncomplete)
	if _, _, err := b.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 2)); err != nil {
		t.Fatal(err)
	}
	c, err := b.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecret)
	if err != nil {
		t.Fatal(err)
	}
	wantNoMessage(t, "after the live window", c.Warnings, WarnTunnelConnsIncomplete)
}

// TestTunnelUnsortedConnections: an edge that does not say what its
// connections use (one of an older release, or one that does not run the
// tunnel's last change) may have connections on what a change revokes. Each
// such change says so, also when no edge counts one.
func TestTunnelUnsortedConnections(t *testing.T) {
	ctx := context.Background()
	const says = "1 edge has connections it does not sort by credential yet: the edges detach"
	changes := map[string]struct {
		auth   string
		change func(e *rolloutEnv, id string) (*TunnelChange, error)
	}{
		"end_secret_grace": {model.TunnelAuthSecret, func(e *rolloutEnv, id string) (*TunnelChange, error) { return e.svc.EndTunnelSecretGrace(ctx, id, 0) }},
		"auth key": {model.TunnelAuthSecretOrKey, func(e *rolloutEnv, id string) (*TunnelChange, error) {
			return e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthKey)
		}},
		"auth secret": {model.TunnelAuthSecretOrKey, func(e *rolloutEnv, id string) (*TunnelChange, error) {
			return e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecret)
		}},
		"delete a key": {model.TunnelAuthSecretOrKey, func(e *rolloutEnv, id string) (*TunnelChange, error) {
			return e.svc.DeleteTunnelKey(ctx, id, e.storedTunnel(t, id).Keys[0].ID, 0)
		}},
		"rotate with grace 0s": {model.TunnelAuthSecretOrKey, func(e *rolloutEnv, id string) (*TunnelChange, error) {
			return e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0)
		}},
	}
	for name, c := range changes {
		for _, behind := range []bool{false, true} {
			what := name + ", an edge of an older release"
			if behind {
				what = name + ", an edge that is behind"
			}
			e, id := tunnelEnv(t, "edge-a", "edge-b")
			first := uint64(e.store.Rev())
			if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
				t.Fatal(err)
			}
			if c.auth != model.TunnelAuthSecret {
				if _, err := e.svc.SetTunnelAuth(ctx, id, 0, c.auth); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
				t.Fatal(err)
			}
			latest := uint64(e.store.Rev())
			report := func(edge string, rev uint64, st configsync.Status) {
				t.Helper()
				st.EdgeID, st.Applied = edge, configsync.Version{Epoch: e.store.Epoch(), Rev: rev}
				if err := e.hub.Report(ctx, st); err != nil {
					t.Fatal(err)
				}
			}
			report("edge-a", latest, configsync.Status{})
			if behind {
				report("edge-b", first, configsync.Status{Tunnels: []string{id}, TunnelAuth: []configsync.TunnelAuthCount{{ID: id, Secret: 1}}})
			} else {
				report("edge-b", latest, configsync.Status{Tunnels: []string{id}})
			}
			out, err := c.change(e, id)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			wantMessage(t, what, out.Warnings, WarnTunnelConnectionsCut, says)
		}
	}
}

// TestTunnelPendingAfterStoreReset: after a store reset an edge still runs a
// config of the former store, however high its revision: it does not run the
// tunnel's last change.
func TestTunnelPendingAfterStoreReset(t *testing.T) {
	ctx := context.Background()
	e, id := tunnelEnv(t, "edge-a")
	if err := e.hub.Report(ctx, configsync.Status{EdgeID: "edge-b", Applied: configsync.Version{Epoch: "former", Rev: uint64(e.store.Rev()) + 1000},
		Tunnels: []string{id}, TunnelAuth: []configsync.TunnelAuthCount{{ID: id, Key: 1}}}); err != nil {
		t.Fatal(err)
	}
	st := e.tunnelStatus(t, id)
	if st.Connections == nil || *st.Connections != (TunnelConnections{Edges: 1, PendingEdges: 1}) {
		t.Fatalf("connections %+v, want one edge, pending", st.Connections)
	}
	wantMessage(t, "GET", st.Warnings, WarnTunnelEdgesPending, "1 of 2 live edges does not run")
}

// TestLostSecretWayOut: when the answer to a rotation is lost, nobody has
// the current secret and both ways the refusal of the next rotation offers
// revoke the one the connectors use. It also names the way that does not,
// and that way is open during the grace.
func TestLostSecretWayOut(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id, s1 := e.tunnel(t, "office", "")
	if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil { // the answer is lost
		t.Fatal(err)
	}
	_, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour)
	if !errors.Is(err, ErrTunnelGraceActive) {
		t.Fatal(err)
	}
	for _, part := range []string{
		"/end_secret_grace", "cuts off the connectors that still use the previous secret", "If the current secret was lost",
		"POST /api/v1/tunnels/" + id + "/keys", "set auth to secret_or_key", "GET /api/v1/tunnels/" + id + " shows no pending_edges",
	} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("the refusal does not say %q: %v", part, err)
		}
	}
	if strings.Contains(err.Error(), "%!") {
		t.Errorf("format: %v", err)
	}
	if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey); err != nil {
		t.Fatal(err)
	}
	if st := e.storedTunnel(t, id); st.PreviousSecretSHA256 != sha256Hex(s1) || !st.InGrace(e.svc.now()) {
		t.Errorf("accepting keys ended the grace the connectors depend on: %+v", st)
	}
}

// TestConnectorKeySignsConfigs: AddTunnelKey refuses the keys that sign the
// configs, but a key registered first can be configured as one later. The
// tunnel and the crypto report then say so; publishing goes on.
func TestConnectorKeySignsConfigs(t *testing.T) {
	ctx := context.Background()
	shared := ed25519.NewKeyFromSeed(slices.Repeat([]byte{42}, 32))
	other := ed25519.NewKeyFromSeed(slices.Repeat([]byte{43}, 32))
	before := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{other} })
	id, _ := before.tunnel(t, "office", "")
	key, _, err := before.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 42))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := before.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
		t.Fatal(err)
	}
	if st, err := before.svc.TunnelStatus(ctx, id); err != nil {
		t.Fatal(err)
	} else {
		wantNoMessage(t, "keys of their own", st.Warnings, WarnTunnelKeySignsConfigs)
	}
	if it := crItem(t, crReport(t, before.svc, CryptoLive{}), "config_signing"); it.Status != CryptoOK {
		t.Errorf("keys of their own: %+v", it)
	}

	svc, err := New(Options{Store: before.store, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}),
		Platform: testPlatform(), Logger: quietLogger(), SigningKeys: []ed25519.PrivateKey{shared, other}})
	if err != nil {
		t.Fatalf("a registered connector key keeps the control plane from starting: %v", err)
	}
	st, err := svc.TunnelStatus(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "GET", st.Warnings, WarnTunnelKeySignsConfigs, WarnTunnelKeysUnused)
	wantMessage(t, "GET", st.Warnings, WarnTunnelKeySignsConfigs, key.ID, "sign configs for every edge")
	if st.Warnings[0].Field != "keys["+key.ID+"]" {
		t.Errorf("field %q", st.Warnings[0].Field)
	}
	rep := crReport(t, svc, CryptoLive{})
	if it := crItem(t, rep, "signing_key:"+key.ID); it.Status != CryptoWarn || !strings.Contains(it.Reason, "connector key of tunnel "+id) {
		t.Errorf("%+v", it)
	}
	if it := crItem(t, rep, "config_signing"); it.Status != CryptoWarn {
		t.Errorf("%+v", it)
	}
	unshared := 0
	for _, it := range rep.Items {
		if strings.HasPrefix(it.Name, "signing_key:") && it.KeyID != key.ID && it.Status == CryptoOK {
			unshared++
		}
	}
	if unshared != 1 || rep.Summary.Status != CryptoWarn {
		t.Errorf("report: %d other signing keys ok, summary %+v", unshared, rep.Summary)
	}
}
