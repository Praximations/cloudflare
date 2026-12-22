package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/store"
)

// These tests are about edges that go back to an older config after a phase
// reached them (a watchdog revert, a restart from an older last good
// config, an edge that comes back), with the production settle hold.

// edgeFleet drives a rotation with edges that keep reporting: each edge's last
// report is repeated every 30 seconds of the fake clock, and the rotation
// loop runs after each round.
type edgeFleet struct {
	*secretEnv
	edges map[string]configsync.Status
}

func newEdgeFleet(t *testing.T, st *store.Memory, clk *fakeClock, mod ...func(*Options)) *edgeFleet {
	t.Helper()
	mod = append([]func(*Options){func(o *Options) { o.SecretRotationSettleHold = 0 }}, mod...) // the default
	return &edgeFleet{secretEnv: newSecretEnv(t, st, clk, mod...), edges: map[string]configsync.Status{}}
}

// set makes edges run rev from now on, and report it now. What they
// rejected or reverted before stays in their reports, as with real edges
// (Status.Rejected and Status.Reverted are historical).
func (f *edgeFleet) set(t *testing.T, rev uint64, edges ...string) {
	t.Helper()
	for _, id := range edges {
		st := f.edges[id]
		st.EdgeID, st.Applied = id, configsync.Version{Epoch: f.store.Epoch(), Rev: rev}
		f.edges[id] = st
	}
	f.reportAll(t)
}

// revert makes edge run rev to from now on because its watchdog reverted
// from, and report it now, as the edge does (Rejected names it too).
func (f *edgeFleet) revert(t *testing.T, edge string, from, to uint64) {
	t.Helper()
	ep := f.store.Epoch()
	bad := configsync.Version{Epoch: ep, Rev: from}
	back := configsync.Version{Epoch: ep, Rev: to}
	f.edges[edge] = configsync.Status{EdgeID: edge, Applied: back, Rejected: &bad, Error: "watchdog: 1 recovered panic(s)",
		Reverted: &configsync.Revert{From: bad, To: back, Reason: "watchdog: 1 recovered panic(s)", At: f.clk.Now()}}
	f.reportAll(t)
}

func (f *edgeFleet) reportAll(t *testing.T) {
	t.Helper()
	for _, st := range f.edges {
		if err := f.hub.Report(context.Background(), st); err != nil {
			t.Fatal(err)
		}
	}
}

// pass lets d go by: the edges report and the loop checks every 30 seconds
// and at the end.
func (f *edgeFleet) pass(t *testing.T, d time.Duration) {
	t.Helper()
	for d > 0 {
		step := min(d, 30*time.Second)
		f.clk.Advance(step)
		d -= step
		f.reportAll(t)
		f.tick()
	}
}

// rotation returns the rotation in progress, which must be in phase.
func (f *edgeFleet) rotation(t *testing.T, phase string) *SecretRotationStatus {
	t.Helper()
	return f.wantPhase(t, phase)
}

const hold = defaultSecretRotationSettleHold

func itoa(rev uint64) string { return strconv.FormatUint(rev, 10) }

// toSign runs a rotation up to phase sign: every edge accepts the new key.
// It returns the revisions of phase accept and phase sign (published, not
// applied by any edge yet).
func (f *edgeFleet) toSign(t *testing.T, edges ...string) (accept, sign uint64) {
	t.Helper()
	f.botZone(t, "example.com")
	f.start(t)
	if _, _, err := f.svc.RotatePlatformSecret(context.Background()); err != nil {
		t.Fatal(err)
	}
	accept = f.publish(t).Rev
	f.set(t, accept, edges...)
	f.pass(t, f.hub.LiveWindow()+hold)
	if r := f.rotation(t, "sign"); r.SettledAt != nil {
		t.Fatalf("phase sign settled at once: %+v", r)
	}
	return accept, f.publish(t).Rev
}

// toSettled runs a rotation until phase sign settled.
func (f *edgeFleet) toSettled(t *testing.T, edges ...string) (accept, sign uint64) {
	t.Helper()
	accept, sign = f.toSign(t, edges...)
	f.set(t, sign, edges...)
	f.tick()
	since := f.clk.Now()
	f.pass(t, hold)
	r := f.rotation(t, "sign")
	if r.SettledAt == nil || !r.SettledAt.Equal(since) || !r.NextPhaseDue.Equal(since.Add(37*time.Minute)) || r.FellBackAt != nil {
		t.Fatalf("phase sign after the hold: %+v, want settled since %v", r, since)
	}
	return accept, sign
}

// TestSecretRotationFallBack: after phase sign settled, an edge's watchdog
// reverts it to phase accept's config, which signs with the previous key.
// The previous key does not retire while the edge is live, however long it
// takes, and the status and the alarm name the edge. Once the edge signs
// with the new key again the whole retire grace counts anew, so a clearance
// it signed until then is accepted by every edge for its whole life.
func TestSecretRotationFallBack(t *testing.T) {
	var logs syncBuffer
	f := newEdgeFleet(t, nil, nil, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	accept, sign := f.toSettled(t, "edge-1", "edge-2")
	next, old := bytes.Clone(f.doc(t).secret), bytes.Clone(f.doc(t).prev)
	f.wantKeys(t, f.publish(t), next, old)

	// 35 of the 37 minutes later edge-2 falls back.
	f.pass(t, 35*time.Minute)
	f.revert(t, "edge-2", sign, accept)
	f.tick()
	fell := f.clk.Now()
	r := f.rotation(t, "sign")
	if r.SettledAt != nil || r.NextPhaseDue != nil || r.FellBackAt == nil || !r.FellBackAt.Equal(fell) || r.PhaseRev != sign {
		t.Fatalf("after the fall back: %+v", r)
	}
	if want := "edge-2 (runs " + itoa(accept) + ", reverted " + itoa(sign) + ")"; !strings.Contains(r.WaitingFor, want) || strings.Contains(r.WaitingFor, "edge-1") {
		t.Fatalf("waiting for %q, want %q", r.WaitingFor, want)
	}
	if n := strings.Count(logs.String(), "level=WARN msg=\"platform secret rotation: edges sign with the previous key again"); n != 1 || !strings.Contains(logs.String(), "edges=\"edge-2 (runs") {
		t.Fatalf("%d fall back WARN lines, want 1 that names the edge:\n%s", n, logs.String())
	}

	// It stays there for longer than the grace: nothing retires, the
	// configs still accept its clearances, and the store does not churn.
	f.wantKeys(t, f.publish(t), next, old)
	rev := f.store.Rev()
	f.pass(t, time.Hour)
	if r := f.rotation(t, "sign"); r.Stalled || f.store.Rev() != rev {
		t.Fatalf("an hour after the fall back: %+v (store %d, was %d)", r, f.store.Rev(), rev)
	}
	f.pass(t, time.Minute)
	r = f.rotation(t, "sign")
	if !r.Stalled || !r.StalledSince.Equal(fell.Add(time.Hour)) {
		t.Fatalf("past the stall bound: %+v, want stalled since %v", r, fell.Add(time.Hour))
	}
	cs, _ := f.svc.ConfigStatus(context.Background())
	if !hasWarning(cs.Warnings, "(platform_secret_rotation_stalled)") || !hasWarning(cs.Warnings, "edge-2 (runs") {
		t.Fatalf("warnings %q", cs.Warnings)
	}
	f.wantKeys(t, f.publish(t), next, old)

	// The edge takes a later revision, falls back once more within the
	// settle hold, then recovers for good.
	cur := f.hub.Current().Rev
	f.set(t, cur, "edge-1", "edge-2")
	f.pass(t, hold-time.Second)
	if r := f.rotation(t, "sign"); r.SettledAt != nil || !strings.Contains(r.WaitingFor, "to stay in place until") {
		t.Fatalf("within the settle hold: %+v", r)
	}
	f.revert(t, "edge-2", cur, accept)
	f.tick()
	f.pass(t, time.Minute)
	f.set(t, cur, "edge-2")
	f.tick()
	back := f.clk.Now()
	f.pass(t, hold)
	r = f.rotation(t, "sign")
	if r.SettledAt == nil || !r.SettledAt.Equal(back) || !r.NextPhaseDue.Equal(back.Add(37*time.Minute)) || r.Stalled || !r.FellBackAt.Equal(fell) {
		t.Fatalf("after the edge recovered: %+v, want settled since %v", r, back)
	}
	f.pass(t, back.Add(37*time.Minute-time.Second).Sub(f.clk.Now()))
	f.rotation(t, "sign")
	f.wantKeys(t, f.publish(t), next, old)
	f.pass(t, time.Second)
	f.rotation(t, "")
	f.wantKeys(t, f.publish(t), next)
	if strings.Contains(logs.String(), base64.StdEncoding.EncodeToString(old)) {
		t.Fatal("the previous secret was logged")
	}
}

// TestSecretRotationRejectedPhase: an edge that rejected phase sign's
// revision and keeps phase accept's holds the phase, named with what it
// rejected; once it runs a later revision the old rejection, which it keeps
// reporting, no longer counts.
func TestSecretRotationRejectedPhase(t *testing.T) {
	f := newEdgeFleet(t, nil, nil)
	accept, sign := f.toSign(t, "edge-1", "edge-2")
	f.set(t, sign, "edge-1")
	bad := configsync.Version{Epoch: f.store.Epoch(), Rev: sign}
	f.edges["edge-2"] = configsync.Status{EdgeID: "edge-2", Applied: configsync.Version{Epoch: f.store.Epoch(), Rev: accept}, Rejected: &bad, Error: "load failed"}
	f.pass(t, 50*time.Minute)
	r := f.rotation(t, "sign")
	if want := "edge-2 (runs " + itoa(accept) + ", rejected " + itoa(sign) + ")"; r.SettledAt != nil || !strings.Contains(r.WaitingFor, want) {
		t.Fatalf("with an edge that rejected phase sign: %+v, want waiting for %q", r, want)
	}
	f.set(t, sign+1, "edge-2")
	f.tick()
	f.pass(t, hold)
	if r := f.rotation(t, "sign"); r.SettledAt == nil {
		t.Fatalf("after the edge took a later revision: %+v", r)
	}
	f.pass(t, 37*time.Minute)
	f.rotation(t, "")
}

// TestSecretRotationFallBackSurvivesRestart: the control plane restarts in
// every state around a fall back. One that happened while it was down is
// noticed at the edge's first report (the wait for reports after a start
// does not hide it), a noticed one is not forgotten, and the new retire
// time is kept.
func TestSecretRotationFallBackSurvivesRestart(t *testing.T) {
	clk := newFakeClock()
	f := newEdgeFleet(t, nil, clk)
	accept, _ := f.toSettled(t, "edge-1", "edge-2")
	next, old := bytes.Clone(f.doc(t).secret), bytes.Clone(f.doc(t).prev)
	restart := func() {
		z, edges := f.zone, f.edges
		f = newEdgeFleet(t, f.store, clk)
		f.zone, f.edges = z, edges
		f.start(t)
		f.tick()
	}

	// The edge fell back while the control plane was down, for longer than
	// the grace.
	clk.Advance(40 * time.Minute)
	f.edges["edge-2"] = configsync.Status{EdgeID: "edge-2", Applied: configsync.Version{Epoch: f.store.Epoch(), Rev: accept}}
	restart()
	if r := f.rotation(t, "sign"); r.SettledAt == nil || r.Stalled || !strings.Contains(r.WaitingFor, "for edges to report") {
		t.Fatalf("retirement due right after a restart: %+v", r)
	}
	f.reportAll(t)
	f.tick()
	r := f.rotation(t, "sign")
	if r.SettledAt != nil || r.FellBackAt == nil {
		t.Fatalf("the edge reported an older config after the restart: %+v", r)
	}
	fell := *r.FellBackAt

	// Restart while it is behind: the fall back is remembered.
	clk.Advance(time.Minute)
	restart()
	f.publish(t)
	f.pass(t, 45*time.Minute)
	r = f.rotation(t, "sign")
	if r.SettledAt != nil || !r.FellBackAt.Equal(fell) || !strings.Contains(r.WaitingFor, "edge-2") {
		t.Fatalf("after a restart while the edge is behind: %+v", r)
	}
	f.wantKeys(t, f.publish(t), next, old)

	// It recovers; a restart within the hold counts the hold anew.
	f.set(t, f.hub.Current().Rev, "edge-1", "edge-2")
	f.pass(t, time.Minute)
	restart()
	f.set(t, f.publish(t).Rev, "edge-1", "edge-2") // the phase began anew
	f.pass(t, f.hub.LiveWindow()+hold)
	r = f.rotation(t, "sign")
	if r.SettledAt == nil {
		t.Fatalf("not settled again: %+v", r)
	}
	due := *r.NextPhaseDue

	// Restart in the new grace: its end is kept.
	clk.Advance(time.Minute)
	restart()
	f.pass(t, due.Sub(clk.Now())-time.Second)
	if r := f.rotation(t, "sign"); r.NextPhaseDue == nil || !r.NextPhaseDue.Equal(due) {
		t.Fatalf("after a restart in the new grace: %+v, want due %v", r, due)
	}
	f.pass(t, time.Second)
	f.rotation(t, "")
}

// TestSecretRotationFallBackEdgeGone: an edge that fell back and is no
// longer live does not block the rotation, but the grace still counts anew
// for what it signed; if it comes back with the old config before the
// previous key retired, the grace counts anew again.
func TestSecretRotationFallBackEdgeGone(t *testing.T) {
	f := newEdgeFleet(t, nil, nil)
	accept, sign := f.toSettled(t, "edge-1", "edge-2")
	f.pass(t, 30*time.Minute)
	f.revert(t, "edge-2", sign, accept)
	f.tick()
	gone := f.edges["edge-2"]
	delete(f.edges, "edge-2")
	f.pass(t, f.hub.LiveWindow()+30*time.Second) // no longer live
	since := f.clk.Now()
	f.pass(t, hold)
	r := f.rotation(t, "sign")
	if r.SettledAt == nil || !r.SettledAt.Equal(since) || !r.NextPhaseDue.Equal(since.Add(37*time.Minute)) {
		t.Fatalf("after the edge went away: %+v, want settled since %v", r, since)
	}
	f.pass(t, 30*time.Minute)
	f.edges["edge-2"] = gone
	f.reportAll(t)
	f.tick()
	if r := f.rotation(t, "sign"); r.SettledAt != nil {
		t.Fatalf("the edge came back with the previous key's config: %+v", r)
	}
	delete(f.edges, "edge-2")
	f.pass(t, f.hub.LiveWindow()+30*time.Second+hold+37*time.Minute)
	f.rotation(t, "")
}

// TestSecretRotationNewEdgeKeepsGrace: an edge without any config (a new
// one) signs nothing, so it does not make the grace count anew; it holds a
// retirement that is due until it runs a config, and the stall alarm covers
// that wait too, counted from the retire time.
func TestSecretRotationNewEdgeKeepsGrace(t *testing.T) {
	f := newEdgeFleet(t, nil, nil, func(o *Options) { o.SecretRotationStallAfter = 10 * time.Minute })
	_, sign := f.toSettled(t, "edge-1")
	due := *f.rotation(t, "sign").NextPhaseDue
	f.pass(t, 5*time.Minute)
	f.edges["edge-2"] = configsync.Status{EdgeID: "edge-2"}
	f.pass(t, due.Sub(f.clk.Now())+10*time.Minute)
	r := f.rotation(t, "sign")
	if r.NextPhaseDue == nil || !r.NextPhaseDue.Equal(due) || !strings.Contains(r.WaitingFor, "edge-2 (runs no config)") || r.Stalled {
		t.Fatalf("with a new edge: %+v, want due %v", r, due)
	}
	f.pass(t, 30*time.Second)
	if r := f.rotation(t, "sign"); !r.Stalled || !r.StalledSince.Equal(due.Add(10*time.Minute)) {
		t.Fatalf("10 minutes past the retire time: %+v", r)
	}
	f.set(t, sign, "edge-2")
	f.tick()
	f.rotation(t, "")
}

// TestSecretRotationAcceptHold: phase accept advances only once its
// revision stayed in place on every live edge for the settle hold: an edge
// that reverts it within its watchdog window would refuse the clearances
// that others sign with the new key. The hold starts over with the edge's
// fall back, not with a new edge that has no config yet.
func TestSecretRotationAcceptHold(t *testing.T) {
	f := newEdgeFleet(t, nil, nil)
	f.botZone(t, "example.com")
	first := f.start(t).Rev
	if _, _, err := f.svc.RotatePlatformSecret(context.Background()); err != nil {
		t.Fatal(err)
	}
	accept := f.publish(t).Rev
	f.set(t, accept, "edge-1", "edge-2")
	f.pass(t, f.hub.LiveWindow()+hold-time.Second)
	if r := f.rotation(t, "accept"); !strings.Contains(r.WaitingFor, "revision "+itoa(accept)+", which every live edge runs, to stay in place until") {
		t.Fatalf("within the hold: waiting for %q", r.WaitingFor)
	}
	f.revert(t, "edge-2", accept, first)
	f.pass(t, 10*time.Minute)
	if r := f.rotation(t, "accept"); !strings.Contains(r.WaitingFor, "edge-2 (runs "+itoa(first)+", reverted "+itoa(accept)+")") {
		t.Fatalf("after the revert: waiting for %q", r.WaitingFor)
	}
	_, _, _ = f.svc.CreateZone(context.Background(), "other.example", noAutoCert()) // a later revision, which the edge takes
	cur := f.publish(t).Rev
	f.set(t, cur, "edge-1", "edge-2")
	f.tick()
	f.pass(t, hold-30*time.Second)
	f.edges["edge-3"] = configsync.Status{EdgeID: "edge-3"}
	f.pass(t, 30*time.Second-time.Second)
	f.rotation(t, "accept")
	f.set(t, cur, "edge-3")
	f.pass(t, time.Second)
	f.rotation(t, "sign")
}

// TestSecretRotationRetireWaitsForStable: with rollout targets, a
// retirement that is due waits until the rollout's stable revision is known
// again after a restart, even with every edge at phase sign or later.
func TestSecretRotationRetireWaitsForStable(t *testing.T) {
	ctx := context.Background()
	mod := func(o *Options) { o.SecretRotationSettleHold = -1 }
	live := func(ho *configsync.HubOptions) { ho.LiveWindow = 10 * time.Minute }
	e := newRolloutEnvHub(t, nil, live, withBudgetPlans, mod)
	if _, _, err := e.svc.CreateZone(ctx, "example.com", botSettings()); err != nil {
		t.Fatal(err)
	}
	e.svc.markSecretsStarted()
	first := e.publish(t)
	e.reportAll(t, first.Rev)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	step := func() *SecretRotationStatus {
		t.Helper()
		e.publish(t)
		e.settle(t)
		e.applyTargets(t)
		e.clk.Advance(10 * time.Minute)
		e.applyTargets(t)
		e.svc.secretsTick(ctx)
		st, err := e.svc.PlatformSecretStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.Rotation
	}
	if r := step(); r == nil || r.Phase != "sign" {
		t.Fatalf("rotation %+v, want phase sign", r)
	}
	r := step()
	if r == nil || r.SettledAt == nil {
		t.Fatalf("rotation %+v, want settled", r)
	}
	latest := e.publish(t).Rev // no newer revision than the one that settled the phase
	e.settle(t)
	e.applyTargets(t)

	clk := e.clk
	e = newRolloutEnvHub(t, e.store, live, withBudgetPlans, mod, func(o *Options) { o.Now = clk.Now })
	e.svc.markSecretsStarted()
	e.start(t)
	clk.Advance(time.Hour)
	e.reportAll(t, latest)
	e.svc.secretsTick(ctx)
	st, _ := e.svc.PlatformSecretStatus(ctx)
	if st.Rotation == nil || st.Rotation.SettledAt == nil || !strings.Contains(st.Rotation.WaitingFor, "stable revision is not known yet") {
		t.Fatalf("due with the stable revision unknown: %+v", st.Rotation)
	}
	e.endRound()
	e.svc.secretsTick(ctx)
	if st, _ = e.svc.PlatformSecretStatus(ctx); st.Rotation != nil {
		t.Fatalf("not retired with every edge past phase sign: %+v (%+v)", st.Rotation, e.state())
	}
}

// TestSecretRotationLoopWatchesEdges: while the previous key waits to
// retire, an edge's report wakes the rotation loop, so that a fall back is
// noticed without waiting for the tick.
func TestSecretRotationLoopWatchesEdges(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	svc, err := New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), SecretRotationTick: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	sec, err := svc.platformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rev := uint64(st.Rev()) + 1
	putSecretDoc(t, st, map[string]any{
		"secret": base64.StdEncoding.EncodeToString(sec), "previous_secret": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)),
		"rotation": map[string]any{"format": 1, "id": "psr_x", "phase": "sign", "started_at": now, "phase_since": now, "phase_rev": rev,
			"settled_at": now, "retire_at": now.Add(time.Hour)},
	})
	e := &testEnv{svc: svc, store: st, hub: hub}
	report := func(rev uint64) {
		t.Helper()
		if err := hub.Report(ctx, configsync.Status{EdgeID: "edge-1", Applied: configsync.Version{Epoch: st.Epoch(), Rev: rev}}); err != nil {
			t.Fatal(err)
		}
	}
	report(rev)
	e.run(t)
	settled := func() bool {
		s, err := svc.PlatformSecretStatus(ctx)
		if err != nil || s.Rotation == nil {
			t.Fatalf("status %+v, %v", s, err)
		}
		return s.Rotation.SettledAt != nil
	}
	waitFor(t, 5*time.Second, "a publish", func() bool { c := hub.Current(); return c != nil && c.Rev >= rev })
	time.Sleep(50 * time.Millisecond) // the loop's first check
	if !settled() {
		t.Fatal("the loop unsettled a phase every edge runs")
	}
	report(rev - 1)
	waitFor(t, 5*time.Second, "the fall back to be noticed", func() bool { return !settled() })
}

// TestSecretRotationPreviousKeyStillAccepted: completed_at is when the
// control plane retired the previous key; an edge refuses it once it runs
// that revision. Until then the status names the edges that still accept
// it, and one that never takes the revision raises an alarm.
func TestSecretRotationPreviousKeyStillAccepted(t *testing.T) {
	f := newEdgeFleet(t, nil, nil)
	_, sign := f.toSettled(t, "edge-1", "edge-2")
	f.pass(t, 37*time.Minute)
	f.rotation(t, "")
	done := f.status(t).LastRotation.CompletedAt
	retired := f.publish(t).Rev
	st := f.status(t)
	if st.LastRotation == nil || st.LastRotation.Rev != retired || !strings.Contains(st.PreviousKeyAcceptedBy, "edge-1") || !strings.Contains(st.PreviousKeyAcceptedBy, "edge-2") {
		t.Fatalf("right after the retirement: %+v, last %+v, want revision %d", st, st.LastRotation, retired)
	}
	f.set(t, retired, "edge-1")
	f.revert(t, "edge-2", retired, sign)
	f.edges["edge-3"] = configsync.Status{EdgeID: "edge-3"} // accepts nothing
	want := "edge-2 (runs " + itoa(sign) + ", reverted " + itoa(retired) + ")"
	alarm := func() bool {
		cs, _ := f.svc.ConfigStatus(context.Background())
		return hasWarning(cs.Warnings, "(platform_secret_previous_key_accepted)")
	}
	f.pass(t, done.Add(time.Hour).Sub(f.clk.Now()))
	if st := f.status(t); st.PreviousKeyAcceptedBy != want || alarm() {
		t.Fatalf("an hour after %v: accepted by %q, want %q; alarm %v", done, st.PreviousKeyAcceptedBy, want, alarm())
	}
	f.pass(t, time.Minute)
	if !alarm() {
		t.Fatal("no alarm for an edge that still accepts the retired key")
	}
	f.set(t, retired+1, "edge-2")
	if st := f.status(t); st.PreviousKeyAcceptedBy != "" || alarm() {
		t.Fatalf("after the edge took a later revision: %q, alarm %v", st.PreviousKeyAcceptedBy, alarm())
	}
}

// TestSecretRotationAbortWithEdgeBehind: an abort needs no edge to be
// anywhere: in phase accept no edge ever signed with the next key, on
// whatever revision it is, so what every edge signs stays valid. The next
// rotation then waits for that edge as usual.
func TestSecretRotationAbortWithEdgeBehind(t *testing.T) {
	ctx := context.Background()
	f := newEdgeFleet(t, nil, nil)
	f.botZone(t, "example.com")
	first := f.start(t)
	old := bytes.Clone(f.doc(t).secret)
	if _, _, err := f.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	ra := f.publish(t)
	f.set(t, ra.Rev, "edge-1")
	f.revert(t, "edge-2", ra.Rev, first.Rev)
	f.pass(t, 10*time.Minute)
	st, rev, err := f.svc.AbortPlatformSecretRotation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.LastRotation == nil || st.LastRotation.Rev != uint64(rev) || st.PreviousKeyAcceptedBy != "" {
		t.Fatalf("after abort: %+v %+v", st, st.LastRotation)
	}
	after := f.publish(t)
	for _, cfg := range []*edgeconfig.Config{first, ra, after} {
		if sign, _ := zoneKeys(t, cfg, f.zone.ID); sign != mustZoneKey(t, after, f.zone.ID) {
			t.Fatalf("revision %d signs with another key than the one after the abort", cfg.Rev)
		}
	}
	f.wantKeys(t, after, old)

	if _, _, err := f.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	f.set(t, f.publish(t).Rev, "edge-1")
	f.pass(t, 10*time.Minute)
	if r := f.rotation(t, "accept"); !strings.Contains(r.WaitingFor, "edge-2 (runs "+itoa(first.Rev)) {
		t.Fatalf("the next rotation: waiting for %q", r.WaitingFor)
	}
}

// TestSecretRotationAbortKeepsAlarm: an aborted rotation retired no key, so
// an edge that still accepts the one the rotation before it retired stays
// named, with its alarm, until it takes a later revision. The next completed
// rotation takes the record's place.
func TestSecretRotationAbortKeepsAlarm(t *testing.T) {
	ctx := context.Background()
	f := newEdgeFleet(t, nil, nil)
	_, sign := f.toSettled(t, "edge-1", "edge-2")
	f.pass(t, 37*time.Minute)
	f.rotation(t, "")
	first := *f.status(t).LastRotation
	retired := f.publish(t).Rev
	f.set(t, retired, "edge-1")
	f.revert(t, "edge-2", retired, sign)
	f.pass(t, 2*time.Hour)
	want := func(when string, accepted bool) PlatformSecretStatus {
		t.Helper()
		st := f.status(t)
		cs, _ := f.svc.ConfigStatus(ctx)
		alarm := hasWarning(cs.Warnings, "the key platform secret rotation "+first.ID+" retired at") && hasWarning(cs.Warnings, "(platform_secret_previous_key_accepted)")
		if strings.HasPrefix(st.PreviousKeyAcceptedBy, "edge-2 (runs "+itoa(sign)) != accepted || alarm != accepted {
			t.Fatalf("%s: accepted by %q, alarm %v (%q), want %v", when, st.PreviousKeyAcceptedBy, alarm, cs.Warnings, accepted)
		}
		return st
	}
	if st := want("after the first rotation", true); st.LastCompletedRotation != nil {
		t.Fatalf("last completed %+v next to a completed last rotation", st.LastCompletedRotation)
	}

	// Two rotations that wait for the same edge are aborted.
	for range 2 {
		if _, _, err := f.svc.RotatePlatformSecret(ctx); err != nil {
			t.Fatal(err)
		}
		f.set(t, f.publish(t).Rev, "edge-1")
		f.pass(t, 10*time.Minute)
		want("while a rotation waits for the edge", true)
		st, _, err := f.svc.AbortPlatformSecretRotation(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if l := st.LastCompletedRotation; st.LastRotation.AbortedAt.IsZero() || l == nil || l.ID != first.ID || l.Rev != first.Rev || !l.CompletedAt.Equal(first.CompletedAt) {
			t.Fatalf("after the abort: last %+v, last completed %+v, want %+v", st.LastRotation, l, first)
		}
		f.set(t, f.publish(t).Rev, "edge-1")
		f.pass(t, 2*time.Hour)
		want("after the abort", true)
	}

	// The edge takes a later revision; the next rotation completes.
	f.set(t, f.hub.Current().Rev, "edge-2")
	want("after the edge caught up", false)
	if _, _, err := f.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	f.set(t, f.publish(t).Rev, "edge-1", "edge-2")
	f.pass(t, hold+30*time.Second)
	f.rotation(t, "sign")
	f.set(t, f.publish(t).Rev, "edge-1", "edge-2")
	f.pass(t, hold+30*time.Second+37*time.Minute)
	f.rotation(t, "")
	if st := f.status(t); st.LastRotation.CompletedAt.IsZero() || st.LastRotation.ID == first.ID || st.LastCompletedRotation != nil {
		t.Fatalf("after a completed rotation: last %+v, last completed %+v", st.LastRotation, st.LastCompletedRotation)
	}
}

// TestSecretRotationBriefReturn: an edge cut off in phase accept signs with
// the previous key all the while. The phase settles without it, and when it
// comes back it may run the new config before the loop looks again: it
// still counts as a fall back, whether it reports its old config once more
// or only the new one, so the whole grace counts from its return. The same
// within the settle hold: the hold starts over.
func TestSecretRotationBriefReturn(t *testing.T) {
	for _, silent := range []bool{false, true} {
		t.Run("silent="+strconv.FormatBool(silent), func(t *testing.T) {
			var logs syncBuffer
			f := newEdgeFleet(t, nil, nil, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
			accept, sign := f.toSign(t, "edge-1", "edge-2")
			back := func() {
				t.Helper()
				if !silent {
					f.set(t, accept, "edge-2")
				}
				f.set(t, sign, "edge-2")
			}
			delete(f.edges, "edge-2") // cut off; the hub knows it ran accept
			f.set(t, sign, "edge-1")
			f.pass(t, f.hub.LiveWindow()+30*time.Second+hold+35*time.Minute)
			r := f.rotation(t, "sign")
			if r.SettledAt == nil {
				t.Fatalf("not settled without the edge: %+v", r)
			}
			due := *r.NextPhaseDue

			back()
			returned := f.clk.Now()
			f.tick()
			if r = f.rotation(t, "sign"); r.SettledAt != nil || r.FellBackAt == nil {
				t.Fatalf("after the edge came back: %+v", r)
			}
			if want := "edges=\"edge-2 (ran an older config until " + returned.UTC().Format(time.RFC3339) + ")\""; !strings.Contains(logs.String(), want) {
				t.Fatalf("the log lacks %s:\n%s", want, logs.String())
			}
			f.tick()
			f.pass(t, hold)
			r = f.rotation(t, "sign")
			if r.SettledAt == nil || r.SettledAt.Before(returned) || !r.NextPhaseDue.Equal(r.SettledAt.Add(37*time.Minute)) || !r.NextPhaseDue.After(due) {
				t.Fatalf("settled again: %+v, want the grace from %v on", r, returned)
			}
			// One return is one fall back.
			f.pass(t, r.NextPhaseDue.Sub(f.clk.Now())-time.Second)
			f.rotation(t, "sign")
			f.pass(t, time.Second)
			f.rotation(t, "")
		})
	}
	t.Run("settle hold", func(t *testing.T) {
		f := newEdgeFleet(t, nil, nil)
		accept, sign := f.toSign(t, "edge-1", "edge-2")
		f.set(t, sign, "edge-1", "edge-2")
		f.tick()
		f.pass(t, hold-30*time.Second)
		f.set(t, accept, "edge-2")
		f.set(t, sign, "edge-2")
		f.tick()
		since := f.clk.Now()
		f.pass(t, 30*time.Second)
		if r := f.rotation(t, "sign"); r.SettledAt != nil {
			t.Fatalf("the hold did not start over: %+v", r)
		}
		f.pass(t, hold)
		if r := f.rotation(t, "sign"); r.SettledAt == nil || !r.SettledAt.Equal(since) {
			t.Fatalf("%+v, want settled since %v", r, since)
		}
	})
}

func mustZoneKey(t *testing.T, cfg *edgeconfig.Config, id string) string {
	t.Helper()
	k, _ := zoneKeys(t, cfg, id)
	return k
}
