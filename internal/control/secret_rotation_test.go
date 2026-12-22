package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// secretEnv is a control plane without rollout targets on a fake clock
// (the Hub's production live window) and without the settle hold; tests
// drive the publisher, the edges' reports and the rotation loop by hand.
type secretEnv struct {
	*testEnv
	clk  *fakeClock
	zone *model.Zone
}

func newSecretEnv(t *testing.T, st *store.Memory, clk *fakeClock, mod ...func(*Options)) *secretEnv {
	t.Helper()
	if st == nil {
		st = store.NewMemory()
		t.Cleanup(func() { st.Close() })
	}
	if clk == nil {
		clk = newFakeClock()
	}
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	o := Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now, SecretRotationSettleHold: -1}
	for _, m := range mod {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return &secretEnv{testEnv: &testEnv{svc: svc, store: st, hub: hub}, clk: clk}
}

// botSettings are zone settings with the bot challenge on, so that the
// zone's config has a Policy with a challenge key.
func botSettings() *model.ZoneSettings {
	s := noAutoCert()
	s.Security.Bot = model.BotSettings{Mode: model.BotChallenge, Threshold: 20}
	return s
}

// botZone creates a zone with the bot challenge on.
func (e *secretEnv) botZone(t *testing.T, name string) *model.Zone {
	t.Helper()
	z, _, err := e.svc.CreateZone(context.Background(), name, botSettings())
	if err != nil {
		t.Fatal(err)
	}
	e.zone = z
	return z
}

// start does by hand what Run does for the rotation: it records the start
// and publishes.
func (e *secretEnv) start(t *testing.T) *edgeconfig.Config {
	t.Helper()
	e.svc.markSecretsStarted()
	return e.publish(t)
}

func (e *secretEnv) publish(t *testing.T) *edgeconfig.Config {
	t.Helper()
	e.svc.publish(context.Background())
	st, err := e.svc.ConfigStatus(context.Background())
	if err != nil || st.LastError != "" {
		t.Fatalf("publish: %v %s", err, st.LastError)
	}
	return e.hub.Current()
}

// report records that edgeID applied rev of the store's epoch.
func (e *secretEnv) report(t *testing.T, edgeID string, rev uint64) {
	t.Helper()
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: edgeID,
		Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: rev}}); err != nil {
		t.Fatal(err)
	}
}

func (e *secretEnv) tick() { e.svc.secretsTick(context.Background()) }

// doc reads the stored platform secret document.
func (e *secretEnv) doc(t *testing.T) *secretDoc {
	t.Helper()
	d, err := e.svc.readSecretDocView(context.Background())
	if err != nil || d == nil {
		t.Fatalf("secret document: %v", err)
	}
	return d
}

func (e *secretEnv) status(t *testing.T) PlatformSecretStatus {
	t.Helper()
	st, err := e.svc.PlatformSecretStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// wantPhase fails unless the rotation is in phase ("" for none).
func (e *secretEnv) wantPhase(t *testing.T, phase string) *SecretRotationStatus {
	t.Helper()
	st := e.status(t)
	switch {
	case phase == "" && st.Rotation != nil:
		t.Fatalf("rotation %+v, want none", st.Rotation)
	case phase != "" && st.Rotation == nil:
		t.Fatalf("no rotation, want phase %s", phase)
	case phase != "" && st.Rotation.Phase != phase:
		t.Fatalf("rotation in phase %s (waiting for %q), want %s", st.Rotation.Phase, st.Rotation.WaitingFor, phase)
	}
	return st.Rotation
}

// zoneKeys returns the challenge key and accept-only keys cfg carries for
// zone id.
func zoneKeys(t *testing.T, cfg *edgeconfig.Config, id string) (sign string, accept []string) {
	t.Helper()
	for _, z := range cfg.Zones {
		if z.ID != id {
			continue
		}
		if z.Policy == nil || z.Policy.Bot == nil {
			t.Fatalf("zone %s has no policy with a bot config", id)
		}
		acc, err := z.Policy.Bot.ChallengeAccept()
		if err != nil {
			t.Fatalf("zone %s: %v", id, err)
		}
		return z.Policy.ChallengeKey, acc
	}
	t.Fatalf("zone %s not in config %d", id, cfg.Rev)
	return "", nil
}

// wantKeys fails unless cfg carries the keys of secret sign and of the
// accept secrets for the env's zone.
func (e *secretEnv) wantKeys(t *testing.T, cfg *edgeconfig.Config, sign []byte, accept ...[]byte) {
	t.Helper()
	gotSign, gotAccept := zoneKeys(t, cfg, e.zone.ID)
	if gotSign != compile.ChallengeKey(sign, e.zone.ID) {
		t.Errorf("revision %d: challenge key is not the expected signing key", cfg.Rev)
	}
	var want []string
	for _, a := range accept {
		want = append(want, compile.ChallengeKey(a, e.zone.ID))
	}
	if strings.Join(gotAccept, ",") != strings.Join(want, ",") {
		t.Errorf("revision %d: %d accept-only keys, want %d (or other keys)", cfg.Rev, len(gotAccept), len(want))
	}
	if len(accept) == 0 {
		for _, z := range cfg.Zones {
			if z.Policy != nil && z.Policy.Bot != nil && z.Policy.Bot.Version != compile.BotConfigVersion {
				t.Errorf("revision %d: zone %s bot version %q, want the bare %q", cfg.Rev, z.Name, z.Policy.Bot.Version, compile.BotConfigVersion)
			}
		}
	}
}

// pastWarmUp advances the clock by the Hub's live window (edges have had
// it to report since the start); edges then report again.
func (e *secretEnv) pastWarmUp(t *testing.T, reports map[string]uint64) {
	t.Helper()
	e.clk.Advance(e.hub.LiveWindow())
	for id, rev := range reports {
		e.report(t, id, rev)
	}
}

// TestSecretRotationPhases walks a rotation through its phases: each
// published revision carries the keys of its phase, each phase waits for
// its revision to reach the live edge, and the previous key retires the
// retire grace after phase sign settled.
func TestSecretRotationPhases(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	first := e.start(t)
	e.report(t, "edge-1", first.Rev)
	old := bytes.Clone(e.doc(t).secret)
	since0 := e.status(t).SecretSince
	e.wantKeys(t, first, old)

	st, rev, err := e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Rotation == nil || st.Rotation.Phase != "accept" || st.Rotation.PhaseRev != uint64(rev) || st.Rotation.NextPhase != "sign" ||
		!strings.HasPrefix(st.Rotation.ID, "psr_") {
		t.Fatalf("rotation %+v at %d", st.Rotation, rev)
	}
	next := bytes.Clone(e.doc(t).next)
	if len(next) != platformSecretLen || bytes.Equal(next, old) {
		t.Fatal("no fresh next secret")
	}
	ra := e.publish(t)
	if ra.Rev != uint64(rev) {
		t.Fatalf("published %d, want %d", ra.Rev, rev)
	}
	e.wantKeys(t, ra, old, next)

	// Warm-up: edges have not had a live window since the start.
	e.tick()
	if r := e.wantPhase(t, "accept"); !strings.Contains(r.WaitingFor, "waiting until") {
		t.Fatalf("waiting for %q", r.WaitingFor)
	}
	e.pastWarmUp(t, map[string]uint64{"edge-1": first.Rev})
	e.tick()
	if r := e.wantPhase(t, "accept"); !strings.Contains(r.WaitingFor, "edge-1 (runs ") {
		t.Fatalf("waiting for %q", r.WaitingFor)
	}
	e.report(t, "edge-1", ra.Rev)
	e.tick()
	r := e.wantPhase(t, "sign")
	if r.PhaseRev <= ra.Rev || r.NextPhase != "retire" || r.SettledAt != nil {
		t.Fatalf("phase sign %+v", r)
	}
	d := e.doc(t)
	if !bytes.Equal(d.secret, next) || !bytes.Equal(d.prev, old) || d.next != nil {
		t.Fatal("phase sign does not sign with the next secret and keep the previous one")
	}
	if s := e.status(t).SecretSince; s == nil || !s.Equal(e.clk.Now()) || s.Equal(*since0) {
		t.Fatalf("secret_since %v after phase sign, want %v", s, e.clk.Now())
	}
	rb := e.publish(t)
	if rb.Rev != r.PhaseRev {
		t.Fatalf("published %d, want phase sign's %d", rb.Rev, r.PhaseRev)
	}
	e.wantKeys(t, rb, next, old)

	e.tick()
	e.wantPhase(t, "sign")
	if r := e.wantPhase(t, "sign"); r.SettledAt != nil {
		t.Fatal("settled before the edge runs phase sign")
	}
	e.report(t, "edge-1", rb.Rev)
	e.tick()
	r = e.wantPhase(t, "sign")
	if r.SettledAt == nil || !r.SettledAt.Equal(e.clk.Now()) || r.NextPhaseDue == nil ||
		!r.NextPhaseDue.Equal(e.clk.Now().Add(37*time.Minute)) {
		t.Fatalf("settled phase sign %+v", r)
	}
	if got := e.status(t); got.RetireGrace != 37*time.Minute || got.StallAfter != time.Hour {
		t.Fatalf("grace %v, stall after %v", got.RetireGrace, got.StallAfter)
	}
	rs := e.publish(t) // nothing changed in the configs
	e.wantKeys(t, rs, next, old)

	e.clk.Advance(37*time.Minute - time.Second)
	e.tick()
	e.wantPhase(t, "sign")
	e.clk.Advance(time.Second)
	e.tick()
	e.wantPhase(t, "")
	got := e.status(t)
	if got.LastRotation == nil || got.LastRotation.ID != st.Rotation.ID || !got.LastRotation.CompletedAt.Equal(e.clk.Now()) {
		t.Fatalf("last rotation %+v", got.LastRotation)
	}
	d = e.doc(t)
	if !bytes.Equal(d.secret, next) || d.prev != nil || d.next != nil || d.data.PreviousSecret != "" {
		t.Fatal("the previous secret was not retired")
	}
	e.wantKeys(t, e.publish(t), next)
}

// TestSecretRotationWaitsForEveryLiveEdge: a phase advances only once
// every live edge runs its revision; an edge that stopped reporting no
// longer holds it back.
func TestSecretRotationWaitsForEveryLiveEdge(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	first := e.start(t)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": ra.Rev, "edge-2": first.Rev})
	for range 3 {
		e.tick()
	}
	if r := e.wantPhase(t, "accept"); !strings.Contains(r.WaitingFor, "edge-2") || strings.Contains(r.WaitingFor, "edge-1") {
		t.Fatalf("waiting for %q", r.WaitingFor)
	}
	// edge-2 stops reporting: once it is no longer live it is not waited for.
	e.clk.Advance(e.hub.LiveWindow() + time.Second)
	e.report(t, "edge-1", ra.Rev)
	e.tick()
	e.wantPhase(t, "sign")
}

// TestSecretRotationWaitsForStable: with rollout targets, a phase waits
// for the rollout's stable revision to reach its revision even when the
// edges report it; a held rollout stalls the phase, which raises the
// alarm once (one WARN line, a ConfigStatus warning, stalled in the
// status) and clears when the rollout completes.
func TestSecretRotationWaitsForStable(t *testing.T) {
	ctx := context.Background()
	var logs syncBuffer
	e := newRolloutEnvHub(t, nil, func(ho *configsync.HubOptions) { ho.LiveWindow = 10 * time.Minute }, withBudgetPlans, func(o *Options) {
		// Any growth is held for approval.
		o.RolloutLimits = rollout.Limits{MaxGrowFactor: 1, MinGrowBytes: -1, MinArtifactBytes: -1}
		o.SecretRotationStallAfter = 30 * time.Minute
		o.SecretRotationSettleHold = -1
		o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	})
	z, _, err := e.svc.CreateZone(ctx, "example.com", botSettings())
	if err != nil {
		t.Fatal(err)
	}
	e.svc.markSecretsStarted()
	first := e.publish(t)
	e.reportAll(t, first.Rev)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)
	e.tick()
	if st := e.state(); st.Candidate != ra.Rev || st.Stable >= ra.Rev {
		t.Fatalf("rollout %+v, want candidate %d held", st, ra.Rev)
	}
	// Every edge even reports the revision: the stable one decides.
	e.clk.Advance(10 * time.Minute)
	e.reportAll(t, ra.Rev)
	e.svc.secretsTick(ctx)
	st, _ := e.svc.PlatformSecretStatus(ctx)
	if st.Rotation == nil || st.Rotation.Phase != "accept" || !strings.Contains(st.Rotation.WaitingFor, "the rollout of revision") || st.Rotation.Stalled {
		t.Fatalf("rotation %+v", st.Rotation)
	}
	e.clk.Advance(21 * time.Minute) // past the stall bound
	e.reportAll(t, ra.Rev)
	for range 3 {
		e.svc.secretsTick(ctx)
	}
	st, _ = e.svc.PlatformSecretStatus(ctx)
	if st.Rotation == nil || !st.Rotation.Stalled || st.Rotation.StalledSince == nil ||
		!st.Rotation.StalledSince.Equal(st.Rotation.PhaseSince.Add(30*time.Minute)) {
		t.Fatalf("rotation %+v, want stalled", st.Rotation)
	}
	if n := strings.Count(logs.String(), "platform secret rotation stalled"); n != 1 {
		t.Fatalf("%d stall WARN lines, want 1:\n%s", n, logs.String())
	}
	cs, _ := e.svc.ConfigStatus(ctx)
	if !hasWarning(cs.Warnings, "(platform_secret_rotation_stalled)") || !hasWarning(cs.Warnings, "phase accept") {
		t.Fatalf("warnings %q", cs.Warnings)
	}
	// The operator approves the rollout; once stable, the phase advances.
	if _, err := e.svc.ApproveRollout(ctx, ra.Rev); err != nil {
		t.Fatal(err)
	}
	e.settle(t)
	if st := e.state(); st.Stable != ra.Rev {
		t.Fatalf("rollout %+v", st)
	}
	e.applyTargets(t)
	e.svc.secretsTick(ctx)
	st, _ = e.svc.PlatformSecretStatus(ctx)
	if st.Rotation == nil || st.Rotation.Phase != "sign" || st.Rotation.Stalled {
		t.Fatalf("rotation %+v, want phase sign", st.Rotation)
	}
	if !strings.Contains(logs.String(), "no longer stalled") {
		t.Fatal("the end of the stall was not logged")
	}
	cs, _ = e.svc.ConfigStatus(ctx)
	if hasWarning(cs.Warnings, "platform_secret_rotation_stalled") {
		t.Fatalf("stall alarm stays: %q", cs.Warnings)
	}
	_ = z
}

func hasWarning(ws []string, sub string) bool {
	for _, w := range ws {
		if strings.Contains(w, sub) {
			return true
		}
	}
	return false
}

// TestSecretRotationSecondRequestRefused: a rotation in progress refuses
// another in every phase; abort works in phase accept only and leaves the
// configs as before the rotation.
func TestSecretRotationSecondRequestRefused(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	first := e.start(t)
	old := bytes.Clone(e.doc(t).secret)
	if _, _, err := e.svc.AbortPlatformSecretRotation(ctx); !errors.Is(err, ErrNoRotation) {
		t.Fatalf("abort without a rotation: %v", err)
	}
	st, _, err := e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.RotatePlatformSecret(ctx); !errors.Is(err, ErrRotationInProgress) || !strings.Contains(err.Error(), st.Rotation.ID) {
		t.Fatalf("second rotation: %v", err)
	}
	e.publish(t)
	// Abort in phase accept: the next revision is as before the rotation.
	ab, rev, err := e.svc.AbortPlatformSecretRotation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ab.Rotation != nil || ab.LastRotation == nil || ab.LastRotation.ID != st.Rotation.ID || ab.LastRotation.AbortedAt.IsZero() ||
		!ab.LastRotation.CompletedAt.IsZero() {
		t.Fatalf("after abort: %+v %+v", ab.Rotation, ab.LastRotation)
	}
	after := e.publish(t)
	if after.Rev != uint64(rev) {
		t.Fatalf("published %d, want %d", after.Rev, rev)
	}
	e.wantKeys(t, after, old)
	if a, b := zonePolicyJSON(t, first, e.zone.ID), zonePolicyJSON(t, after, e.zone.ID); a != b {
		t.Fatal("the policy after abort differs from the one before the rotation")
	}
	// A new rotation starts, reaches phase sign and cannot be aborted.
	st, _, err = e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": ra.Rev})
	e.tick()
	e.wantPhase(t, "sign")
	if _, _, err := e.svc.RotatePlatformSecret(ctx); !errors.Is(err, ErrRotationInProgress) {
		t.Fatalf("rotation in phase sign: %v", err)
	}
	if _, _, err := e.svc.AbortPlatformSecretRotation(ctx); !errors.Is(err, ErrRotationNotAbortable) {
		t.Fatalf("abort in phase sign: %v", err)
	}
}

func zonePolicyJSON(t *testing.T, cfg *edgeconfig.Config, id string) string {
	t.Helper()
	for _, z := range cfg.Zones {
		if z.ID == id {
			b, err := json.Marshal(z.Policy)
			if err != nil {
				t.Fatal(err)
			}
			return string(b)
		}
	}
	t.Fatalf("zone %s missing", id)
	return ""
}

// TestSecretRotationRotateCreatesSecret: on a store without a secret yet,
// a rotation creates it first, then starts phase accept.
func TestSecretRotationRotateCreatesSecret(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	st, _, err := e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := e.doc(t)
	if st.Rotation == nil || st.Rotation.Phase != "accept" || d.secret == nil || d.next == nil || st.SecretSince == nil {
		t.Fatalf("status %+v", st)
	}
}

// TestSecretRotationSurvivesRestart: a new control plane over the same
// store resumes the rotation in every phase. A phase begun before it
// started is begun anew at a revision it compiled, and the retire time of a
// settled phase sign is kept.
func TestSecretRotationSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newSecretEnv(t, nil, clk)
	e.botZone(t, "example.com")
	e.start(t)
	st, _, err := e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)

	restart := func() {
		z := e.zone
		e = newSecretEnv(t, e.store, clk)
		e.zone = z
		e.start(t)
	}
	// Restart in phase accept.
	restart()
	e.tick() // restamps the phase at a revision this process compiles
	r := e.wantPhase(t, "accept")
	if r.ID != st.Rotation.ID || r.PhaseRev <= ra.Rev || !r.PhaseSince.Equal(st.Rotation.PhaseSince) {
		t.Fatalf("after restart: %+v", r)
	}
	ra2 := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": ra.Rev})
	e.tick()
	e.wantPhase(t, "accept") // the edge runs the revision of before the restart
	e.report(t, "edge-1", ra2.Rev)
	e.tick()
	r = e.wantPhase(t, "sign")
	rb := e.publish(t)

	// Restart in phase sign before it settled.
	restart()
	e.tick()
	r2 := e.wantPhase(t, "sign")
	if r2.PhaseRev <= r.PhaseRev || r2.SettledAt != nil {
		t.Fatalf("after restart: %+v", r2)
	}
	rb2 := e.publish(t)
	e.wantKeys(t, rb2, e.doc(t).secret, e.doc(t).prev)
	e.pastWarmUp(t, map[string]uint64{"edge-1": rb.Rev})
	e.tick()
	if r := e.wantPhase(t, "sign"); r.SettledAt != nil {
		t.Fatal("settled on a revision compiled before the restart")
	}
	e.report(t, "edge-1", rb2.Rev)
	e.tick()
	r = e.wantPhase(t, "sign")
	if r.SettledAt == nil {
		t.Fatal("not settled")
	}
	due := *r.NextPhaseDue

	// Restart once settled: no restamp, the retire time is kept.
	clk.Advance(10 * time.Minute)
	restart()
	e.tick()
	r3 := e.wantPhase(t, "sign")
	if r3.PhaseRev != r.PhaseRev || r3.NextPhaseDue == nil || !r3.NextPhaseDue.Equal(due) {
		t.Fatalf("after restart: %+v, want retire at %v", r3, due)
	}
	clk.Advance(due.Sub(clk.Now()))
	e.tick()
	e.wantPhase(t, "")
	if ls := e.status(t).LastRotation; ls == nil || ls.ID != st.Rotation.ID {
		t.Fatalf("last rotation %+v", ls)
	}
}

// TestSecretRotationRestartWaitsForReports: right after a restart the Hub
// knows no edge; without rollout targets nothing else would hold a phase
// back. The phase waits one live window for the edges to report.
func TestSecretRotationRestartWaitsForReports(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newSecretEnv(t, nil, clk)
	e.botZone(t, "example.com")
	e.start(t)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)
	z := e.zone
	e = newSecretEnv(t, e.store, clk)
	e.zone = z
	e.start(t)
	e.tick() // restamp
	cur := e.publish(t)
	for range 3 {
		e.tick()
	}
	e.wantPhase(t, "accept")
	clk.Advance(60 * time.Second)
	e.report(t, "edge-1", ra.Rev-1)
	e.tick()
	e.wantPhase(t, "accept")
	clk.Advance(31 * time.Second)
	e.tick()
	if r := e.wantPhase(t, "accept"); !strings.Contains(r.WaitingFor, "edge-1") {
		t.Fatalf("waiting for %q", r.WaitingFor)
	}
	e.report(t, "edge-1", cur.Rev)
	e.tick()
	e.wantPhase(t, "sign")
}

// TestSecretRotationAfterDowngrade: a control plane without rotation
// support ran during phase accept and compiled later revisions without the
// accept-only keys; edges run the latest of them. After the upgrade the
// phase does not count those revisions: it waits for one this control
// plane compiled.
func TestSecretRotationAfterDowngrade(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newSecretEnv(t, nil, clk)
	e.botZone(t, "example.com")
	e.start(t)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	e.publish(t)
	// The old build's revisions: five record changes.
	for i := range 5 {
		e.record(t, e.zone.ID, "r"+string(rune('a'+i))+".example.com", model.TypeA, "192.0.2.1", false)
	}
	oldLatest := uint64(e.store.Rev())
	z := e.zone
	e = newSecretEnv(t, e.store, clk)
	e.zone = z
	e.start(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": oldLatest})
	e.tick()
	r := e.wantPhase(t, "accept")
	if r.PhaseRev <= oldLatest {
		t.Fatalf("phase revision %d, want past %d", r.PhaseRev, oldLatest)
	}
	e.tick()
	e.wantPhase(t, "accept")
	cur := e.publish(t)
	e.report(t, "edge-1", cur.Rev)
	e.tick()
	e.wantPhase(t, "sign")
}

// putSecretDoc stores raw as the platform secret item.
func putSecretDoc(t *testing.T, st store.Store, raw map[string]any) {
	t.Helper()
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Update(context.Background(), func(tx store.Tx) error {
		item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
		if err != nil {
			return err
		}
		item.Data = b
		return store.Update(tx, model.KindSystem, item)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSecretRotationUnreadable: a stored rotation this build cannot use
// (another format, an unknown phase, inconsistent members) never stops
// publishing: configs carry the signing secret's key alone, the alarm is
// raised, the rotation does not advance and no other one starts.
func TestSecretRotationUnreadable(t *testing.T) {
	ctx := context.Background()
	b64 := base64.StdEncoding.EncodeToString
	sec := bytes.Repeat([]byte{1}, 32)
	other := b64(bytes.Repeat([]byte{2}, 32))
	now := time.Now().UTC().Format(time.RFC3339)
	rot := func(phase string, format int) map[string]any {
		return map[string]any{"format": format, "id": "psr_x", "phase": phase, "started_at": now, "phase_since": now, "phase_rev": 3}
	}
	for name, doc := range map[string]map[string]any{
		"unknown phase":     {"secret": b64(sec), "next_secret": other, "rotation": rot("revoke", 1)},
		"next and previous": {"secret": b64(sec), "next_secret": other, "previous_secret": other, "rotation": rot("accept", 1)},
		"format 2":          {"secret": b64(sec), "next_secret": other, "rotation": rot("accept", 2)},
		"secret alone":      {"secret": b64(sec), "previous_secret": other},
		"not an object":     {"secret": b64(sec), "rotation": "accept"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newSecretEnv(t, nil, nil)
			e.botZone(t, "example.com")
			e.start(t)
			putSecretDoc(t, e.store, doc)
			cfg := e.publish(t)
			e.wantKeys(t, cfg, sec)
			st := e.status(t)
			if st.Unreadable == "" || st.Rotation != nil {
				t.Fatalf("status %+v", st)
			}
			cs, _ := e.svc.ConfigStatus(ctx)
			if !hasWarning(cs.Warnings, "(platform_secret_rotation_unreadable)") {
				t.Fatalf("warnings %q", cs.Warnings)
			}
			if _, _, err := e.svc.RotatePlatformSecret(ctx); !errors.Is(err, ErrRotationUnreadable) {
				t.Fatalf("rotate: %v", err)
			}
			if _, _, err := e.svc.AbortPlatformSecretRotation(ctx); !errors.Is(err, ErrRotationUnreadable) {
				t.Fatalf("abort: %v", err)
			}
			before := e.store.Rev()
			e.pastWarmUp(t, map[string]uint64{"edge-1": cfg.Rev})
			e.tick()
			if e.store.Rev() != before {
				t.Fatal("the loop changed an unreadable document")
			}
		})
	}
}

// TestSecretDocKeepsUnknownMembers: members a later build adds survive this
// build's writes.
func TestSecretDocKeepsUnknownMembers(t *testing.T) {
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	e.start(t)
	sec := base64.StdEncoding.EncodeToString(e.doc(t).secret)
	putSecretDoc(t, e.store, map[string]any{"secret": sec, "future": map[string]any{"x": 1}})
	if _, _, err := e.svc.RotatePlatformSecret(context.Background()); err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(e.doc(t).item.Data, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["future"]) != `{"x":1}` || m["rotation"] == nil {
		t.Fatalf("document %s", e.doc(t).item.Data)
	}
}

// oldReadPlatformSecret is readPlatformSecret of 80e418e (before rotation
// support), verbatim but for its name.
func oldReadPlatformSecret(tx store.Tx) ([]byte, error) {
	item, err := store.Get[*model.SystemItem](tx, model.KindSystem, platformSecretItemID)
	if err != nil {
		return nil, err
	}
	var data struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(item.Data, &data); err != nil {
		return nil, errors.New("control: decode platform secret: " + err.Error())
	}
	key, err := base64.StdEncoding.DecodeString(data.Secret)
	if err != nil || len(key) != platformSecretLen {
		return nil, errors.New("control: the stored platform secret is not 32 base64 bytes")
	}
	return key, nil
}

// TestOldControlPlaneReadsRotatingDoc: a control plane built before rotation
// support reads the document of every phase as the signing secret.
func TestOldControlPlaneReadsRotatingDoc(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	e.start(t)
	check := func(phase string) {
		t.Helper()
		var got []byte
		if err := e.store.View(ctx, func(tx store.Tx) (err error) { got, err = oldReadPlatformSecret(tx); return err }); err != nil {
			t.Fatalf("%s: %v", phase, err)
		}
		if !bytes.Equal(got, e.doc(t).secret) {
			t.Fatalf("%s: the old reader gets another secret than the signing one", phase)
		}
	}
	check("none")
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	check("accept")
	ra := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": ra.Rev})
	e.tick()
	e.wantPhase(t, "sign")
	check("sign")
}

// TestSecretSinceForCryptoReport: the secret's age is data.secret_since,
// which a completed rotation moves; the item's created_at does not move.
// Decoded with the shape the crypto report reads the item with.
func TestSecretSinceForCryptoReport(t *testing.T) {
	ctx := context.Background()
	e := newSecretEnv(t, nil, nil)
	e.botZone(t, "example.com")
	e.start(t)
	read := func() (created, since time.Time) {
		t.Helper()
		var v struct {
			CreatedAt time.Time `json:"created_at"`
			Data      struct {
				SecretSince time.Time `json:"secret_since"`
				Rotation    *struct {
					Phase     string    `json:"phase"`
					StartedAt time.Time `json:"started_at"`
					RetireAt  time.Time `json:"retire_at"`
				} `json:"rotation"`
				LastRotation *struct {
					CompletedAt time.Time `json:"completed_at"`
				} `json:"last_rotation"`
			} `json:"data"`
		}
		err := e.store.View(ctx, func(tx store.Tx) error {
			d, err := tx.Get(model.KindSystem, platformSecretItemID)
			if err != nil {
				return err
			}
			return json.Unmarshal(d.Data, &v)
		})
		if err != nil {
			t.Fatal(err)
		}
		return v.CreatedAt, v.Data.SecretSince
	}
	created, since := read()
	if since.IsZero() || created.IsZero() {
		t.Fatalf("created %v, since %v", created, since)
	}
	e.clk.Advance(time.Hour)
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	ra := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": ra.Rev})
	e.tick()
	e.wantPhase(t, "sign")
	created2, since2 := read()
	if !created2.Equal(created) || !since2.After(since) || !since2.Equal(e.clk.Now()) {
		t.Fatalf("after phase sign: created %v (was %v), since %v (was %v)", created2, created, since2, since)
	}
}

// TestSecretRotationNotLogged: over a whole rotation, with a stall and
// refused requests, neither secret nor any zone key derived from one
// reaches the logs, the status, ConfigStatus or an error.
func TestSecretRotationNotLogged(t *testing.T) {
	ctx := context.Background()
	var logs syncBuffer
	e := newSecretEnv(t, nil, nil, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		o.SecretRotationStallAfter = time.Minute
	})
	e.botZone(t, "example.com")
	first := e.start(t)
	old := bytes.Clone(e.doc(t).secret)
	var seen []string
	note := func(v any) {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, string(b))
	}
	noteErr := func(_ any, _ model.Rev, err error) {
		if err != nil {
			seen = append(seen, err.Error())
		}
	}
	_, _, err := e.svc.RotatePlatformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := bytes.Clone(e.doc(t).next)
	noteErr(e.svc.RotatePlatformSecret(ctx))
	ra := e.publish(t)
	e.pastWarmUp(t, map[string]uint64{"edge-1": first.Rev})
	e.clk.Advance(2 * time.Minute) // stalled
	e.report(t, "edge-1", first.Rev)
	e.tick()
	note(e.status(t))
	cs, _ := e.svc.ConfigStatus(ctx)
	note(cs)
	if !hasWarning(cs.Warnings, "platform_secret_rotation_stalled") {
		t.Fatalf("no stall: %q", cs.Warnings)
	}
	e.report(t, "edge-1", ra.Rev)
	e.tick()
	rb := e.publish(t)
	noteErr(e.svc.AbortPlatformSecretRotation(ctx))
	e.report(t, "edge-1", rb.Rev)
	e.tick()
	note(e.status(t))
	e.clk.Advance(37 * time.Minute)
	e.tick()
	note(e.status(t))
	cs, _ = e.svc.ConfigStatus(ctx)
	note(cs)
	e.wantPhase(t, "")
	out := logs.String() + strings.Join(seen, "\n")
	if !strings.Contains(out, "platform secret rotation complete") || !strings.Contains(out, "platform secret rotation stalled") {
		t.Fatalf("expected rotation logs, got:\n%s", out)
	}
	for _, s := range [][]byte{old, next} {
		for _, v := range []string{
			base64.StdEncoding.EncodeToString(s), base64.RawStdEncoding.EncodeToString(s),
			base64.RawURLEncoding.EncodeToString(s), hexString(s), sha256Hex(base64.StdEncoding.EncodeToString(s)),
			compile.ChallengeKey(s, e.zone.ID), strings.TrimRight(compile.ChallengeKey(s, e.zone.ID), "="),
		} {
			if strings.Contains(out, v) {
				t.Errorf("a secret or a key derived from it was logged or returned:\n%s", out)
			}
		}
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}
