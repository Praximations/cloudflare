package control

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

const unsignedText = "edgeconfig: no signature from a trusted key (ed25519)"

// refuse reports that edgeID runs revision runs and refused revision rev.
func (e *rolloutEnv) refuse(t *testing.T, edgeID string, runs, rev uint64, why string) {
	t.Helper()
	v := func(rev uint64) configsync.Version { return configsync.Version{Epoch: e.store.Epoch(), Rev: rev} }
	refused := v(rev)
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: edgeID, Cohort: cohortOf(edgeID), MaxSchema: edgeconfig.SchemaVersion,
		Applied: v(runs), Rejected: &refused, Error: why}); err != nil {
		t.Fatal(err)
	}
}

// Somebody answers an edge once in place of the control plane, and claims the
// number of the next revision, which the edge reports as refused. That does
// not halt the rollout of the real one. What the edge says about that one does.
func TestEarlyRefusalDoesNotHalt(t *testing.T) {
	for _, lane := range []rollout.Lane{rollout.LaneNormal, rollout.LaneImmediate} {
		for name, tt := range map[string]struct {
			then func(t *testing.T, e *rolloutEnv, stable, rev uint64) // the canary, once it is offered rev
			halt string                                                // "": the canary's stage passes
		}{
			"takes it": {then: func(t *testing.T, e *rolloutEnv, _, rev uint64) {
				e.report(t, "edge-canary", rollout.CohortCanary, rev)
			}},
			"refuses it": {halt: "rejected by edge-canary: cert parse error", then: func(t *testing.T, e *rolloutEnv, stable, rev uint64) {
				e.refuse(t, "edge-canary", stable, rev, "cert parse error")
			}},
			"takes it, and still says so": {then: func(t *testing.T, e *rolloutEnv, _, rev uint64) { // an edge of an earlier build
				e.refuse(t, "edge-canary", rev, rev, unsignedText)
			}},
			"refuses it for the same reason": {halt: "apply timeout edge-canary", then: func(t *testing.T, e *rolloutEnv, stable, rev uint64) {
				e.refuse(t, "edge-canary", stable, rev, unsignedText)
				e.tick()
				e.wantPhase(t, rollout.PhaseRolling, rev)
				e.clk.Advance(time.Hour + time.Second)
				e.refuse(t, "edge-canary", stable, rev, unsignedText)
			}},
		} {
			t.Run(string(lane)+"/"+name, func(t *testing.T) {
				e := newRolloutEnv(t, nil, func(o *Options) { o.RolloutLane = lane })
				e.zone(t, "example.com")
				first := e.publish(t).Rev
				e.report(t, "edge-canary", rollout.CohortCanary, first)
				e.tick()
				// The first such claim costs a number, as the store may have been
				// restored from a backup; the same edge's next one does not.
				e.refuse(t, "edge-canary", first, first+1, unsignedText)
				e.tick()
				stable := e.publish(t).Rev
				e.report(t, "edge-canary", rollout.CohortCanary, stable)
				e.tick()
				e.clk.Advance(time.Hour)
				e.tick()
				e.wantPhase(t, rollout.PhaseComplete, stable)

				e.refuse(t, "edge-canary", stable, stable+1, unsignedText)
				e.tick()
				e.zone(t, "next.example")
				rev := e.publish(t).Rev
				if rev != stable+1 {
					t.Fatalf("published %d, want the number that was claimed, %d", rev, stable+1)
				}
				e.tick()
				e.wantPhase(t, rollout.PhaseRolling, rev)
				tt.then(t, e, stable, rev)
				e.tick()
				if tt.halt != "" {
					if s := e.wantPhase(t, rollout.PhaseHalted, rev); !strings.HasPrefix(s.Halt, tt.halt) {
						t.Fatalf("halted: %q, want %q", s.Halt, tt.halt)
					}
					return
				}
				e.clk.Advance(time.Hour)
				for range 4 {
					e.tick()
					e.clk.Advance(time.Hour)
				}
				e.wantPhase(t, rollout.PhaseComplete, rev)
			})
		}
	}
}

// An edge that refused the rolling revision says so to the next process of the
// control plane too, maybe before that one published it: the rollout halts,
// also if somebody aborted it before the restart and approves it now.
func TestRefusalBeforeARestartHalts(t *testing.T) {
	for _, aborted := range []bool{false, true} {
		for _, reported := range []string{"before the start", "once the saved stable revision is published", "once the rolling one is published"} {
			m := newMidRollout(t, nil, []string{"edge-canary", "edge-1", "edge-2"})
			if aborted {
				a := m.restart(t)
				a.wantPhase(t, rollout.PhaseRolling, m.rev)
				if _, err := a.svc.AbortRollout(context.Background(), m.rev); err != nil {
					t.Fatal(err)
				}
				m.file = "" // nothing tells of it any more
			}
			b := m.newProcess(t)
			reports := func(now string) {
				if now == reported {
					b.refuse(t, "edge-canary", m.stable, m.rev, unsignedText)
				}
			}
			b.report(t, "edge-1", "", m.stable)
			if aborted {
				b.report(t, "edge-2", "", m.rev) // so the stable revision is not known, and this one is held
			}
			reports("before the start")
			if tm := b.svc.rolloutStart(); tm != nil {
				tm.Stop()
			}
			reports("once the saved stable revision is published")
			b.svc.startPublishing(context.Background())
			reports("once the rolling one is published")
			b.endRound()
			if aborted {
				b.wantPhase(t, rollout.PhaseHeld, m.rev)
				if _, err := b.svc.ApproveRollout(context.Background(), m.rev); err != nil {
					t.Fatal(err)
				}
			}
			b.wantPhase(t, rollout.PhaseRolling, m.rev)
			b.tick()
			if s := b.wantPhase(t, rollout.PhaseHalted, m.rev); !strings.HasPrefix(s.Halt, "rejected by edge-canary") {
				t.Fatalf("aborted %t, reported %s: halt %q", aborted, reported, s.Halt)
			}
		}
	}
}

// An edge that names a far revision takes the ones of this store all the same:
// the wait of an ACME order goes on until it has the challenge.
func TestFarClaimDoesNotFailChallenges(t *testing.T) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t).Rev
	e.report(t, "edge-a", "", first)
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first)
	e.refuse(t, "edge-a", first, first+1<<60, unsignedText)
	done := e.presentAsync(t, "example.com")
	ch := e.publish(t).Rev
	select {
	case err := <-done:
		t.Fatalf("PresentAll gave up before the edge asked for the challenge: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	e.refuse(t, "edge-a", ch, first+1<<60, unsignedText)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
