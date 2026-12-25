package control

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

const unsignedText = "edgeconfig: no signature from a trusted key (ed25519)"

// refuse reports that edgeID, which asks the Hub for its configs, runs revision
// runs and refused revision rev (0: none).
func (e *rolloutEnv) refuse(t *testing.T, edgeID string, runs, rev uint64, why string) {
	t.Helper()
	st := configsync.Status{EdgeID: edgeID, Cohort: cohortOf(edgeID), MaxSchema: edgeconfig.SchemaVersion, Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: runs}}
	if rev != 0 {
		st.Rejected, st.Error = &configsync.Version{Epoch: st.Applied.Epoch, Rev: rev}, why
	}
	if err := e.hub.SourceFor(edgeID).Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

// serve has edgeID, which runs revision runs, ask for its config: it must be
// served revision want.
func (e *rolloutEnv) serve(t *testing.T, edgeID string, runs, want uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := e.hub.SourceFor(edgeID).Next(ctx, configsync.Version{Epoch: e.store.Epoch(), Rev: runs})
	if err != nil || c.Rev != want {
		t.Fatalf("%s is served %v, %v; want revision %d", edgeID, c, err, want)
	}
}

// Somebody answers an edge once in place of the control plane, and claims the
// number of the next revision, which the edge reports as refused: before that
// revision is published, or when its report gets through again. That does not
// halt the rollout of the real one. What the edge says about that one does.
func TestEarlyRefusalDoesNotHalt(t *testing.T) {
	type when struct {
		lane rollout.Lane
		late bool // the control plane hears of the claim after the publish
	}
	for _, w := range []when{{rollout.LaneNormal, false}, {rollout.LaneNormal, true}, {rollout.LaneImmediate, false}, {rollout.LaneImmediate, true}} {
		for name, tt := range map[string]struct {
			then func(t *testing.T, e *rolloutEnv, stable, rev uint64) // the canary, once it is served rev
			halt string                                                // "": the canary's stage passes
		}{
			"takes it": {then: func(t *testing.T, e *rolloutEnv, _, rev uint64) {
				e.refuse(t, "edge-canary", rev, 0, "")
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
			t.Run(fmt.Sprintf("%s/late %t/%s", w.lane, w.late, name), func(t *testing.T) {
				e := newRolloutEnv(t, nil, func(o *Options) { o.RolloutLane = w.lane })
				e.zone(t, "example.com")
				first := e.publish(t).Rev
				e.refuse(t, "edge-canary", first, 0, "")
				e.tick()
				// The first such claim costs a number, as the store may have been
				// restored from a backup; the same edge's next one does not.
				e.refuse(t, "edge-canary", first, first+1, unsignedText)
				e.tick()
				stable := e.publish(t).Rev
				e.refuse(t, "edge-canary", stable, 0, "")
				e.tick()
				e.clk.Advance(time.Hour)
				e.tick()
				e.wantPhase(t, rollout.PhaseComplete, stable)

				if !w.late {
					e.refuse(t, "edge-canary", stable, stable+1, unsignedText)
					e.tick()
				}
				e.zone(t, "next.example")
				rev := e.publish(t).Rev
				if rev != stable+1 {
					t.Fatalf("published %d, want the number that was claimed, %d", rev, stable+1)
				}
				if w.late {
					e.refuse(t, "edge-canary", stable, rev, unsignedText)
				}
				e.tick()
				e.wantPhase(t, rollout.PhaseRolling, rev)
				e.serve(t, "edge-canary", stable, rev)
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

// While a candidate rolls to the canary, the other edges are served the stable
// revision: one that says it refused the candidate was answered by somebody
// else. When its turn comes, it takes the candidate, or its refusal halts.
func TestRefusalOfWhatWasNotOffered(t *testing.T) {
	for _, takes := range []bool{true, false} {
		e := newRolloutEnv(t, nil)
		e.zone(t, "example.com")
		stable := e.publish(t).Rev
		for _, id := range []string{"edge-canary", "edge-1"} {
			e.refuse(t, id, stable, 0, "")
		}
		e.tick()
		e.wantPhase(t, rollout.PhaseComplete, stable)
		e.zone(t, "next.example")
		rev := e.publish(t).Rev
		e.tick()
		e.refuse(t, "edge-1", stable, rev, unsignedText)
		e.tick()
		if s := e.wantPhase(t, rollout.PhaseRolling, rev); s.StageName != "canary" {
			t.Fatalf("stage %q, want the canary's", s.StageName)
		}
		e.serve(t, "edge-canary", stable, rev)
		e.refuse(t, "edge-canary", rev, 0, "")
		e.tick()
		e.clk.Advance(30 * time.Minute) // the stage's bake, less than the apply timeout
		e.tick()
		e.serve(t, "edge-1", stable, rev)
		if takes {
			e.refuse(t, "edge-1", rev, 0, "")
			for range 4 {
				e.tick()
				e.clk.Advance(30 * time.Minute)
			}
			e.wantPhase(t, rollout.PhaseComplete, rev)
			continue
		}
		e.refuse(t, "edge-1", stable, rev, "cert parse error")
		e.tick()
		if s := e.wantPhase(t, rollout.PhaseHalted, rev); s.Halt != "rejected by edge-1: cert parse error" {
			t.Fatalf("halt %q", s.Halt)
		}
	}
}

// An edge that refused the rolling revision says so to the next process of the
// control plane too. That process cannot tell this from a claim, but the edge
// does not take the revision from it either: the rollout halts, also if
// somebody aborted it before the restart and approves it now.
func TestRefusalBeforeARestartHalts(t *testing.T) {
	for _, aborted := range []bool{false, true} {
		for _, reported := range []string{"before the start", "once the saved stable revision is published", "once the rolling one is published", "once it is served"} {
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
			b.refuse(t, "edge-1", m.stable, 0, "")
			if aborted {
				b.refuse(t, "edge-2", m.rev, 0, "") // so the stable revision is not known, and this one is held
			}
			if reported == "once it is served" {
				b.refuse(t, "edge-canary", m.stable, 0, "") // the edge was started again too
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
			b.tick()
			b.wantPhase(t, rollout.PhaseRolling, m.rev)
			b.serve(t, "edge-canary", m.stable, m.rev)
			want := "rejected by edge-canary: " + unsignedText
			if reported != "once it is served" {
				want = "apply timeout edge-canary"
				b.refuse(t, "edge-canary", m.stable, m.rev, unsignedText)
				b.tick()
				b.wantPhase(t, rollout.PhaseRolling, m.rev)
				b.clk.Advance(time.Hour + time.Second)
			}
			b.refuse(t, "edge-canary", m.stable, m.rev, unsignedText)
			b.tick()
			if s := b.wantPhase(t, rollout.PhaseHalted, m.rev); s.Halt != want {
				t.Fatalf("aborted %t, reported %s: halt %q, want %q", aborted, reported, s.Halt, want)
			}
		}
	}
}

// The next process of the control plane hears the claims of the time before
// too. They do not halt the rollout: an edge that takes the revision passes,
// also one of an earlier build, which goes on reporting the refusal.
func TestClaimBeforeARestartDoesNotHalt(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1"})
	b := m.newProcess(t)
	b.refuse(t, "edge-canary", m.rev, m.rev, unsignedText)
	b.refuse(t, "edge-1", m.stable, m.rev, unsignedText)
	b.start(t)
	b.endRound()
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, m.rev)
	b.clk.Advance(30 * time.Minute)
	b.tick()
	b.serve(t, "edge-1", m.stable, m.rev)
	b.refuse(t, "edge-1", m.rev, m.rev, unsignedText)
	for range 4 {
		b.tick()
		b.clk.Advance(30 * time.Minute)
	}
	b.wantPhase(t, rollout.PhaseComplete, m.rev)
}

// An edge took the rolling revision from the process before the restart. Its
// watchdog refuses it, and there is nothing to go back to: the edge goes on
// running it, so no apply timeout can halt that rollout.
func TestWatchdogVerdictAfterARestartHalts(t *testing.T) {
	const why = "watchdog: 6 edge errors in 60 requests (ratio 0.100 > 0.050)"
	for _, first := range []bool{true, false} { // the first the new process hears of the edge
		m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1"})
		b := m.newProcess(t)
		v := configsync.Version{Epoch: b.store.Epoch(), Rev: m.rev}
		verdict := func() {
			t.Helper()
			if err := b.hub.SourceFor("edge-canary").Report(context.Background(), configsync.Status{EdgeID: "edge-canary", Cohort: cohortOf("edge-canary"),
				MaxSchema: edgeconfig.SchemaVersion, Applied: v, Rejected: &v, Error: why, Alarms: []string{configsync.AlarmWatchdogNoFallback}}); err != nil {
				t.Fatal(err)
			}
		}
		if first {
			verdict()
		} else {
			b.refuse(t, "edge-canary", m.rev, 0, "")
		}
		b.refuse(t, "edge-1", m.stable, 0, "")
		b.start(t)
		b.endRound()
		b.tick()
		if !first {
			b.wantPhase(t, rollout.PhaseRolling, m.rev)
			verdict()
			b.tick()
		}
		if s := b.wantPhase(t, rollout.PhaseHalted, m.rev); s.Halt != "rejected by edge-canary: "+why {
			t.Fatalf("halt %q", s.Halt)
		}
	}
}

// An edge that was told of a revision it was not served takes the ones it is
// served all the same: the wait of an ACME order goes on until it has the
// challenge. An edge of an earlier build says that it has the revision that was
// claimed, and is served the one it runs before.
func TestClaimsDoNotFailChallenges(t *testing.T) {
	for _, earlier := range []bool{false, true} {
		claimsDoNotFailChallenges(t, earlier)
	}
}

func claimsDoNotFailChallenges(t *testing.T, earlier bool) {
	e := newRolloutEnv(t, nil)
	e.zone(t, "example.com")
	first := e.publish(t).Rev
	e.refuse(t, "edge-a", first, 0, "")
	e.tick()
	e.wantPhase(t, rollout.PhaseComplete, first)
	e.refuse(t, "edge-a", first, first+1<<60, unsignedText)
	done := e.presentAsync(t, "example.com")
	ch := e.publish(t).Rev
	e.refuse(t, "edge-a", first, ch, unsignedText)
	select {
	case err := <-done:
		t.Fatalf("PresentAll gave up before the edge was served the challenge: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	e.tick()
	if earlier {
		e.serve(t, "edge-a", ch, first)
	}
	e.serve(t, "edge-a", first, ch)
	e.refuse(t, "edge-a", ch, ch, unsignedText)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
