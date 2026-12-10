package rollout

import (
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// unnamed is what an edge reports for a config it could not read at all:
// not even its envelope names a revision.
var unnamed = configsync.Version{}

const unreadable = "decode config: unexpected EOF"

// TestUnnamedRejectionAfterOfferHalts: a targeted edge that was offered the
// candidate and, instead of applying it, reports a NEW rejection that names
// no revision halts the rollout, with a reason that says so.
func TestUnnamedRejectionAfterOfferHalts(t *testing.T) {
	cases := []struct {
		name       string
		before     *configsync.Version // rejection reported before the offer
		beforeErr  string
		after      configsync.Version
		afterError string
	}{
		{name: "first rejection", after: unnamed, afterError: unreadable},
		{name: "first rejection without error text", after: unnamed},
		{name: "replaces an older named rejection", before: &configsync.Version{Epoch: ep, Rev: 1}, beforeErr: "load: too many records",
			after: unnamed, afterError: unreadable},
		{name: "replaces an older unnamed rejection with other text", before: &unnamed, beforeErr: "decode config: invalid character 'x'",
			after: unnamed, afterError: unreadable},
		{name: "names a revision but no epoch", after: configsync.Version{Rev: 2}, afterError: unreadable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSim(t, 6, Options{}, "edge-02")
			canary := s.edge("edge-02")
			canary.rejected, canary.rejectErr = tc.before, tc.beforeErr
			s.step(0)
			canary.frozen = true // fetches the candidate but cannot read it
			s.c.Propose(ep, 2, LaneNormal, nil)
			s.step(0)
			s.expect(PhaseRolling, 0, 1)
			after := tc.after
			canary.rejected, canary.rejectErr = &after, tc.afterError
			s.step(5 * time.Second)
			st := s.c.State()
			want := "unnamed rejection by edge-02 after it was offered candidate 2"
			if st.Phase != PhaseHalted || !strings.HasPrefix(st.Halt, want) {
				t.Fatalf("state = %+v, want halted %q", st, want)
			}
			if tc.afterError != "" && !strings.HasSuffix(st.Halt, ": "+tc.afterError) {
				t.Errorf("halt %q does not carry the edge's error %q", st.Halt, tc.afterError)
			}
			if got := s.targeted(1); len(got) != 6 {
				t.Errorf("after the halt %v target stable, want all 6", got)
			}
		})
	}
}

// TestHistoricalRejectionDoesNotHalt: Status.Rejected is sticky, so a
// rejection an edge reported before the candidate was offered to it (here
// one that names no revision) never halts a later rollout by itself.
func TestHistoricalRejectionDoesNotHalt(t *testing.T) {
	t.Run("completes with every edge carrying an old unnamed rejection", func(t *testing.T) {
		s := newSim(t, 6, Options{}, "edge-02")
		for _, e := range s.edges {
			e.rejected, e.rejectErr = &unnamed, unreadable
		}
		s.step(0)
		s.c.Propose(ep, 2, LaneNormal, nil)
		for range 40 {
			s.step(time.Minute)
		}
		if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 2 {
			t.Fatalf("state = %+v, want complete on 2", st)
		}
	})
	t.Run("a slow canary with an old unnamed rejection is only timed out", func(t *testing.T) {
		s := newSim(t, 6, Options{}, "edge-02")
		canary := s.edge("edge-02")
		canary.rejected, canary.rejectErr = &unnamed, unreadable
		s.step(0)
		canary.frozen = true
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		s.step(time.Minute)
		if st := s.c.State(); st.Phase != PhaseRolling {
			t.Fatalf("an unchanged old rejection halted the rollout: %+v", st)
		}
		// The known limit: the same text again cannot be told apart from the
		// old rejection, so the apply timeout is what halts this edge.
		s.step(time.Minute + time.Second)
		if st := s.c.State(); st.Phase != PhaseHalted || st.Halt != "apply timeout edge-02" {
			t.Fatalf("state = %+v, want apply timeout", st)
		}
	})
	t.Run("the rejection that halted one candidate does not halt the next", func(t *testing.T) {
		s := newSim(t, 6, Options{}, "edge-02")
		canary := s.edge("edge-02")
		canary.frozen = true
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		canary.rejected, canary.rejectErr = &unnamed, unreadable
		s.step(time.Second)
		if st := s.c.State(); st.Phase != PhaseHalted {
			t.Fatalf("state = %+v, want halted", st)
		}
		// The fix: revision 3, which the canary reads and applies. It keeps
		// reporting its old rejection of 2.
		canary.frozen = false
		s.c.Propose(ep, 3, LaneNormal, nil)
		for range 40 {
			s.step(time.Minute)
		}
		if st := s.c.State(); st.Phase != PhaseComplete || st.Stable != 3 {
			t.Fatalf("state = %+v, want complete on 3", st)
		}
	})
	t.Run("a new unnamed rejection on an edge not offered the candidate", func(t *testing.T) {
		s := newSim(t, 6, Options{}, "edge-02")
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		other := s.edge("edge-04") // not in the canary stage: still served Stable
		other.rejected, other.rejectErr = &unnamed, unreadable
		s.step(time.Second)
		if st := s.c.State(); st.Phase != PhaseRolling {
			t.Fatalf("state = %+v, want rolling", st)
		}
	})
	t.Run("a new unnamed rejection on an edge running the candidate", func(t *testing.T) {
		s := newSim(t, 6, Options{}, "edge-02")
		s.c.Propose(ep, 2, LaneNormal, nil)
		s.step(0)
		canary := s.edge("edge-02")
		if canary.applied != 2 {
			t.Fatalf("canary on %d", canary.applied)
		}
		canary.rejected, canary.rejectErr = &unnamed, unreadable
		s.step(time.Second)
		if st := s.c.State(); st.Phase != PhaseRolling {
			t.Fatalf("state = %+v, want rolling", st)
		}
	})
}
