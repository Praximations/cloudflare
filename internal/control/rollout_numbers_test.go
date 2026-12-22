package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// Tests of the numbers in use: what edges may say about the numbers they
// know, and what that may cause (rollout_renumber.go, noteReportsLocked).

// say reports that an edge runs revision rev with the content digest.
func (e *rolloutEnv) say(t *testing.T, id string, rev uint64, digest string) {
	t.Helper()
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: id, Cohort: cohortOf(id),
		Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: rev}, AppliedDigest: digest}); err != nil {
		t.Fatal(err)
	}
}

func (e *rolloutEnv) lastError(t *testing.T) string {
	t.Helper()
	st, err := e.svc.ConfigStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return st.LastError
}

// While the stable revision is being decided, one edge that names ever
// higher numbers gets one of them skipped; the others go on.
func TestRestartEdgeNamesEverMore(t *testing.T) {
	for name, claim := range map[string]func(top uint64) uint64{
		"just beyond": func(top uint64) uint64 { return top + 1000 },
		"too far":     func(top uint64) uint64 { return top + maxRevSkip + 1 },
		"absurd":      func(uint64) uint64 { return 1 << 63 },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2", "edge-3"})
			b := m.newProcess(t)
			lie := func() { b.say(t, "edge-x", claim(uint64(m.st.Rev())), "") }
			lie()
			m.begin(t, b)
			commits := 0
			for range 50 {
				lie()
				before := m.st.Rev()
				b.svc.publish(context.Background())
				b.tick()
				if m.st.Rev() != before {
					commits++
				}
			}
			s := b.state()
			if commits > 1 || s.Seeding || s.Phase != rollout.PhaseRolling || s.SeedHold != "" {
				t.Fatalf("%d new revisions in 50 rounds; %+v", commits, s)
			}
			if skipped := uint64(m.st.Rev()) > m.rev; skipped != (name == "just beyond") {
				t.Errorf("the store went from %d to %d", m.rev, m.st.Rev())
			}
		})
	}
}

// If every edge names a number too far beyond the store's, nothing tells what
// they run: they are held until an approval, not taken for edges of another
// store.
func TestRestartAllEdgesTooFar(t *testing.T) {
	m := newMidRollout(t, nil, []string{"edge-1", "edge-2"})
	if err := os.Remove(m.file); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	for _, id := range m.off {
		b.say(t, id, m.rev+2*maxRevSkip, "")
	}
	b.start(t)
	b.endRound()
	b.tick()
	s := b.state()
	if !strings.Contains(s.SeedHold, "2 name one that this store did not offer them") || s.Phase != rollout.PhaseIdle {
		t.Fatalf("%+v", s)
	}
	if s, err := b.svc.ApproveRollout(context.Background(), s.Latest); err != nil || s.Phase != rollout.PhaseComplete {
		t.Fatalf("approving: %+v, %v", s, err)
	}
}

// Ids that change with every report, as the holder of a shared edge token can
// make them up, make the store skip less and less often, and are forgotten.
func TestRolloutManyEdgesNameNumbers(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	first := b.clk.Now()
	var at []time.Duration
	n := 0
	for b.clk.Now().Sub(first) < 5*time.Hour {
		n++
		b.say(t, fmt.Sprintf("made-up-%d", n), uint64(m.st.Rev())+1, "")
		before := m.st.Rev()
		b.tick()
		b.svc.publish(context.Background())
		if m.st.Rev() != before {
			at = append(at, b.clk.Now().Sub(first))
		}
		b.clk.Advance(20 * time.Second)
	}
	if len(at) < 5 || len(at) > 11 || at[0] != 0 || at[1] < time.Minute {
		t.Errorf("numbers taken at %v", at)
	}
	for i := 2; i < len(at); i++ {
		if d, before := at[i]-at[i-1], at[i-1]-at[i-2]; d < min(before, maxTurnWait) || d > maxTurnWait+time.Minute {
			t.Errorf("a wait of %v after one of %v", d, before)
		}
	}
}

// The edges that had their turn are forgotten with the Hub.
func TestRolloutForgetsTurns(t *testing.T) {
	b := newRolloutEnvHub(t, nil, func(h *configsync.HubOptions) { h.LiveWindow = time.Minute })
	b.zone(t, "example.com")
	for round := range 2 {
		for i := range configsync.MaxEdges {
			b.say(t, fmt.Sprintf("made-up-%d-%d", round, i), uint64(b.store.Rev())+1, "")
		}
		r := b.svc.rollout
		r.mu.Lock()
		b.svc.noteReportsLocked(b.hub.EdgesWithoutSummary())
		n := len(r.hadTurn)
		r.mu.Unlock()
		if n != configsync.MaxEdges {
			t.Fatalf("round %d: %d edges had their turn, want %d", round, n, configsync.MaxEdges)
		}
		b.clk.Advance(time.Hour)
	}
}

// A revision that waits for the one before it to complete is not proposed if
// an edge runs something else under its number meanwhile.
func TestRolloutDeferredNumberInUse(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	b.zone(t, "deferred.example")
	deferred := b.publish(t).Rev
	b.tick()
	if s := b.wantPhase(t, rollout.PhaseRolling, m.rev); s.Deferred != deferred {
		t.Fatalf("test bug: %+v", s)
	}
	b.say(t, "edge-back", deferred, "other")
	b.tick()
	if got := uint64(m.st.Rev()); got != deferred+1 {
		t.Fatalf("the store is at %d, want %d", got, deferred+1)
	}
	if _, err := b.svc.AbortRollout(context.Background(), m.rev); err != nil {
		t.Fatal(err)
	}
	b.tick()
	b.wantPhase(t, rollout.PhaseHalted, m.rev) // not a number in use, although nothing is in its way
	next := b.publish(t).Rev
	b.tick()
	if s := b.state(); s.Candidate != next || next != deferred+1 {
		t.Fatalf("published %d: %+v", next, s)
	}
}

// Under a seed hold the latest revision is not approved if its number is in
// use, also while the store refuses to skip it.
func TestRestartSeedHoldNumberInUse(t *testing.T) {
	m := newMidRollout(t, nil, []string{"edge-1", "edge-2"})
	if err := os.Remove(m.file); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	for _, id := range m.off {
		b.report(t, id, "", 0)
	}
	b.start(t)
	b.endRound()
	b.tick()
	latest := b.state().Latest
	if s := b.state(); s.SeedHold == "" {
		t.Fatalf("test bug: %+v", s)
	}
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	b.say(t, "edge-1", latest, "other")
	b.tick()
	if _, err := b.svc.ApproveRollout(context.Background(), latest); !errors.Is(err, ErrRolloutConflict) || !strings.Contains(err.Error(), "a later one follows") {
		t.Fatalf("approving %d: %v", latest, err)
	}
	b.svc.store = m.st
	b.tick()
	next := b.publish(t).Rev
	b.tick()
	if s, err := b.svc.ApproveRollout(context.Background(), b.state().Latest); err != nil || next != latest+1 {
		t.Fatalf("approving %d: %+v, %v", next, s, err)
	}
}

// An edge that runs other content under the latest number makes it take
// another one, once. An older edge reports no digest.
func TestRolloutForeignDigest(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	report := func(id string, rev uint64, digest string) uint64 {
		t.Helper()
		b.say(t, id, rev, digest)
		b.tick()
		return uint64(m.st.Rev())
	}
	if got := report("edge-canary", m.rev, ""); got != m.rev {
		t.Fatalf("without a digest the store went to %d", got)
	}
	if got := report("edge-canary", m.rev, m.digest); got != m.rev {
		t.Fatalf("with the right digest the store went to %d", got)
	}
	if got := report("edge-canary", m.stable, "other"); got != m.rev {
		t.Fatalf("on an earlier revision the store went to %d", got)
	}
	if err := b.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-old",
		Applied: configsync.Version{Epoch: "another-epoch", Rev: m.rev + 100}, AppliedDigest: "other"}); err != nil {
		t.Fatal(err)
	}
	if b.tick(); uint64(m.st.Rev()) != m.rev {
		t.Fatalf("an edge of another store moved it to %d", m.st.Rev())
	}
	if got := report("edge-canary", m.rev, "other"); got != m.rev+1 {
		t.Fatalf("with another digest the store went to %d, want %d", got, m.rev+1)
	}
	b.publish(t)
	b.clk.Advance(2 * maxTurnWait)
	if got := report("edge-canary", m.rev+1, "other"); got != m.rev+1 {
		t.Fatalf("the same edge took a second number: %d", got)
	}
	if got := report("edge-2", m.rev+1, "other"); got != m.rev+2 {
		t.Fatalf("another edge: the store went to %d, want %d", got, m.rev+2)
	}
	b.publish(t)
	if got := report("edge-1", m.rev+2, "other"); got != m.rev+2 {
		t.Fatalf("a third edge at once: the store went to %d", got)
	}
	b.clk.Advance(2 * minTurnWait)
	if got := report("edge-1", m.rev+2, "other"); got != m.rev+3 {
		t.Fatalf("a third edge two minutes later: the store went to %d, want %d", got, m.rev+3)
	}
}

// An edge cannot use up the revision numbers.
func TestRolloutImplausibleRevision(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, nil)
	b := m.restart(t)
	b.report(t, "edge-x", "", m.rev+maxRevSkip+1)
	b.tick()
	b.report(t, "edge-y", "", 1<<63)
	b.tick()
	if got := uint64(m.st.Rev()); got != m.rev {
		t.Fatalf("the store skipped to %d", got)
	}
	b.report(t, "edge-z", "", m.rev+maxRevSkip)
	b.tick()
	if got := uint64(m.st.Rev()); got != m.rev+maxRevSkip+1 {
		t.Fatalf("the store is at %d, want it past %d", got, m.rev+maxRevSkip)
	}
}

// The state file is this control plane's own: a number that it names counts
// however far it is beyond the restored store, unless the file is damaged.
func TestRestartFileNamesFarNumber(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
		f, _, err := readRolloutFile(m.file)
		if err != nil {
			t.Fatal(err)
		}
		f.Proposed.Rev = m.rev + 100*maxRevSkip
		if damaged {
			f.Proposed.Rev = maxFileRev + 1
		}
		if err := writeRolloutFile(m.file, f); err != nil {
			t.Fatal(err)
		}
		b := m.restart(t)
		s := b.state()
		_, err = os.Stat(m.file + ".unusable")
		switch {
		case !damaged && (err == nil || uint64(m.st.Rev()) != f.Proposed.Rev+1 || s.Restored != RestoredFromFile):
			t.Errorf("store at %d, %+v; set aside: %v", m.st.Rev(), s, err)
		case damaged && (err != nil || uint64(m.st.Rev()) > m.rev+1 || !strings.Contains(s.PersistError, "damaged")):
			t.Errorf("damaged: store at %d, %+v; set aside: %v", m.st.Rev(), s, err)
		}
	}
}

// Numbers that edges rejected or reverted are in use too: the edges would
// refuse them again unseen, and the rollout would halt for the old reason.
func TestRestartStoreRestoredRefusedNumbers(t *testing.T) {
	for _, lane := range []rollout.Lane{rollout.LaneNormal, rollout.LaneImmediate} {
		for _, file := range []string{"lost", "restored", "halted"} {
			for _, reverted := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, file %s, reverted %t", lane, file, reverted), func(t *testing.T) {
					m := newRestoredStore(t, 1)
					refused := m.rev + 1
					switch file {
					case "lost":
						if err := os.Remove(m.file); err != nil {
							t.Fatal(err)
						}
					case "restored":
						if err := os.WriteFile(m.file, m.saved, 0o600); err != nil {
							t.Fatal(err)
						}
					case "halted": // as an older build writes it
						f, _, err := readRolloutFile(m.file)
						if err != nil {
							t.Fatal(err)
						}
						f.Proposed, f.Compiler = nil, 0
						f.Halted = &rolloutHalt{Rev: refused, Digest: "x", Reason: "bad"}
						if err := writeRolloutFile(m.file, f); err != nil {
							t.Fatal(err)
						}
					}
					v := configsync.Version{Epoch: m.st.Epoch(), Rev: refused}
					m.edges[0].status = func(st *configsync.Status) {
						if reverted {
							st.Reverted = &configsync.Revert{From: v, To: st.Applied, Reason: "old reason"}
						} else {
							st.Rejected, st.Error = &v, "old reason"
						}
					}
					b := m.start(t, func(o *Options) { o.RolloutLane = lane })
					m.settle(t, b, 1)
					if s := b.state(); s.Candidate <= refused || s.Phase != rollout.PhaseComplete {
						t.Errorf("%+v", s.State)
					}
				})
			}
		}
	}
}

// The store counts up to a number in use, or past it, before the stable
// revision is decided: the control plane itself writes while it starts (its
// CA, its secret). What the edges run is a revision like any other all the
// same, also if they do not tell its content.
func TestRestartStoreRestoredWritesFirst(t *testing.T) {
	for _, lost := range []bool{false, true} {
		for writes := 1; writes <= 2; writes++ {
			for _, digest := range []bool{false, true} {
				t.Run(fmt.Sprintf("file lost %t, %d writes, digest %t", lost, writes, digest), func(t *testing.T) {
					m := newRestoredStore(t, 1)
					if lost {
						if err := os.Remove(m.file); err != nil {
							t.Fatal(err)
						}
					}
					if !digest {
						for _, e := range m.edges {
							e.status = func(st *configsync.Status) { st.AppliedDigest = "" }
						}
					}
					b := m.newProcess(t)
					for range writes {
						if _, err := m.st.Update(context.Background(), func(tx store.Tx) error { return b.svc.writeRecompiled(tx, 1) }); err != nil {
							t.Fatal(err)
						}
					}
					m.sync(t, b)
					b.start(t)
					b.endRound()
					b.svc.publish(context.Background())
					s := b.state()
					if s.SeedHold != "" || s.Seeding || s.Stable > m.rev || uint64(m.st.Rev()) <= m.rev {
						t.Fatalf("%+v", s)
					}
					approvals := 0
					if lost {
						approvals = 1
					}
					m.settle(t, b, approvals)
				})
			}
		}
	}
}

// An edge that is gone does not make the store skip its number: it does when
// it is back.
func TestRolloutGoneEdgeNamesNumber(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	b.say(t, "edge-gone", m.rev+7, "")
	b.clk.Advance(b.hub.LiveWindow() + time.Minute)
	b.report(t, "edge-canary", cohortOf("edge-canary"), m.rev)
	b.tick()
	if got := uint64(m.st.Rev()); got != m.rev {
		t.Fatalf("the store went to %d", got)
	}
	b.say(t, "edge-gone", m.rev+7, "")
	b.tick()
	if got := uint64(m.st.Rev()); got != m.rev+8 {
		t.Fatalf("the store is at %d, want %d", got, m.rev+8)
	}
}

// The numbers in use cannot be skipped: nothing is published under one of
// them, also not what is written meanwhile, and last_error says so, whether
// the state file or the edges tell of them.
func TestRestartStoreRestoredWriteFails(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("file lost: %t", lost), func(t *testing.T) {
			m := newRestoredStore(t, 3)
			if lost {
				if err := os.Remove(m.file); err != nil {
					t.Fatal(err)
				}
			}
			b := m.newProcess(t)
			fail := failingStore{m.st, fs.ErrPermission}
			m.sync(t, b)
			if !lost {
				b.svc.store = fail
			}
			b.start(t)
			first := b.hub.Current().Rev
			b.svc.store = fail
			b.endRound()
			b.tick()
			if e := b.lastError(t); !strings.Contains(e, "restored from a backup") || !strings.Contains(e, "permission denied") {
				t.Errorf("last error %q", e)
			}
			if s := b.state(); !s.Seeding || s.SeedHold != "" { // what the edges run is no revision of this store yet
				t.Errorf("decided while the numbers are in use: %+v", s)
			}
			b.svc.store = m.st
			b.zone(t, "write.example")
			if uint64(m.st.Rev()) > m.rev {
				t.Fatalf("test bug: the write took %d, no number in use", m.st.Rev())
			}
			b.svc.store = fail
			b.svc.publish(context.Background())
			if got := b.hub.Current().Rev; got != first {
				t.Errorf("published %d, which edges run already", got)
			}
			if _, err := b.svc.ApproveRollout(context.Background(), first); !errors.Is(err, ErrRolloutConflict) {
				t.Errorf("approving %d: %v", first, err)
			}
			b.svc.store = m.st
			m.settle(t, b, 1)
			if e := b.lastError(t); e != "" {
				t.Errorf("last error afterwards: %q", e)
			}
		})
	}
}

// The store refuses the number that an edge's report asks for: the revision
// is published already and stays, last_error says so, and the rollout loop
// tries again.
func TestRolloutForeignDigestWriteFails(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	b.say(t, "edge-canary", m.rev, "other")
	b.tick()
	if e := b.lastError(t); !strings.Contains(e, "permission denied") || b.hub.Current().Rev != m.rev {
		t.Fatalf("last error %q, published %d", e, b.hub.Current().Rev)
	}
	b.svc.store = m.st
	b.tick()
	if cur := b.publish(t); cur.Rev != m.rev+1 || b.lastError(t) != "" {
		t.Fatalf("published %d, last error %q", cur.Rev, b.lastError(t))
	}
}

// After a renumbering that failed, a write has a number of its own: the loop
// takes no other.
func TestRestartMidRolloutRenumberFailsThenWrite(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.newProcess(t, otherAddr)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	m.begin(t, b)
	b.svc.store = m.st
	b.zone(t, "later.example")
	rev := b.publish(t).Rev
	b.tick()
	if got := uint64(m.st.Rev()); got != rev || b.svc.recompiledFrom(context.Background(), rev) != rev {
		t.Fatalf("store at %d after %d, whose data is said to be that of %d", got, rev, b.svc.recompiledFrom(context.Background(), rev))
	}
}

// The latest revision is not approved under a number that edges run already.
func TestRestartStoreRestoredApproval(t *testing.T) {
	ctx := context.Background()
	m := newRestoredStore(t, 1)
	if err := os.Remove(m.file); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	m.sync(t, b)
	b.start(t) // takes the edges' number: nothing tells of it yet
	if got := b.hub.Current().Rev; got != m.rev {
		t.Fatalf("test bug: published %d, want %d", got, m.rev)
	}
	b.endRound()
	if _, err := b.svc.ApproveRollout(ctx, m.rev); !errors.Is(err, ErrRolloutConflict) {
		t.Fatalf("approving a number in use: %v", err)
	}
	next := b.publish(t)
	b.wantPhase(t, rollout.PhaseHeld, m.rev+1)
	if next.Rev != m.rev+1 {
		t.Fatalf("published %d, want %d", next.Rev, m.rev+1)
	}
	m.settle(t, b, 1)
}

// A held candidate whose number an edge runs with other content is replaced
// by the same content under the next number, which is the one to approve.
func TestRolloutHeldNumberInUse(t *testing.T) {
	ctx := context.Background()
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	if _, err := b.svc.AbortRollout(ctx, m.rev); err != nil {
		t.Fatal(err)
	}
	b.zone(t, "next.example")
	held := b.publish(t).Rev
	b.tick()
	if s := b.wantPhase(t, rollout.PhaseHeld, held); !strings.Contains(s.StickyHalt, fmt.Sprintf("revision %d was halted", m.rev)) {
		t.Errorf("held: sticky halt %q", s.StickyHalt)
	}
	b.say(t, "edge-1", held, "other")
	b.tick()
	if _, err := b.svc.ApproveRollout(ctx, held); !errors.Is(err, ErrRolloutConflict) || !strings.Contains(err.Error(), "a later one follows") {
		t.Fatalf("approving %d: %v", held, err)
	}
	next := b.publish(t).Rev
	b.wantPhase(t, rollout.PhaseHeld, next)
	if _, err := b.svc.ApproveRollout(ctx, next); err != nil || next != held+1 {
		t.Fatalf("approving %d after %d: %v", next, held, err)
	}
	if s := b.wantPhase(t, rollout.PhaseRolling, next); s.StickyHalt == "" {
		t.Error("rolling: no sticky halt")
	}
}

// Edges that run other content under the stable number get the store's in the
// stages of a change, although it equals the stable revision's. One edge
// alone does not slow the others.
func TestRolloutOtherContentStaged(t *testing.T) {
	for _, foreign := range []int{1, 2, 20} {
		m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
		b := m.restart(t)
		walkRollout(t, b, m.rev)
		var ids []string
		for i := range foreign {
			ids = append(ids, fmt.Sprintf("back-%d", i))
		}
		say := func(rev uint64) {
			for _, id := range ids {
				b.say(t, id, rev, "other")
			}
			for _, id := range []string{"edge-canary", "edge-1", "edge-2"} {
				b.say(t, id, rev, b.hub.Retained(configsync.Version{Epoch: m.st.Epoch(), Rev: rev}).Digest)
			}
		}
		say(m.rev)
		b.tick()
		next := b.publish(t)
		s := b.state()
		if next.Rev != m.rev+1 || s.Candidate != next.Rev {
			t.Fatalf("%d edges: published %d, %+v", foreign, next.Rev, s.State)
		}
		want := rollout.LaneNormal
		if foreign == 1 {
			want = rollout.LaneImmediate
		}
		if s.Lane != want {
			t.Errorf("%d edges: lane %s, want %s", foreign, s.Lane, want)
		}
		if foreign == 1 {
			continue
		}
		b.wantPhase(t, rollout.PhaseRolling, next.Rev)
		b.wantOnlyCanary(t, next.Rev, slices.Concat(ids, []string{"edge-canary", "edge-1", "edge-2"})...)
	}
}

// An edge that runs other content under the stable number while a later
// revision is halted cannot get the store's yet: the status names it.
func TestRolloutOtherContentShown(t *testing.T) {
	warned := func(e *rolloutEnv) string {
		st, err := e.svc.ConfigStatus(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range st.Warnings {
			if strings.HasPrefix(w, "other_content: ") {
				return w
			}
		}
		return ""
	}
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	if _, err := b.svc.AbortRollout(context.Background(), m.rev); err != nil {
		t.Fatal(err)
	}
	b.tick()
	if w := warned(b); w != "" {
		t.Fatalf("without such an edge: %q", w)
	}
	b.say(t, "edge-2", m.stable, "other")
	b.tick()
	if w := warned(b); !strings.Contains(w, "1 live edge(s)") || !strings.Contains(w, fmt.Sprintf("edge-2 (revision %d)", m.stable)) {
		t.Errorf("warning %q", w)
	}
	if got := uint64(m.st.Rev()); got != m.rev {
		t.Errorf("the store went to %d: another number does not help while %d is halted", got, m.rev)
	}
}

// foreignFleet are edges that keep what they run under a number and fetch
// any other one they are served.
type foreignFleet struct {
	e     *rolloutEnv
	edges map[string]*fleetEdge
}

type fleetEdge struct {
	rev    uint64
	digest string
}

// newForeignFleet completes a rollout to three edges, and n more come back
// that run other content under the stable number.
func newForeignFleet(t *testing.T, n int) (*midRollout, *foreignFleet) {
	t.Helper()
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	f := &foreignFleet{e: m.restart(t), edges: map[string]*fleetEdge{}}
	walkRollout(t, f.e, m.rev)
	for _, id := range slices.Concat(m.on, m.off) {
		f.edges[id] = &fleetEdge{m.rev, f.digest(m.rev)}
	}
	f.sync(t)
	f.back(t, m.rev, n)
	return m, f
}

func (f *foreignFleet) digest(rev uint64) string {
	return f.e.hub.Retained(configsync.Version{Epoch: f.e.store.Epoch(), Rev: rev}).Digest
}

// back lets n edges report that run other content under rev.
func (f *foreignFleet) back(t *testing.T, rev uint64, n int) {
	t.Helper()
	for i := range n {
		id := fmt.Sprintf("back-%d", i)
		f.edges[id] = &fleetEdge{rev, "other"}
		f.e.say(t, id, rev, "other")
	}
	f.e.tick()
}

// fetch lets every edge fetch and report.
func (f *foreignFleet) fetch(t *testing.T) {
	t.Helper()
	for id, c := range f.edges {
		if tg, _ := f.e.svc.RolloutTarget(id, cohortOf(id)); tg != 0 && tg != c.rev {
			*c = fleetEdge{tg, f.digest(tg)}
		}
		f.e.say(t, id, c.rev, c.digest)
	}
}

// sync is fetch, and a run of the publisher and of the loop.
func (f *foreignFleet) sync(t *testing.T) {
	t.Helper()
	f.fetch(t)
	f.e.svc.publish(context.Background())
	f.e.tick()
}

func (f *foreignFleet) others() (n int) {
	for _, c := range f.edges {
		if c.digest == "other" {
			n++
		}
	}
	return n
}

// run syncs every ten seconds until no edge runs other content, and fails if
// more than most of them change at once, or if it takes longer than limit.
func (f *foreignFleet) run(t *testing.T, limit time.Duration, most int, each func()) {
	t.Helper()
	start := f.e.clk.Now()
	for f.others() > 0 {
		before := f.others()
		if f.sync(t); before-f.others() > most {
			t.Fatalf("%d of %d edges changed at once: %+v", before-f.others(), before, f.e.state().State)
		}
		if d := f.e.clk.Now().Sub(start); d > limit {
			t.Fatalf("%d edges still run other content after %v: %+v", f.others(), d, f.e.state().State)
		}
		f.e.clk.Advance(10 * time.Second)
		each()
	}
}

// Writes that change nothing the edges get do not start the stages of the
// store's content again.
func TestRolloutOtherContentWhileWriting(t *testing.T) {
	_, f := newForeignFleet(t, 20)
	n := 0
	f.run(t, 10*time.Minute, 12, func() {
		n++
		if _, _, _, err := f.e.svc.CreateJoinToken(context.Background(), fmt.Sprintf("t%d", n), time.Hour, 1, model.NodeDefaults{}); err != nil {
			t.Fatal(err)
		}
	})
}

// If no edge runs other content, such a write follows the one before it at
// once: neither changes anything for an edge.
func TestRolloutSameContentTwice(t *testing.T) {
	_, f := newForeignFleet(t, 0)
	for i := range 2 {
		if _, _, _, err := f.e.svc.CreateJoinToken(context.Background(), fmt.Sprintf("t%d", i), time.Hour, 1, model.NodeDefaults{}); err != nil {
			t.Fatal(err)
		}
		if s := f.e.wantPhase(t, rollout.PhaseRolling, f.e.publish(t).Rev); s.Lane != rollout.LaneImmediate {
			t.Fatalf("lane %s", s.Lane)
		}
	}
}

// A restart during those stages does not send the content to all at once.
func TestRestartOtherContentStaged(t *testing.T) {
	for _, purge := range []bool{false, true} {
		m, f := newForeignFleet(t, 20)
		f.sync(t)
		f.sync(t)
		if purge {
			if _, _, err := f.e.svc.PurgeCache(context.Background(), m.zone, PurgeRequest{PurgeEverything: true}); err != nil {
				t.Fatal(err)
			}
			f.e.publish(t)
		}
		before := f.others()
		f.e = m.newProcess(t)
		for id, c := range f.edges {
			f.e.say(t, id, c.rev, c.digest)
		}
		f.e.start(t)
		f.e.endRound()
		if s := f.e.state(); s.Lane != rollout.LaneNormal || before < 19 {
			t.Fatalf("purge %t: %d edges with other content before, %+v", purge, before, s)
		}
		f.run(t, 20*time.Minute, 12, func() {})
	}
}

// Edges that come back with other content under the number of the candidate
// while it goes to every edge get its successor in stages too.
func TestRolloutOtherContentUnderCandidate(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	f := &foreignFleet{e: m.restart(t), edges: map[string]*fleetEdge{}}
	for _, id := range slices.Concat(m.on, m.off) {
		f.edges[id] = &fleetEdge{m.stable, f.digest(m.stable)}
	}
	for f.e.state().StageName != "100%" {
		f.sync(t)
		f.e.clk.Advance(10 * time.Second)
	}
	f.back(t, m.rev, 20)
	f.run(t, 10*time.Minute, 12, func() {})
}

// The rule is about edges that run other content now: after they got the
// store's, or are gone, a revert and a challenge have their fast lanes. While
// they do, a halt holds neither, but they take the stages of a change.
func TestRolloutOtherContentRevertAndChallenge(t *testing.T) {
	ctx := context.Background()
	for _, when := range []string{"never", "corrected", "gone", "now"} {
		for _, what := range []string{"revert", "challenge", "purge"} {
			t.Run(when+", "+what, func(t *testing.T) {
				m, f := newForeignFleet(t, 0)
				e := f.e
				z := e.zone(t, "bad.example")
				e.wantPhase(t, rollout.PhaseRolling, e.publish(t).Rev)
				if when != "never" {
					f.back(t, m.rev, 2)
				}
				switch when {
				case "corrected":
					for e.state().StageName != "100%" {
						f.sync(t)
						e.clk.Advance(10 * time.Second)
					}
				case "gone":
					delete(f.edges, "back-0")
					delete(f.edges, "back-1")
				}
				f.fetch(t)
				if _, err := e.svc.AbortRollout(ctx, 0); err != nil {
					t.Fatal(err)
				}
				e.clk.Advance(e.hub.LiveWindow() + time.Minute)
				f.fetch(t) // every edge is back on the stable revision
				e.tick()
				if got, want := f.others(), map[string]int{"now": 2}[when]; got != want {
					t.Fatalf("test bug: %d edges run other content, want %d", got, want)
				}
				if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
					t.Fatal(err)
				}
				phase, lane := rollout.PhaseRolling, rollout.LaneImmediate
				switch what {
				case "challenge":
					e.presentAsync(t, "example.com")
					lane = rollout.LaneChallenge
				case "purge":
					if _, _, err := e.svc.PurgeCache(ctx, m.zone, PurgeRequest{Tags: []string{"x"}}); err != nil {
						t.Fatal(err)
					}
					phase, lane = rollout.PhaseHeld, rollout.LaneEmergency // the halt holds it, as any change
				}
				if when == "now" {
					lane = rollout.LaneNormal
				}
				next := e.publish(t).Rev
				if s := e.wantPhase(t, phase, next); s.Lane != lane {
					t.Errorf("lane %s, want %s", s.Lane, lane)
				}
			})
		}
	}
}

// What a restored store holds is not compared with itself: if the file does
// not tell what most edges run, the change waits for an approval, also after
// a start that did not get to decide, and if one edge runs the backup's
// revision, or one a later one than the others. A few edges cannot cause that.
func TestRestartStoreRestoredComparesWithNothing(t *testing.T) {
	ctx := context.Background()
	for i := range 4 {
		restored, ahead := i&1 != 0, i&2 != 0
		for _, extra := range []string{"none", "short start", "write", "edge on the backup"} {
			for behind := 1; behind <= 2; behind++ {
				t.Run(fmt.Sprintf("file restored %t, %s, %d behind, one ahead %t", restored, extra, behind, ahead), func(t *testing.T) {
					m := newRestoredStore(t, behind)
					backup := uint64(m.st.Rev())
					if err := os.Remove(m.file); err != nil {
						t.Fatal(err)
					}
					if restored {
						if err := os.WriteFile(m.file, m.saved, 0o600); err != nil {
							t.Fatal(err)
						}
					}
					if extra == "write" { // while the control plane was stopped
						for uint64(m.st.Rev()) < m.rev {
							a := newRolloutEnv(t, m.st)
							a.zone(t, fmt.Sprintf("w%d.example", m.st.Rev()))
						}
					}
					if extra == "short start" {
						for uint64(m.st.Rev()) < m.rev {
							a := m.newProcess(t)
							a.start(t)
							if restored {
								if _, err := m.st.Update(ctx, func(tx store.Tx) error { return a.svc.writeRecompiled(tx, uint64(tx.Rev())) }); err != nil {
									t.Fatal(err)
								}
								a.publish(t)
							}
						}
					}
					for start := range 3 { // no restart is an approval
						b := m.newProcess(t)
						m.sync(t, b)
						if extra == "edge on the backup" {
							b.say(t, "edge-x", backup, "")
						}
						if ahead {
							b.say(t, "edge-y", m.rev+1, "")
						}
						b.start(t)
						b.endRound()
						b.svc.publish(ctx)
						b.tick()
						s := b.state()
						if s.Phase != rollout.PhaseHeld || s.StableKnown {
							t.Fatalf("start %d: not held: %+v", start, s)
						}
						if start == 0 && extra == "none" && !ahead && !strings.Contains(s.Held[0].Message, "from before the store was restored from a backup") {
							t.Errorf("held: %s", s.Held[0].Message)
						}
					}
				})
			}
		}
	}

	// The same data, which the edges run as this control plane compiles it:
	// the file alone is lost. One edge that says otherwise changes nothing.
	for _, liar := range []int{0, 1, 2} {
		m := newMidRollout(t, nil, nil)
		if err := os.Remove(m.file); err != nil {
			t.Fatal(err)
		}
		b := newRolloutEnv(t, m.st, m.withFile)
		for _, id := range []string{"edge-canary", "edge-1", "edge-2"} {
			b.say(t, id, m.rev, m.digest)
		}
		switch liar {
		case 1:
			b.say(t, "edge-x", m.rev, "other")
		case 2: // each counts once
			b.say(t, "edge-x", m.rev+1, "other")
			b.say(t, "edge-y", m.rev+1, "other")
		}
		b.start(t)
		b.endRound()
		b.svc.publish(ctx)
		b.tick()
		if s := b.state(); s.Phase != rollout.PhaseRolling {
			t.Errorf("only the file lost, %d: %+v", liar, s)
		}
	}

	// Most edges run other content under the latest number, of which the
	// file tells otherwise, or there is none by configuration.
	for _, file := range []bool{true, false} {
		m := newMidRollout(t, nil, nil)
		b := newRolloutEnv(t, m.st)
		if file {
			b = m.newProcess(t)
		}
		for _, id := range []string{"edge-canary", "edge-1", "edge-2"} {
			b.say(t, id, m.rev, "other")
		}
		b.start(t)
		b.endRound()
		b.svc.publish(ctx)
		b.tick()
		if s := b.state(); s.Phase != rollout.PhaseHeld || s.StableKnown || s.Candidate <= m.rev {
			t.Errorf("other content under %d, file %t: %+v", m.rev, file, s)
		}
	}
}

// What the clock alone changes in a compile is not other content: every edge
// runs what the file tells of, and that is stable.
func TestRestartAllEdgesOnProposed(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
	b := m.newProcess(t) // a grace has ended meanwhile
	for _, id := range m.on {
		b.say(t, id, m.rev, m.digest)
	}
	b.start(t)
	if own := b.publish(t); own.Rev != m.rev || own.Digest == m.digest {
		t.Fatalf("test bug: %d %s", own.Rev, own.Digest)
	}
	b.endRound()
	b.tick()
	if s := b.wantPhase(t, rollout.PhaseComplete, m.rev); !s.StableKnown {
		t.Errorf("%+v", s)
	}
}

// The restored data was halted before the backup: the hold says so. It does
// not if the state file alone is old.
func TestRestartStoreRestoredHaltedData(t *testing.T) {
	ctx := context.Background()
	const halted = "includes revision %d, which was halted: aborted"
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	a := m.restart(t)
	if _, err := a.svc.AbortRollout(ctx, m.rev); err != nil {
		t.Fatal(err)
	}
	a.tick()
	old, err := os.ReadFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	for _, id := range slices.Concat(m.on, m.off) {
		b.report(t, id, cohortOf(id), m.rev+5) // what followed is undone, and the file came back too
	}
	b.start(t)
	b.endRound()
	b.svc.publish(ctx)
	b.tick()
	s := b.wantPhase(t, rollout.PhaseHeld, m.rev+6)
	if len(s.Held) == 0 || !strings.Contains(s.Held[0].Message, fmt.Sprintf(halted, m.rev)) {
		t.Errorf("held: %+v", s.Held)
	}

	if err := os.WriteFile(m.file, old, 0o600); err != nil {
		t.Fatal(err)
	}
	c := m.newProcess(t)
	for _, id := range slices.Concat(m.on, m.off) {
		c.say(t, id, m.rev+6, "other") // the store's latest
	}
	c.start(t)
	c.endRound()
	if why := c.svc.rollout.unknownWhy; why == "" || strings.Contains(why, fmt.Sprintf(halted, m.rev)) {
		t.Errorf("unknown because %q", why)
	}
}

// Edges that name a number while another edge's turn makes them wait are not
// forgotten: a write does not take that number.
func TestRolloutNumberNamedWhileWaiting(t *testing.T) {
	for _, rejected := range []bool{false, true} {
		m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
		b := m.restart(t)
		b.say(t, "edge-first", m.rev+1, "")
		b.tick()
		top := b.publish(t).Rev
		if top != m.rev+2 {
			t.Fatalf("published %d, want %d", top, m.rev+2)
		}
		if rejected {
			if err := b.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-late",
				Rejected: &configsync.Version{Epoch: m.st.Epoch(), Rev: top + 2}}); err != nil {
				t.Fatal(err)
			}
		} else {
			b.say(t, "edge-late", top+2, "") // an older edge: no digest
		}
		b.tick()
		if cur := b.publish(t); cur.Rev != top {
			t.Fatalf("an idle store went to %d", cur.Rev)
		}
		b.zone(t, "write.example")
		b.tick()
		if got := b.publish(t).Rev; got != top+3 {
			t.Fatalf("rejected %t: the write is published as %d, want %d", rejected, got, top+3)
		}
		b.zone(t, "next.example")
		if got := b.publish(t).Rev; got != top+4 {
			t.Fatalf("rejected %t: the next write is published as %d, want %d", rejected, got, top+4)
		}
	}
}

// The same while the stable revision is undecided: what older edges run under
// the latest number is not taken for what the store holds, also if one edge on
// the backup's revision has it decided before their turn.
func TestRestartNumberNamedWhileWaiting(t *testing.T) {
	for _, straggler := range []bool{false, true} {
		m := newRestoredStore(t, 4)
		if err := os.Remove(m.file); err != nil {
			t.Fatal(err)
		}
		b := m.newProcess(t)
		top := uint64(m.st.Rev())
		b.start(t)
		if err := b.hub.Report(context.Background(), configsync.Status{EdgeID: "edge-new",
			Rejected: &configsync.Version{Epoch: m.st.Epoch(), Rev: top + 1}}); err != nil {
			t.Fatal(err)
		}
		b.endRound()
		b.tick()
		b.svc.publish(context.Background())
		if s := b.state(); s.SeedHold == "" || uint64(m.st.Rev()) != top+2 {
			t.Fatalf("store %d, want %d; %+v", m.st.Rev(), top+2, s)
		}
		b.say(t, "edge-1", top+2, "")
		b.say(t, "edge-2", top+2, "")
		if straggler {
			b.say(t, "edge-3", top, "")
		}
		b.tick()
		if s := b.state(); s.Seeding == straggler {
			t.Fatalf("straggler %t: %+v", straggler, s)
		}
		b.clk.Advance(minTurnWait)
		b.say(t, "edge-1", top+2, "")
		b.say(t, "edge-2", top+2, "")
		b.tick()
		b.svc.publish(context.Background())
		b.wantPhase(t, rollout.PhaseHeld, top+3)
	}
}

// The same if the rollout loop runs between the write's commit and its
// publish, and hears of a higher number then.
func TestRolloutNumberNamedBeforePublish(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t)
	b.say(t, "edge-first", m.rev+1, "")
	b.tick()
	top := b.publish(t).Rev
	b.say(t, "edge-late", top+1, "")
	b.tick()
	b.zone(t, "write.example")
	b.say(t, "edge-later", top+2, "")
	b.tick()
	if got := b.publish(t).Rev; got != top+3 {
		t.Fatalf("the write is published as %d, want %d", got, top+3)
	}
}

// What was named during the wait costs no revision of its own when the next
// edge has its turn, and the log names the edges.
func TestRolloutNumberNamedThenTurn(t *testing.T) {
	var log strings.Builder
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	b.say(t, "edge-first", m.rev+1, "")
	b.tick()
	top := b.publish(t).Rev
	b.say(t, "edge-late", top+100, "")
	b.say(t, "edge-low", top+2, "")
	b.tick()
	b.clk.Advance(b.hub.LiveWindow() + minTurnWait)
	b.say(t, "edge-next", top+1, "")
	for range 5 {
		b.tick()
		b.publish(t)
	}
	if got := uint64(m.st.Rev()); got != top+101 {
		t.Errorf("the store is at %d, want %d", got, top+101)
	}
	for _, want := range []string{
		fmt.Sprintf(`first="edge-next (revision %d, runs %d)" latest=%d skip_to=%d`, top+1, top+1, top, top+2),
		fmt.Sprintf(`first="edge-late (revision %d, runs %d)" latest=%d skip_to=%d`, top+100, top+100, top, top+101),
	} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %s", want)
		}
	}
}

// A number that edges named during the wait is not approved either, once an
// hour: the holder of a shared edge token must not be able to refuse every
// approval.
func TestRolloutApproveNumberNamedWhileWaiting(t *testing.T) {
	ctx := context.Background()
	for i := range 4 {
		seedHold, written := i&1 != 0, i&2 != 0
		m := newRestoredStore(t, 4)
		if err := os.Remove(m.file); err != nil {
			t.Fatal(err)
		}
		var log strings.Builder
		b := m.newProcess(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
		b.start(t)
		st := configsync.Status{EdgeID: "edge-1", Applied: configsync.Version{Epoch: m.st.Epoch(), Rev: uint64(m.st.Rev()) + 1}}
		phase := rollout.PhaseHeld
		if seedHold { // it runs nothing
			v := st.Applied
			st.Applied, st.Rejected, phase = configsync.Version{}, &v, rollout.PhaseIdle
		}
		if err := b.hub.Report(ctx, st); err != nil {
			t.Fatal(err)
		}
		b.endRound()
		b.svc.publish(ctx)
		b.tick()
		for i := range 3 {
			s, digest := b.state(), "other"
			if i == 0 && seedHold {
				digest = "" // while nothing was offered, the number of an older edge says it too
			} else {
				phase = rollout.PhaseHeld // an edge named the number it runs
			}
			if s.Phase != phase || (s.SeedHold != "") != (i == 0 && seedHold) {
				t.Fatalf("seed hold %t, %d: %+v", seedHold, i, s)
			}
			b.say(t, fmt.Sprintf("edge-late-%d", i), s.Latest, digest)
			b.tick()
			if written && i == 0 { // and not published yet
				b.zone(t, "written.example")
			}
			_, err := b.svc.ApproveRollout(ctx, s.Latest)
			if i == 1 {
				if err != nil {
					t.Errorf("seed hold %t: the second approval: %v", seedHold, err)
				}
				break
			}
			if !errors.Is(err, ErrRolloutConflict) || !strings.Contains(err.Error(), "a later one follows") {
				t.Fatalf("seed hold %t: approving %d: %v", seedHold, s.Latest, err)
			}
			if said := strings.Contains(log.String(), fmt.Sprintf("skip_to=%d", s.Latest+1)); said == written {
				t.Errorf("seed hold %t, written %t: the log says that %d is skipped: %t", seedHold, written, s.Latest, said)
			}
			b.tick()
			if next := b.publish(t).Rev; next != s.Latest+1 {
				t.Fatalf("published %d, want %d", next, s.Latest+1)
			}
		}
	}

	// A write has skipped the number already: what follows it is approved.
	m := newRestoredStore(t, 4)
	if err := os.Remove(m.file); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	m.sync(t, b)
	b.start(t)
	b.endRound()
	b.tick()
	b.say(t, "edge-x", b.state().Latest+1, "")
	b.tick()
	b.say(t, "edge-y", b.state().Latest+5, "")
	b.tick()
	b.zone(t, "write.example")
	rev := b.publish(t).Rev
	b.tick()
	b.wantPhase(t, rollout.PhaseHeld, rev)
	if _, err := b.svc.ApproveRollout(ctx, rev); err != nil {
		t.Errorf("approving %d: %v", rev, err)
	}
}

// Numbers too far beyond the store's are logged together and once an hour,
// and do not cost the edge its turn.
func TestRolloutTooFarLogged(t *testing.T) {
	var log strings.Builder
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&log, nil)) })
	const far = "edges name revisions too far beyond"
	for i := range 100 {
		b.say(t, fmt.Sprintf("made-up-%d", i), 1<<60, "")
		b.say(t, "edge-1", 1<<60, "")
		b.tick()
		b.clk.Advance(30 * time.Second)
	}
	if n := strings.Count(log.String(), far); n != 1 {
		t.Errorf("%d log lines in 50 minutes", n)
	}
	b.say(t, "edge-1", m.rev, "other")
	b.tick()
	if got := uint64(m.st.Rev()); got != m.rev+1 {
		t.Errorf("the store is at %d, want %d", got, m.rev+1)
	}
	if !strings.Contains(log.String(), "edges know revisions that this store did not publish") ||
		!strings.Contains(log.String(), fmt.Sprintf(`first="edge-1 (revision %d, runs %d)" latest=%d skip_to=%d`, m.rev, m.rev, m.rev, m.rev+1)) {
		t.Errorf("log:\n%s", log.String())
	}
}

// Every number that the state file names is skipped before anything is
// published, its stable one included.
func TestRestartFileNamesStableOnly(t *testing.T) {
	m := newRestoredStore(t, 2)
	b := m.newProcess(t)
	b.start(t) // no edge has reported
	if got := uint64(m.st.Rev()); got != m.rev+1 || b.hub.Current().Rev != got {
		t.Fatalf("store %d, published %d, want %d", got, b.hub.Current().Rev, m.rev+1)
	}
}

// A write during the report round takes the number that the canary runs with
// other content: it is not what rolls out, its successor is.
func TestRestartNumberInUseNotProposed(t *testing.T) {
	m := newRestoredStore(t, 1)
	if err := os.WriteFile(m.file, m.saved, 0o600); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	b.start(t)
	b.zone(t, "write.example")
	if got := b.publish(t).Rev; got != m.rev {
		t.Fatalf("test bug: %d, want %d", got, m.rev)
	}
	for _, e := range m.edges[1:] {
		e.cfg = b.svc.rollout.saved
	}
	m.sync(t, b)
	b.endRound()
	b.svc.publish(context.Background())
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, m.rev+1)
}

// Most edges run the latest revision, the file does not tell of it, and the
// store refuses the new number: last_error says so.
func TestRestartRenewFails(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
	f, _, err := readRolloutFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	f.Proposed = nil
	if err := writeRolloutFile(m.file, f); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t, otherAddr)
	for _, e := range m.on {
		b.report(t, e, cohortOf(e), m.rev)
	}
	b.start(t)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	b.endRound()
	b.tick()
	if e := b.lastError(t); !strings.Contains(e, "permission denied") {
		t.Fatalf("last error %q; %+v", e, b.state())
	}
	b.svc.store = m.st
	b.tick()
	if got := b.publish(t).Rev; got != m.rev+1 {
		t.Fatalf("published %d", got)
	}
}

// Builds of different versions read these names from each other.
func TestRolloutWireNames(t *testing.T) {
	st, err := json.Marshal(configsync.Status{AppliedDigest: "d"})
	if err != nil {
		t.Fatal(err)
	}
	ro, err := json.Marshal(RolloutState{StickyHalt: "h"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(st), `"applied_digest":"d"`) || !strings.Contains(string(ro), `"sticky_halt":"h"`) {
		t.Errorf("%s %s", st, ro)
	}
}

// The first restart of a new installation has nothing to renumber.
func TestRestartNewStoreTakesNoNumber(t *testing.T) {
	m := &midRollout{st: store.NewMemory(), file: filepath.Join(t.TempDir(), "rollout.json"), on: []string{"edge-canary", "edge-1"}}
	t.Cleanup(func() { m.st.Close() })
	a := newRolloutEnv(t, m.st, m.withFile)
	a.start(t)
	a.tunnel(t, "office", "")
	a.zone(t, "example.com")
	m.rev = a.publish(t).Rev
	for _, id := range m.on {
		a.report(t, id, cohortOf(id), 0)
	}
	a.endRound()
	if _, err := a.svc.ApproveRollout(context.Background(), m.rev); err != nil {
		t.Fatal(err)
	}
	a.applyTargets(t)
	a.tick()
	a.wantPhase(t, rollout.PhaseComplete, m.rev)
	a.zone(t, "next.example")
	next := uint64(m.st.Rev())
	if b := m.restart(t); uint64(m.st.Rev()) != next || b.hub.Current().Rev != next {
		t.Fatalf("the restart published %d and left the store at %d, want %d", b.hub.Current().Rev, m.st.Rev(), next)
	}
}
