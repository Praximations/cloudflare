package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// midRollout is a control plane with a state file that stops while rev is
// rolling after stable: the edges of on run rev already, the others stable.
type midRollout struct {
	st          *store.Memory
	file        string
	zone        string
	on, off     []string
	stable, rev uint64
	digest      string
}

func otherAddr(o *Options) { o.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "192.0.2.99"}} }

func newMidRollout(t *testing.T, on, off []string) *midRollout {
	t.Helper()
	return newMidRolloutOf(t, on, off, func(a *rolloutEnv) { a.zone(t, "rolling.example") })
}

// newMidRolloutOf is newMidRollout with change as what rolls out.
func newMidRolloutOf(t *testing.T, on, off []string, change func(*rolloutEnv)) *midRollout {
	t.Helper()
	m := &midRollout{st: store.NewMemory(), file: filepath.Join(t.TempDir(), "rollout.json"), on: on, off: off}
	t.Cleanup(func() { m.st.Close() })
	a := newRolloutEnv(t, m.st, m.withFile)
	z := a.zone(t, "example.com")
	m.zone = z.ID
	id, _ := a.tunnel(t, "office", "")
	if _, err := a.svc.RotateTunnelSecretGrace(context.Background(), id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	m.stable = a.publish(t).Rev
	for _, e := range slices.Concat(on, off) {
		a.report(t, e, cohortOf(e), m.stable)
	}
	a.tick()
	a.wantPhase(t, rollout.PhaseComplete, m.stable)
	change(a)
	cfg := a.publish(t)
	m.rev, m.digest = cfg.Rev, cfg.Digest
	if a.state().Phase == rollout.PhaseHeld {
		if _, err := a.svc.ApproveRollout(context.Background(), m.rev); err != nil {
			t.Fatal(err)
		}
	}
	a.tick()
	a.wantPhase(t, rollout.PhaseRolling, m.rev)
	return m
}

func (m *midRollout) withFile(o *Options) { o.RolloutStateFile = m.file }

// restart starts another control plane on the store and the state file,
// with the edges reporting what they run.
func (m *midRollout) restart(t *testing.T, mod ...func(*Options)) *rolloutEnv {
	t.Helper()
	b := m.newProcess(t, mod...)
	m.begin(t, b)
	return b
}

func (m *midRollout) newProcess(t *testing.T, mod ...func(*Options)) *rolloutEnv {
	t.Helper()
	b := newRolloutEnv(t, m.st, append([]func(*Options){m.withFile}, mod...)...)
	b.clk.Advance(48 * time.Hour) // what the clock alone changes is no change
	return b
}

// begin reports the edges to b and starts it.
func (m *midRollout) begin(t *testing.T, b *rolloutEnv) {
	t.Helper()
	for _, e := range m.on {
		b.report(t, e, cohortOf(e), m.rev)
	}
	for _, e := range m.off {
		b.report(t, e, cohortOf(e), m.stable)
	}
	b.start(t)
	b.endRound()
	b.tick()
}

// A restart with the same flags while a revision rolls publishes the same
// content under the same number.
func TestRestartMidRolloutSameFlags(t *testing.T) {
	for name, m := range map[string]*midRollout{
		"canary only": newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"}),
		"every edge":  newMidRollout(t, []string{"edge-canary"}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			b := m.restart(t)
			if cur := b.hub.Current(); cur.Rev != m.rev || uint64(m.st.Rev()) != m.rev {
				t.Fatalf("published rev %d (store %d), want %d again", cur.Rev, m.st.Rev(), m.rev)
			}
			if l := platformLines(t, b.svc); l != nil {
				t.Fatalf("status lines %q", l)
			}
		})
	}
}

// A restart with another flag while a revision rolls: edges may run that
// revision as compiled before, and never fetch its number again. So the new
// content takes a new number and is staged against the saved stable revision.
func TestRestartMidRolloutChangedFlag(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t, otherAddr)
	next := b.hub.Current()
	if next.Rev != m.rev+1 || next.Platform.EdgeAddrs[0].IP != "192.0.2.99" || len(next.Zones) != 3 {
		t.Fatalf("published rev %d with %d zones and edge addresses %v, want rev %d with 3 and the new address",
			next.Rev, len(next.Zones), next.Platform.EdgeAddrs, m.rev+1)
	}
	if s := b.wantPhase(t, rollout.PhaseRolling, next.Rev); s.Stable != m.stable || s.Lane != rollout.LaneNormal || !s.StableKnown {
		t.Fatalf("rollout %+v, want the normal lane from stable %d", s, m.stable)
	}
	b.wantOnlyCanary(t, next.Rev, "edge-canary", "edge-1", "edge-2")
	walkRollout(t, b, next.Rev)
	if l := platformLines(t, b.svc); l != nil {
		t.Fatalf("status lines %q", l)
	}
	// Nothing changes at the next restart.
	m.on, m.off, m.rev, m.stable = []string{"edge-canary", "edge-1", "edge-2"}, nil, next.Rev, next.Rev
	if c := m.restart(t, otherAddr); c.hub.Current().Rev != next.Rev || platformLines(t, c.svc) != nil {
		t.Fatalf("the next restart publishes rev %d, lines %q", c.hub.Current().Rev, platformLines(t, c.svc))
	}
}

// When most edges run the rolling revision, a control plane with other
// flags does not know what they run. The revision with its own content has
// the same data: it is staged, never sent to all at once, and so is a write
// that comes before the stable revision is decided.
func TestRestartMidRolloutChangedFlagMostEdges(t *testing.T) {
	for _, digests := range []bool{false, true} { // edges of an older build report none
		m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
		ran := m.digest
		if !digests {
			ran = ""
		}
		var next *edgeconfig.Config
		for range 2 { // another restart with the same flags changes nothing
			b := m.newProcess(t, otherAddr)
			for _, id := range m.on {
				b.say(t, id, m.rev, ran)
			}
			b.start(t)
			b.endRound()
			b.tick()
			next = b.hub.Current()
			if next.Rev != m.rev+1 || next.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
				t.Fatalf("published rev %d with edge addresses %v", next.Rev, next.Platform.EdgeAddrs)
			}
			if s := b.wantPhase(t, rollout.PhaseRolling, next.Rev); s.Stable != m.rev || s.StableKnown || s.Lane != rollout.LaneNormal || s.StageName != "canary" {
				t.Fatalf("rollout %+v, want the canary stage from stable %d, whose content is not known", s, m.rev)
			}
			b.wantOnlyCanary(t, next.Rev, "edge-canary", "edge-1", "edge-2")
		}
		// The canary runs it, and the control plane restarts before the bake
		// ends, with yet another flag: the state file knows this one as well.
		c := m.newProcess(t, func(o *Options) { o.Platform.ProxiedTTL = 60 })
		if digests {
			c.say(t, "edge-canary", next.Rev, next.Digest)
		} else {
			c.say(t, "edge-canary", next.Rev, "")
		}
		c.say(t, "edge-1", m.rev, ran)
		c.say(t, "edge-2", m.rev, ran)
		c.start(t)
		if cur := c.hub.Current(); cur.Rev != next.Rev+1 || cur.Platform.ProxiedTTL != 60 {
			t.Fatalf("published rev %d with TTL %d, want rev %d with 60", cur.Rev, cur.Platform.ProxiedTTL, next.Rev+1)
		}
	}

	m := newMidRollout(t, []string{"edge-canary", "edge-1"}, nil)
	b := m.newProcess(t, otherAddr)
	b.report(t, "edge-canary", rollout.CohortCanary, m.rev)
	b.report(t, "edge-1", "", m.rev)
	b.start(t)
	b.zone(t, "next.example")
	write := b.publish(t)
	b.endRound()
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, write.Rev)
	b.wantOnlyCanary(t, write.Rev, "edge-canary", "edge-1")
}

// The revision that took a new number is compared with the last saved config
// and with this control plane's own compile of what the edges run: what a
// flag or a build changes much is held, and so is what was written since.
func TestRestartMidRolloutGuarded(t *testing.T) {
	ctx := context.Background()
	bulk := func(a *rolloutEnv) {
		for i := range 40 {
			a.zone(t, fmt.Sprintf("bulk%d.example", i))
		}
	}
	for name, change := range map[string]func(*testing.T, *rolloutEnv){
		"build": func(t *testing.T, b *rolloutEnv) {
			big := *b.svc.rollout.saved
			for range 500 {
				big.Zones = append(slices.Clone(big.Zones), big.Zones[0])
			}
			b.svc.rollout.saved = &big
		},
		"write": func(t *testing.T, b *rolloutEnv) {
			zones, err := b.svc.ListZones(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, z := range zones {
				if strings.HasPrefix(z.Name, "bulk") {
					if _, err := b.svc.DeleteZone(ctx, z.ID, 0); err != nil {
						t.Fatal(err)
					}
				}
			}
			b.publish(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMidRolloutOf(t, []string{"edge-canary", "edge-1"}, nil, bulk)
			b := m.newProcess(t, otherAddr)
			b.report(t, "edge-canary", rollout.CohortCanary, m.rev)
			b.report(t, "edge-1", "", m.rev)
			b.start(t)
			change(t, b)
			b.endRound()
			b.tick()
			s := b.wantPhase(t, rollout.PhaseHeld, b.hub.Current().Rev)
			if len(s.Held) == 0 || s.Held[0].Rule != rollout.RuleShrink || s.StableKnown {
				t.Fatalf("held for %+v", s.Held)
			}
		})
	}
}

// Edges cannot go back to a stable revision whose config is not known: they
// keep a halted candidate. The halt then outlives restarts although the
// edges run what was halted, and what comes next waits for an approval.
func TestRestartAfterHaltOfRenumbered(t *testing.T) {
	for name, mod := range map[string]func(*Options){"same flags": otherAddr, "another flag": func(o *Options) { o.Platform.ProxiedTTL = 60 }} {
		t.Run(name, func(t *testing.T) {
			m := newMidRollout(t, []string{"edge-canary", "edge-1"}, nil)
			a := m.restart(t, otherAddr)
			m.rev++
			for a.targets()[m.rev] != 2 {
				a.wantPhase(t, rollout.PhaseRolling, m.rev)
				a.applyTargets(t)
				a.tick()
				a.clk.Advance(rollout.DefaultPlan(rollout.LaneNormal)[0].Bake)
				a.tick()
			}
			a.applyTargets(t)
			if _, err := a.svc.AbortRollout(context.Background(), m.rev); err != nil {
				t.Fatal(err)
			}
			if tg := a.targets(); tg[0] != 2 {
				t.Fatalf("targets %v after the abort", tg)
			}
			b := m.restart(t, mod)
			b.report(t, "edge-2", "", 0)
			b.tick()
			if tg := b.targets(); tg[0] != 3 || b.state().StableKnown {
				t.Fatalf("targets %v, state %+v", tg, b.state())
			}
			b.zone(t, "next.example")
			next := b.publish(t)
			if s := b.wantPhase(t, rollout.PhaseHeld, next.Rev); !strings.Contains(s.Held[0].Message, "halted") {
				t.Fatalf("held for %+v", s.Held)
			}
			if f, _, err := readRolloutFile(m.file); err != nil || f.Halted == nil || f.Halted.Rev != m.rev {
				t.Fatalf("the state file: %v, halted %+v, want %d", err, f.Halted, m.rev)
			}
		})
	}
}

// Further restarts before the new number is stable know that it has the data
// of the one the edges run, if the state file was usable. Otherwise a halt
// may have been lost, and edges that disagree hold the rollout.
func TestRestartWhileRenumberedRolls(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
	first := m.restart(t, otherAddr).hub.Current().Rev
	if first != m.rev+1 {
		t.Fatalf("published rev %d, want %d", first, m.rev+1)
	}
	all := []string{"edge-canary", "edge-1", "edge-2"}
	b := m.restart(t, otherAddr) // no edge runs the new number yet
	b.wantPhase(t, rollout.PhaseRolling, first)
	b.wantOnlyCanary(t, first, all...)
	canary := func(mod func(*Options), rev uint64) *rolloutEnv {
		c := m.newProcess(t, mod)
		c.report(t, "edge-canary", rollout.CohortCanary, rev)
		c.report(t, "edge-1", "", m.rev)
		c.report(t, "edge-2", "", m.rev)
		c.start(t)
		c.endRound()
		c.tick()
		return c
	}
	c := canary(otherAddr, first)
	c.wantPhase(t, rollout.PhaseRolling, first)
	c.wantOnlyCanary(t, first, all...)
	d := canary(func(o *Options) { o.Platform.ProxiedTTL = 60 }, first)
	d.wantPhase(t, rollout.PhaseRolling, first+1)
	d.wantOnlyCanary(t, first+1, all...)
	walkRollout(t, d, first+1)

	// Other data is held: an edge still on the saved revision, or a write
	// after the one that took the new number.
	m = newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, []string{"edge-3"})
	first = m.restart(t, otherAddr).hub.Current().Rev
	m.on, m.off = []string{"edge-1", "edge-2"}, []string{"edge-3"}
	c = m.newProcess(t, otherAddr)
	c.report(t, "edge-canary", rollout.CohortCanary, first)
	m.begin(t, c)
	if s := c.wantPhase(t, rollout.PhaseHeld, first); s.Stable != m.rev || !strings.Contains(s.Held[0].Message, "different revisions") {
		t.Fatalf("stable %d, held for %+v", s.Stable, s.Held)
	}
	m = newMidRollout(t, []string{"edge-canary", "edge-1"}, nil)
	b = m.restart(t, otherAddr)
	b.zone(t, "since.example")
	since := b.publish(t).Rev
	c = m.restart(t, otherAddr)
	if s := c.wantPhase(t, rollout.PhaseHeld, since); s.Stable != m.rev || s.StableKnown {
		t.Fatalf("state %+v", s)
	}

	// Without the state file, a halt may be lost.
	m = newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
	m.file = filepath.Join(t.TempDir(), "other.json")
	first = m.restart(t).hub.Current().Rev
	e := canary(func(*Options) {}, first)
	if s := e.wantPhase(t, rollout.PhaseHeld, first+1); !strings.Contains(s.Held[0].Message, "different revisions") {
		t.Fatalf("held for %+v", s.Held)
	}
}

// restoredStore is a store put back from a backup taken before the last
// changes, which the edges run.
type restoredStore struct {
	midRollout
	path  string
	edges []*keepingEdge
	saved []byte // the state file of the time of the backup
}

// keepingEdge fetches what it is served unless it runs that number already.
type keepingEdge struct {
	id   string
	away bool
	cfg  *edgeconfig.Config
	// status, if not nil, adds to what the edge reports.
	status func(*configsync.Status)
}

func (m *restoredStore) sync(t *testing.T, e *rolloutEnv) {
	t.Helper()
	for _, f := range m.edges {
		if f.away {
			continue
		}
		if target, _ := e.svc.RolloutTarget(f.id, cohortOf(f.id)); target != 0 && (f.cfg == nil || target != f.cfg.Rev) {
			f.cfg = e.hub.Retained(configsync.Version{Epoch: m.st.Epoch(), Rev: target})
		}
		st := configsync.Status{EdgeID: f.id, Cohort: cohortOf(f.id)}
		if f.cfg != nil {
			st.Applied, st.AppliedDigest = configsync.Of(f.cfg), f.cfg.Digest
		}
		if f.status != nil {
			f.status(&st)
		}
		if err := e.hub.Report(context.Background(), st); err != nil {
			t.Fatal(err)
		}
	}
}

func (m *restoredStore) open(t *testing.T) {
	t.Helper()
	var err error
	if m.st, err = store.OpenFile(m.path); err != nil {
		t.Fatal(err)
	}
	st := m.st
	t.Cleanup(func() { st.Close() })
}

func newRestoredStore(t *testing.T, behind int) *restoredStore {
	t.Helper()
	dir := t.TempDir()
	m := &restoredStore{path: filepath.Join(dir, "store.json"), midRollout: midRollout{file: filepath.Join(dir, "rollout.json")}}
	for _, id := range []string{"edge-canary", "edge-1", "edge-2"} {
		m.edges = append(m.edges, &keepingEdge{id: id})
	}
	m.open(t)
	a := newRolloutEnv(t, m.st, m.withFile)
	a.zone(t, "example.com")
	id, _ := a.tunnel(t, "office", "")
	if _, err := a.svc.RotateTunnelSecretGrace(context.Background(), id, 0, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	m.stable = a.publish(t).Rev
	m.settle(t, a, 0)
	backup, err := os.ReadFile(m.path)
	if err != nil {
		t.Fatal(err)
	}
	if m.saved, err = os.ReadFile(m.file); err != nil {
		t.Fatal(err)
	}
	for i := range behind {
		a.zone(t, fmt.Sprintf("undone%d.example", i))
	}
	m.rev = a.publish(t).Rev
	m.settle(t, a, 0)
	m.st.Close()
	if err := os.WriteFile(m.path, backup, 0o600); err != nil {
		t.Fatal(err)
	}
	m.open(t)
	return m
}

// settle walks e to the end of its rollouts, with at most the given number
// of approvals, and checks that every edge runs the store's data.
func (m *restoredStore) settle(t *testing.T, e *rolloutEnv, approvals int) {
	t.Helper()
	ctx := context.Background()
	for range 40 {
		m.sync(t, e)
		e.svc.publish(ctx) // the publisher would: a tick may take a number
		e.tick()
		switch s := e.state(); {
		case approvals > 0 && s.SeedHold != "":
			approvals--
			if _, err := e.svc.ApproveRollout(ctx, s.Latest); err != nil {
				t.Fatal(err)
			}
		case approvals > 0 && s.Phase == rollout.PhaseHeld:
			approvals--
			if _, err := e.svc.ApproveRollout(ctx, s.Candidate); err != nil {
				t.Fatal(err)
			}
		}
		m.sync(t, e)
		e.clk.Advance(rollout.DefaultPlan(rollout.LaneNormal)[0].Bake)
	}
	m.sync(t, e)
	in, err := e.svc.loadInput(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]string, len(in.Zones))
	for i, z := range in.Zones {
		want[i] = z.Name
	}
	slices.Sort(want)
	for _, f := range m.edges {
		if f.away || f.cfg == nil {
			continue
		}
		var got []string
		for _, z := range f.cfg.Zones {
			if z.Name != "platform.test" { // compiled in, not in the store
				got = append(got, z.Name)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || f.cfg.Digest != e.hub.Current().Digest {
			t.Errorf("%s runs %d with zones %v, want the store's %v; %+v", f.id, f.cfg.Rev, got, want, e.state().State)
		}
	}
}

func (m *restoredStore) start(t *testing.T, mod ...func(*Options)) *rolloutEnv {
	t.Helper()
	b := m.newProcess(t, mod...)
	m.sync(t, b)
	b.start(t)
	b.endRound()
	b.tick()
	b.svc.publish(context.Background())
	b.tick()
	return b
}

// A store restored from a backup counts again through numbers that edges run
// already, and an edge never fetches a number that it runs. So the store
// skips them, and its data rolls out as a change like any other.
func TestRestartStoreRestored(t *testing.T) {
	ctx := context.Background()
	lose := func(t *testing.T, m *restoredStore) {
		if err := os.Remove(m.file); err != nil {
			t.Fatal(err)
		}
	}
	restore := func(t *testing.T, m *restoredStore) {
		if err := os.WriteFile(m.file, m.saved, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(*testing.T, *restoredStore) {}
	immediate := func(o *Options) { o.RolloutLane = rollout.LaneImmediate }
	for _, behind := range []int{1, 2, 3} {
		for _, c := range []struct {
			name  string
			file  func(*testing.T, *restoredStore)
			known bool
		}{{"file kept", keep, true}, {"file lost", lose, false}, {"file restored", restore, false}} {
			t.Run(fmt.Sprintf("%d behind, %s", behind, c.name), func(t *testing.T) {
				m := newRestoredStore(t, behind)
				c.file(t, m)
				approvals := 1
				for range 2 { // the second start finds what the first one left
					b := m.start(t)
					if latest := uint64(m.st.Rev()); b.svc.recompiledFrom(ctx, latest) <= m.rev {
						t.Fatalf("revision %d is said to have the data of %d, which is what the edges run", latest, b.svc.recompiledFrom(ctx, latest))
					}
					s := b.state()
					if s.Stable != m.rev || s.StableKnown != c.known || s.Candidate <= m.rev || s.SeedHold != "" {
						t.Fatalf("state %+v, want the edges' %d as the stable revision and a later candidate", s, m.rev)
					}
					if c.known {
						approvals = 0
						if s.Phase != rollout.PhaseRolling {
							t.Fatalf("state %+v, want the store's data to roll out in stages", s)
						}
					} else if s.Phase != rollout.PhaseHeld {
						t.Fatalf("state %+v, want a hold: nothing tells what the edges run", s)
					}
				}
				b := m.start(t)
				b.zone(t, "write.example")
				m.settle(t, b, 2*approvals)
				rev := m.st.Rev()
				m.settle(t, m.start(t), 0)
				if m.st.Rev() != rev {
					t.Errorf("the next start took revision %d", m.st.Rev())
				}
			})
			t.Run(fmt.Sprintf("%d behind, %s, immediate lane", behind, c.name), func(t *testing.T) {
				m := newRestoredStore(t, behind)
				c.file(t, m)
				m.settle(t, m.start(t, immediate), 0)
			})
			// The canary alone ran the undone change and is away until the
			// numbers have been passed or taken again.
			t.Run(fmt.Sprintf("%d behind, %s, canary away", behind, c.name), func(t *testing.T) {
				m := newRestoredStore(t, behind)
				c.file(t, m)
				first := m.edges[0].cfg
				m.edges[0].away = true
				for _, f := range m.edges[1:] {
					f.cfg = nil // new edges
				}
				b := m.start(t)
				m.settle(t, b, 1)
				for i := 0; uint64(m.st.Rev()) < first.Rev; i++ {
					b.zone(t, fmt.Sprintf("write%d.example", i))
				}
				m.settle(t, b, 0)
				m.edges[0].away = false
				m.settle(t, b, 0)
				if m.edges[0].cfg == first {
					t.Errorf("the canary kept %d", first.Rev)
				}
				rev := m.st.Rev()
				m.settle(t, b, 0)
				if m.st.Rev() != rev {
					t.Errorf("revisions are taken without end: %d, then %d", rev, m.st.Rev())
				}
			})
		}
	}
}

// The state file tells of every number in use: they are skipped before the
// first publish, also the one that was rolling.
func TestRestartStoreRestoredSkipsAtStart(t *testing.T) {
	m := newRestoredStore(t, 1)
	f, _, err := readRolloutFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	f.Proposed = &rolloutProposed{Rev: m.rev + 2, Digest: "x", Compiled: time.Now()}
	if err := writeRolloutFile(m.file, f); err != nil {
		t.Fatal(err)
	}
	b := m.newProcess(t)
	b.start(t)
	if got := uint64(m.st.Rev()); got != m.rev+3 || b.hub.Current().Rev != got {
		t.Fatalf("the start left the store at %d and published %d, want %d", got, b.hub.Current().Rev, m.rev+3)
	}
	m.sync(t, b)
	b.endRound()
	m.settle(t, b, 0)
}

// A revision that was halted and that the edges run all the same is shown.
func TestRestartHaltShown(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, []string{"edge-3"})
	a := m.restart(t)
	if _, err := a.svc.AbortRollout(context.Background(), m.rev); err != nil {
		t.Fatal(err)
	}
	if s := a.state(); s.Halt == "" || s.StickyHalt != "" {
		t.Fatalf("halted: %+v", s)
	}
	m.off = nil // edge-3 is gone
	b := m.restart(t)
	if s := b.state(); s.Phase != rollout.PhaseComplete || s.StableKnown || s.Halt != "" || !strings.Contains(s.StickyHalt, fmt.Sprintf("revision %d was halted", m.rev)) {
		t.Fatalf("after a restart: %+v", s)
	}
}

// A state file that one start could not use is not used by a later one
// either: what was published in between is not in it.
func TestRestartUnusableFileSetAside(t *testing.T) {
	keys := func(n byte) func(*Options) {
		return func(o *Options) {
			o.SigningKeys = []ed25519.PrivateKey{ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize))}
		}
	}
	m := &midRollout{st: store.NewMemory(), file: filepath.Join(t.TempDir(), "rollout.json")}
	t.Cleanup(func() { m.st.Close() })
	a := newRolloutEnv(t, m.st, m.withFile, keys(1))
	a.zone(t, "example.com")
	m.rev = a.publish(t).Rev
	m.on = []string{"edge-canary", "edge-1", "edge-2"}
	for _, e := range m.on {
		a.report(t, e, cohortOf(e), m.rev)
	}
	a.tick()
	a.wantPhase(t, rollout.PhaseComplete, m.rev)

	b := m.restart(t, keys(2), otherAddr)
	next := b.hub.Current().Rev
	b.wantPhase(t, rollout.PhaseRolling, next)
	if _, err := os.Stat(m.file + ".unusable"); err != nil || next != m.rev+1 {
		t.Fatalf("published rev %d; the old file: %v", next, err)
	}
	// Back to the first command line, with the canary on what b published.
	c := m.newProcess(t, keys(1))
	c.report(t, "edge-canary", rollout.CohortCanary, next)
	c.report(t, "edge-1", "", m.rev)
	c.report(t, "edge-2", "", m.rev)
	c.start(t)
	c.endRound()
	c.tick()
	if cur := c.hub.Current(); cur.Rev != next+1 || cur.Platform.EdgeAddrs[0].IP == "192.0.2.99" {
		t.Fatalf("published rev %d with edge addresses %v, want rev %d with the old one", cur.Rev, cur.Platform.EdgeAddrs, next+1)
	}
	c.wantPhase(t, rollout.PhaseHeld, next+1)
}

// Publishing HSTS changes the content like any flag. When the start itself
// publishes it for the first time, no write is waited for: the log says so
// once, while browsers do not have the policy yet.
func TestRestartMidRolloutZoneHSTS(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	var logs hstsLog
	logTo := func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) }
	b := m.restart(t, hstsOn, logTo)
	if cur := b.hub.Current(); cur.Rev != m.rev {
		t.Fatalf("no zone enables HSTS, but the flag took revision %d", cur.Rev)
	}
	if strings.Contains(logs.String(), "zone hsts") {
		t.Fatalf("no zone enables HSTS, but logged:\n%s", logs.String())
	}
	m = newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	a := m.restart(t)
	if _, _, err := a.svc.UpdateZoneSettings(context.Background(), m.zone,
		*hstsSettings(model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge}, true), 0); err != nil {
		t.Fatal(err)
	}
	walkRollout(t, a, m.rev)
	hsts := a.publish(t)
	a.tick()
	a.wantPhase(t, rollout.PhaseRolling, hsts.Rev)
	m.stable, m.rev = m.rev, hsts.Rev
	if cur := m.restart(t, hstsOn, logTo).hub.Current(); cur.Rev != hsts.Rev+1 || hstsZones(cur) != 1 {
		t.Fatalf("published rev %d with %d HSTS zones, want rev %d with 1", cur.Rev, hstsZones(cur), hsts.Rev+1)
	}
	want := fmt.Sprintf(`level=WARN msg="zone hsts: 1 zones enable HSTS and the edges may not have it yet: the rollout of rev %d, `+
		`which this start published, sends it to the edges, and browsers that receive a policy keep it for its max_age`, hsts.Rev+1)
	if l := logs.String(); strings.Count(l, "zone hsts") != 1 || !strings.Contains(l, want) || !strings.Contains(l, "zones_enabled=1") {
		t.Fatalf("logged:\n%s\nwant one line with %q and the counts", l, want)
	}
}

// A revision that waited behind the rolling one reached no edge: it needs
// no other number.
func TestRestartMidRolloutDeferred(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	a := m.restart(t)
	a.zone(t, "deferred.example")
	last := a.publish(t)
	if s := a.state(); s.Deferred != last.Rev {
		t.Fatalf("test bug: deferred %d, want %d", s.Deferred, last.Rev)
	}
	b := m.restart(t, otherAddr)
	if cur := b.hub.Current(); cur.Rev != last.Rev || cur.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
		t.Fatalf("published rev %d with edge addresses %v, want rev %d with the new one", cur.Rev, cur.Platform.EdgeAddrs, last.Rev)
	}
}

// Without a usable state file, or with one that a build that does not record
// the proposed revision wrote during a rollout, nothing tells how the edges'
// revision was compiled. What this control plane compiles takes a new number,
// once, and is staged.
func TestRestartUntoldContent(t *testing.T) {
	ctx := context.Background()
	endGrace := func(t *testing.T, e *rolloutEnv) { // restampTunnels takes a new revision for a tunnel with one
		t.Helper()
		tunnels, err := e.svc.ListTunnels(ctx)
		if err != nil || len(tunnels) != 1 {
			t.Fatal(err, len(tunnels))
		}
		if _, err := e.svc.RotateTunnelSecretGrace(ctx, tunnels[0].ID, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, spoil := range map[string]func(*testing.T, *midRollout){
		"no file":     func(t *testing.T, m *midRollout) { m.file = filepath.Join(t.TempDir(), "other.json") },
		"older build": func(t *testing.T, m *midRollout) { asOlderBuild(t, newEnv(t).svc, m.file, false) },
	} {
		t.Run(name, func(t *testing.T) {
			m := newMidRollout(t, []string{"edge-canary", "edge-1", "edge-2"}, nil)
			a := m.newProcess(t)
			endGrace(t, a)
			m.begin(t, a)
			m.rev = a.publish(t).Rev
			spoil(t, m)
			b := m.restart(t, otherAddr)
			next := b.hub.Current()
			if next.Rev != m.rev+1 || next.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
				t.Fatalf("published rev %d with edge addresses %v, want rev %d with the new one", next.Rev, next.Platform.EdgeAddrs, m.rev+1)
			}
			b.wantPhase(t, rollout.PhaseRolling, next.Rev)
			b.wantOnlyCanary(t, next.Rev, "edge-canary", "edge-1", "edge-2")
			walkRollout(t, b, next.Rev)
			m.rev = next.Rev
			if c := m.restart(t, otherAddr); c.hub.Current().Rev != next.Rev || uint64(m.st.Rev()) != next.Rev {
				t.Fatalf("the next start published rev %d (store %d), want %d again", c.hub.Current().Rev, m.st.Rev(), next.Rev)
			}
		})
	}
	// A tunnel with a grace is published again by the same start, which gives
	// the revision the new number.
	grace := func(a *rolloutEnv) {
		id, _ := a.tunnel(t, "lab", "")
		if _, err := a.svc.RotateTunnelSecretGrace(context.Background(), id, 0, 7*24*time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("no file, tunnel grace", func(t *testing.T) {
		m := newMidRolloutOf(t, []string{"edge-canary", "edge-1", "edge-2"}, nil, grace)
		m.file = filepath.Join(t.TempDir(), "other.json")
		b := m.restart(t, otherAddr)
		if next := b.hub.Current().Rev; next != m.rev+1 || uint64(m.st.Rev()) != next {
			t.Fatalf("published rev %d (store %d), want %d", next, m.st.Rev(), m.rev+1)
		}
		b.wantPhase(t, rollout.PhaseRolling, m.rev+1)
		b.wantOnlyCanary(t, m.rev+1, "edge-canary", "edge-1", "edge-2")
	})
	// The next start knows that, too.
	t.Run("older build, tunnel grace, twice", func(t *testing.T) {
		m := newMidRolloutOf(t, []string{"edge-canary", "edge-1", "edge-2"}, nil, grace)
		asOlderBuild(t, newEnv(t).svc, m.file, false)
		for range 2 {
			b := m.restart(t)
			if f, _, err := readRolloutFile(m.file); err != nil || f.Compiler != rolloutFileCompiler {
				t.Fatalf("the state file: %+v, %v", f, err)
			}
			b.wantPhase(t, rollout.PhaseRolling, m.rev+1)
			b.wantOnlyCanary(t, m.rev+1, "edge-canary", "edge-1", "edge-2")
		}
	})
	// An older build's file with the latest revision as the stable one tells
	// how it was compiled.
	t.Run("older build, stable", func(t *testing.T) {
		m := newMidRollout(t, []string{"edge-canary"}, nil)
		a := m.restart(t)
		walkRollout(t, a, m.rev)
		endGrace(t, a)
		m.rev = a.publish(t).Rev
		walkRollout(t, a, m.rev)
		asOlderBuild(t, a.svc, m.file, false)
		b := m.restart(t, otherAddr)
		if cur, l := b.hub.Current(), platformLines(t, b.svc); cur.Rev != m.rev || uint64(m.st.Rev()) != m.rev || len(l) != 1 {
			t.Fatalf("published rev %d (store %d), want %d and a line about the flag: %q", cur.Rev, m.st.Rev(), m.rev, l)
		}
	})
	t.Run("no state file configured", func(t *testing.T) {
		m := newMidRollout(t, []string{"edge-canary"}, nil)
		m.file = ""
		if cur := m.restart(t).hub.Current(); cur.Rev != m.rev {
			t.Fatalf("published rev %d, want %d again", cur.Rev, m.rev)
		}
	})
}

// When the new revision cannot be stored, the old number is not published
// with other content. The state file is left as it is, so the next start
// tries again, as the rollout loop does; a write that succeeds publishes
// under its own number.
func TestRestartMidRolloutRenumberFails(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.newProcess(t, otherAddr)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	m.begin(t, b)
	b.svc.publish(context.Background())
	st, err := b.svc.ConfigStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cur := b.hub.Current(); cur.Rev != m.stable || !strings.Contains(st.LastError, "a new revision for that could not be stored") {
		t.Fatalf("published rev %d, last error %q; want the saved %d and the reason", cur.Rev, st.LastError, m.stable)
	}
	if f, _, err := readRolloutFile(m.file); err != nil || f.Proposed == nil || f.Proposed.Digest != m.digest {
		t.Fatalf("the state file: %v, proposed %+v; want rev %d digest %s", err, f.Proposed, m.rev, m.digest)
	}
	b.svc.store = m.st
	c := m.restart(t, otherAddr)
	if cur := c.hub.Current(); cur.Rev != m.rev+1 || cur.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
		t.Fatalf("the next start published rev %d, want %d", cur.Rev, m.rev+1)
	}
	b.zone(t, "later.example") // the first process goes on, its store works again
	if cur := b.publish(t); cur.Rev != uint64(m.st.Rev()) || cur.Rev <= m.rev+1 {
		t.Fatalf("a write after the failure published rev %d, store %d", cur.Rev, m.st.Rev())
	}
	if st, err = b.svc.ConfigStatus(context.Background()); err != nil || st.LastError != "" {
		t.Fatalf("last error %q, %v", st.LastError, err)
	}

	// Without a write the rollout loop tries again.
	m = newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b = m.newProcess(t, otherAddr)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	m.begin(t, b)
	b.svc.store = m.st
	b.tick()
	if cur := b.publish(t); cur.Rev != m.rev+1 || uint64(m.st.Rev()) != m.rev+1 {
		t.Fatalf("published rev %d, store %d, want %d", cur.Rev, m.st.Rev(), m.rev+1)
	}
	b.tick()
	b.wantPhase(t, rollout.PhaseRolling, m.rev+1)
	if got := uint64(m.st.Rev()); got != m.rev+1 {
		t.Fatalf("the loop took one more revision: %d", got)
	}

	// Most edges run the revision: that write is staged like the renumbered
	// revision would have been.
	m = newMidRollout(t, []string{"edge-canary", "edge-1"}, nil)
	b = m.newProcess(t, otherAddr)
	b.svc.store = failingStore{m.st, fs.ErrPermission}
	m.begin(t, b)
	b.svc.store = m.st
	b.zone(t, "later.example")
	next := b.publish(t).Rev
	b.wantPhase(t, rollout.PhaseRolling, next)
	b.wantOnlyCanary(t, next, "edge-canary", "edge-1")
}

// Nothing is saved before the first publish of a start: a stop before it
// leaves what the file says to the next start.
func TestRestartTickBeforePublish(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, nil)
	immediate := func(o *Options) { o.RolloutLane = rollout.LaneImmediate }
	b := m.newProcess(t, otherAddr, immediate)
	b.svc.rolloutStart()
	b.tick()
	if f, _, err := readRolloutFile(m.file); err != nil || f.Proposed == nil || f.Proposed.Rev != m.rev {
		t.Fatalf("after a tick before the first publish: %v, proposed %+v", err, f.Proposed)
	}
	c := m.restart(t, otherAddr, immediate)
	if cur := c.hub.Current(); cur.Rev != m.rev+1 {
		t.Fatalf("published rev %d, want %d", cur.Rev, m.rev+1)
	}
	c.applyTargets(t)
	c.tick()
	if f, _, err := readRolloutFile(m.file); err != nil || f.Stable != m.rev+1 {
		t.Fatalf("after the publish: %v, stable %d, want %d", err, f.Stable, m.rev+1)
	}
}

// The state file names the proposed revision with the content edges may
// run, and only one newer than the stable one.
func TestRolloutFileProposed(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1"})
	f, _, err := readRolloutFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	if p := f.Proposed; p == nil || f.Stable != m.stable || p.Rev != m.rev || p.Digest != m.digest || p.Compiled.IsZero() {
		t.Fatalf("stable %d, proposed %+v; want %d and rev %d digest %s", f.Stable, p, m.stable, m.rev, m.digest)
	}
	a := m.restart(t)
	walkRollout(t, a, m.rev)
	if f, _, err = readRolloutFile(m.file); err != nil || f.Stable != m.rev || f.Proposed != nil {
		t.Fatalf("once it is stable: %v, stable %d, proposed %+v", err, f.Stable, f.Proposed)
	}
	f.Proposed = &rolloutProposed{Rev: f.Stable, Digest: m.digest}
	if err := writeRolloutFile(m.file, f); err != nil {
		t.Fatal(err)
	}
	if _, _, err := readRolloutFile(m.file); err == nil || !strings.Contains(err.Error(), "proposed revision is not newer") {
		t.Fatalf("a proposed revision that is not newer than the stable one: %v", err)
	}
}

// Flags with which the store does not compile publish nothing. The revision
// takes a new number all the same: the state file no longer names it when
// the next start, with flags that work, compiles it.
func TestRestartMidRolloutCompileError(t *testing.T) {
	m := newMidRollout(t, []string{"edge-canary"}, []string{"edge-1", "edge-2"})
	b := m.restart(t, func(o *Options) { o.Platform.Zone = "example.com" }) // a zone of the store
	if cur := b.hub.Current(); cur.Rev != m.stable || uint64(m.st.Rev()) != m.rev+1 {
		t.Fatalf("published rev %d, store %d; want the saved %d and %d", cur.Rev, m.st.Rev(), m.stable, m.rev+1)
	}
	if cur := m.restart(t, otherAddr).hub.Current(); cur.Rev != m.rev+1 || cur.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
		t.Fatalf("published rev %d with edge addresses %v, want rev %d with the new one", cur.Rev, cur.Platform.EdgeAddrs, m.rev+1)
	}
}
