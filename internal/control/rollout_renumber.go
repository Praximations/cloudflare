package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// A revision number stands for one content: an edge never fetches a number
// again that it runs. But what a revision compiles to depends on more than
// the store: on the platform parameters (flags) and on the build. A restart
// that changes either while the store's latest revision is still rolling
// would publish other content under a number that some edges run already.
// They would keep the old content for good, the control plane would take its
// own for what they run, and the guard would compare later changes with it.
//
// So the state file records the content of the last proposed revision
// (rolloutFile.Proposed). A control plane that compiles that revision
// differently, or that nothing tells how it was compiled, publishes under a
// new number (renumberLatest), which then takes the way of any change. The
// latest revision that is stable already is not concerned: a restart alone
// does not publish it again (platform_pending.go).

// recompiledItemID is the system item renumberLatest writes to take a new
// revision (recompiledItem). Only a later start reads it (recompiledFrom).
const recompiledItemID = "recompiled"

// rolloutProposed is the content of a revision that was proposed after the
// stable one, so that edges may run it.
type rolloutProposed struct {
	Rev    uint64 `json:"rev"`
	Digest string `json:"digest"`
	// Compiled is the time it was compiled as of (edgeconfig.Config.Generated).
	Compiled time.Time `json:"compiled"`
}

// compileAsOf compiles revision rev of the store's epoch again as of at, so
// that the result differs from an earlier compile only if a platform
// parameter or the build does. mod, if not nil, may change the input. ok is
// false when rev is not the store's latest revision.
func (s *Service) compileAsOf(ctx context.Context, epoch string, rev uint64, at time.Time, mod func(*compile.Input)) (cfg *edgeconfig.Config, ok bool, err error) {
	in, err := s.loadInput(ctx)
	if err != nil {
		return nil, false, err
	}
	if in.Epoch != epoch || uint64(in.Rev) != rev {
		return nil, false, nil
	}
	in.Now = at
	if mod != nil {
		mod(in)
	}
	cfg, err = compile.Compile(in)
	return cfg, true, err
}

// recompiledItem is what the system item recompiledItemID holds. The item's
// revision (Meta.ModRev) is the new number.
type recompiledItem struct {
	Rev uint64    `json:"rev"` // the first revision with the same data
	At  time.Time `json:"at"`
}

// renumbering is what renumberLatest found out. Edges that run a revision
// from from to to run the data of to, but as another control plane, or this
// one with other flags, may have compiled it. cfg is how this one compiles
// that data.
type renumbering struct {
	from, to uint64 // 0: no such revision
	cfg      *edgeconfig.Config
}

// renumberLatest runs at start, after the state file was loaded and before
// the first publish: if edges may run the store's latest revision with other
// content than this control plane compiles, or nothing says, it commits a new
// one. The same revision publishes the tunnels again that another build left
// incomplete (tunnel_restamp.go). If it cannot be stored, the latest one is
// not published at all (publish). Without a state file
// (Options.RolloutStateFile) nothing is known and nothing is written;
// `platform control` always has one.
//
// A state file that names a revision beyond the store's latest tells of a
// store restored from a backup: publish skips the numbers in use
// (passNumbersInUse), and the file's stable revision stays what edges run.
func (s *Service) renumberLatest(ctx context.Context) {
	r := s.rollout
	r.mu.Lock()
	rev, skip := r.startRev, r.file == ""
	r.mu.Unlock()
	if skip {
		return
	}
	if rev == 0 { // a new store: no other build compiled a revision of it
		r.otherCompiler.Store(false)
		return
	}
	why := s.compareLatest(ctx, rev)
	if s.renumber(ctx, rev, why, s.hub.Current()) != nil && why != "" {
		r.mu.Lock()
		r.renew, r.renewWhy = rev, why // the rollout loop tries again; publish reports it
		r.mu.Unlock()
	}
}

// maxRevSkip bounds how far beyond the store's latest revision a number may
// be that an edge names: an edge must not be able to use the numbers up.
const maxRevSkip = 1 << 20

// maxFileRev bounds the numbers a state file may name: beyond it, the file is
// damaged.
const maxFileRev = 1 << 52

// After an edge's report made the store skip numbers, the next report that
// does waits this long, twice as long each time, up to the maximum. A write
// that would take a number named meanwhile skips it at once.
const (
	minTurnWait = time.Minute
	maxTurnWait = time.Hour
)

// passNumbersInUse makes the store skip the numbers in use, if it has not
// passed them: an edge never fetches a number again that it runs, that its
// watchdog reverted or that did not load. What the store holds then rolls out
// as a change like any other.
func (s *Service) passNumbersInUse(ctx context.Context) error {
	r := s.rollout
	latest := uint64(s.store.Rev())
	r.mu.Lock()
	if r.heardAt < latest {
		s.takeHeardLocked() // the store writes, so it may be on its way there
	}
	inUse := r.inUse
	r.mu.Unlock()
	if inUse >= latest && inUse != 0 {
		if err := s.renumber(ctx, latest, fmt.Sprintf("edges know revisions up to %d that this store did not publish; was it restored from a backup?", inUse), s.hub.Current()); err != nil {
			return fmt.Errorf("control: edges know revisions up to %d that this store did not publish (was it restored from a backup?), and skipping those numbers failed: %w", inUse, err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.passed = max(r.passed, inUse)
	return nil
}

// noteReportsLocked notes the numbers in use that nothing told of before the
// edges' reports: an edge was away while the store was restored from a
// backup, or the state file was lost. That is a revision it runs, rejected or
// reverted beyond the store's latest, or the latest one with other content.
// While the stable revision is being decided it is any that came after the
// start, since no edge was offered one. The edge would keep what it runs for
// good, so the store skips the number (takeNumbers).
//
// Edges must not be able to keep the store writing: each has one turn per
// process, and the holder of a shared edge token, who chooses the edge IDs,
// finds the turns of all edges further and further apart. What is named
// between two turns is remembered (heard): it costs a revision only once the
// store writes, which would count up to it.
func (s *Service) noteReportsLocked(edges []configsync.EdgeState) {
	r, l := s.rollout, s.rollout.latest
	epoch, top := s.store.Epoch(), uint64(s.store.Rev())
	from := top
	if r.seeding {
		from = r.startRev
	}
	from = max(from, r.inUse)
	now, known := s.now(), r.inUse
	wait := now.Before(r.nextTurn)
	var skipped, tooFar edgeNames
	for _, e := range edges {
		if !e.Live || r.hadTurn[e.EdgeID] {
			continue
		}
		rev := highestNamed(e.Status, epoch)
		other := l != nil && l.Epoch == epoch && l.Rev == top && r.runsOther(e.Status, l)
		if other {
			rev = max(rev, top)
		} else if rev <= from {
			continue
		}
		what := fmt.Sprintf("revision %d, runs %d", rev, e.Applied.Rev)
		if rev > top && rev-top > maxRevSkip {
			tooFar.add(e.EdgeID, what)
			continue
		}
		if wait {
			// Not if the store has just reached it and publishes it next.
			if r.heard < top || l != nil && l.Rev >= r.heard {
				r.heardAt = top
			}
			if rev > r.heard {
				r.heard, r.heardOf = rev, e.EdgeID+" ("+what+")"
			}
			continue
		}
		if r.hadTurn == nil {
			r.hadTurn = make(map[string]bool)
		}
		r.hadTurn[e.EdgeID] = true
		skipped.add(e.EdgeID, what)
		r.inUse = max(r.inUse, rev)
	}
	if skipped.n > 0 {
		s.log.Warn("rollout: edges know revisions that this store did not publish (was it restored from a backup?); it skips their numbers",
			"edges", skipped.n, "first", skipped.String(), "latest", top, "skip_to", r.inUse+1)
	}
	if tooFar.n > 0 && !now.Before(r.warnFar) {
		r.warnFar = now.Add(maxTurnWait)
		s.log.Warn("rollout: edges name revisions too far beyond this store's latest; ignored",
			"edges", tooFar.n, "first", tooFar.String(), "latest", top)
	}
	if r.inUse != known {
		s.takeHeardLocked() // one revision for both
		r.turnWait = min(max(2*r.turnWait, minTurnWait), maxTurnWait)
		r.nextTurn = now.Add(r.turnWait)
	}
	if len(r.hadTurn) > len(edges) { // forget the edges that the Hub forgot
		here := make(map[string]bool, len(edges))
		for _, e := range edges {
			here[e.EdgeID] = true
		}
		maps.DeleteFunc(r.hadTurn, func(id string, _ bool) bool { return !here[id] })
	}
}

// takeHeardLocked takes the number that edges named while they waited for
// their turn for one in use.
func (s *Service) takeHeardLocked() {
	r, top := s.rollout, uint64(s.store.Rev())
	if r.heard <= r.inUse {
		return
	}
	r.inUse = r.heard
	if r.heard >= top { // else the store has passed it
		s.log.Warn("rollout: edges know revisions that this store did not publish (was it restored from a backup?); it skips their numbers",
			"first", r.heardOf, "latest", top, "skip_to", r.inUse+1)
	}
}

// approvalInUseLocked reports whether edges know rev, which is to be
// approved, with other content. A number they named while they waited for
// their turn refuses one approval an hour: whoever holds a shared edge token
// must not be able to refuse them all.
func (s *Service) approvalInUseLocked(rev uint64) bool {
	r, now := s.rollout, s.now()
	if rev > r.inUse && rev <= r.heard && !now.Before(r.refuseHeard) {
		r.refuseHeard = now.Add(maxTurnWait)
		s.takeHeardLocked()
	}
	return rev <= r.inUse
}

// highestNamed returns the highest revision of the store epoch that an edge
// runs, rejected or reverted; 0 if none.
func highestNamed(st configsync.Status, epoch string) uint64 {
	named := []configsync.Version{st.Applied}
	if st.Rejected != nil {
		named = append(named, *st.Rejected)
	}
	if st.Reverted != nil {
		named = append(named, st.Reverted.From)
	}
	var rev uint64
	for _, v := range named {
		if v.Epoch == epoch {
			rev = max(rev, v.Rev)
		}
	}
	return rev
}

// runsOther reports whether an edge says that it runs c's revision with other
// content than c. Older edges do not say.
func (r *rolloutManager) runsOther(st configsync.Status, c *edgeconfig.Config) bool {
	if st.Applied != configsync.Of(c) || st.AppliedDigest == "" || st.AppliedDigest == c.Digest {
		return false
	}
	// The process before may have compiled it: only what the clock changes
	// may differ then.
	p := r.fileProposed
	return p == nil || p.Rev != c.Rev || r.told != c.Rev || p.Digest != st.AppliedDigest
}

// otherContentLocked returns the live edges that run one of the revisions cs
// (nil: none) with other content.
func (r *rolloutManager) otherContentLocked(edges []configsync.EdgeState, cs ...*edgeconfig.Config) (ids edgeNames) {
	for _, e := range edges {
		if !e.Live {
			continue
		}
		for _, c := range cs {
			if c != nil && r.runsOther(e.Status, c) {
				ids.add(e.EdgeID, fmt.Sprintf("revision %d", c.Rev))
				break
			}
		}
	}
	return ids
}

// severalRunOtherLocked reports whether more than one live edge runs c's
// revision with other content now. One alone, which may not tell the truth,
// changes nothing for the others.
func (s *Service) severalRunOtherLocked(c *edgeconfig.Config) bool {
	return s.rollout.otherContentLocked(s.hub.EdgesWithoutSummary(), c).n > 1
}

// otherContentWarnings names the edges that run other content than this
// control plane serves under the same number, for ConfigStatus: their target
// is what they run already.
func (s *Service) otherContentWarnings(edges []configsync.EdgeState) []string {
	r := s.rollout
	r.mu.Lock()
	ids := r.otherContentLocked(edges, r.stable, r.candidate, r.latest)
	r.mu.Unlock()
	if ids.n == 0 {
		return nil
	}
	return []string{fmt.Sprintf("other_content: %d live edge(s) run a revision with other content than this store has for it (was it restored from a backup?): %s; "+
		"the next revision that completes its rollout replaces it", ids.n, ids.String())}
}

// takeNumbers takes the new numbers that the start could not store, or that
// the edges' reports asked for: the state file is older than what they run
// (it could be neither written nor removed, or was restored from a backup
// with the store), or they know a revision of the store from before it was
// restored. If the store refuses, ConfigStatus says so and the next run of
// the rollout loop tries again.
func (s *Service) takeNumbers() {
	r, ctx := s.rollout, context.Background()
	r.mu.Lock()
	rev, why := r.renew, r.renewWhy
	r.mu.Unlock()
	var err error
	if rev != 0 {
		if err = s.renumber(ctx, rev, why, nil); err != nil {
			err = fmt.Errorf("control: edges may run revision %d with other content than this control plane compiles, and a new revision for that could not be stored yet: %w", rev, err)
		} else {
			r.mu.Lock()
			if r.renew == rev {
				r.renew = 0
			}
			r.mu.Unlock()
		}
	}
	if e := s.passNumbersInUse(ctx); e != nil {
		err = e
	}
	if err != nil {
		s.mu.Lock()
		said := s.publishErr == truncate(err.Error(), maxLastErrorLen)
		s.mu.Unlock()
		if !said {
			s.setPublishErr(err)
		}
	}
}

// renumber commits a new revision, if rev is still the latest one and why
// says a reason, or if tunnels need one; it skips the numbers in use. saved
// is what the edges run, if known (restampTunnels). It logs a failure, once.
func (s *Service) renumber(ctx context.Context, rev uint64, why string, saved *edgeconfig.Config) error {
	r := s.rollout
	r.mu.Lock()
	from, inUse := r.renumbered.from, r.inUse
	r.mu.Unlock()
	var tunnels []string
	taken := false
	next, err := s.store.Update(ctx, func(tx store.Tx) error {
		if inUse >= uint64(tx.Rev()) {
			if err := tx.SkipTo(model.Rev(inUse + 1)); err != nil {
				return err
			}
		}
		if inUse >= rev {
			from = uint64(tx.Rev()) // what edges run is not this data
		}
		var err error
		if tunnels, err = s.restampTunnels(tx, saved); err != nil || why == "" {
			return err
		}
		if uint64(tx.Rev()) != max(rev, inUse)+1 {
			return nil // a later revision has a number of its own
		}
		taken = true
		return s.writeRecompiled(tx, from)
	})
	if err != nil {
		r.mu.Lock()
		first := r.blocked != rev
		if why != "" {
			r.blocked = rev // publish reports it
		}
		r.mu.Unlock()
		if ctx.Err() == nil && first {
			if why != "" {
				s.log.Error("rollout: taking a new revision for the latest one failed; trying again, and the next write publishes it too", "rev", rev, "why", why, "err", err)
			}
			if why == "" && r.otherCompiler.Load() {
				s.log.Error("tunnels: the edges may run a config of another build, without the tunnels' keys, auth modes and secret graces, and publishing the tunnels again failed: make any write to publish them", "err", err)
			}
		}
		return err
	}
	r.otherCompiler.Store(false)
	if taken {
		s.log.Warn("rollout: edges may run the latest revision with other content than this control plane compiles, "+
			"so its own takes a new revision and is rolled out like any change", "was", rev, "rev", uint64(next), "why", why)
	}
	if n := len(tunnels); n > 0 {
		s.log.Warn("tunnels: another build may have compiled what the edges run, without the tunnels' keys, auth modes and secret graces: published them again",
			"tunnels", n, "first", tunnels[:min(n, maxWaitingEdges)], "rev", uint64(next))
	}
	return nil
}

// writeRecompiled writes the item recompiledItemID: the data of tx's revision
// is that of the revisions since from.
func (s *Service) writeRecompiled(tx store.Tx, from uint64) error {
	raw, err := json.Marshal(recompiledItem{Rev: from, At: s.now().UTC()})
	if err != nil {
		return err
	}
	item, err := store.Get[*model.SystemItem](tx, model.KindSystem, recompiledItemID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Create(tx, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: recompiledItemID}, Data: raw})
	}
	if err != nil {
		return err
	}
	item.Data = raw
	return store.Update(tx, model.KindSystem, item)
}

// compareLatest returns why the store's latest revision rev needs a new
// number, or "", and notes what the edges may run (renumbering, told).
func (s *Service) compareLatest(ctx context.Context, rev uint64) (why string) {
	r := s.rollout
	r.mu.Lock()
	p, saved, tells := r.fileProposed, r.saved, r.fileTells
	r.mu.Unlock()
	if saved != nil && saved.Rev == rev {
		return "" // stable, and its content is saved
	}
	from, at, same := rev, s.now(), false
	if saved != nil { // else a halt of an earlier number may be lost: hold
		from = s.recompiledFrom(ctx, rev)
	}
	switch {
	case p != nil && p.Rev == rev:
		at, why = p.Compiled, "a flag that goes into the config or the build changed"
	case tells: // no edge was offered it
		if from == rev {
			return ""
		}
	default:
		why = "nothing says how it was compiled: there is no usable rollout state file, or an older build wrote it during a rollout"
	}
	cfg, ok, err := s.compileAsOf(ctx, s.store.Epoch(), rev, at, nil)
	switch {
	case err != nil:
		cfg = nil // publish reports it
	case !ok:
		return "" // a later one has a number of its own
	default:
		same = p != nil && p.Rev == rev && p.Digest == cfg.Digest
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if same {
		r.told, why = rev, ""
	}
	r.renumbered = renumbering{from: from, to: rev, cfg: cfg}
	return why
}

// recompiledFrom returns the first revision with the data of rev, the
// store's latest: an earlier one if rev was committed by renumberLatest.
func (s *Service) recompiledFrom(ctx context.Context, rev uint64) uint64 {
	from := rev
	err := s.store.View(ctx, func(tx store.Tx) error {
		item, err := store.Get[*model.SystemItem](tx, model.KindSystem, recompiledItemID)
		if err != nil || uint64(item.ModRev) != rev {
			return err
		}
		var it recompiledItem
		if err := json.Unmarshal(item.Data, &it); err != nil {
			return err
		}
		if it.Rev != 0 && it.Rev < rev {
			from = it.Rev
		}
		return nil
	})
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Warn("rollout: reading which revision the latest one was recompiled from failed", "err", err)
	}
	return from
}

// recompiledBasesLocked returns what the guard compares with while stable,
// the stable revision, is one whose data was given a new number, or nil. What
// its edges run is not known here. The state file's config is the last one
// that is; this control plane's own compile of the data shows what was
// written since. The stages do the rest.
func (r *rolloutManager) recompiledBasesLocked(stable uint64) []*edgeconfig.Config {
	n := r.renumbered
	switch {
	case n.cfg == nil || stable < n.from || stable > n.to:
		return nil
	case r.saved != nil:
		return []*edgeconfig.Config{r.saved, n.cfg}
	}
	return []*edgeconfig.Config{n.cfg}
}

// setAsideRolloutFile renames the state file so that no start trusts it (any
// more).
func (s *Service) setAsideRolloutFile() {
	file := s.rollout.file
	if err := os.Rename(file, file+".unusable"); err != nil {
		s.log.Error("rollout: setting the unusable state file aside failed; remove it before the next start", "err", err)
	}
}

// releaseRolloutFile lets the state file be written: this start has nothing
// to publish that the file does not tell.
func (s *Service) releaseRolloutFile() {
	r := s.rollout
	r.mu.Lock()
	r.fileHeld = false
	r.mu.Unlock()
}

// blockedErr is why revision rev is not published although it is the latest,
// or nil.
func (s *Service) blockedErr(rev uint64) error {
	r := s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.blocked == 0 || r.blocked != rev {
		return nil
	}
	return fmt.Errorf("control: edges may run revision %d with other content than this control plane compiles, "+
		"and a new revision for that could not be stored yet", rev)
}
