package control

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// Staged rollout (docs/DECISIONS.md D3, D4; ARCHITECTURE.md §6e).
//
// Every compiled revision goes through the rollout controller
// (internal/rollout) before any edge may run it:
//
//  1. The publisher compiles revision N, signs it (signing.go), checks its
//     size, hands it to the Hub (which retains it) and proposes it. The
//     guard compares it with the config of the STABLE revision (the last
//     one that completed a rollout); violations hold it for approval.
//  2. The lane: Options.RolloutLane; a change of cache purges only (and the
//     SOA serials they bump) takes the emergency lane (shorter bakes, the
//     same stages); content identical to the stable revision's (a write
//     that changes nothing compiled) completes in one immediate stage.
//  3. A revision whose content equals the in-flight candidate's does not
//     restart the rollout (or re-roll a halted candidate): it is deferred
//     and follows once the candidate completes.
//  4. The rollout loop feeds the live edges' statuses to Observe every
//     RolloutTick and wakes the Hub's long-polls when targets change.
//
// The Hub serves each edge RolloutTarget, which the composition root must
// wire as HubOptions.Target, next to Authorize and Cohort (the wiring note
// in fleet.go; the closure over svc works the same way):
//
//	Target: func(edgeID, cohort string) (uint64, bool) { return svc.RolloutTarget(edgeID, cohort) },
//
// Without it every edge gets the latest revision (RolloutState.Enforced is
// false and Run logs a warning). RolloutTarget never names a revision the
// Hub might not hold: a held edge (no approved revision, or a stable
// revision whose config is unknown after a restart) gets nothing new and
// keeps what it runs. In-process edges must poll Hub.SourceFor(edgeID).
//
// Restarts (the controller is in-memory): with Options.RolloutStateFile the
// stable revision and its config are saved (rollout_state.go) and, at
// start, published and re-proposed as stable before any new revision, which
// then rolls out in stages. Without a usable file the publisher waits
// RolloutSeedWait (one poll round), and then until the first edge has
// reported, and seeds the stable revision from what most live edges
// report; if its config is not available, the next candidate is held for
// approval because it cannot be compared with it.
// Approvals are not saved: a candidate approved before a restart is held
// again. A candidate halted before a restart stays halted.

// ErrRolloutConflict means the rollout is not in the state a request needs,
// e.g. approving a revision that is not the held candidate (HTTP 409).
var ErrRolloutConflict = errors.New("rollout conflict")

// Rollout defaults and limits.
const (
	defaultRolloutTick     = 2 * time.Second
	defaultRolloutSeedWait = 30 * time.Second
	maxRolloutSeedWait     = 10 * time.Minute
)

// Rollout state values of RolloutState.Restored.
const (
	RestoredFromFile  = "file"
	RestoredFromEdges = "edges"
)

// rolloutManager couples the rollout controller with the Hub, the publisher
// and the state file.
type rolloutManager struct {
	ctrl     *rollout.Controller
	lane     rollout.Lane // configured lane
	limits   rollout.Limits
	tick     time.Duration
	seedWait time.Duration
	file     string // "" disables persistence

	// view lists the revisions RolloutTarget may name: the stable one (when
	// its config is published) and the rolling candidate. Read without
	// locks by the Hub's Target hook.
	view atomic.Pointer[[]uint64]

	mu          sync.Mutex
	started     bool               // rolloutStart ran
	seeding     bool               // waiting a poll round to learn the stable revision from the edges
	seedDue     bool               // the seed round ended with no live edge: retried at every tick
	restored    string             // RestoredFromFile, RestoredFromEdges or ""
	latest      *edgeconfig.Config // latest config handed to the Hub
	stable      *edgeconfig.Config // config of the controller's Stable; nil if none or unknown
	candidate   *edgeconfig.Config // config of the controller's Candidate
	deferred    *edgeconfig.Config // latest config, same content as the in-flight candidate, not proposed yet
	pendingHalt *rolloutHalt       // halted candidate restored from the file, applied at the first proposal
	haltReason  string             // reason of a halt restored from the file (the controller says "aborted")
	last        rollout.State      // state at the last sync, for transition logs
	lastTargets map[string]uint64  // live edges' targets at the last tick
	written     rolloutPersisted   // what the state file holds
	persistErr  string

	persistMutex sync.Mutex       // serialises state file writes; guards the two fields below
	encodedStab  []byte           // file encoding of the stable config of encodedOf
	encodedOf    rolloutPersisted // epoch and stable revision only
}

// rolloutPersisted is the part of the rollout state the file records.
type rolloutPersisted struct {
	epoch      string
	stable     uint64
	halted     uint64
	haltDigest string
}

func newRolloutManager(o Options, clock func() time.Time) (*rolloutManager, error) {
	lane := o.RolloutLane
	switch lane {
	case "":
		lane = rollout.LaneNormal
		if o.DevMode {
			lane = rollout.LaneImmediate
		}
	case rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate:
	default:
		return nil, fmt.Errorf("control: RolloutLane must be %q, %q or %q, not %q", rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate, lane)
	}
	for l := range o.RolloutPlans {
		switch l {
		case rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate:
		default:
			return nil, fmt.Errorf("control: RolloutPlans has a plan for unknown lane %q", l)
		}
	}
	switch {
	case o.RolloutTick < 0:
		return nil, errors.New("control: RolloutTick must not be negative")
	case o.RolloutSeedWait < 0 || o.RolloutSeedWait > maxRolloutSeedWait:
		return nil, fmt.Errorf("control: RolloutSeedWait must be between 0 and %s", maxRolloutSeedWait)
	}
	r := &rolloutManager{
		ctrl:     rollout.New(rollout.Options{Now: func() time.Time { return clock().UTC() }, Gate: o.RolloutGate, Plans: o.RolloutPlans}),
		lane:     lane,
		limits:   o.RolloutLimits,
		tick:     o.RolloutTick,
		seedWait: o.RolloutSeedWait,
		file:     o.RolloutStateFile,
	}
	if r.tick == 0 {
		r.tick = defaultRolloutTick
	}
	if r.seedWait == 0 {
		r.seedWait = defaultRolloutSeedWait
	}
	r.view.Store(&[]uint64{})
	return r, nil
}

// ---- the Hub's Target hook ------------------------------------------------------

// RolloutTarget returns the revision edge edgeID should run, for
// configsync.HubOptions.Target. It always answers ok: 0 holds the edge (it
// is served nothing new and keeps what it runs), which is the answer while
// no revision is approved, while the stable revision's config is unknown
// after a restart, and on a nil Service. It never names a revision the Hub
// might not hold, so the Hub never falls back to the latest config.
func (s *Service) RolloutTarget(edgeID, cohort string) (rev uint64, ok bool) {
	if s == nil || s.rollout == nil {
		return 0, true
	}
	r := s.rollout
	rev = r.ctrl.Target(edgeID, cohort)
	if rev == 0 || !slices.Contains(*r.view.Load(), rev) {
		return 0, true
	}
	return rev, true
}

// ---- publisher side -------------------------------------------------------------

// rolloutStart restores the stable revision when the publisher starts: from
// the state file, else (lanes other than immediate) by learning it from
// the edges after a poll round, for which it returns a timer. It runs
// once per Service.
func (s *Service) rolloutStart() *time.Timer {
	r := s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return nil
	}
	r.started = true
	if r.ctrl.State().Phase != rollout.PhaseIdle {
		return nil
	}
	if r.file != "" {
		err := s.restoreRolloutLocked()
		if err == nil {
			s.syncRolloutLocked(nil)
			return nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			s.log.Info("rollout: no saved stable revision", "file", r.file)
		} else {
			s.log.Error("rollout: saved state unusable; learning the stable revision from the edges", "err", err)
			r.persistErr = truncate(err.Error(), maxLastErrorLen)
		}
	}
	if r.lane == rollout.LaneImmediate {
		return nil // every revision reaches every edge at once anyway
	}
	r.seeding = true
	s.log.Warn("rollout: waiting one poll round to learn the stable revision from the edges; edges keep their config meanwhile",
		"wait", r.seedWait)
	return time.NewTimer(r.seedWait)
}

// restoreRolloutLocked publishes the saved stable config (re-signed with
// the current keys) and makes it the controller's stable revision.
func (s *Service) restoreRolloutLocked() error {
	r := s.rollout
	f, cfg, err := readRolloutFile(r.file)
	if err != nil {
		return err
	}
	epoch := s.store.Epoch()
	if f.Epoch != epoch {
		return fmt.Errorf("control: rollout state %s is of store epoch %s, not %s", r.file, f.Epoch, epoch)
	}
	if latest := uint64(s.store.Rev()); f.Stable > latest {
		return fmt.Errorf("control: rollout state %s names revision %d, beyond the store's %d", r.file, f.Stable, latest)
	}
	if err := s.signer.sign(cfg); err != nil {
		return err
	}
	s.hub.Publish(cfg)
	if s.hub.Retained(configsync.Of(cfg)) != cfg {
		return fmt.Errorf("control: the config hub did not accept the saved stable revision %d", cfg.Rev)
	}
	r.latest, r.candidate = cfg, cfg
	r.addViewLocked(cfg.Rev)
	r.ctrl.Propose(epoch, cfg.Rev, r.lane, nil) // no stable yet: completes at once
	r.restored = RestoredFromFile
	r.written = rolloutPersisted{epoch: epoch, stable: cfg.Rev}
	if h := f.Halted; h != nil {
		r.pendingHalt = h
		r.written.halted, r.written.haltDigest = h.Rev, h.Digest
	}
	s.log.Info("rollout: restored the stable revision", "rev", cfg.Rev, "digest", cfg.Digest, "halted", f.Halted != nil)
	return nil
}

// rolloutSeed ends the seeding round: the stable revision is the one most
// live edges of this epoch report (ties: the lowest), and the latest config
// is proposed after it. With no live edge at all the round goes on, and
// rolloutTick calls it again until an edge has reported.
func (s *Service) rolloutSeed() {
	edges := s.hub.Edges()
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if !r.seeding {
		return
	}
	epoch, top := s.store.Epoch(), uint64(s.store.Rev())
	counts := make(map[uint64]int)
	live := 0
	for _, e := range edges {
		if e.Live {
			live++
			if e.Applied.Epoch == epoch && e.Applied.Rev != 0 && e.Applied.Rev <= top {
				counts[e.Applied.Rev]++
			}
		}
	}
	if live == 0 {
		// No edge has reported yet (edges still reconnecting, or none
		// exists): keep holding and look again at every rollout tick.
		// Treating this as "no stable revision" would send the latest
		// revision to every edge that reconnects later, unstaged.
		if !r.seedDue {
			r.seedDue = true
			s.log.Warn("rollout: no live edge has reported yet; edges keep their config and the rollout waits for the first report")
		}
		return
	}
	r.seeding, r.seedDue = false, false
	var seed uint64
	for rev, n := range counts {
		if seed == 0 || n > counts[seed] || n == counts[seed] && rev < seed {
			seed = rev
		}
	}
	if seed != 0 {
		cfg := s.hub.Retained(configsync.Version{Epoch: epoch, Rev: seed})
		r.candidate = cfg
		if cfg != nil {
			r.addViewLocked(seed)
		}
		r.ctrl.Propose(epoch, seed, r.lane, nil) // no stable yet: completes at once
		r.restored = RestoredFromEdges
		s.log.Warn("rollout: seeded the stable revision from the edges", "rev", seed,
			"edges", counts[seed], "live", live, "config_known", cfg != nil)
	} else {
		s.log.Warn("rollout: no live edge runs a revision of this epoch; the next revision completes at once", "live", live)
	}
	if l := r.latest; l != nil && l.Epoch == epoch && l.Rev > seed {
		s.proposeLocked(l)
	}
	s.syncRolloutLocked(nil)
}

// rolloutPublish hands cfg (compiled, signed and size-checked) to the Hub,
// which retains it, and proposes it to the controller. The Hub serves it to
// no edge until the controller targets it (with RolloutTarget wired).
func (s *Service) rolloutPublish(cfg *edgeconfig.Config) error {
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if r.latest == nil || r.latest.Epoch != cfg.Epoch {
		r.view.Store(&[]uint64{}) // a new epoch: hold every edge until its first proposal
	}
	s.hub.Publish(cfg)
	if s.hub.Retained(configsync.Of(cfg)) != cfg {
		return fmt.Errorf("control: the config hub did not accept revision %d", cfg.Rev)
	}
	r.latest = cfg
	if !r.seeding {
		s.proposeLocked(cfg)
	}
	s.syncRolloutLocked(nil)
	return nil
}

// proposeLocked proposes next, or defers it when its content equals the
// in-flight candidate's.
func (s *Service) proposeLocked(next *edgeconfig.Config) {
	r := s.rollout
	st := r.ctrl.State()
	if c := r.candidate; c != nil && c.Epoch == next.Epoch && st.Epoch == next.Epoch && c.Rev == st.Candidate &&
		next.Rev > c.Rev && c.Digest == next.Digest && inFlight(st.Phase) {
		r.deferred = next
		s.log.Info("rollout: revision has the in-flight candidate's content; it follows the candidate",
			"rev", next.Rev, "candidate", c.Rev, "phase", st.Phase)
		return
	}
	if h := r.pendingHalt; h != nil {
		r.pendingHalt = nil
		if next.Epoch == st.Epoch && next.Rev >= h.Rev && next.Digest == h.Digest {
			s.restoreHaltLocked(next, h)
			return
		}
	}
	a := s.assessLocked(next)
	r.candidate, r.deferred, r.haltReason = next, nil, ""
	r.addViewLocked(next.Rev) // servable before the controller can target it
	r.ctrl.Propose(next.Epoch, next.Rev, a.Lane, a.Violations)
}

// restoreHaltLocked keeps next, whose content is that of a candidate halted
// before the restart, halted: it is proposed held (no edge is targeted)
// and aborted at once.
func (s *Service) restoreHaltLocked(next *edgeconfig.Config, h *rolloutHalt) {
	r := s.rollout
	r.candidate, r.deferred, r.haltReason = next, nil, h.Reason
	r.ctrl.Propose(next.Epoch, next.Rev, r.lane, []rollout.Violation{{
		Section: "total", Rule: rollout.RuleInternal,
		Message: truncate("halted before a control-plane restart: "+h.Reason, maxLastErrorLen),
	}})
	r.ctrl.Abort()
	s.log.Warn("rollout: candidate halted before the restart stays halted", "rev", next.Rev, "reason", h.Reason)
}

func inFlight(p rollout.Phase) bool {
	return p == rollout.PhaseHeld || p == rollout.PhaseRolling || p == rollout.PhaseHalted
}

// rolloutAssessment is how a config would be proposed.
type rolloutAssessment struct {
	Lane       rollout.Lane
	Violations []rollout.Violation
	Base       *edgeconfig.Config // the stable config compared with; nil if none
	Identical  bool               // same content as the stable revision
}

// assessLocked computes the lane and the guard's violations of next
// against the stable revision's config.
func (s *Service) assessLocked(next *edgeconfig.Config) rolloutAssessment {
	r := s.rollout
	st := r.ctrl.State()
	a := rolloutAssessment{Lane: r.lane}
	switch {
	case st.Epoch != next.Epoch || st.Stable == 0:
		return a // the first revision of the epoch: the controller completes it at once
	case r.stable == nil:
		a.Violations = []rollout.Violation{{Section: "total", Rule: rollout.RuleInternal, Message: fmt.Sprintf(
			"the config of stable revision %d is unknown after a control-plane restart (no rollout state file), so this change cannot be compared with it; approve to roll it out in stages", st.Stable)}}
		return a
	}
	a.Base = r.stable
	if next.Digest == r.stable.Digest {
		a.Lane, a.Identical = rollout.LaneImmediate, true
		return a
	}
	a.Violations = rollout.Check(r.stable, next, r.limits)
	if r.lane != rollout.LaneImmediate && purgeOnly(r.stable, next) {
		a.Lane = rollout.LaneEmergency
	}
	return a
}

// purgeOnly reports whether a and b differ only in cache purges (and the
// SOA serials a purge bumps).
func purgeOnly(a, b *edgeconfig.Config) bool {
	if a.Digest == b.Digest {
		return false
	}
	da, db := edgeconfig.ComputeDigest(withoutPurges(a)), edgeconfig.ComputeDigest(withoutPurges(b))
	return da != "" && da == db
}

// withoutPurges returns a copy of c with every zone's purge data zeroed and
// its SOA serial set to 0. c is not modified.
func withoutPurges(c *edgeconfig.Config) *edgeconfig.Config {
	cp := *c
	cp.Zones = slices.Clone(c.Zones)
	for i := range cp.Zones {
		z := &cp.Zones[i]
		if z.Cache != nil {
			cc := *z.Cache
			cc.PurgedBefore, cc.Purges = time.Time{}, nil
			z.Cache = &cc
		}
		z.Records = slices.Clone(z.Records)
		for j, line := range z.Records {
			// "<owner> <ttl> IN SOA <mname> <rname> <serial> <timers...>"
			if f := strings.Fields(line); len(f) >= 7 && f[3] == "SOA" {
				f[6] = "0"
				z.Records[j] = strings.Join(f, " ")
			}
		}
	}
	return &cp
}

// ---- rollout loop ---------------------------------------------------------------

// runRollout feeds the live edges' statuses to the controller every
// RolloutTick until ctx ends.
func (s *Service) runRollout(ctx context.Context) {
	if !s.hub.Targeted() && s.rollout.lane != rollout.LaneImmediate {
		s.log.Warn("rollout: the config hub has no Target hook; every edge receives the latest config and staged rollout is NOT enforced (wire HubOptions.Target to Service.RolloutTarget)")
	}
	tick := time.NewTicker(s.rollout.tick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.rolloutTick()
		}
	}
}

// rolloutTick observes the live edges once, proposes a deferred revision
// once its candidate completed, and wakes the Hub's waiters if any target
// changed.
func (s *Service) rolloutTick() {
	r := s.rollout
	r.mu.Lock()
	due := r.seeding && r.seedDue
	r.mu.Unlock()
	if due {
		s.rolloutSeed() // the seed round found no live edge: look again
	}
	edges := s.hub.Edges()
	live := make([]configsync.Status, 0, len(edges))
	for _, e := range edges {
		if e.Live {
			live = append(live, e.Status)
		}
	}
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	r.ctrl.Observe(live, s.now())
	if d := r.deferred; d != nil {
		if st := r.ctrl.State(); st.Phase == rollout.PhaseComplete && st.Epoch == d.Epoch && d.Rev > st.Stable {
			s.syncRolloutLocked(nil) // the completed candidate's config becomes the stable one first
			s.proposeLocked(d)
		}
	}
	targets := make(map[string]uint64, len(live))
	for _, st := range live {
		targets[st.EdgeID] = r.ctrl.Target(st.EdgeID, st.Cohort)
	}
	s.syncRolloutLocked(targets)
}

// syncRolloutLocked brings everything that follows the controller up to
// date after it may have changed: the stable config, the revisions
// RolloutTarget may name, the Hub's pins, the transition log and, if the
// state changed or any of targets (the live edges' targets, nil to skip
// the comparison) did, the Hub's waiters.
func (s *Service) syncRolloutLocked(targets map[string]uint64) {
	r := s.rollout
	st := r.ctrl.State()
	switch {
	case st.Stable == 0:
		r.stable = nil
	case r.stable == nil || r.stable.Epoch != st.Epoch || r.stable.Rev != st.Stable:
		r.stable = nil // unknown, unless the candidate just completed
		if c := r.candidate; c != nil && c.Epoch == st.Epoch && c.Rev == st.Stable {
			r.stable = c
		}
	}
	var view []uint64
	if r.stable != nil {
		view = append(view, r.stable.Rev)
	}
	if c := r.candidate; c != nil && st.Phase == rollout.PhaseRolling && c.Epoch == st.Epoch && c.Rev == st.Candidate {
		view = append(view, c.Rev)
	}
	r.view.Store(&view)
	s.hub.Pin(st.Stable, st.Candidate)

	changed := s.noteTransitionLocked(st)
	if targets != nil {
		if !maps.Equal(targets, r.lastTargets) {
			changed = true
		}
		r.lastTargets = targets
	}
	if changed {
		s.hub.Retarget()
	}
}

// addViewLocked lets RolloutTarget name rev (a config the Hub holds).
func (r *rolloutManager) addViewLocked(rev uint64) {
	view := append(slices.Clone(*r.view.Load()), rev)
	r.view.Store(&view)
}

// noteTransitionLocked logs a phase transition (held, rolling stage k,
// complete, halted) and reports whether the state changed in a way that
// can change targets.
func (s *Service) noteTransitionLocked(st rollout.State) bool {
	r := s.rollout
	prev := r.last
	r.last = st
	if st.Epoch == prev.Epoch && st.Phase == prev.Phase && st.Candidate == prev.Candidate &&
		st.Stable == prev.Stable && st.Stage == prev.Stage {
		return false
	}
	switch st.Phase {
	case rollout.PhaseHeld:
		msgs := make([]string, len(st.Held))
		for i, v := range st.Held {
			msgs[i] = v.Message
		}
		s.log.Warn("rollout: candidate held for approval", "rev", st.Candidate, "stable", st.Stable, "lane", st.Lane,
			"violations", strings.Join(msgs, "; "))
	case rollout.PhaseRolling:
		s.log.Info("rollout: candidate rolling", "rev", st.Candidate, "stable", st.Stable, "lane", st.Lane,
			"stage", st.Stage, "stage_name", st.StageName, "targets", st.Targets)
	case rollout.PhaseComplete:
		s.log.Info("rollout: complete", "rev", st.Stable, "lane", st.Lane)
	case rollout.PhaseHalted:
		s.log.Error("rollout: candidate halted; every edge targets the stable revision", "rev", st.Candidate,
			"stable", st.Stable, "reason", st.Halt)
	}
	return true
}

// unlockAfter releases the manager's lock at the end of a locked section
// and reports whether the state file must be written.
func (r *rolloutManager) unlockAfter() bool {
	want := r.persistedLocked()
	need := r.file != "" && want.stable != 0 && want != r.written
	r.mu.Unlock()
	return need
}

// rolloutEffects runs unlock (which releases the manager's lock) and then,
// outside the lock, writes the state file if needed.
func (s *Service) rolloutEffects(unlock func() bool) {
	if unlock() {
		s.persistRollout()
	}
}

// persistedLocked is what the state file should hold now.
func (r *rolloutManager) persistedLocked() rolloutPersisted {
	st := r.ctrl.State()
	p := rolloutPersisted{epoch: st.Epoch}
	if r.stable != nil {
		p.stable = r.stable.Rev
	}
	if c := r.candidate; st.Phase == rollout.PhaseHalted && c != nil && c.Rev == st.Candidate && c.Epoch == st.Epoch && st.Candidate > st.Stable {
		p.halted, p.haltDigest = c.Rev, c.Digest
	}
	return p
}

// persistRollout writes the state file if it is behind. Writes are
// serialised; each writes the latest state.
func (s *Service) persistRollout() {
	r := s.rollout
	r.persistMutex.Lock()
	defer r.persistMutex.Unlock()
	r.mu.Lock()
	want, stable := r.persistedLocked(), r.stable
	reason := r.last.Halt
	if r.haltReason != "" {
		reason = r.haltReason
	}
	current := want == r.written
	r.mu.Unlock()
	if current || want.stable == 0 || stable == nil {
		return
	}
	err := s.writeRolloutState(want, stable, reason)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		r.persistErr = truncate(err.Error(), maxLastErrorLen)
		s.log.Error("rollout: saving the rollout state failed; a restart would learn the stable revision from the edges", "err", err)
		return
	}
	r.persistErr = ""
	r.written = want
}

// writeRolloutState writes the file for want. Called with persistMutex
// held; the stable config's encoding is cached across writes.
func (s *Service) writeRolloutState(want rolloutPersisted, stable *edgeconfig.Config, reason string) error {
	r := s.rollout
	key := rolloutPersisted{epoch: want.epoch, stable: want.stable}
	if r.encodedStab == nil || r.encodedOf != key {
		b, err := encodeStable(stable)
		if err != nil {
			return fmt.Errorf("control: encode stable revision %d: %w", stable.Rev, err)
		}
		r.encodedStab, r.encodedOf = b, key
	}
	f := &rolloutFile{Format: rolloutFileFormat, Epoch: want.epoch, Stable: want.stable, Config: r.encodedStab}
	if want.halted != 0 {
		f.Halted = &rolloutHalt{Rev: want.halted, Digest: want.haltDigest, Reason: truncate(reason, maxLastErrorLen)}
	}
	return writeRolloutFile(r.file, f)
}

// ---- operations ---------------------------------------------------------------

// RolloutState is the rollout controller's state plus what the control
// plane knows about it.
type RolloutState struct {
	rollout.State
	// DefaultLane is the configured lane (Options.RolloutLane).
	DefaultLane rollout.Lane `json:"default_lane"`
	// Enforced reports that the Hub serves per-edge targets
	// (HubOptions.Target is wired); otherwise every edge gets the latest
	// config whatever the state says.
	Enforced bool `json:"enforced"`
	// StableKnown reports that the stable revision's config is known; it is
	// not after a restart that seeded the stable revision from the edges.
	StableKnown bool `json:"stable_known"`
	// Deferred is the latest revision when it has the in-flight candidate's
	// content: it follows once the candidate completes.
	Deferred uint64 `json:"deferred,omitempty"`
	// Seeding: the control plane is waiting one poll round to learn the
	// stable revision from the edges; edges keep their config meanwhile.
	Seeding bool `json:"seeding,omitempty"`
	// Restored says how the stable revision was learned at start:
	// "file" (RolloutStateFile), "edges", or "" (not restored).
	Restored string `json:"restored,omitempty"`
	// PersistError is the last failure to read or write the state file.
	PersistError string `json:"persist_error,omitempty"`
	// SigningKeys are the KeyIDs every published config is signed with.
	SigningKeys []string `json:"signing_keys"`
}

// RolloutEdge is one edge's view of the rollout.
type RolloutEdge struct {
	EdgeID   string              `json:"edge_id"`
	Cohort   string              `json:"cohort"`
	Live     bool                `json:"live"`
	Target   uint64              `json:"target"` // what the Hub serves it; 0 while held
	Applied  configsync.Version  `json:"applied"`
	Rejected *configsync.Version `json:"rejected,omitempty"`
	Reverted *configsync.Revert  `json:"reverted,omitempty"`
}

// RolloutStatus is GET /config/rollout: the state and every known edge.
type RolloutStatus struct {
	RolloutState
	Edges []RolloutEdge `json:"edges"`
}

// rolloutStateLocked returns the current RolloutState.
func (s *Service) rolloutStateLocked() RolloutState {
	r := s.rollout
	out := RolloutState{
		State:        r.ctrl.State(),
		DefaultLane:  r.lane,
		Enforced:     s.hub.Targeted(),
		StableKnown:  r.stable != nil,
		Seeding:      r.seeding,
		Restored:     r.restored,
		PersistError: r.persistErr,
		SigningKeys:  s.signer.keyIDs(),
	}
	if out.Stable == 0 {
		out.StableKnown = false
	}
	if d := r.deferred; d != nil {
		out.Deferred = d.Rev
	}
	if out.SigningKeys == nil {
		out.SigningKeys = []string{}
	}
	return out
}

// rolloutState returns the current RolloutState.
func (s *Service) rolloutState() RolloutState {
	s.rollout.mu.Lock()
	defer s.rollout.mu.Unlock()
	return s.rolloutStateLocked()
}

// RolloutStatus returns the rollout state and every edge the Hub knows,
// with the revision it is served and the one it runs.
func (s *Service) RolloutStatus(ctx context.Context) (RolloutStatus, error) {
	if err := ctx.Err(); err != nil {
		return RolloutStatus{}, err
	}
	edges := s.hub.Edges()
	out := RolloutStatus{RolloutState: s.rolloutState(), Edges: make([]RolloutEdge, 0, len(edges))}
	for _, e := range edges {
		out.Edges = append(out.Edges, RolloutEdge{
			EdgeID: e.EdgeID, Cohort: e.Cohort, Live: e.Live, Target: e.Target,
			Applied: e.Applied, Rejected: e.Rejected, Reverted: e.Reverted,
		})
	}
	return out, nil
}

// ApproveRollout releases the held candidate rev: it starts rolling at the
// canary (or completes at once if there is no stable revision). It is an
// ErrRolloutConflict if no candidate is held or rev is not the held one.
func (s *Service) ApproveRollout(ctx context.Context, rev uint64) (RolloutState, error) {
	if err := ctx.Err(); err != nil {
		return RolloutState{}, err
	}
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	st := r.ctrl.State()
	switch {
	case st.Phase != rollout.PhaseHeld:
		return RolloutState{}, fmt.Errorf("%w: no candidate is held for approval (phase %s)", ErrRolloutConflict, st.Phase)
	case rev != st.Candidate:
		return RolloutState{}, fmt.Errorf("%w: revision %d is not the held candidate (%d)", ErrRolloutConflict, rev, st.Candidate)
	}
	if c := r.candidate; c != nil && c.Rev == rev && c.Epoch == st.Epoch {
		r.addViewLocked(rev)
	}
	if err := r.ctrl.Approve(rev); err != nil {
		return RolloutState{}, fmt.Errorf("%w: %v", ErrRolloutConflict, err)
	}
	s.log.Warn("rollout: held candidate approved", "rev", rev, "violations", len(st.Held))
	s.syncRolloutLocked(nil)
	return s.rolloutStateLocked(), nil
}

// AbortRollout halts the held or rolling candidate: every edge targets the
// stable revision again (fast revert). rev, if not 0, must be the
// candidate. It is an ErrRolloutConflict when nothing is in flight.
func (s *Service) AbortRollout(ctx context.Context, rev uint64) (RolloutState, error) {
	if err := ctx.Err(); err != nil {
		return RolloutState{}, err
	}
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	st := r.ctrl.State()
	switch {
	case st.Phase != rollout.PhaseHeld && st.Phase != rollout.PhaseRolling:
		return RolloutState{}, fmt.Errorf("%w: no candidate is in flight (phase %s)", ErrRolloutConflict, st.Phase)
	case rev != 0 && rev != st.Candidate:
		return RolloutState{}, fmt.Errorf("%w: revision %d is not the candidate (%d)", ErrRolloutConflict, rev, st.Candidate)
	}
	r.ctrl.Abort()
	r.haltReason = ""
	s.syncRolloutLocked(nil)
	return s.rolloutStateLocked(), nil
}

// RolloutPreview is what publishing the current store state would do
// (C12 dry run): nothing is published or proposed.
type RolloutPreview struct {
	Epoch  string `json:"epoch"`
	Rev    uint64 `json:"rev"`    // store revision compiled
	Digest string `json:"digest"` // its content digest
	// Stable is the revision it is compared with (0: none, the change
	// would complete at once).
	Stable      uint64 `json:"stable"`
	StableKnown bool   `json:"stable_known"`
	// Changed reports content different from the stable revision's.
	Changed bool `json:"changed"`
	// Lane is the lane it would roll out in.
	Lane rollout.Lane `json:"lane"`
	// Violations would hold it for approval.
	Violations  []rollout.Violation             `json:"violations"`
	StatsStable map[string]rollout.SectionStats `json:"stats_stable"`
	StatsNext   map[string]rollout.SectionStats `json:"stats_next"`
	// PublishError is why the publisher would refuse it (e.g. its size).
	PublishError string `json:"publish_error,omitempty"`
}

// PreviewRollout compiles the current store state without publishing it
// and returns its diff statistics against the stable revision, the guard's
// violations and the lane it would take. A state that does not compile is
// a validation error.
func (s *Service) PreviewRollout(ctx context.Context) (*RolloutPreview, error) {
	in, err := s.loadInput(ctx)
	if err != nil {
		return nil, err
	}
	cfg, err := compile.Compile(in)
	if err != nil {
		return nil, compileError(err)
	}
	out := &RolloutPreview{Epoch: cfg.Epoch, Rev: cfg.Rev, Digest: cfg.Digest, StatsNext: rollout.Stats(cfg)}
	if err := s.checkConfigSize(cfg); err != nil {
		out.PublishError = truncate(err.Error(), maxLastErrorLen)
	}
	r := s.rollout
	r.mu.Lock()
	a := s.assessLocked(cfg)
	st := r.ctrl.State()
	r.mu.Unlock()
	if st.Epoch == cfg.Epoch {
		out.Stable = st.Stable
	}
	out.StableKnown = a.Base != nil
	out.Lane, out.Violations = a.Lane, a.Violations
	out.Changed = a.Base == nil || !a.Identical
	out.StatsStable = rollout.Stats(a.Base)
	if out.Violations == nil {
		out.Violations = []rollout.Violation{}
	}
	return out, nil
}
