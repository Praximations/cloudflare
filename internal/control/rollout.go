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

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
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
//     one that completed a rollout), and the change budget (budget.go) with
//     the stable revisions of the last hour; violations hold it for
//     approval, in every lane.
//  2. The lane: Options.RolloutLane; a change of cache purges only (and the
//     SOA serials they bump) takes the emergency lane (shorter bakes, the
//     same stages); a change of the control plane's own ACME challenge
//     material only (http-01 tokens, the TXT records of its dns-01
//     challenges, and the SOA serials they bump), compared with the stable
//     revision, takes the challenge lane (the canary, then every edge,
//     without bakes), and neither the guard, the change budget nor a
//     sticky halt holds it: it carries nothing else, and a certificate
//     authority validates only once every edge serves it. Which TXT lines
//     are challenges is known from the store's challenges when a revision
//     is compiled (challengeMaterialOf), so TXT records a tenant writes
//     under _acme-challenge names take the normal lane; content
//     identical to the stable revision's (a write that changes nothing
//     compiled, or one that reverts the change in flight) completes in one
//     immediate stage. The configured immediate lane stays immediate. A
//     revision with challenge material AND any other change takes its
//     normal lane, and the release train (3) holds a challenge revision
//     like any other while a candidate rolls: configs are full state, so
//     it carries the candidate's change too (ARCHITECTURE.md §6d).
//  3. Release train: while a candidate rolls, newer revisions wait (the
//     latest is kept as Deferred) and are proposed once it completes or
//     halts; configs are full state, so the deferred revision carries every
//     change made meanwhile. Only a held candidate (no edge runs it) is
//     superseded at once, and a rolling one only by content identical to
//     the stable revision's (a revert). Otherwise a steady stream of writes
//     (purges, records, ACME challenges) would restart the rollout at the
//     canary forever, and an approved change would be held again by the
//     next unrelated write.
//  4. Halts are sticky: after a candidate halted (a gate failure or an
//     abort), every later revision is held for approval with a notice of
//     the halt, unless its content is the stable revision's (the change was
//     reverted); later revisions with the halted content itself stay
//     halted. Configs are full state, so the next unrelated write still
//     carries the halted change and must not roll it out again by itself.
//     The notice goes once a later revision completes.
//  5. The rollout loop feeds edge statuses to Observe every RolloutTick,
//     and sooner when woken (after each publish; while a candidate rolls in
//     the immediate lane, also when the Hub sees an edge report: see
//     runRollout), and wakes the Hub's long-polls when targets change: the
//     live edges, plus
//     every edge that stopped reporting while the rolling candidate targets
//     it, counted as not running it (observedLocked), so a candidate that
//     kills the edges it reaches halts at the first one.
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
// Restarts (the controller is in-memory) never bypass staging or an
// approval. At start (lanes other than immediate) every edge is held for
// one report round (RolloutSeedWait; if no edge has reported by then, until
// the first report and one more round), and then the stable revision is
// decided from what the live edges report (decideSeedLocked):
//   - The saved stable revision of a usable Options.RolloutStateFile
//     (signature-checked when SigningKeys are set) is trusted unless most
//     live edges of this epoch run newer revisions, which means the file is
//     stale (a failed write, or a crash before it).
//   - Otherwise, if every live edge reporting a revision of this epoch runs
//     the same one, that one; if they run different ones the stable
//     revision is unknown (a rollout was in flight, or stragglers: nothing
//     tells which), as it is when nothing saved says how it was compiled.
//     With an unknown stable revision the next candidate is held for
//     approval, unless this process can compile the data the edges run
//     (recompiledBasesLocked), and edges keep what they run until a stage
//     of the candidate targets them, also after a halt.
//   - If every live edge runs a revision of another store epoch, the store
//     was reset: the latest revision completes at once.
//   - If no live edge runs a revision of this epoch (new edges, edges whose
//     last-known-good config did not load), nothing tells what the fleet
//     runs: every edge stays held (RolloutState.SeedHold) until
//     edges that do tell report, or an operator approves the latest
//     revision, which then reaches every edge at once as a first revision
//     does. A first deployment without a state file needs that approval.
//
// So no stage starts after a restart before that report round (the bounded
// wait for the edges to reconnect and report) is over, and every stage
// starts from the edges live at that moment (observeFleetLocked), not from
// those of the loop's last run; the loop reads the edges with the rollout
// lock held too, so its next run never rebuilds a stage from an older view.
// The canary is chosen by the controller's rule from the edges live when
// the stage starts: those of the canary cohort, or, if none of them has
// reported yet, the first live edge by rollout order, which stands in until
// a canary-cohort edge reports (the stage then moves to that edge, and the
// stand-in is sent back to the stable revision). Which edge reconnected
// first does not matter. An edge that reports after the round counts from
// its first report, as a new edge does.
//
// A start that compiles the latest revision differently from what edges may
// run (a flag or the build changed while it was not stable yet), or that
// nothing tells, publishes what it compiles under a new revision
// (rollout_renumber.go), so that one number never stands for two contents. A
// store restored from a backup skips the numbers that edges run already.
//
// Approvals are not saved: a candidate approved before a restart is held
// again. A halt is saved and stays sticky, and so is the change budget's
// history, with its hold (a candidate the budget held stays held across a
// restart, however late).

// ErrRolloutConflict means the rollout is not in the state a request needs,
// e.g. approving a revision that is not the held candidate (HTTP 409).
var ErrRolloutConflict = errors.New("rollout conflict")

// Rollout defaults and limits.
const (
	defaultRolloutTick     = 2 * time.Second
	defaultRolloutSeedWait = 30 * time.Second
	maxRolloutSeedWait     = 10 * time.Minute
	// rolloutWakeGap is the least time between two runs of the rollout
	// loop (or RolloutTick, if shorter): wake-ups never make it spin.
	rolloutWakeGap = 100 * time.Millisecond
)

// Values of RolloutState.Restored: how the stable revision was decided at
// start.
const (
	RestoredFromFile  = "file"     // the state file
	RestoredFromEdges = "edges"    // the revision the live edges run
	RestoredApproved  = "approved" // an operator approved the latest revision during a seed hold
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
	// otherCompiler: another build may have compiled what the edges run
	// (rolloutFile.Compiler); tunnel_restamp.go clears it.
	otherCompiler atomic.Bool
	write         func(string, *rolloutFile) error // writeRolloutFile; replaceable in tests

	// wake (capacity 1) asks the rollout loop to run now: see poke.
	wake chan struct{}
	// runs counts the rollout loop's runs (rolloutTick), for tests.
	runs atomic.Uint64

	// view lists the revisions RolloutTarget may name: the stable one (when
	// its config is published) and the rolling candidate. Read without
	// locks by the Hub's Target hook.
	view atomic.Pointer[[]uint64]

	mu      sync.Mutex
	started bool // rolloutStart ran
	// Seeding: the stable revision is not decided yet after a start; every
	// edge is held (see the restart notes above).
	seeding    bool
	roundEnded bool               // the first report round (RolloutSeedWait) is over
	seedDue    bool               // that round ended with no live edge
	seedFrom   time.Time          // start of the extra round after the first report (seedDue)
	seedHold   string             // why the stable revision cannot be decided: approval needed
	fileStable *edgeconfig.Config // the state file's stable config (checked, published), until the decision
	fileHalt   *rolloutHalt       // the state file's halt, until the decision
	// What the state file says about the latest revision, for renumberLatest:
	// the last proposed revision, and whether the build that wrote it
	// records that one.
	fileProposed *rolloutProposed
	fileTells    bool
	// startRev is the store's latest revision when this process started (New).
	// inUse is the highest revision that edges know with other content than
	// this store's, as the state file or an edge told: the store was restored
	// from a backup and counts through those numbers again. passed is inUse
	// once the store has skipped them.
	startRev, inUse, passed uint64
	// hadTurn are the edges whose reports named a number in use; the next one
	// counts from nextTurn on. heard is the highest number that others named
	// meanwhile, heardOf the edge that did, and heardAt the store's latest
	// then; warnFar is when a number too far beyond the store's is logged
	// again (noteReportsLocked), and refuseHeard from when on one in heard
	// may refuse an approval (approvalInUseLocked).
	hadTurn        map[string]bool
	nextTurn       time.Time
	turnWait       time.Duration
	heard, heardAt uint64
	heardOf        string
	warnFar        time.Time
	refuseHeard    time.Time
	// told is the revision that this process compiles as the state file says
	// it was; renumbered are those whose data took a new number; blocked is
	// not published, because it could not; renew needs a new number that is
	// not stored yet (rollout_renumber.go; 0: none).
	told, blocked, renew uint64
	renewWhy             string
	renumbered           renumbering
	// fileHeld: the state file is not written before the first publish of a
	// start, so that a stop before it leaves what the file says to the next.
	fileHeld bool
	// saved is the stable config the state file held at the start: what is
	// saved again while the stable revision is unknown (stableToSaveLocked).
	saved      *edgeconfig.Config
	unknownWhy string // why the stable revision's config is unknown, for the hold notice
	restored   string // RestoredFromFile, RestoredFromEdges, RestoredApproved or ""

	latest    *edgeconfig.Config // latest config handed to the Hub
	stable    *edgeconfig.Config // config of the controller's Stable; nil if none or unknown
	candidate *edgeconfig.Config // config of the controller's Candidate
	deferred  *edgeconfig.Config // latest config, waiting for the candidate in flight
	halt      *rolloutHalt       // sticky halt: the last halted candidate, until a later revision completes
	// materials is the challenge material (challengeMaterialOf) of the
	// configs above, kept by noteMaterialLocked: at most five entries.
	materials map[*edgeconfig.Config]challengeMaterial
	keysSince configsync.Version // first revision this process compiled and signed with every current key

	// Change budget (budget.go): the stable revisions of the window,
	// persisted with the state file. budgetWindow <= 0 disables it.
	budget       *rollout.Budget
	budgetWindow time.Duration
	budgetGen    uint64 // bumped whenever the budget's history changes, so the state file follows

	last        rollout.State     // state at the last sync, for transition logs
	lastTargets map[string]uint64 // live edges' targets at the last tick
	lastSilent  []string          // edges observed as silent members at the last tick, for logs
	written     rolloutPersisted  // what the state file holds
	persistErr  string

	notes        map[string]edgeNote // per edge (edge_configs.go)
	nextRefusals time.Time           // no refusal is logged before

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
	proposed   uint64
	propDigest string
	propAsOf   int64  // UnixNano of its Generated
	budget     uint64 // rolloutManager.budgetGen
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
		case rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate, rollout.LaneChallenge:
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
		write:    writeRolloutFile,
		budget:   &rollout.Budget{},
		wake:     make(chan struct{}, 1),
	}
	r.budgetWindow = r.limits.Effective().BudgetWindow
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
// no revision is approved, while the stable revision is being decided or
// its config is unknown after a restart, and on a nil Service. It never
// names a revision the Hub might not hold, so the Hub never falls back to
// the latest config.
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

// ---- start and restart --------------------------------------------------------

// rolloutStart prepares the stable revision when the publisher starts: it
// loads the state file and, except in the immediate lane, starts the report
// round after which the stable revision is decided (rolloutSeed), for which
// it returns a timer. It runs once per Service.
func (s *Service) rolloutStart() *time.Timer {
	r := s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return nil
	}
	r.started, r.fileHeld = true, true
	if r.ctrl.State().Phase != rollout.PhaseIdle {
		return nil
	}
	if r.file != "" {
		r.otherCompiler.Store(true) // until the file says otherwise
		err := s.loadRolloutFileLocked()
		switch {
		case err == nil:
		case errors.Is(err, fs.ErrNotExist):
			s.log.Info("rollout: no saved stable revision", "file", r.file)
		default:
			s.log.Error("rollout: saved state unusable; learning the stable revision from the edges", "err", err)
			r.persistErr = truncate(err.Error(), maxLastErrorLen)
			// What this process publishes makes the file stale, but it may
			// be usable again for the next one (other signing keys).
			s.setAsideRolloutFile()
		}
	}
	if r.lane == rollout.LaneImmediate {
		// Every revision reaches every edge at once anyway.
		if f := r.fileStable; f != nil {
			s.trustFileLocked(f)
		}
		return nil
	}
	r.seeding = true
	s.log.Warn("rollout: waiting one report round to decide the stable revision; edges keep their config meanwhile",
		"wait", r.seedWait, "saved", r.fileStable != nil)
	s.syncRolloutLocked(nil)
	return time.NewTimer(r.seedWait)
}

// loadRolloutFileLocked reads the state file and checks it against the
// store and the signing keys. The saved stable config, re-signed with the
// current keys, is published (the Hub retains it; it is pinned while the
// stable revision is decided) but not proposed: the edges' reports decide
// whether it is trusted.
func (s *Service) loadRolloutFileLocked() error {
	r := s.rollout
	f, cfg, err := readRolloutFile(r.file)
	if err != nil {
		return err
	}
	epoch := s.store.Epoch()
	if f.Epoch != epoch {
		return fmt.Errorf("control: rollout state %s is of store epoch %s, not %s", r.file, f.Epoch, epoch)
	}
	named := f.Stable
	if p := f.Proposed; p != nil {
		named = max(named, p.Rev)
	}
	if h := f.Halted; h != nil {
		named = max(named, h.Rev) // the edges that refused it still say so
	}
	if named > maxFileRev {
		return fmt.Errorf("control: rollout state %s names revision %d: it is damaged", r.file, named)
	}
	if named > r.startRev {
		r.inUse = named // the store was restored from a backup
	}
	// Anyone who can edit the file can recompute its digest; only a
	// signature by one of our keys shows that this control plane wrote it.
	// (Rotation: the keys of step 1 include the old one.)
	if err := s.signer.verify(cfg); err != nil {
		return fmt.Errorf("control: rollout state %s: %w", r.file, err)
	}
	if err := s.signer.sign(cfg); err != nil {
		return err
	}
	s.hub.Publish(cfg)
	if s.hub.Retained(configsync.Of(cfg)) != cfg {
		return fmt.Errorf("control: the config hub did not accept the saved stable revision %d", cfg.Rev)
	}
	r.latest = cfg
	r.fileStable, r.fileHalt, r.fileProposed = cfg, f.Halted, f.Proposed
	r.fileTells, r.saved = f.Compiler >= rolloutFileCompiler, cfg
	r.otherCompiler.Store(f.Compiler < rolloutFileCompiler)
	s.restoreBudgetLocked(f)
	// The file is rewritten once the stable revision is decided (this
	// process has written nothing yet): with the current keys' signatures
	// (key rotation) and the decided state.
	s.log.Info("rollout: loaded the saved stable revision", "rev", cfg.Rev, "digest", cfg.Digest, "halted", f.Halted != nil)
	return nil
}

// rolloutSeed ends the first report round (the publisher's timer).
func (s *Service) rolloutSeed() { s.seedRound(true) }

// seedRound decides the stable revision once the report round is over (see
// the restart notes above); rolloutTick calls it while that is pending.
func (s *Service) seedRound(timer bool) {
	edges := s.hub.EdgesWithoutSummary()
	if !s.seedDueNow(timer, edges) {
		return
	}
	s.takeNumbers() // before the decision: what the edges run then is a revision like any other
	r := s.rollout
	defer s.takeNumbers() // after the lock is released: the decision may need one more
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if !r.seeding || r.passed < r.inUse {
		return // the store refused to skip numbers: ConfigStatus says so, the next tick tries again
	}
	s.decideSeedLocked(seedEvidenceOf(edges, s.store.Epoch(), max(r.startRev, r.passed)))
}

// seedDueNow reports whether the stable revision can be decided from the
// edges' reports now, and notes the numbers in use that they name.
func (s *Service) seedDueNow(timer bool, edges []configsync.EdgeState) bool {
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if timer {
		r.roundEnded = true
	}
	if !r.seeding || !r.roundEnded {
		return false
	}
	if !slices.ContainsFunc(edges, func(e configsync.EdgeState) bool { return e.Live }) {
		// No edge has reported yet (edges still reconnecting, or none
		// exists): keep holding and look again at every rollout tick.
		if !r.seedDue {
			r.seedDue = true
			s.log.Warn("rollout: no live edge has reported yet; edges keep their config and the rollout waits for the first report")
		}
		r.seedFrom = time.Time{}
		return false
	}
	if r.seedDue {
		// The first edges are back: give the others (in their reconnect
		// backoff) one more round, so that the first reporter alone does
		// not decide.
		now := s.now()
		if r.seedFrom.IsZero() {
			r.seedFrom = now
			s.log.Info("rollout: the first edge reported; waiting one more round for the others", "wait", r.seedWait)
			return false
		}
		if now.Sub(r.seedFrom) < r.seedWait {
			return false
		}
	}
	s.noteReportsLocked(edges)
	return true
}

// seedEvidence is what the live edges report about the store epoch.
type seedEvidence struct {
	live    int
	revs    map[uint64]int        // live edges per revision of this epoch the store has or skipped
	digests map[configContent]int // the same per revision and digest, of the edges that report one
	beyond  int                   // live edges on a revision beyond those: it is too far, or their turn is later
	none    int                   // live edges that run nothing
	other   int                   // live edges on a revision of another epoch
}

// configContent is a revision and the digest of its content.
type configContent struct {
	configsync.Version
	digest string
}

func seedEvidenceOf(edges []configsync.EdgeState, epoch string, top uint64) seedEvidence {
	ev := seedEvidence{revs: make(map[uint64]int), digests: make(map[configContent]int)}
	for _, e := range edges {
		if !e.Live {
			continue
		}
		ev.live++
		switch a := e.Applied; {
		case a.Rev == 0:
			ev.none++
		case a.Epoch != epoch:
			ev.other++
		case a.Rev > top:
			ev.beyond++
		default:
			ev.revs[a.Rev]++
			if e.AppliedDigest != "" {
				ev.digests[configContent{a, e.AppliedDigest}]++
			}
		}
	}
	return ev
}

func (ev seedEvidence) total() int {
	n := 0
	for _, c := range ev.revs {
		n += c
	}
	return n
}

// decideSeedLocked decides the stable revision from the live edges'
// reports and the state file (see the restart notes above), or holds.
func (s *Service) decideSeedLocked(ev seedEvidence) {
	r := s.rollout
	epoch := s.store.Epoch()
	total := ev.total()
	if f := r.fileStable; f != nil {
		newer := 0
		for rev, n := range ev.revs {
			if rev > f.Rev {
				newer += n
			}
		}
		if 2*newer <= total {
			s.trustFileLocked(f)
			return
		}
		s.log.Warn("rollout: most live edges run revisions newer than the saved stable revision; the saved state is stale and not used",
			"saved", f.Rev, "newer", newer, "edges", total)
	}
	if total == 0 {
		if ev.none == 0 && ev.beyond == 0 {
			s.endSeedLocked("")
			r.fileHalt = nil
			s.log.Warn("rollout: every live edge runs a revision of another store epoch (store reset); the latest revision completes at once", "live", ev.live)
			s.proposeLatestLocked(0)
			s.syncRolloutLocked(nil)
			return
		}
		s.seedHoldLocked(fmt.Sprintf("no live edge runs a revision of this store epoch (%d run none, %d another epoch, %d name one that this store did not offer them and has not skipped: it is too far beyond its latest, or was named shortly after another edge's)", ev.none, ev.other, ev.beyond))
		return
	}
	newest := slices.Max(slices.Collect(maps.Keys(ev.revs)))
	seed, cfg := newest, s.hub.Retained(configsync.Version{Epoch: epoch, Rev: newest})
	r.unknownWhy = "nothing saved says how it was compiled"
	switch h := r.fileHalt; {
	case h != nil && h.Rev == newest:
		cfg, r.unknownWhy = nil, "the edges run it although it was halted: "+h.Reason
	case newest > r.startRev:
		cfg, r.unknownWhy = nil, "it is from before the store was restored from a backup"
	case r.file != "" && newest != r.told && cfg != nil:
		// The state file is older than it says: an edge was offered this one.
		r.renew, r.renewWhy = newest, "edges run it, but the rollout state file does not tell of it"
		r.otherCompiler.Store(true) // that may have been an older build
		r.renumbered, cfg = renumbering{from: newest, to: newest, cfg: cfg}, nil
	}
	if s.mostRunOther(ev) {
		// This control plane's compile of the store's data says nothing about
		// what the edges run: the next change waits for an approval.
		if cfg != nil {
			r.unknownWhy = "most edges run other content than this control plane compiles, or a revision that this store did not publish"
		}
		r.renumbered, cfg = renumbering{}, nil
	}
	if len(ev.revs) > 1 {
		if slices.Min(slices.Collect(maps.Keys(ev.revs))) < r.renumbered.from {
			r.renumbered = renumbering{} // not all run the same data
		}
		// A rollout of the newest was in flight, or the older ones are
		// stragglers; the reports cannot tell. Seed an older revision
		// whose config is unknown: no edge is moved to or from anything
		// until the latest revision is approved and its stages reach them.
		seed, cfg = 0, nil
		for rev, n := range ev.revs {
			if rev != newest && (seed == 0 || n > ev.revs[seed] || n == ev.revs[seed] && rev < seed) {
				seed = rev
			}
		}
		r.unknownWhy = fmt.Sprintf("the live edges run different revisions (%s), so whether %d completed its rollout is unknown", revCounts(ev.revs), newest)
	}
	if h := r.fileHalt; h != nil && h.Rev < seed && h.Rev <= r.startRev && r.startRev < newest {
		// Older than what the edges run, but not than what the store holds.
		r.unknownWhy += fmt.Sprintf("; the restored data includes revision %d, which was halted: %s", h.Rev, h.Reason)
	}
	s.endSeedLocked(RestoredFromEdges)
	r.candidate = cfg
	if cfg != nil {
		r.addViewLocked(seed)
	}
	r.ctrl.Propose(epoch, seed, r.lane, nil) // no stable yet: completes at once
	s.log.Warn("rollout: seeded the stable revision from the edges", "rev", seed, "edges", ev.revs[seed],
		"live", ev.live, "config_known", cfg != nil, "reported", revCounts(ev.revs))
	s.afterStableLocked(seed)
}

// mostRunOther reports whether most edges of ev run something that neither
// the store holds nor the state file tells of: a revision from before the
// store was restored from a backup, or one with other content than this
// control plane compiles for it. Of an earlier number of the same data
// (renumbered.from) only the start that gave it a new one can tell.
func (s *Service) mostRunOther(ev seedEvidence) bool {
	r := s.rollout
	n := ev.beyond
	for rev, edges := range ev.revs {
		if rev > r.startRev {
			n += edges
		}
	}
	for c, edges := range ev.digests {
		own, p := s.hub.Retained(c.Version), r.fileProposed
		if own == nil && c.Rev == r.renumbered.to {
			own = r.renumbered.cfg
		}
		told := p != nil && p.Rev == c.Rev && p.Digest == c.digest
		if c.Rev <= r.startRev && own != nil && own.Digest != c.digest && !told {
			n += edges
		}
	}
	return 2*n > ev.total()+ev.beyond
}

// afterStableLocked follows the stable revision just decided at start: the
// stable config is taken over (before anything is compared with it), the
// state file's halt becomes sticky unless it is over, and the latest revision
// is proposed.
func (s *Service) afterStableLocked(stable uint64) {
	// Nothing was offered to an edge yet: what edges named while they waited
	// for their turn is not what follows either.
	s.takeHeardLocked()
	s.syncRolloutLocked(nil)
	s.applyFileHaltLocked(stable)
	s.proposeLatestLocked(stable)
	s.syncRolloutLocked(nil)
}

// trustFileLocked makes the state file's stable revision the stable one
// and proposes the latest revision after it.
func (s *Service) trustFileLocked(f *edgeconfig.Config) {
	r := s.rollout
	s.endSeedLocked(RestoredFromFile)
	r.candidate = f
	r.addViewLocked(f.Rev)
	r.ctrl.Propose(f.Epoch, f.Rev, r.lane, nil) // no stable yet: completes at once
	s.log.Info("rollout: restored the stable revision", "rev", f.Rev, "digest", f.Digest)
	s.afterStableLocked(f.Rev)
}

// applyFileHaltLocked makes the state file's halt sticky unless the decided
// stable revision is newer. If it is that one, the edges could not go back.
func (s *Service) applyFileHaltLocked(stable uint64) {
	r := s.rollout
	if h := r.fileHalt; h != nil && h.Rev >= stable {
		r.halt = h
	}
	r.fileHalt = nil
}

// proposeLatestLocked proposes the latest config if it is newer than after.
func (s *Service) proposeLatestLocked(after uint64) {
	r := s.rollout
	if l := r.latest; l != nil && l.Epoch == s.store.Epoch() && l.Rev > after {
		s.proposeLocked(l)
	}
}

// endSeedLocked ends seeding; restored says how the stable revision was
// decided. The caller decides about the state file's halt.
func (s *Service) endSeedLocked(restored string) {
	r := s.rollout
	r.seeding, r.seedDue, r.seedHold, r.seedFrom = false, false, "", time.Time{}
	r.fileStable = nil
	r.restored = restored
}

// seedHoldLocked keeps holding every edge until edges whose reports decide
// the stable revision report, or an operator approves the latest revision.
func (s *Service) seedHoldLocked(why string) {
	r := s.rollout
	if r.seedHold != why {
		var latest uint64
		if r.latest != nil {
			latest = r.latest.Rev
		}
		s.log.Warn("rollout: the stable revision cannot be decided; every edge keeps what it runs until edges that run this epoch report or an operator approves the latest revision, which then reaches every edge at once",
			"why", why, "latest", latest)
	}
	r.seedHold = why
}

// revCounts formats per-revision edge counts, lowest revision first.
func revCounts(revs map[uint64]int) string {
	keys := slices.Sorted(maps.Keys(revs))
	parts := make([]string, len(keys))
	for i, rev := range keys {
		parts[i] = fmt.Sprintf("%d on %d", revs[rev], rev)
	}
	return strings.Join(parts, ", ")
}

// ---- publisher side -------------------------------------------------------------

// rolloutPublish hands cfg (compiled, signed and size-checked) to the Hub,
// which retains it, and proposes it to the controller. The Hub serves it to
// no edge until the controller targets it (with RolloutTarget wired). chs
// are the challenges cfg was compiled from (its challenge material).
func (s *Service) rolloutPublish(cfg *edgeconfig.Config, chs []*model.Challenge) error {
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if r.latest == nil || r.latest.Epoch != cfg.Epoch {
		r.view.Store(&[]uint64{}) // a new epoch: hold every edge until its first proposal
		r.halt, r.deferred = nil, nil
	}
	s.hub.Publish(cfg)
	if s.hub.Retained(configsync.Of(cfg)) != cfg {
		return fmt.Errorf("control: the config hub did not accept revision %d", cfg.Rev)
	}
	r.latest = cfg
	r.fileHeld = false
	r.noteMaterialLocked(cfg, chs)
	if r.keysSince.Epoch != cfg.Epoch || r.keysSince.Rev == 0 {
		r.keysSince = configsync.Of(cfg)
	}
	if !r.seeding {
		s.proposeLocked(cfg)
	}
	s.syncRolloutLocked(nil)
	r.poke()
	return nil
}

// noteMaterialLocked records the challenge material of cfg, compiled from
// chs, and keeps that of the configs cfg may be compared with (stable,
// candidate, deferred, the state file's stable), forgetting the others. A
// config without material yet (restored at a start, not compiled by this
// process) gets it from chs: a line of a challenge removed since does not
// count, so a revision that withdraws it takes its normal lane.
func (r *rolloutManager) noteMaterialLocked(cfg *edgeconfig.Config, chs []*model.Challenge) {
	keep := map[*edgeconfig.Config]challengeMaterial{cfg: challengeMaterialOf(cfg, chs)}
	for _, c := range []*edgeconfig.Config{r.stable, r.candidate, r.deferred, r.fileStable} {
		if c == nil || keep[c] != nil {
			continue
		}
		if m, ok := r.materials[c]; ok {
			keep[c] = m
		} else {
			keep[c] = challengeMaterialOf(c, chs)
		}
	}
	r.materials = keep
}

// poke asks the rollout loop to run now. It never blocks: one pending
// request covers any number of pokes.
func (r *rolloutManager) poke() {
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// fastRolling reports whether a candidate rolls in a lane without bakes
// (immediate: one stage of every edge; challenge: the canary, then every
// edge): its stages pass as soon as the edges report it, so the loop
// follows their reports instead of the tick.
func (r *rolloutManager) fastRolling() bool {
	st := r.ctrl.State()
	return st.Phase == rollout.PhaseRolling && (st.Lane == rollout.LaneImmediate || st.Lane == rollout.LaneChallenge)
}

// proposeLocked proposes next, or defers it while the candidate in flight
// must finish first (release train, same content).
func (s *Service) proposeLocked(next *edgeconfig.Config) {
	r := s.rollout
	if next.Rev <= r.inUse {
		return // edges know that number: the same content follows under a later one (passNumbersInUse)
	}
	st := r.ctrl.State()
	if why := r.waitLocked(next, st, s.now()); why != "" {
		r.deferred = next
		s.log.Info("rollout: revision waits for the candidate in flight", "rev", next.Rev, "candidate", st.Candidate,
			"phase", st.Phase, "why", why)
		return
	}
	if h := r.halt; h != nil && next.Epoch == st.Epoch && next.Rev >= h.Rev && next.Digest == h.Digest {
		s.restoreHaltLocked(next, h)
		return
	}
	a := s.assessLocked(next, r.materials[next])
	r.candidate, r.deferred = next, nil
	r.addViewLocked(next.Rev) // servable before the controller can target it
	if len(a.Violations) == 0 {
		s.observeFleetLocked() // its first stage is built from every edge live now (N1)
	}
	r.ctrl.Propose(next.Epoch, next.Rev, a.Lane, a.Violations)
	s.noteBudgetHoldLocked(next, a.Violations)
}

// waitLocked says why next must wait for the candidate in flight instead of
// superseding it at now, or "".
func (r *rolloutManager) waitLocked(next *edgeconfig.Config, st rollout.State, now time.Time) string {
	if st.Epoch != next.Epoch || next.Rev <= st.Candidate {
		return ""
	}
	c := r.candidate
	same := c != nil && c.Epoch == next.Epoch && c.Rev == st.Candidate && c.Digest == next.Digest
	switch st.Phase {
	case rollout.PhaseRolling:
		if same && st.Lane != rollout.LaneImmediate {
			return "same content as the candidate" // which reaches the edges in stages, although it is the stable one's
		}
		if r.stable != nil && sameContent(r.stable, next, now) {
			return "" // back to the stable content: a revert supersedes at once
		}
		return "a candidate is rolling out"
	case rollout.PhaseHeld, rollout.PhaseHalted:
		if same && (st.Phase == rollout.PhaseHalted || st.Candidate > r.inUse) {
			return "same content as the candidate" // unless edges run something else under its number
		}
	}
	return ""
}

// restoreHaltLocked keeps next, whose content is that of a halted candidate
// (before a restart, or superseded since), halted: it is proposed held (no
// edge is targeted) and aborted at once.
func (s *Service) restoreHaltLocked(next *edgeconfig.Config, h *rolloutHalt) {
	r := s.rollout
	r.candidate, r.deferred = next, nil
	r.halt = &rolloutHalt{Rev: next.Rev, Digest: next.Digest, Reason: h.Reason}
	r.ctrl.Propose(next.Epoch, next.Rev, r.lane, []rollout.Violation{{
		Section: "total", Rule: rollout.RuleInternal,
		Message: truncate(fmt.Sprintf("the content of candidate %d, which was halted: %s", h.Rev, h.Reason), maxLastErrorLen),
	}})
	r.ctrl.Abort()
	s.log.Warn("rollout: halted content stays halted", "rev", next.Rev, "halted", h.Rev, "reason", h.Reason)
}

// rolloutAssessment is how a config would be proposed.
type rolloutAssessment struct {
	Lane       rollout.Lane
	Violations []rollout.Violation
	Base       *edgeconfig.Config // the stable config compared with; nil if none
	Identical  bool               // same content as the stable revision
}

// assessLocked computes the lane and the violations that hold next: the
// guard's, against the stable revision's config, and a notice while that
// config is unknown or a halt is sticky. mat is next's challenge material
// (nil if unknown: then it is not challenge-only).
func (s *Service) assessLocked(next *edgeconfig.Config, mat challengeMaterial) rolloutAssessment {
	r := s.rollout
	st := r.ctrl.State()
	a := rolloutAssessment{Lane: r.lane}
	switch {
	case r.seeding:
		a.Violations = []rollout.Violation{{Section: "total", Rule: rollout.RuleInternal,
			Message: "the stable revision is being decided after a control-plane restart; edges keep what they run meanwhile"}}
		return a
	case st.Epoch != next.Epoch || st.Stable == 0:
		return a // the first revision of the epoch: the controller completes it at once
	case r.stable == nil && r.recompiledBasesLocked(st.Stable) != nil:
		if h := r.halt; h != nil {
			a.Violations = append(a.Violations, haltViolation(h))
		}
		for _, base := range r.recompiledBasesLocked(st.Stable) {
			if v := rollout.CheckWithBudget(base, next, r.budgetLocked(), s.now(), r.limits); len(v) > 0 {
				a.Violations = append(a.Violations, v...)
				break
			}
		}
		return a // in the lane of a change: what it changes for the edges is not known
	case r.stable == nil:
		a.Violations = []rollout.Violation{{Section: "total", Rule: rollout.RuleInternal, Message: truncate(fmt.Sprintf(
			"the config of stable revision %d is unknown after a control-plane restart (%s), so this change cannot be compared with it; approve to roll it out in stages (edges keep what they run until a stage targets them)",
			st.Stable, r.unknownWhy), maxLastErrorLen)}}
		return a
	}
	a.Base = r.stable
	// The first config after a rotation's grace has no previous secret any
	// more. The grace is over (edges allow a minute more for their clocks),
	// so that alone is not a change to stage or to hold.
	now := s.now()
	stable, bare := withoutEndedGraces(r.stable, now), withoutEndedGraces(next, now)
	// If several edges run something else under the stable number, next is a
	// change for them, whatever it is for the others: it takes the stages of
	// one, so that it does not reach them all at once.
	several := s.severalRunOtherLocked(r.stable)
	faster := func(l rollout.Lane) {
		if !several {
			a.Lane = l
		}
	}
	if stable.Digest == bare.Digest {
		a.Identical = true
		faster(rollout.LaneImmediate)
		return a
	}
	if challengeOnly(stable, bare, r.materials[r.stable], mat) {
		// Nothing but challenge material: no guard, budget or halt holds
		// it (it carries no change they could be about).
		if r.lane != rollout.LaneImmediate {
			faster(rollout.LaneChallenge)
		}
		return a
	}
	if h := r.halt; h != nil {
		a.Violations = append(a.Violations, haltViolation(h))
	}
	a.Violations = append(a.Violations, rollout.CheckWithBudget(r.stable, next, r.budgetLocked(), now, r.limits)...)
	if r.lane != rollout.LaneImmediate && purgeOnly(stable, bare) {
		faster(rollout.LaneEmergency)
	}
	return a
}

// haltViolation holds what comes after the halted candidate h.
func haltViolation(h *rolloutHalt) rollout.Violation {
	return rollout.Violation{Section: "total", Rule: rollout.RuleInternal, Message: truncate(fmt.Sprintf(
		"candidate %d was halted (%s); this revision still carries its changes unless they were reverted: approve to roll it out in stages, or revert the change",
		h.Rev, h.Reason), maxLastErrorLen)}
}

// sameContent reports whether a and b have the same content at now, a
// rotation's ended grace not counted.
func sameContent(a, b *edgeconfig.Config, now time.Time) bool {
	return a.Digest == b.Digest || withoutEndedGraces(a, now).Digest == withoutEndedGraces(b, now).Digest
}

// withoutEndedGraces returns c without the previous tunnel secrets whose
// grace has ended at now, with its digest: c itself, which is not modified,
// when it has none.
func withoutEndedGraces(c *edgeconfig.Config, now time.Time) *edgeconfig.Config {
	cp := c
	for i, t := range c.Tunnels {
		if t.Name == t.DisplayName() {
			continue
		}
		auth, err := t.Auth()
		if err != nil || auth.PreviousSecretSHA256 == "" || now.Before(auth.PreviousSecretExpiresAt) {
			continue
		}
		auth.PreviousSecretSHA256, auth.PreviousSecretExpiresAt = "", time.Time{}
		if err := t.SetAuth(auth); err != nil {
			continue
		}
		if cp == c {
			dup := *c
			dup.Tunnels = slices.Clone(c.Tunnels)
			cp = &dup
		}
		cp.Tunnels[i] = t
	}
	if cp != c {
		cp.Digest = edgeconfig.ComputeDigest(cp)
	}
	return cp
}

// purgeOnly reports whether a and b differ only in cache purges (and the
// SOA serials a purge bumps).
func purgeOnly(a, b *edgeconfig.Config) bool {
	return differOnlyIn(a, b, materialPurges, nil, nil)
}

// challengeOnly reports whether a and b differ only in the control plane's
// own ACME challenge material: http-01 tokens (Config.HTTPChallenges, which
// only challenges fill), the record lines of its dns-01 challenges (ma and
// mb: a's and b's challengeMaterial) and the SOA serials a challenge bumps.
// A TXT record a tenant wrote, even under an _acme-challenge name, is not
// challenge material: a change of it takes the normal lane, guarded. False
// when either material is unknown (nil).
func challengeOnly(a, b *edgeconfig.Config, ma, mb challengeMaterial) bool {
	return ma != nil && mb != nil && differOnlyIn(a, b, materialChallenges, ma, mb)
}

// challengeMaterial is the record lines a config's dns-01 challenges
// became, by zone ID (lines of the zone's Records). Non-nil once known,
// even if empty.
type challengeMaterial map[string]map[string]bool

// challengeMaterialOf returns the record lines of c that are dns-01
// challenges of chs: TXT lines under an _acme-challenge name whose zone,
// owner name and value are those of a challenge (the compiler renders each
// live challenge as one such line). A tenant's TXT record is in it only if
// it has the zone, name and value of a challenge, which is then the same
// material. Never nil.
func challengeMaterialOf(c *edgeconfig.Config, chs []*model.Challenge) challengeMaterial {
	type key struct{ name, value string }
	byZone := make(map[string]map[key]bool)
	for _, ch := range chs {
		if ch == nil || ch.Type != "dns-01" {
			continue
		}
		if byZone[ch.ZoneID] == nil {
			byZone[ch.ZoneID] = make(map[key]bool)
		}
		byZone[ch.ZoneID][key{strings.ToLower(ch.Name), ch.Value}] = true
	}
	out := make(challengeMaterial)
	if c == nil {
		return out
	}
	for _, z := range c.Zones {
		keys := byZone[z.ID]
		if len(keys) == 0 {
			continue
		}
		for _, line := range z.Records {
			if !acmeTXTLine(line) {
				continue
			}
			rr, err := dns.NewRR(line)
			txt, ok := rr.(*dns.TXT)
			if err != nil || !ok {
				continue
			}
			if keys[key{strings.ToLower(strings.TrimSuffix(txt.Hdr.Name, ".")), strings.Join(txt.Txt, "")}] {
				if out[z.ID] == nil {
					out[z.ID] = make(map[string]bool)
				}
				out[z.ID][line] = true
			}
		}
	}
	return out
}

// acmeChallengeLabel starts the owner name of an ACME dns-01 challenge
// (RFC 8555 section 8.4).
const acmeChallengeLabel = "_acme-challenge."

// acmeTXTLine reports whether a record line ("<owner> <ttl> IN <type>
// <rdata...>") is a TXT record under an _acme-challenge name.
func acmeTXTLine(line string) bool {
	f := strings.Fields(line)
	return len(f) >= 4 && strings.EqualFold(f[3], "TXT") &&
		len(f[0]) > len(acmeChallengeLabel) && strings.EqualFold(f[0][:len(acmeChallengeLabel)], acmeChallengeLabel)
}

// material selects what differOnlyIn ignores.
type material int

const (
	materialPurges material = iota
	materialChallenges
)

// differOnlyIn reports whether a and b differ, but not once m (and every
// zone's SOA serial) is taken out of both; ma and mb are their challenge
// material (materialChallenges only).
func differOnlyIn(a, b *edgeconfig.Config, m material, ma, mb challengeMaterial) bool {
	if a.Digest == b.Digest {
		return false
	}
	da, db := edgeconfig.ComputeDigest(without(a, m, ma)), edgeconfig.ComputeDigest(without(b, m, mb))
	return da != "" && da == db
}

// without returns a copy of c without m (purges: every zone's purge data
// zeroed; challenges: the http-01 tokens and the record lines of mat, c's
// challenge material) and with every SOA serial set to 0. c is not
// modified.
func without(c *edgeconfig.Config, m material, mat challengeMaterial) *edgeconfig.Config {
	cp := *c
	if m == materialChallenges {
		cp.HTTPChallenges = nil
	}
	cp.Zones = slices.Clone(c.Zones)
	for i := range cp.Zones {
		z := &cp.Zones[i]
		if m == materialPurges && z.Cache != nil {
			cc := *z.Cache
			cc.PurgedBefore, cc.Purges = time.Time{}, nil
			z.Cache = &cc
		}
		challenges := mat[z.ID] // nil unless materialChallenges
		recs := make([]string, 0, len(z.Records))
		for _, line := range z.Records {
			if m == materialChallenges && challenges[line] {
				continue
			}
			// "<owner> <ttl> IN SOA <mname> <rname> <serial> <timers...>"
			if f := strings.Fields(line); len(f) >= 7 && f[3] == "SOA" {
				f[6] = "0"
				line = strings.Join(f, " ")
			}
			recs = append(recs, line)
		}
		z.Records = recs
	}
	return &cp
}

// ---- rollout loop ---------------------------------------------------------------

// runRollout feeds the edges' statuses to the controller (rolloutTick)
// every RolloutTick, and sooner when woken, until ctx ends:
//
//   - every publish wakes it (rolloutPublish), and so does an operator's
//     approval or abort (ApproveRollout, AbortRollout): an approved
//     immediate-lane candidate is followed at once, and a revision the
//     release train deferred behind an aborted one is proposed at once;
//   - while a candidate rolls in a lane without bakes (immediate, or the
//     challenge lane), so does every change the Hub sees (an edge's report
//     or poll): each of its stages passes as soon as its edges report it,
//     so it completes, and the revision the release train deferred behind
//     it is proposed and reaches the edges, without waiting for a tick.
//
// Runs are at least rolloutWakeGap apart (or RolloutTick, if shorter), so a
// stream of publishes or reports cannot make the loop spin; the tick stays
// the fallback for everything else (bakes, apply timeouts, seeding).
func (s *Service) runRollout(ctx context.Context) {
	r := s.rollout
	if !s.hub.Targeted() && r.lane != rollout.LaneImmediate {
		s.log.Warn("rollout: the config hub has no Target hook; every edge receives the latest config and staged rollout is NOT enforced (wire HubOptions.Target to Service.RolloutTarget)")
	}
	tick := time.NewTicker(r.tick)
	defer tick.Stop()
	gap := time.NewTimer(0)
	defer gap.Stop()
	var changed <-chan struct{} // the Hub's change channel, while a candidate rolls without bakes
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-r.wake:
		case <-changed:
		}
		// The rate bound: wait out the rest of the gap since the last run.
		select {
		case <-ctx.Done():
			return
		case <-gap.C:
		}
		next := s.hub.Changed() // taken before the edges are read: no report is missed
		s.rolloutTick()
		changed = nil
		if r.fastRolling() {
			changed = next
		}
		gap.Reset(min(rolloutWakeGap, r.tick))
	}
}

// rolloutTick decides a pending stable revision, observes the edges once,
// proposes a deferred revision once its candidate completed or halted, and
// wakes the Hub's waiters if any target changed.
//
// The edges are read with the rollout lock held, as observeFleetLocked
// reads them: the controller is never fed a view older than one it already
// had. A view read before the lock could predate a stage started in
// between (a publish, the end of the report round, an approval) from a
// fresher view; once that candidate rolls, Observe rebuilds the stage from
// the older view, and an edge missing from it (the canary, back after the
// read) would lose the stage to the next edge by rollout order, which the
// Hub's woken long-polls then serve the candidate (finding N1).
func (s *Service) rolloutTick() {
	r := s.rollout
	r.runs.Add(1)
	r.mu.Lock()
	pending := r.seeding && r.roundEnded
	r.mu.Unlock()
	if pending {
		s.seedRound(false)
	}
	defer s.takeNumbers() // after the lock is released
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	edges := s.hub.EdgesWithoutSummary()
	s.logRefusalsLocked(edges) // edge_configs.go
	if !r.seeding {
		s.noteReportsLocked(edges)
	}
	obs := s.observedLocked(edges)
	r.ctrl.Observe(obs, s.now())
	s.advanceDeferredLocked()
	targets := make(map[string]uint64, len(edges))
	for _, e := range edges {
		if e.Live {
			targets[e.EdgeID] = r.ctrl.Target(e.EdgeID, e.Cohort)
		}
	}
	s.syncRolloutLocked(targets)
}

// observedLocked returns the statuses to feed to Observe: every live edge,
// plus every edge that stopped reporting while the rolling candidate
// targets it. The latter counts as running nothing (its last report says
// nothing about what it runs now, and a candidate that crashes an edge may
// do so after it reported applying it): it keeps its stage from passing,
// and once the gate's ApplyTimeout has passed since the edge was first
// targeted the rollout halts. Leaving it out instead would make the next
// edge by rollout order a member of the stage (an edge leaves the live set
// LiveWindow after its last report, possibly before its apply timeout), so
// a candidate that kills the edges it reaches would walk through the fleet
// one edge at a time and never halt. An edge silent before the candidate
// targeted it is left out, as the controller expects. So is the rejection of
// a config that the Hub had not served the edge (RejectedEarly): it says
// nothing about the candidate of that number. If the edge refuses the
// candidate itself for the same reason, the apply timeout halts the rollout.
func (s *Service) observedLocked(edges []configsync.EdgeState) []configsync.Status {
	r := s.rollout
	st := r.ctrl.State()
	rolling := st.Phase == rollout.PhaseRolling && st.Candidate != st.Stable
	obs := make([]configsync.Status, 0, len(edges))
	var silent []string
	for _, e := range edges {
		if e.RejectedEarly {
			e.Rejected = nil
		}
		switch {
		case e.Live:
			obs = append(obs, e.Status)
		case rolling && r.ctrl.Target(e.EdgeID, e.Cohort) == st.Candidate:
			ms := e.Status
			ms.Applied, ms.Gate = configsync.Version{}, configsync.GateMetrics{}
			obs = append(obs, ms)
			silent = append(silent, e.EdgeID)
		}
	}
	if !slices.Equal(silent, r.lastSilent) {
		if len(silent) > 0 {
			s.log.Warn("rollout: edges stopped reporting while the candidate targets them; they count as not running it until they report again or the apply timeout halts the rollout",
				"candidate", st.Candidate, "edges", strings.Join(silent, ","))
		}
		r.lastSilent = silent
	}
	return obs
}

// observeFleetLocked feeds the edges the Hub knows now to the controller
// right before a stage may start (the Propose of a candidate nothing holds,
// Approve). The controller builds a stage's members (the canary first)
// from the edges and cohorts of its last Observe, and the rollout loop
// feeds it only every RolloutTick (or when woken): without this, a stage
// started between two runs of the loop is built from the edges live at the
// last run. After a restart those are the edges that had reconnected by
// then, so the canary was whichever edge came back first instead of the
// canary cohort's (finding N1: a non-canary edge was offered the candidate
// first; the Hub's long-polls are woken at once, so it was served before
// the next run moved the canary stage to the canary). With every live edge
// observed, the canary is chosen by the controller's rule alone: the live
// edges of the canary cohort, or, if none has reported, the first live edge
// by rollout order. rolloutTick reads the edges under the same lock, so the
// loop's next Observe is never of a view older than this one. A rolling
// candidate is not observed here (Observe would advance or halt it: that
// is the loop's job); a stage starts while one rolls only for a revert to
// the stable content or a new epoch (complete at once), which have no canary,
// except for a revert while several edges run other content than the stable
// revision's: its first stage may be built from a view up to one tick old.
func (s *Service) observeFleetLocked() {
	r := s.rollout
	if r.ctrl.State().Phase == rollout.PhaseRolling {
		return
	}
	r.ctrl.Observe(s.observedLocked(s.hub.EdgesWithoutSummary()), s.now())
}

// advanceDeferredLocked proposes the deferred revision once the candidate it
// waits for completed or halted (then it is held: halts are sticky), unless
// it has the halted content.
func (s *Service) advanceDeferredLocked() {
	r := s.rollout
	d := r.deferred
	if d == nil {
		return
	}
	st := r.ctrl.State()
	switch {
	case st.Epoch != d.Epoch || d.Rev <= st.Candidate:
		r.deferred = nil
	case st.Phase == rollout.PhaseComplete:
		s.syncRolloutLocked(nil) // the completed candidate's config becomes the stable one first
		s.proposeLocked(d)
	case st.Phase == rollout.PhaseHalted:
		if c := r.candidate; c != nil && c.Digest == d.Digest {
			return // the halted content stays halted
		}
		s.syncRolloutLocked(nil) // the halt becomes sticky first
		s.proposeLocked(d)
	}
}

// syncRolloutLocked brings everything that follows the controller up to
// date after it may have changed: the stable config, the sticky halt, the
// revisions RolloutTarget may name, the Hub's pins, the transition log and,
// if the state changed or any of targets (the live edges' targets, nil to
// skip the comparison) did, the Hub's waiters.
func (s *Service) syncRolloutLocked(targets map[string]uint64) {
	r := s.rollout
	st := r.ctrl.State()
	prev := r.stable
	switch {
	case st.Stable == 0:
		r.stable = nil
	case r.stable == nil || r.stable.Epoch != st.Epoch || r.stable.Rev != st.Stable:
		r.stable = nil // unknown, unless the candidate just completed
		if c := r.candidate; c != nil && c.Epoch == st.Epoch && c.Rev == st.Stable {
			r.stable = c
		}
	}
	s.noteBudgetLocked(prev)
	switch h := r.halt; {
	case st.Phase == rollout.PhaseHalted && st.Candidate > st.Stable && (h == nil || h.Rev != st.Candidate):
		d := ""
		if c := r.candidate; c != nil && c.Epoch == st.Epoch && c.Rev == st.Candidate {
			d = c.Digest
		}
		r.halt = &rolloutHalt{Rev: st.Candidate, Digest: d, Reason: st.Halt}
	case h != nil && st.Stable > h.Rev:
		r.halt = nil // a later revision completed
	}
	var view []uint64
	if r.stable != nil {
		view = append(view, r.stable.Rev)
	}
	if c := r.candidate; c != nil && st.Phase == rollout.PhaseRolling && c.Epoch == st.Epoch && c.Rev == st.Candidate {
		view = append(view, c.Rev)
	}
	r.view.Store(&view)
	pins := []uint64{st.Stable, st.Candidate}
	if f := r.fileStable; f != nil {
		pins = append(pins, f.Rev) // until the stable revision is decided
	}
	s.hub.Pin(pins...)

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
		msg := "rollout: candidate halted; every edge targets the stable revision"
		if r.stable == nil {
			msg = "rollout: candidate halted; the stable revision's config is not known, so edges that run the candidate keep it until a later revision is approved"
		}
		s.log.Error(msg, "rev", st.Candidate, "stable", st.Stable, "reason", st.Halt)
	}
	return true
}

// unlockAfter releases the manager's lock at the end of a locked section
// and reports whether the state file must be written.
func (r *rolloutManager) unlockAfter() bool {
	want := r.persistedLocked()
	need := r.file != "" && !r.fileHeld && want.stable != 0 && want != r.written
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

// stableToSaveLocked returns the stable config the state file should hold,
// or nil while there is nothing to save. While the stable revision is
// unknown after a restart, that is the one the file held already: the file
// then still names the last proposed revision, and the next restart judges
// it by the edges' reports again.
func (r *rolloutManager) stableToSaveLocked() *edgeconfig.Config {
	if r.stable != nil {
		return r.stable
	}
	if c := r.candidate; !r.seeding && r.saved != nil && c != nil && c.Epoch == r.saved.Epoch && c.Rev > r.saved.Rev {
		return r.saved
	}
	return nil
}

// persistedLocked is what the state file should hold now.
func (r *rolloutManager) persistedLocked() rolloutPersisted {
	st := r.ctrl.State()
	p := rolloutPersisted{epoch: st.Epoch}
	if c := r.stableToSaveLocked(); c != nil {
		p.stable = c.Rev
	}
	if h := r.halt; h != nil && h.Rev > p.stable {
		p.halted, p.haltDigest = h.Rev, h.Digest
	}
	if c := r.candidate; c != nil && c.Epoch == p.epoch && c.Rev > p.stable {
		p.proposed, p.propDigest, p.propAsOf = c.Rev, c.Digest, c.Generated.UnixNano()
	}
	if r.budgetWindow > 0 {
		p.budget = r.budgetGen
	}
	return p
}

// persistRollout writes the state file if it is behind. Writes are
// serialised; each writes the latest state. A failed write leaves the file
// behind the real state, so it is removed (best effort): a restart then
// decides the stable revision from the edges alone. (A file that could not
// be removed, or one left behind by a crash before its write, is checked
// against the edges at the restart anyway.) The write is retried at the
// next change of state or rollout tick.
func (s *Service) persistRollout() {
	r := s.rollout
	r.persistMutex.Lock()
	defer r.persistMutex.Unlock()
	r.mu.Lock()
	want, stable := r.persistedLocked(), r.stableToSaveLocked()
	reason := ""
	if r.halt != nil {
		reason = r.halt.Reason
	}
	current := want == r.written
	var budget *rollout.BudgetState
	if !current && r.budgetWindow > 0 {
		bs := r.budget.State()
		budget = &bs
	}
	r.mu.Unlock()
	if current || want.stable == 0 || stable == nil {
		return
	}
	err := s.writeRolloutState(want, stable, reason, budget)
	removed := false
	if err != nil {
		rmErr := r.removeFile()
		removed = rmErr == nil
		if rmErr != nil {
			err = fmt.Errorf("%w; the stale state file could not be removed either: %v", err, rmErr)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		msg := truncate(err.Error(), maxLastErrorLen)
		if msg != r.persistErr {
			s.log.Error("rollout: saving the rollout state failed; a restart decides the stable revision from the edges", "err", err, "stale_file_removed", removed)
		}
		r.persistErr = msg
		if removed {
			r.written = rolloutPersisted{}
		}
		return
	}
	r.persistErr = ""
	r.written = want
}

// removeFile removes the state file; a missing file is not an error.
func (r *rolloutManager) removeFile() error {
	if err := removeRolloutFile(r.file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// writeRolloutState writes the file for want. Called with persistMutex
// held; the stable config's encoding is cached across writes.
func (s *Service) writeRolloutState(want rolloutPersisted, stable *edgeconfig.Config, reason string, budget *rollout.BudgetState) error {
	r := s.rollout
	key := rolloutPersisted{epoch: want.epoch, stable: want.stable}
	if r.encodedStab == nil || r.encodedOf != key {
		b, err := encodeStable(stable)
		if err != nil {
			return fmt.Errorf("control: encode stable revision %d: %w", stable.Rev, err)
		}
		r.encodedStab, r.encodedOf = b, key
	}
	f := &rolloutFile{Format: rolloutFileFormat, Epoch: want.epoch, Stable: want.stable, Config: r.encodedStab, Budget: budget}
	if !r.otherCompiler.Load() {
		f.Compiler = rolloutFileCompiler
	}
	if want.halted != 0 {
		f.Halted = &rolloutHalt{Rev: want.halted, Digest: want.haltDigest, Reason: truncate(reason, maxLastErrorLen)}
	}
	if want.proposed != 0 {
		f.Proposed = &rolloutProposed{Rev: want.proposed, Digest: want.propDigest, Compiled: time.Unix(0, want.propAsOf).UTC()}
	}
	return r.write(r.file, f)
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
	// Latest is the latest revision handed to the Hub (0: none).
	Latest uint64 `json:"latest"`
	// StableKnown reports that the stable revision's config is known; it is
	// not after a restart that could not tell what completed.
	StableKnown bool `json:"stable_known"`
	// StickyHalt is the halt that still holds later revisions for approval
	// while the phase does not show it: a later candidate is held or rolls,
	// or, after a restart, the halted revision is the stable one because
	// most edges run it (StableKnown is false then: it is not offered to
	// other edges, and a new edge gets no config until a later one is
	// approved).
	StickyHalt string `json:"sticky_halt,omitempty"`
	// Deferred is the latest revision while it waits for the candidate in
	// flight: it is proposed once the candidate completes or halts.
	Deferred uint64 `json:"deferred,omitempty"`
	// Seeding: the stable revision is being decided after a start; edges
	// keep what they run meanwhile.
	Seeding bool `json:"seeding,omitempty"`
	// SeedHold says why the stable revision cannot be decided from the
	// edges' reports. Every edge keeps what it runs until edges that run a
	// revision of this epoch report, or an operator approves Latest
	// (POST /config/rollout/approve), which then reaches every edge at once.
	SeedHold string `json:"seed_hold,omitempty"`
	// Restored says how the stable revision was decided at start:
	// "file" (RolloutStateFile), "edges", "approved" (SeedHold approved),
	// or "" (a first revision, or a store reset).
	Restored string `json:"restored,omitempty"`
	// PersistError is the last failure to read or write the state file.
	PersistError string `json:"persist_error,omitempty"`
	// SigningKeys are the KeyIDs every published config is signed with.
	SigningKeys []string `json:"signing_keys"`
	// SigningKeyAlgs is the signature algorithm of each key of
	// SigningKeys, in the same order (edgeconfig.AlgEd25519 "ed25519",
	// edgeconfig.AlgMLDSA65 "mldsa65"): the algorithms every published
	// config is signed with. SigningKeys stays a list of key ids for the
	// clients that read it; both are empty lists without signing keys.
	SigningKeyAlgs []string `json:"signing_key_algs"`
	// KeysSince is the first revision this control plane compiled and
	// signed with every key of SigningKeys (0: none yet). An edge that runs
	// an older revision may run a copy signed by other keys (a stable
	// revision restored at a restart is re-signed, but edges that already
	// run it keep their copy): see the rotation steps of
	// Options.SigningKeys.
	KeysSince uint64 `json:"keys_since"`
	// Budget is the change budget (budget.go): the stable revisions of its
	// window, the most items each section had in them and the members of
	// zones, lists, tunnels and edge addresses they removed. A candidate
	// that would leave a section more than the shrink limit below that
	// peak, or empty it, or remove more than the shrink limit of a keyed
	// section's peak within the window, is held (rules budget_shrink,
	// budget_emptied). Held is set while such a hold keeps the window from
	// sliding (until a revision is stable). nil when the budget is
	// disabled.
	Budget *RolloutBudget `json:"budget,omitempty"`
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
		SeedHold:     r.seedHold,
		Restored:     r.restored,
		PersistError: r.persistErr,
		SigningKeys:  s.signer.keyIDs(),
		Budget:       s.budgetViewLocked(),
	}
	if out.Stable == 0 {
		out.StableKnown = false
	}
	if l := r.latest; l != nil {
		out.Latest = l.Rev
	}
	if d := r.deferred; d != nil {
		out.Deferred = d.Rev
	}
	if h := r.halt; h != nil {
		if out.Phase != rollout.PhaseHalted {
			out.StickyHalt = truncate(fmt.Sprintf("revision %d was halted: %s", h.Rev, h.Reason), maxLastErrorLen)
		} else if h.Rev == out.Candidate && h.Reason != "" {
			out.Halt = h.Reason // the original reason of a halt kept across a restart
		}
	}
	if k := r.keysSince; k.Epoch == out.Epoch {
		out.KeysSince = k.Rev
	}
	if out.SigningKeys == nil {
		out.SigningKeys = []string{}
	}
	out.SigningKeyAlgs = signingKeyAlgs(s.signer)
	return out
}

// signingKeyAlgs returns the algorithm of each signing key, in the order
// of g.keyIDs (RolloutState.SigningKeyAlgs); never nil.
func signingKeyAlgs(g signer) []string {
	algs := make([]string, len(g.signers))
	for i, k := range g.signers {
		algs[i] = k.Alg()
	}
	return algs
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
	edges := s.hub.EdgesWithoutSummary()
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
// canary (or completes at once if there is no stable revision). During a
// seed hold (RolloutState.SeedHold) rev must be the latest revision, which
// then completes at once: every edge is sent it. It is an
// ErrRolloutConflict if nothing is held, if rev is not the held one, or if
// edges know the number rev with other content (a later one follows).
func (s *Service) ApproveRollout(ctx context.Context, rev uint64) (RolloutState, error) {
	if err := ctx.Err(); err != nil {
		return RolloutState{}, err
	}
	r := s.rollout
	r.mu.Lock()
	defer s.rolloutEffects(r.unlockAfter)
	if r.seeding {
		return s.approveSeedHoldLocked(rev)
	}
	st := r.ctrl.State()
	switch {
	case st.Phase != rollout.PhaseHeld:
		return RolloutState{}, fmt.Errorf("%w: no candidate is held for approval (phase %s)", ErrRolloutConflict, st.Phase)
	case rev != st.Candidate:
		return RolloutState{}, fmt.Errorf("%w: revision %d is not the held candidate (%d)", ErrRolloutConflict, rev, st.Candidate)
	case s.approvalInUseLocked(rev):
		return RolloutState{}, numberInUseErr(rev)
	}
	if c := r.candidate; c != nil && c.Rev == rev && c.Epoch == st.Epoch {
		r.addViewLocked(rev)
	}
	s.observeFleetLocked() // the canary stage is built from every edge live now (N1)
	if err := r.ctrl.Approve(rev); err != nil {
		return RolloutState{}, fmt.Errorf("%w: %v", ErrRolloutConflict, err)
	}
	r.budget.Approve(rev) // once it is stable, the budget counts from it
	s.log.Warn("rollout: held candidate approved", "rev", rev, "violations", len(st.Held))
	s.syncRolloutLocked(nil)
	r.poke() // the loop's last run saw it held: in the immediate lane it now follows the edges' reports
	return s.rolloutStateLocked(), nil
}

// numberInUseErr refuses the approval of a number that edges know from before
// the store was restored.
func numberInUseErr(rev uint64) error {
	return fmt.Errorf("%w: edges run another revision with the number %d, from before the store was restored from a backup, and would keep it; a later one follows at once: approve that", ErrRolloutConflict, rev)
}

// approveSeedHoldLocked approves the latest revision while the stable
// revision cannot be decided: it completes at once.
func (s *Service) approveSeedHoldLocked(rev uint64) (RolloutState, error) {
	r := s.rollout
	l := r.latest
	switch {
	case r.seedHold == "":
		return RolloutState{}, fmt.Errorf("%w: the stable revision is being decided from the edges' reports; nothing is held for approval yet", ErrRolloutConflict)
	case l == nil || l.Epoch != s.store.Epoch():
		return RolloutState{}, fmt.Errorf("%w: no revision of this store epoch is published yet", ErrRolloutConflict)
	case rev != l.Rev:
		return RolloutState{}, fmt.Errorf("%w: revision %d is not the latest revision (%d), the one a seed hold approves", ErrRolloutConflict, rev, l.Rev)
	case s.approvalInUseLocked(rev):
		return RolloutState{}, numberInUseErr(rev)
	}
	why := r.seedHold
	s.endSeedLocked(RestoredApproved)
	r.fileHalt = nil // the operator approved what the latest revision carries
	r.budget.Approve(l.Rev)
	r.candidate = l
	r.addViewLocked(l.Rev)
	r.ctrl.Propose(l.Epoch, l.Rev, r.lane, nil) // no stable revision: completes at once
	s.log.Warn("rollout: the latest revision was approved while the stable revision was unknown; every edge is sent it at once",
		"rev", l.Rev, "hold", why)
	s.syncRolloutLocked(nil)
	r.poke()
	return s.rolloutStateLocked(), nil
}

// AbortRollout halts the held or rolling candidate: every edge targets the
// stable revision again (fast revert), and later revisions are held until
// approved (halts are sticky). rev, if not 0, must be the candidate. It is
// an ErrRolloutConflict when nothing is in flight.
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
	s.syncRolloutLocked(nil)
	r.poke() // a revision the release train deferred behind it is proposed now, not a tick later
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
	// Budget is what the change budget compares it with (see
	// RolloutState.Budget); its violations are among Violations.
	Budget *RolloutBudget `json:"budget,omitempty"`
	// PublishError is why the publisher would refuse it (e.g. its size).
	PublishError string `json:"publish_error,omitempty"`
}

// PreviewRollout compiles the current store state without publishing it
// and returns its diff statistics against the stable revision, the guard's
// and the change budget's violations and the lane it would take. A state that does not compile is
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
	a := s.assessLocked(cfg, challengeMaterialOf(cfg, in.Challenges))
	st := r.ctrl.State()
	out.Budget = s.budgetViewLocked()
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
