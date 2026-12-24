package rollout

import (
	"cmp"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// CohortCanary is the cohort whose edges receive a candidate first.
const CohortCanary = "canary"

// Bounds on what the controller keeps.
const (
	maxStages = 16  // stages per plan; longer plans are truncated
	maxHeld   = 64  // violations kept for a held candidate
	maxReason = 512 // bytes of a halt reason or violation message
	// rateEpsilon absorbs float rounding so a delta exactly at the limit passes.
	rateEpsilon = 1e-9
)

// Errors returned by Approve.
var (
	ErrNotHeld       = errors.New("rollout: no candidate is held for approval")
	ErrWrongRevision = errors.New("rollout: revision is not the held candidate")
)

// Lane selects a rollout plan.
type Lane string

const (
	// LaneNormal: canary, 10%, 50%, 100%, baking 2m at each stage.
	LaneNormal Lane = "normal"
	// LaneEmergency: the same stages, baking 30s. Compressed, never skipped.
	LaneEmergency Lane = "emergency"
	// LaneImmediate: one 100% stage (dev and tests).
	LaneImmediate Lane = "immediate"
	// LaneChallenge: the canary, then every edge, without bakes. Never a
	// configured lane: the control plane picks it for a revision whose
	// only difference from the stable one is its own ACME challenge
	// material (inert: the TXT records of its dns-01 challenges and
	// http-01 tokens no visitor asks for; not TXT records a tenant wrote
	// under _acme-challenge names), which a certificate authority must see on
	// every edge before it validates. The canary must still apply it, with
	// the gate holding, before any other edge gets it.
	LaneChallenge Lane = "challenge"
)

func normalizeLane(l Lane) Lane {
	switch l {
	case LaneEmergency, LaneImmediate, LaneChallenge:
		return l
	}
	return LaneNormal // unknown lanes take the slowest plan
}

// Stage is one wave of a rollout.
type Stage struct {
	Name string `json:"name"`
	// Percent of the non-canary edges this stage targets, rounded up. 0
	// marks the canary stage: the "canary" cohort's edges, or, if there are
	// none, the first edge by rollout order. Canary edges are part of every
	// stage.
	Percent int `json:"percent"`
	// Bake is how long every edge of the stage must have run the candidate,
	// with the gate holding, before the next stage starts.
	Bake time.Duration `json:"bake"`
}

// DefaultPlan returns the stages of lane l. Unknown lanes get the normal plan.
func DefaultPlan(l Lane) []Stage {
	switch normalizeLane(l) {
	case LaneImmediate:
		return []Stage{{Name: "100%", Percent: 100}}
	case LaneChallenge:
		return []Stage{{Name: "canary", Percent: 0}, {Name: "100%", Percent: 100}}
	case LaneEmergency:
		return stagedPlan(30 * time.Second)
	default:
		return stagedPlan(2 * time.Minute)
	}
}

func stagedPlan(bake time.Duration) []Stage {
	return []Stage{
		{Name: "canary", Percent: 0, Bake: bake},
		{Name: "10%", Percent: 10, Bake: bake},
		{Name: "50%", Percent: 50, Bake: bake},
		{Name: "100%", Percent: 100},
	}
}

// normalizePlan bounds and repairs a configured plan: the first maxStages
// stages, percents clamped to 0..100, no negative bake, and a final 100%
// stage (appended if missing) so that completion means every edge was
// targeted. It returns nil, meaning "use the default", for an empty plan.
func normalizePlan(p []Stage) []Stage {
	if len(p) == 0 {
		return nil
	}
	if len(p) > maxStages {
		p = p[:maxStages]
	}
	out := make([]Stage, 0, len(p)+1)
	for _, s := range p {
		s.Percent = min(max(s.Percent, 0), 100)
		s.Bake = max(s.Bake, 0)
		if s.Name == "" {
			s.Name = "canary"
			if s.Percent > 0 {
				s.Name = fmt.Sprintf("%d%%", s.Percent)
			}
		}
		out = append(out, s)
	}
	if out[len(out)-1].Percent < 100 {
		out = append(out, Stage{Name: "100%", Percent: 100})
	}
	return out
}

// GateOptions parameterise the health gate. Zero fields take the defaults
// (DefaultGateOptions).
type GateOptions struct {
	// MinRequests: the 5xx comparison is made only when the candidate group
	// and the control group each served at least this many requests;
	// below it the comparison abstains (neither halts nor holds a stage).
	MinRequests uint64 `json:"min_requests"`
	// MaxErrorRateDelta is the largest allowed absolute increase of the
	// candidate group's 5xx ratio over the control group's.
	MaxErrorRateDelta float64 `json:"max_error_rate_delta"`
	// ApplyTimeout is how long a targeted edge may take to apply the
	// candidate, counted from when it was first targeted.
	ApplyTimeout time.Duration `json:"apply_timeout"`
}

// DefaultGateOptions returns the default gate.
func DefaultGateOptions() GateOptions {
	return GateOptions{MinRequests: 200, MaxErrorRateDelta: 0.02, ApplyTimeout: 2 * time.Minute}
}

func (g GateOptions) withDefaults() GateOptions {
	d := DefaultGateOptions()
	if g.MinRequests == 0 {
		g.MinRequests = d.MinRequests
	}
	if !(g.MaxErrorRateDelta > 0) { // zero, negative or NaN
		g.MaxErrorRateDelta = d.MaxErrorRateDelta
	}
	if g.ApplyTimeout <= 0 {
		g.ApplyTimeout = d.ApplyTimeout
	}
	return g
}

// Options configure a Controller.
type Options struct {
	// Now stamps the stage start of Propose and Approve (nil = time.Now).
	// Observe takes its time as an argument; both should use one clock.
	Now  func() time.Time
	Gate GateOptions
	// Plans overrides the plan of a lane; lanes missing from the map (or
	// mapped to an empty plan) use DefaultPlan. Plans are normalised: see
	// Stage.
	Plans map[Lane][]Stage
}

// Phase is where the current candidate is in its lifecycle.
type Phase string

// Phases of the current candidate.
const (
	PhaseIdle     Phase = "idle"     // nothing proposed yet (in this epoch)
	PhaseHeld     Phase = "held"     // the guard found violations; waiting for Approve
	PhaseRolling  Phase = "rolling"  // moving through the plan's stages
	PhaseComplete Phase = "complete" // every stage passed; Stable == Candidate
	PhaseHalted   Phase = "halted"   // a gate failed or Abort; every edge targets Stable
)

// State is a snapshot of the controller, for APIs and tests.
type State struct {
	Phase     Phase  `json:"phase"`
	Candidate uint64 `json:"candidate"`
	// Stable is the last revision that completed a rollout (0: none yet in
	// this epoch).
	Stable    uint64 `json:"stable"`
	Epoch     string `json:"epoch"`
	Lane      Lane   `json:"lane,omitempty"`
	Stage     int    `json:"stage"` // index into the lane's plan
	StageName string `json:"stage_name,omitempty"`
	// StageStarted is when the current stage started targeting its edges.
	StageStarted time.Time `json:"stage_started"`
	// Held lists the violations the candidate was held for. They are kept
	// after Approve, as a record of what was approved.
	Held []Violation `json:"held,omitempty"`
	// Halt says why the candidate was halted (Phase halted).
	Halt string `json:"halt,omitempty"`
	// Targets is how many known edges Target currently sends to Candidate.
	Targets int `json:"targets"`
}

// Controller decides which revision each edge should run. It holds one
// candidate at a time, advances it through the stages of its lane's plan as
// edge statuses pass the gate, and on any gate failure halts it so every
// edge targets Stable again (revert is the only fast global path, D3).
//
// The controller is in-memory: after a restart Stable is 0, so the first
// proposal completes immediately. To resume safely, the caller proposes the
// last revision it knows completed (persisted, or what most edges report)
// before the newest one, which then rolls out in stages. Safe for concurrent
// use.
type Controller struct {
	now   func() time.Time
	gate  GateOptions
	plans map[Lane][]Stage

	mu           sync.Mutex
	phase        Phase
	epoch        string
	stable       uint64
	candidate    uint64
	lane         Lane
	plan         []Stage
	stage        int
	stageStarted time.Time
	bakeStart    time.Time // when every edge of the stage was first seen on the candidate; zero if not
	held         []Violation
	halt         string

	cohorts     map[string]string    // edges of the last Observe -> cohort
	stageOf     map[string]int       // rolling only: first plan stage that targets the edge
	memberSince map[string]time.Time // rolling only: when each targeted edge was first targeted

	// rejections holds the rejection each edge of the last Observe reported
	// (edges reporting none are absent). Status.Rejected is historical: an
	// edge can report its last rejection until it restarts, whatever it
	// loaded since.
	rejections map[string]rejection
	// rejectedBefore (rolling only) holds, for each targeted edge, the
	// rejection it reported when the candidate was first offered to it
	// (absent: none). A rejection that names no revision and differs from
	// this baseline came after the offer: see gateFailureLocked.
	rejectedBefore map[string]rejection
}

// rejection is what an edge reported about the last config it rejected.
type rejection struct {
	ver configsync.Version
	err string
}

// New returns an idle controller.
func New(o Options) *Controller {
	c := &Controller{now: o.Now, gate: o.Gate.withDefaults(), plans: make(map[Lane][]Stage), phase: PhaseIdle}
	if c.now == nil {
		c.now = time.Now
	}
	for _, l := range []Lane{LaneNormal, LaneEmergency, LaneImmediate, LaneChallenge} {
		p := normalizePlan(o.Plans[l])
		if p == nil {
			p = DefaultPlan(l)
		}
		c.plans[l] = p
	}
	return c
}

// Propose makes rev the candidate. Violations (from Check) hold it until
// Approve. A newer revision supersedes the candidate in flight, whatever its
// phase: stages restart at the canary, and edges that ran the superseded
// candidate go back to Stable unless the new stage targets them.
//
// With no stable revision (the first revision ever, or the first of a new
// epoch: a reset store shares no revisions with the old one) an unheld
// candidate completes immediately; while such a candidate is held, Target
// returns 0.
//
// Proposals of revision 0, of a revision not newer than the candidate or
// Stable of the same epoch (stale or repeated), are ignored.
func (c *Controller) Propose(epoch string, rev uint64, lane Lane, violations []Violation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if rev == 0 {
		return
	}
	if epoch != c.epoch {
		c.epoch, c.stable, c.candidate = epoch, 0, 0
	} else if rev <= c.candidate || rev <= c.stable {
		return
	}
	now := c.now()
	c.candidate = rev
	c.lane = normalizeLane(lane)
	c.plan = c.plans[c.lane]
	c.stage, c.stageStarted, c.bakeStart = 0, now, time.Time{}
	c.halt = ""
	c.held = cloneViolations(violations)
	c.stageOf, c.memberSince, c.rejectedBefore = nil, nil, nil
	switch {
	case len(c.held) > 0:
		c.phase = PhaseHeld
	case c.stable == 0:
		c.completeLocked()
	default:
		c.startRollingLocked(now)
	}
}

// Approve releases the held candidate rev: it starts rolling at the canary
// (or completes at once if there is no stable revision).
func (c *Controller) Approve(rev uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.phase != PhaseHeld {
		return ErrNotHeld
	}
	if rev != c.candidate {
		return fmt.Errorf("%w: %d (held: %d)", ErrWrongRevision, rev, c.candidate)
	}
	if c.stable == 0 {
		c.completeLocked()
		return nil
	}
	c.startRollingLocked(c.now())
	return nil
}

// Abort halts a held or rolling candidate: every edge targets Stable. It
// does nothing in other phases.
func (c *Controller) Abort() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.phase == PhaseHeld || c.phase == PhaseRolling {
		c.haltLocked("aborted")
	}
}

// Observe records the edges' latest statuses (the live edges; an edge that
// stops reporting should be left out, or it will time out the rollout) and
// advances the rollout:
//
//   - Any edge reporting Rejected == Candidate or Reverted from Candidate,
//     a targeted edge not on Candidate reporting a new rejection that names
//     no revision (see below), any edge on Candidate with Panics > 0, a
//     candidate 5xx ratio more than MaxErrorRateDelta above the control
//     group's (once both groups have MinRequests), or a targeted edge not on
//     Candidate ApplyTimeout after it was first targeted, halts the rollout.
//   - Status.Rejected is historical (an edge can report its last rejection
//     until it restarts), so a rejection never halts a later candidate by
//     itself. A rejection that names no revision (Rev 0 or no epoch: the
//     edge could not read the config it fetched, not even its envelope) is
//     attributed to the candidate when the edge is targeted, does not run
//     Candidate, and reports it differently (version or error text) from
//     what it reported when the candidate was first offered to it: nothing
//     else was offered to it since. An unchanged rejection (the same text
//     again) cannot be told apart from the old one; the apply timeout
//     catches that edge instead.
//   - A stage passes once every edge it targets runs Candidate, has done so
//     for the stage's Bake, and the gate holds. Passing the last stage
//     completes the rollout: Stable = Candidate.
//
// A stage that targets no edges (no edges known) does not pass: the rollout
// waits for evidence. Edges are identified by EdgeID (empty IDs ignored, a
// repeated ID's last status wins) and bounded by configsync.MaxEdges (the
// lowest IDs are kept). now is the time of the observation.
func (c *Controller) Observe(edges []configsync.Status, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() {
		// A controller bug must never leave a candidate rolling: fail safe
		// to Stable.
		if r := recover(); r != nil && c.phase == PhaseRolling {
			c.haltLocked(fmt.Sprintf("internal error: %v", r))
		}
	}()
	obs := dedupe(edges)
	c.cohorts = make(map[string]string, len(obs))
	c.rejections = make(map[string]rejection)
	for i := range obs {
		c.cohorts[obs[i].EdgeID] = obs[i].Cohort
		if r := obs[i].Rejected; r != nil {
			c.rejections[obs[i].EdgeID] = rejection{ver: *r, err: obs[i].Error}
		}
	}
	if c.phase != PhaseRolling {
		return
	}
	c.recomputeOrderLocked()
	c.refreshMembersLocked(now)
	for range len(c.plan) + 1 { // each iteration passes at most one stage
		if reason := c.gateFailureLocked(obs, now); reason != "" {
			c.haltLocked(reason)
			return
		}
		if !c.stagePassedLocked(obs, now) {
			return
		}
		c.advanceLocked(now)
		if c.phase != PhaseRolling {
			return
		}
	}
}

// Target returns the revision edgeID should run now: Candidate if the
// current stage (or an earlier one) targets the edge, otherwise Stable.
// Membership is computed from the edges and cohorts of the last Observe, so
// that targeting and gate accounting share one view; cohort (the caller's
// view of the edge's cohort) is informational. An edge unknown to the last
// Observe gets Stable. Target returns 0 when no revision of the current
// epoch is approved yet (nothing proposed, or the first candidate is held or
// halted): the caller then serves nothing new and edges keep what they run.
func (c *Controller) Target(edgeID, cohort string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.targetLocked(edgeID)
}

// State returns a snapshot of the controller.
func (c *Controller) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := State{
		Phase:        c.phase,
		Candidate:    c.candidate,
		Stable:       c.stable,
		Epoch:        c.epoch,
		Lane:         c.lane,
		Stage:        c.stage,
		StageStarted: c.stageStarted,
		Held:         slices.Clone(c.held),
		Halt:         c.halt,
	}
	if c.stage < len(c.plan) {
		s.StageName = c.plan[c.stage].Name
	}
	if c.candidate != 0 {
		for id := range c.cohorts {
			if c.targetLocked(id) == c.candidate {
				s.Targets++
			}
		}
	}
	return s
}

func (c *Controller) targetLocked(id string) uint64 {
	if c.phase != PhaseRolling {
		return c.stable // == Candidate once complete
	}
	if c.stable == 0 {
		return c.candidate
	}
	if s, ok := c.stageOf[id]; ok && s <= c.stage {
		return c.candidate
	}
	return c.stable
}

func (c *Controller) startRollingLocked(now time.Time) {
	c.phase = PhaseRolling
	c.stage, c.stageStarted, c.bakeStart = 0, now, time.Time{}
	c.memberSince = make(map[string]time.Time)
	c.rejectedBefore = make(map[string]rejection)
	c.recomputeOrderLocked()
	c.refreshMembersLocked(now)
}

func (c *Controller) completeLocked() {
	c.phase = PhaseComplete
	c.stable = c.candidate
	if n := len(c.plan); n > 0 {
		c.stage = n - 1
	}
	c.bakeStart = time.Time{}
	c.stageOf, c.memberSince, c.rejectedBefore = nil, nil, nil
}

func (c *Controller) haltLocked(reason string) {
	c.phase = PhaseHalted
	c.halt = truncate(reason, maxReason)
	c.bakeStart = time.Time{}
	c.stageOf, c.memberSince, c.rejectedBefore = nil, nil, nil
}

func (c *Controller) advanceLocked(now time.Time) {
	if c.stage+1 >= len(c.plan) {
		c.completeLocked()
		return
	}
	c.stage++
	c.stageStarted, c.bakeStart = now, time.Time{}
	c.refreshMembersLocked(now)
}

func (c *Controller) recomputeOrderLocked() {
	canary, others := order(c.cohorts)
	c.stageOf = stageMembership(c.plan, canary, others)
}

// refreshMembersLocked starts the apply clock (at t) of edges the current
// stage newly targets and forgets edges it no longer targets.
//
// It also records, for each newly targeted edge, the rejection it reported
// in the last Observe: that report predates the offer of the candidate
// (Target sent the edge Stable until now), so it is the baseline a later
// rejection is compared with.
func (c *Controller) refreshMembersLocked(t time.Time) {
	if c.memberSince == nil {
		c.memberSince = make(map[string]time.Time)
	}
	if c.rejectedBefore == nil {
		c.rejectedBefore = make(map[string]rejection)
	}
	for id, s := range c.stageOf {
		if s > c.stage {
			delete(c.memberSince, id)
			delete(c.rejectedBefore, id)
		} else if _, ok := c.memberSince[id]; !ok {
			c.memberSince[id] = t
			if r, had := c.rejections[id]; had {
				c.rejectedBefore[id] = r
			} else {
				delete(c.rejectedBefore, id)
			}
		}
	}
	for id := range c.memberSince {
		if _, ok := c.stageOf[id]; !ok {
			delete(c.memberSince, id)
			delete(c.rejectedBefore, id)
		}
	}
}

func (c *Controller) targeted(id string) bool {
	s, ok := c.stageOf[id]
	return ok && s <= c.stage
}

// gateFailureLocked returns why the candidate must halt, or "". obs is
// sorted by EdgeID, so the reported edge is deterministic.
func (c *Controller) gateFailureLocked(obs []configsync.Status, now time.Time) string {
	cand := configsync.Version{Epoch: c.epoch, Rev: c.candidate}
	stable := configsync.Version{Epoch: c.epoch, Rev: c.stable}
	var cg, kg group // candidate and control groups
	for i := range obs {
		st := &obs[i]
		if st.Rejected != nil && *st.Rejected == cand {
			return withDetail("rejected by "+st.EdgeID, st.Error)
		}
		if st.Reverted != nil && st.Reverted.From == cand {
			return withDetail("reverted by "+st.EdgeID, st.Reverted.Reason)
		}
		switch {
		case st.Applied == cand:
			if st.Gate.Panics > 0 {
				return fmt.Sprintf("panics on %s: %d", st.EdgeID, st.Gate.Panics)
			}
			cg.add(st.Gate)
		case c.stable != 0 && st.Applied == stable:
			kg.add(st.Gate)
		}
	}
	if cg.requests >= c.gate.MinRequests && kg.requests >= c.gate.MinRequests && cg.requests > 0 && kg.requests > 0 {
		cr, kr := cg.ratio(), kg.ratio()
		if cr-kr > c.gate.MaxErrorRateDelta+rateEpsilon {
			return fmt.Sprintf("5xx ratio %.4f on candidate vs %.4f on control (delta %.4f > %.4f)",
				cr, kr, cr-kr, c.gate.MaxErrorRateDelta)
		}
	}
	for i := range obs {
		st := &obs[i]
		if !c.targeted(st.EdgeID) || st.Applied == cand {
			continue
		}
		if reason := c.unnamedRejectionLocked(st); reason != "" {
			return reason
		}
		if since, ok := c.memberSince[st.EdgeID]; ok && now.Sub(since) > c.gate.ApplyTimeout {
			return "apply timeout " + st.EdgeID
		}
	}
	return ""
}

// unnamedRejectionLocked returns why st, a targeted edge not running the
// candidate, must halt it: it reports a rejection that names no revision of
// any epoch it could be checked against (an unreadable config) and that
// differs from what it reported when the candidate was first offered to it,
// so it rejected something after the offer, and the candidate is what it
// was offered. "" otherwise (no rejection, a named one, which the
// Rejected == Candidate rule judges, or the historical one).
func (c *Controller) unnamedRejectionLocked(st *configsync.Status) string {
	if st.Rejected == nil || (st.Rejected.Rev != 0 && st.Rejected.Epoch != "") {
		return ""
	}
	if _, member := c.memberSince[st.EdgeID]; !member {
		return ""
	}
	now := rejection{ver: *st.Rejected, err: st.Error}
	if before, had := c.rejectedBefore[st.EdgeID]; had && before == now {
		return ""
	}
	return withDetail(fmt.Sprintf("unnamed rejection by %s after it was offered candidate %d (a config it could not read; the rejection names no revision)",
		st.EdgeID, c.candidate), st.Error)
}

// stagePassedLocked reports whether the current stage is done: it targets
// at least one edge, every targeted edge runs the candidate, and has for the
// stage's bake time. The gate was checked by the caller.
func (c *Controller) stagePassedLocked(obs []configsync.Status, now time.Time) bool {
	if c.stage >= len(c.plan) {
		return true
	}
	cand := configsync.Version{Epoch: c.epoch, Rev: c.candidate}
	members, allOn := 0, true
	for i := range obs {
		if !c.targeted(obs[i].EdgeID) {
			continue
		}
		members++
		if obs[i].Applied != cand {
			allOn = false
		}
	}
	if members == 0 || !allOn {
		c.bakeStart = time.Time{}
		return false
	}
	if c.bakeStart.IsZero() {
		c.bakeStart = now
	}
	return now.Sub(c.bakeStart) >= c.plan[c.stage].Bake
}

// group sums gate counters over a set of edges.
type group struct{ requests, errors uint64 }

func (g *group) add(m configsync.GateMetrics) {
	errs := min(m.Errors5xx, m.Requests) // a ratio above 1 is a reporting bug
	g.requests = satAdd(g.requests, m.Requests)
	g.errors = satAdd(g.errors, errs)
}

func (g group) ratio() float64 { return float64(g.errors) / float64(g.requests) }

func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint64(0)
}

// dedupe returns edges with non-empty IDs, one status per ID (the last),
// sorted by ID and bounded by configsync.MaxEdges.
func dedupe(edges []configsync.Status) []configsync.Status {
	idx := make(map[string]int, len(edges))
	out := make([]configsync.Status, 0, len(edges))
	for _, st := range edges {
		if st.EdgeID == "" {
			continue
		}
		if i, ok := idx[st.EdgeID]; ok {
			out[i] = st
			continue
		}
		idx[st.EdgeID] = len(out)
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b configsync.Status) int { return strings.Compare(a.EdgeID, b.EdgeID) })
	if len(out) > configsync.MaxEdges {
		out = out[:configsync.MaxEdges]
	}
	return out
}

// order returns the rollout order of the edges: the "canary" cohort sorted
// by ID, then the others sorted by fnv64a(ID) (ties by ID). It depends only
// on the set of edges, never on the order they were reported in.
func order(cohorts map[string]string) (canary, others []string) {
	type hashed struct {
		id string
		h  uint64
	}
	hs := make([]hashed, 0, len(cohorts))
	for id, co := range cohorts {
		if co == CohortCanary {
			canary = append(canary, id)
			continue
		}
		hs = append(hs, hashed{id: id, h: fnv64a(id)})
	}
	slices.Sort(canary)
	slices.SortFunc(hs, func(a, b hashed) int {
		if c := cmp.Compare(a.h, b.h); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	others = make([]string, len(hs))
	for i := range hs {
		others[i] = hs[i].id
	}
	return canary, others
}

func fnv64a(s string) uint64 {
	h := fnv.New64a()
	_, _ = io.WriteString(h, s)
	return h.Sum64()
}

// stageMembership maps every edge to the first stage of plan that targets
// it (len(plan) if none does). Canary edges are in every stage; the others
// are targeted as growing prefixes of their order.
func stageMembership(plan []Stage, canary, others []string) map[string]int {
	floor := 0 // with no canary cohort, the first edge by order is the canary
	if len(canary) == 0 && len(others) > 0 {
		floor = 1
	}
	counts := make([]int, len(plan))
	for i, st := range plan {
		counts[i] = stageCount(st.Percent, len(others), floor)
	}
	m := make(map[string]int, len(canary)+len(others))
	for _, id := range canary {
		m[id] = 0
	}
	for i, id := range others {
		s := len(plan)
		for j, k := range counts {
			if i < k {
				s = j
				break
			}
		}
		m[id] = s
	}
	return m
}

// stageCount is how many of n non-canary edges a stage of the given percent
// targets: ceil(percent * n / 100), at least floor, at most n.
func stageCount(percent, n, floor int) int {
	k := floor
	if percent > 0 {
		k = max(k, (percent*n+99)/100)
	}
	return min(k, n)
}

func cloneViolations(vs []Violation) []Violation {
	if len(vs) == 0 {
		return nil
	}
	vs = vs[:min(len(vs), maxHeld)]
	out := make([]Violation, len(vs))
	for i, v := range vs {
		out[i] = Violation{
			Section:  truncate(v.Section, maxReason),
			Artifact: truncate(v.Artifact, maxReason),
			Rule:     truncate(v.Rule, maxReason),
			Message:  truncate(v.Message, maxReason),
		}
	}
	return out
}

func withDetail(head, detail string) string {
	if detail == "" {
		return head
	}
	return head + ": " + detail
}

// truncate bounds s to n bytes (plus an ellipsis), keeping it valid UTF-8.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}
