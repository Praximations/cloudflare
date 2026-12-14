// Package security is the edge's policy stage: it evaluates a zone's rule
// phases (internal/policy, contract C6) against each request and enforces
// their decisions.
//
// It follows the edge module pattern: a long-lived Runtime (rate-limit
// counters, metrics, the fallback challenge secret) and an immutable View
// per config snapshot:
//
//	rt := security.NewRuntime(opts)
//	view, err := rt.Build(cfg)
//	h := ingress(view.Security(router(view.CachePhase(cache(dispatch)))))
//
// Security runs the security phases access, firewall, firewall_managed and
// ratelimit, in that order; CachePhase runs the cache phase and hands its
// outcome to the cache stage in reqctx.Info.Cache. Both stages share one
// per-request evaluation state (the Env, its memoised fields and signals,
// and the phases skipped by skip rules) through reqctx.Info.
//
// # Signals
//
// Fields are computed lazily, on first use, and memoised per request.
// Expensive signals are computed through reqctx.Info.Signal so later stages
// can reuse them: SignalBody (the buffered body prefix), SignalBotScore,
// SignalBotCleared and SignalAuth.
//
// # Failure modes (decision D6)
//
// A rule, managed ruleset, list or verifier that fails to compile at the
// edge does not fail Build: the affected zone phase is marked broken and
// reported in Warnings. A phase that cannot be evaluated is handled by the
// zone's FailMode: "open" skips the phase (counted, logged, traced),
// "closed" answers 503. The access phase, and any phase whose rules may
// read access signals (auth.*, tls.client.*), always fail closed (D6:
// access verification is fail-closed). Whether a rule reads them is
// decided from its source, so a rule that does not compile, the managed
// rules a phase executes and a phase defined twice count too. A failed
// cache phase makes the request bypass the cache.
//
// A phase fails for one of two kinds of reasons, told apart in the
// counters and the answer. A fault (a broken phase, an evaluation error,
// a recovered panic) counts in Stats.PhaseFailures and ViewStats, and a
// fail-closed answer carries X-Edge-Error policy_unavailable: the edge's
// watchdog and the rollout gates count both against the configuration. A
// limit on the zone's own work (its cost budget exhausted, the zone over
// its policy CPU share; see CPU bounds) counts in Stats.BudgetExceeded or
// Stats.ZoneThrottled, and a fail-closed answer carries ErrPolicyLimited:
// the zone's rules and traffic reach a limit at will (an attacker sends
// long inputs), so, like the proxy's origin_forbidden, it is not an edge
// fault and cannot make the edge's watchdog revert a configuration. (The
// rollout gates count it as any 5xx, comparing a candidate configuration
// with the control group: see ErrPolicyLimited.)
//
// For the same reason a limit never lets a request past a rule that could
// mitigate it, whatever the FailMode: padding an input, or loading a zone,
// must not switch its rules off. A rule that blocks, challenges (a visitor
// the challenge has not cleared), rate-limits or executes managed block
// rules in block mode (not simulated) and is stopped by a limit fails its
// phase closed (503 ErrPolicyLimited). Another rule stopped by the budget
// (log, allow, skip, simulated, managed rules in log mode) is skipped as
// if it had not matched, and the phase goes on with the budget left, so
// the rules after it (an IP block, say) still apply; a phase without
// mitigating rules is skipped while its zone is over its CPU share. A
// zone (or phase) that fails closed fails closed on any limit, and a
// limit in the cache phase makes the request bypass the cache.
//
// Access signals are never unknown for a usable zone: without an Access
// section (or without client CAs) no credential can verify, so auth.valid
// and tls.client.verified are false and the string signals, auth.claims
// included, are "". A request presenting an ambiguous credential (see
// package access) is not authenticated.
//
// # CPU bounds
//
// Each phase of each request has two cost budgets in policy cost units
// (about one regex NFA step each; internal/policy documents the
// calibration): Options.PhaseBudget for the zone's own rules (default
// DefaultPhaseBudget, the API's tenant limit, at most about 3-8 ms of CPU
// on a quiet host) and Options.ManagedBudget for the managed rules its
// execute rules run (no cap by default: their static cost, within the
// managed ceiling). Units are
// charged with actual input lengths, and a regex before it runs, so a
// phase never runs work its budget cannot pay for. Field values are built
// once per request (a reference is charged a few units whatever the
// value's length, so it must not copy it); parsing the query arguments or
// the cookies, on the first reference to either map, is linear in their
// 8 KiB bound and not charged (at most about 0.35 ms each). Behind the
// budgets, each zone's evaluation time is accounted (Runtime.ZoneCPU) and
// bounded to Options.ZoneCPUShare of the edge's CPUs (default a quarter),
// on average and at every moment (at most ceil(share * GOMAXPROCS) of its
// phases evaluate at once), so that one zone's rules cannot starve the
// others.
// The share is per zone: the edge config does not say which zones belong
// to one tenant, so a tenant with several zones gets a share for each.
// The managed rules have no budget cap by default (their CPU is far below
// their static cost, which any cap low enough to matter would fail the WAF
// on), so the share is what bounds them in aggregate: a zone whose traffic
// makes the WAF expensive is held back like one whose own rules are.
// Runtime.ZoneCPUTotal sums the zones' time, Stats.ZoneThrottled counts
// the phases the shares failed, and Runtime.ThrottledZones names the zones
// held back persistently (the edge raises an alarm for those throttled a
// minute or more).
//
// # Credentials
//
// After the security phases the request handed on carries no edge-consumed
// credential: the service-token headers (access.HeaderClientID,
// access.HeaderClientSecret) and the clearance cookie (bot.CookieName) are
// removed for every zone. Signals the cache phase reads from them are taken
// before they are removed. JWTs are forwarded (origins may read the
// identity); only an unambiguous, verified one authenticates.
//
// # Rate limits
//
// Rate-limit tables are bounded per rule and in total (package ratelimit);
// a full registry evicts idle keys, then keys of the table holding more than
// its share, so one tenant cannot make another's limits fail open. A
// visitor cleared by a challenge mitigation gets one more limit's worth of
// requests per period (counted separately), then is answered 429.
package security

import (
	"crypto/rand"
	"io"
	"log/slog"
	"net/netip"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/security/ratelimit"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Options configures a Runtime.
type Options struct {
	Logger *slog.Logger
	// Now is the clock (rate limits, challenges, token expiry). Default time.Now.
	Now func() time.Time
	// Rand supplies challenge salts and script nonces. Default crypto/rand.
	Rand io.Reader
	// MaxBodyInspect is the most request body bytes buffered for
	// http.request.body. Default and maximum: the field's bound in the
	// policy schema (16 KiB), the most a rule can inspect.
	MaxBodyInspect int
	// Country maps a visitor address to an ISO 3166-1 alpha-2 code
	// (ip.src.country). nil, or an answer that is not two letters, makes
	// the field unknown.
	Country func(netip.Addr) string

	// ChallengeDifficulty is the number of leading zero bits a challenge
	// solution needs. Default bot.DefaultDifficulty (16).
	ChallengeDifficulty int
	// PhaseBudget caps the policy cost units (internal/policy: about one
	// regex NFA step each) the zone's own rules of one phase may charge for
	// one request (the implicit rules the zone settings add included).
	// Units are charged with the request's actual input lengths, and a
	// regex match before it runs, so the cap bounds the CPU of a phase
	// whatever rules the configuration holds. The default is the API's
	// tenant limit (policy.MaxPhaseCost), which prices every input at its
	// field's full length, so the rules the API admits never reach it; a
	// smaller value would stop admitted rules on long inputs. A rule the
	// budget cannot pay for is a limit, not a fault (counted in
	// Stats.BudgetExceeded): if it can mitigate the request (block,
	// challenge, rate_limit) its phase fails closed (503
	// ErrPolicyLimited) whatever the FailMode, so padding an input never
	// gets a request past it; otherwise it is skipped and the phase goes
	// on (in a zone that fails closed, it fails closed). Only rules stored
	// before the tenant limits (the API reports them as over_budget) can
	// cost more than the default at their fields' full length; they answer
	// 503 to inputs long enough to reach it, which for a phase stored at
	// many times the limit are not long at all (the budget over the
	// phase's cost, times each field's length bound: at about 20 times
	// the limit, about 830 bytes of body; Build reports such phases in
	// View.Warnings). 0 selects DefaultPhaseBudget;
	// negative removes the cap (the budget is then the phase's static
	// cost, which a correct evaluation never exceeds). The managed rules
	// an execute rule runs are charged to ManagedBudget.
	PhaseBudget int
	// ManagedBudget caps the cost units of the managed rules (execute
	// rules) of one phase for one request, separately from PhaseBudget. 0
	// or negative: their static cost, i.e. no cap beyond the managed
	// ceiling (policy.MaxManagedPhaseCost: a phase executing more is
	// broken, as the control plane refuses to compile it). A regex is
	// charged its worst case at the input's length (program size times
	// length), and a prefiltered regex that does not run is charged only
	// its scan, so for the managed WAF the static cost is hundreds of
	// times the CPU it actually takes, and any cap low enough to bound CPU
	// fails the WAF (closed, in block mode) for every long input. The
	// managed rulesets are platform-reviewed, their CPU per request is
	// measured (BenchmarkPolicyCPU at paranoia 4 on the reference machine:
	// 11 us for a short GET; 29 us for a 2 KiB JSON body without the
	// managed regexes' literals, 0.1-0.27 ms for one of English prose;
	// 1.0 ms and 2.2-2.3 ms for such 8 KiB queries; up to about 3.6 ms for
	// adversarial 16 KiB bodies), and it counts against ZoneCPUShare.
	ManagedBudget int
	// ZoneCPUShare bounds the policy CPU of each zone, so that one zone's
	// rules cannot starve the others (defence in depth behind PhaseBudget):
	// the time a zone's phases spend evaluating (body reads, response
	// writes and Country lookups excluded), averaged over time, may be at
	// most this fraction of the edge's CPUs (GOMAXPROCS, which the runtime
	// changes when the container's CPU limit or the CPU affinity does: the
	// share and the slots follow it, re-read at every Build and at most
	// once a second while phases run). The
	// time is wall time read from Now (its monotonic reading with
	// time.Now), so a phase that waits (it should not: signals are local)
	// or is descheduled is charged for it; the slots below keep a zone's
	// own load from inflating its charges. A test clock that stands still
	// makes the average inert. The
	// share also bounds the zone at every moment: at most ceil(share *
	// GOMAXPROCS) of its phases evaluate at once; another waits (real
	// time) up to ZoneCPUBurst for one to finish. A phase gives its slot up
	// while it reads the body, calls Country or writes a response, so a
	// slow client does not hold it, and a phase's charge excludes those
	// and the wait. A
	// zone over its share, or whose phase waited past the burst, gets the
	// phase failed without evaluating it: closed (503 ErrPolicyLimited)
	// if the phase can mitigate the request, whatever the FailMode (an
	// attacker who loads a zone must not switch its WAF off), skipped
	// otherwise. This is counted in Stats.ZoneThrottled and ZoneCPU, and
	// logged. 0 selects DefaultZoneCPUShare; negative disables the limit
	// and the slots (the time is still measured); values above 1 mean 1.
	ZoneCPUShare float64
	// ZoneCPUBurst is how far ahead of its share a zone may run: the zone
	// may spend ZoneCPUShare * GOMAXPROCS * ZoneCPUBurst of CPU above its
	// average before it is held back. It is also the longest a phase waits
	// for one of its zone's evaluation slots. 0 or negative selects
	// DefaultZoneCPUBurst.
	ZoneCPUBurst time.Duration
	// RateLimit bounds the rate-limit tables. Zero values select the
	// ratelimit package defaults (100k keys per rule, 1M in total).
	RateLimit ratelimit.Options
}

// DefaultMaxBodyInspect is the default (and largest) MaxBodyInspect: the
// policy schema's bound on http.request.body (a test keeps them equal), so
// the bytes buffered are exactly the bytes rules inspect.
const DefaultMaxBodyInspect = 16 << 10

// DefaultPhaseBudget is the default PhaseBudget: the API's tenant phase
// limit, policy.MaxPhaseCost (750,000 units), defined once there, so that
// whatever the API admits evaluates within the budget for any input (the
// sizing and the measurements are documented next to policy.MaxPhaseCost).
// One unit costs 3.2-8.4 ns in the priciest classes, regex matching with
// every NFA thread live (internal/policy BenchmarkCostModel, 2026-12-10,
// 2.3 GHz Xeon, 4 shared vCPUs, Go 1.24.7; a character class weighs the
// lookup a match does in it), so a phase that spends the whole budget
// takes about 3-8 ms of CPU through this stage on a quiet host
// (BenchmarkPolicyCPU: a rule filling the budget over an 8 KiB URI took
// 3.3-3.4 ms as (.*a){16}x, 3.6 ms as \pL{29}x and 6.6-7.2 ms as the
// priciest class, case-folded literals, (?i)a{88}x; the R9 replay measured
// 7.6 ms for the latter), and about 1.4 times that on a busy one. The race
// detector makes it 15-30x slower. The budget pays for a 91-instruction
// regex (without larger classes) over an 8 KiB URI, or three
// case-insensitive body regexes, a path regex and twenty contains rules
// over 8 KiB fields;
// expression logic alone cannot reach it (200 rules of 256 nodes cost
// about 100,000 units: R9 measures 200 rules of 85 references to an 8 KiB
// http.uri, 51,200 units). Bursts of this size are bounded in aggregate
// per zone by ZoneCPUShare (R9: other zones' p99 stays within its bound
// while one zone spends its budget on every request).
const DefaultPhaseBudget = policy.MaxPhaseCost

// DefaultZoneCPUShare and DefaultZoneCPUBurst are the defaults of
// ZoneCPUShare and ZoneCPUBurst. A quarter of the edge's CPUs per zone
// (one evaluation slot on a 4-CPU edge) leaves three quarters to the
// other zones while one zone's rules run hot (in the 2019 incident one
// rule took every CPU of every edge); it is per zone, so several zones of
// one tenant get a quarter each. A smaller share would isolate more, but
// a zone over its share has its mitigating phases answered 503 (and the
// others skipped), so the share must stay above legitimate peaks, and the
// managed WAF is not free (BenchmarkPolicyCPU at paranoia 4: 11 us for a
// short GET, 0.1-0.27 ms for a 2 KiB JSON body of English prose): a
// quarter of a 4-CPU edge pays for about 3,800-9,900 such POSTs (34,000
// without the managed regexes' literals) or 90,000 such GETs per second
// of one zone. The
// burst lets a zone run ahead of its share by 250 ms (a quarter of a
// second of one CPU on a 4-CPU edge, about 180 budget-sized phases)
// before it is held back, and bounds how long a phase waits for a slot.
const (
	DefaultZoneCPUShare = 0.25
	DefaultZoneCPUBurst = 250 * time.Millisecond
)

// Runtime is the long-lived, snapshot-independent state of the security
// stage. Rate-limit tables live here, keyed by zone, rule ID and a hash of
// the rule's parameters, so they survive snapshot swaps (revisions N and
// N-1 share counters) while a changed rule starts with fresh counters.
type Runtime struct {
	opts   Options
	log    *slog.Logger
	limits *ratelimit.Registry
	stats  counters
	cpu    cpuLimiter

	// secret derives per-zone challenge keys for zones without a usable
	// ChallengeKey: clearance then only works on this edge.
	secret [32]byte
}

// NewRuntime returns a Runtime with defaults applied to o.
func NewRuntime(o Options) *Runtime {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.MaxBodyInspect <= 0 || o.MaxBodyInspect > DefaultMaxBodyInspect {
		o.MaxBodyInspect = DefaultMaxBodyInspect
	}
	switch {
	case o.PhaseBudget == 0:
		o.PhaseBudget = DefaultPhaseBudget
	case o.PhaseBudget < 0:
		o.PhaseBudget = -1
	}
	o.ManagedBudget = max(o.ManagedBudget, 0)
	switch {
	case o.ZoneCPUShare == 0 || o.ZoneCPUShare != o.ZoneCPUShare: // NaN: default
		o.ZoneCPUShare = DefaultZoneCPUShare
	case o.ZoneCPUShare < 0:
		o.ZoneCPUShare = -1
	case o.ZoneCPUShare > 1:
		o.ZoneCPUShare = 1
	}
	if o.ZoneCPUBurst <= 0 {
		o.ZoneCPUBurst = DefaultZoneCPUBurst
	}
	rt := &Runtime{opts: o, log: o.Logger.With("component", "security"), limits: ratelimit.NewRegistry(o.RateLimit)}
	rt.cpu.init(o.Now, o.ZoneCPUShare, o.ZoneCPUBurst, func() int { return runtime.GOMAXPROCS(0) })
	_, _ = rand.Read(rt.secret[:]) // never fails (Go >= 1.24 crashes instead)
	return rt
}

func (rt *Runtime) now() time.Time { return rt.opts.Now() }

// random fills b from Options.Rand; on failure it falls back to crypto/rand.
func (rt *Runtime) random(b []byte) {
	if _, err := io.ReadFull(rt.opts.Rand, b); err != nil {
		_, _ = rand.Read(b)
	}
}

// Stats are process-wide counters of the security stage.
type Stats struct {
	Evaluations uint64 // rule expressions evaluated
	Matches     uint64 // rule expressions that matched
	Blocks      uint64 // requests answered by a block action
	Challenges  uint64 // challenge interstitials served
	RateLimited uint64 // requests mitigated by a rate-limit rule
	Simulated   uint64 // simulated rules that would have acted
	// BudgetExceeded counts evaluations stopped by the cost budget
	// (PhaseBudget, ManagedBudget); each failed its phase closed (a rule
	// that can mitigate, or a zone that fails closed) or was skipped.
	BudgetExceeded uint64
	// PhaseFailures counts phases that could not be evaluated because of
	// a fault (a broken phase, an evaluation error, a recovered panic).
	// Phases failed by a limit on the zone's own rules (BudgetExceeded,
	// ZoneThrottled) are not faults and are not counted here: the zone's
	// traffic reaches them at will.
	PhaseFailures uint64
	// FailClosed counts the phase failures that were answered 503
	// policy_unavailable (fail closed); they are part of PhaseFailures. The
	// others were skipped (fail open) or made the request bypass the cache.
	FailClosed uint64
	// LimitFailClosed counts the phases failed by a limit (BudgetExceeded,
	// ZoneThrottled) that were answered 503 ErrPolicyLimited (policy_limited).
	LimitFailClosed uint64
	Panics          uint64 // panics recovered at a phase boundary
	// RateLimitUntracked counts rate-limit hits whose key could not be
	// tracked; those requests were not limited (fail open). With the
	// registry's eviction policy this only happens under extreme lock
	// contention once the total key bound's slack is used up.
	RateLimitUntracked uint64
	// ChallengesSolved counts clearance cookies issued.
	ChallengesSolved uint64
	// ZoneThrottled counts the phases failed without (complete) evaluation
	// because their zone was over its policy CPU share (ZoneCPUShare) or its
	// evaluation slots stayed busy for ZoneCPUBurst. ZoneCPU breaks the
	// time down by zone.
	ZoneThrottled uint64
}

type counters struct {
	evaluations, matches, blocks, challenges, rateLimited, simulated atomic.Uint64
	budgetExceeded, phaseFailures, panics, untracked, solved         atomic.Uint64
	failClosed, zoneThrottled, limitFailClosed                       atomic.Uint64
}

// Stats returns the counters.
func (rt *Runtime) Stats() Stats {
	c := &rt.stats
	return Stats{
		Evaluations:        c.evaluations.Load(),
		Matches:            c.matches.Load(),
		Blocks:             c.blocks.Load(),
		Challenges:         c.challenges.Load(),
		RateLimited:        c.rateLimited.Load(),
		Simulated:          c.simulated.Load(),
		BudgetExceeded:     c.budgetExceeded.Load(),
		PhaseFailures:      c.phaseFailures.Load(),
		FailClosed:         c.failClosed.Load(),
		LimitFailClosed:    c.limitFailClosed.Load(),
		Panics:             c.panics.Load(),
		RateLimitUntracked: c.untracked.Load(),
		ChallengesSolved:   c.solved.Load(),
		ZoneThrottled:      c.zoneThrottled.Load(),
	}
}

// ViewStats are the fault counters of the requests one View served (the
// requests whose chain was built from that View), unlike the process-wide
// Stats: a composition root that keeps several views alive (a new snapshot
// and the one it replaced, whose requests are still in flight) can tell
// which snapshot a fault belongs to. Each fault is counted in Stats too.
type ViewStats struct {
	PhaseFailures uint64 // phases that could not be evaluated because of a fault (see Stats.PhaseFailures)
	FailClosed    uint64 // phase failures answered 503 policy_unavailable (part of PhaseFailures)
	Panics        uint64 // panics recovered at a phase boundary
}

type viewFaults struct {
	phaseFailures, failClosed, panics atomic.Uint64
}

// Stats returns the fault counters of the requests v served.
func (v *View) Stats() ViewStats {
	if v == nil {
		return ViewStats{}
	}
	return ViewStats{
		PhaseFailures: v.faults.phaseFailures.Load(),
		FailClosed:    v.faults.failClosed.Load(),
		Panics:        v.faults.panics.Load(),
	}
}

// countPanic counts a recovered panic (process-wide and for v) and returns
// the process-wide count.
func (v *View) countPanic() uint64 {
	v.faults.panics.Add(1)
	return v.rt.stats.panics.Add(1)
}

// countPhaseFailure counts a phase that could not be evaluated.
func (v *View) countPhaseFailure() {
	v.faults.phaseFailures.Add(1)
	v.rt.stats.phaseFailures.Add(1)
}

// countFailClosed counts a phase failure answered 503.
func (v *View) countFailClosed() {
	v.faults.failClosed.Add(1)
	v.rt.stats.failClosed.Add(1)
}

// RateLimitStats returns the rate-limit table counters.
func (rt *Runtime) RateLimitStats() ratelimit.Stats { return rt.limits.Stats() }

// logEvery reports whether the n-th occurrence of an event should be
// logged: the first few, then at powers of two, so a persistent fault
// cannot flood the log.
func logEvery(n uint64) bool { return n <= 8 || n&(n-1) == 0 }
