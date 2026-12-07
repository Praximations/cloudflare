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
// reported in Warnings. A phase that cannot be evaluated (broken, step
// budget exhausted, evaluation error, recovered panic) is handled by the
// zone's FailMode: "open" skips the phase (counted, logged, traced),
// "closed" answers 503 policy_unavailable. The access phase, and any phase
// whose rules may read access signals (auth.*, tls.client.*), always fail
// closed (D6: access verification is fail-closed). Whether a rule reads
// them is decided from its source, so a rule that does not compile, the
// managed rules a phase executes and a phase defined twice count too. A
// failed cache phase makes the request bypass the cache.
//
// Access signals are never unknown for a usable zone: without an Access
// section (or without client CAs) no credential can verify, so auth.valid
// and tls.client.verified are false and the string signals, auth.claims
// included, are "". A request presenting an ambiguous credential (see
// package access) is not authenticated.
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
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/security/ratelimit"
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
	// PhaseBudget caps the evaluation steps of one phase for one request.
	// The budget of a phase is the sum of the static costs of the rules it
	// may evaluate (which a correct evaluation never exceeds); a smaller
	// cap bounds CPU per request at the price of phase failures for
	// expensive rule sets. 0 = no cap beyond the static sum.
	PhaseBudget int
	// RateLimit bounds the rate-limit tables. Zero values select the
	// ratelimit package defaults (100k keys per rule, 1M in total).
	RateLimit ratelimit.Options
}

// DefaultMaxBodyInspect is the default (and largest) MaxBodyInspect: the
// policy schema's bound on http.request.body (a test keeps them equal), so
// the bytes buffered are exactly the bytes rules inspect.
const DefaultMaxBodyInspect = 16 << 10

// Runtime is the long-lived, snapshot-independent state of the security
// stage. Rate-limit tables live here, keyed by zone, rule ID and a hash of
// the rule's parameters, so they survive snapshot swaps (revisions N and
// N-1 share counters) while a changed rule starts with fresh counters.
type Runtime struct {
	opts   Options
	log    *slog.Logger
	limits *ratelimit.Registry
	stats  counters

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
	if o.PhaseBudget < 0 {
		o.PhaseBudget = 0
	}
	rt := &Runtime{opts: o, log: o.Logger.With("component", "security"), limits: ratelimit.NewRegistry(o.RateLimit)}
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
	Evaluations    uint64 // rule expressions evaluated
	Matches        uint64 // rule expressions that matched
	Blocks         uint64 // requests answered by a block action
	Challenges     uint64 // challenge interstitials served
	RateLimited    uint64 // requests mitigated by a rate-limit rule
	Simulated      uint64 // simulated rules that would have acted
	BudgetExceeded uint64 // evaluations stopped by the step budget
	PhaseFailures  uint64 // phases that could not be evaluated (any cause)
	// FailClosed counts the phase failures that were answered 503
	// policy_unavailable (fail closed); they are part of PhaseFailures. The
	// others were skipped (fail open) or made the request bypass the cache.
	FailClosed uint64
	Panics     uint64 // panics recovered at a phase boundary
	// RateLimitUntracked counts rate-limit hits whose key could not be
	// tracked; those requests were not limited (fail open). With the
	// registry's eviction policy this only happens under extreme lock
	// contention once the total key bound's slack is used up.
	RateLimitUntracked uint64
	// ChallengesSolved counts clearance cookies issued.
	ChallengesSolved uint64
}

type counters struct {
	evaluations, matches, blocks, challenges, rateLimited, simulated atomic.Uint64
	budgetExceeded, phaseFailures, panics, untracked, solved         atomic.Uint64
	failClosed                                                       atomic.Uint64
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
		Panics:             c.panics.Load(),
		RateLimitUntracked: c.untracked.Load(),
		ChallengesSolved:   c.solved.Load(),
	}
}

// ViewStats are the fault counters of the requests one View served (the
// requests whose chain was built from that View), unlike the process-wide
// Stats: a composition root that keeps several views alive (a new snapshot
// and the one it replaced, whose requests are still in flight) can tell
// which snapshot a fault belongs to. Each fault is counted in Stats too.
type ViewStats struct {
	PhaseFailures uint64 // phases that could not be evaluated (any cause)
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
