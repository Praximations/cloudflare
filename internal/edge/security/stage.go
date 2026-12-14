package security

import (
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strconv"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edge/security/internal/lenient"
	"github.com/Praximations/cloudflare/internal/edge/security/ratelimit"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Decision actions recorded besides the policy actions.
const (
	// ActionFailClosed is recorded when a phase could not be evaluated and
	// the request was answered 503 policy_unavailable.
	ActionFailClosed = "fail_closed"
)

// stateSignal is the reqctx.Info.Signal name of the per-request state
// shared by Security and CachePhase.
const stateSignal = "\x00security.state"

// reqState is the evaluation state of one request.
type reqState struct {
	view  *View
	zone  *zoneView
	info  *reqctx.Info
	env   *env
	skip  [nPhases]bool // phases skipped by skip rules
	wrote bool          // the stage started writing a response
}

// state returns the request's evaluation state, creating it on first use.
// It is bound to the view and zone that created it; a stage of another
// view (impossible within one handler chain) starts afresh.
func (v *View) state(z *zoneView, info *reqctx.Info, r *http.Request) *reqState {
	st, _ := info.Signal(stateSignal, func() any {
		return &reqState{view: v, zone: z, info: info, env: newEnv(v, z, info, r)}
	}).(*reqState)
	if st == nil || st.view != v || st.zone != z {
		st = &reqState{view: v, zone: z, info: info, env: newEnv(v, z, info, r)}
	}
	// Later stages may pass a derived *http.Request: read (and restore the
	// body on) the one that will be handed on.
	st.env.r = r
	return st
}

func (st *reqState) record(phase, ruleID, action string, simulated bool) {
	st.info.AddDecision(reqctx.Decision{Phase: phase, RuleID: ruleID, Action: action, Simulated: simulated, ConfigRev: st.view.rev})
}

func (st *reqState) trace(format string, args ...any) {
	if st.info.Tracing() {
		st.info.Trace("security", fmt.Sprintf(format, args...))
	}
}

// Security returns the security stage: it serves the challenge verification
// endpoint, then evaluates the phases access, firewall, firewall_managed
// and ratelimit of the request's zone (reqctx.Info.ZoneID), in that order,
// and calls next unless a rule (or a fail-closed phase) answered the
// request. Requests of zones without rules pass through. Whatever the zone,
// the request handed to next carries no edge-consumed credential (see
// stripCredentials).
func (v *View) Security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		z := v.zones[info.ZoneID]
		if z == nil || !z.hasPolicy {
			stripCredentials(r)
			next.ServeHTTP(w, r)
			return
		}
		if r.URL != nil && r.URL.Path == bot.VerifyPath && v.HandleChallenge(w, r) {
			return
		}
		st := v.state(z, info, r)
		allowed := false
		for idx := phAccess; idx <= phRateLimit; idx++ {
			pv := z.phases[idx]
			if pv == nil {
				continue
			}
			if allowed || st.skip[idx] {
				st.trace("phase %s skipped", pv.name)
				continue
			}
			switch res, f := v.evalPhase(st, pv, w, r); res {
			case resAllow:
				allowed = true
			case resDone:
				return
			case resFailed:
				if v.phaseFailed(st, pv, w, r, f) {
					return
				}
			}
		}
		if z.cacheCreds {
			v.precomputeCredentialSignals(st)
		}
		stripCredentials(r)
		next.ServeHTTP(w, r)
	})
}

// precomputeCredentialSignals memoises the signals the cache phase may read
// that derive from credentials stripCredentials removes. A failure (panic)
// is contained: the signal is then computed later, from the stripped
// request, and reads as not cleared / not authenticated.
func (v *View) precomputeCredentialSignals(st *reqState) {
	defer func() {
		if p := recover(); p != nil {
			v.countPanic()
		}
	}()
	st.env.cleared()
	st.env.authResult()
}

// stripCredentials removes the credentials the edge consumes and the origin
// must not see: the service-token headers (a platform secret, possibly sent
// over a cleartext origin hop) and the clearance cookie. Signals derived
// from them are memoised in reqctx.Info first where later stages need them.
func stripCredentials(r *http.Request) {
	h := r.Header
	if h == nil {
		return
	}
	delete(h, access.HeaderClientID)
	delete(h, access.HeaderClientSecret)
	if vals := h["Cookie"]; len(vals) > 0 {
		if out, removed := lenient.StripCookie(vals, bot.CookieName); removed {
			if len(out) == 0 {
				delete(h, "Cookie")
			} else {
				h["Cookie"] = out
			}
		}
	}
}

// CachePhase returns the cache-phase stage: it evaluates the zone's cache
// rules and sets reqctx.Info.Cache from the first matching cache rule, then
// calls next. An allow action never skips this phase; a skip rule naming
// "cache" does. If the phase cannot be evaluated the request bypasses the
// cache (Info.Cache.Bypass), whatever the zone's FailMode.
func (v *View) CachePhase(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		z := v.zones[info.ZoneID]
		if z == nil || z.phases[phCache] == nil {
			next.ServeHTTP(w, r)
			return
		}
		st := v.state(z, info, r)
		pv := z.phases[phCache]
		if st.skip[phCache] {
			st.trace("phase cache skipped")
			next.ServeHTTP(w, r)
			return
		}
		if res, f := v.evalPhase(st, pv, w, r); res == resFailed {
			if f.limit == limitNone {
				v.countPhaseFailure()
			}
			v.logFailure(st, pv, f, "cache bypassed")
			st.trace("phase cache failed (%s): bypassing the cache", f.reason)
			info.Cache = &reqctx.CacheDirective{RuleID: f.rule, Bypass: true}
		}
		next.ServeHTTP(w, r)
	})
}

type phaseResult int

const (
	resContinue phaseResult = iota // go on with the next phase
	resAllow                       // an allow rule matched: skip the remaining security phases
	resDone                        // the request was answered
	resFailed                      // the phase could not be evaluated
)

// phaseFailure says why a phase could not be evaluated and which rule was
// being evaluated ("" if none in particular).
type phaseFailure struct {
	rule   string
	reason string
	limit  limitKind // a limit, not a fault, failed the phase
	// closed makes the failure fail closed whatever the zone's FailMode: a
	// limit stopped a rule (or a phase) that can mitigate the request.
	// Failing open would let anyone who can reach the limit (by padding
	// an input, or by loading the zone) past the zone's rules.
	closed bool
}

// limitKind tells phase failures caused by a limit on the zone's own
// rules (the cost budget, the zone's CPU share) from faults. Both are
// handled by the FailMode, but only faults count as PhaseFailures and
// FailClosed and are answered policy_unavailable: a limit is reached by
// the zone's rules on the zone's traffic (an attacker can send long inputs
// at will), and must not make the edge treat its configuration as faulty
// (a fail-closed limit is answered ErrPolicyLimited).
type limitKind uint8

const (
	limitNone   limitKind = iota
	limitBudget           // Options.PhaseBudget or ManagedBudget exhausted
	limitCPU              // the zone over Options.ZoneCPUShare
)

// limitOf classifies an evaluation error.
func limitOf(err error) limitKind {
	switch {
	case errors.Is(err, policy.ErrBudget):
		return limitBudget
	case errors.Is(err, errSlotLost):
		return limitCPU
	}
	return limitNone
}

// errSlotLost fails the rules a phase evaluates after it gave its
// evaluation slot up (to read the body, or for Options.Country; see
// env.outside) and could not get it back.
var errSlotLost = errors.New(errZoneBusy)

// evalPhase runs one phase within its zone's policy CPU share
// (Options.ZoneCPUShare): a zone over its share, or whose evaluation slots
// stay busy for ZoneCPUBurst, fails the phase without evaluating it (fail
// closed if the phase can mitigate the request, see phaseView.mitigates),
// and the time the phase spends evaluating (the time outside the zone's
// rules, body reads, response writes and Country lookups, and the waits
// for a slot excluded) is charged to the zone.
func (v *View) evalPhase(st *reqState, pv *phaseView, w http.ResponseWriter, r *http.Request) (phaseResult, phaseFailure) {
	acct, lim := st.zone.cpu, &v.rt.cpu
	if acct == nil {
		return v.runPhase(st, pv, w, r)
	}
	start := lim.clock()
	lim.refresh(start)
	if !lim.allow(acct, start) {
		v.zoneThrottled(st, pv, acct, errZoneCPU, start)
		return resFailed, phaseFailure{reason: errZoneCPU, limit: limitCPU, closed: pv.mitigates}
	}
	pool, waited, ok := lim.acquire(acct)
	if !ok {
		v.zoneThrottled(st, pv, acct, errZoneBusy, start)
		return resFailed, phaseFailure{reason: errZoneBusy, limit: limitCPU, closed: pv.mitigates}
	}
	if waited {
		start = lim.clock()
	}
	e := st.env
	e.slot, e.pool, e.slotLost = acct, pool, false
	defer func() {
		e.releaseSlot()
		e.slotLost = false // later stages read the fields again
	}()
	io0 := e.io
	res, f := v.runPhase(st, pv, w, r)
	end := lim.clock()
	lim.charge(acct, end, time.Duration(end-start)-(e.io-io0))
	if e.slotLost {
		// The phase gave its slot up (env.outside) and could not get it
		// back: its rules failed from then on (errSlotLost).
		v.zoneThrottled(st, pv, acct, errZoneBusy, end)
	}
	return res, f
}

// Failure reasons of a phase not evaluated because of its zone's policy
// CPU share.
const (
	errZoneCPU  = "zone over its policy CPU share"
	errZoneBusy = "zone's policy evaluation slots busy"
)

// zoneThrottled counts (and, rate-limited, logs) a phase failed at
// limiter time now because its zone was over its share or its evaluation
// slots stayed busy.
func (v *View) zoneThrottled(st *reqState, pv *phaseView, acct *zoneCPU, why string, now int64) {
	n := v.rt.stats.zoneThrottled.Add(1)
	zn := acct.throttled.Add(1)
	v.rt.cpu.throttledAt(acct, zn, now)
	if logEvery(n) || zn == 1 {
		mode := failModeName(st.zone, pv)
		if pv.mitigates && mode == "open" {
			mode = "closed"
		}
		v.rt.log.Warn("zone over its policy CPU share; its phases fail until it is back under the share",
			"zone", st.zone.name, "zone_id", st.zone.id, "phase", pv.name, "reason", why, "mode", mode,
			"share", v.rt.opts.ZoneCPUShare, "zone_cpu_used", time.Duration(acct.used.Load()),
			"zone_throttled", zn, "throttled", n)
	}
}

// runPhase evaluates one phase. It is the phase's fault boundary: a panic
// is recovered and reported as a failure (or, if a response was already
// started, as answered).
func (v *View) runPhase(st *reqState, pv *phaseView, w http.ResponseWriter, r *http.Request) (res phaseResult, failure phaseFailure) {
	if pv.broken != "" {
		return resFailed, phaseFailure{rule: pv.brokenRule, reason: "broken: " + pv.broken}
	}
	ev := &evaluator{v: v, st: st, pv: pv, left: pv.budget, managedLeft: pv.managedBudget}
	defer func() {
		if p := recover(); p != nil {
			n := v.countPanic()
			if logEvery(n) {
				v.rt.log.Error("panic evaluating a policy phase; recovered",
					"zone", st.zone.name, "phase", pv.name, "request_id", st.info.ID,
					"panic", fmt.Sprint(p), "panics", n, "stack", string(debug.Stack()))
			}
			if st.wrote {
				res, failure = resDone, phaseFailure{}
				return
			}
			res, failure = resFailed, phaseFailure{rule: ev.current, reason: fmt.Sprintf("panic: %v", p)}
		}
	}()
	return ev.run(w, r)
}

type evaluator struct {
	v           *View
	st          *reqState
	pv          *phaseView
	left        int    // budget left for the zone's rules
	managedLeft int    // budget left for managed rules
	current     string // rule being evaluated (failure attribution)
}

// eval evaluates one expression with a fresh per-rule budget, bounded by
// what is left of its pool (ev.left or ev.managedLeft).
func (ev *evaluator) eval(id string, prog *policy.Program, ruleBudget int, pool *int) (bool, error) {
	ev.current = id
	c := &ev.v.rt.stats
	c.evaluations.Add(1)
	steps := min(ruleBudget, *pool)
	b := policy.Budget{Steps: steps}
	ok, err := prog.Eval(ev.st.env, ev.v.sets, &b)
	*pool -= steps - b.Steps
	if err == nil && ev.st.env.slotLost {
		err = errSlotLost // its fields read unknown
	}
	if err != nil {
		if errors.Is(err, policy.ErrBudget) {
			c.budgetExceeded.Add(1)
		}
		return false, fmt.Errorf("rule %s: %w", id, err)
	}
	if ok {
		c.matches.Add(1)
	}
	return ok, nil
}

// stopped handles an evaluation error of rule id. A fault fails the phase
// through the zone's FailMode. A limit (the budget ran out) fails the
// phase closed if the rule can mitigate the request (mitigates), so that
// padding an input never lets a request past a rule that would block,
// challenge or rate-limit it; a rule that cannot is skipped (as if it had
// not matched) and the phase goes on with the budget left, so that one
// expensive rule does not switch off the rules after it. A zone (or
// phase) that fails closed fails closed on any limit, and the cache phase
// bypasses the cache. It reports whether the phase stops, and the failure.
func (ev *evaluator) stopped(id string, mitigates bool, err error) (phaseFailure, bool) {
	f := phaseFailure{rule: id, reason: err.Error(), limit: limitOf(err)}
	// The cache phase stops too (the request then bypasses the cache):
	// skipping a cache rule would let a later one decide, and the first
	// match may be the one that keeps a response out of the cache.
	if f.limit == limitNone || ev.pv.idx == phCache || failModeName(ev.st.zone, ev.pv) == "closed" {
		return f, true
	}
	if mitigates {
		f.closed = true
		return f, true
	}
	ev.v.logFailure(ev.st, ev.pv, f, "rule skipped")
	ev.st.trace("%s: rule %s skipped: %s", ev.pv.name, id, f.reason)
	return f, false
}

func (ev *evaluator) run(w http.ResponseWriter, r *http.Request) (phaseResult, phaseFailure) {
	st, pv, c := ev.st, ev.pv, &ev.v.rt.stats
	for _, rv := range pv.rules {
		matched, err := ev.eval(rv.id, rv.prog, rv.budget, &ev.left)
		if err != nil {
			// A cleared visitor passes challenge rules: not evaluating
			// one changes nothing for it.
			mitigates := rv.mitigates && (rv.action != policy.ActionChallenge || !ev.isCleared())
			if f, stop := ev.stopped(rv.id, mitigates, err); stop {
				return resFailed, f
			}
			continue
		}
		ev.current = rv.id
		if !matched {
			continue
		}
		switch rv.action {
		case policy.ActionRateLimit:
			if res := ev.rateLimit(rv, w, r); res != resContinue {
				return res, phaseFailure{}
			}
			continue
		case policy.ActionExecute:
			st.record(pv.name, rv.id, rv.action, rv.simulate)
			if res, failure := ev.execute(rv, w, r); res != resContinue {
				return res, failure
			}
			continue
		case policy.ActionChallenge:
			if ev.isCleared() {
				st.trace("%s: rule %s: challenge skipped, visitor cleared", pv.name, rv.id)
				continue
			}
		}
		if rv.simulate {
			c.simulated.Add(1)
			st.record(pv.name, rv.id, rv.action, true)
			st.trace("%s: rule %s matched: %s (simulated)", pv.name, rv.id, rv.action)
			continue
		}
		st.record(pv.name, rv.id, rv.action, false)
		st.trace("%s: rule %s matched: %s", pv.name, rv.id, rv.action)
		switch rv.action {
		case policy.ActionAllow:
			return resAllow, phaseFailure{}
		case policy.ActionBlock:
			c.blocks.Add(1)
			ev.v.writeBlock(st, w, r, rv.status, rv.id)
			return resDone, phaseFailure{}
		case policy.ActionChallenge:
			c.challenges.Add(1)
			ev.v.writeChallenge(st, w, r, rv.id, reqctx.ErrChallenged)
			return resDone, phaseFailure{}
		case policy.ActionSkip:
			for i, s := range rv.skip {
				if s {
					st.skip[i] = true
				}
			}
		case policy.ActionCache:
			d := *rv.cache
			st.info.Cache = &d
			return resContinue, phaseFailure{}
		case policy.ActionLog:
		}
	}
	return resContinue, phaseFailure{}
}

func (ev *evaluator) isCleared() bool {
	cl := ev.st.env.cleared()
	return cl.Known && cl.Bool
}

// rateLimit counts the request against the rule's table and mitigates it
// when the key is over the limit. A key that cannot be tracked is let
// through (fail open, counted). A visitor cleared by the challenge
// mitigation is counted in the rule's cleared table instead: one more
// limit's worth passes, beyond that the request is answered 429.
func (ev *evaluator) rateLimit(rv *ruleView, w http.ResponseWriter, r *http.Request) phaseResult {
	st, c := ev.st, &ev.v.rt.stats
	key, now := ev.st.env.rateKey(rv.rl.chars), ev.v.rt.now()
	res := rv.rl.table.Hit(key, now)
	if !res.Tracked {
		c.untracked.Add(1)
		st.trace("%s: rule %s: rate-limit key not tracked (tables full); allowed", ev.pv.name, rv.id)
		return resContinue
	}
	if !res.Limited {
		st.trace("%s: rule %s: rate %.1f of %d", ev.pv.name, rv.id, res.Count, rv.rl.table.Config().Requests)
		return resContinue
	}
	block := !rv.rl.challenge
	if rv.rl.challenge && rv.rl.cleared != nil && ev.isCleared() {
		cr := rv.rl.cleared.Hit(key, now)
		if !cr.Limited {
			st.trace("%s: rule %s: over the limit; visitor cleared", ev.pv.name, rv.id)
			return resContinue
		}
		// Cleared and over the cleared allowance too: another challenge
		// would not slow a visitor who can solve them; answer 429.
		block, res = true, cr
	}
	if rv.simulate {
		c.simulated.Add(1)
		st.record(ev.pv.name, rv.id, rv.action, true)
		st.trace("%s: rule %s: over the limit (simulated)", ev.pv.name, rv.id)
		return resContinue
	}
	c.rateLimited.Add(1)
	st.record(ev.pv.name, rv.id, rv.action, false)
	st.trace("%s: rule %s: over the limit; %s", ev.pv.name, rv.id, rv.rl.mitigation)
	if !block {
		c.challenges.Add(1)
		ev.v.writeChallenge(st, w, r, rv.id, reqctx.ErrChallenged)
		return resDone
	}
	ev.v.writeRateLimited(st, w, r, rv.id, res.RetryAfter)
	return resDone
}

// execute runs the managed rules selected by an execute rule. In log mode
// (or when the execute rule is simulated) matches are only recorded.
func (ev *evaluator) execute(rv *ruleView, w http.ResponseWriter, r *http.Request) (phaseResult, phaseFailure) {
	st, c := ev.st, &ev.v.rt.stats
	for _, m := range rv.exec.rules {
		matched, err := ev.eval(m.id, m.prog, m.budget, &ev.managedLeft)
		if err != nil {
			mitigates := m.action == policy.ActionBlock && !rv.exec.logOnly && !rv.simulate
			if f, stop := ev.stopped(m.id, mitigates, err); stop {
				return resFailed, f
			}
			continue
		}
		if !matched {
			continue
		}
		action := m.action
		if rv.exec.logOnly {
			action = policy.ActionLog
		}
		if rv.simulate {
			if action != policy.ActionLog {
				c.simulated.Add(1)
			}
			st.record(ev.pv.name, m.id, action, true)
			st.trace("%s: managed rule %s matched: %s (simulated)", ev.pv.name, m.id, action)
			continue
		}
		st.record(ev.pv.name, m.id, action, false)
		st.trace("%s: managed rule %s matched: %s", ev.pv.name, m.id, action)
		if action == policy.ActionBlock {
			c.blocks.Add(1)
			ev.v.writeBlock(st, w, r, http.StatusForbidden, m.id)
			return resDone, phaseFailure{}
		}
	}
	ev.current = rv.id
	return resContinue, phaseFailure{}
}

// phaseFailed applies the failure mode to a phase that could not be
// evaluated. It reports whether the request was answered (fail closed).
func (v *View) phaseFailed(st *reqState, pv *phaseView, w http.ResponseWriter, r *http.Request, f phaseFailure) bool {
	if f.limit == limitNone {
		v.countPhaseFailure()
	}
	mode := failModeName(st.zone, pv)
	if f.closed {
		mode = "closed"
	}
	v.logFailure(st, pv, f, mode)
	st.trace("phase %s failed (fail %s): %s", pv.name, mode, f.reason)
	if mode != "closed" {
		return false
	}
	code := reqctx.ErrPolicyUnavailable
	if f.limit == limitNone {
		v.countFailClosed()
	} else {
		v.rt.stats.limitFailClosed.Add(1)
		code = ErrPolicyLimited
	}
	st.record(pv.name, f.rule, ActionFailClosed, false)
	v.writeEdgeError(st, w, r, http.StatusServiceUnavailable, code, f.rule)
	return true
}

// ErrPolicyLimited is the edge error code (X-Edge-Error) of a request
// answered 503 because a limit on the zone's own work stopped a phase that
// fails closed or a rule (phase) that can mitigate the request: its cost
// budget (Options.PhaseBudget, ManagedBudget) or its policy CPU share
// (Options.ZoneCPUShare). Unlike
// reqctx.ErrPolicyUnavailable it is not an edge fault: the zone's rules
// and traffic reach these limits at will, so the edge's watchdog does not
// count it against the configuration (the proxy counts only internal_error
// and policy_unavailable as edge faults). The rollout gates count it as
// any 5xx: they compare a candidate configuration's 5xx rate with the
// control group's, so a candidate whose rules reach the limits more often
// than the current configuration's is a regression they halt, while
// traffic that reaches them under both configurations cancels out.
const ErrPolicyLimited = "policy_limited"

func (v *View) logFailure(st *reqState, pv *phaseView, f phaseFailure, mode string) {
	switch f.limit {
	case limitCPU: // logged by zoneThrottled
	case limitBudget:
		if n := v.rt.stats.budgetExceeded.Load(); logEvery(n) {
			v.rt.log.Warn("policy phase over its cost budget; the zone's rules are too expensive for this request",
				"zone", st.zone.name, "phase", pv.name, "mode", mode, "rule", f.rule, "reason", f.reason,
				"request_id", st.info.ID, "rev", v.rev, "budget_exceeded", n)
		}
	default:
		if n := v.rt.stats.phaseFailures.Load(); logEvery(n) {
			v.rt.log.Warn("policy phase could not be evaluated",
				"zone", st.zone.name, "phase", pv.name, "mode", mode, "rule", f.rule, "reason", f.reason,
				"request_id", st.info.ID, "rev", v.rev, "phase_failures", n)
		}
	}
}

// rateKey hashes the rule's characteristic values. IPv6 addresses count
// per /64, so a visitor cannot dodge a limit by rotating addresses within
// its own network.
func (e *env) rateKey(chars []policy.FieldRef) ratelimit.Key {
	kb := ratelimit.NewKeyBuilder()
	for _, ref := range chars {
		val := e.Get(ref)
		if !val.Known || (val.Type != policy.TInvalid && val.Type != ref.Field.Type) {
			kb.AddUnknown()
			continue
		}
		switch ref.Field.Type {
		case policy.TString:
			kb.Add(val.Str)
		case policy.TInt:
			kb.Add(strconv.FormatInt(val.Int, 10))
		case policy.TBool:
			kb.Add(strconv.FormatBool(val.Bool))
		case policy.TIP:
			ip := val.IP.Unmap().WithZone("")
			if !ip.IsValid() {
				kb.AddUnknown()
				continue
			}
			if ip.Is6() {
				if p, err := ip.Prefix(64); err == nil {
					kb.Add(p.String())
					continue
				}
			}
			kb.Add(ip.String())
		default:
			kb.AddUnknown()
		}
	}
	return kb.Sum()
}
