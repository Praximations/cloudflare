package security

import (
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strconv"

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
			switch res, f := v.runPhase(st, pv, w, r); res {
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
			v.rt.stats.panics.Add(1)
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
		if res, f := v.runPhase(st, pv, w, r); res == resFailed {
			v.rt.stats.phaseFailures.Add(1)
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
}

// runPhase evaluates one phase. It is the phase's fault boundary: a panic
// is recovered and reported as a failure (or, if a response was already
// started, as answered).
func (v *View) runPhase(st *reqState, pv *phaseView, w http.ResponseWriter, r *http.Request) (res phaseResult, failure phaseFailure) {
	if pv.broken != "" {
		return resFailed, phaseFailure{rule: pv.brokenRule, reason: "broken: " + pv.broken}
	}
	ev := &evaluator{v: v, st: st, pv: pv, left: pv.budget}
	defer func() {
		if p := recover(); p != nil {
			n := v.rt.stats.panics.Add(1)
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
	v       *View
	st      *reqState
	pv      *phaseView
	left    int    // phase budget left
	current string // rule being evaluated (failure attribution)
}

// eval evaluates one expression with a fresh per-rule budget, bounded by
// what is left of the phase budget.
func (ev *evaluator) eval(id string, prog *policy.Program, ruleBudget int) (bool, error) {
	ev.current = id
	c := &ev.v.rt.stats
	c.evaluations.Add(1)
	steps := min(ruleBudget, ev.left)
	b := policy.Budget{Steps: steps}
	ok, err := prog.Eval(ev.st.env, ev.v.sets, &b)
	ev.left -= steps - b.Steps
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

func (ev *evaluator) run(w http.ResponseWriter, r *http.Request) (phaseResult, phaseFailure) {
	st, pv, c := ev.st, ev.pv, &ev.v.rt.stats
	for _, rv := range pv.rules {
		matched, err := ev.eval(rv.id, rv.prog, rv.budget)
		if err != nil {
			return resFailed, phaseFailure{rule: rv.id, reason: err.Error()}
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
		matched, err := ev.eval(m.id, m.prog, m.budget)
		if err != nil {
			return resFailed, phaseFailure{rule: m.id, reason: err.Error()}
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
	v.rt.stats.phaseFailures.Add(1)
	mode := failModeName(st.zone, pv)
	v.logFailure(st, pv, f, mode)
	st.trace("phase %s failed (fail %s): %s", pv.name, mode, f.reason)
	if mode != "closed" {
		return false
	}
	v.rt.stats.failClosed.Add(1)
	st.record(pv.name, f.rule, ActionFailClosed, false)
	v.writeEdgeError(st, w, r, http.StatusServiceUnavailable, reqctx.ErrPolicyUnavailable, f.rule)
	return true
}

func (v *View) logFailure(st *reqState, pv *phaseView, f phaseFailure, mode string) {
	n := v.rt.stats.phaseFailures.Load()
	if logEvery(n) {
		v.rt.log.Warn("policy phase could not be evaluated",
			"zone", st.zone.name, "phase", pv.name, "mode", mode, "rule", f.rule, "reason", f.reason,
			"request_id", st.info.ID, "rev", v.rev, "phase_failures", n)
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
