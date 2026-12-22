package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edge/security/bot"
	"github.com/Praximations/cloudflare/internal/edge/security/ratelimit"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Build limits beyond those of internal/policy.
const (
	maxWarnings           = 1000
	maxRulesPerPhase      = 1000 // the control plane allows 200
	maxCharacteristics    = 64
	maxRateLimitPeriod    = 24 * time.Hour
	maxRateLimitTimeout   = 7 * 24 * time.Hour
	maxRateLimitRequests  = 1_000_000_000
	maxManagedRulesets    = 64
	maxManagedRules       = 10_000
	maxCacheTTL           = 10 * 365 * 24 * time.Hour
	maxRuleBudgetMultiple = 2
)

// Phase indexes (policy.PhaseIndex order).
const (
	phAccess = iota
	phFirewall
	phFirewallManaged
	phRateLimit
	phCache
	nPhases
)

var phaseNames = [nPhases]string{policy.PhaseAccess, policy.PhaseFirewall, policy.PhaseFirewallManaged, policy.PhaseRateLimit, policy.PhaseCache}

// View is the immutable security state of one config snapshot.
type View struct {
	rt       *Runtime
	rev      uint64
	sets     policy.Sets
	zones    map[string]*zoneView // by zone ID
	warnings []string

	faults viewFaults // the faults of requests served by this view
}

type zoneView struct {
	id, name   string
	hasPolicy  bool
	failClosed bool
	phases     [nPhases]*phaseView // nil: no rules
	cpu        *zoneCPU            // policy CPU account (Options.ZoneCPUShare)

	challenger *bot.Challenger
	scorer     *bot.Scorer      // nil: bot scoring off (bot.score unknown)
	access     *access.Verifier // nil: no usable Access section
	authBroken bool             // the Access section failed to compile (auth.*, tls.client.* unknown)

	// cacheCreds: the cache phase reads signals derived from credentials
	// that Security removes before handing the request on (bot.cleared,
	// auth.*); Security computes them first.
	cacheCreds bool
}

type phaseView struct {
	idx   int
	name  string
	rules []*ruleView
	// budget and managedBudget are the cost units one request may spend
	// on the zone's rules and on the managed rules its execute rules run
	// (Options.PhaseBudget, Options.ManagedBudget).
	budget, managedBudget int
	// mitigates: a rule of the phase can mitigate a request (see
	// ruleView.mitigates). A limit (the zone over its CPU share) that
	// stops such a phase fails it closed whatever the zone's FailMode.
	mitigates bool

	broken     string // why the phase cannot be evaluated; "" = usable
	brokenRule string // the rule responsible, if one
	// usesAuth: a rule may read access signals (auth.*, tls.client.*),
	// judged from the rules' source (see scanRefs), compiled or not. Such a
	// phase is access policy and fails closed whatever the zone's FailMode
	// (access verification fails closed).
	usesAuth bool
}

type ruleView struct {
	id       string
	action   string
	simulate bool
	prog     *policy.Program
	budget   int // per-rule step budget
	// mitigates: the rule can act against a request (block, challenge,
	// rate_limit, or execute managed block rules in block mode) and is not
	// simulated. A limit that stops it fails its phase closed.
	mitigates bool

	status int           // block
	skip   [nPhases]bool // skip
	rl     *rateLimitRule
	cache  *reqctx.CacheDirective // cache (template; copied per request)
	exec   *execRule
}

type rateLimitRule struct {
	table *ratelimit.Table
	// cleared counts the requests of visitors cleared by the challenge
	// mitigation while over the limit (same parameters): a cleared visitor
	// gets one more limit's worth, then is rate limited. nil unless
	// challenge.
	cleared    *ratelimit.Table
	chars      []policy.FieldRef
	challenge  bool // mitigation "challenge" (else "block")
	mitigation string
}

type execRule struct {
	ruleset string
	logOnly bool
	rules   []*managedRule
}

type managedRule struct {
	id       string // "<ruleset>:<rule>"
	action   string // block | log
	paranoia int
	prog     *policy.Program
	budget   int
}

type managedSet struct {
	id     string
	rules  []*managedRule
	byID   map[string]bool // bare rule IDs
	broken string
	refs   fieldRefs // what its rules may read (from the source, compiled or not)
}

// builder carries the shared state of one Build.
type builder struct {
	v       *View
	gen     uint64
	kinds   map[string]string // usable list name -> kind
	managed map[string]*managedSet
}

// Build compiles the security configuration of cfg: lists, managed
// rulesets (compiled once, shared by every zone that executes them), and
// each zone's phases, access verifiers, bot scorer and challenge key. Only
// structural problems (a nil config, two zones with one ID) are errors;
// everything else is isolated to the affected zone phase (see the package
// documentation) and reported by Warnings.
func (rt *Runtime) Build(cfg *edgeconfig.Config) (*View, error) {
	if cfg == nil {
		return nil, errors.New("security: nil config")
	}
	v := &View{rt: rt, rev: cfg.Rev, sets: policy.Sets{}, zones: make(map[string]*zoneView)}
	b := &builder{v: v, gen: rt.limits.NextGen(), kinds: map[string]string{}, managed: map[string]*managedSet{}}
	rt.cpu.resize() // GOMAXPROCS may have changed (Options.ZoneCPUShare)
	b.buildLists(cfg.Lists)
	b.buildManaged(cfg.ManagedRulesets)
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		if z.Policy == nil && z.Access == nil {
			continue
		}
		if z.ID == "" {
			v.warnf("zone %q: empty ID; security rules not applied", z.Name)
			continue
		}
		if _, dup := v.zones[z.ID]; dup {
			return nil, fmt.Errorf("security: duplicate zone ID %q", z.ID)
		}
		zv := b.buildZone(z)
		zv.cpu = rt.cpu.account(z.ID, b.gen)
		v.zones[z.ID] = zv
	}
	rt.limits.Prune(b.gen)
	rt.cpu.prune(b.gen)
	return v, nil
}

// Warnings returns the problems found by Build: broken phases, skipped
// lists, keys and parameters.
func (v *View) Warnings() []string { return slices.Clone(v.warnings) }

func (v *View) warnf(format string, args ...any) {
	if len(v.warnings) < maxWarnings {
		v.warnings = append(v.warnings, fmt.Sprintf(format, args...))
	} else if len(v.warnings) == maxWarnings {
		v.warnings = append(v.warnings, "further warnings suppressed")
	}
}

// ---- lists and managed rulesets ---------------------------------------------

func (b *builder) buildLists(lists []edgeconfig.List) {
	bad := map[string]bool{}
	for _, l := range lists {
		switch {
		case l.Name == "":
			b.v.warnf("list with empty name skipped")
			continue
		case bad[l.Name]:
			continue
		case b.kinds[l.Name] != "":
			// Two lists with one name: rules referencing it are broken
			// rather than silently using either.
			b.v.warnf("list $%s: defined twice; rules referencing it are broken", l.Name)
			delete(b.kinds, l.Name)
			delete(b.v.sets, l.Name)
			bad[l.Name] = true
			continue
		}
		set, err := policy.NewSet(l.Kind, l.Items)
		if err != nil {
			b.v.warnf("list $%s unusable (rules referencing it are broken): %v", l.Name, err)
			bad[l.Name] = true
			continue
		}
		b.kinds[l.Name] = l.Kind
		b.v.sets[l.Name] = set
	}
}

func (b *builder) buildManaged(sets []edgeconfig.ManagedRuleset) {
	if len(sets) > maxManagedRulesets {
		b.v.warnf("%d managed rulesets exceed the limit of %d; extra rulesets ignored", len(sets), maxManagedRulesets)
		sets = sets[:maxManagedRulesets]
	}
	for i := range sets {
		rs := &sets[i]
		if rs.ID == "" {
			b.v.warnf("managed ruleset %d: empty ID; ignored", i)
			continue
		}
		if prev := b.managed[rs.ID]; prev != nil {
			prev.broken = "defined twice"
			b.v.warnf("managed ruleset %s: defined twice; zones executing it are broken", rs.ID)
			continue
		}
		ms := &managedSet{id: rs.ID, byID: map[string]bool{}}
		for _, r := range rs.Rules {
			ms.refs = ms.refs.or(scanRefs(r.Expression))
		}
		b.managed[rs.ID] = ms
		if err := b.compileManaged(ms, rs); err != nil {
			ms.broken, ms.rules = err.Error(), nil
			b.v.warnf("managed ruleset %s (version %s) unusable: %v", rs.ID, rs.Version, err)
		}
	}
}

func (b *builder) compileManaged(ms *managedSet, rs *edgeconfig.ManagedRuleset) error {
	if len(rs.Rules) > maxManagedRules {
		return fmt.Errorf("%d rules exceed the limit of %d", len(rs.Rules), maxManagedRules)
	}
	progs := make([]*policy.Program, 0, len(rs.Rules))
	for _, r := range rs.Rules {
		if r.ID == "" {
			return errors.New("rule with an empty ID")
		}
		if ms.byID[r.ID] {
			return fmt.Errorf("duplicate rule ID %q", r.ID)
		}
		if r.Action != policy.ActionBlock && r.Action != policy.ActionLog {
			return fmt.Errorf("rule %s: action %q is not block or log", r.ID, r.Action)
		}
		// Managed rules are validated by the control plane without lists;
		// compile them the same way.
		prog, err := policy.Compile(r.Expression, policy.Options{})
		if err != nil {
			return fmt.Errorf("rule %s: %s", r.ID, policy.FormatError(r.Expression, err))
		}
		ms.byID[r.ID] = true
		progs = append(progs, prog)
		ms.rules = append(ms.rules, &managedRule{
			id:       rs.ID + ":" + r.ID,
			action:   r.Action,
			paranoia: max(r.Paranoia, 1),
			prog:     prog,
			budget:   ruleBudget(prog),
		})
	}
	// The managed ceilings, as the control plane's managed validation
	// applies them (internal/compile/managed); the zone's limits do not
	// apply to the platform's rules.
	for i, p := range progs {
		if p.Cost() > policy.MaxManagedRuleCost {
			return fmt.Errorf("rule %s: cost %d exceeds the managed rule limit of %d", rs.Rules[i].ID, p.Cost(), policy.MaxManagedRuleCost)
		}
	}
	if c := policy.SumCost(progs...); c > policy.MaxManagedPhaseCost {
		return fmt.Errorf("ruleset cost %d exceeds the managed phase limit of %d", c, policy.MaxManagedPhaseCost)
	}
	return nil
}

// ruleBudget is a rule's own step budget: a multiple of its static cost,
// which a correct evaluation never exceeds (the pool it draws from, the
// phase's budget, is the effective bound).
func ruleBudget(p *policy.Program) int {
	return min(p.Cost(), math.MaxInt/maxRuleBudgetMultiple) * maxRuleBudgetMultiple
}

// ---- zones -------------------------------------------------------------------

func (b *builder) buildZone(z *edgeconfig.Zone) *zoneView {
	v := b.v
	zv := &zoneView{id: z.ID, name: strings.ToLower(strings.TrimSuffix(z.Name, "."))}
	if z.Access != nil {
		ver, warnings, err := access.New(z.Access, v.rt.opts.Now)
		if err != nil {
			zv.authBroken = true
			v.warnf("zone %s: access verification unusable; phases using auth.* or tls.client.* are broken: %v", zv.name, err)
		} else {
			zv.access = ver
			for _, w := range warnings {
				v.warnf("zone %s: %s", zv.name, w)
			}
		}
	}
	p := z.Policy
	if p == nil {
		zv.challenger = bot.NewChallenger(zv.id, b.fallbackKey(zv.id), v.rt.opts.ChallengeDifficulty)
		return zv
	}
	zv.hasPolicy = true
	switch p.FailMode {
	case "", "open":
	case "closed":
		zv.failClosed = true
	default:
		v.warnf("zone %s: unknown fail_mode %q; using open", zv.name, p.FailMode)
	}
	if p.Bot != nil {
		s, dropped := bot.NewScorer(p.Bot)
		if dropped > 0 {
			v.warnf("zone %s: bot config %s: %d bad user agent entries skipped (empty, longer than 256 bytes or over the limit)", zv.name, p.Bot.VersionName(), dropped)
		}
		zv.scorer = s
	}

	usesChallenge := false
	for _, ph := range p.Phases {
		idx := policy.PhaseIndex(ph.Name)
		if idx < 0 {
			v.warnf("zone %s: unknown phase %q ignored", zv.name, ph.Name)
			continue
		}
		if prev := zv.phases[idx]; prev != nil {
			// Either definition may be the intended one: if either reads
			// access signals, the broken phase fails closed.
			prev.broken, prev.brokenRule, prev.rules = "phase defined twice", "", nil
			prev.usesAuth = prev.usesAuth || b.rulesRefs(ph.Rules).access()
			v.warnf("zone %s: phase %s defined twice; phase broken (%s fails)", zv.name, ph.Name, failModeName(zv, prev))
			continue
		}
		pv, challenges := b.buildPhase(zv, idx, ph.Rules)
		usesChallenge = usesChallenge || challenges
		zv.phases[idx] = pv
		if pv.broken != "" {
			v.warnf("zone %s: phase %s broken (%s fails): %s", zv.name, ph.Name, failModeName(zv, pv), pv.broken)
		}
		if idx == phCache {
			refs := b.rulesRefs(ph.Rules)
			zv.cacheCreds = refs.auth || refs.cleared
		}
	}
	zv.challenger = bot.NewChallengerKeys(zv.id, b.challengeKey(zv, p.ChallengeKey, usesChallenge), b.acceptKeys(zv, p.Bot),
		v.rt.opts.ChallengeDifficulty)
	return zv
}

// failModeName is the failure mode of a phase: the cache phase bypasses
// the cache; the access phase and phases reading access signals fail
// closed; other phases follow the zone's FailMode.
func failModeName(zv *zoneView, pv *phaseView) string {
	switch {
	case pv.idx == phCache:
		return "cache bypassed"
	case pv.idx == phAccess || pv.usesAuth || zv.failClosed:
		return "closed"
	}
	return "open"
}

// challengeKey decodes the zone's base64 challenge key. Without a usable
// key the zone gets a key derived from this process's secret: challenges
// still work, but clearance cookies are only valid on this edge.
func (b *builder) challengeKey(zv *zoneView, enc string, used bool) []byte {
	enc = strings.TrimSpace(enc)
	if enc != "" {
		for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if k, err := e.DecodeString(enc); err == nil {
				if len(k) >= bot.MinKeyLen {
					return k
				}
				break
			}
		}
		b.v.warnf("zone %s: challenge_key is not base64 of at least %d bytes; clearance is local to this edge", zv.name, bot.MinKeyLen)
	} else if used {
		b.v.warnf("zone %s: no challenge_key; clearance is local to this edge", zv.name)
	}
	return b.fallbackKey(zv.id)
}

// acceptKeys decodes the zone's accept-only challenge keys (a platform
// secret rotation in progress: edgeconfig.BotConfig.ChallengeAccept). They
// come from the same signed config as the sign key, so they are honoured
// even when the sign key fell back to the edge-local one. An unusable
// extension or key is ignored with a warning that never shows the value:
// visitors cleared with it are then only re-challenged.
func (b *builder) acceptKeys(zv *zoneView, cfg *edgeconfig.BotConfig) [][]byte {
	encs, err := cfg.ChallengeAccept()
	if err != nil {
		b.v.warnf("zone %s: accept-only challenge keys ignored: %v", zv.name, err)
		return nil
	}
	var keys [][]byte
	for i, enc := range encs {
		k := decodeChallengeKey(enc)
		if k == nil {
			b.v.warnf("zone %s: accept-only challenge key %d ignored (not base64 of at least %d bytes)", zv.name, i+1, bot.MinKeyLen)
			continue
		}
		keys = append(keys, k)
	}
	return keys
}

// decodeChallengeKey decodes a base64 challenge key (any of the four
// encodings), or returns nil if it is not one of at least bot.MinKeyLen
// bytes.
func decodeChallengeKey(enc string) []byte {
	enc = strings.TrimSpace(enc)
	for _, e := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if k, err := e.DecodeString(enc); err == nil {
			if len(k) >= bot.MinKeyLen {
				return k
			}
			return nil
		}
	}
	return nil
}

func (b *builder) fallbackKey(zoneID string) []byte {
	m := hmac.New(sha256.New, b.v.rt.secret[:])
	m.Write([]byte("security fallback challenge key v1\x00"))
	m.Write([]byte(zoneID))
	return m.Sum(nil)
}

// buildPhase compiles one phase. A rule that cannot be compiled breaks the
// phase (the remaining rules are still compiled, for the warnings). The
// zone's rules and the managed rules its execute rules run are accounted
// apart, as the control plane accounts them: the zone's rules get the
// phase budget (Options.PhaseBudget, policy.MaxPhaseCost by default: what
// the API admits evaluates within it), and rules stored over it are not a
// fault (they compile; the budget stops them on inputs too long for it);
// the managed rules get their own budget and must fit their ceiling
// (policy.MaxManagedPhaseCost) or the phase is broken.
func (b *builder) buildPhase(zv *zoneView, idx int, rules []edgeconfig.Rule) (pv *phaseView, usesChallenge bool) {
	pv = &phaseView{idx: idx, name: phaseNames[idx]}
	breakPhase := func(rule, why string) {
		if pv.broken == "" {
			pv.broken, pv.brokenRule = why, rule
		}
	}
	// Decided before compiling anything, from every rule's source: a rule
	// that does not compile here may still be access policy.
	refs := b.rulesRefs(rules)
	pv.usesAuth = refs.access()
	b.warnAccessRefs(zv, pv.name, refs)
	if len(rules) > maxRulesPerPhase {
		breakPhase("", fmt.Sprintf("%d rules exceed the limit of %d", len(rules), maxRulesPerPhase))
		return pv, false
	}
	seen := make(map[string]bool, len(rules))
	var progs, managed []*policy.Program
	for i := range rules {
		r := &rules[i]
		if zv.authBroken && b.ruleRefs(r).access() {
			breakPhase(r.ID, fmt.Sprintf("rule %q uses access signals but access verification is unusable", r.ID))
		}
		rv, err := b.buildRule(zv, idx, r)
		if err != nil {
			breakPhase(r.ID, fmt.Sprintf("rule %q: %v", r.ID, err))
			continue
		}
		if seen[rv.id] {
			b.v.warnf("zone %s: phase %s: duplicate rule ID %q", zv.name, pv.name, rv.id)
		}
		seen[rv.id] = true
		if rv.action == policy.ActionChallenge || (rv.rl != nil && rv.rl.challenge) {
			usesChallenge = true
		}
		progs = append(progs, rv.prog)
		if rv.exec != nil {
			for _, m := range rv.exec.rules {
				managed = append(managed, m.prog)
			}
		}
		pv.rules = append(pv.rules, rv)
	}
	// Each pool's budget is its static cost (which a correct evaluation
	// never exceeds) capped by its option.
	own, ext := policy.SumCost(progs...), policy.SumCost(managed...)
	if ext > policy.MaxManagedPhaseCost {
		breakPhase("", fmt.Sprintf("the managed rules executed cost %d, over the managed phase limit of %d", ext, policy.MaxManagedPhaseCost))
	}
	opts := &b.v.rt.opts
	// Only rules stored before the tenant limits cost more than the
	// default budget. The budget pays for them on inputs up to a share of
	// their fields' length bounds, which for a phase far over it is not
	// much: reported, so that operators see the zones an upgrade to the
	// limits degrades (the API reports them to the zone as over_budget).
	if opts.PhaseBudget > 0 && own > opts.PhaseBudget && pv.broken == "" {
		b.v.warnf("zone %s: phase %s: its rules cost %d, over the evaluation budget of %d, which pays for them on inputs up to about %.1f%% of their fields' length bounds; a longer input stops them (a mitigating rule fails the phase closed, 503 %s)",
			zv.name, pv.name, own, opts.PhaseBudget, 100*float64(opts.PhaseBudget)/float64(own), ErrPolicyLimited)
	}
	if opts.ManagedBudget > 0 && ext > opts.ManagedBudget && pv.broken == "" {
		b.v.warnf("zone %s: phase %s: the managed rules it executes cost %d, over the managed budget of %d, which pays for them on inputs up to about %.1f%% of their fields' length bounds",
			zv.name, pv.name, ext, opts.ManagedBudget, 100*float64(opts.ManagedBudget)/float64(ext))
	}
	if opts.PhaseBudget > 0 {
		own = min(own, opts.PhaseBudget)
	}
	if opts.ManagedBudget > 0 {
		ext = min(ext, opts.ManagedBudget)
	}
	pv.budget, pv.managedBudget = own, ext
	if pv.broken != "" {
		pv.rules = nil
	}
	for _, rv := range pv.rules {
		rv.mitigates = rv.canMitigate()
		pv.mitigates = pv.mitigates || rv.mitigates
	}
	return pv, usesChallenge
}

// canMitigate reports whether the rule can act against a request: block,
// challenge or rate_limit, or execute in block mode with a managed block
// rule. A simulated rule only records.
func (rv *ruleView) canMitigate() bool {
	if rv.simulate {
		return false
	}
	switch rv.action {
	case policy.ActionBlock, policy.ActionChallenge, policy.ActionRateLimit:
		return true
	case policy.ActionExecute:
		if rv.exec == nil || rv.exec.logOnly {
			return false
		}
		for _, m := range rv.exec.rules {
			if m.action == policy.ActionBlock {
				return true
			}
		}
	}
	return false
}

// warnAccessRefs warns about rules reading access signals the zone cannot
// produce: they read false and "" (no request authenticates).
func (b *builder) warnAccessRefs(zv *zoneView, phase string, refs fieldRefs) {
	if zv.authBroken {
		return
	}
	if refs.auth && zv.access == nil {
		b.v.warnf("zone %s: phase %s: rules read auth.* but the zone has no access configuration; no request authenticates (auth.valid is false)", zv.name, phase)
	}
	if refs.cert && !zv.access.MTLS() {
		b.v.warnf("zone %s: phase %s: rules read tls.client.* but the zone has no client CAs; no certificate verifies (tls.client.verified is false)", zv.name, phase)
	}
}

// fieldRefs records which signals an expression may read.
type fieldRefs struct {
	auth    bool // auth.*
	cert    bool // tls.client.*
	cleared bool // bot.cleared
}

func (f fieldRefs) or(g fieldRefs) fieldRefs {
	return fieldRefs{auth: f.auth || g.auth, cert: f.cert || g.cert, cleared: f.cleared || g.cleared}
}

// access reports whether access signals (auth.*, tls.client.*) are read.
func (f fieldRefs) access() bool { return f.auth || f.cert }

// rulesRefs is ruleRefs over a phase's rules.
func (b *builder) rulesRefs(rules []edgeconfig.Rule) fieldRefs {
	var f fieldRefs
	for i := range rules {
		f = f.or(b.ruleRefs(&rules[i]))
	}
	return f
}

// ruleRefs reports what a rule may read: its expression, its rate-limit
// characteristics and the managed rules it executes, judged from source
// (compiled or not).
func (b *builder) ruleRefs(r *edgeconfig.Rule) fieldRefs {
	f := scanRefs(r.Expression)
	if p := r.Params; p != nil {
		if p.RateLimit != nil {
			for _, c := range p.RateLimit.Characteristics {
				f = f.or(scanRefs(c))
			}
		}
		if p.Execute != nil {
			if ms := b.managed[p.Execute.Ruleset]; ms != nil {
				f = f.or(ms.refs)
			}
		}
	}
	return f
}

// scanRefs finds the field names an expression's source may reference. It
// tokenises like the policy lexer (string literals and $list names are
// skipped; a word is a run of name characters, '.', ':' and '/') but needs
// no lists and no schema, so it also works for an expression that does not
// compile at this edge (an unusable list, a field this edge does not know).
func scanRefs(src string) fieldRefs {
	var f fieldRefs
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '"':
			for i++; i < len(src) && src[i] != '"'; i++ {
				if src[i] == '\\' {
					i++
				}
			}
			i++
		case c == '$':
			for i++; i < len(src) && isNameChar(src[i]); i++ {
			}
		case isNameChar(c) || c == '.' || c == ':' || c == '/':
			j := i
			for j < len(src) && (isNameChar(src[j]) || src[j] == '.' || src[j] == ':' || src[j] == '/') {
				j++
			}
			w := strings.ToLower(strings.TrimLeft(src[i:j], ".:/"))
			switch {
			case w == "auth" || strings.HasPrefix(w, "auth."):
				f.auth = true
			case w == "tls.client" || strings.HasPrefix(w, "tls.client."):
				f.cert = true
			case w == "bot.cleared":
				f.cleared = true
			}
			i = j
		default:
			i++
		}
	}
	return f
}

func isNameChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func (b *builder) buildRule(zv *zoneView, idx int, r *edgeconfig.Rule) (*ruleView, error) {
	phase := phaseNames[idx]
	if r.ID == "" {
		return nil, errors.New("empty rule ID")
	}
	if err := policy.ValidateAction(phase, r.Action); err != nil {
		return nil, err
	}
	// The control plane published the rule: compile it as a stored rule
	// (rules stored under earlier limits may have regexes over
	// policy.MaxRegexInsts; the evaluation budget bounds their CPU).
	prog, err := policy.Compile(r.Expression, policy.Options{Lists: b.kinds, Stored: true})
	if err != nil {
		return nil, errors.New(policy.FormatError(r.Expression, err))
	}
	rv := &ruleView{id: r.ID, action: r.Action, simulate: r.Simulate, prog: prog, budget: ruleBudget(prog)}
	p := r.Params
	if p == nil {
		p = &edgeconfig.ActionParams{}
	}
	switch r.Action {
	case policy.ActionBlock:
		rv.status = p.Status
		if rv.status == 0 {
			rv.status = 403
		} else if rv.status < 400 || rv.status > 499 {
			b.v.warnf("zone %s: rule %s: block status %d is not 4xx; using 403", zv.name, r.ID, p.Status)
			rv.status = 403
		}
	case policy.ActionSkip:
		if err := policy.ValidateSkip(phase, p.Phases); err != nil {
			return nil, err
		}
		for _, t := range p.Phases {
			rv.skip[policy.PhaseIndex(t)] = true
		}
	case policy.ActionRateLimit:
		rl, err := b.buildRateLimit(zv, r.ID, p.RateLimit)
		if err != nil {
			return nil, err
		}
		rv.rl = rl
	case policy.ActionExecute:
		ex, err := b.buildExecute(zv, r.ID, p.Execute)
		if err != nil {
			return nil, err
		}
		rv.exec = ex
	case policy.ActionCache:
		c := p.Cache
		if c == nil {
			return nil, errors.New("cache action without cache parameters")
		}
		for _, d := range []edgeconfig.Duration{c.EdgeTTL, c.BrowserTTL} {
			if d < 0 || d.D() > maxCacheTTL {
				return nil, fmt.Errorf("cache TTL %s out of range", d.D())
			}
		}
		rv.cache = &reqctx.CacheDirective{RuleID: r.ID, Bypass: c.Bypass, EdgeTTL: c.EdgeTTL.D(), BrowserTTL: c.BrowserTTL.D(), IgnoreQuery: c.IgnoreQuery}
	}
	return rv, nil
}

func (b *builder) buildRateLimit(zv *zoneView, ruleID string, p *edgeconfig.RateLimit) (*rateLimitRule, error) {
	if p == nil {
		return nil, errors.New("rate_limit action without rate_limit parameters")
	}
	if len(p.Characteristics) > maxCharacteristics {
		return nil, fmt.Errorf("%d characteristics exceed the limit of %d", len(p.Characteristics), maxCharacteristics)
	}
	rl := &rateLimitRule{mitigation: p.Mitigation}
	canon := make([]string, 0, len(p.Characteristics))
	for _, c := range p.Characteristics {
		ref, err := policy.ParseFieldRef(c)
		if err != nil {
			return nil, fmt.Errorf("characteristic %q: %v", c, err)
		}
		rl.chars = append(rl.chars, ref)
		canon = append(canon, ref.String())
	}
	switch p.Mitigation {
	case "block":
	case "challenge":
		rl.challenge = true
	default:
		return nil, fmt.Errorf("unknown mitigation %q", p.Mitigation)
	}
	period, timeout := p.Period.D(), p.Timeout.D()
	switch {
	case period <= 0 || period > maxRateLimitPeriod:
		return nil, fmt.Errorf("period %s out of range (0, %s]", period, maxRateLimitPeriod)
	case p.Requests < 1 || p.Requests > maxRateLimitRequests:
		return nil, fmt.Errorf("requests %d out of range [1, %d]", p.Requests, maxRateLimitRequests)
	case timeout < 0 || timeout > maxRateLimitTimeout:
		return nil, fmt.Errorf("timeout %s out of range [0, %s]", timeout, maxRateLimitTimeout)
	}
	// The table is keyed by zone, rule and every counting parameter, so a
	// changed rule starts afresh while an unchanged one keeps its counters
	// across snapshots.
	h := sha256.New()
	fmt.Fprintf(h, "%q|%d|%d|%d|%s", canon, int64(period), p.Requests, int64(timeout), p.Mitigation)
	id := zv.id + "\x00" + ruleID + "\x00" + hex.EncodeToString(h.Sum(nil))
	cfg := ratelimit.Config{Period: period, Requests: p.Requests, Timeout: timeout}
	t, ok := b.v.rt.limits.Acquire(b.gen, id, cfg)
	if !ok {
		return nil, errors.New("invalid rate limit parameters")
	}
	rl.table = t
	if rl.challenge {
		rl.cleared, _ = b.v.rt.limits.Acquire(b.gen, id+"\x00cleared", cfg)
	}
	return rl, nil
}

func (b *builder) buildExecute(zv *zoneView, ruleID string, p *edgeconfig.Execute) (*execRule, error) {
	if p == nil {
		return nil, errors.New("execute action without execute parameters")
	}
	ms := b.managed[p.Ruleset]
	switch {
	case ms == nil:
		return nil, fmt.Errorf("unknown managed ruleset %q", p.Ruleset)
	case ms.broken != "":
		return nil, fmt.Errorf("managed ruleset %s is unusable: %s", p.Ruleset, ms.broken)
	}
	ex := &execRule{ruleset: p.Ruleset}
	switch p.Mode {
	case "block":
	case "log":
		ex.logOnly = true
	default:
		return nil, fmt.Errorf("unknown execute mode %q", p.Mode)
	}
	if p.Paranoia < 0 {
		return nil, fmt.Errorf("negative paranoia %d", p.Paranoia)
	}
	paranoia := max(p.Paranoia, 1)
	disabled := make(map[string]bool, len(p.Disabled))
	for _, d := range p.Disabled {
		d = strings.TrimPrefix(d, p.Ruleset+":")
		if !ms.byID[d] {
			b.v.warnf("zone %s: rule %s: disabled managed rule %q is not in ruleset %s", zv.name, ruleID, d, p.Ruleset)
		}
		disabled[d] = true
	}
	for _, m := range ms.rules {
		bare := strings.TrimPrefix(m.id, ms.id+":")
		if m.paranoia <= paranoia && !disabled[bare] {
			ex.rules = append(ex.rules, m)
		}
	}
	return ex, nil
}
