package compile

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/compile/managed"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Implicit rules the compiler adds from zone settings. Their IDs use the
// reserved prefix model.ReservedRulePrefix, which user rule IDs cannot.
const (
	RuleIDWAF = "platform-waf"
	RuleIDBot = "platform-bot"
)

// BotConfigVersion is the version of the heuristic bot scorer parameters.
const BotConfigVersion = "1"

// defaultBadUserAgents are lowercase User-Agent substrings the heuristic
// bot scorer treats as automation (sorted).
var defaultBadUserAgents = []string{
	"aiohttp", "curl/", "go-http-client", "headlesschrome", "httpclient",
	"java/", "libwww-perl", "masscan", "nikto", "node-fetch", "okhttp",
	"phantomjs", "python-requests", "python-urllib", "scrapy", "sqlmap",
	"wget/", "zgrab",
}

// Rule parameter limits.
const (
	MaxRateLimitCharacteristics = 5
	MinRateLimitPeriod          = time.Second
	MaxRateLimitPeriod          = time.Hour
	MaxRateLimitRequests        = 1_000_000
	MaxRateLimitTimeout         = 24 * time.Hour
	MaxCacheTTL                 = 365 * 24 * time.Hour
	DefaultBlockStatus          = 403
)

// ZoneFeatures are the per-zone feature objects CompileZoneWith compiles
// along with a zone. Objects of other zones are ignored.
type ZoneFeatures struct {
	Rulesets      []*model.Ruleset
	AccessConfigs []*model.AccessConfig // at most one for the zone
	ServiceTokens []*model.ServiceToken
	PurgeStates   []*model.PurgeState // at most one for the zone
	// ListKinds maps every existing list name to its kind (lists are
	// global); rules may only reference these.
	ListKinds map[string]string
	// Tunnels is the set of existing tunnel IDs. Pool origins of the zone
	// addressed "tunnel:<id>" must reference one of them. nil disables the
	// check (CompileZone); Compile always checks.
	Tunnels map[string]bool
}

// CheckedRules is the result of ValidateRules.
type CheckedRules struct {
	// Programs holds the compiled expression of each rule, index-aligned
	// with the rules (nil where the expression did not compile).
	Programs []*policy.Program
	// Cost is the summed static cost of the enabled rules.
	Cost int
}

// ValidateRules checks the rules of one phase as the edge will run them:
// the phase exists; every expression (of enabled and disabled rules)
// compiles with the given lists (name -> kind); every action is allowed in
// the phase (execute is reserved for the managed WAF); parameters match the
// action; and the enabled rules fit policy.MaxPhaseCost. Rule IDs are
// checked by model.Ruleset.Validate. Errors are a *model.ValidationError
// whose fields follow the request body ("rules[3].expression");
// expression errors carry policy.FormatError's caret rendering.
func ValidateRules(phase string, rules []model.Rule, lists map[string]string) (CheckedRules, error) {
	ve := &model.ValidationError{}
	out := CheckedRules{Programs: make([]*policy.Program, len(rules))}
	if policy.PhaseIndex(phase) < 0 {
		ve.Add("phase", "unknown phase %q (phases: %s)", phase, strings.Join(policy.Phases(), ", "))
		return out, ve
	}
	var enabled []*policy.Program
	for i, r := range rules {
		f := fmt.Sprintf("rules[%d]", i)
		prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists})
		if err != nil {
			ve.Add(f+".expression", "rule %s: %s", r.ID, policy.FormatError(r.Expression, err))
		} else {
			out.Programs[i] = prog
			if r.IsEnabled() {
				enabled = append(enabled, prog)
			}
		}
		if r.Action == policy.ActionExecute {
			ve.Add(f+".action", "rule %s: action \"execute\" is reserved for the managed WAF; configure it with the zone setting security.waf", r.ID)
			continue
		}
		if err := policy.ValidateAction(phase, r.Action); err != nil {
			ve.Add(f+".action", "rule %s: %s", r.ID, strings.TrimPrefix(err.Error(), "policy: "))
			continue
		}
		ve.Merge(f+".params", checkParams(phase, r))
	}
	cost, err := policy.PhaseCost(enabled...)
	out.Cost = cost
	if err != nil {
		ve.Add("rules", "%s", strings.TrimPrefix(err.Error(), "policy: "))
	}
	return out, ve.Err()
}

// checkParams checks that r's parameters match its action.
func checkParams(phase string, r model.Rule) error {
	ve := &model.ValidationError{}
	p := r.Params
	if p == nil {
		p = &model.RuleParams{}
	}
	only := func(allowed string) {
		set := map[string]bool{
			"status":     p.Status != 0,
			"phases":     len(p.Phases) > 0,
			"rate_limit": p.RateLimit != nil,
			"cache":      p.Cache != nil,
		}
		for _, name := range []string{"cache", "phases", "rate_limit", "status"} {
			if set[name] && name != allowed {
				ve.Add(name, "action %q does not take %s", r.Action, name)
			}
		}
	}
	switch r.Action {
	case policy.ActionBlock:
		only("status")
		if p.Status != 0 && (p.Status < 400 || p.Status > 499) {
			ve.Add("status", "must be between 400 and 499 (default %d)", DefaultBlockStatus)
		}
	case policy.ActionSkip:
		only("phases")
		if err := policy.ValidateSkip(phase, p.Phases); err != nil {
			ve.Add("phases", "%s", strings.TrimPrefix(err.Error(), "policy: "))
		}
	case policy.ActionRateLimit:
		only("rate_limit")
		if p.RateLimit == nil {
			ve.Add("rate_limit", "required for action rate_limit")
		} else {
			ve.Merge("rate_limit", checkRateLimit(p.RateLimit))
		}
	case policy.ActionCache:
		only("cache")
		if p.Cache == nil {
			ve.Add("cache", "required for action cache")
		} else {
			ve.Merge("cache", checkCacheParams(p.Cache))
		}
	default:
		only("")
	}
	return ve.Err()
}

func checkRateLimit(rl *model.RateLimitParams) error {
	ve := &model.ValidationError{}
	if n := len(rl.Characteristics); n < 1 || n > MaxRateLimitCharacteristics {
		ve.Add("characteristics", "must list between 1 and %d field references", MaxRateLimitCharacteristics)
	}
	seen := map[string]bool{}
	for i, c := range rl.Characteristics {
		if i >= MaxRateLimitCharacteristics {
			break
		}
		f := fmt.Sprintf("characteristics[%d]", i)
		ref, err := policy.ParseFieldRef(c)
		if err != nil {
			ve.Add(f, "%s", policy.FormatError(c, err))
			continue
		}
		if seen[ref.String()] {
			ve.Add(f, "duplicate characteristic %s", ref.String())
		}
		seen[ref.String()] = true
	}
	if d := rl.Period.D(); d < MinRateLimitPeriod || d > MaxRateLimitPeriod {
		ve.Add("period", "must be between %s and %s", MinRateLimitPeriod, MaxRateLimitPeriod)
	}
	if rl.Requests < 1 || rl.Requests > MaxRateLimitRequests {
		ve.Add("requests", "must be between 1 and %d", MaxRateLimitRequests)
	}
	if rl.Mitigation != policy.ActionBlock && rl.Mitigation != policy.ActionChallenge {
		ve.Add("mitigation", "must be \"block\" or \"challenge\"")
	}
	if d := rl.Timeout.D(); d < 0 || d > MaxRateLimitTimeout {
		ve.Add("timeout", "must be between 0s and %s", MaxRateLimitTimeout)
	}
	return ve.Err()
}

func checkCacheParams(c *model.CacheParams) error {
	ve := &model.ValidationError{}
	if d := c.EdgeTTL.D(); d < 0 || d > MaxCacheTTL {
		ve.Add("edge_ttl", "must be between 0s and %s", MaxCacheTTL)
	}
	if d := c.BrowserTTL.D(); d < 0 || d > MaxCacheTTL {
		ve.Add("browser_ttl", "must be between 0s and %s", MaxCacheTTL)
	}
	switch {
	case c.Bypass && (c.EdgeTTL != 0 || c.BrowserTTL != 0 || c.IgnoreQuery):
		ve.Add("bypass", "cannot be combined with edge_ttl, browser_ttl or ignore_query")
	case !c.Bypass && c.EdgeTTL == 0 && c.BrowserTTL == 0 && !c.IgnoreQuery:
		ve.Add("", "a cache rule needs at least one of bypass, edge_ttl, browser_ttl or ignore_query")
	}
	return ve.Err()
}

// compileRuleParams converts validated user parameters to the contract,
// applying defaults and canonical forms.
func compileRuleParams(r model.Rule) *edgeconfig.ActionParams {
	p := r.Params
	if p == nil {
		p = &model.RuleParams{}
	}
	switch r.Action {
	case policy.ActionBlock:
		status := DefaultBlockStatus
		if p.Status != 0 {
			status = p.Status
		}
		return &edgeconfig.ActionParams{Status: status}
	case policy.ActionSkip:
		phases := slices.Clone(p.Phases)
		slices.SortFunc(phases, func(a, b string) int { return cmp.Compare(policy.PhaseIndex(a), policy.PhaseIndex(b)) })
		return &edgeconfig.ActionParams{Phases: phases}
	case policy.ActionRateLimit:
		rl := p.RateLimit
		if rl == nil {
			return nil
		}
		chars := make([]string, len(rl.Characteristics))
		for i, c := range rl.Characteristics {
			ref, err := policy.ParseFieldRef(c)
			if err != nil {
				chars[i] = c // unreachable: ValidateRules parsed it
				continue
			}
			chars[i] = ref.String()
		}
		return &edgeconfig.ActionParams{RateLimit: &edgeconfig.RateLimit{
			Characteristics: chars,
			Period:          edgeconfig.Duration(rl.Period),
			Requests:        rl.Requests,
			Mitigation:      rl.Mitigation,
			Timeout:         edgeconfig.Duration(rl.Timeout),
		}}
	case policy.ActionCache:
		c := p.Cache
		if c == nil {
			return nil
		}
		return &edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{
			Bypass:      c.Bypass,
			EdgeTTL:     edgeconfig.Duration(c.EdgeTTL),
			BrowserTTL:  edgeconfig.Duration(c.BrowserTTL),
			IgnoreQuery: c.IgnoreQuery,
		}}
	}
	return nil
}

// ChallengeKey derives a zone's challenge-clearance signing key from the
// platform secret: base64(HMAC-SHA256(secret, "challenge|" + zoneID)), in
// standard encoding as edgeconfig.Policy.ChallengeKey specifies. It is ""
// without a secret.
func ChallengeKey(secret []byte, zoneID string) string {
	if len(secret) == 0 {
		return ""
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("challenge|" + zoneID))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// BotExpression is the expression of the implicit bot rule.
func BotExpression(threshold int) string {
	return fmt.Sprintf("bot.score < %d and not bot.verified and not bot.cleared", threshold)
}

// CheckSettings checks what model.ZoneSettings.Validate cannot: every
// disabled managed WAF rule ID must exist in the managed ruleset. s must
// be normalised. Errors are a *model.ValidationError with fields relative
// to the settings ("security.waf.disabled[0]").
func CheckSettings(s model.ZoneSettings) error {
	ve := &model.ValidationError{}
	for i, id := range s.Security.WAF.Disabled.IDs() {
		ok, err := managed.HasRule(managed.CoreID, id)
		if err != nil {
			return fmt.Errorf("compile: %w", err)
		}
		if !ok {
			ve.Add(fmt.Sprintf("security.waf.disabled[%d]", i), "%q is not a rule of the managed ruleset %s (GET /api/v1/managed_rulesets lists them)", id, managed.CoreID)
		}
	}
	return ve.Err()
}

// ManagedRulesets returns every managed ruleset (deep copies, sorted by ID).
func ManagedRulesets() ([]edgeconfig.ManagedRuleset, error) { return managed.Rulesets() }

// ManagedRuleset returns the managed ruleset id.
func ManagedRuleset(id string) (edgeconfig.ManagedRuleset, bool, error) { return managed.Get(id) }

// AnalyzePolicy runs policy.Analyze over a compiled policy (in pipeline
// order) and returns the findings and the static cost of each phase as the
// edge computes it: the phase's rules plus the managed rules its execute
// rules run. lists maps list names to kinds, as for ValidateRules. A nil
// policy has no findings.
func AnalyzePolicy(p *edgeconfig.Policy, lists map[string]string) ([]policy.Finding, map[string]int, error) {
	costs := map[string]int{}
	if p == nil {
		return nil, costs, nil
	}
	var rules []policy.AnalyzedRule
	for _, ph := range p.Phases {
		progs := make([]*policy.Program, 0, len(ph.Rules))
		executed := 0
		for _, r := range ph.Rules {
			prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists})
			if err != nil {
				return nil, nil, fmt.Errorf("compile: rule %s: %w", r.ID, err)
			}
			progs = append(progs, prog)
			rules = append(rules, policy.AnalyzedRule{Phase: ph.Name, ID: r.ID, Action: r.Action, Simulate: r.Simulate, Program: prog})
			c, err := executedCost(r.Params)
			if err != nil {
				return nil, nil, fmt.Errorf("compile: rule %s: %w", r.ID, err)
			}
			executed += c
		}
		cost, _ := policy.PhaseCost(progs...)
		costs[ph.Name] = cost + executed
	}
	return policy.Analyze(rules), costs, nil
}

// executedCost is the static cost of the managed rules an execute rule
// with parameters p runs (0 for other rules).
func executedCost(p *edgeconfig.ActionParams) (int, error) {
	if p == nil || p.Execute == nil {
		return 0, nil
	}
	e := p.Execute
	cost, ok, err := managed.ExecutedCost(e.Ruleset, e.Paranoia, e.Disabled)
	switch {
	case err != nil:
		return 0, err
	case !ok:
		return 0, fmt.Errorf("unknown managed ruleset %q", e.Ruleset)
	}
	return cost, nil
}

// SettingsPhaseCost returns the static cost zone settings s add to phase:
// the implicit rules (platform-waf in firewall_managed, platform-bot in
// firewall) and the managed rules the WAF rule runs at the configured
// paranoia level, counted as the edge counts them. The cost of a phase's
// enabled user rules (CheckedRules.Cost) plus this must not exceed
// policy.MaxPhaseCost. s need not be normalised.
func SettingsPhaseCost(phase string, s model.ZoneSettings) (int, error) {
	s.Normalize()
	r, err := implicitRule(phase, s)
	if err != nil || r == nil {
		return 0, err
	}
	prog, err := policy.Compile(r.Expression, policy.Options{})
	if err != nil {
		return 0, fmt.Errorf("compile: implicit rule %s: %w", r.ID, err)
	}
	executed, err := executedCost(r.Params)
	if err != nil {
		return 0, fmt.Errorf("compile: implicit rule %s: %w", r.ID, err)
	}
	return prog.Cost() + executed, nil
}

// compileFeatures adds the zone's policy, cache and access configuration
// to out and checks the tunnel references of the zone's pools.
func (zc *zoneCompiler) compileFeatures(out *edgeconfig.Zone, pools map[string]edgeconfig.Pool) error {
	zc.usedLists = make(map[string]bool)
	zc.usedManaged = make(map[string]bool)
	settings := zc.zone.Settings
	settings.Normalize()
	if err := settings.Validate(); err != nil {
		return zc.errorf("settings: %w", err)
	}
	if err := zc.checkTunnelRefs(pools); err != nil {
		return err
	}
	var err error
	if out.Policy, err = zc.compilePolicy(settings); err != nil {
		return err
	}
	if out.Cache, err = zc.compileCache(settings); err != nil {
		return err
	}
	if out.Access, err = zc.compileAccess(); err != nil {
		return err
	}
	return nil
}

// compilePolicy builds the zone's rule pipeline: user rulesets (enabled
// rules only) plus the implicit WAF and bot rules, in pipeline order with
// empty phases omitted. It returns nil when there are no rules.
func (zc *zoneCompiler) compilePolicy(s model.ZoneSettings) (*edgeconfig.Policy, error) {
	byPhase := make(map[string]*model.Ruleset)
	for _, rs := range zc.features.Rulesets {
		if rs == nil || rs.ZoneID != zc.zone.ID {
			continue
		}
		if policy.PhaseIndex(rs.Phase) < 0 {
			return nil, zc.errorf("ruleset %s: unknown phase %q", rs.ID, rs.Phase)
		}
		if prev, dup := byPhase[rs.Phase]; dup {
			return nil, zc.errorf("rulesets %s and %s are both for phase %s", prev.ID, rs.ID, rs.Phase)
		}
		byPhase[rs.Phase] = rs
	}
	seen := make(map[string]string) // rule ID -> phase
	var phases []edgeconfig.Phase
	for _, phase := range policy.Phases() {
		var rules []edgeconfig.Rule
		var progs []*policy.Program
		if rs := byPhase[phase]; rs != nil {
			if err := rs.Validate(); err != nil {
				return nil, zc.errorf("ruleset %s (%s): %w", rs.ID, phase, err)
			}
			checked, err := ValidateRules(phase, rs.Rules, zc.features.ListKinds)
			if err != nil {
				return nil, zc.errorf("ruleset %s (%s): %w", rs.ID, phase, err)
			}
			for i, r := range rs.Rules {
				if other, dup := seen[r.ID]; dup {
					return nil, zc.errorf("rule ID %q is used in phases %s and %s", r.ID, other, phase)
				}
				seen[r.ID] = phase
				if !r.IsEnabled() {
					continue
				}
				prog := checked.Programs[i]
				progs = append(progs, prog)
				for _, l := range prog.Lists() {
					zc.usedLists[l] = true
				}
				rules = append(rules, edgeconfig.Rule{
					ID:         r.ID,
					Expression: r.Expression,
					Action:     r.Action,
					Params:     compileRuleParams(r),
					Simulate:   r.Simulate,
				})
			}
		}
		implicit, err := implicitRule(phase, s)
		if err != nil {
			return nil, zc.errorf("%w", err)
		}
		executed := 0
		if implicit != nil {
			prog, err := policy.Compile(implicit.Expression, policy.Options{})
			if err != nil {
				return nil, zc.errorf("implicit rule %s: %w", implicit.ID, err)
			}
			if err := policy.ValidateAction(phase, implicit.Action); err != nil {
				return nil, zc.errorf("implicit rule %s: %w", implicit.ID, err)
			}
			if executed, err = executedCost(implicit.Params); err != nil {
				return nil, zc.errorf("implicit rule %s: %w", implicit.ID, err)
			}
			if implicit.Params != nil && implicit.Params.Execute != nil {
				zc.usedManaged[implicit.Params.Execute.Ruleset] = true
			}
			progs = append(progs, prog)
			rules = append(rules, *implicit)
		}
		if len(rules) == 0 {
			continue
		}
		// The edge bounds the phase's cost with the managed rules the
		// execute rule runs included (internal/edge/security buildPhase).
		if cost, _ := policy.PhaseCost(progs...); cost+executed > policy.MaxPhaseCost {
			if executed > 0 {
				return nil, zc.errorf("phase %s: static cost %d (%d for the rules, %d for the managed rules %s runs at paranoia %d) exceeds the limit of %d",
					phase, cost+executed, cost, executed, RuleIDWAF, s.Security.WAF.Paranoia, policy.MaxPhaseCost)
			}
			return nil, zc.errorf("phase %s: static cost %d exceeds the limit of %d", phase, cost, policy.MaxPhaseCost)
		}
		phases = append(phases, edgeconfig.Phase{Name: phase, Rules: rules})
	}
	if len(phases) == 0 {
		return nil, nil
	}
	return &edgeconfig.Policy{
		Phases:       phases,
		FailMode:     s.Security.FailMode,
		ChallengeKey: ChallengeKey(zc.platform.Secret, zc.zone.ID),
		Bot:          &edgeconfig.BotConfig{Version: BotConfigVersion, BadUserAgents: slices.Clone(defaultBadUserAgents)},
	}, nil
}

// implicitRule returns the rule normalised settings s add to phase, or
// nil. Rules are appended after the phase's user rules.
func implicitRule(phase string, s model.ZoneSettings) (*edgeconfig.Rule, error) {
	switch {
	case phase == policy.PhaseFirewallManaged && s.Security.WAF.Mode != model.WAFOff:
		rs, ok, err := managed.Get(managed.CoreID)
		if err != nil {
			return nil, fmt.Errorf("managed ruleset %s is unavailable: %w", managed.CoreID, err)
		}
		if !ok {
			return nil, fmt.Errorf("managed ruleset %s is unavailable", managed.CoreID)
		}
		mode := policy.ActionBlock
		if s.Security.WAF.Mode == model.WAFLog {
			mode = policy.ActionLog
		}
		// Disabling a rule the ruleset no longer has is harmless; such IDs
		// are dropped rather than shipped (writes reject unknown IDs).
		exists := make(map[string]bool, len(rs.Rules))
		for _, r := range rs.Rules {
			exists[r.ID] = true
		}
		var disabled []string
		for _, id := range s.Security.WAF.Disabled.IDs() {
			if exists[id] {
				disabled = append(disabled, id)
			}
		}
		return &edgeconfig.Rule{
			ID:         RuleIDWAF,
			Expression: "true",
			Action:     policy.ActionExecute,
			Params: &edgeconfig.ActionParams{Execute: &edgeconfig.Execute{
				Ruleset:  managed.CoreID,
				Mode:     mode,
				Paranoia: s.Security.WAF.Paranoia,
				Disabled: disabled,
			}},
		}, nil
	case phase == policy.PhaseFirewall && s.Security.Bot.Mode != model.BotOff:
		r := &edgeconfig.Rule{ID: RuleIDBot, Expression: BotExpression(s.Security.Bot.Threshold)}
		switch s.Security.Bot.Mode {
		case model.BotLog:
			r.Action = policy.ActionLog
		case model.BotChallenge:
			r.Action = policy.ActionChallenge
		case model.BotBlock:
			r.Action = policy.ActionBlock
			r.Params = &edgeconfig.ActionParams{Status: DefaultBlockStatus}
		default:
			return nil, fmt.Errorf("unknown bot mode %q", s.Security.Bot.Mode)
		}
		return r, nil
	}
	return nil, nil
}

// ---- whole-config feature state ------------------------------------------------

// features indexes the feature objects of a full compile and collects what
// the zones use.
type features struct {
	rulesets map[string][]*model.Ruleset
	access   map[string][]*model.AccessConfig
	tokens   map[string][]*model.ServiceToken
	purges   map[string][]*model.PurgeState
	lists    map[string]*model.List // by name
	kinds    map[string]string      // list name -> kind
	tunnels  []*model.Tunnel        // sorted by ID
	tunnelID map[string]bool

	usedLists   map[string]bool
	usedManaged map[string]bool
}

func newFeatures(in *Input, known map[string]bool) (*features, error) {
	f := &features{
		rulesets:    groupByZone(in.Rulesets, known, func(r *model.Ruleset) string { return r.ZoneID }),
		access:      groupByZone(in.AccessConfigs, known, func(a *model.AccessConfig) string { return a.ZoneID }),
		tokens:      groupByZone(in.ServiceTokens, known, func(t *model.ServiceToken) string { return t.ZoneID }),
		purges:      groupByZone(prunePurges(in, known), known, func(p *model.PurgeState) string { return p.ZoneID }),
		lists:       make(map[string]*model.List),
		kinds:       make(map[string]string),
		tunnelID:    make(map[string]bool),
		usedLists:   make(map[string]bool),
		usedManaged: make(map[string]bool),
	}
	for _, l := range in.Lists {
		if l == nil {
			continue
		}
		if prev, dup := f.lists[l.Name]; dup {
			return nil, fmt.Errorf("compile: lists %s and %s have the same name %q", prev.ID, l.ID, l.Name)
		}
		f.lists[l.Name] = l
		f.kinds[l.Name] = l.Kind
	}
	for _, t := range in.Tunnels {
		if t == nil {
			continue
		}
		if f.tunnelID[t.ID] {
			return nil, fmt.Errorf("compile: duplicate tunnel ID %q", t.ID)
		}
		if err := t.Validate(); err != nil {
			return nil, fmt.Errorf("compile: tunnel %s: %w", t.ID, err)
		}
		f.tunnelID[t.ID] = true
		f.tunnels = append(f.tunnels, t)
	}
	slices.SortFunc(f.tunnels, func(a, b *model.Tunnel) int { return strings.Compare(a.ID, b.ID) })
	names := make(map[string]string, len(f.tunnels))
	for _, t := range f.tunnels {
		if other, dup := names[t.Name]; dup {
			return nil, fmt.Errorf("compile: tunnels %s and %s have the same name %q", other, t.ID, t.Name)
		}
		names[t.Name] = t.ID
	}
	return f, nil
}

// prunePurges applies retention and the platform-wide purge budget to the
// purge states of the compiled zones (model.PrunePurgeStates), so the
// snapshot's purge data stays bounded even if stored states exceed it.
func prunePurges(in *Input, known map[string]bool) []*model.PurgeState {
	var states []*model.PurgeState
	for _, ps := range in.PurgeStates {
		if ps != nil && known[ps.ZoneID] {
			states = append(states, ps)
		}
	}
	b := in.PurgeBudget
	if b == (model.PurgeBudget{}) {
		b = model.DefaultPurgeBudget()
	}
	out, _ := model.PrunePurgeStates(states, in.Now, b)
	return out
}

// forZone returns the feature input of zone id.
func (f *features) forZone(id string) ZoneFeatures {
	return ZoneFeatures{
		Rulesets:      f.rulesets[id],
		AccessConfigs: f.access[id],
		ServiceTokens: f.tokens[id],
		PurgeStates:   f.purges[id],
		ListKinds:     f.kinds,
		Tunnels:       f.tunnelID,
	}
}

// record merges what a compiled zone uses.
func (f *features) record(zc *zoneCompiler) {
	maps.Copy(f.usedLists, zc.usedLists)
	maps.Copy(f.usedManaged, zc.usedManaged)
}

// finish adds the global feature sections to cfg: the lists referenced by
// compiled rules, the managed rulesets zones execute, and every tunnel.
func (f *features) finish(cfg *edgeconfig.Config) error {
	for _, name := range slices.Sorted(maps.Keys(f.usedLists)) {
		l := f.lists[name]
		if l == nil {
			return fmt.Errorf("compile: unknown list %q", name)
		}
		items, err := model.NormalizeListItems(l.Kind, l.Items)
		if err != nil {
			return fmt.Errorf("compile: list %s (%s): %w", l.ID, l.Name, err)
		}
		cfg.Lists = append(cfg.Lists, edgeconfig.List{Name: l.Name, Kind: l.Kind, Items: items})
	}
	for _, id := range slices.Sorted(maps.Keys(f.usedManaged)) {
		rs, ok, err := managed.Get(id)
		if err != nil {
			return fmt.Errorf("compile: %w", err)
		}
		if !ok {
			return fmt.Errorf("compile: unknown managed ruleset %q", id)
		}
		cfg.ManagedRulesets = append(cfg.ManagedRulesets, rs)
	}
	for _, t := range f.tunnels {
		cfg.Tunnels = append(cfg.Tunnels, edgeconfig.Tunnel{ID: t.ID, Name: t.Name, SecretSHA256: t.SecretSHA256})
	}
	return nil
}
