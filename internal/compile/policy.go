package compile

import (
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"maps"
	"math"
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
	// Reserved is the cost reserved in the phase for the implicit rule the
	// zone settings may add (ReservedPhaseCost); Cost + Reserved must fit
	// policy.MaxPhaseCost.
	Reserved int
}

// ValidateRules checks the rules of one phase for a write, as the edge
// will run them: the phase exists; every expression (of enabled and
// disabled rules) compiles with the given lists (name -> kind); every
// action is allowed in the phase (execute is reserved for the managed
// WAF); parameters match the action; and the enabled rules fit the tenant
// limits: each policy.MaxRuleCost, with regexes of at most
// policy.MaxRegexInsts instructions, and together, with the cost reserved
// for the implicit rule the zone settings may add to the phase
// (ReservedPhaseCost), policy.MaxPhaseCost, the edge's default evaluation
// budget. So whatever it accepts evaluates at the edge within that budget
// for any input, and changing the zone settings later cannot push the
// phase over it. A disabled rule costs nothing at the edge (it is not
// published): it compiles with the bounds of stored rules
// (policy.Options.Stored) and the cost limits do not apply to it until a
// write enables it. A cost error names the costliest operation (its field
// and length bound). Rule IDs are checked by model.Ruleset.Validate.
// Errors are a *model.ValidationError whose fields follow the request body
// ("rules[3].expression"); expression errors carry policy.FormatError's
// caret rendering.
//
// Compiling a stored configuration does not apply the cost limits (rules
// stored under earlier, higher limits keep compiling and publishing;
// AnalyzePolicy reports them as FindingOverBudget). ValidateRulesUpdate
// keeps such rules writable.
func ValidateRules(phase string, rules []model.Rule, lists map[string]string) (CheckedRules, error) {
	return checkRules(phase, rules, nil, lists, true)
}

// ValidateRulesUpdate is ValidateRules for a write that replaces stored,
// the rules the phase holds (nil when it has none). An enabled rule that
// keeps the ID and the expression of an enabled stored rule was admitted
// when it was stored: it compiles with the bounds of stored rules and the
// per-rule limits do not apply to it, so a phase holding rules stored
// under earlier, higher limits stays writable (a rule can be disabled,
// rules reordered, a rule added in an emergency) while the edge's budget
// bounds it (FindingOverBudget). Rules the write adds, changes or enables
// meet the per-rule limits. The enabled rules must fit the phase limit
// as for ValidateRules, unless the phase is stored over the limits: then
// it is enough that the enabled rules within the per-rule limits fit it
// (the kept rules over those limits come on top), or that the write does
// not raise the cost of the phase's enabled rules. Either way the cost of
// a phase stored over the limits never grows past what it was stored
// with, plus a phase limit's worth of rules within the limits.
func ValidateRulesUpdate(phase string, stored, rules []model.Rule, lists map[string]string) (CheckedRules, error) {
	return checkRules(phase, rules, stored, lists, true)
}

// checkRules is ValidateRulesUpdate; the tenant cost limits apply only
// with limits (writes).
func checkRules(phase string, rules, stored []model.Rule, lists map[string]string, limits bool) (CheckedRules, error) {
	ve := &model.ValidationError{}
	out := CheckedRules{Programs: make([]*policy.Program, len(rules))}
	if policy.PhaseIndex(phase) < 0 {
		ve.Add("phase", "unknown phase %q (phases: %s)", phase, strings.Join(policy.Phases(), ", "))
		return out, ve
	}
	storedExpr := make(map[string]string, len(stored)) // enabled stored rules: ID -> expression
	for _, r := range stored {
		if r.IsEnabled() {
			storedExpr[r.ID] = r.Expression
		}
	}
	var enabled, within []*policy.Program // within: the enabled rules within the per-rule limits
	costliest := -1
	for i, r := range rules {
		f := fmt.Sprintf("rules[%d]", i)
		// The tenant limits apply to the enabled rules a write adds,
		// changes or enables. Those compile with the regex size bound
		// of writes (policy.MaxRegexInsts); a stored configuration, a
		// disabled rule and an enabled rule kept as stored compile with
		// the bound of stored rules (policy.MaxStoredRegexInsts).
		expr, ok := storedExpr[r.ID]
		kept := ok && expr == r.Expression
		strict := limits && r.IsEnabled() && !kept
		prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists, Stored: !strict})
		switch {
		case err != nil:
			ve.Add(f+".expression", "rule %s: %s", r.ID, policy.FormatError(r.Expression, err))
		case strict && prog.Cost() > policy.MaxRuleCost:
			out.Programs[i] = prog
			ve.Add(f+".expression", "rule %s: expression cost %d exceeds the limit of %d per rule (the edge's evaluation budget). %s",
				r.ID, prog.Cost(), policy.MaxRuleCost, costAdvice(prog))
		default:
			out.Programs[i] = prog
			if r.IsEnabled() {
				enabled = append(enabled, prog)
				if !overRuleLimits(prog) {
					within = append(within, prog)
				}
				if costliest < 0 || prog.Cost() > out.Programs[costliest].Cost() {
					costliest = i
				}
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
	out.Cost = policy.SumCost(enabled...)
	if !limits {
		return out, ve.Err()
	}
	reserved, err := ReservedPhaseCost(phase)
	if err != nil {
		return out, err
	}
	out.Reserved = reserved
	total := satAdd(out.Cost, reserved)
	if total <= policy.MaxPhaseCost || costliest < 0 {
		return out, ve.Err()
	}
	// Over the phase limit: refused, unless the phase is stored over the
	// limits and the write keeps within what ValidateRulesUpdate allows.
	storedCost, storedOver := storedPhaseCost(stored, lists, reserved)
	switch {
	case storedOver && satAdd(policy.SumCost(within...), reserved) <= policy.MaxPhaseCost:
		return out, ve.Err() // the rules over the per-rule limits are kept as stored
	case storedOver && out.Cost <= storedCost:
		return out, ve.Err() // the write does not raise the phase's cost
	}
	r := rules[costliest]
	prog := out.Programs[costliest]
	why := fmt.Sprintf("the enabled rules cost %d", out.Cost)
	if reserved > 0 {
		why += fmt.Sprintf(" and %d are reserved for %s, %d in total", reserved, implicitRuleName(phase), total)
	}
	msg := fmt.Sprintf("%s, over the phase cost limit of %d (the edge's evaluation budget for one phase of one request). The costliest is rule %s (cost %d): %s",
		why, policy.MaxPhaseCost, r.ID, prog.Cost(), costAdvice(prog))
	if storedOver {
		msg += fmt.Sprintf(" The phase is stored over the limits (its enabled rules cost %d): a write may keep its rules over the per-rule limits unchanged if the other enabled rules fit the phase limit, or must not raise the phase's cost.", storedCost)
	}
	ve.Add("rules", "%s", msg)
	return out, ve.Err()
}

// overRuleLimits reports whether p exceeds a per-rule tenant limit (cost or
// regex size): only a rule stored under earlier limits can.
func overRuleLimits(p *policy.Program) bool {
	return p.Cost() > policy.MaxRuleCost || p.RegexInsts() > policy.MaxRegexInsts
}

// storedPhaseCost returns the summed cost of the enabled rules of stored
// (compiled as stored rules) and whether the phase is stored over the
// tenant limits: a rule over a per-rule limit, or the rules with reserved
// over policy.MaxPhaseCost. A stored rule that no longer compiles (a list
// it names is gone) makes the phase count as within the limits, which
// only refuses more.
func storedPhaseCost(stored []model.Rule, lists map[string]string, reserved int) (int, bool) {
	var progs []*policy.Program
	over := false
	for _, r := range stored {
		if !r.IsEnabled() {
			continue
		}
		prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists, Stored: true})
		if err != nil {
			return 0, false
		}
		progs = append(progs, prog)
		over = over || overRuleLimits(prog)
	}
	cost := policy.SumCost(progs...)
	return cost, over || satAdd(cost, reserved) > policy.MaxPhaseCost
}

// costAdvice explains a program's cost to its author: its costliest
// operation and what makes it cheaper.
func costAdvice(p *policy.Program) string {
	d := p.CostDriver()
	if d.Op == "" {
		return "Its cost comes from its expression nodes; split it into fewer, simpler rules."
	}
	advice := "inspect a shorter field (a header, the path or the query instead of the body), or compare with ==, starts_with or contains instead of a regex"
	if d.Insts > 0 {
		advice = "inspect a shorter field (a header, the path or the query instead of the body), shorten the regex, or use contains or starts_with instead"
	}
	return fmt.Sprintf("Its costliest operation is %s, priced at the field's full length; %s.", d, advice)
}

// satAdd adds non-negative costs, saturating instead of overflowing.
func satAdd(a, b int) int {
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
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

// FindingOverBudget: the enabled rules of a phase (with the implicit rule
// the zone settings add) cost more than the tenant limits allow
// (policy.MaxPhaseCost, or policy.MaxRuleCost for one rule), or one has a
// regex over policy.MaxRegexInsts. Such rules were stored under earlier,
// higher limits: the configuration still compiles and publishes, and the
// edge evaluates them within its evaluation budget, which pays for them on
// inputs up to a fraction of their fields' length bounds, the budget over
// their cost (for 50 body signatures stored at about 20 times the limit,
// about 830 of the 16,384 bytes of the body; the finding states the
// fraction): a longer input can exhaust it, and a rule that can mitigate
// the request then fails its phase closed (503 policy_limited); another is
// skipped. Writes keep such rules as long as they are unchanged
// (ValidateRulesUpdate); rules a write adds, changes or enables must fit
// the limits.
const FindingOverBudget = "over_budget"

// overBudgetEffect is what a FindingOverBudget finding for rules costing
// cost, whose costliest operation is d, means for traffic.
func overBudgetEffect(cost int, d policy.CostDriver) string {
	share := float64(policy.MaxPhaseCost) / float64(max(cost, 1))
	covers := fmt.Sprintf("about %.1f%% of their worst case", 100*share)
	if d.Field != "" && d.MaxLen > 0 {
		covers = fmt.Sprintf("inputs up to about %d of the %d bytes of %s (%.1f%% of the fields' length bounds)",
			int(float64(d.MaxLen)*share), d.MaxLen, d.Field, 100*share)
	}
	return fmt.Sprintf("The edge evaluates the phase within an evaluation budget of %d units per request, which pays for these rules on %s; "+
		"a longer input can exhaust it: a block, challenge or rate_limit rule it stops answers 503 policy_limited, and other rules are skipped. "+
		"A write of this phase may keep the rules stored over the limits unchanged if it does not raise the phase's cost or its other rules fit the phase limit; "+
		"rules a write adds or changes must fit the limits.",
		policy.MaxPhaseCost, covers)
}

// AnalyzePolicy runs policy.Analyze over a compiled policy (in pipeline
// order) and returns its findings, with FindingOverBudget findings for
// each rule over policy.MaxRuleCost, each rule with a regex over
// policy.MaxRegexInsts (stored rules compile with the bound of
// policy.MaxStoredRegexInsts) and each phase over policy.MaxPhaseCost
// (naming its costliest rule), and the static cost of each
// phase as the edge budgets it for the zone: the phase's rules, implicit
// rules included. The managed rules an execute rule runs are not counted:
// they have their own limit and budget (ManagedPhaseCost). lists maps list
// names to kinds, as for ValidateRules. A nil policy has no findings.
func AnalyzePolicy(p *edgeconfig.Policy, lists map[string]string) ([]policy.Finding, map[string]int, error) {
	costs := map[string]int{}
	if p == nil {
		return nil, costs, nil
	}
	var rules []policy.AnalyzedRule
	var over []policy.Finding
	for _, ph := range p.Phases {
		progs := make([]*policy.Program, 0, len(ph.Rules))
		costliest := -1
		for i, r := range ph.Rules {
			prog, err := policy.Compile(r.Expression, policy.Options{Lists: lists, Stored: true})
			if err != nil {
				return nil, nil, fmt.Errorf("compile: rule %s: %w", r.ID, err)
			}
			if _, err := executedCost(r.Params); err != nil {
				return nil, nil, fmt.Errorf("compile: rule %s: %w", r.ID, err)
			}
			if c := prog.Cost(); c > policy.MaxRuleCost {
				over = append(over, policy.Finding{Kind: FindingOverBudget, Phase: ph.Name, RuleID: r.ID, Message: fmt.Sprintf(
					"rule %s costs %d, over the limit of %d per rule, which it was stored before. %s %s",
					r.ID, c, policy.MaxRuleCost, overBudgetEffect(c, prog.CostDriver()), costAdvice(prog))})
			}
			if n := prog.RegexInsts(); n > policy.MaxRegexInsts {
				over = append(over, policy.Finding{Kind: FindingOverBudget, Phase: ph.Name, RuleID: r.ID, Message: fmt.Sprintf(
					"rule %s has a regular expression of %d instructions, over the limit of %d per regular expression, which it was stored before. "+
						"It still publishes, and the edge evaluates it within its evaluation budget of %d units per request. "+
						"Writes of this phase keep it while it is unchanged; a write that changes it must shorten the regex.",
					r.ID, n, policy.MaxRegexInsts, policy.MaxPhaseCost)})
			}
			progs = append(progs, prog)
			rules = append(rules, policy.AnalyzedRule{Phase: ph.Name, ID: r.ID, Action: r.Action, Simulate: r.Simulate, Program: prog})
			if costliest < 0 || prog.Cost() > progs[costliest].Cost() {
				costliest = i
			}
		}
		cost := policy.SumCost(progs...)
		costs[ph.Name] = cost
		if cost > policy.MaxPhaseCost {
			r, prog := ph.Rules[costliest], progs[costliest]
			over = append(over, policy.Finding{Kind: FindingOverBudget, Phase: ph.Name, RuleID: r.ID, Message: fmt.Sprintf(
				"the phase's enabled rules (with the rules the zone settings add) cost %d, over the limit of %d per phase, which they were stored before. %s "+
					"The costliest is rule %s (cost %d). %s",
				cost, policy.MaxPhaseCost, overBudgetEffect(cost, prog.CostDriver()), r.ID, prog.Cost(), costAdvice(prog))})
		}
	}
	return append(policy.Analyze(rules), over...), costs, nil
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

// SettingsPhaseCost returns the static cost zone settings s add to the
// zone's own rules of phase: the expression of the implicit rule
// (platform-waf's "true" in firewall_managed, platform-bot's in
// firewall), which the edge evaluates within the phase's budget with the
// zone's rules. The managed rules platform-waf executes are accounted
// apart (ManagedPhaseCost): they never count against the zone's limits.
// s need not be normalised.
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
	return prog.Cost(), nil
}

// ManagedPhaseCost returns the static cost of the managed rules zone
// settings s make phase execute (the managed WAF at the configured
// paranoia level, without its disabled rules; 0 for other phases or with
// the WAF off): the edge's default managed budget for the phase, at most
// policy.MaxManagedPhaseCost. s need not be normalised.
func ManagedPhaseCost(phase string, s model.ZoneSettings) (int, error) {
	s.Normalize()
	r, err := implicitRule(phase, s)
	if err != nil || r == nil {
		return 0, err
	}
	executed, err := executedCost(r.Params)
	if err != nil {
		return 0, fmt.Errorf("compile: implicit rule %s: %w", r.ID, err)
	}
	return executed, nil
}

// ReservedPhaseCost returns the cost the tenant limit of phase keeps for
// the implicit rule zone settings may add to it (the bot rule in
// firewall, the WAF's execute rule in firewall_managed; 0 elsewhere),
// whether or not the settings add it now: a zone's rules are admitted
// against policy.MaxPhaseCost less this, so that enabling a setting later
// can never take the phase over the edge's evaluation budget.
func ReservedPhaseCost(phase string) (int, error) {
	s := model.DefaultZoneSettings()
	s.Security.Bot.Mode = model.BotBlock
	s.Security.WAF.Mode = model.WAFBlock
	return SettingsPhaseCost(phase, s)
}

// implicitRuleName names the implicit rule zone settings may add to phase.
func implicitRuleName(phase string) string {
	if phase == policy.PhaseFirewallManaged {
		return "the execute rule security.waf may add (" + RuleIDWAF + ")"
	}
	return "the rule security.bot may add (" + RuleIDBot + ")"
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
			// Stored rules compile whatever their cost: the tenant cost
			// limits apply to writes (ValidateRules), and rules stored
			// under earlier, higher limits must keep publishing (the edge's
			// evaluation budget bounds them; AnalyzePolicy reports them).
			checked, err := checkRules(phase, rs.Rules, nil, zc.features.ListKinds, false)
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
		executed := 0 // the static cost of the managed rules implicit executes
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
		// The managed rules the execute rule runs are accounted apart from
		// the zone's rules (the edge evaluates them within their own
		// budget), within the managed ceiling the managed package keeps.
		if executed > policy.MaxManagedPhaseCost {
			return nil, zc.errorf("phase %s: the managed rules %s runs at paranoia %d cost %d, over the managed limit of %d",
				phase, RuleIDWAF, s.Security.WAF.Paranoia, executed, policy.MaxManagedPhaseCost)
		}
		phases = append(phases, edgeconfig.Phase{Name: phase, Rules: rules})
	}
	if len(phases) == 0 {
		return nil, nil
	}
	p := &edgeconfig.Policy{
		Phases:       phases,
		FailMode:     s.Security.FailMode,
		ChallengeKey: ChallengeKey(zc.platform.Secret, zc.zone.ID),
		Bot:          &edgeconfig.BotConfig{Version: BotConfigVersion, BadUserAgents: slices.Clone(defaultBadUserAgents)},
	}
	if err := challengeAccept(p, zc.platform, zc.zone.ID); err != nil {
		return nil, zc.errorf("%w", err)
	}
	return p, nil
}

// challengeAccept adds the zone's accept-only challenge keys (a platform
// secret rotation in progress: Platform.AcceptSecrets) to p. They ride in
// p.Bot.Version (edgeconfig.BotConfig.SetChallengeAccept), so p must have
// a Bot: SetChallengeAccept refuses a nil one rather than dropping the
// keys. Without AcceptSecrets p is unchanged.
func challengeAccept(p *edgeconfig.Policy, pl Platform, zoneID string) error {
	if len(pl.AcceptSecrets) == 0 || len(pl.Secret) == 0 || p.ChallengeKey == "" {
		return nil
	}
	keys := make([]string, 0, len(pl.AcceptSecrets))
	for _, sec := range pl.AcceptSecrets {
		if k := ChallengeKey(sec, zoneID); k != "" {
			keys = append(keys, k)
		}
	}
	if err := p.Bot.SetChallengeAccept(keys); err != nil {
		return fmt.Errorf("accept-only challenge keys: %w", err)
	}
	return nil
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
