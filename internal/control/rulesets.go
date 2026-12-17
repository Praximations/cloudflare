package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// errDryRun aborts the transaction of a dry-run write after everything has
// been validated and compiled, so nothing commits.
var errDryRun = errors.New("control: dry run")

// RuleWarning is a static-analysis finding about a zone's compiled rules:
// a rule duplicating an earlier one or a rule no request can reach
// (policy.Analyze), a rule reading access signals the zone cannot
// produce, which therefore fails closed (compile.AccessFindings), or a
// rule or phase stored over the tenant cost or regex size limits
// (compile.FindingOverBudget). Warnings never block a write.
type RuleWarning struct {
	// Kind is "duplicate", "shadowed", "no_access" (reads auth.* without
	// an access configuration or unexpired service token),
	// "no_client_cas" (reads tls.client.* without client CAs) or
	// "over_budget" (rules stored before the tenant limits: a rule
	// costing more than the per-rule limit or with a regex over the size
	// limit, or a phase costing more than the phase limit; the warning
	// names the rule, for a phase its costliest, and what drives its
	// cost). GET /api/v1/zones/{zone}/rulesets/{phase} can also answer
	// "not_compiled" (set by the API when the zone's stored config does
	// not compile; phase_cost is then 0).
	Kind    string `json:"kind"`
	Phase   string `json:"phase"`
	RuleID  string `json:"rule_id"`
	Related string `json:"related_rule_id,omitempty"` // the earlier rule responsible
	Message string `json:"message"`
}

// RulesetResult is the outcome of PutRuleset.
type RulesetResult struct {
	Ruleset *model.Ruleset
	Created bool // no ruleset existed for the phase
	// Warnings are the analyzer findings over the zone's whole compiled
	// policy (all phases, including the rules the settings add).
	Warnings []RuleWarning
	// PhaseCost is the static cost of the phase's enabled rules as
	// compiled, the implicit rule the zone settings add included (the cost
	// the edge's evaluation budget pays for); the limit is
	// policy.MaxPhaseCost. The managed rules the WAF executes are not
	// included: they have their own limit (policy.MaxManagedPhaseCost)
	// and budget.
	PhaseCost int
	// DryRun reports that nothing was committed.
	DryRun bool
	// Rev is the committed revision, or the current one after a dry run or
	// a write that changed nothing.
	Rev model.Rev
}

// ListRulesets returns the rulesets of zone zoneID in pipeline order.
func (s *Service) ListRulesets(ctx context.Context, zoneID string) ([]*model.Ruleset, error) {
	var out []*model.Ruleset
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		var err error
		out, err = store.List[*model.Ruleset](tx, model.KindRuleset, zoneID)
		return err
	})
	slices.SortFunc(out, func(a, b *model.Ruleset) int { return policy.PhaseIndex(a.Phase) - policy.PhaseIndex(b.Phase) })
	return out, err
}

// DescribeRuleset returns the ruleset of phase in zone zoneID with the
// warnings over the zone's compiled policy (as PutRuleset reports them,
// over_budget included) and the phase's cost, for GET: a zone whose
// stored rules exceed the tenant cost limits is reported without a write.
// The result's Rev is the current revision; store.ErrNotFound when the
// zone has no ruleset for phase (or phase is not a phase).
func (s *Service) DescribeRuleset(ctx context.Context, zoneID, phase string) (*RulesetResult, error) {
	if err := knownPhase(phase); err != nil {
		return nil, err
	}
	var res *RulesetResult
	err := s.store.View(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		rs, err := findRuleset(tx, z.ID, phase)
		if err != nil {
			return err
		}
		if rs == nil {
			return fmt.Errorf("%w: zone %s has no %s ruleset", store.ErrNotFound, z.ID, phase)
		}
		cz, zf, err := s.compileZoneWith(tx, z, nil)
		if err != nil {
			return err
		}
		res = &RulesetResult{Ruleset: rs}
		res.Warnings, res.PhaseCost, err = analyzeZone(cz, zf, phase)
		return err
	})
	if err != nil {
		return nil, err
	}
	res.Rev = s.store.Rev()
	return res, nil
}

// GetRuleset returns the ruleset of phase in zone zoneID; store.ErrNotFound
// when the zone has none (or phase is not a phase).
func (s *Service) GetRuleset(ctx context.Context, zoneID, phase string) (*model.Ruleset, error) {
	if err := knownPhase(phase); err != nil {
		return nil, err
	}
	var out *model.Ruleset
	err := s.store.View(ctx, func(tx store.Tx) error {
		if _, err := getZone(tx, zoneID); err != nil {
			return err
		}
		var err error
		out, err = findRuleset(tx, zoneID, phase)
		if err == nil && out == nil {
			err = fmt.Errorf("%w: zone %s has no %s ruleset", store.ErrNotFound, zoneID, phase)
		}
		return err
	})
	return out, err
}

// PutRuleset replaces the rules of phase in zone zoneID (creating the
// ruleset if needed). version is the expected ruleset version (0 =
// unconditional; a non-zero version when no ruleset exists is a conflict).
//
// Rules are normalised (missing IDs generated, Enabled made explicit),
// checked (model.Ruleset.Validate, rule IDs unique across the zone's
// phases, compile.ValidateRulesUpdate against the phase's stored rules
// with the existing lists (for a zone-scoped call, those shared with the
// zone and those the stored rules reference: sharing.go), which applies
// the tenant cost limits: each enabled rule within policy.MaxRuleCost,
// and the enabled rules with the
// room reserved for the implicit rule the zone settings may add within
// policy.MaxPhaseCost, the edge's evaluation budget; the managed WAF's
// rules are accounted apart) and the zone is dry-run compiled. Rules
// stored over the limits do not block the write: rules of other phases,
// and the phase's own rules kept unchanged (see ValidateRulesUpdate), are
// reported as over_budget warnings. With dryRun nothing is committed and
// the result carries the current revision.
func (s *Service) PutRuleset(ctx context.Context, zoneID, phase string, rules []model.Rule, version uint64, dryRun bool) (*RulesetResult, error) {
	if policy.PhaseIndex(phase) < 0 {
		return nil, model.Invalid("phase", "unknown phase %q (phases: %s)", phase, strings.Join(policy.Phases(), ", "))
	}
	rs := &model.Ruleset{ZoneID: zoneID, Phase: phase, Rules: cloneRules(rules)}
	if rs.Rules == nil {
		rs.Rules = []model.Rule{}
	}
	rs.Normalize()
	if err := rs.Validate(); err != nil {
		return nil, err
	}
	newID := model.NewID(model.PrefixRuleset)
	var res *RulesetResult
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		cur, err := findRuleset(tx, z.ID, phase)
		if err != nil {
			return err
		}
		switch {
		case version != 0 && cur == nil:
			return fmt.Errorf("%w: zone %s has no %s ruleset", store.ErrConflict, z.ID, phase)
		case cur != nil:
			if err := checkVersion(version, cur.Version); err != nil {
				return err
			}
		}
		if err := checkRuleIDsInZone(tx, z.ID, rs); err != nil {
			return err
		}
		var stored []model.Rule
		if cur != nil {
			stored = cur.Rules
		}
		kinds, err := ruleListKinds(ctx, tx, z.ID, rs.Rules, stored) // sharing.go
		if err != nil {
			return err
		}
		if _, err := compile.ValidateRulesUpdate(phase, stored, rs.Rules, kinds); err != nil {
			return err
		}
		res = &RulesetResult{Created: cur == nil}
		changed := true
		if cur == nil {
			rs.Meta = model.Meta{ID: newID}
			err = store.Create(tx, model.KindRuleset, rs)
		} else {
			rs.Meta = cur.Meta
			if changed = !sameRules(cur.Rules, rs.Rules); changed {
				err = store.Update(tx, model.KindRuleset, rs)
			}
		}
		if err != nil {
			return err
		}
		cz, zf, err := s.compileZoneWith(tx, z, nil)
		if err != nil {
			return err
		}
		res.Ruleset = rs
		if res.Warnings, res.PhaseCost, err = analyzeZone(cz, zf, phase); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		if changed {
			return touchZone(tx, z)
		}
		return nil
	})
	switch {
	case errors.Is(err, errDryRun):
		res.DryRun, res.Rev = true, s.store.Rev()
		return res, nil
	case err != nil:
		return nil, err
	}
	res.Rev = rev
	return res, nil
}

// DeleteRuleset deletes the ruleset of phase in zone zoneID. version is the
// expected version (0 = unconditional). Removing rules cannot make a zone
// fail to compile, so no dry run is needed.
func (s *Service) DeleteRuleset(ctx context.Context, zoneID, phase string, version uint64) (model.Rev, error) {
	if err := knownPhase(phase); err != nil {
		return 0, err
	}
	return s.store.Update(ctx, func(tx store.Tx) error {
		z, err := getZone(tx, zoneID)
		if err != nil {
			return err
		}
		cur, err := findRuleset(tx, z.ID, phase)
		if err != nil {
			return err
		}
		if cur == nil {
			return fmt.Errorf("%w: zone %s has no %s ruleset", store.ErrNotFound, z.ID, phase)
		}
		if err := checkVersion(version, cur.Version); err != nil {
			return err
		}
		if err := store.Delete(tx, model.KindRuleset, cur.ID, cur.Version); err != nil {
			return err
		}
		return touchZone(tx, z)
	})
}

// knownPhase returns store.ErrNotFound unless phase is a policy phase.
func knownPhase(phase string) error {
	if policy.PhaseIndex(phase) < 0 {
		return fmt.Errorf("%w: unknown phase %q (phases: %s)", store.ErrNotFound, phase, strings.Join(policy.Phases(), ", "))
	}
	return nil
}

// findRuleset returns the ruleset of phase in zone zoneID, or nil.
func findRuleset(tx store.Tx, zoneID, phase string) (*model.Ruleset, error) {
	all, err := store.List[*model.Ruleset](tx, model.KindRuleset, zoneID)
	if err != nil {
		return nil, err
	}
	for _, rs := range all {
		if rs.Phase == phase {
			return rs, nil
		}
	}
	return nil, nil
}

// checkRuleIDsInZone checks that no rule of rs reuses the ID of a rule in
// another phase of the zone (IDs are unique within a zone, so decision
// traces name one rule).
func checkRuleIDsInZone(tx store.Tx, zoneID string, rs *model.Ruleset) error {
	others, err := store.List[*model.Ruleset](tx, model.KindRuleset, zoneID)
	if err != nil {
		return err
	}
	used := make(map[string]string)
	for _, o := range others {
		if o.Phase == rs.Phase {
			continue
		}
		for _, r := range o.Rules {
			used[r.ID] = o.Phase
		}
	}
	ve := &model.ValidationError{}
	for i, r := range rs.Rules {
		if phase, ok := used[r.ID]; ok {
			ve.Add(fmt.Sprintf("rules[%d].id", i), "rule ID %q is already used in the %s phase of this zone", r.ID, phase)
		}
	}
	return ve.Err()
}

// analyzeZone runs the static analyzer over a compiled zone's policy and
// returns its findings (with the access findings) and the static cost of
// phase.
func analyzeZone(cz edgeconfig.Zone, zf compile.ZoneFeatures, phase string) ([]RuleWarning, int, error) {
	findings, costs, err := compile.AnalyzePolicy(cz.Policy, zf.ListKinds)
	if err != nil {
		return nil, 0, compileError(err)
	}
	findings = append(findings, compile.AccessFindings(&cz, zf.ListKinds)...)
	return ruleWarnings(findings), costs[phase], nil
}

// ruleWarnings converts analyzer findings (never nil, so the API shows
// an empty list).
func ruleWarnings(findings []policy.Finding) []RuleWarning {
	out := make([]RuleWarning, 0, len(findings))
	for _, f := range findings {
		out = append(out, RuleWarning{Kind: f.Kind, Phase: f.Phase, RuleID: f.RuleID, Related: f.Related, Message: f.Message})
	}
	return out
}

// sameRules reports whether two rule lists encode identically.
func sameRules(a, b []model.Rule) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// cloneRules returns a deep copy of rules.
func cloneRules(rules []model.Rule) []model.Rule {
	if rules == nil {
		return nil
	}
	out := make([]model.Rule, len(rules))
	for i, r := range rules {
		if r.Enabled != nil {
			e := *r.Enabled
			r.Enabled = &e
		}
		if r.Params != nil {
			p := *r.Params
			p.Phases = slices.Clone(p.Phases)
			if p.RateLimit != nil {
				rl := *p.RateLimit
				rl.Characteristics = slices.Clone(rl.Characteristics)
				p.RateLimit = &rl
			}
			if p.Cache != nil {
				c := *p.Cache
				p.Cache = &c
			}
			r.Params = &p
		}
		out[i] = r
	}
	return out
}

// ---- feature input ------------------------------------------------------------

// zoneFeatures loads what compile.CompileZoneWith needs besides records,
// routes and challenges: zone z's rulesets, access configuration, service
// tokens and purge state, the kinds of the lists its rules may reference
// (only read when some expression mentions a $list) and the tunnel IDs.
func zoneFeatures(tx store.Tx, z *model.Zone) (compile.ZoneFeatures, error) {
	var f compile.ZoneFeatures
	var err error
	if f.Rulesets, err = store.List[*model.Ruleset](tx, model.KindRuleset, z.ID); err != nil {
		return f, err
	}
	if f.AccessConfigs, err = store.List[*model.AccessConfig](tx, model.KindAccessConfig, z.ID); err != nil {
		return f, err
	}
	if f.ServiceTokens, err = store.List[*model.ServiceToken](tx, model.KindServiceToken, z.ID); err != nil {
		return f, err
	}
	ps, err := store.Get[*model.PurgeState](tx, model.KindPurgeState, z.ID)
	switch {
	case err == nil:
		f.PurgeStates = []*model.PurgeState{ps}
	case !errors.Is(err, store.ErrNotFound):
		return f, err
	}
	var rules []model.Rule
	for _, rs := range f.Rulesets {
		rules = append(rules, rs.Rules...)
	}
	if f.ListKinds, err = listKindsFor(tx, rules); err != nil {
		return f, err
	}
	f.Tunnels, err = tunnelIDs(tx)
	return f, err
}

// loadFeatureInput adds the feature objects of the whole configuration to
// in (publisher.go).
func loadFeatureInput(tx store.Tx, in *compile.Input) error {
	var err error
	if in.Rulesets, err = store.List[*model.Ruleset](tx, model.KindRuleset, ""); err != nil {
		return err
	}
	if in.Lists, err = store.List[*model.List](tx, model.KindList, ""); err != nil {
		return err
	}
	if in.AccessConfigs, err = store.List[*model.AccessConfig](tx, model.KindAccessConfig, ""); err != nil {
		return err
	}
	if in.ServiceTokens, err = store.List[*model.ServiceToken](tx, model.KindServiceToken, ""); err != nil {
		return err
	}
	if in.Tunnels, err = store.List[*model.Tunnel](tx, model.KindTunnel, ""); err != nil {
		return err
	}
	in.PurgeStates, err = store.List[*model.PurgeState](tx, model.KindPurgeState, "")
	return err
}

// listKindsFor returns the kinds of every list (name -> kind) if some rule
// expression mentions "$", and nil otherwise: expressions without "$"
// cannot reference a list, and reading the list index is not free.
func listKindsFor(tx store.Tx, rules []model.Rule) (map[string]string, error) {
	for _, r := range rules {
		if strings.Contains(r.Expression, "$") {
			return listKinds(tx)
		}
	}
	return nil, nil
}

// ManagedRulesets returns the platform's managed rulesets (zones run them
// through the security.waf settings; rules are disabled by ID).
func (s *Service) ManagedRulesets(ctx context.Context) ([]edgeconfig.ManagedRuleset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return compile.ManagedRulesets()
}
