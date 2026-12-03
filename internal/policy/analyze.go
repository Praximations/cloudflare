package policy

import (
	"fmt"
	"sort"
)

// AnalyzedRule is a rule as seen by Analyze. Rules are given in evaluation
// order within each phase.
type AnalyzedRule struct {
	Phase    string
	ID       string
	Action   string
	Simulate bool     // simulated rules never act, so they shadow nothing
	Program  *Program // nil rules are ignored
}

// Finding kinds.
const (
	FindingDuplicate = "duplicate" // same expression as an earlier rule in the phase
	FindingShadowed  = "shadowed"  // unreachable behind an unconditional rule
)

// Finding is a static-analysis result.
type Finding struct {
	Kind    string
	Phase   string
	RuleID  string
	Related string // the earlier rule responsible
	Message string
}

// Analyze is a minimal static analyzer (experiment, O6). It reports:
//   - duplicates: rules whose expression is identical (ignoring spacing,
//     redundant parentheses and set order) to an earlier rule of the same
//     phase;
//   - shadowed rules: rules that can never be evaluated because an earlier
//     non-simulated rule is unconditional (its expression is constantly
//     true) and stops evaluation: block stops everything after it, allow
//     stops its phase and, from a security phase, the later security phases.
//
// Phases are visited in pipeline order (unknown phases last); rule order
// within a phase is preserved. Findings are reported in that order.
func Analyze(rules []AnalyzedRule) []Finding {
	order := make([]int, 0, len(rules))
	for i, r := range rules {
		if r.Program != nil {
			order = append(order, i)
		}
	}
	rank := func(p string) int {
		if i := PhaseIndex(p); i >= 0 {
			return i
		}
		return len(phaseOrder)
	}
	sort.SliceStable(order, func(a, b int) bool { return rank(rules[order[a]].Phase) < rank(rules[order[b]].Phase) })

	var out []Finding
	seen := map[string]map[string]string{} // phase -> canonical expression -> first rule ID
	stopPhase := map[string]string{}       // phase -> rule that ends it
	var stopAll, stopSecurity string
	for _, i := range order {
		r := rules[i]
		if seen[r.Phase] == nil {
			seen[r.Phase] = map[string]string{}
		}
		if first, ok := seen[r.Phase][r.Program.canon]; ok {
			out = append(out, Finding{Kind: FindingDuplicate, Phase: r.Phase, RuleID: r.ID, Related: first,
				Message: fmt.Sprintf("rule %s has the same expression as rule %s", r.ID, first)})
		} else {
			seen[r.Phase][r.Program.canon] = r.ID
		}

		by, why := "", ""
		switch {
		case stopAll != "":
			by, why = stopAll, "blocks every request"
		case stopPhase[r.Phase] != "":
			by, why = stopPhase[r.Phase], "ends the phase for every request"
		case stopSecurity != "" && IsSecurityPhase(r.Phase):
			by, why = stopSecurity, "allows every request past the security phases"
		}
		if by != "" {
			out = append(out, Finding{Kind: FindingShadowed, Phase: r.Phase, RuleID: r.ID, Related: by,
				Message: fmt.Sprintf("rule %s is never evaluated: rule %s %s", r.ID, by, why)})
			continue
		}
		if t, ok := r.Program.Constant(); !ok || t != True || r.Simulate {
			continue
		}
		switch r.Action {
		case ActionBlock:
			stopAll = r.ID
		case ActionAllow:
			stopPhase[r.Phase] = r.ID
			if IsSecurityPhase(r.Phase) {
				stopSecurity = r.ID
			}
		}
	}
	return out
}
