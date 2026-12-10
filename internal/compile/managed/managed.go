// Package managed holds the platform-maintained rulesets that zones run
// through an "execute" rule in the firewall_managed phase. The rulesets
// are data embedded in the binary (platform-core.json), shipped once per
// snapshot in edgeconfig.Config.ManagedRulesets and selected per zone by
// paranoia level and disabled rule IDs.
//
// Every rule is a policy-language expression with an action of "block" or
// "log" and a paranoia level: 1 for high-confidence rules, 2-4 for
// progressively noisier ones. Load validates the embedded data (each rule
// compiles and fits policy.MaxManagedRuleCost, and the set fits
// policy.MaxManagedPhaseCost); tests keep it valid, so a load error means a
// broken build.
//
// Managed rules are accounted apart from a zone's own rules: their cost
// never counts against the zone's limits (policy.MaxRuleCost and
// MaxPhaseCost), and the edge evaluates them within their own budget
// (internal/edge/security Options.ManagedBudget).
package managed

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// The core ruleset.
const (
	CoreID      = "platform-core"
	CoreVersion = "2026.12.2"
)

// MaxParanoia is the highest paranoia level.
const MaxParanoia = 4

//go:embed platform-core.json
var coreJSON []byte

var ruleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// loaded is the parsed embedded data: the rulesets and the static cost of
// each of their rules (by ruleset ID, then rule ID).
type loaded struct {
	sets  []edgeconfig.ManagedRuleset
	costs map[string]map[string]int
}

// load parses and validates the embedded rulesets once.
var load = sync.OnceValues(func() (*loaded, error) {
	core, err := parse(coreJSON)
	if err != nil {
		return nil, fmt.Errorf("managed: %s: %w", CoreID, err)
	}
	if core.ID != CoreID || core.Version != CoreVersion {
		return nil, fmt.Errorf("managed: embedded ruleset is %s %s, want %s %s", core.ID, core.Version, CoreID, CoreVersion)
	}
	l := &loaded{sets: []edgeconfig.ManagedRuleset{core}, costs: map[string]map[string]int{}}
	for _, rs := range l.sets {
		c := make(map[string]int, len(rs.Rules))
		for _, r := range rs.Rules {
			prog, err := policy.Compile(r.Expression, policy.Options{})
			if err != nil { // unreachable: parse validated it
				return nil, fmt.Errorf("managed: %s: rule %s: %w", rs.ID, r.ID, err)
			}
			c[r.ID] = prog.Cost()
		}
		l.costs[rs.ID] = c
	}
	return l, nil
})

// ExecutedCost returns the summed static cost of the rules of managed
// ruleset id that an execute rule with the given paranoia level and
// disabled rule IDs runs. Rules are selected as the edge selects them
// (internal/edge/security, buildExecute): a rule's paranoia (at least 1) is
// at most max(paranoia, 1) and its ID, or "<id>:<rule>", is not disabled.
// It is the edge's default managed budget for the phase, and at most
// policy.MaxManagedPhaseCost (Validate); it does not count against the
// zone's own limits. ok is false for an unknown ruleset.
func ExecutedCost(id string, paranoia int, disabled []string) (cost int, ok bool, err error) {
	l, err := load()
	if err != nil {
		return 0, false, err
	}
	for _, rs := range l.sets {
		if rs.ID != id {
			continue
		}
		off := make(map[string]bool, len(disabled))
		for _, d := range disabled {
			off[strings.TrimPrefix(d, id+":")] = true
		}
		level := max(paranoia, 1)
		for _, r := range rs.Rules {
			if max(r.Paranoia, 1) <= level && !off[r.ID] {
				cost += l.costs[id][r.ID]
			}
		}
		return cost, true, nil
	}
	return 0, false, nil
}

// parse decodes and validates one ruleset document.
func parse(doc []byte) (edgeconfig.ManagedRuleset, error) {
	var rs edgeconfig.ManagedRuleset
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rs); err != nil {
		return rs, fmt.Errorf("decode: %w", err)
	}
	if err := Validate(rs); err != nil {
		return rs, err
	}
	return rs, nil
}

// Validate checks a managed ruleset: unique, well-formed rule IDs; every
// expression compiles (without lists) within policy.MaxManagedRuleCost;
// actions are block or log; paranoia is 1..MaxParanoia; descriptions are
// present; the total cost fits policy.MaxManagedPhaseCost (so the rules
// any execute rule runs do too).
func Validate(rs edgeconfig.ManagedRuleset) error {
	if rs.ID == "" || rs.Version == "" {
		return fmt.Errorf("id and version are required")
	}
	if len(rs.Rules) == 0 {
		return fmt.Errorf("no rules")
	}
	seen := make(map[string]bool, len(rs.Rules))
	progs := make([]*policy.Program, 0, len(rs.Rules))
	for i, r := range rs.Rules {
		if !ruleIDRe.MatchString(r.ID) {
			return fmt.Errorf("rule %d: invalid ID %q", i, r.ID)
		}
		if seen[r.ID] {
			return fmt.Errorf("rule %s: duplicate ID", r.ID)
		}
		seen[r.ID] = true
		if r.Description == "" {
			return fmt.Errorf("rule %s: description required", r.ID)
		}
		if r.Action != policy.ActionBlock && r.Action != policy.ActionLog {
			return fmt.Errorf("rule %s: action %q is not block or log", r.ID, r.Action)
		}
		if r.Paranoia < 1 || r.Paranoia > MaxParanoia {
			return fmt.Errorf("rule %s: paranoia %d is outside 1..%d", r.ID, r.Paranoia, MaxParanoia)
		}
		prog, err := policy.Compile(r.Expression, policy.Options{})
		if err != nil {
			return fmt.Errorf("rule %s: %s", r.ID, policy.FormatError(r.Expression, err))
		}
		if c := prog.Cost(); c > policy.MaxManagedRuleCost {
			return fmt.Errorf("rule %s: cost %d exceeds the managed rule limit of %d (%s)", r.ID, c, policy.MaxManagedRuleCost, prog.CostDriver())
		}
		progs = append(progs, prog)
	}
	if c := policy.SumCost(progs...); c > policy.MaxManagedPhaseCost {
		return fmt.Errorf("ruleset cost %d exceeds the managed phase limit of %d", c, policy.MaxManagedPhaseCost)
	}
	return nil
}

// Rulesets returns a deep copy of every managed ruleset, sorted by ID.
func Rulesets() ([]edgeconfig.ManagedRuleset, error) {
	l, err := load()
	if err != nil {
		return nil, err
	}
	out := make([]edgeconfig.ManagedRuleset, len(l.sets))
	for i, rs := range l.sets {
		out[i] = clone(rs)
	}
	slices.SortFunc(out, func(a, b edgeconfig.ManagedRuleset) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return out, nil
}

// Get returns a deep copy of the managed ruleset id.
func Get(id string) (edgeconfig.ManagedRuleset, bool, error) {
	l, err := load()
	if err != nil {
		return edgeconfig.ManagedRuleset{}, false, err
	}
	for _, rs := range l.sets {
		if rs.ID == id {
			return clone(rs), true, nil
		}
	}
	return edgeconfig.ManagedRuleset{}, false, nil
}

// HasRule reports whether managed ruleset id has a rule ruleID.
func HasRule(id, ruleID string) (bool, error) {
	rs, ok, err := Get(id)
	if err != nil || !ok {
		return false, err
	}
	for _, r := range rs.Rules {
		if r.ID == ruleID {
			return true, nil
		}
	}
	return false, nil
}

func clone(rs edgeconfig.ManagedRuleset) edgeconfig.ManagedRuleset {
	out := rs
	out.Rules = make([]edgeconfig.ManagedRule, len(rs.Rules))
	for i, r := range rs.Rules {
		r.Tags = slices.Clone(r.Tags)
		out.Rules[i] = r
	}
	return out
}
