// Package managed holds the platform-maintained rulesets that zones run
// through an "execute" rule in the firewall_managed phase. The rulesets
// are data embedded in the binary (platform-core.json), shipped once per
// snapshot in edgeconfig.Config.ManagedRulesets and selected per zone by
// paranoia level and disabled rule IDs.
//
// Every rule is a policy-language expression with an action of "block" or
// "log" and a paranoia level: 1 for high-confidence rules, 2-4 for
// progressively noisier ones. Load validates the embedded data (each rule
// compiles, fits policy.MaxRuleCost, and the set fits policy.MaxPhaseCost);
// tests keep it valid, so a load error means a broken build.
package managed

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sync"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
)

// The core ruleset.
const (
	CoreID      = "platform-core"
	CoreVersion = "2026.12.1"
)

// MaxParanoia is the highest paranoia level.
const MaxParanoia = 4

//go:embed platform-core.json
var coreJSON []byte

var ruleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// load parses and validates the embedded rulesets once.
var load = sync.OnceValues(func() ([]edgeconfig.ManagedRuleset, error) {
	core, err := parse(coreJSON)
	if err != nil {
		return nil, fmt.Errorf("managed: %s: %w", CoreID, err)
	}
	if core.ID != CoreID || core.Version != CoreVersion {
		return nil, fmt.Errorf("managed: embedded ruleset is %s %s, want %s %s", core.ID, core.Version, CoreID, CoreVersion)
	}
	return []edgeconfig.ManagedRuleset{core}, nil
})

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
// expression compiles (without lists) within policy.MaxRuleCost; actions
// are block or log; paranoia is 1..MaxParanoia; descriptions are present;
// the total cost fits policy.MaxPhaseCost.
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
		progs = append(progs, prog)
	}
	if _, err := policy.PhaseCost(progs...); err != nil {
		return fmt.Errorf("ruleset cost: %w", err)
	}
	return nil
}

// Rulesets returns a deep copy of every managed ruleset, sorted by ID.
func Rulesets() ([]edgeconfig.ManagedRuleset, error) {
	all, err := load()
	if err != nil {
		return nil, err
	}
	out := make([]edgeconfig.ManagedRuleset, len(all))
	for i, rs := range all {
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
	all, err := load()
	if err != nil {
		return edgeconfig.ManagedRuleset{}, false, err
	}
	for _, rs := range all {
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
