package control

import (
	"context"
	"fmt"
	"time"

	"github.com/Praximations/cloudflare/internal/fleet"
)

// planListTimeout bounds listing instances across all providers.
const planListTimeout = 3 * time.Minute

// FleetPlan is a scaling plan dry run.
type FleetPlan struct {
	Actions []fleet.Action `json:"actions"`
	Held    []string       `json:"held"`
}

// FleetPlan lists every configured provider's instances and returns the
// plan that would move them to the configured targets (fleet.Plan). It
// changes nothing: executing plans is not automated yet (a reconcile loop
// will execute them behind a flag once the dry run has been exercised).
// Targets of a provider that is not configured, or whose List fails, are
// held rather than planned, so a failing provider never looks like an
// empty one. It returns ErrNotConfigured without Options.Planner.
func (s *Service) FleetPlan(ctx context.Context) (*FleetPlan, error) {
	cfg := s.fleet.planner
	if cfg == nil {
		return nil, fmt.Errorf("%w: no scaling planner is configured", ErrNotConfigured)
	}
	ctx, cancel := context.WithTimeout(ctx, planListTimeout)
	defer cancel()

	var (
		instances []fleet.Instance
		held      []string
		listed    = make(map[string]bool)
	)
	for _, p := range cfg.Providers {
		name := p.Name()
		insts, err := p.List(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			held = append(held, fmt.Sprintf("provider %s: listing instances failed, its targets are not planned: %v", name, err))
			continue
		}
		listed[name] = true
		for _, in := range insts {
			in.Provider = name
			instances = append(instances, in)
		}
	}
	var targets []fleet.Target
	for _, t := range cfg.Targets {
		if !listed[t.Provider] {
			held = append(held, fmt.Sprintf("target %s/%s not planned: provider %q is unavailable or not configured", t.Provider, t.Region, t.Provider))
			continue
		}
		targets = append(targets, t)
	}
	nodes, err := s.loadNodes(ctx)
	if err != nil {
		return nil, err
	}
	var actions []fleet.Action
	if len(targets) > 0 || len(cfg.Targets) == 0 {
		var h []string
		actions, h = fleet.Plan(targets, instances, nodes, cfg.Guards)
		held = append(held, h...)
	}
	if actions == nil {
		actions = []fleet.Action{}
	}
	if held == nil {
		held = []string{}
	}
	return &FleetPlan{Actions: actions, Held: held}, nil
}
