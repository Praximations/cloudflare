package fleet

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Praximations/cloudflare/internal/model"
)

// Action kinds.
const (
	ActionCreate  = "create"
	ActionDestroy = "destroy"
	ActionDrain   = "drain"
)

// InstanceIDLabel is the node label that ties a node to the instance it
// runs on, when no address is shared (e.g. nodes without public addrs).
const InstanceIDLabel = "instance_id"

// MaxTargetCount bounds Target.Count.
const MaxTargetCount = 10000

// Target is the desired number of running instances of one provider in one
// region.
type Target struct {
	Region   string `json:"region"`
	Provider string `json:"provider"`
	Size     string `json:"size,omitempty"` // size of instances to create
	Count    int    `json:"count"`
}

// Action is one step of a plan.
type Action struct {
	Kind       string `json:"kind"` // create | destroy | drain
	Provider   string `json:"provider"`
	Region     string `json:"region"`
	Size       string `json:"size,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	NodeID     string `json:"node_id,omitempty"`
	Reason     string `json:"reason"`
}

// Guards bound what one plan may do. Zero values take the defaults.
type Guards struct {
	// MaxActions bounds the actions of one plan. Default 5.
	MaxActions int `json:"max_actions"`
	// MaxDestroyPercent bounds the share of a (provider, region) group's
	// instances that one plan may drain or destroy; at least one is always
	// allowed. Default 25.
	MaxDestroyPercent int `json:"max_destroy_percent"`
	// KeepMinPerRegion is the fewest instances a plan leaves in a
	// (provider, region) group, whatever its target. Default 1.
	KeepMinPerRegion int `json:"keep_min_per_region"`
}

// WithDefaults returns g with defaults applied to unset (or negative)
// fields; MaxDestroyPercent is capped at 100.
func (g Guards) WithDefaults() Guards {
	if g.MaxActions <= 0 {
		g.MaxActions = 5
	}
	if g.MaxDestroyPercent <= 0 {
		g.MaxDestroyPercent = 25
	}
	g.MaxDestroyPercent = min(g.MaxDestroyPercent, 100)
	if g.KeepMinPerRegion <= 0 {
		g.KeepMinPerRegion = 1
	}
	return g
}

type groupKey struct{ provider, region string }

func (k groupKey) String() string { return k.provider + "/" + k.region }

// Plan computes the actions that move instances towards targets. It is a
// pure function: same inputs, same plan.
//
//   - Only (provider, region) groups named by a target are touched. An
//     empty target list plans nothing; it never means "destroy all".
//   - Running and pending instances count. A shortfall is created.
//   - A surplus is removed in this order: instances whose node is draining
//     or disabled, then pending instances, then the newest. An instance
//     whose node is active is never destroyed: it gets a "drain" action
//     instead, and is destroyed by a later plan once its node drains
//     (make-before-break). Instances are matched to nodes by the node label
//     "instance_id" or by an address in common.
//   - A running instance that matches no node is never removed, since it
//     cannot be drained first (matching may have failed: private provider
//     addresses, a node without addresses or label). It is reported in held
//     and the next candidate is taken. Pending instances without a node are
//     destroyed.
//   - A group never goes below Guards.KeepMinPerRegion, and one plan drains
//     or destroys at most Guards.MaxDestroyPercent of a group (at least one).
//   - Creates come first; at most Guards.MaxActions actions are planned.
//
// Whatever the guards hold back, or any target that is invalid or
// duplicated, is reported in held with a reason.
func Plan(targets []Target, instances []Instance, nodes []*model.Node, g Guards) (actions []Action, held []string) {
	g = g.WithDefaults()
	if len(targets) == 0 {
		return nil, []string{"no targets: nothing planned (an empty target list never means \"destroy all\")"}
	}
	valid, held := checkTargets(targets)
	groups := groupInstances(instances)
	nodeOf := matchNodes(nodes)
	budget := g.MaxActions

	// Creates first: adding capacity is never held back by removals.
	for _, t := range valid {
		k := groupKey{t.Provider, t.Region}
		short := t.Count - len(groups[k])
		if short <= 0 {
			continue
		}
		n := min(short, budget)
		for range n {
			actions = append(actions, Action{
				Kind: ActionCreate, Provider: t.Provider, Region: t.Region, Size: t.Size,
				Reason: fmt.Sprintf("%s has %d of %d instances", k, len(groups[k]), t.Count),
			})
		}
		budget -= n
		if short > n {
			held = append(held, fmt.Sprintf("%s: %d more creates deferred: at most %d actions per plan", k, short-n, g.MaxActions))
		}
	}

	for _, t := range valid {
		k := groupKey{t.Provider, t.Region}
		insts := groups[k]
		have := len(insts)
		if have <= t.Count {
			continue
		}
		keep := max(t.Count, g.KeepMinPerRegion)
		if keep > t.Count {
			held = append(held, fmt.Sprintf("%s: keeping at least %d instances (target %d)", k, keep, t.Count))
		}
		surplus := have - keep
		if surplus <= 0 {
			continue
		}
		limit := max(1, have*g.MaxDestroyPercent/100)
		slices.SortFunc(insts, func(a, b Instance) int { return compareRemoval(a, b, nodeOf) })
		removed := 0
		var unmatched []string // running instances skipped: no node to drain first
		for _, in := range insts {
			if removed == surplus {
				break
			}
			n := nodeOf(in)
			if n == nil && in.State != StatePending {
				unmatched = append(unmatched, in.ID)
				continue
			}
			if removed >= limit {
				held = append(held, fmt.Sprintf("%s: %d more removals deferred: at most %d%% of the group (%d) per plan",
					k, surplus-removed, g.MaxDestroyPercent, limit))
				break
			}
			if budget == 0 {
				held = append(held, fmt.Sprintf("%s: %d more removals deferred: at most %d actions per plan", k, surplus-removed, g.MaxActions))
				break
			}
			actions = append(actions, removal(in, n, k, have, t.Count))
			removed++
			budget--
		}
		if len(unmatched) > 0 {
			held = append(held, unmatchedHeld(k, unmatched))
		}
	}
	return actions, held
}

// maxHeldIDs bounds the instance IDs one held message lists.
const maxHeldIDs = 5

// unmatchedHeld explains why running instances without a node were kept.
func unmatchedHeld(k groupKey, ids []string) string {
	list := strings.Join(ids[:min(len(ids), maxHeldIDs)], ", ")
	if len(ids) > maxHeldIDs {
		list += ", …"
	}
	return fmt.Sprintf("%s: %d running instances match no node (%s); not removed, since they cannot be drained first: "+
		"give their nodes the label %s=<instance ID> or the instance's addresses", k, len(ids), list, InstanceIDLabel)
}

// removal returns the action that removes in (with node n, or a pending
// instance without one): drain its active node, or destroy it.
func removal(in Instance, n *model.Node, k groupKey, have, want int) Action {
	a := Action{Provider: in.Provider, Region: in.Region, InstanceID: in.ID}
	if n != nil {
		a.NodeID = n.ID
	}
	if n != nil && n.State == model.NodeActive {
		a.Kind = ActionDrain
		a.Reason = fmt.Sprintf("%s has %d of %d instances; drain node %s before destroying %s", k, have, want, n.ID, in.ID)
		return a
	}
	a.Kind = ActionDestroy
	a.Reason = fmt.Sprintf("%s has %d of %d instances", k, have, want)
	return a
}

// checkTargets returns the usable targets sorted by (provider, region) and
// a held reason for every rejected one.
func checkTargets(targets []Target) (valid []Target, held []string) {
	count := make(map[groupKey]int, len(targets))
	for _, t := range targets {
		count[groupKey{t.Provider, t.Region}]++
	}
	for _, t := range targets {
		k := groupKey{t.Provider, t.Region}
		switch {
		case t.Provider == "" || t.Region == "":
			held = append(held, fmt.Sprintf("target %q/%q ignored: provider and region are required", t.Provider, t.Region))
		case t.Count < 0 || t.Count > MaxTargetCount:
			held = append(held, fmt.Sprintf("target %s ignored: count must be between 0 and %d", k, MaxTargetCount))
		case count[k] > 1:
			held = append(held, fmt.Sprintf("target %s ignored: listed %d times", k, count[k]))
			count[k] = -1 // report once
		case count[k] < 0:
		default:
			valid = append(valid, t)
		}
	}
	slices.SortFunc(valid, func(a, b Target) int {
		return cmp.Or(strings.Compare(a.Provider, b.Provider), strings.Compare(a.Region, b.Region))
	})
	return valid, held
}

// groupInstances groups running and pending instances by (provider,
// region), each group sorted by ID.
func groupInstances(instances []Instance) map[groupKey][]Instance {
	out := make(map[groupKey][]Instance)
	for _, in := range instances {
		if in.State != StateRunning && in.State != StatePending {
			continue
		}
		k := groupKey{in.Provider, in.Region}
		out[k] = append(out[k], in)
	}
	for _, g := range out {
		slices.SortFunc(g, func(a, b Instance) int { return strings.Compare(a.ID, b.ID) })
	}
	return out
}

// matchNodes returns a function that finds the node running an instance:
// the node labelled with its ID, else the lowest-ID node sharing an
// address with it, else nil.
func matchNodes(nodes []*model.Node) func(Instance) *model.Node {
	byInstance := make(map[string]*model.Node)
	byAddr := make(map[string]*model.Node)
	sorted := slices.DeleteFunc(slices.Clone(nodes), func(n *model.Node) bool { return n == nil })
	slices.SortFunc(sorted, func(a, b *model.Node) int { return strings.Compare(a.ID, b.ID) })
	for _, n := range sorted {
		if id := n.Labels[InstanceIDLabel]; id != "" {
			if _, dup := byInstance[id]; !dup {
				byInstance[id] = n
			}
		}
		for _, a := range n.Addrs {
			if _, dup := byAddr[a]; !dup {
				byAddr[a] = n
			}
		}
	}
	return func(in Instance) *model.Node {
		if n := byInstance[in.ID]; n != nil {
			return n
		}
		for _, a := range in.Addrs {
			if n := byAddr[a.Unmap().String()]; n != nil {
				return n
			}
		}
		return nil
	}
}

// compareRemoval orders instances by removal preference: node draining or
// disabled first, then pending, then newest, then by ID.
func compareRemoval(a, b Instance, nodeOf func(Instance) *model.Node) int {
	rank := func(in Instance) int {
		if n := nodeOf(in); n != nil && n.State != model.NodeActive {
			return 0
		}
		if in.State == StatePending {
			return 1
		}
		return 2
	}
	return cmp.Or(
		cmp.Compare(rank(a), rank(b)),
		b.Created.Compare(a.Created), // newest first
		strings.Compare(a.ID, b.ID),
	)
}
