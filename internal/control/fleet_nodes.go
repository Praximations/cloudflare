package control

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// NodePatch is a partial node update; nil fields are left unchanged. An
// empty Labels map or Addrs list clears them.
type NodePatch struct {
	State    *model.NodeState   `json:"state,omitempty"`
	Cohort   *string            `json:"cohort,omitempty"`
	Labels   *map[string]string `json:"labels,omitempty"`
	Addrs    *[]string          `json:"addrs,omitempty"`
	Weight   *int               `json:"weight,omitempty"`
	Region   *string            `json:"region,omitempty"`
	Provider *string            `json:"provider,omitempty"`
	Cell     *string            `json:"cell,omitempty"`
}

// NodeView is a node (without its token digest) together with what the
// Hub observes about its edge.
type NodeView struct {
	model.Node
	// Observed is the edge's last report; nil if the Hub has not heard
	// from it (since the control plane started).
	Observed *NodeObserved `json:"observed,omitempty"`
	// Down is set while the current health feed lists the node.
	Down bool `json:"down"`
}

// NodeObserved is the observed state of a node's edge (contract C2).
type NodeObserved struct {
	Live      bool                `json:"live"`
	LastSeen  time.Time           `json:"last_seen"`
	Applied   configsync.Version  `json:"applied"`
	Rejected  *configsync.Version `json:"rejected,omitempty"`
	Error     string              `json:"error,omitempty"`
	Cohort    string              `json:"cohort,omitempty"` // the registry's with the Hub's Cohort hook (fleet.go)
	Labels    map[string]string   `json:"labels,omitempty"`
	Alarms    []string            `json:"alarms,omitempty"`
	Reverted  *configsync.Revert  `json:"reverted,omitempty"`
	Unhealthy int                 `json:"unhealthy"` // origins the edge considers down
	Tunnels   []string            `json:"tunnels,omitempty"`
}

// ListNodes returns every node (redacted), ordered by ID.
func (s *Service) ListNodes(ctx context.Context) ([]*model.Node, error) {
	nodes, err := s.loadNodes(ctx)
	if err != nil {
		return nil, err
	}
	for i, n := range nodes {
		nodes[i] = n.Redacted()
	}
	return nodes, nil
}

// GetNode returns node id (redacted).
func (s *Service) GetNode(ctx context.Context, id string) (*model.Node, error) {
	var n *model.Node
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		n, err = store.Get[*model.Node](tx, model.KindNode, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return n.Redacted(), nil
}

// Nodes returns a view of every node, ordered by ID.
func (s *Service) Nodes(ctx context.Context) ([]NodeView, error) {
	nodes, err := s.loadNodes(ctx)
	if err != nil {
		return nil, err
	}
	edges, down := s.observed()
	out := make([]NodeView, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, nodeView(n, edges, down))
	}
	return out, nil
}

// GetNodeView returns the view of node id.
func (s *Service) GetNodeView(ctx context.Context, id string) (NodeView, error) {
	n, err := s.GetNode(ctx, id)
	if err != nil {
		return NodeView{}, err
	}
	edges, down := s.observed()
	return nodeView(n, edges, down), nil
}

// observed indexes the Hub's edges by ID and the current feed's down set.
func (s *Service) observed() (map[string]configsync.EdgeState, map[string]bool) {
	edges := make(map[string]configsync.EdgeState)
	for _, e := range s.hub.EdgesWithoutSummary() {
		edges[e.EdgeID] = e
	}
	down := make(map[string]bool)
	if f := s.hub.CurrentFeed(); f != nil {
		for _, id := range f.Down {
			down[id] = true
		}
	}
	return edges, down
}

func nodeView(n *model.Node, edges map[string]configsync.EdgeState, down map[string]bool) NodeView {
	v := NodeView{Node: *n.Redacted(), Down: down[n.ID]}
	if e, ok := edges[n.ID]; ok {
		v.Observed = &NodeObserved{
			Live: e.Live, LastSeen: e.LastSeen, Applied: e.Applied, Rejected: e.Rejected, Error: e.Error,
			Cohort: e.Cohort, Labels: e.Labels, Alarms: e.Alarms, Reverted: e.Reverted,
			Unhealthy: len(e.Unhealthy), Tunnels: e.Tunnels,
		}
	}
	return v
}

// UpdateNode applies p to node id. version, if not 0, must match the
// node's version (If-Match). Disabling a node also revokes its token: it
// is refused at once and stays invalid if the node is re-enabled, until an
// administrator issues a new one (RotateNodeTokenAdmin).
func (s *Service) UpdateNode(ctx context.Context, id string, p NodePatch, version uint64) (*model.Node, model.Rev, error) {
	// An explicit state must be valid: Normalize would turn "" into active
	// and so silently re-enable a disabled node.
	if p.State != nil && !p.State.Valid() {
		return nil, 0, model.Invalid("state", "must be active, draining or disabled")
	}
	return s.writeNode(ctx, id, func(n *model.Node) error {
		if err := checkVersion(version, n.Version); err != nil {
			return err
		}
		p.apply(n)
		return nil
	})
}

// SetNodeState sets node id's state to active, draining or disabled,
// whatever it was. Disabling revokes the node's token (see UpdateNode).
func (s *Service) SetNodeState(ctx context.Context, id string, state model.NodeState) (*model.Node, model.Rev, error) {
	if !state.Valid() {
		return nil, 0, model.Invalid("state", "must be active, draining or disabled")
	}
	return s.UpdateNode(ctx, id, NodePatch{State: &state}, 0)
}

// DrainNode sets an active (or already draining) node to draining: it keeps
// serving and fetching config, but its addresses leave steering answers
// with the next config (make-before-break). A disabled node is refused,
// since draining would put its addresses back into consideration;
// re-enable it explicitly with UpdateNode. version, if not 0, must match.
func (s *Service) DrainNode(ctx context.Context, id string, version uint64) (*model.Node, model.Rev, error) {
	return s.transitionNode(ctx, id, version, model.NodeDraining)
}

// UndrainNode sets a draining (or already active) node back to active. A
// disabled node is refused; re-enable it explicitly with UpdateNode.
// version, if not 0, must match.
func (s *Service) UndrainNode(ctx context.Context, id string, version uint64) (*model.Node, model.Rev, error) {
	return s.transitionNode(ctx, id, version, model.NodeActive)
}

func (s *Service) transitionNode(ctx context.Context, id string, version uint64, to model.NodeState) (*model.Node, model.Rev, error) {
	return s.writeNode(ctx, id, func(n *model.Node) error {
		if err := checkVersion(version, n.Version); err != nil {
			return err
		}
		if n.State == model.NodeDisabled {
			return model.Invalid("state", "node %s is disabled; re-enable it by setting its state explicitly", n.ID)
		}
		n.State = to
		return nil
	})
}

// NodeViewOf returns the view of n with what the Hub currently observes.
func (s *Service) NodeViewOf(n *model.Node) NodeView {
	edges, down := s.observed()
	return nodeView(n, edges, down)
}

// DeleteNode removes node id; its token stops working at once. version, if
// not 0, must match.
func (s *Service) DeleteNode(ctx context.Context, id string, version uint64) (model.Rev, error) {
	f := s.fleet
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		n, err := store.Get[*model.Node](tx, model.KindNode, id)
		if err != nil {
			return err
		}
		if err := checkVersion(version, n.Version); err != nil {
			return err
		}
		if err := deleteRotation(tx, id); err != nil { // fleet_rotation.go
			return err
		}
		return store.Delete(tx, model.KindNode, id, n.Version)
	})
	if err != nil {
		return 0, err
	}
	f.patchAuth(rev, id, nil)
	s.log.Info("node deleted", "node_id", id)
	return rev, nil
}

// writeNode runs a read-modify-write of node id: mod changes it, then it
// is normalised, validated, checked against the other nodes and stored,
// and the auth index is updated. It returns the redacted result.
func (s *Service) writeNode(ctx context.Context, id string, mod func(n *model.Node) error) (*model.Node, model.Rev, error) {
	f := s.fleet
	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	var out *model.Node
	rev, err := s.store.Update(ctx, func(tx store.Tx) error {
		n, err := store.Get[*model.Node](tx, model.KindNode, id)
		if err != nil {
			return err
		}
		wasDisabled := n.State == model.NodeDisabled
		if err := mod(n); err != nil {
			return err
		}
		n.Normalize()
		if n.State == model.NodeDisabled && !wasDisabled {
			// Revoke: re-enabling needs a new token, and a token the node
			// rotated away from is gone for good (fleet_rotation.go).
			n.TokenSHA256 = ""
			if err := deleteRotation(tx, n.ID); err != nil {
				return err
			}
		}
		if err := n.Validate(); err != nil {
			return err
		}
		if err := checkNodeConflicts(tx, n); err != nil {
			return err
		}
		if err := store.Update(tx, model.KindNode, n); err != nil {
			return err
		}
		out = n
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	f.patchAuth(rev, out.ID, out)
	return out.Redacted(), rev, nil
}

func (p NodePatch) apply(n *model.Node) {
	if p.State != nil {
		n.State = *p.State
	}
	if p.Cohort != nil {
		n.Cohort = *p.Cohort
	}
	if p.Labels != nil {
		n.Labels = maps.Clone(*p.Labels)
	}
	if p.Addrs != nil {
		n.Addrs = slices.Clone(*p.Addrs)
	}
	if p.Weight != nil {
		n.Weight = *p.Weight
	}
	if p.Region != nil {
		n.Region = *p.Region
	}
	if p.Provider != nil {
		n.Provider = *p.Provider
	}
	if p.Cell != nil {
		n.Cell = *p.Cell
	}
}

// checkNodeConflicts enforces the cross-node rules for n (new or updated):
// names are unique (store.ErrExists), an address belongs to one node, and
// the registry holds at most MaxNodes nodes.
func checkNodeConflicts(tx store.Tx, n *model.Node) error {
	nodes, err := store.List[*model.Node](tx, model.KindNode, "")
	if err != nil {
		return err
	}
	addrs := make(map[string]bool, len(n.Addrs))
	for _, a := range n.Addrs {
		addrs[a] = true
	}
	others := 0
	for _, o := range nodes {
		if o.ID == n.ID {
			continue
		}
		others++
		if o.Name == n.Name {
			return fmt.Errorf("%w: a node named %q exists (%s)", store.ErrExists, n.Name, o.ID)
		}
		for _, a := range o.Addrs {
			if addrs[a] {
				return model.Invalid("addrs", "%s is already used by node %s", a, o.ID)
			}
		}
	}
	if others >= MaxNodes {
		return model.Invalid("", "the fleet already has %d nodes (the limit)", MaxNodes)
	}
	return nil
}

func (s *Service) loadNodes(ctx context.Context) ([]*model.Node, error) {
	var nodes []*model.Node
	err := s.store.View(ctx, func(tx store.Tx) error {
		var err error
		nodes, err = store.List[*model.Node](tx, model.KindNode, "")
		return err
	})
	return nodes, err
}

// ---- steering inputs ---------------------------------------------------------

// fleetInputs is called by the publisher with the nodes of revision rev.
// It refreshes a loaded auth index from them and returns the platform edge
// addresses to compile: the static ones plus the fleet's (steeringAddrs).
func (s *Service) fleetInputs(rev model.Rev, nodes []*model.Node) []edgeconfig.EdgeAddr {
	f := s.fleet
	f.installAuth(rev, nodes, nil, false)
	addrs, warning := steeringAddrs(s.platform.EdgeAddrs, nodes)
	f.mu.Lock()
	changed := f.steerWarning != warning
	f.steerWarning = warning
	f.mu.Unlock()
	if changed && warning != "" {
		s.log.Warn("steering: " + warning)
	}
	return addrs
}

// warnings returns the fleet's ConfigStatus warnings.
func (f *fleetState) warnings() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.steerWarning == "" {
		return nil
	}
	return []string{f.steerWarning}
}

// steeringAddrs returns the addresses proxied names resolve to, sorted by
// IP: the static platform addresses, plus one EdgeAddr per address of
// every active node (NodeID, Region and Weight from the node). Draining
// nodes are left out (drain is desired state and travels with the
// snapshot), except that the result is never empty while a non-disabled
// node has addresses. The floor holds per address family, so that A
// answers (IPv4-only clients) cannot vanish while AAAA answers remain: if
// leaving the draining nodes out would leave no address of a family that
// draining nodes have, their addresses of that family stay in and the
// returned warning says so. Disabled nodes are always left out. An address
// that appears twice is used once: a static entry wins, then the active
// node with the lowest ID.
func steeringAddrs(static []edgeconfig.EdgeAddr, nodes []*model.Node) ([]edgeconfig.EdgeAddr, string) {
	seen := make(map[netip.Addr]bool)
	var have4, have6 bool // the result holds an address of the family
	note := func(ip netip.Addr) {
		seen[ip] = true
		have4 = have4 || ip.Is4()
		have6 = have6 || ip.Is6()
	}
	out := make([]edgeconfig.EdgeAddr, 0, len(static))
	for _, a := range static {
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			note(ip.Unmap())
		}
		out = append(out, a)
	}
	sorted := slices.DeleteFunc(slices.Clone(nodes), func(n *model.Node) bool { return n == nil })
	slices.SortFunc(sorted, func(a, b *model.Node) int { return strings.Compare(a.ID, b.ID) })
	// collect returns the not yet seen addresses of the nodes in state
	// whose family passes want.
	collect := func(state model.NodeState, want func(netip.Addr) bool) []edgeconfig.EdgeAddr {
		var res []edgeconfig.EdgeAddr
		for _, n := range sorted {
			if n.State != state {
				continue
			}
			for _, a := range n.Addrs {
				ip, err := netip.ParseAddr(a)
				if err != nil || ip.Zone() != "" {
					continue // validated on write; never let one bad record block publishing
				}
				ip = ip.Unmap()
				if seen[ip] || !want(ip) {
					continue
				}
				note(ip)
				res = append(res, edgeconfig.EdgeAddr{IP: ip.String(), NodeID: n.ID, Region: n.Region, Weight: max(n.Weight, 1)})
			}
		}
		return res
	}
	out = append(out, collect(model.NodeActive, func(netip.Addr) bool { return true })...)
	var kept []string
	if !have4 {
		if d := collect(model.NodeDraining, netip.Addr.Is4); len(d) > 0 {
			out = append(out, d...)
			kept = append(kept, "IPv4")
		}
	}
	if !have6 {
		if d := collect(model.NodeDraining, netip.Addr.Is6); len(d) > 0 {
			out = append(out, d...)
			kept = append(kept, "IPv6")
		}
	}
	warning := ""
	if len(kept) > 0 {
		fam := strings.Join(kept, " and ")
		warning = "no active node or static edge address has " + fam + " addresses; the " + fam +
			" addresses of draining nodes stay in steering answers so that they never become empty"
	}
	slices.SortStableFunc(out, func(a, b edgeconfig.EdgeAddr) int {
		ia, ea := netip.ParseAddr(a.IP)
		ib, eb := netip.ParseAddr(b.IP)
		if ea != nil || eb != nil {
			return strings.Compare(a.IP, b.IP)
		}
		return ia.Compare(ib)
	})
	return out, warning
}
