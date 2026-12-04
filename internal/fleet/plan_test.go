package fleet

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// inst returns a running instance of provider p in region r, created age
// hours after t0, with the given address ("" for none).
func inst(id, p, r string, age int, addr string) Instance {
	in := Instance{ID: id, Provider: p, Region: r, State: StateRunning, Created: t0.Add(time.Duration(age) * time.Hour)}
	if addr != "" {
		in.Addrs = []netip.Addr{netip.MustParseAddr(addr)}
	}
	return in
}

func pending(in Instance) Instance { in.State = StatePending; return in }

func withState(in Instance, s string) Instance { in.State = s; return in }

func node(id string, st model.NodeState, addr string, labels map[string]string) *model.Node {
	n := &model.Node{Meta: model.Meta{ID: id}, Name: id, State: st, Labels: labels}
	if addr != "" {
		n.Addrs = []string{addr}
	}
	return n
}

// kinds summarises actions as "kind:instance" (or "create:region").
func kinds(as []Action) []string {
	out := []string{}
	for _, a := range as {
		switch a.Kind {
		case ActionCreate:
			out = append(out, "create:"+a.Provider+"/"+a.Region)
		default:
			out = append(out, a.Kind+":"+a.InstanceID)
		}
	}
	return out
}

func TestPlan(t *testing.T) {
	three := []Instance{
		inst("i1", "p", "r", 1, "192.0.2.1"),
		inst("i2", "p", "r", 2, "192.0.2.2"),
		inst("i3", "p", "r", 3, "192.0.2.3"),
	}
	// drained are draining nodes on all of three: nothing is left to drain
	// first, so their instances may be destroyed.
	drained := []*model.Node{
		node("nd_1", model.NodeDraining, "192.0.2.1", nil),
		node("nd_2", model.NodeDraining, "192.0.2.2", nil),
		node("nd_3", model.NodeDraining, "192.0.2.3", nil),
	}
	tests := []struct {
		name      string
		targets   []Target
		instances []Instance
		nodes     []*model.Node
		guards    Guards
		want      []string
		wantHeld  []string // substrings, in order
	}{
		{
			name:      "empty targets plan nothing",
			instances: three,
			want:      []string{},
			wantHeld:  []string{"never means \"destroy all\""},
		},
		{
			name:      "at target",
			targets:   []Target{{Provider: "p", Region: "r", Count: 3}},
			instances: three,
			want:      []string{},
		},
		{
			name:      "shortfall",
			targets:   []Target{{Provider: "p", Region: "r", Size: "small", Count: 5}},
			instances: three,
			want:      []string{"create:p/r", "create:p/r"},
		},
		{
			name:      "pending counts, stopping and terminated do not",
			targets:   []Target{{Provider: "p", Region: "r", Count: 3}},
			instances: []Instance{inst("i1", "p", "r", 1, ""), pending(inst("i2", "p", "r", 2, "")), withState(inst("i3", "p", "r", 3, ""), StateStopping), withState(inst("i4", "p", "r", 4, ""), StateTerminated)},
			want:      []string{"create:p/r"},
		},
		{
			name:      "surplus of drained nodes destroys newest",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: three,
			nodes:     drained,
			guards:    Guards{MaxDestroyPercent: 100},
			want:      []string{"destroy:i3"},
		},
		{
			// Without a node the instance cannot be drained first, so it is
			// never destroyed: matching may have failed (private provider
			// addresses, a tunnel-only node without the instance_id label).
			name:      "running instances without a node are held, not destroyed",
			targets:   []Target{{Provider: "p", Region: "r", Count: 1}},
			instances: three,
			guards:    Guards{MaxDestroyPercent: 100},
			want:      []string{},
			wantHeld:  []string{"3 running instances match no node (i3, i2, i1)"},
		},
		{
			name:      "an unmatched instance is skipped for one that can be drained",
			targets:   []Target{{Provider: "p", Region: "r", Count: 1}},
			instances: []Instance{inst("i1", "p", "r", 1, "10.0.0.1"), inst("i2", "p", "r", 2, "10.0.0.2")},
			nodes: []*model.Node{
				node("nd_1", model.NodeActive, "198.51.100.1", map[string]string{InstanceIDLabel: "i1"}),
				node("nd_2", model.NodeActive, "198.51.100.2", nil),
			},
			guards:   Guards{MaxDestroyPercent: 100},
			want:     []string{"drain:i1"},
			wantHeld: []string{"1 running instances match no node (i2)"},
		},
		{
			name:      "pending instances without a node are destroyed",
			targets:   []Target{{Provider: "p", Region: "r", Count: 3}},
			instances: append([]Instance{pending(inst("i4", "p", "r", 4, ""))}, three...),
			guards:    Guards{MaxDestroyPercent: 100},
			want:      []string{"destroy:i4"},
		},
		{
			name:      "active node is drained, not destroyed",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: three,
			nodes:     []*model.Node{node("nd_3", model.NodeActive, "192.0.2.3", nil)},
			want:      []string{"drain:i3"},
		},
		{
			name:      "draining node destroyed first",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: three,
			nodes: []*model.Node{
				node("nd_1", model.NodeDraining, "192.0.2.1", nil),
				node("nd_3", model.NodeActive, "192.0.2.3", nil),
			},
			want: []string{"destroy:i1"},
		},
		{
			name:      "disabled node also preferred",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: three,
			nodes:     []*model.Node{node("nd_2", model.NodeDisabled, "", map[string]string{InstanceIDLabel: "i2"})},
			want:      []string{"destroy:i2"},
		},
		{
			name:      "pending preferred over newest running",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: []Instance{pending(inst("i1", "p", "r", 1, "")), inst("i2", "p", "r", 2, ""), inst("i3", "p", "r", 3, "")},
			want:      []string{"destroy:i1"},
		},
		{
			name:      "matched by instance_id label",
			targets:   []Target{{Provider: "p", Region: "r", Count: 2}},
			instances: three,
			nodes:     []*model.Node{node("nd_x", model.NodeActive, "", map[string]string{InstanceIDLabel: "i3"})},
			want:      []string{"drain:i3"},
		},
		{
			name:      "keep min per region",
			targets:   []Target{{Provider: "p", Region: "r", Count: 0}},
			instances: three,
			nodes:     drained,
			guards:    Guards{MaxDestroyPercent: 100, MaxActions: 10},
			want:      []string{"destroy:i3", "destroy:i2"},
			wantHeld:  []string{"keeping at least 1"},
		},
		{
			name:      "keep min larger than group",
			targets:   []Target{{Provider: "p", Region: "r", Count: 0}},
			instances: three,
			guards:    Guards{KeepMinPerRegion: 5},
			want:      []string{},
			wantHeld:  []string{"keeping at least 5"},
		},
		{
			name:      "destroy percent per group, at least one",
			targets:   []Target{{Provider: "p", Region: "r", Count: 1}},
			instances: three,
			nodes:     drained,
			want:      []string{"destroy:i3"},
			wantHeld:  []string{"1 more removals deferred: at most 25%"},
		},
		{
			name:      "max actions, creates first",
			targets:   []Target{{Provider: "a", Region: "r", Count: 1}, {Provider: "p", Region: "r", Count: 0}},
			instances: append([]Instance{}, three...),
			nodes:     drained,
			guards:    Guards{MaxActions: 1, MaxDestroyPercent: 100},
			want:      []string{"create:a/r"},
			wantHeld:  []string{"keeping at least 1", "2 more removals deferred: at most 1 actions"},
		},
		{
			name:     "huge shortfall bounded by max actions",
			targets:  []Target{{Provider: "p", Region: "r", Count: MaxTargetCount}},
			want:     []string{"create:p/r", "create:p/r", "create:p/r", "create:p/r", "create:p/r"},
			wantHeld: []string{"9995 more creates deferred"},
		},
		{
			name:      "groups without targets are untouched",
			targets:   []Target{{Provider: "p", Region: "other", Count: 0}},
			instances: three,
			want:      []string{},
		},
		{
			name:     "invalid and duplicate targets held",
			targets:  []Target{{Provider: "", Region: "r", Count: 1}, {Provider: "p", Region: "r", Count: -1}, {Provider: "q", Region: "r", Count: 1}, {Provider: "q", Region: "r", Count: 9}},
			want:     []string{},
			wantHeld: []string{"provider and region are required", "count must be between", "listed 2 times"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			acts, held := Plan(tt.targets, tt.instances, tt.nodes, tt.guards)
			if got := kinds(acts); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("actions = %v, want %v (held %v)", got, tt.want, held)
			}
			if len(held) != len(tt.wantHeld) {
				t.Fatalf("held = %q, want %d entries like %q", held, len(tt.wantHeld), tt.wantHeld)
			}
			for i, w := range tt.wantHeld {
				if !strings.Contains(held[i], w) {
					t.Errorf("held[%d] = %q, want it to contain %q", i, held[i], w)
				}
			}
			for _, a := range acts {
				if a.Reason == "" {
					t.Errorf("action %+v has no reason", a)
				}
			}
		})
	}
}

func TestPlanActionDetails(t *testing.T) {
	acts, _ := Plan(
		[]Target{{Provider: "p", Region: "r", Size: "large", Count: 2}},
		[]Instance{inst("i1", "p", "r", 1, "2001:db8::1")},
		nil, Guards{},
	)
	want := Action{Kind: ActionCreate, Provider: "p", Region: "r", Size: "large", Reason: "p/r has 1 of 2 instances"}
	if len(acts) != 1 || acts[0] != want {
		t.Fatalf("actions = %+v, want [%+v]", acts, want)
	}

	acts, _ = Plan(
		[]Target{{Provider: "p", Region: "r", Count: 1}},
		[]Instance{inst("i1", "p", "r", 1, ""), inst("i2", "p", "r", 2, "2001:db8::2")},
		[]*model.Node{node("nd_2", model.NodeActive, "2001:db8::2", nil)},
		Guards{MaxDestroyPercent: 100},
	)
	if len(acts) != 1 || acts[0].Kind != ActionDrain || acts[0].NodeID != "nd_2" || acts[0].InstanceID != "i2" {
		t.Fatalf("actions = %+v, want a drain of nd_2 on i2", acts)
	}
}

func TestPlanIsDeterministicAndPure(t *testing.T) {
	targets := []Target{{Provider: "p", Region: "r", Count: 1}, {Provider: "p", Region: "s", Count: 3}}
	instances := []Instance{inst("i3", "p", "r", 3, ""), inst("i1", "p", "r", 1, ""), inst("i2", "p", "r", 2, "")}
	orig := append([]Instance(nil), instances...)
	nodes := []*model.Node{
		node("nd_1", model.NodeDraining, "", map[string]string{InstanceIDLabel: "i1"}),
		node("nd_2", model.NodeDraining, "", map[string]string{InstanceIDLabel: "i2"}),
	}
	a1, h1 := Plan(targets, instances, nodes, Guards{MaxDestroyPercent: 100})
	a2, h2 := Plan([]Target{targets[1], targets[0]}, []Instance{instances[2], instances[0], instances[1]}, []*model.Node{nodes[1], nodes[0]}, Guards{MaxDestroyPercent: 100})
	if got := kinds(a1); !reflect.DeepEqual(got, []string{"create:p/s", "create:p/s", "create:p/s", "destroy:i2", "destroy:i1"}) {
		t.Fatalf("actions = %v (held %v)", got, h1)
	}
	if !reflect.DeepEqual(a1, a2) || !reflect.DeepEqual(h1, h2) {
		t.Fatalf("plans differ with input order:\n%v %v\n%v %v", a1, h1, a2, h2)
	}
	if !reflect.DeepEqual(instances, orig) {
		t.Fatal("Plan modified its input")
	}
}

func TestGuardsWithDefaults(t *testing.T) {
	if g := (Guards{}).WithDefaults(); g != (Guards{MaxActions: 5, MaxDestroyPercent: 25, KeepMinPerRegion: 1}) {
		t.Fatalf("defaults = %+v", g)
	}
	if g := (Guards{MaxActions: -1, MaxDestroyPercent: 500, KeepMinPerRegion: -3}).WithDefaults(); g != (Guards{MaxActions: 5, MaxDestroyPercent: 100, KeepMinPerRegion: 1}) {
		t.Fatalf("clamped = %+v", g)
	}
}
