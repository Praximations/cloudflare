// Package fleet holds the provider-agnostic foundations of fleet scaling
// (capability 15, contract C11): a minimal Provider adapter interface,
// two adapters that need no cloud SDK (StaticProvider for manually managed
// fleets, ExecProvider for any cloud's CLI), and Plan, a pure function that
// turns capacity targets plus the observed instances and nodes into a
// guarded list of actions.
//
// Scale-out means creating an instance whose bootstrap enrolls it as a node
// (contract C3). Scale-in is make-before-break: an instance whose node is
// still active is drained first and destroyed only on a later run, once its
// node is draining. Plans are dry runs; executing them automatically is out
// of scope for now (a reconcile loop will execute plans behind a flag once
// the dry run has been exercised).
//
// fleet imports only model, edgeconfig and configsync (enforced by
// internal/archtest).
package fleet

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// ErrUnsupported is returned by providers that cannot perform an operation,
// e.g. Create on a StaticProvider.
var ErrUnsupported = errors.New("fleet: operation not supported by this provider")

// Instance states.
const (
	StatePending    = "pending"
	StateRunning    = "running"
	StateStopping   = "stopping"
	StateTerminated = "terminated"
)

// Limits on what providers may return.
const (
	MaxInstances      = 10000
	maxInstanceField  = 256
	maxInstanceLabels = 64
)

// Instance is a machine as a provider reports it.
type Instance struct {
	ID       string            `json:"id"`
	Provider string            `json:"provider"`
	Region   string            `json:"region"`
	Size     string            `json:"size,omitempty"`
	Addrs    []netip.Addr      `json:"addrs,omitempty"`
	State    string            `json:"state"` // pending | running | stopping | terminated
	Labels   map[string]string `json:"labels,omitempty"`
	Created  time.Time         `json:"created,omitzero"`
}

// Spec describes an instance to create.
type Spec struct {
	Region string            `json:"region"`
	Size   string            `json:"size,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	// Bootstrap is the cloud-init / user-data payload, including a join
	// token. It is a secret: never logged, never put on a command line.
	Bootstrap string `json:"bootstrap,omitempty"`
}

// String keeps the bootstrap payload out of logs and error messages.
func (s Spec) String() string {
	return fmt.Sprintf("{Region:%s Size:%s Labels:%v Bootstrap:[redacted]}", s.Region, s.Size, s.Labels)
}

// Provider is the adapter to one infrastructure provider (C11).
type Provider interface {
	// Name identifies the provider; Instance.Provider and Target.Provider
	// refer to it.
	Name() string
	// List returns every instance the provider manages for the platform.
	List(ctx context.Context) ([]Instance, error)
	// Create starts an instance; it is normally still pending on return.
	Create(ctx context.Context, spec Spec) (Instance, error)
	// Destroy terminates an instance.
	Destroy(ctx context.Context, id string) error
}

// checkInstance validates one provider-reported instance.
func checkInstance(in *Instance) error {
	switch {
	case in.ID == "" || len(in.ID) > maxInstanceField:
		return fmt.Errorf("instance ID must be 1-%d bytes", maxInstanceField)
	case len(in.Region) > maxInstanceField || len(in.Size) > maxInstanceField:
		return fmt.Errorf("instance %s: region and size must be at most %d bytes", in.ID, maxInstanceField)
	case len(in.Labels) > maxInstanceLabels:
		return fmt.Errorf("instance %s: at most %d labels", in.ID, maxInstanceLabels)
	case len(in.Addrs) > 64:
		return fmt.Errorf("instance %s: at most 64 addresses", in.ID)
	}
	switch in.State {
	case StatePending, StateRunning, StateStopping, StateTerminated:
	default:
		return fmt.Errorf("instance %s: unknown state %q", in.ID, in.State)
	}
	return nil
}

// cloneInstance returns a deep copy of in.
func cloneInstance(in Instance) Instance {
	in.Addrs = slices.Clone(in.Addrs)
	in.Labels = maps.Clone(in.Labels)
	return in
}

// StaticProvider reports a fixed list of instances, for manually managed
// fleets. Create and Destroy return ErrUnsupported, so plans for it are
// advisory (a human acts on them).
type StaticProvider struct {
	ProviderName string
	Instances    []Instance
}

// Name implements Provider.
func (p *StaticProvider) Name() string { return p.ProviderName }

// List implements Provider: a copy of Instances, each with Provider set to
// the provider's name.
func (p *StaticProvider) List(ctx context.Context) ([]Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]Instance, 0, len(p.Instances))
	for _, in := range p.Instances {
		in = cloneInstance(in)
		in.Provider = p.ProviderName
		out = append(out, in)
	}
	return out, nil
}

// Create implements Provider; it is not supported.
func (p *StaticProvider) Create(context.Context, Spec) (Instance, error) {
	return Instance{}, ErrUnsupported
}

// Destroy implements Provider; it is not supported.
func (p *StaticProvider) Destroy(context.Context, string) error { return ErrUnsupported }

// PlannerConfig configures scaling plans in the control plane.
type PlannerConfig struct {
	Providers []Provider
	Targets   []Target
	Guards    Guards
}

// Validate checks that every provider is set and named uniquely.
func (c *PlannerConfig) Validate() error {
	seen := make(map[string]bool, len(c.Providers))
	for i, p := range c.Providers {
		if p == nil {
			return fmt.Errorf("fleet: provider %d is nil", i)
		}
		n := p.Name()
		if n == "" {
			return fmt.Errorf("fleet: provider %d has no name", i)
		}
		if seen[n] {
			return fmt.Errorf("fleet: duplicate provider name %q", n)
		}
		seen[n] = true
	}
	return nil
}
