// Package configsync distributes compiled edge configurations from the
// control plane to edges and carries edge status back.
//
// The protocol is pull-based and full-state: an edge asks "anything newer than
// the version I have?" and receives a whole edgeconfig.Config. It is
// idempotent, edges cannot drift, and catching up after any outage is
// trivial. The same Source interface is served in-process (Hub, for the
// all-in-one mode and tests), over HTTP long-poll (HTTPSource), and from a
// file (FileSource, for standalone/air-gapped edges).
package configsync

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Version identifies a config.
type Version struct {
	Epoch string `json:"epoch"`
	Rev   uint64 `json:"rev"`
}

// Of returns the Version of c.
func Of(c *edgeconfig.Config) Version { return Version{Epoch: c.Epoch, Rev: c.Rev} }

// OlderThan reports whether c should replace a config at version v:
// a different epoch (store reset) or a higher revision.
func (v Version) OlderThan(c *edgeconfig.Config) bool {
	return c.Epoch != v.Epoch || c.Rev > v.Rev
}

// Status is what an edge reports about itself (contract C2). It feeds the
// rollout gates, health aggregation and fleet views. All fields except
// EdgeID are optional so older edges stay compatible.
type Status struct {
	EdgeID    string    `json:"edge_id"`
	Applied   Version   `json:"applied"`             // config currently serving
	Rejected  *Version  `json:"rejected,omitempty"`  // last config that failed to load or was reverted by the watchdog
	Error     string    `json:"error,omitempty"`     // why Rejected failed
	Unhealthy []string  `json:"unhealthy,omitempty"` // origin keys currently considered down
	Reported  time.Time `json:"reported"`

	// Cohort is the rollout cohort ("canary" or "" for default ordering).
	Cohort string `json:"cohort,omitempty"`
	// Labels describe placement: region, provider, cell, … (free-form).
	Labels map[string]string `json:"labels,omitempty"`
	// Gate holds counters since Applied was installed; rollout gates
	// compare edges on a new revision with edges still on the old one.
	Gate GateMetrics `json:"gate"`
	// Alarms are active warning conditions, e.g. "stale", "cert_expiring:<id>",
	// "load_warnings". Alarms never stop serving.
	Alarms []string `json:"alarms,omitempty"`
	// Reverted is set when the local watchdog reverted to last-known-good.
	Reverted *Revert `json:"reverted,omitempty"`
	// Tunnels lists tunnel IDs with at least one live connector on this edge.
	Tunnels []string `json:"tunnels,omitempty"`
	// Summary is the edge's telemetry summary for the last reporting
	// interval (contract C5: mergeable sketches with sample rates). Opaque
	// here; bounded to 64 KiB by the edge. Analytics aggregation decodes it.
	Summary json.RawMessage `json:"summary,omitempty"`
}

// GateMetrics are request-path health counters since a config was applied.
type GateMetrics struct {
	Since      time.Time `json:"since"`
	Requests   uint64    `json:"requests"`
	Errors5xx  uint64    `json:"errors_5xx"`  // responses with status >= 500 (origin or edge)
	EdgeErrors uint64    `json:"edge_errors"` // edge-internal failures (recovered panics, module faults)
	Panics     uint64    `json:"panics"`      // recovered panics in any stage
}

// Revert describes an automatic local revert to last-known-good.
type Revert struct {
	From   Version   `json:"from"`
	To     Version   `json:"to"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// Source is the edge's view of the control plane.
type Source interface {
	// Next blocks until a config newer than have exists (have = last FETCHED
	// version, so a config that failed to load is not refetched in a hot
	// loop), or ctx ends.
	Next(ctx context.Context, have Version) (*edgeconfig.Config, error)
	// Report sends edge status (HTTPSource piggybacks it on the next poll).
	Report(ctx context.Context, st Status) error
}
