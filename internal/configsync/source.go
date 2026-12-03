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

// Status is what an edge reports about itself.
type Status struct {
	EdgeID    string    `json:"edge_id"`
	Applied   Version   `json:"applied"`             // last successfully applied config
	Rejected  *Version  `json:"rejected,omitempty"`  // last config that failed to load
	Error     string    `json:"error,omitempty"`     // why Rejected failed
	Unhealthy []string  `json:"unhealthy,omitempty"` // origin keys currently considered down
	Reported  time.Time `json:"reported"`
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
