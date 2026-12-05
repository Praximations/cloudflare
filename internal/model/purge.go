package model

import (
	"fmt"
	"slices"
	"time"
)

// Cache purges travel to the edges in the snapshot like every other piece
// of configuration, so a purge takes effect with rollout latency. Each zone
// keeps one PurgeState document: a "purge everything" watermark plus the
// recent targeted purges.
//
// Retention: targeted purges are kept for PurgeRetention and at most
// MaxPurgesPerZone records (and MaxPurgeValuesPerZone values, and
// MaxPurgeBytesPerZone bytes of values) per zone.
// A purge that is dropped is folded into the watermark (PurgedBefore =
// max(PurgedBefore, dropped.At)): everything stored before it is then
// invalid, which over-purges but never serves an entry a purge covered,
// even one with a TTL longer than the retention.

const KindPurgeState = "cache_purges"

// Purge kinds (edgeconfig.Purge*).
const (
	PurgeURL    = "url"
	PurgePrefix = "prefix"
	PurgeTag    = "tag"
	PurgeHost   = "host"
)

// Purge limits.
const (
	PurgeRetention        = 7 * 24 * time.Hour
	MaxPurgesPerZone      = 1000
	MaxPurgeValuesPerZone = 10_000  // the edge indexes at most this many values per zone
	MaxPurgeBytesPerZone  = 4 << 20 // summed bytes of the retained values (bounds the stored document and the snapshot)
	MaxPurgeValues        = 100     // per request
	MaxPurgeTagLen        = 1024
	MaxPurgeURLLen        = 4096
)

// PurgeState is a zone's cache purge history. Its ID is the zone ID.
type PurgeState struct {
	Meta
	ZoneID string `json:"zone_id"`
	// PurgedBefore invalidates every entry stored before it.
	PurgedBefore time.Time `json:"purged_before,omitempty"`
	// Purges are the retained targeted purges, oldest first.
	Purges []Purge `json:"purges"`
}

func (p *PurgeState) ScopeID() string { return p.ZoneID }

// Purge is one targeted purge request.
type Purge struct {
	Kind   string    `json:"kind"`   // url | prefix | tag | host
	Values []string  `json:"values"` // url/prefix: "host/path[?query]" without scheme
	At     time.Time `json:"at"`
}

// Validate checks the zone ID, the kinds and the value counts. Values are
// normalised and checked against the zone when a purge is requested.
func (p *PurgeState) Validate() error {
	ve := &ValidationError{}
	if p.ZoneID == "" || p.ID != p.ZoneID {
		ve.Add("zone_id", "required, and equal to the ID")
	}
	if len(p.Purges) > MaxPurgesPerZone {
		ve.Add("purges", "has %d purges; the limit is %d", len(p.Purges), MaxPurgesPerZone)
	}
	for i, pg := range p.Purges {
		f := fmt.Sprintf("purges[%d]", i)
		switch pg.Kind {
		case PurgeURL, PurgePrefix, PurgeTag, PurgeHost:
		default:
			ve.Add(f+".kind", "unknown purge kind %q", clip(pg.Kind, 32))
		}
		if len(pg.Values) == 0 || len(pg.Values) > MaxPurgeValues {
			ve.Add(f+".values", "must hold between 1 and %d values", MaxPurgeValues)
		}
		if pg.At.IsZero() {
			ve.Add(f+".at", "required")
		}
	}
	return ve.Err()
}

// Pruned returns a copy of p with retention applied at now: purges older
// than PurgeRetention, purges already covered by the watermark, and the
// oldest purges beyond MaxPurgesPerZone records, MaxPurgeValuesPerZone
// values or MaxPurgeBytesPerZone bytes are dropped, each folded into
// PurgedBefore. Purges are returned oldest first (stable for equal times).
// p is not modified.
func (p *PurgeState) Pruned(now time.Time) *PurgeState {
	cp := *p
	cp.Purges = make([]Purge, 0, len(p.Purges))
	for _, pg := range p.Purges {
		pg.Values = slices.Clone(pg.Values)
		cp.Purges = append(cp.Purges, pg)
	}
	slices.SortStableFunc(cp.Purges, func(a, b Purge) int { return a.At.Compare(b.At) })

	fold := func(at time.Time) {
		if at.After(cp.PurgedBefore) {
			cp.PurgedBefore = at
		}
	}
	// Count limits: drop the oldest first.
	values, size := 0, 0
	for _, pg := range cp.Purges {
		values += len(pg.Values)
		size += valueBytes(pg.Values)
	}
	start := 0
	for start < len(cp.Purges) && (len(cp.Purges)-start > MaxPurgesPerZone || values > MaxPurgeValuesPerZone || size > MaxPurgeBytesPerZone) {
		values -= len(cp.Purges[start].Values)
		size -= valueBytes(cp.Purges[start].Values)
		fold(cp.Purges[start].At)
		start++
	}
	// Age limit.
	cutoff := now.Add(-PurgeRetention)
	for start < len(cp.Purges) && cp.Purges[start].At.Before(cutoff) {
		fold(cp.Purges[start].At)
		start++
	}
	kept := cp.Purges[start:]
	// Purges at or before the watermark are redundant.
	out := make([]Purge, 0, len(kept))
	for _, pg := range kept {
		if pg.At.After(cp.PurgedBefore) {
			out = append(out, pg)
		}
	}
	cp.Purges = out
	return &cp
}

func valueBytes(vs []string) int {
	n := 0
	for _, v := range vs {
		n += len(v)
	}
	return n
}
