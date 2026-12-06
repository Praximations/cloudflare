package model

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Cache purges travel to the edges in the snapshot like every other piece
// of configuration, so a purge takes effect with rollout latency. Each zone
// keeps one PurgeState document: a "purge everything" watermark plus the
// recent targeted purges.
//
// Retention: targeted purges are kept for PurgeRetention and at most
// MaxPurgesPerZone records (and MaxPurgeValuesPerZone values, and
// MaxPurgeBytesPerZone bytes as encoded in the snapshot) per zone, and the
// purges of all zones together are bounded by a PurgeBudget
// (PrunePurgeStates), so purge data can never push the snapshot towards
// edgeconfig.MaxEncodedSize. A purge that is dropped is folded into the
// watermark (PurgedBefore = max(PurgedBefore, dropped.At)): everything
// stored before it is then invalid, which over-purges but never serves an
// entry a purge covered, even one with a TTL longer than the retention.
//
// Times: the control plane stamps a purge with its request time plus a
// maximum clock skew (control.Options.MaxClockSkew), because each edge
// compares purge times with entry times from its own clock.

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
	MaxPurgeBytesPerZone  = 4 << 20 // PurgeBytes of the retained purges (bounds the stored document and the snapshot)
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
// values or MaxPurgeBytesPerZone bytes (PurgeBytes) are dropped, each
// folded into PurgedBefore. Purges are returned oldest first (stable for
// equal times). p is not modified.
func (p *PurgeState) Pruned(now time.Time) *PurgeState {
	cp := *p
	cp.Purges = make([]Purge, 0, len(p.Purges))
	for _, pg := range p.Purges {
		pg.Values = slices.Clone(pg.Values)
		cp.Purges = append(cp.Purges, pg)
	}
	slices.SortStableFunc(cp.Purges, func(a, b Purge) int { return a.At.Compare(b.At) })

	// Count limits: drop the oldest first.
	values, size := 0, 0
	for _, pg := range cp.Purges {
		values += len(pg.Values)
		size += pg.bytes()
	}
	start := 0
	for start < len(cp.Purges) && (len(cp.Purges)-start > MaxPurgesPerZone || values > MaxPurgeValuesPerZone || size > MaxPurgeBytesPerZone) {
		values -= len(cp.Purges[start].Values)
		size -= cp.Purges[start].bytes()
		cp.fold(cp.Purges[start].At)
		start++
	}
	// Age limit.
	cutoff := now.Add(-PurgeRetention)
	for start < len(cp.Purges) && cp.Purges[start].At.Before(cutoff) {
		cp.fold(cp.Purges[start].At)
		start++
	}
	cp.Purges = cp.Purges[start:]
	cp.dropCovered()
	return &cp
}

// fold raises the watermark to at.
func (p *PurgeState) fold(at time.Time) {
	if at.After(p.PurgedBefore) {
		p.PurgedBefore = at
	}
}

// dropCovered removes the purges at or before the watermark (redundant).
func (p *PurgeState) dropCovered() {
	out := make([]Purge, 0, len(p.Purges))
	for _, pg := range p.Purges {
		if pg.At.After(p.PurgedBefore) {
			out = append(out, pg)
		}
	}
	p.Purges = out
}

// PurgeBudget bounds the targeted purges of all zones together.
type PurgeBudget struct {
	MaxBytes  int // summed PurgeBytes
	MaxValues int // summed values
}

// DefaultPurgeBudget is the platform-wide purge budget: 64 MiB of encoded
// purges (an eighth of the control plane's publish limit, a sixteenth of
// edgeconfig.MaxEncodedSize; the full budget is 16 zones at the per-zone
// byte limit) and one million values.
func DefaultPurgeBudget() PurgeBudget {
	return PurgeBudget{MaxBytes: 64 << 20, MaxValues: 1_000_000}
}

// PrunePurgeStates applies retention to the purge states of all zones at
// now: each state is Pruned, then, while the retained purges together
// exceed the budget, the oldest purge platform-wide (ties broken by zone
// ID) is folded into its zone's PurgedBefore. It returns the pruned states,
// index-aligned with states (nil entries stay nil), and which of them the
// budget changed (beyond Pruned). The result does not depend on the order
// of states, which are not modified.
func PrunePurgeStates(states []*PurgeState, now time.Time, b PurgeBudget) ([]*PurgeState, []bool) {
	out := make([]*PurgeState, len(states))
	changed := make([]bool, len(states))
	bytes, values := 0, 0
	for i, ps := range states {
		if ps == nil {
			continue
		}
		out[i] = ps.Pruned(now)
		for _, pg := range out[i].Purges {
			bytes += pg.bytes()
			values += len(pg.Values)
		}
	}
	if bytes <= b.MaxBytes && values <= b.MaxValues {
		return out, changed
	}
	type ref struct{ state, purge int }
	var refs []ref
	for i, ps := range out {
		if ps != nil {
			for j := range ps.Purges {
				refs = append(refs, ref{i, j})
			}
		}
	}
	purge := func(r ref) *Purge { return &out[r.state].Purges[r.purge] }
	slices.SortFunc(refs, func(x, y ref) int {
		return cmp.Or(purge(x).At.Compare(purge(y).At),
			strings.Compare(out[x.state].ZoneID, out[y.state].ZoneID),
			strings.Compare(out[x.state].ID, out[y.state].ID),
			cmp.Compare(x.purge, y.purge))
	})
	drop := make([]int, len(out)) // per state: purges to drop (a prefix: Pruned sorted them oldest first)
	for _, r := range refs {
		if bytes <= b.MaxBytes && values <= b.MaxValues {
			break
		}
		pg := purge(r)
		bytes -= pg.bytes()
		values -= len(pg.Values)
		drop[r.state] = max(drop[r.state], r.purge+1)
	}
	for i, n := range drop {
		if n == 0 {
			continue
		}
		ps := out[i]
		for _, pg := range ps.Purges[:n] {
			ps.fold(pg.At)
		}
		ps.Purges = ps.Purges[n:]
		ps.dropCovered()
		changed[i] = true
	}
	return out, changed
}

// purgeRecordBytes bounds the encoded size of a purge record without its
// values: {"kind":"prefix","values":[],"at":"<RFC 3339 nano time>"},
const purgeRecordBytes = 96

// PurgeBytes returns an upper bound of the size of purges as the snapshot
// encodes them (JSON, with encoding/json's escaping).
func PurgeBytes(purges []Purge) int {
	n := 0
	for _, pg := range purges {
		n += pg.bytes()
	}
	return n
}

func (pg Purge) bytes() int {
	n := purgeRecordBytes
	for _, v := range pg.Values {
		n += jsonStringLen(v) + 1
	}
	return n
}

// jsonStringLen is an upper bound of the length of s encoded as a JSON
// string by encoding/json, quotes included: '"', '\\' and the short control
// escapes take two bytes; other control characters, '<', '>', '&', U+2028,
// U+2029 and each invalid UTF-8 byte six.
func jsonStringLen(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1, r == '\u2028', r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}
