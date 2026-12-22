package configsync

import (
	"slices"
	"time"
)

// maxPastVersions bounds the configs the Hub remembers per edge besides the
// one it runs: the newest are kept.
const maxPastVersions = 8

// pastVersion is a config an edge ran until it reported another one at
// until.
type pastVersion struct {
	v     Version
	until time.Time
}

// noteApplied records that the edge of rec now runs v instead of the config
// it reported before.
func (rec *edgeRecord) noteApplied(v Version, now time.Time) {
	prev := rec.st.Applied
	if prev == v || prev == (Version{}) {
		return
	}
	if len(rec.past) == maxPastVersions {
		rec.past = slices.Delete(rec.past, 0, 1)
	}
	rec.past = append(rec.past, pastVersion{prev, now})
}

// LastBefore returns the edge that most recently stopped running a config
// older than v (a lower revision of its epoch, or another epoch's), and when
// it reported that; "" when the Hub knows of none. An edge that was away
// counts as running its last reported config until it reports another one:
// it did not hear of any other. A status between two looks at Edges is
// missed there and not here.
func (h *Hub) LastBefore(v Version) (edgeID string, until time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, rec := range h.edges {
		for _, p := range rec.past {
			if p.v.Epoch == v.Epoch && p.v.Rev >= v.Rev {
				continue
			}
			if p.until.After(until) || p.until.Equal(until) && id < edgeID {
				edgeID, until = id, p.until
			}
		}
	}
	return edgeID, until
}
