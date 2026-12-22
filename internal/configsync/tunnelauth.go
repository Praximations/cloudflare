package configsync

import (
	"slices"
	"strings"
)

// TunnelAuthCount counts one tunnel's live connections on an edge by what
// they authenticated with, as the config the edge runs sees it
// (Status.TunnelAuth).
type TunnelAuthCount struct {
	ID             string `json:"id"` // tunnel ID
	Secret         int    `json:"secret,omitempty"`
	SecretPrevious int    `json:"secret_previous,omitempty"` // the secret before the last rotation, in its grace
	Key            int    `json:"key,omitempty"`
}

func compareTunnelAuth(a, b TunnelAuthCount) int { return strings.Compare(a.ID, b.ID) }

// checkTunnelAuth is checkStatus for Status.TunnelAuth.
func checkTunnelAuth(l []TunnelAuthCount, fail func(format string, args ...any) error) error {
	if len(l) > MaxTunnels {
		return fail("%d tunnel_auth entries (limit %d)", len(l), MaxTunnels)
	}
	for _, c := range l {
		if len(c.ID) > MaxStatusEntryLen {
			return fail("tunnel_auth id of %d bytes (limit %d)", len(c.ID), MaxStatusEntryLen)
		}
		if min(c.Secret, c.SecretPrevious, c.Key) < 0 || max(c.Secret, c.SecretPrevious, c.Key) > maxTunnelAuthCount {
			return fail("tunnel_auth count out of range")
		}
	}
	return nil
}

// maxTunnelAuthCount bounds one count, far above what an edge accepts per
// tunnel, so that sums over a fleet cannot overflow.
const maxTunnelAuthCount = 1 << 20

// TunnelEdge is what one live edge last reported about a tunnel
// (Hub.TunnelEdges).
type TunnelEdge struct {
	EdgeID  string
	Applied Version
	// Connected reports that the tunnel has a connection there.
	Connected bool
	// Counts are its connections there, by credential, under Applied.
	// Connected without Counted: the edge does not say what they use (it
	// predates Status.TunnelAuth, or the tunnel did not fit in its status).
	Counts  TunnelAuthCount
	Counted bool
}

// TunnelEdges returns what every live edge reports about tunnel id, sorted
// by EdgeID, the edges without a connection of it included: one may be
// refusing the tunnel's connectors because it runs an older config.
func (h *Hub) TunnelEdges(id string) []TunnelEdge {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	out := make([]TunnelEdge, 0, len(h.edges))
	for _, rec := range h.edges {
		if !h.isLive(rec, now) {
			continue
		}
		e := TunnelEdge{EdgeID: rec.st.EdgeID, Applied: rec.st.Applied}
		// sanitizeStatus sorted the list.
		if i, ok := slices.BinarySearchFunc(rec.st.TunnelAuth, TunnelAuthCount{ID: id}, compareTunnelAuth); ok {
			e.Connected, e.Counts, e.Counted = true, rec.st.TunnelAuth[i], true
		} else {
			e.Connected = slices.Contains(rec.st.Tunnels, id)
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b TunnelEdge) int { return strings.Compare(a.EdgeID, b.EdgeID) })
	return out
}
