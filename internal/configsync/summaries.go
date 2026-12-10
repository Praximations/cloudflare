package configsync

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"
)

// Telemetry summaries for the control plane's summary reader (analytics).
//
// An edge sends the summary of each reporting interval in Status.Summary,
// and Hub.Edges shows only each edge's latest status: a reader that looks
// every few seconds loses a summary whenever two reach the Hub between two
// of its looks (a report-only request and a poll carrying the next one, an
// edge with a short report interval, a slow pass). SummariesSince hands the
// reader every summary the Hub received since its previous call instead.
//
// Memory. The Hub keeps summaries for a reader only once one has called
// SummariesSince; before that (and in Hubs without a reader) nothing
// changes. Each edge's summaries not read yet are queued, oldest first; the
// newest is the one Status.Summary holds (the same bytes), so it costs
// nothing more than before. The older ones, the backlog, are bounded twice:
// at most maxEdgeSummaryBacklog per edge, and at most
// maxSummaryBacklogBytes over all edges. So the Hub's summary memory is at
// most one summary per edge, as before (MaxEdges × MaxSummaryBytes), plus
// maxSummaryBacklogBytes. A reader that runs every few seconds (analytics:
// every 5s by default, at most 15s) finds at most one or two summaries per
// edge (edges report every 15s by default), so the bounds only bind when it
// stalls or an edge reports much faster than it reads. A summary pushed
// out of the backlog is counted (SummaryBatch.Evicted) and shows in the
// reader's view as a gap in that edge's intervals.

const (
	// maxEdgeSummaryBacklog bounds the summaries of one edge that are kept
	// unread besides its newest: four more intervals than a reader on
	// schedule ever needs.
	maxEdgeSummaryBacklog = 4
	// maxSummaryBacklogBytes bounds the bytes of every edge's backlog
	// together: 512 summaries at the 64 KiB maximum, thousands of typical
	// ones (a few KiB).
	maxSummaryBacklogBytes = 32 << 20
)

// EdgeSummary is one telemetry summary an edge reported (Status.Summary).
type EdgeSummary struct {
	EdgeID string `json:"edge_id"`
	// Reported is the Status.Reported of the status that carried it.
	Reported time.Time       `json:"reported"`
	Summary  json.RawMessage `json:"summary"`
	// Seq orders the summaries the Hub received (1, 2, …).
	Seq uint64 `json:"seq"`
}

// SummaryBatch is what SummariesSince returns.
type SummaryBatch struct {
	// Summaries were received after the cursor passed, in the order the
	// Hub received them (Seq), so each edge's oldest first. A summary
	// re-sent unchanged (every poll and state report carries the latest)
	// is listed once.
	Summaries []EdgeSummary
	// Cursor is what to pass to the next call: the Seq of the last
	// summary the Hub received.
	Cursor uint64
	// Evicted counts the summaries the Hub dropped since it started
	// before any call handed them out: pushed out of a full backlog, or
	// kept for an edge it forgot (MaxEdges). (One handed out and dropped
	// before the reader acknowledged it is not counted: the reader has
	// it, or, if it stopped before reading it, sees the gap.)
	Evicted uint64
}

// queuedSummary is a summary not read yet.
type queuedSummary struct {
	seq      uint64
	reported time.Time
	raw      json.RawMessage // shared with the status that carried it; never modified
}

// SummariesSince returns the summaries received after cursor (0 at first)
// and releases those up to cursor: a call acknowledges what the previous
// one returned, up to the cursor it passes. A caller that read only part
// of a batch passes the Seq of the last summary it read; the rest stays
// (within the bounds above). The first call returns the latest summary of
// every edge that has one and starts the queueing. The Hub serves one
// reader: what a call releases is gone for any other.
func (h *Hub) SummariesSince(cursor uint64) SummaryBatch {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.sumReader {
		h.sumReader = true
		for _, rec := range h.edges {
			if len(rec.st.Summary) > 0 && len(rec.sums) == 0 {
				h.sumSeq++
				rec.sums = []queuedSummary{{seq: h.sumSeq, reported: rec.st.Reported, raw: rec.st.Summary}}
			}
		}
	}
	var out []EdgeSummary
	for id, rec := range h.edges {
		h.releaseLocked(rec, cursor)
		for _, q := range rec.sums {
			if q.seq > cursor {
				out = append(out, EdgeSummary{EdgeID: id, Reported: q.reported, Summary: slices.Clone(q.raw), Seq: q.seq})
			}
		}
	}
	slices.SortFunc(out, func(a, b EdgeSummary) int {
		switch {
		case a.Seq < b.Seq:
			return -1
		case a.Seq > b.Seq:
			return 1
		}
		return 0
	})
	h.sumHanded = h.sumSeq
	return SummaryBatch{Summaries: out, Cursor: h.sumSeq, Evicted: h.sumEvicted}
}

// queueSummaryLocked queues st's summary for the reader, unless there is
// no reader yet, st carries none, or it is the summary prev (the edge's
// previous status) already carried. h.mu held.
func (h *Hub) queueSummaryLocked(rec *edgeRecord, prev, st *Status) {
	if !h.sumReader || len(st.Summary) == 0 || bytes.Equal(st.Summary, prev.Summary) {
		return
	}
	if n := len(rec.sums); n > 0 {
		h.backlogBytes += len(rec.sums[n-1].raw) // the newest so far joins the backlog
	}
	h.sumSeq++
	rec.sums = append(rec.sums, queuedSummary{seq: h.sumSeq, reported: st.Reported, raw: st.Summary})
	// Bounds: this edge's oldest go first. Every other edge's backlog
	// was within the byte bound before, so dropping this edge's whole
	// backlog always restores it.
	for len(rec.sums)-1 > maxEdgeSummaryBacklog || (h.backlogBytes > h.maxBacklogBytes && len(rec.sums) > 1) {
		h.backlogBytes -= len(rec.sums[0].raw)
		if rec.sums[0].seq > h.sumHanded {
			h.sumEvicted++
		}
		rec.sums[0] = queuedSummary{}
		rec.sums = rec.sums[1:]
	}
}

// releaseLocked drops rec's summaries up to cursor (read by the reader).
// h.mu held.
func (h *Hub) releaseLocked(rec *edgeRecord, cursor uint64) {
	n := 0
	for n < len(rec.sums) && rec.sums[n].seq <= cursor {
		if n < len(rec.sums)-1 {
			h.backlogBytes -= len(rec.sums[n].raw) // a backlog entry, not the newest
		}
		n++
	}
	if n == 0 {
		return
	}
	clear(rec.sums[:n])
	rec.sums = rec.sums[n:]
	if len(rec.sums) == 0 {
		rec.sums = nil
	}
}

// forgetSummariesLocked drops the summaries of an edge the Hub forgets,
// counting those not read. h.mu held.
func (h *Hub) forgetSummariesLocked(rec *edgeRecord) {
	for i, q := range rec.sums {
		if i < len(rec.sums)-1 {
			h.backlogBytes -= len(q.raw)
		}
		if q.seq > h.sumHanded {
			h.sumEvicted++
		}
	}
	rec.sums = nil
}
