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
// The reader declares itself when it is created (QueueSummaries: the
// control plane's analytics does in control.New, before any edge can
// report), not at its first read: a Hub that kept only each edge's newest
// summary until the first SummariesSince call lost every summary an edge
// sent before it but the last, silently (the first pass runs one analytics
// interval after start, 5s by default: an edge that reported and then
// stopped, or that reports faster than that, lost all but its last summary
// of that time; PD-1).
//
// Memory. Each edge's summaries not read yet are queued, oldest first; the
// newest is the one Status.Summary holds (the same bytes), so it costs
// nothing more than the status. The older ones, the backlog, are bounded
// twice: at most maxEdgeSummaryBacklog per edge, and at most
// maxSummaryBacklogBytes over all edges; until a reader is declared (and
// in Hubs without a reader) there is no backlog: only each edge's newest
// summary is kept. So the Hub's summary memory is at most one summary per
// edge (MaxEdges × MaxSummaryBytes) plus maxSummaryBacklogBytes. A reader
// that runs every few seconds (analytics: every 5s by default, at most
// 15s) finds at most one or two summaries per edge (edges report every 15s
// by default), so the bounds only bind when it stalls or an edge reports
// much faster than it reads. A summary dropped unread (pushed out of the
// backlog, or replaced before a reader was declared) is never silent: it
// is counted (SummaryBatch.Evicted), and the edge's next summary carries
// the count (EdgeSummary.Dropped), so the reader sees a gap before it even
// when it never saw the edge before.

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
	Reported time.Time `json:"reported"`
	// Received is when the Hub received it, on the Hub's clock (HubOptions.Now):
	// with Reported, on the edge's clock, it bounds the edge's clock
	// offset (Reported - Received is at most the offset, lower by the
	// time the status took to arrive, which includes however long it
	// waited for a poll when its report-only request failed).
	Received time.Time `json:"received"`
	// Sent is, when the edge stamped it, the edge's clock when it sent
	// the request that brought the summary to the Hub first (a poll or a
	// report-only request: pollRequest.Sent); zero when it did not (older
	// edges, and statuses reported in-process, Hub.Report). Sent -
	// Received is at most the edge's clock offset too, lower only by that
	// one request's transit (connection set-up and transfer), never by
	// the status's wait to be sent. It is what the edge claims, not
	// checked: the reader bounds it.
	Sent    time.Time       `json:"sent,omitzero"`
	Summary json.RawMessage `json:"summary"`
	// Seq orders the summaries the Hub received (1, 2, …).
	Seq uint64 `json:"seq"`
	// Dropped counts the summaries of this edge the Hub dropped unread
	// just before this one (pushed out of a full backlog, or replaced
	// before a reader was declared); each is also in SummaryBatch.Evicted.
	// The intervals they covered end where this one starts.
	Dropped uint64 `json:"dropped,omitempty"`
	// DroppedSince is, when Dropped is not 0, a time on the edge's clock
	// before which none of them ended: the Reported of the edge's status
	// the Hub held when the oldest of them arrived, or, if it had none
	// (or a later one), of the status that brought it. An edge builds
	// every status after ending an interval with that interval's summary,
	// so the status before the first that carries it was built before the
	// interval ended; and a periodic report reads the clock just before
	// it ends the interval it carries.
	DroppedSince time.Time `json:"dropped_since,omitzero"`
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
	// before any call handed them out: pushed out of a full backlog,
	// replaced before a reader was declared, or kept for an edge it
	// forgot (MaxEdges). (One handed out and dropped before the reader
	// acknowledged it is not counted: the reader has it, or, if it
	// stopped before reading it, sees the gap.)
	Evicted uint64
}

// queuedSummary is a summary not read yet.
type queuedSummary struct {
	seq      uint64
	reported time.Time
	received time.Time       // EdgeSummary.Received
	sent     time.Time       // EdgeSummary.Sent (zero: not stamped)
	after    time.Time       // the Reported of the edge's status before the one that brought it (zero if none)
	raw      json.RawMessage // shared with the edge's status while it carries the same summary; never modified
	dropped  uint64          // the edge's summaries dropped unread just before this one
	since    time.Time       // when dropped > 0: EdgeSummary.DroppedSince
}

// QueueSummaries declares the Hub's summary reader: from now on the Hub
// queues every summary it receives for SummariesSince (within the bounds
// above), where until then it keeps only each edge's newest. A reader
// calls it when it is created, before edges can report, so that its first
// SummariesSince call returns every summary received since, not only each
// edge's last. Calling it again, or after SummariesSince, changes nothing.
func (h *Hub) QueueSummaries() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sumReader = true
}

// SummariesSince returns the summaries received after cursor (0 at first)
// and releases those up to cursor: a call acknowledges what the previous
// one returned, up to the cursor it passes. A caller that read only part
// of a batch passes the Seq of the last summary it read; the rest stays
// (within the bounds above). The first call declares the reader, as
// QueueSummaries does, if no call did: a reader that did not returns only
// the newest summary of each edge from before (those it replaced are
// counted, Evicted and EdgeSummary.Dropped). The Hub serves one reader:
// what a call releases is gone for any other.
func (h *Hub) SummariesSince(cursor uint64) SummaryBatch {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sumReader = true
	var out []EdgeSummary
	for id, rec := range h.edges {
		h.releaseLocked(rec, cursor)
		for _, q := range rec.sums {
			if q.seq > cursor {
				out = append(out, EdgeSummary{EdgeID: id, Reported: q.reported, Received: q.received, Sent: q.sent, Summary: slices.Clone(q.raw), Seq: q.seq,
					Dropped: q.dropped, DroppedSince: q.since})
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

// queueSummaryLocked queues st's summary for the reader, unless st carries
// none or it is the summary the edge's newest queued one or prev (the
// edge's previous status) already carried (an edge re-sends its latest
// summary with every state report and poll). A re-sent summary is not
// kept twice: st takes the bytes already held, so the newest queued
// summary stays the same bytes as the status that is about to hold it
// (the memory bound above counts it once). A new summary is queued with
// the Hub's clock (EdgeSummary.Received) and sent, the send time the
// edge stamped on the request that brought it (EdgeSummary.Sent; zero:
// none), kept in UTC (a fixed size: a stamp holds no memory of its own);
// a re-sent one keeps those of its first arrival. Until a reader is
// declared only the edge's newest is kept: the one it replaces is
// dropped and counted. h.mu held.
func (h *Hub) queueSummaryLocked(rec *edgeRecord, prev, st *Status, sent time.Time) {
	if len(st.Summary) == 0 {
		return
	}
	n := len(rec.sums)
	if n > 0 && bytes.Equal(st.Summary, rec.sums[n-1].raw) {
		st.Summary = rec.sums[n-1].raw // re-sent, also after a status without a summary
		return
	}
	if bytes.Equal(st.Summary, prev.Summary) {
		st.Summary = prev.Summary // re-sent, already read
		return
	}
	if n > 0 {
		h.backlogBytes += len(rec.sums[n-1].raw) // the newest so far joins the backlog
	}
	h.sumSeq++
	if !sent.IsZero() {
		sent = sent.UTC() // no zone of its own to keep
	}
	rec.sums = append(rec.sums, queuedSummary{seq: h.sumSeq, reported: st.Reported, received: h.now(), sent: sent, after: prev.Reported, raw: st.Summary})
	backlog := 0
	if h.sumReader {
		backlog = maxEdgeSummaryBacklog
	}
	// Bounds: this edge's oldest go first. Every other edge's backlog
	// was within the byte bound before, so dropping this edge's whole
	// backlog always restores it.
	for len(rec.sums)-1 > backlog || (h.backlogBytes > h.maxBacklogBytes && len(rec.sums) > 1) {
		old := rec.sums[0]
		h.backlogBytes -= len(old.raw)
		if old.seq > h.sumHanded { // never handed out: lost to the reader
			h.sumEvicted++
			next := &rec.sums[1]
			since := old.reported // before it ended at the latest; or before the status before it
			if !old.after.IsZero() && old.after.Before(since) {
				since = old.after
			}
			if old.dropped > 0 {
				since = old.since // older ones dropped before it
			}
			if next.dropped == 0 || since.Before(next.since) {
				next.since = since
			}
			next.dropped += old.dropped + 1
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
