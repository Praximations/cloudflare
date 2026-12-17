package configsync

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// sumOf is a valid JSON summary naming edge id's interval i.
func sumOf(id string, i int) []byte { return fmt.Appendf(nil, `{"edge":%q,"interval":%d}`, id, i) }

// reportSummary reports interval i of edge id.
func reportSummary(t *testing.T, h *Hub, id string, i int) {
	t.Helper()
	st := applied(id, "e1", 1)
	st.Reported = time.Unix(int64(1000+i), 0)
	st.Summary = sumOf(id, i)
	mustReport(t, h, st)
}

// summaryNames lists a batch as "edge/interval".
func summaryNames(b SummaryBatch) []string {
	var out []string
	for _, s := range b.Summaries {
		out = append(out, string(s.Summary))
	}
	return out
}

// checkBacklog fails unless the Hub's backlog accounting matches its
// queues and bounds.
func checkBacklog(t *testing.T, h *Hub) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	bytes := 0
	for id, rec := range h.edges {
		if len(rec.sums) > maxEdgeSummaryBacklog+1 {
			t.Fatalf("edge %s queues %d summaries, more than %d", id, len(rec.sums), maxEdgeSummaryBacklog+1)
		}
		for i, q := range rec.sums {
			if i < len(rec.sums)-1 {
				bytes += len(q.raw)
			}
			if i > 0 && q.seq <= rec.sums[i-1].seq {
				t.Fatalf("edge %s queue out of order", id)
			}
		}
		// The newest is not counted: the status holds the same bytes.
		if n := len(rec.sums); n > 0 && len(rec.st.Summary) > 0 && string(rec.st.Summary) == string(rec.sums[n-1].raw) &&
			&rec.st.Summary[0] != &rec.sums[n-1].raw[0] {
			t.Fatalf("edge %s holds its newest summary twice: its status's copy and the queue's", id)
		}
	}
	if bytes != h.backlogBytes || h.backlogBytes > h.maxBacklogBytes || h.backlogBytes < 0 {
		t.Fatalf("backlog accounting %d, queues hold %d (bound %d)", h.backlogBytes, bytes, h.maxBacklogBytes)
	}
}

// TestHubSummariesSince: a reader gets every summary the Hub received since
// its previous call, in order, each once, two between two calls included,
// and what it acknowledged is released.
func TestHubSummariesSince(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	reportSummary(t, h, "a", 0)
	reportSummary(t, h, "b", 0)
	mustReport(t, h, applied("c", "e1", 1)) // no summary
	// Without a reader only each edge's newest is kept: no backlog.
	for id, rec := range h.edges {
		if want := map[string]int{"a": 1, "b": 1}[id]; len(rec.sums) != want {
			t.Fatalf("edge %s queued %d summaries before any reader, want %d", id, len(rec.sums), want)
		}
	}
	checkBacklog(t, h)

	// The first call hands the latest summary of every edge that has one.
	b := h.SummariesSince(0)
	if got := summaryNames(b); len(got) != 2 || !slices.Contains(got, string(sumOf("a", 0))) || !slices.Contains(got, string(sumOf("b", 0))) {
		t.Fatalf("first call = %q", got)
	}
	if b.Cursor != 2 || b.Evicted != 0 {
		t.Fatalf("first call cursor %d evicted %d", b.Cursor, b.Evicted)
	}
	b.Summaries[0].Summary[1] = 'X' // a copy: the Hub's is unchanged
	if st := h.Edges(); string(st[0].Summary) != string(sumOf("a", 0)) {
		t.Fatalf("the reader's copy is shared with the Hub: %s", st[0].Summary)
	}
	if again := h.SummariesSince(b.Cursor); len(again.Summaries) != 0 || again.Cursor != b.Cursor {
		t.Fatalf("nothing new: %q, cursor %d", summaryNames(again), again.Cursor)
	}
	checkBacklog(t, h)

	// Two summaries of a between two calls, b's re-sent unchanged (a poll,
	// a state report), then a new one of b: every new one once, in order.
	reportSummary(t, h, "a", 1)
	reportSummary(t, h, "b", 0)
	reportSummary(t, h, "a", 2)
	reportSummary(t, h, "b", 1)
	reportSummary(t, h, "b", 1)
	checkBacklog(t, h)
	b = h.SummariesSince(b.Cursor)
	want := []string{string(sumOf("a", 1)), string(sumOf("a", 2)), string(sumOf("b", 1))}
	if got := summaryNames(b); !slices.Equal(got, want) {
		t.Fatalf("between two calls = %q, want %q", got, want)
	}
	if b.Summaries[0].Reported != time.Unix(1001, 0) || b.Summaries[0].EdgeID != "a" {
		t.Fatalf("summary %+v", b.Summaries[0])
	}

	// A reader that stopped part-way passes the last one it read: the
	// rest comes again, then is released.
	part := h.SummariesSince(b.Summaries[0].Seq)
	if got := summaryNames(part); !slices.Equal(got, want[1:]) {
		t.Fatalf("after a partial read = %q, want %q", got, want[1:])
	}
	if done := h.SummariesSince(part.Cursor); len(done.Summaries) != 0 {
		t.Fatalf("after acknowledging everything = %q", summaryNames(done))
	}
	checkBacklog(t, h)
	h.mu.Lock()
	for id, rec := range h.edges {
		if len(rec.sums) != 0 {
			t.Errorf("edge %s still queues %d summaries after they were read", id, len(rec.sums))
		}
	}
	h.mu.Unlock()
	// The latest summaries stay in the edges' statuses.
	for _, e := range h.Edges() {
		if e.EdgeID == "a" && string(e.Summary) != string(sumOf("a", 2)) {
			t.Errorf("edge a's status carries %s", e.Summary)
		}
	}
}

// TestHubSummaryBacklogBounds: an edge's unread summaries beyond its newest
// are bounded in number, every edge's in bytes; what is pushed out is
// counted, the newest are kept.
func TestHubSummaryBacklogBounds(t *testing.T) {
	t.Run("per edge", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		cur := h.SummariesSince(0).Cursor
		const n = maxEdgeSummaryBacklog + 4
		for i := range n {
			reportSummary(t, h, "a", i)
			checkBacklog(t, h)
		}
		b := h.SummariesSince(cur)
		var want []string
		for i := n - maxEdgeSummaryBacklog - 1; i < n; i++ {
			want = append(want, string(sumOf("a", i)))
		}
		if got := summaryNames(b); !slices.Equal(got, want) || b.Evicted != n-maxEdgeSummaryBacklog-1 {
			t.Fatalf("got %q evicted %d, want the newest %d and %d evicted", got, b.Evicted, len(want), n-len(want))
		}
	})
	t.Run("all edges", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		one := len(sumOf("e0", 0))
		h.maxBacklogBytes = 3 * one // room for three summaries besides the newest of each edge
		cur := h.SummariesSince(0).Cursor
		for i := range 2 {
			for _, id := range []string{"e0", "e1", "e2", "e3"} {
				reportSummary(t, h, id, i)
				checkBacklog(t, h)
			}
		}
		b := h.SummariesSince(cur)
		// Every edge's newest is kept; of their first summaries, three fit.
		if len(b.Summaries) != 7 || b.Evicted != 1 {
			t.Fatalf("got %q, evicted %d; want 7 and 1 evicted", summaryNames(b), b.Evicted)
		}
		if got := summaryNames(b); slices.Contains(got, string(sumOf("e3", 0))) {
			t.Fatalf("the backlog bound dropped another edge's summary instead of the reporting edge's: %q", got)
		}
		checkBacklog(t, h)
	})
	t.Run("forgotten edge", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		h.SummariesSince(0)
		reportSummary(t, h, "a", 0)
		reportSummary(t, h, "a", 1)
		h.mu.Lock()
		h.forgetSummariesLocked(h.edges["a"])
		delete(h.edges, "a")
		h.mu.Unlock()
		checkBacklog(t, h)
		if b := h.SummariesSince(0); len(b.Summaries) != 0 || b.Evicted != 2 {
			t.Fatalf("after forgetting the edge: %q, evicted %d", summaryNames(b), b.Evicted)
		}
	})
}

// TestHubSummariesConcurrent: with edges reporting while a reader reads,
// every distinct summary is read exactly once or counted as evicted.
func TestHubSummariesConcurrent(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	cursor := h.SummariesSince(0).Cursor
	const edges, intervals = 8, 200
	var wg sync.WaitGroup
	for e := range edges {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("edge-%d", e)
			for i := range intervals {
				st := applied(id, "e1", 1)
				st.Summary = sumOf(id, i)
				for range 2 { // every summary re-sent once (a poll)
					if err := h.Report(context.Background(), st); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
	}
	seen := map[string]int{}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var evicted uint64
	read := func() {
		b := h.SummariesSince(cursor)
		for _, s := range b.Summaries {
			seen[string(s.Summary)]++
		}
		cursor, evicted = b.Cursor, b.Evicted
	}
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		read()
	}
	read()
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("summary %s read %d times", k, n)
		}
	}
	if uint64(len(seen))+evicted != edges*intervals {
		t.Fatalf("read %d, evicted %d, reported %d", len(seen), evicted, edges*intervals)
	}
	checkBacklog(t, h)
}

// TestHubQueueSummariesBeforeTheFirstRead (PD-1): a reader declared when
// it is created (QueueSummaries) gets, at its first read, every summary
// the Hub received since, not only each edge's newest; and an edge's
// status without a summary does not take its newest summary away.
func TestHubQueueSummariesBeforeTheFirstRead(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.QueueSummaries()
	reportSummary(t, h, "a", 0)
	reportSummary(t, h, "b", 0)
	reportSummary(t, h, "a", 1)
	mustReport(t, h, applied("a", "e1", 1)) // a state report before any summary of the next interval
	reportSummary(t, h, "a", 1)             // re-sent: not queued twice
	reportSummary(t, h, "a", 2)
	h.QueueSummaries() // again: nothing changes
	checkBacklog(t, h)
	b := h.SummariesSince(0)
	want := []string{string(sumOf("a", 0)), string(sumOf("b", 0)), string(sumOf("a", 1)), string(sumOf("a", 2))}
	if got := summaryNames(b); !slices.Equal(got, want) || b.Evicted != 0 {
		t.Fatalf("first read = %q, evicted %d; want %q, none evicted", got, b.Evicted, want)
	}
	for _, s := range b.Summaries {
		if s.Dropped != 0 {
			t.Fatalf("summary %s claims %d dropped before it", s.Summary, s.Dropped)
		}
	}
}

// TestHubSummariesDroppedAreCountedPerEdge: a summary the Hub drops
// unread is never silent: it is counted (Evicted), and the edge's next
// summary handed out says how many of its own were dropped just before
// it (Dropped), whether they were replaced before any reader was declared
// or pushed out of a full backlog. One handed out is not counted again.
func TestHubSummariesDroppedAreCountedPerEdge(t *testing.T) {
	t.Run("before a reader", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		for i := range 3 {
			reportSummary(t, h, "a", i)
		}
		reportSummary(t, h, "b", 0)
		mustReport(t, h, applied("a", "e1", 1)) // a status without a summary keeps a's newest
		checkBacklog(t, h)
		b := h.SummariesSince(0)
		dropped := map[string]uint64{}
		for _, s := range b.Summaries {
			dropped[string(s.Summary)] = s.Dropped
		}
		if got := summaryNames(b); len(got) != 2 || b.Evicted != 2 ||
			dropped[string(sumOf("a", 2))] != 2 || dropped[string(sumOf("b", 0))] != 0 {
			t.Fatalf("first read = %q (dropped %v), evicted %d; want a/2 after 2 dropped and b/0", got, dropped, b.Evicted)
		}
		// From now on everything is queued.
		reportSummary(t, h, "a", 3)
		reportSummary(t, h, "a", 4)
		if b = h.SummariesSince(b.Cursor); len(b.Summaries) != 2 || b.Evicted != 2 || b.Summaries[0].Dropped != 0 {
			t.Fatalf("second read = %+v", b)
		}
	})
	t.Run("full backlog", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		cur := h.SummariesSince(0).Cursor
		reportSummary(t, h, "a", 0)
		b := h.SummariesSince(cur) // a/0 handed out, not acknowledged
		const n = maxEdgeSummaryBacklog + 4
		for i := 1; i <= n; i++ {
			reportSummary(t, h, "a", i)
		}
		checkBacklog(t, h)
		b = h.SummariesSince(b.Summaries[0].Seq)
		lost := uint64(n - maxEdgeSummaryBacklog - 1)
		if len(b.Summaries) != maxEdgeSummaryBacklog+1 || b.Evicted != lost || b.Summaries[0].Dropped != lost {
			t.Fatalf("got %q, evicted %d, first dropped %d; want %d evicted and dropped before the first", summaryNames(b), b.Evicted, b.Summaries[0].Dropped, lost)
		}
		for _, s := range b.Summaries[1:] {
			if s.Dropped != 0 {
				t.Fatalf("summary %s claims %d dropped before it", s.Summary, s.Dropped)
			}
		}
	})
}

// TestHubResentSummaryIsHeldOnce: an edge re-sends its latest summary with
// every state report and poll, also after a status without one; the Hub
// keeps one copy of it (the newest queued summary is the status's bytes,
// which the backlog bound does not count), with a reader or without. It
// kept a second copy for every re-send until the reader released the
// summary, up to MaxSummaryBytes more per edge than the bound says.
func TestHubResentSummaryIsHeldOnce(t *testing.T) {
	for _, reader := range []bool{false, true} {
		h, _ := newTestHub(HubOptions{})
		if reader {
			h.QueueSummaries()
		}
		shared := func(when string) {
			t.Helper()
			checkBacklog(t, h)
			h.mu.Lock()
			defer h.mu.Unlock()
			rec := h.edges["a"]
			n := len(rec.sums)
			if n == 0 || len(rec.st.Summary) == 0 || &rec.sums[n-1].raw[0] != &rec.st.Summary[0] {
				t.Fatalf("reader %v, %s: the newest queued summary is not the status's bytes (%d queued)", reader, when, n)
			}
		}
		reportSummary(t, h, "a", 0)
		shared("first report")
		reportSummary(t, h, "a", 0)
		shared("re-sent by a poll")
		mustReport(t, h, applied("a", "e1", 1)) // a status without a summary
		reportSummary(t, h, "a", 0)
		shared("re-sent after a status without a summary")
		reportSummary(t, h, "a", 1)
		reportSummary(t, h, "a", 1)
		shared("a new one, re-sent")
		h.mu.Lock()
		backlog := h.backlogBytes
		h.mu.Unlock()
		if want := map[bool]int{false: 0, true: len(sumOf("a", 0))}[reader]; backlog != want {
			t.Fatalf("reader %v: backlog of %d bytes, want %d", reader, backlog, want)
		}
		if b := h.SummariesSince(0); len(b.Summaries) != map[bool]int{false: 1, true: 2}[reader] {
			t.Fatalf("reader %v: %q", reader, summaryNames(b))
		}
	}
}

// TestHubDroppedSinceIsBeforeTheDroppedIntervals: a summary handed out
// after some of its edge's were dropped tells a time before which none of
// them ended (EdgeSummary.DroppedSince): the Reported of the edge's status
// before the one that brought the oldest of them (that status was built
// before the interval ended), or of that one if the edge had none. A
// reader that never saw the edge measures the gap from it: a guess from
// the newest summary's own length misses the minutes of long dropped
// intervals when the newest is short (the final report at a stop).
func TestHubDroppedSinceIsBeforeTheDroppedIntervals(t *testing.T) {
	t.Run("before a reader", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		report := func(id string, i int, reported int64) {
			t.Helper()
			st := applied(id, "e1", 1)
			st.Reported = time.Unix(reported, 0)
			if i >= 0 {
				st.Summary = sumOf(id, i)
			}
			mustReport(t, h, st)
		}
		report("a", 0, 1015) // the edge's first status: no status before
		report("a", 1, 1030)
		report("a", 2, 1030)  // the final report at a stop, 0.2s long
		report("b", -1, 1003) // started: a status before its first summary
		report("b", 0, 1015)
		report("b", 1, 1030)
		b := h.SummariesSince(0)
		got := map[string]EdgeSummary{}
		for _, s := range b.Summaries {
			got[s.EdgeID] = s
		}
		if a := got["a"]; a.Dropped != 2 || !a.DroppedSince.Equal(time.Unix(1015, 0)) {
			t.Fatalf("a: dropped %d since %v; want 2 since the Reported of the first", a.Dropped, a.DroppedSince)
		}
		if b := got["b"]; b.Dropped != 1 || !b.DroppedSince.Equal(time.Unix(1003, 0)) {
			t.Fatalf("b: dropped %d since %v; want 1 since the Reported of the status before it", b.Dropped, b.DroppedSince)
		}
	})
	t.Run("full backlog", func(t *testing.T) {
		h, _ := newTestHub(HubOptions{})
		cur := h.SummariesSince(0).Cursor
		const n = maxEdgeSummaryBacklog + 4
		for i := range n {
			reportSummary(t, h, "a", i) // Reported 1000+i
		}
		b := h.SummariesSince(cur)
		lost := n - maxEdgeSummaryBacklog - 1
		// The oldest dropped is a/0, the edge's first status.
		if s := b.Summaries[0]; s.Dropped != uint64(lost) || !s.DroppedSince.Equal(time.Unix(1000, 0)) {
			t.Fatalf("first handed out: dropped %d since %v; want %d since %v", s.Dropped, s.DroppedSince, lost, time.Unix(1000, 0))
		}
		// Later drops: from the status before the oldest of them.
		for i := n; i < 2*n; i++ {
			reportSummary(t, h, "a", i)
		}
		b = h.SummariesSince(b.Cursor)
		if s := b.Summaries[0]; s.Dropped != uint64(n-maxEdgeSummaryBacklog-1) || !s.DroppedSince.Equal(time.Unix(int64(1000+n-1), 0)) {
			t.Fatalf("second: dropped %d since %v; want %d since %v", s.Dropped, s.DroppedSince, n-maxEdgeSummaryBacklog-1, time.Unix(int64(1000+n-1), 0))
		}
		for _, s := range b.Summaries[1:] {
			if s.Dropped != 0 || !s.DroppedSince.IsZero() {
				t.Fatalf("summary %s claims %d dropped since %v", s.Summary, s.Dropped, s.DroppedSince)
			}
		}
	})
}

// Each summary handed out carries when the Hub received it, on the Hub's
// clock: with Reported (the edge's clock) the reader estimates the edge's
// clock offset (analytics places the control plane's start on the edge's
// clock with it). A summary sent again keeps the time it first arrived.
func TestHubSummaryReceived(t *testing.T) {
	h, clk := newTestHub(HubOptions{})
	h.QueueSummaries()
	first := clk.Now()
	reportSummary(t, h, "a", 0) // Reported 1000 on the edge's clock
	clk.Advance(5 * time.Second)
	reportSummary(t, h, "a", 0) // sent again
	reportSummary(t, h, "a", 1)
	b := h.SummariesSince(0)
	if len(b.Summaries) != 2 {
		t.Fatalf("summaries %v", summaryNames(b))
	}
	if s := b.Summaries[0]; !s.Received.Equal(first) || !s.Reported.Equal(time.Unix(1000, 0)) {
		t.Fatalf("interval 0: received %v, reported %v; want %v (its first arrival), 1000", s.Received, s.Reported, first)
	}
	if s := b.Summaries[1]; !s.Received.Equal(first.Add(5 * time.Second)) {
		t.Fatalf("interval 1: received %v, want %v", s.Received, first.Add(5*time.Second))
	}
}
