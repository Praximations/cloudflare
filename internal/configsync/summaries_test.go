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
	// Without a reader nothing is queued.
	for id, rec := range h.edges {
		if rec.sums != nil {
			t.Fatalf("edge %s queued summaries before any reader", id)
		}
	}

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
