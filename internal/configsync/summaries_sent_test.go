package configsync

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Send times: an edge stamps every poll and report-only request with its
// clock as it sends it (pollRequest.Sent), and the Hub keeps the stamp of
// the request that first brought a summary with that summary
// (EdgeSummary.Sent), next to its own receive time. Sent - Received bounds
// the edge's clock offset by the request's transit alone; Reported -
// Received, all there was before, is short by however long the status
// waited to be sent (a poll after a failed report-only request), so the
// control plane could not tell an edge clock 18s behind from a status 18s
// late (PD-analytics-carrier-send-time).

// TestHTTPSourceStampsSendTime checks that report-only requests and polls
// carry the edge's clock as they are sent, in UTC.
func TestHTTPSourceStampsSendTime(t *testing.T) {
	type got struct {
		path string
		sent json.RawMessage
	}
	var (
		mu   sync.Mutex
		reqs []got
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		reqs = append(reqs, got{r.URL.Path, body["sent"]})
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	src := newTestSource(t, srv, "", time.Second)
	// The edge's clock, in a zone of its own.
	zone := time.FixedZone("edge", 2*3600)
	var (
		cmu   sync.Mutex
		clock = time.Date(2026, 6, 1, 12, 0, 0, 123456789, zone)
	)
	src.now = func() time.Time {
		cmu.Lock()
		defer cmu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		cmu.Lock()
		clock = clock.Add(d)
		cmu.Unlock()
	}
	ctx := context.Background()
	if err := src.Report(ctx, Status{Summary: json.RawMessage(`{"n":1}`)}); err != nil {
		t.Fatal(err)
	}
	advance(7 * time.Second)
	if _, err := src.poll(ctx, Version{}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := []struct {
		path string
		at   time.Time
	}{
		{ReportPath, time.Date(2026, 6, 1, 10, 0, 0, 123456789, time.UTC)},
		{PollPath, time.Date(2026, 6, 1, 10, 0, 7, 123456789, time.UTC)},
	}
	if len(reqs) != len(want) {
		t.Fatalf("%d requests, want %d", len(reqs), len(want))
	}
	for i, w := range want {
		r := reqs[i]
		if r.path != w.path || r.sent == nil {
			t.Fatalf("request %d: %s without a send time (sent %s); want %s stamped", i, r.path, r.sent, w.path)
		}
		var at time.Time
		if err := json.Unmarshal(r.sent, &at); err != nil {
			t.Fatalf("request %d: sent %s: %v", i, r.sent, err)
		}
		if !at.Equal(w.at) || !strings.HasSuffix(string(r.sent), `Z"`) {
			t.Errorf("%s: sent %s, want %s in UTC", r.path, r.sent, w.at.Format(time.RFC3339Nano))
		}
	}
}

// hubPost serves one request to h's Handler, as an edge sends it, and
// returns the status code.
func hubPost(t *testing.T, h *Hub, path string, body any) int {
	t.Helper()
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	rec := httptest.NewRecorder()
	h.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, rd))
	return rec.Code
}

// TestHubKeepsTheSendTimeOfASummary checks that the Hub keeps, with each
// summary, the send time of the request that first brought it and its
// own receive time: a re-sent summary keeps those of its first arrival, a
// stamp in another zone is kept in UTC, and a status reported in-process
// or by an edge that does not stamp its requests has none.
func TestHubKeepsTheSendTimeOfASummary(t *testing.T) {
	h, clk := newTestHub(HubOptions{})
	h.QueueSummaries()
	edge := clk.Now().Add(-18 * time.Second) // the edge's clock is 18s behind the Hub's
	st := func(summary string) map[string]any {
		return map[string]any{"edge_id": "edge-1", "reported": edge.Add(-2 * time.Second), "summary": json.RawMessage(summary)}
	}
	// A: a report-only request, received at once.
	recvA, sentA := clk.Now(), edge
	if code := hubPost(t, h, ReportPath, map[string]any{"edge_id": "edge-1", "status": st(`{"a":1}`), "sent": sentA}); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	// A again with a poll 5s later: a re-send keeps A's first arrival.
	clk.Advance(5 * time.Second)
	if code := hubPost(t, h, PollPath, map[string]any{"edge_id": "edge-1", "status": st(`{"a":1}`), "sent": edge.Add(5 * time.Second)}); code != http.StatusNoContent {
		t.Fatalf("poll: %d", code)
	}
	// B with a poll, stamped in the edge's own zone.
	clk.Advance(10 * time.Second)
	recvB, sentB := clk.Now(), edge.Add(15*time.Second).In(time.FixedZone("edge", -5*3600))
	if code := hubPost(t, h, PollPath, map[string]any{"edge_id": "edge-1", "status": st(`{"b":1}`), "sent": sentB}); code != http.StatusNoContent {
		t.Fatalf("poll: %d", code)
	}
	// C from an edge that does not stamp its requests; D in-process.
	clk.Advance(time.Second)
	if code := hubPost(t, h, ReportPath, map[string]any{"edge_id": "edge-2", "status": map[string]any{"summary": json.RawMessage(`{"c":1}`)}}); code != http.StatusNoContent {
		t.Fatalf("report: %d", code)
	}
	mustReport(t, h, Status{EdgeID: "edge-3", Reported: clk.Now(), Summary: json.RawMessage(`{"d":1}`)})

	b := h.SummariesSince(0)
	if len(b.Summaries) != 4 {
		t.Fatalf("%d summaries, want A, B, C and D: %+v", len(b.Summaries), b.Summaries)
	}
	a, bb, c, d := b.Summaries[0], b.Summaries[1], b.Summaries[2], b.Summaries[3]
	if !a.Sent.Equal(sentA) || !a.Received.Equal(recvA) {
		t.Errorf("A: sent %v received %v, want the first carrier's %v and %v", a.Sent, a.Received, sentA, recvA)
	}
	if !bb.Sent.Equal(sentB) || bb.Sent.Location() != time.UTC || !bb.Received.Equal(recvB) {
		t.Errorf("B: sent %v received %v, want %v in UTC and %v", bb.Sent, bb.Received, sentB.UTC(), recvB)
	}
	if !c.Sent.IsZero() || !d.Sent.IsZero() {
		t.Errorf("C, D: sent %v, %v; want none (not stamped, in-process)", c.Sent, d.Sent)
	}
	if off := a.Sent.Sub(a.Received); off != -18*time.Second {
		t.Errorf("A shows a clock offset of %v, want -18s", off)
	}
	for _, x := range []struct {
		s    EdgeSummary
		want bool
	}{{a, true}, {c, false}} {
		raw, err := json.Marshal(x.s)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(raw, []byte(`"sent":`)); got != x.want {
			t.Errorf("%s: \"sent\" present %v, want %v", raw, got, x.want)
		}
	}
}

// TestHubTakesAnySendTime checks that the Hub never refuses a request for
// its send time, however far it is from its own clock (the reader judges
// it; an edge whose clock is off still gets its configs), while a value
// that is not a time is malformed like any other field.
func TestHubTakesAnySendTime(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.QueueSummaries()
	for i, sent := range []string{`"0000-01-01T00:00:00Z"`, `"9999-12-31T23:59:59.999999999Z"`, `"1970-01-01T00:00:00Z"`} {
		body := `{"edge_id":"edge-1","status":{"summary":{"i":` + string(rune('0'+i)) + `}},"sent":` + sent + `}`
		for _, path := range []string{ReportPath, PollPath} {
			if code := hubPost(t, h, path, body); code != http.StatusNoContent {
				t.Errorf("%s with sent %s: %d, want 204", path, sent, code)
			}
		}
	}
	b := h.SummariesSince(0)
	if len(b.Summaries) != 3 || b.Summaries[0].Sent.Year() != 0 || b.Summaries[1].Sent.Year() != 9999 {
		t.Fatalf("summaries %+v; want three, with their send times as sent", b.Summaries)
	}
	for _, sent := range []string{`"yesterday"`, `1766000000`, `{}`} {
		body := `{"edge_id":"edge-1","status":{"summary":{"x":1}},"sent":` + sent + `}`
		if code := hubPost(t, h, ReportPath, body); code != http.StatusBadRequest {
			t.Errorf("sent %s: %d, want 400 (malformed)", sent, code)
		}
	}
}

// TestSendTimeIsOutsideTheSummaryBudget checks that the stamp travels
// outside the status: a summary of exactly MaxSummaryBytes is accepted with
// it and one byte more is not, and the Hub's backlog, which counts summary
// bytes only, stays within its bounds.
func TestSendTimeIsOutsideTheSummaryBudget(t *testing.T) {
	h, clk := newTestHub(HubOptions{})
	h.QueueSummaries()
	sent := clk.Now()
	post := func(path string, summary []byte) int {
		return hubPost(t, h, path, map[string]any{"edge_id": "edge-1", "status": map[string]any{"summary": json.RawMessage(summary)}, "sent": sent})
	}
	full := summaryJSON(MaxSummaryBytes)
	if code := post(ReportPath, full); code != http.StatusNoContent {
		t.Fatalf("a %d-byte summary with a send time: %d, want 204", len(full), code)
	}
	if code := post(PollPath, summaryJSON(MaxSummaryBytes+1)); code != http.StatusBadRequest {
		t.Fatalf("a %d-byte summary: %d, want 400", MaxSummaryBytes+1, code)
	}
	for i := range 2 * maxEdgeSummaryBacklog {
		s := summaryJSON(MaxSummaryBytes)
		s[1] = byte('a' + i) // distinct summaries
		clk.Advance(time.Second)
		if code := post(PollPath, s); code != http.StatusNoContent {
			t.Fatalf("summary %d: %d", i, code)
		}
	}
	h.mu.Lock()
	n, backlog := len(h.edges["edge-1"].sums), h.backlogBytes
	h.mu.Unlock()
	if n != maxEdgeSummaryBacklog+1 || backlog != maxEdgeSummaryBacklog*MaxSummaryBytes {
		t.Fatalf("queued %d summaries, backlog %d bytes; want %d and %d", n, backlog, maxEdgeSummaryBacklog+1, maxEdgeSummaryBacklog*MaxSummaryBytes)
	}
	b := h.SummariesSince(0)
	for _, s := range b.Summaries {
		if !s.Sent.Equal(sent) {
			t.Fatalf("summary %d: sent %v, want %v", s.Seq, s.Sent, sent)
		}
	}
}
