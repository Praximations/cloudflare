package configsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- reporting limits ---------------------------------------------------------------

func labelsOf(n, keyLen, valueLen int) map[string]string {
	m := make(map[string]string, n)
	for i := range n {
		k := fmt.Sprintf("%0*d", keyLen, i)
		m[k] = strings.Repeat("v", valueLen)
	}
	return m
}

func entries(n, size int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.Repeat("x", size)
	}
	return out
}

// tunnelAuths are n tunnel auth counts with IDs of size bytes.
func tunnelAuths(n, size int) []TunnelAuthCount {
	out := make([]TunnelAuthCount, n)
	for i := range out {
		out[i] = TunnelAuthCount{ID: strings.Repeat("t", size), Secret: 1}
	}
	return out
}

// summaryOf is a valid JSON summary of exactly n bytes (n >= 2).
func summaryOf(n int) json.RawMessage {
	return json.RawMessage(`"` + strings.Repeat("s", n-2) + `"`)
}

// statusLimitCases are statuses at and just over each reporting limit that
// rejects (the truncated fields are covered by TestHubReportTruncatesStatus).
func statusLimitCases() []struct {
	name string
	st   Status
	ok   bool
} {
	long := strings.Repeat("e", edgeconfig.MaxEpochLen)
	over := long + "e"
	v := func(epoch string) Version { return Version{Epoch: epoch, Rev: 1} }
	return []struct {
		name string
		st   Status
		ok   bool
	}{
		{"cohort at limit", Status{Cohort: strings.Repeat("c", MaxCohortLen)}, true},
		{"cohort over", Status{Cohort: strings.Repeat("c", MaxCohortLen+1)}, false},
		{"labels at limit", Status{Labels: labelsOf(MaxLabels, MaxLabelKeyLen, MaxLabelValueLen)}, true},
		{"too many labels", Status{Labels: labelsOf(MaxLabels+1, 3, 1)}, false},
		{"empty label key", Status{Labels: map[string]string{"": "v"}}, false},
		{"label key over", Status{Labels: labelsOf(1, MaxLabelKeyLen+1, 1)}, false},
		{"label value over", Status{Labels: labelsOf(1, 3, MaxLabelValueLen+1)}, false},
		{"applied epoch at limit", Status{Applied: v(long)}, true},
		{"applied epoch over", Status{Applied: v(over)}, false},
		{"rejected epoch over", Status{Rejected: &Version{Epoch: over}}, false},
		{"reverted from epoch over", Status{Reverted: &Revert{From: v(over), To: v("e")}}, false},
		{"reverted to epoch over", Status{Reverted: &Revert{From: v("e"), To: v(over)}}, false},
		{"reverted at limit", Status{Reverted: &Revert{From: v(long), To: v(long)}}, true},
		{"alarms at limit", Status{Alarms: entries(MaxAlarms, MaxStatusEntryLen)}, true},
		{"too many alarms", Status{Alarms: entries(MaxAlarms+1, 1)}, false},
		{"alarm over", Status{Alarms: entries(1, MaxStatusEntryLen+1)}, false},
		{"tunnels at limit", Status{Tunnels: entries(MaxTunnels, 1)}, true},
		{"too many tunnels", Status{Tunnels: entries(MaxTunnels+1, 1)}, false},
		{"tunnel entry at limit", Status{Tunnels: entries(1, MaxStatusEntryLen)}, true},
		{"tunnel entry over", Status{Tunnels: entries(1, MaxStatusEntryLen+1)}, false},
		{"tunnel auth at limit", Status{TunnelAuth: tunnelAuths(MaxTunnels, 1)}, true},
		{"too many tunnel auths", Status{TunnelAuth: tunnelAuths(MaxTunnels+1, 1)}, false},
		{"tunnel auth id at limit", Status{TunnelAuth: tunnelAuths(1, MaxStatusEntryLen)}, true},
		{"tunnel auth id over", Status{TunnelAuth: tunnelAuths(1, MaxStatusEntryLen+1)}, false},
		{"negative tunnel auth count", Status{TunnelAuth: []TunnelAuthCount{{ID: "tn", Key: -1}}}, false},
		{"tunnel auth count over", Status{TunnelAuth: []TunnelAuthCount{{ID: "tn", Secret: maxTunnelAuthCount + 1}}}, false},
		{"unhealthy entry at limit", Status{Unhealthy: entries(1, MaxStatusEntryLen)}, true},
		{"unhealthy entry over", Status{Unhealthy: entries(1, MaxStatusEntryLen+1)}, false},
		{"summary at limit", Status{Summary: summaryOf(MaxSummaryBytes)}, true},
		{"summary over", Status{Summary: summaryOf(MaxSummaryBytes + 1)}, false},
		{"summary not JSON", Status{Summary: json.RawMessage(`{"a":`)}, false},
	}
}

func TestHubReportLimits(t *testing.T) {
	for _, tt := range statusLimitCases() {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			st := tt.st
			st.EdgeID = "e"
			err := h.Report(context.Background(), st)
			if tt.ok {
				if err != nil || len(h.Edges()) != 1 {
					t.Fatalf("Report = %v, want it recorded", err)
				}
				return
			}
			if !errors.Is(err, errStatusLimit) || len(h.Edges()) != 0 {
				t.Fatalf("Report = %v, want a limit error and nothing recorded", err)
			}
			if len(err.Error()) > 200 {
				t.Fatalf("the error quotes the value: %d bytes", len(err.Error()))
			}
		})
	}
}

func TestHubReportTruncatesRevertReason(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	long := strings.Repeat("é", maxStatusError) // 2 bytes per rune
	mustReport(t, h, Status{EdgeID: "e", Reverted: &Revert{Reason: long}})
	r := h.Edges()[0].Reverted
	if r == nil || len(r.Reason) > maxStatusError || r.Reason == "" || !strings.HasPrefix(long, r.Reason) {
		t.Fatalf("Reason truncated badly: %+v", r)
	}
}

// Both endpoints that carry a status answer 400 for one over a limit, with
// a message that names the limit, and record nothing.
func TestHTTPStatusLimits(t *testing.T) {
	for _, path := range []string{PollPath, ReportPath} {
		for _, tt := range statusLimitCases() {
			if tt.ok || !json.Valid(tt.st.Summary) && len(tt.st.Summary) > 0 {
				continue // invalid JSON cannot travel inside a request body
			}
			t.Run(path+"/"+tt.name, func(t *testing.T) {
				h, srv := startHub(t, HubOptions{MaxWait: time.Millisecond}, nil)
				st := tt.st
				body, err := json.Marshal(reportRequest{EdgeID: "edge-1", Status: &st})
				if err != nil {
					t.Fatal(err)
				}
				resp := post(t, srv, path, "", string(body))
				msg, _ := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(msg), "limit") {
					t.Fatalf("status = %d %q, want 400 naming the limit", resp.StatusCode, msg)
				}
				if len(h.Edges()) != 0 {
					t.Fatal("rejected status recorded")
				}
			})
		}
	}
}

func TestHTTPHaveEpochBound(t *testing.T) {
	_, srv := startHub(t, HubOptions{MaxWait: time.Millisecond}, nil)
	for _, tt := range []struct {
		path string
		n    int
		want int
	}{
		{PollPath, edgeconfig.MaxEpochLen, http.StatusNoContent},
		{PollPath, edgeconfig.MaxEpochLen + 1, http.StatusBadRequest},
		{FeedPath, edgeconfig.MaxEpochLen, http.StatusNoContent},
		{FeedPath, edgeconfig.MaxEpochLen + 1, http.StatusBadRequest},
	} {
		body := `{"edge_id":"a","have":{"epoch":"` + strings.Repeat("e", tt.n) + `"}}`
		if resp := post(t, srv, tt.path, "", body); resp.StatusCode != tt.want {
			t.Errorf("%s with a have epoch of %d bytes: status %d, want %d", tt.path, tt.n, resp.StatusCode, tt.want)
		}
	}
}

func TestHubPublishRefusesOversizedEpoch(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 1, "a"))
	h.Publish(testConfig(strings.Repeat("e", edgeconfig.MaxEpochLen+1), 2, "b"))
	if c := h.Current(); c == nil || c.Rev != 1 {
		t.Fatalf("Current = %+v, want rev 1 kept", c)
	}
	h.Publish(testConfig(strings.Repeat("e", edgeconfig.MaxEpochLen), 1, "c")) // at the limit: a new epoch
	if c := h.Current(); c == nil || len(c.Epoch) != edgeconfig.MaxEpochLen {
		t.Fatal("a config with an epoch at the limit was not published")
	}
	// An epoch that is not valid UTF-8 would reach edges changed (and
	// could exceed the limit there): never published.
	h.Publish(testConfig(strings.Repeat("\xff", edgeconfig.MaxEpochLen/3), 1, "d"))
	if c := h.Current(); c == nil || len(c.Epoch) != edgeconfig.MaxEpochLen {
		t.Fatal("a config with an invalid UTF-8 epoch was published")
	}
}

func TestFeedEpochBound(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.PublishFeed(&Feed{Epoch: strings.Repeat("e", edgeconfig.MaxEpochLen+1), Seq: 1})
	if h.CurrentFeed() != nil {
		t.Fatal("feed with an oversized epoch published")
	}
	h.PublishFeed(&Feed{Epoch: strings.Repeat("e", edgeconfig.MaxEpochLen), Seq: 1})
	if h.CurrentFeed() == nil {
		t.Fatal("feed with an epoch at the limit not published")
	}
	h.PublishFeed(&Feed{Epoch: "e\xff", Seq: 1})
	if f := h.CurrentFeed(); f == nil || f.Epoch != strings.Repeat("e", edgeconfig.MaxEpochLen) {
		t.Fatal("feed with an invalid UTF-8 epoch published")
	}
}

// ---- report endpoint ------------------------------------------------------------------

// post POSTs body to path with the given Authorization header ("" for none).
func post(t *testing.T, srv *httptest.Server, path, auth, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	t.Cleanup(func() { drainClose(resp.Body) })
	return resp
}

func TestHTTPReportEndpoint(t *testing.T) {
	valid := `{"edge_id":"edge-1","status":{"applied":{"epoch":"e1","rev":3},"summary":{"n":1}}}`
	tests := []struct {
		name string
		opts HubOptions
		auth string
		body string
		want int
	}{
		{"recorded", HubOptions{}, "", valid, http.StatusNoContent},
		{"edge id filled in", HubOptions{}, "", `{"edge_id":"edge-1","status":{}}`, http.StatusNoContent},
		{"token valid", HubOptions{EdgeToken: testToken}, "Bearer " + testToken, valid, http.StatusNoContent},
		{"token missing", HubOptions{EdgeToken: testToken}, "", valid, http.StatusUnauthorized},
		{"token wrong", HubOptions{EdgeToken: testToken}, "Bearer nope", valid, http.StatusUnauthorized},
		{"per-edge authorized", HubOptions{Authorize: func(tok, id string) bool { return tok == "t1" && id == "edge-1" }}, "Bearer t1", valid, http.StatusNoContent},
		{"per-edge other edge", HubOptions{Authorize: func(tok, id string) bool { return tok == "t1" && id == "edge-2" }}, "Bearer t1", valid, http.StatusUnauthorized},
		{"no status", HubOptions{}, "", `{"edge_id":"edge-1"}`, http.StatusBadRequest},
		{"status of another edge", HubOptions{}, "", `{"edge_id":"edge-1","status":{"edge_id":"edge-2"}}`, http.StatusBadRequest},
		{"missing edge id", HubOptions{}, "", `{"status":{}}`, http.StatusBadRequest},
		{"malformed", HubOptions{}, "", `{`, http.StatusBadRequest},
		{"body too large", HubOptions{}, "", `{"edge_id":"edge-1","pad":"` + strings.Repeat("x", MaxRequestBody) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, srv := startHub(t, tt.opts, nil)
			resp := post(t, srv, ReportPath, tt.auth, tt.body)
			if resp.StatusCode != tt.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.want)
			}
			edges := h.Edges()
			if tt.want != http.StatusNoContent {
				if len(edges) != 0 {
					t.Fatal("rejected report recorded a status")
				}
				return
			}
			if len(edges) != 1 || edges[0].EdgeID != "edge-1" || !edges[0].Live {
				t.Fatalf("Edges() = %+v", edges)
			}
		})
	}

	t.Run("method", func(t *testing.T) {
		_, srv := startHub(t, HubOptions{}, nil)
		req, _ := http.NewRequest(http.MethodGet, srv.URL+ReportPath, nil)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drainClose(resp.Body)
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
			t.Fatalf("GET: %d, Allow %q", resp.StatusCode, resp.Header.Get("Allow"))
		}
	})

	t.Run("table full", func(t *testing.T) {
		h, srv := startHub(t, HubOptions{}, nil)
		for i := range MaxEdges {
			mustReport(t, h, Status{EdgeID: fmt.Sprintf("edge-%05d", i)})
		}
		if resp := post(t, srv, ReportPath, "", `{"edge_id":"late","status":{}}`); resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
	})

	t.Run("answers at once without a config", func(t *testing.T) {
		h, srv := startHub(t, HubOptions{MaxWait: time.Minute}, nil)
		h.Publish(testConfig("e1", 1, "a"))
		start := time.Now()
		resp := post(t, srv, ReportPath, "", valid)
		if resp.StatusCode != http.StatusNoContent || resp.ContentLength > 0 || time.Since(start) > 5*time.Second {
			t.Fatalf("status %d, length %d after %v", resp.StatusCode, resp.ContentLength, time.Since(start))
		}
	})
}

// ---- HTTPSource reports ---------------------------------------------------------------

// reportRecorder is a fake control plane that records the report-only
// requests it receives. hold, if set, blocks each one until it is closed.
type reportRecorder struct {
	mu      sync.Mutex
	reports []reportRequest
	polls   int
	hold    chan struct{}
	entered chan struct{} // receives once per report request, before hold
	status  int           // answer to report requests; default 204
}

func (rr *reportRecorder) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case ReportPath:
			var req reportRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode report: %v", err)
			}
			if rr.entered != nil {
				rr.entered <- struct{}{}
			}
			if rr.hold != nil {
				<-rr.hold
			}
			rr.mu.Lock()
			rr.reports = append(rr.reports, req)
			code := rr.status
			rr.mu.Unlock()
			if code == 0 {
				code = http.StatusNoContent
			}
			w.WriteHeader(code)
		case PollPath:
			rr.mu.Lock()
			rr.polls++
			rr.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}
}

// summaries returns the summaries of the recorded reports, in order ("-"
// for a report without one).
func (rr *reportRecorder) summaries() []string {
	rr.mu.Lock()
	defer rr.mu.Unlock()
	var out []string
	for _, r := range rr.reports {
		s := "-"
		if r.Status != nil && len(r.Status.Summary) > 0 {
			s = string(r.Status.Summary)
		}
		out = append(out, s)
	}
	return out
}

func sum(n int) json.RawMessage { return json.RawMessage(fmt.Sprintf(`{"interval":%d}`, n)) }

func TestHTTPSourceReportSendsNewSummaries(t *testing.T) {
	rr := &reportRecorder{}
	srv := fakeCP(t, rr.handler(t))
	src := newTestSource(t, srv, testToken, time.Second)
	ctx := context.Background()

	steps := []struct {
		st   Status
		want []string // summaries sent so far
	}{
		{Status{Applied: Version{Epoch: "e", Rev: 1}}, nil},                                         // no summary: polls only
		{Status{Applied: Version{Epoch: "e", Rev: 1}, Summary: sum(1)}, []string{`{"interval":1}`}}, // new summary: sent at once
		{Status{Applied: Version{Epoch: "e", Rev: 2}, Summary: sum(1)}, []string{`{"interval":1}`}}, // same summary: polls only
		{Status{Applied: Version{Epoch: "e", Rev: 2}, Summary: sum(2)}, []string{`{"interval":1}`, `{"interval":2}`}},
	}
	for i, s := range steps {
		if err := src.Report(ctx, s.st); err != nil {
			t.Fatalf("step %d: Report: %v", i, err)
		}
		if got := rr.summaries(); fmt.Sprint(got) != fmt.Sprint(s.want) {
			t.Fatalf("step %d: report requests %v, want %v", i, got, s.want)
		}
	}
	rr.mu.Lock()
	last := rr.reports[len(rr.reports)-1]
	rr.mu.Unlock()
	if last.EdgeID != "edge-1" || last.Status.EdgeID != "edge-1" || last.Status.Applied.Rev != 2 {
		t.Fatalf("last report request = %+v", last)
	}
	// Polls still carry the latest status.
	if src.status == nil || src.status.Applied.Rev != 2 || string(src.status.Summary) != `{"interval":2}` {
		t.Fatalf("stored status = %+v", src.status)
	}
}

// While a report request is in flight, Report queues the newest status
// with an unsent summary and returns at once; the request in flight sends
// it when it ends, and an older queued one is dropped.
func TestHTTPSourceReportOneInFlight(t *testing.T) {
	rr := &reportRecorder{hold: make(chan struct{}), entered: make(chan struct{}, 10)}
	srv := fakeCP(t, rr.handler(t))
	src := newTestSource(t, srv, "", time.Second)
	ctx := context.Background()

	first := async(func() (struct{}, error) { return struct{}{}, src.Report(ctx, Status{Summary: sum(1)}) })
	<-rr.entered
	for _, n := range []int{2, 3} {
		done := async(func() (struct{}, error) { return struct{}{}, src.Report(ctx, Status{Summary: sum(n)}) })
		if r := await(t, done, 5*time.Second); r.err != nil {
			t.Fatalf("queued Report %d: %v", n, r.err)
		}
	}
	assertPending(t, first) // still sending, and will send the queued status
	close(rr.hold)
	if r := await(t, first, 5*time.Second); r.err != nil {
		t.Fatalf("first Report: %v", r.err)
	}
	want := []string{`{"interval":1}`, `{"interval":3}`}
	if got := rr.summaries(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("report requests %v, want %v", got, want)
	}
}

// A report request bounded by an expired context fails without blocking,
// and the status is retried by the next Report of an unsent summary.
func TestHTTPSourceReportRetriesFailedStatus(t *testing.T) {
	rr := &reportRecorder{status: http.StatusInternalServerError}
	srv := fakeCP(t, rr.handler(t))
	src := newTestSource(t, srv, "", time.Second)

	if err := src.Report(context.Background(), Status{Summary: sum(1)}); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("Report against a failing server = %v, want the 500", err)
	}
	rr.mu.Lock()
	rr.status = 0
	rr.mu.Unlock()
	// The edge reports the same summary again (a state report): it was not
	// delivered, so it is sent now.
	if err := src.Report(context.Background(), Status{Summary: sum(1), Applied: Version{Epoch: "e", Rev: 2}}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if got := rr.summaries(); len(got) != 2 || got[1] != `{"interval":1}` {
		t.Fatalf("report requests %v", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := src.Report(ctx, Status{Summary: sum(2)}); !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("Report with a done context = %v after %v", err, time.Since(start))
	}
	if err := src.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if got := rr.summaries(); got[len(got)-1] != `{"interval":2}` {
		t.Fatalf("Flush did not send the failed status: %v", got)
	}
}

func TestHTTPSourceFlush(t *testing.T) {
	t.Run("nothing reported", func(t *testing.T) {
		rr := &reportRecorder{}
		src := newTestSource(t, fakeCP(t, rr.handler(t)), "", time.Second)
		if err := src.Flush(context.Background()); err != nil || len(rr.summaries()) != 0 {
			t.Fatalf("Flush = %v, requests %v", err, rr.summaries())
		}
	})
	t.Run("sends the stored status once", func(t *testing.T) {
		rr := &reportRecorder{}
		src := newTestSource(t, fakeCP(t, rr.handler(t)), "", time.Second)
		if err := src.Report(context.Background(), Status{Applied: Version{Epoch: "e", Rev: 7}}); err != nil {
			t.Fatal(err)
		}
		if len(rr.summaries()) != 0 {
			t.Fatal("a status without a summary was sent by Report")
		}
		for range 2 {
			if err := src.Flush(context.Background()); err != nil {
				t.Fatalf("Flush: %v", err)
			}
		}
		rr.mu.Lock()
		defer rr.mu.Unlock()
		if len(rr.reports) != 1 || rr.reports[0].Status.Applied.Rev != 7 {
			t.Fatalf("report requests = %+v, want the stored status once", rr.reports)
		}
	})
	t.Run("nothing left after Report delivered it", func(t *testing.T) {
		rr := &reportRecorder{}
		src := newTestSource(t, fakeCP(t, rr.handler(t)), "", time.Second)
		if err := src.Report(context.Background(), Status{Summary: sum(1)}); err != nil {
			t.Fatal(err)
		}
		if err := src.Flush(context.Background()); err != nil || len(rr.summaries()) != 1 {
			t.Fatalf("Flush = %v, requests %v", err, rr.summaries())
		}
	})
	t.Run("waits for the request in flight", func(t *testing.T) {
		rr := &reportRecorder{hold: make(chan struct{}), entered: make(chan struct{}, 10)}
		src := newTestSource(t, fakeCP(t, rr.handler(t)), "", time.Second)
		first := async(func() (struct{}, error) { return struct{}{}, src.Report(context.Background(), Status{Summary: sum(1)}) })
		<-rr.entered
		// A later status with the summary in flight is only stored...
		if err := src.Report(context.Background(), Status{Summary: sum(1), Applied: Version{Epoch: "e", Rev: 9}}); err != nil {
			t.Fatal(err)
		}
		// ...and Flush, bounded by its context, gives up while the first
		// request is held.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		if err := src.Flush(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Flush while held = %v, want the deadline", err)
		}
		flushed := async(func() (struct{}, error) { return struct{}{}, src.Flush(context.Background()) })
		assertPending(t, flushed)
		close(rr.hold)
		for _, ch := range []<-chan result[struct{}]{first, flushed} {
			if r := await(t, ch, 5*time.Second); r.err != nil {
				t.Fatal(r.err)
			}
		}
		rr.mu.Lock()
		defer rr.mu.Unlock()
		if len(rr.reports) != 2 || rr.reports[1].Status.Applied.Rev != 9 {
			t.Fatalf("report requests = %+v, want the first and then the latest status", rr.reports)
		}
	})
}

// Against a control plane without the report endpoint the source falls
// back to polls: the first attempt reports the problem, later Reports make
// none (for noReportRetry); Flush, at shutdown, still tries once.
func TestHTTPSourceReportWithoutEndpoint(t *testing.T) {
	var reports, polls int
	var mu sync.Mutex
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == PollPath {
			polls++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		reports++
		http.NotFound(w, r)
	})
	src := newTestSource(t, srv, "", time.Second)
	if err := src.Report(context.Background(), Status{Summary: sum(1)}); !errors.Is(err, errNoReportEndpoint) {
		t.Fatalf("first Report = %v, want errNoReportEndpoint", err)
	}
	if err := src.Report(context.Background(), Status{Summary: sum(2)}); err != nil {
		t.Fatalf("second Report = %v, want the poll fallback", err)
	}
	mu.Lock()
	if reports != 1 {
		t.Fatalf("%d report requests, want 1", reports)
	}
	mu.Unlock()
	if err := src.Flush(context.Background()); !errors.Is(err, errNoReportEndpoint) {
		t.Fatalf("Flush = %v, want errNoReportEndpoint", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reports != 2 {
		t.Fatalf("%d report requests, want 2 (Flush tries once)", reports)
	}
	if src.status == nil || string(src.status.Summary) != `{"interval":2}` {
		t.Fatal("the latest status is not kept for the polls")
	}
}

// A 404 suspends report requests for a while only: the endpoint may come
// back (a control plane upgraded after its edges, a replica answering 404
// during a rolling upgrade). Flush tries while suspended, and a delivered
// report ends the suspension.
func TestHTTPSourceReportEndpointComesBack(t *testing.T) {
	var mu sync.Mutex
	var reports []string // summaries of the report requests, in order
	notFound := map[int]bool{1: true, 4: true}
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != ReportPath {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req reportRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode report: %v", err)
		}
		mu.Lock()
		reports = append(reports, string(req.Status.Summary))
		n := len(reports)
		mu.Unlock()
		if notFound[n] {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	src := newTestSource(t, srv, "", time.Second)
	var clock atomic.Int64
	clock.Store(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	src.now = func() time.Time { return time.Unix(0, clock.Load()) }
	ctx := context.Background()
	sent := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(reports)
	}

	steps := []struct {
		name    string
		advance time.Duration
		do      func() error
		wantErr error
		want    int // report requests made so far
	}{
		{"first report: 404", 0, func() error { return src.Report(ctx, Status{Summary: sum(1)}) }, errNoReportEndpoint, 1},
		{"suspended: polls only", 0, func() error { return src.Report(ctx, Status{Summary: sum(2)}) }, nil, 1},
		{"flush tries anyway", 0, func() error { return src.Flush(ctx) }, nil, 2},
		{"delivered: resumed", 0, func() error { return src.Report(ctx, Status{Summary: sum(3)}) }, nil, 3},
		{"another 404", 0, func() error { return src.Report(ctx, Status{Summary: sum(4)}) }, errNoReportEndpoint, 4},
		{"suspended again", 0, func() error { return src.Report(ctx, Status{Summary: sum(5)}) }, nil, 4},
		{"just before the retry", noReportRetry - time.Nanosecond, func() error { return src.Report(ctx, Status{Summary: sum(6)}) }, nil, 4},
		{"retry", time.Nanosecond, func() error { return src.Report(ctx, Status{Summary: sum(7)}) }, nil, 5},
	}
	for _, st := range steps {
		clock.Add(int64(st.advance))
		if err := st.do(); !errors.Is(err, st.wantErr) {
			t.Fatalf("%s: %v, want %v", st.name, err, st.wantErr)
		}
		if got := sent(); len(got) != st.want {
			t.Fatalf("%s: %d report requests %v, want %d", st.name, len(got), got, st.want)
		}
	}
	want := []string{`{"interval":1}`, `{"interval":2}`, `{"interval":3}`, `{"interval":4}`, `{"interval":7}`}
	if got := sent(); !slices.Equal(got, want) {
		t.Fatalf("report requests %v, want %v", got, want)
	}
}

// End to end against a real Hub: a report reaches Edges() without any poll,
// and the hub's limits apply to it.
func TestHTTPSourceReportReachesHub(t *testing.T) {
	h, srv := startHub(t, HubOptions{EdgeToken: testToken}, nil)
	src := newTestSource(t, srv, testToken, time.Minute)
	if err := src.Report(context.Background(), Status{Applied: Version{Epoch: "e1", Rev: 4}, Summary: sum(1)}); err != nil {
		t.Fatalf("Report: %v", err)
	}
	edges := h.Edges()
	if len(edges) != 1 || edges[0].Applied.Rev != 4 || string(edges[0].Summary) != `{"interval":1}` {
		t.Fatalf("Edges() = %+v", edges)
	}
	err := src.Report(context.Background(), Status{Cohort: strings.Repeat("c", MaxCohortLen+1), Summary: sum(2)})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("Report over a limit = %v, want the hub's 400", err)
	}
	if string(h.Edges()[0].Summary) != `{"interval":1}` {
		t.Fatal("rejected status recorded")
	}

	bad := newTestSource(t, srv, "wrong", time.Minute)
	if err := bad.Report(context.Background(), Status{Summary: sum(3)}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("Report with a wrong token = %v, want 401", err)
	}
}
