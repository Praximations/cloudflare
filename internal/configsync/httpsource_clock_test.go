package configsync

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"
)

// HTTPSourceOptions.Now is the edge's clock: every poll and report-only
// request is stamped with it (pollRequest.Sent), so that the control plane
// sees a skewed edge's offset, and LastContact is on it, as the edge that
// compares it with that clock needs. nil means time.Now.
func TestHTTPSourceClockOption(t *testing.T) {
	var (
		mu    sync.Mutex
		polls []pollRequest
		reps  []reportRequest
	)
	srv := fakeCP(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case PollPath:
			var p pollRequest
			_ = json.NewDecoder(r.Body).Decode(&p)
			polls = append(polls, p)
		case ReportPath:
			var p reportRequest
			_ = json.NewDecoder(r.Body).Decode(&p)
			reps = append(reps, p)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// One exchange of each kind: a report-only request (a status with a
	// new summary) and one empty long poll.
	exchange := func(t *testing.T, src *HTTPSource) (poll pollRequest, rep reportRequest) {
		t.Helper()
		mu.Lock()
		polls, reps = nil, nil
		mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := src.Report(ctx, Status{EdgeID: "edge-1", Summary: json.RawMessage(`{"n":1}`)}); err != nil {
			t.Fatalf("Report: %v", err)
		}
		if err := src.Flush(ctx); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		if _, err := src.poll(ctx, Version{Epoch: "e", Rev: 1}); err != nil {
			t.Fatalf("poll: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(polls) != 1 || len(reps) != 1 {
			t.Fatalf("%d polls and %d report-only requests, want 1 and 1", len(polls), len(reps))
		}
		return polls[0], reps[0]
	}

	t.Run("edge clock", func(t *testing.T) {
		// Two minutes behind, in a zone of its own, with a monotonic
		// reading: the stamp is the wall time, in UTC, without it.
		const lag = 2 * time.Minute
		zone := time.FixedZone("edge", -5*3600)
		var cmu sync.Mutex
		var last time.Time
		clock := func() time.Time {
			cmu.Lock()
			defer cmu.Unlock()
			last = time.Now().Add(-lag).In(zone)
			return last
		}
		lastRead := func() time.Time {
			cmu.Lock()
			defer cmu.Unlock()
			return last
		}
		src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Client: srv.Client(), Wait: time.Second, Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		before := time.Now()
		poll, rep := exchange(t, src)
		after := time.Now()
		for name, sent := range map[string]time.Time{"poll": poll.Sent, "report-only request": rep.Sent} {
			if sent.Before(before.Add(-lag)) || sent.After(after.Add(-lag)) {
				t.Errorf("%s stamped %s; want the edge's clock, between %s and %s", name, sent, before.Add(-lag).UTC(), after.Add(-lag).UTC())
			}
			if sent.Location() != time.UTC {
				t.Errorf("%s stamped in %s, want UTC", name, sent.Location())
			}
		}
		// The poll succeeded at the clock's last reading (the stamp is
		// read before the request is sent, the contact after its answer).
		if c := src.LastContact(); !c.Equal(lastRead()) || c.After(after.Add(-lag)) || c.Before(poll.Sent) {
			t.Errorf("LastContact %s; want the edge's clock as the poll succeeded (%s), not the real clock", c, lastRead())
		}
	})

	t.Run("default", func(t *testing.T) {
		src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Client: srv.Client(), Wait: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		before := time.Now().Round(0)
		poll, rep := exchange(t, src)
		after := time.Now().Round(0)
		for name, sent := range map[string]time.Time{"poll": poll.Sent, "report-only request": rep.Sent, "contact": src.LastContact()} {
			if sent.Before(before) || sent.After(after) {
				t.Errorf("%s at %s; want time.Now, between %s and %s", name, sent, before, after)
			}
		}
	})
}
