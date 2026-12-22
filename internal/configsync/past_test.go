package configsync

import (
	"context"
	"testing"
	"time"
)

// TestHubLastBefore: the Hub remembers which configs an edge ran and until
// when, also those between two looks at Edges and those from before an
// absence, for a bounded number of changes per edge.
func TestHubLastBefore(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	h := NewHub(HubOptions{Now: func() time.Time { return now }, LiveWindow: time.Minute})
	report := func(edge, epoch string, rev uint64) {
		t.Helper()
		now = now.Add(time.Second)
		if err := h.Report(context.Background(), Status{EdgeID: edge, Applied: Version{Epoch: epoch, Rev: rev}}); err != nil {
			t.Fatal(err)
		}
	}
	want := func(rev uint64, edge string, until time.Time) {
		t.Helper()
		if id, at := h.LastBefore(Version{Epoch: "e1", Rev: rev}); id != edge || !at.Equal(until) {
			t.Fatalf("before revision %d: %q until %v, want %q until %v", rev, id, at, edge, until)
		}
	}
	report("a", "", 0) // no config yet: nothing it ran
	report("a", "e1", 5)
	report("a", "e1", 5)
	want(9, "", time.Time{}) // it still runs what it ran
	report("a", "e1", 6)
	first := now
	want(6, "a", first)
	want(5, "", time.Time{}) // revision 5 is not older than 5

	// Away for longer than the live window, back with a newer config: it ran
	// revision 6 until then.
	now = now.Add(time.Hour)
	report("a", "e1", 7)
	back := now
	want(7, "a", back)
	want(6, "a", first)

	// Another edge, with another store's config.
	report("b", "e0", 100)
	report("b", "e1", 7)
	want(6, "b", now)
	want(7, "b", now)

	// Bounded: the oldest changes go first.
	for rev := range uint64(maxPastVersions) {
		report("a", "e1", 8+rev)
	}
	want(9, "a", now.Add(-(maxPastVersions-2)*time.Second))
	h.mu.Lock()
	n := len(h.edges["a"].past)
	h.mu.Unlock()
	if n != maxPastVersions {
		t.Fatalf("%d configs remembered, want %d", n, maxPastVersions)
	}
}
