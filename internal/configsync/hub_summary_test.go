package configsync

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// summaryJSON returns a valid JSON value of exactly n bytes (n >= 2).
func summaryJSON(n int) []byte {
	return []byte(`"` + strings.Repeat("x", n-2) + `"`)
}

// TestHubEdgesWithoutSummary checks that EdgesWithoutSummary is Edges
// without the telemetry summaries: every other field, the summary-drop
// counter included, is the same, and the result shares no memory with the
// Hub.
func TestHubEdgesWithoutSummary(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 3, "a"))
	for i, id := range []string{"edge-b", "edge-a"} {
		st := applied(id, "e1", 3)
		st.Summary = summaryJSON(1024)
		st.SummaryDropped = uint64(i + 1)
		st.Labels = map[string]string{"region": "eu"}
		st.Alarms = []string{"stale"}
		mustReport(t, h, st)
	}
	full, lite := h.Edges(), h.EdgesWithoutSummary()
	if len(full) != 2 || len(lite) != 2 {
		t.Fatalf("Edges %d, EdgesWithoutSummary %d, want 2 each", len(full), len(lite))
	}
	for i := range full {
		if len(full[i].Summary) != 1024 {
			t.Fatalf("Edges()[%d].Summary has %d bytes, want 1024", i, len(full[i].Summary))
		}
		if lite[i].Summary != nil {
			t.Fatalf("EdgesWithoutSummary()[%d] carries a summary", i)
		}
		want := full[i]
		want.Summary = nil
		if !reflect.DeepEqual(lite[i], want) {
			t.Fatalf("EdgesWithoutSummary()[%d] = %+v, want %+v", i, lite[i], want)
		}
	}
	if lite[0].SummaryDropped == 0 {
		t.Fatal("the summary-drop counter was dropped with the summary")
	}
	// A private copy: changing it changes nothing in the Hub.
	lite[0].Labels["region"] = "changed"
	lite[0].Alarms[0] = "changed"
	if again := h.EdgesWithoutSummary(); again[0].Labels["region"] != "eu" || again[0].Alarms[0] != "stale" {
		t.Fatal("EdgesWithoutSummary shares memory with the Hub")
	}
	// The Hub keeps the summaries for the callers that read them.
	if again := h.Edges(); len(again[0].Summary) != 1024 {
		t.Fatal("EdgesWithoutSummary dropped the Hub's own summary")
	}
}

// BenchmarkHubEdges compares Edges with EdgesWithoutSummary on a fleet of
// 10,000 edges, each with a telemetry summary of 4 KiB (edges send up to
// MaxSummaryBytes, 64 KiB: the copy Edges makes grows linearly with it,
// to about 640 MiB per call at that bound). Run with -benchmem: B/op is
// the point.
func BenchmarkHubEdges(b *testing.B) {
	const edges, summary = 10000, 4 << 10
	h := NewHub(HubOptions{Logger: quietLogger()})
	h.Publish(testConfig("e1", 1, "a"))
	sum := summaryJSON(summary)
	for i := range edges {
		st := applied(fmt.Sprintf("edge-%05d", i), "e1", 1)
		st.Summary = sum
		if err := h.Report(context.Background(), st); err != nil {
			b.Fatal(err)
		}
	}
	for _, bc := range []struct {
		name string
		fn   func() []EdgeState
	}{
		{"with-summary", h.Edges},
		{"without-summary", h.EdgesWithoutSummary},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if got := bc.fn(); len(got) != edges {
					b.Fatalf("%d edges, want %d", len(got), edges)
				}
			}
		})
	}
}
