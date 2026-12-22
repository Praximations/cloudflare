package configsync

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestTunnelEdges(t *testing.T) {
	h, clock := newTestHub(HubOptions{LiveWindow: time.Minute})
	report := func(st Status) {
		t.Helper()
		if err := h.Report(context.Background(), st); err != nil {
			t.Fatal(err)
		}
	}
	report(Status{EdgeID: "gone", Tunnels: []string{"tn_a"}, TunnelAuth: []TunnelAuthCount{{ID: "tn_a", Secret: 9}}})
	clock.Advance(2 * time.Minute)
	v := Version{Epoch: "e", Rev: 7}
	// An edge that does not sort its list (it is untrusted input).
	report(Status{EdgeID: "e2", Applied: v, Tunnels: []string{"tn_b", "tn_a", "tn_c"},
		TunnelAuth: []TunnelAuthCount{{ID: "tn_c", Key: 1}, {ID: "tn_b", Secret: 2}, {ID: "tn_a", SecretPrevious: 3}}})
	report(Status{EdgeID: "e1", Tunnels: []string{"tn_a"}}) // a former edge
	report(Status{EdgeID: "e3", Tunnels: []string{"tn_b"}, TunnelAuth: []TunnelAuthCount{{ID: "tn_b", Key: 1}}})

	// e3 has no connection of tn_a: it is listed all the same, because it
	// may be refusing the tunnel's connectors.
	want := []TunnelEdge{
		{EdgeID: "e1", Connected: true},
		{EdgeID: "e2", Applied: v, Connected: true, Counts: TunnelAuthCount{ID: "tn_a", SecretPrevious: 3}, Counted: true},
		{EdgeID: "e3"},
	}
	if got := h.TunnelEdges("tn_a"); !slices.Equal(got, want) {
		t.Errorf("tn_a: %+v, want %+v", got, want)
	}
	if got := h.TunnelEdges("tn_x"); !slices.Equal(got, []TunnelEdge{{EdgeID: "e1"}, {EdgeID: "e2", Applied: v}, {EdgeID: "e3"}}) {
		t.Errorf("tn_x: %+v", got)
	}
	// The status listings that run often do without it; Edges has it, and
	// shares no memory.
	for _, e := range h.EdgesWithoutSummary() {
		if e.TunnelAuth != nil {
			t.Errorf("EdgesWithoutSummary copies tunnel_auth of %s", e.EdgeID)
		}
	}
	h.Edges()[1].TunnelAuth[0].SecretPrevious = 99
	if got := h.TunnelEdges("tn_a"); !slices.Equal(got, want) {
		t.Errorf("Edges shares memory with the hub: %+v", got)
	}
}

// TestStatusWithoutTunnelAuthUnchanged: a status that has no tunnel
// connections encodes as before the field existed.
func TestStatusWithoutTunnelAuthUnchanged(t *testing.T) {
	b, err := json.Marshal(Status{EdgeID: "e1"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["tunnel_auth"]; ok {
		t.Errorf("%s", b)
	}
}

func BenchmarkTunnelEdges(b *testing.B) {
	h := NewHub(HubOptions{})
	var tunnels []string
	var auth []TunnelAuthCount
	for i := range 1000 {
		id := fmt.Sprintf("tn_%020d", i)
		tunnels, auth = append(tunnels, id), append(auth, TunnelAuthCount{ID: id, Secret: 4})
	}
	for i := range 1000 {
		if err := h.Report(context.Background(), Status{EdgeID: fmt.Sprint("e", i), Tunnels: tunnels, TunnelAuth: auth}); err != nil {
			b.Fatal(err)
		}
	}
	for b.Loop() {
		if len(h.TunnelEdges("tn_00000000000000000500")) != 1000 {
			b.Fatal("edges")
		}
	}
}
