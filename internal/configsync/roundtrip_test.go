package configsync

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// stubSource returns a fixed result from Next and records reports.
type stubSource struct {
	cfg      *edgeconfig.Config
	err      error
	reported []Status
}

func (s *stubSource) Next(context.Context, Version) (*edgeconfig.Config, error) { return s.cfg, s.err }

func (s *stubSource) Report(_ context.Context, st Status) error {
	s.reported = append(s.reported, st)
	return nil
}

func TestRoundTripHub(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	c := testConfig("e1", 1, "a")
	h.Publish(c)
	src := RoundTrip(h)

	got, err := src.Next(context.Background(), Version{})
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if got == c || !reflect.DeepEqual(got, c) {
		t.Fatal("RoundTrip must return an equal copy, not the original")
	}
	got.Zones[0].Name = "mutated.example"
	if c.Zones[0].Name != "example.com" {
		t.Fatal("copy shares memory with the published config")
	}

	if err := src.Report(context.Background(), applied("edge-1", "e1", 1)); err != nil {
		t.Fatalf("Report: %v", err)
	}
	if edges := h.Edges(); len(edges) != 1 || edges[0].Applied.Rev != 1 {
		t.Fatalf("Report did not reach the Hub: %+v", edges)
	}
}

func TestRoundTripErrors(t *testing.T) {
	sourceErr := errors.New("control plane unreachable")
	future := testConfig("e1", 1, "a")
	future.Schema = edgeconfig.SchemaVersion + 1
	tampered := testConfig("e1", 1, "a")
	tampered.Certs = nil
	unencodable := testConfig("e1", 1, "a")
	unencodable.Generated = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)

	tests := []struct {
		name  string
		stub  *stubSource
		check func(error) bool
	}{
		{"source error", &stubSource{err: sourceErr}, func(err error) bool { return errors.Is(err, sourceErr) }},
		{"future schema", &stubSource{cfg: future}, func(err error) bool {
			var se *edgeconfig.SchemaError
			return errors.As(err, &se)
		}},
		{"digest mismatch", &stubSource{cfg: tampered}, func(err error) bool { return strings.Contains(err.Error(), "digest") }},
		{"unencodable", &stubSource{cfg: unencodable}, func(err error) bool { return strings.Contains(err.Error(), "encode") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RoundTrip(tt.stub).Next(context.Background(), Version{})
			if err == nil || got != nil || !tt.check(err) {
				t.Fatalf("Next = %v, %v", got, err)
			}
		})
	}
}

func TestRoundTripReportPassesThrough(t *testing.T) {
	stub := &stubSource{}
	st := Status{EdgeID: "e", Error: "x"}
	if err := RoundTrip(stub).Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if len(stub.reported) != 1 || stub.reported[0].EdgeID != "e" {
		t.Fatalf("reported = %+v", stub.reported)
	}
}
