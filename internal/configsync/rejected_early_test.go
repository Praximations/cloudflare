package configsync

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A refusal that an edge reported before the revision was published is not
// one of that revision: whoever can answer in place of the control plane names
// any number. Every other refusal ends a wait at once.
func TestHubRejectedEarly(t *testing.T) {
	const unsigned = "no signature"
	refuses := func(rev uint64, why string) func(*testing.T, *Hub) {
		return func(t *testing.T, h *Hub) {
			t.Helper()
			st := applied("a", "e1", 4)
			st.Rejected, st.Error = &Version{Epoch: "e1", Rev: rev}, why
			mustReport(t, h, st)
		}
	}
	publish := func(rev uint64) func(*testing.T, *Hub) {
		return func(_ *testing.T, h *Hub) { h.Publish(testConfig("e1", rev, "x")) }
	}
	runs4 := func(t *testing.T, h *Hub) { mustReport(t, h, applied("a", "e1", 4)) }
	before := func(epoch string, rev uint64) func(*testing.T, *Hub) {
		return func(_ *testing.T, h *Hub) { h.PublishedBefore(epoch, rev) }
	}
	type steps []func(*testing.T, *Hub)
	for name, tt := range map[string]struct {
		steps steps
		early bool
	}{
		"the next number":              {steps{publish(4), refuses(5, unsigned), publish(5)}, true},
		"told again after the publish": {steps{publish(4), refuses(5, unsigned), publish(5), refuses(5, unsigned)}, true},
		"far ahead":                    {steps{publish(4), refuses(1<<60, unsigned), publish(5)}, true},
		"after a restart":              {steps{before("e1", 4), refuses(5, unsigned), publish(4), publish(5)}, true},

		"after the publish":                    {steps{publish(4), publish(5), refuses(5, unsigned)}, false},
		"of a later one":                       {steps{publish(4), publish(5), publish(7), refuses(7, unsigned)}, false},
		"for another reason":                   {steps{publish(4), refuses(5, unsigned), publish(5), refuses(5, "cert parse error")}, false},
		"again, after a report without it":     {steps{publish(4), refuses(5, unsigned), runs4, publish(5), refuses(5, unsigned)}, false},
		"another one, then it again":           {steps{publish(4), refuses(5, unsigned), refuses(6, unsigned), publish(5), refuses(5, unsigned)}, false},
		"of an earlier process":                {steps{before("e1", 5), refuses(5, unsigned), publish(5)}, false},
		"of an earlier process, mid rollout":   {steps{before("e1", 5), publish(4), refuses(5, unsigned), publish(5)}, false},
		"nobody says what was published":       {steps{refuses(5, unsigned), publish(5)}, false},
		"of an earlier process, another epoch": {steps{before("e0", 9), refuses(5, unsigned), publish(5)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			for _, step := range tt.steps {
				step(t, h)
			}
			if got := h.Edges()[0]; got.RejectedEarly != tt.early || got.Rejected == nil {
				t.Errorf("RejectedEarly = %t, want %t (rejected %v)", got.RejectedEarly, tt.early, got.Rejected)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			err := h.WaitApplied(ctx, 5)
			if re := (*RejectedError)(nil); tt.early != errors.Is(err, context.DeadlineExceeded) || tt.early == errors.As(err, &re) {
				t.Errorf("WaitApplied(5) = %v; is the refusal early: %t", err, tt.early)
			}
			mustReport(t, h, applied("a", "e1", 5))
			if err := h.WaitApplied(context.Background(), 5); err != nil || h.Edges()[0].RejectedEarly {
				t.Errorf("once it runs 5: WaitApplied = %v, RejectedEarly = %t", err, h.Edges()[0].RejectedEarly)
			}
		})
	}
}
