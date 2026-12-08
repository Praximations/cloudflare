package replay

import (
	"bytes"
	stdlog "log"
	"log/slog"
	"strings"
	"testing"
)

// TestWithDefaultLoggerRestoresStdLog: swapping slog's default logger for
// a scenario must leave the standard log package as it was (slog.SetDefault
// with a non-default handler redirects log's output and clears its flags,
// and restoring the previous default does not undo that).
func TestWithDefaultLoggerRestoresStdLog(t *testing.T) {
	w, flags := stdlog.Writer(), stdlog.Flags()
	var buf bytes.Buffer
	got := withDefaultLogger(slog.New(slog.NewTextHandler(&buf, nil)), func() int {
		slog.Info("inside")
		return 7
	})
	if got != 7 {
		t.Fatalf("withDefaultLogger returned %d, want 7", got)
	}
	if !strings.Contains(buf.String(), "inside") {
		t.Errorf("the default logger was not swapped: buffer %q", buf.String())
	}
	if stdlog.Writer() != w || stdlog.Flags() != flags {
		t.Errorf("log package not restored: writer %T flags %d, want %T flags %d", stdlog.Writer(), stdlog.Flags(), w, flags)
	}
}

// TestGapMessage: the GAP skip message lists the failed hard checks (not
// the soft ones) and the root cause the scenario recorded.
func TestGapMessage(t *testing.T) {
	var r Result
	r.Check("held", "held", false, "phase %s", "rolling")
	r.Check("fine", "x", true, "ok")
	r.Soft("soft", "y", false, "no")
	r.GapCause("guard.go:%d sums every list", 117)
	msg := gapMessage(r.Failed(), r.gapCauses())
	for _, want := range []string{"GAP: held: measured phase rolling, want held", "Root cause: guard.go:117 sums every list"} {
		if !strings.Contains(msg, want) {
			t.Errorf("gap message %q lacks %q", msg, want)
		}
	}
	for _, not := range []string{"fine", "soft"} {
		if strings.Contains(msg, not) {
			t.Errorf("gap message %q names the passing or soft check %q", msg, not)
		}
	}
}

func TestEdgeShare(t *testing.T) {
	for _, tc := range []struct {
		bad   uint64
		total int
		want  float64
	}{
		{0, 0, 0},
		{0, 10, 0},
		{2, 10, 0.2},
		{3, 2, 1}, // a bad answer whose sample started before the window
		{1, 0, 1},
	} {
		if got := edgeShare(tc.bad, tc.total); got != tc.want {
			t.Errorf("edgeShare(%d, %d) = %v, want %v", tc.bad, tc.total, got, tc.want)
		}
	}
}

func TestHaltLayer(t *testing.T) {
	for reason, want := range map[string]string{
		"rejected by edge-0: watchdog: 1 recovered panic(s)": "the edge's own report (watchdog revert or rejection)",
		"panics on edge-0: 1":                                "the control plane's panic gate",
		"5xx ratio 0.5000 on candidate vs 0.0000 on control": "the control plane's 5xx gate",
		"apply timeout edge-1":                               "the control plane's apply timeout",
		"":                                                   "not halted",
		"aborted":                                            "other",
	} {
		if got := haltLayer(reason); got != want {
			t.Errorf("haltLayer(%q) = %q, want %q", reason, got, want)
		}
	}
}
