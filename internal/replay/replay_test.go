package replay

import (
	"testing"

	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestMain fails the run if goroutines leak (testenv.Main).
func TestMain(m *testing.M) { testenv.Main(m) }

// scenarios are the replays, in report order. Each runs as a subtest of
// TestReplay named by its ID.
var scenarios = []struct {
	sc Scenario
	fn func(t *testing.T, res *Result)
}{
	{scR1, testR1},
	{scR1b, testR1b},
	{scR2, testR2},
	{scR2b, testR2b},
	{scR2c, testR2c},
	{scR3a, testR3a},
	{scR3b, testR3b},
	{scR3c, testR3c},
	{scR4, testR4},
	{scR4b, testR4b},
	{scR5, testR5},
	{scR6, testR6},
	{scR7, testR7},
	{scR8a, testR8a},
	{scR8b, testR8b},
	{scR9, testR9},
}

// TestReplay replays the fault classes of past incidents (see the package
// documentation and docs/research/replay-results.md) and writes the report
// table to the test log and, with REPLAY_REPORT=path, to that file. A
// scenario whose protection does not hold is skipped with "GAP: ..." and
// reported as FAIL.
func TestReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("the incident replays take about two minutes")
	}
	var rep Report
	for _, s := range scenarios {
		t.Run(s.sc.ID, func(t *testing.T) { rep.Run(t, s.sc, s.fn) })
	}
	rep.Write(t)
}
