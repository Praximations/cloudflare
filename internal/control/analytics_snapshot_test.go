package control

import (
	"context"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// snapshotState is what collect remembers per analytics: the Reported of
// the last summary of each edge a pass read, and the Seq last given.
type snapshotState struct {
	seen map[string]time.Time
	seq  uint64
}

var snapshots = struct {
	sync.Mutex
	m map[*analytics]*snapshotState
}{m: make(map[*analytics]*snapshotState)}

// collect runs a pass over a snapshot of the edges' statuses (as Hub.Edges
// returns them) at now: the summary of each live edge whose report changed
// since the previous snapshot pass is handed to the pass, as
// Hub.SummariesSince would hand it. Tests drive passes with it; edges the
// pass did not reach (ctx ended) are offered again by the next call.
func (a *analytics) collect(ctx context.Context, edges []configsync.EdgeState, now time.Time) {
	snapshots.Lock()
	st := snapshots.m[a]
	if st == nil {
		st = &snapshotState{seen: make(map[string]time.Time)}
		snapshots.m[a] = st
	}
	live := make(map[string]bool, len(edges))
	var batch configsync.SummaryBatch
	for i := range edges {
		e := &edges[i]
		if !e.Live {
			continue
		}
		live[e.EdgeID] = true
		if last, ok := st.seen[e.EdgeID]; len(e.Summary) == 0 || (ok && last.Equal(e.Reported)) {
			continue
		}
		st.seq++
		batch.Summaries = append(batch.Summaries, configsync.EdgeSummary{EdgeID: e.EdgeID, Reported: e.Reported, Summary: e.Summary, Seq: st.seq})
	}
	batch.Cursor = st.seq
	snapshots.Unlock()

	a.passMu.Lock()
	upTo := a.passLocked(ctx, live, batch, now, 0)
	a.passMu.Unlock()

	snapshots.Lock()
	defer snapshots.Unlock()
	for _, s := range batch.Summaries {
		if s.Seq <= upTo {
			st.seen[s.EdgeID] = s.Reported
		}
	}
}
