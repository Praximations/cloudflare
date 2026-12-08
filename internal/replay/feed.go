package replay

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Feed is an in-memory observed-state feed (contract C4) for edge
// Options.Feed: a test sets which nodes are down, when the feed was
// generated and how long it stays fresh. Safe for concurrent use; one Feed
// may serve many edges.
type Feed struct {
	mu   sync.Mutex
	cur  *configsync.Feed
	wake chan struct{}
}

// NewFeed returns a feed with nothing published yet.
func NewFeed() *Feed { return &Feed{wake: make(chan struct{})} }

// Set publishes a new feed (sequence number + 1) marking down nodes down.
func (f *Feed) Set(down []string, generated time.Time, maxStale time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var seq uint64 = 1
	if f.cur != nil {
		seq = f.cur.Seq + 1
	}
	d := slices.Clone(down)
	slices.Sort(d)
	f.cur = &configsync.Feed{Epoch: "replay", Seq: seq, Generated: generated.UTC(), MaxStale: edgeconfig.Duration(maxStale), Down: d}
	close(f.wake)
	f.wake = make(chan struct{})
}

// NextFeed implements configsync.FeedSource.
func (f *Feed) NextFeed(ctx context.Context, have configsync.FeedVersion) (*configsync.Feed, error) {
	for {
		f.mu.Lock()
		cur, wake := f.cur, f.wake
		f.mu.Unlock()
		if cur != nil && configsync.FeedOf(cur) != have {
			cp := *cur
			cp.Down = slices.Clone(cur.Down)
			return &cp, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wake:
		}
	}
}
