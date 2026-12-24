package edge

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
)

// failingFeed is a feed source whose every NextFeed fails; onCall runs
// first with the 1-based call number.
type failingFeed struct {
	mu     sync.Mutex
	calls  int
	onCall func(n int)
}

func (f *failingFeed) NextFeed(context.Context, configsync.FeedVersion) (*configsync.Feed, error) {
	f.mu.Lock()
	f.calls++
	n, cb := f.calls, f.onCall
	f.mu.Unlock()
	if cb != nil {
		cb(n)
	}
	return nil, errors.New("configsync: feed poll: unexpected status 404 Not Found")
}

// contactFeed is a failingFeed that tells when its endpoint last answered
// (configsync.FeedContactReporter).
type contactFeed struct {
	failingFeed
	cmu  sync.Mutex
	last time.Time
}

func (f *contactFeed) LastFeedContact() time.Time {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	return f.last
}

func (f *contactFeed) setContact(t time.Time) {
	f.cmu.Lock()
	f.last = t
	f.cmu.Unlock()
}

// Review sync-1: config polls that succeed (the config source's contact
// moves before every feed retry, as a 204 every Wait does) do not restart
// the feed loop's failure count, so the retries of a feed endpoint that
// keeps failing reach the backoff cap. The feed endpoint's own contact
// (configsync.FeedContactReporter) does restart it.
func TestFeedLoopBacksOffToTheCapWhileConfigPollsSucceed(t *testing.T) {
	const calls = 8
	ms := time.Millisecond
	for _, tc := range []struct {
		name        string
		feedContact int // the feed call before which the feed endpoint answered (0: never)
		want        []time.Duration
	}{
		{"feed never answers", 0, []time.Duration{ms, 2 * ms, 4 * ms, 8 * ms, 8 * ms, 8 * ms, 8 * ms, 8 * ms}},
		{"feed answers again", 5, []time.Duration{ms, 2 * ms, 4 * ms, 8 * ms, ms, 2 * ms, 4 * ms, 8 * ms}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &contactSource{}
			feed := &contactFeed{}
			var opts Options
			opts.Source = src
			if tc.feedContact > 0 {
				opts.Feed = feed
			} else {
				opts.Feed = &feed.failingFeed // no FeedContactReporter
			}
			e := newTestEdge(t, opts)
			e.backoffMin, e.backoffMax = ms, 8*ms
			var mu sync.Mutex
			var bounds []time.Duration // the bound d of every backoff
			e.jitter = func(n int64) int64 {
				mu.Lock()
				// Backoff asks for jitter(d - d/10 + 1).
				bounds = append(bounds, time.Duration(n-1)*configsync.BackoffFloorDiv/(configsync.BackoffFloorDiv-1))
				mu.Unlock()
				return 0 // the shortest delay, d/10: the test runs fast
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			feed.onCall = func(n int) {
				src.setContact(t0.Add(time.Duration(n) * time.Second)) // a config poll succeeded in between
				if n == tc.feedContact {
					feed.setContact(t0.Add(time.Duration(n) * time.Second))
				}
				if n > calls {
					cancel()
				}
			}
			done := make(chan struct{})
			go func() { e.feedLoop(ctx); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("feedLoop did not end")
			}
			mu.Lock()
			got := slices.Clone(bounds)
			mu.Unlock()
			if !slices.Equal(got, tc.want) {
				t.Fatalf("backoff bounds of the feed retries = %v, want %v", got, tc.want)
			}
		})
	}
}

// Review sync-4: the periodic report ticks of edges started in the same
// instant are spread over the report interval (the first tick comes after
// a random part of it), so their report-only POSTs are not synchronised
// for the life of the process; with no jitter the first tick is a whole
// interval, as before.
func TestReportPhaseSpreadsTheFirstTick(t *testing.T) {
	const interval = 15 * time.Second
	e := &Edge{o: Options{ReportInterval: interval}}
	e.jitter = func(int64) int64 { return 0 }
	if d := e.reportPhase(); d != interval {
		t.Fatalf("no jitter: first tick after %s, want %s", d, interval)
	}
	e.jitter = func(n int64) int64 { return n - 1 }
	if d := e.reportPhase(); d <= 0 || d > interval {
		t.Fatalf("longest jitter: first tick after %s", d)
	}
	e.jitter = func(n int64) int64 { return n + 5 } // out of range: clamped
	if d := e.reportPhase(); d <= 0 || d > interval {
		t.Fatalf("out-of-range jitter: first tick after %s", d)
	}
	e.jitter = nil
	if d := e.reportPhase(); d != interval {
		t.Fatalf("nil jitter: first tick after %s", d)
	}
	for _, seed := range []uint64{1, 2, 42} {
		rng := rand.New(rand.NewPCG(seed, seed))
		e.jitter = rng.Int64N
		const edges, buckets = 1000, 10
		var hist [buckets]int
		for range edges {
			d := e.reportPhase()
			if d <= 0 || d > interval {
				t.Fatalf("seed %d: first tick after %s, outside (0, %s]", seed, d, interval)
			}
			hist[min(int((d-1)*buckets/interval), buckets-1)]++
		}
		for i, n := range hist {
			if n < edges/18 || n > edges/6 {
				t.Fatalf("seed %d: first ticks per tenth of the interval %v: bucket %d holds %d", seed, hist, i, n)
			}
		}
	}
}

// Review sync-4: reportLoop ticks first after reportPhase, not after a
// whole interval: with the longest interval and the shortest phase, a
// periodic report arrives at once.
func TestReportLoopTicksFirstAfterItsPhase(t *testing.T) {
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour})
	e.jitter = func(n int64) int64 { return n - 1 } // phase: 1ns
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.reportLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitFor(t, 5*time.Second, "a periodic report", func() bool { return src.nReports() > 0 })
	if st, _ := src.lastReport(); len(st.Summary) == 0 {
		t.Fatal("the first report carries no telemetry summary: not the periodic tick")
	}
}

// feedFunc is a feed source.
type feedFunc func(context.Context, configsync.FeedVersion) (*configsync.Feed, error)

func (f feedFunc) NextFeed(ctx context.Context, have configsync.FeedVersion) (*configsync.Feed, error) {
	return f(ctx, have)
}

// Feeds are not signed. A host that has a new one ready for every request
// does not make the edge ask in a hot loop, but a feed that took a while to
// come is followed by the next request at once.
func TestFeedLoopIsPaced(t *testing.T) {
	const gap = 50 * time.Millisecond
	var starts []time.Time
	done := make(chan struct{})
	e := newTestEdge(t, Options{Feed: feedFunc(func(ctx context.Context, have configsync.FeedVersion) (*configsync.Feed, error) {
		starts = append(starts, time.Now())
		switch len(starts) {
		case 5: // a long poll
			time.Sleep(4 * gap)
		case 7:
			close(done)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &configsync.Feed{Epoch: testEpoch, Seq: have.Seq + 1}, nil
	})})
	e.backoffMin = gap
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	go e.feedLoop(ctx)
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("no 7 requests")
	}
	for i, s := range starts[1:] {
		if d := s.Sub(starts[i]); d < gap {
			t.Errorf("request %d followed after %v, want at least %v", i+2, d, gap)
		}
	}
	if d := starts[5].Sub(starts[4]); d >= 5*gap {
		t.Errorf("the request after a long poll of %v followed after %v", 4*gap, d)
	}
}
