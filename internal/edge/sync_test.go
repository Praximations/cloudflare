package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// piggybackSource models configsync.HTTPSource: Report only stores the
// status, and each poll (Next) carries the status stored when it starts.
// configs are handed out one per poll; then polls block until cancelled.
type piggybackSource struct {
	mu      sync.Mutex
	stored  *configsync.Status
	sent    []configsync.Status // what each poll carried
	configs []*edgeconfig.Config
}

func (s *piggybackSource) Report(_ context.Context, st configsync.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stored = &st
	return nil
}

func (s *piggybackSource) Next(ctx context.Context, _ configsync.Version) (*edgeconfig.Config, error) {
	s.mu.Lock()
	if s.stored != nil {
		s.sent = append(s.sent, *s.stored)
	} else {
		s.sent = append(s.sent, configsync.Status{})
	}
	var cfg *edgeconfig.Config
	if len(s.configs) > 0 {
		cfg, s.configs = s.configs[0], s.configs[1:]
	}
	s.mu.Unlock()
	if cfg != nil {
		return cfg, nil
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *piggybackSource) polls() []configsync.Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]configsync.Status(nil), s.sent...)
}

// runSyncLoop runs e.syncLoop alone (no report loop: whatever a poll
// carries was reported by the sync loop itself) until the test ends.
func runSyncLoop(t *testing.T, e *Edge, have configsync.Version) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.syncLoop(ctx, have); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// After a swap the next poll carries the new state, not the one from
// before the swap (lifecycle-1 a).
func TestNextPollCarriesTheSwap(t *testing.T) {
	origin := newOrigin(t, "a")
	v1, v2 := testConfig(t, 1, origin.URL), testConfig(t, 2, origin.URL)
	src := &piggybackSource{configs: []*edgeconfig.Config{v1, v2}}
	e := newTestEdge(t, Options{Source: src})
	runSyncLoop(t, e, configsync.Version{})
	waitFor(t, 5*time.Second, "the third poll", func() bool { return len(src.polls()) >= 3 })
	polls := src.polls()
	// Poll 1 asks for a config; poll 2 follows the load of rev 1, poll 3
	// the load of rev 2.
	if polls[1].Applied.Rev != 1 || polls[2].Applied.Rev != 2 {
		t.Fatalf("polls carried applied %+v, %+v; want rev 1, then rev 2", polls[1].Applied, polls[2].Applied)
	}
}

// A revert while a long poll is in flight cuts the poll short, so the next
// poll carries it at once (lifecycle-1 b).
func TestRevertCutsThePollInFlightShort(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	src := &piggybackSource{}
	e := newTestEdge(t, Options{Source: src, Now: clock.Now, Chaos: panicOn(2)})
	v1, v2 := testConfig(t, 1, origin.URL), testConfig(t, 2, origin.URL)
	mustLoad(t, e, v1)
	markGood(t, e, clock)
	mustLoad(t, e, v2)
	runSyncLoop(t, e, configsync.Of(v2))
	waitFor(t, 5*time.Second, "a poll in flight", func() bool { return len(src.polls()) == 1 })

	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if e.Status().Applied != configsync.Of(v1) {
		t.Fatal("no revert")
	}
	waitFor(t, 5*time.Second, "a poll carrying the revert", func() bool {
		polls := src.polls()
		last := polls[len(polls)-1]
		return last.Reverted != nil && last.Reverted.From == configsync.Of(v2) && last.Applied == configsync.Of(v1)
	})
}

// The no-fallback verdict reaches the source at once too.
func TestNoFallbackVerdictCutsThePollShort(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &piggybackSource{}
	e := newTestEdge(t, Options{Source: src, Chaos: panicOn(1)})
	v1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, v1)
	runSyncLoop(t, e, configsync.Of(v1))
	waitFor(t, 5*time.Second, "a poll in flight", func() bool { return len(src.polls()) == 1 })
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	waitFor(t, 5*time.Second, "a poll carrying the verdict", func() bool {
		polls := src.polls()
		last := polls[len(polls)-1]
		return last.Rejected != nil && *last.Rejected == configsync.Of(v1) && last.Gate.Panics == 1
	})
}

// End to end with the production transport: HTTPSource long-polling the
// hub's handler. Swaps and reverts reach the hub right away, not a long
// poll (Wait) later.
func TestHTTPSourceSeesSwapsAndRevertsPromptly(t *testing.T) {
	origin := newOrigin(t, "a")
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	srv := httptest.NewServer(hub.Handler())
	t.Cleanup(srv.Close)
	const wait = 5 * time.Second
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Wait: wait})
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Source: src, Now: time.Now, ReportInterval: time.Hour, Chaos: panicOn(2)})
	stop := runEdge(t, e)
	hubSees := func(what string, cond func(configsync.Status) bool) {
		t.Helper()
		waitFor(t, wait/2, what, func() bool {
			st, ok := lastHubStatus(hub)
			return ok && cond(st)
		})
	}

	hub.Publish(testConfig(t, 1, origin.URL))
	waitFor(t, 5*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
	hubSees("rev 1 at the hub", func(st configsync.Status) bool { return st.Applied.Rev == 1 })
	// Let a long poll get in flight.
	time.Sleep(100 * time.Millisecond)

	hub.Publish(testConfig(t, 2, origin.URL))
	waitFor(t, 5*time.Second, "rev 2 applied", func() bool { return e.Status().Applied.Rev == 2 })
	hubSees("rev 2 at the hub", func(st configsync.Status) bool { return st.Applied.Rev == 2 })
	time.Sleep(100 * time.Millisecond)

	do(e.Handler(), "GET", "http://"+testHost+"/") // panics: the watchdog loop reverts
	waitFor(t, 5*time.Second, "the revert", func() bool { return e.Status().Applied.Rev == 1 })
	hubSees("the revert at the hub", func(st configsync.Status) bool {
		return st.Reverted != nil && st.Reverted.From.Rev == 2 && st.Applied.Rev == 1
	})
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
}

// A config with an absurd epoch (from a broken or hostile mirror: signatures
// exist so that any mirror may serve configs) never reaches have, and
// reaches Status.Rejected only under a bounded version; polls stay small
// and the edge goes on syncing (security-2). Over HTTP, edgeconfig.Decode
// refuses it (the poll fails with a *configsync.RejectError, reported:
// F5); from an in-process source, Load rejects it under a bounded
// stand-in.
func TestOversizedEpochDoesNotWedgeSync(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	signed := func(rev uint64) *edgeconfig.Config {
		c := testConfig(t, rev, origin.URL)
		if err := edgeconfig.Sign(c, priv); err != nil {
			t.Fatal(err)
		}
		return c
	}
	oversized := testConfig(t, 9, origin.URL, func(c *edgeconfig.Config) {
		c.Epoch = strings.Repeat("e", configsync.MaxRequestBody+1)
	})

	t.Run("http", func(t *testing.T) {
		hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), MaxWait: 200 * time.Millisecond})
		hub.Publish(signed(1))
		var polls, hostile, tooLarge atomic.Int64
		mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == configsync.PollPath && polls.Add(1) <= 2 {
				// A hub refuses to publish such a config: serve it raw.
				hostile.Add(1)
				w.Header().Set("Content-Type", edgeconfig.ContentType)
				_ = edgeconfig.Encode(w, oversized)
				return
			}
			rec := httptest.NewRecorder()
			hub.Handler().ServeHTTP(rec, r)
			if rec.Code == http.StatusRequestEntityTooLarge {
				tooLarge.Add(1)
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}))
		t.Cleanup(mirror.Close)
		src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: mirror.URL, EdgeID: "edge-1", Wait: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		e := newTestEdge(t, Options{Source: src, Now: time.Now, TrustedKeys: edgeconfig.NewKeys(pub)})
		runEdge(t, e)

		waitFor(t, 10*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
		if hostile.Load() != 2 {
			t.Fatalf("%d hostile answers", hostile.Load())
		}
		// A config refused at decode is reported (F5) under a bounded
		// version: its epoch is too long for the envelope prefix and the
		// mirror sent no version headers, so the version is unknown.
		if st := e.Status(); st.Rejected == nil || len(st.Rejected.Epoch) > maxEpochLen || e.rejects.Value() == 0 ||
			!strings.Contains(st.Error, "epoch") {
			t.Fatalf("a config refused at decode: rejected %.200v, error %.200q, %d rejects", st.Rejected, st.Error, e.rejects.Value())
		}
		hub.Publish(signed(2))
		waitFor(t, 10*time.Second, "rev 2 applied", func() bool { return e.Status().Applied.Rev == 2 })
		waitFor(t, 10*time.Second, "rev 2 reported", func() bool {
			st, ok := lastHubStatus(hub)
			return ok && st.Applied.Rev == 2
		})
		if n := tooLarge.Load(); n != 0 {
			t.Fatalf("the hub refused %d polls as too large", n)
		}
		e.mu.Lock()
		fetched := e.fetched
		e.mu.Unlock()
		if len(fetched.Epoch) > maxEpochLen {
			t.Fatalf("fetched epoch of %d bytes", len(fetched.Epoch))
		}
	})

	t.Run("in-process", func(t *testing.T) {
		var calls atomic.Int64
		src := &fakeSource{next: func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
			switch calls.Add(1) {
			case 1:
				return oversized, nil
			case 2:
				return signed(1), nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		e := newTestEdge(t, Options{Source: src, Now: time.Now, TrustedKeys: edgeconfig.NewKeys(pub)})
		runEdge(t, e)
		waitFor(t, 10*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
		st := e.Status()
		if e.rejects.Value() != 1 || st.Rejected == nil || len(st.Rejected.Epoch) > maxEpochLen ||
			!strings.HasPrefix(st.Rejected.Epoch, "oversized:") || st.Rejected.Rev != 9 {
			t.Fatalf("rejected = %.200v", st.Rejected)
		}
		if !strings.Contains(st.Error, "epoch") {
			t.Fatalf("error = %q", st.Error)
		}
		if b, _ := json.Marshal(st); len(b) > 64<<10 {
			t.Fatalf("status of %d bytes", len(b))
		}
		src.mu.Lock()
		haves := slices.Clone(src.haves)
		src.mu.Unlock()
		for _, h := range haves {
			if len(h.Epoch) > maxEpochLen {
				t.Fatalf("have of %d bytes", len(h.Epoch))
			}
		}
	})
}

func TestBoundVersion(t *testing.T) {
	short := configsync.Version{Epoch: strings.Repeat("a", maxEpochLen), Rev: 3}
	if got := boundVersion(short); got != short {
		t.Fatalf("bounded a short epoch: %+v", got)
	}
	long := configsync.Version{Epoch: strings.Repeat("a", maxEpochLen+1), Rev: 3}
	b := boundVersion(long)
	if len(b.Epoch) > maxEpochLen || b.Rev != 3 || b == long || boundVersion(long) != b {
		t.Fatalf("bound = %+v", b)
	}
	if other := boundVersion(configsync.Version{Epoch: strings.Repeat("b", maxEpochLen+1), Rev: 3}); other == b {
		t.Fatal("different epochs share a stand-in")
	}
	// Load and CheckConfig refuse the config.
	origin := newOrigin(t, "a")
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) { c.Epoch = long.Epoch })
	e := newTestEdge(t, Options{})
	if err := e.Load(cfg); err == nil || e.live.Load() != nil {
		t.Fatalf("Load = %v", err)
	}
	if rep, err := CheckConfig(cfg, nil); err == nil || len(rep.Epoch) > maxEpochLen {
		t.Fatalf("CheckConfig = %v (epoch of %d bytes)", err, len(rep.Epoch))
	}
}

// The sync loop backs off between failed polls instead of spinning.
func TestSyncLoopBacksOffOnErrors(t *testing.T) {
	var calls atomic.Int64
	src := &fakeSource{next: func(context.Context, configsync.Version) (*edgeconfig.Config, error) {
		calls.Add(1)
		return nil, errors.New("control plane unreachable")
	}}
	e := newTestEdge(t, Options{Source: src})
	e.backoffMin, e.backoffMax = 20*time.Millisecond, 40*time.Millisecond
	e.jitter = func(n int64) int64 { return n - 1 } // the longest delay
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.syncLoop(ctx, configsync.Version{}); close(done) }()
	time.Sleep(400 * time.Millisecond)
	cancel()
	<-done
	// About 400ms / 40ms polls; a spinning loop makes thousands.
	if n := calls.Load(); n < 2 || n > 25 {
		t.Fatalf("%d polls in 400ms with a 20..40ms backoff", n)
	}
}
