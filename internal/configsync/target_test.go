package configsync

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// targetTable is a HubOptions.Target backed by a map, safe for concurrent
// use. Edges missing from the map get def.
type targetTable struct {
	mu      sync.Mutex
	m       map[string]targetAnswer
	def     targetAnswer
	cohorts map[string]string // last cohort passed for each edge
}

type targetAnswer struct {
	rev uint64
	ok  bool
}

func newTargetTable(def targetAnswer) *targetTable {
	return &targetTable{m: make(map[string]targetAnswer), def: def, cohorts: make(map[string]string)}
}

func (tt *targetTable) Target(edgeID, cohort string) (uint64, bool) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	tt.cohorts[edgeID] = cohort
	a, ok := tt.m[edgeID]
	if !ok {
		a = tt.def
	}
	return a.rev, a.ok
}

func (tt *targetTable) set(edgeID string, rev uint64, ok bool) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	tt.m[edgeID] = targetAnswer{rev, ok}
}

func (tt *targetTable) cohort(edgeID string) string {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return tt.cohorts[edgeID]
}

// publishRevs publishes revisions from..to of epoch e1 and returns them by
// revision.
func publishRevs(h *Hub, from, to uint64) map[uint64]*edgeconfig.Config {
	out := make(map[uint64]*edgeconfig.Config)
	for r := from; r <= to; r++ {
		c := testConfig("e1", r, fmt.Sprintf("r%d", r))
		h.Publish(c)
		out[r] = c
	}
	return out
}

// nextWithin calls src.Next with a timeout.
func nextWithin(src Source, have Version, d time.Duration) (*edgeconfig.Config, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return src.Next(ctx, have)
}

// Two in-process edges with different targets each get their own revision;
// an edge already on its target waits.
func TestHubPerEdgeTargets(t *testing.T) {
	tt := newTargetTable(targetAnswer{ok: false})
	h, _ := newTestHub(HubOptions{Target: tt.Target})
	cfgs := publishRevs(h, 1, 3)
	tt.set("canary", 3, true)
	tt.set("plain", 2, true)

	for id, want := range map[string]uint64{"canary": 3, "plain": 2} {
		got, err := nextWithin(h.SourceFor(id), Version{}, time.Second)
		if err != nil || got != cfgs[want] {
			t.Fatalf("%s: Next = rev %v, %v; want rev %d", id, revOf(got), err, want)
		}
	}
	// On its target: nothing to do, even though a newer config exists.
	if got, err := nextWithin(h.SourceFor("plain"), Of(cfgs[2]), 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("plain on its target: Next = rev %v, %v; want to wait", revOf(got), err)
	}
	// ok=false: the latest, as without Target.
	if got, err := nextWithin(h.SourceFor("other"), Of(cfgs[1]), time.Second); err != nil || got != cfgs[3] {
		t.Fatalf("no opinion: Next = rev %v, %v; want the latest", revOf(got), err)
	}
	// Edges reports what each edge is served.
	mustReport(t, h, Status{EdgeID: "canary"})
	mustReport(t, h, Status{EdgeID: "plain"})
	mustReport(t, h, Status{EdgeID: "other"})
	got := map[string]uint64{}
	for _, e := range h.Edges() {
		got[e.EdgeID] = e.Target
	}
	if want := map[string]uint64{"canary": 3, "plain": 2, "other": 3}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Edges targets = %v, want %v", got, want)
	}
}

func revOf(c *edgeconfig.Config) any {
	if c == nil {
		return nil
	}
	return c.Rev
}

// After an abort the target is OLDER than what the edge runs: it is served.
func TestHubOlderTargetServed(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 3, ok: true})
	h, _ := newTestHub(HubOptions{Target: tt.Target})
	cfgs := publishRevs(h, 1, 3)
	src := h.SourceFor("edge-1")
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(context.Background(), Of(cfgs[3])) })
	assertPending(t, ch)
	tt.set("edge-1", 2, true) // abort: back to the stable revision
	h.Retarget()
	if r := await(t, ch, 5*time.Second); r.err != nil || r.v != cfgs[2] {
		t.Fatalf("Next after revert = rev %v, %v; want rev 2", revOf(r.v), r.err)
	}
}

// A held edge (target 0) is never given the latest config: its Next waits
// until it gets a target.
func TestHubHoldNeverFallsBackToLatest(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 0, ok: true})
	h, _ := newTestHub(HubOptions{Target: tt.Target})
	cfgs := publishRevs(h, 1, 2)
	src := h.SourceFor("edge-1")
	for _, have := range []Version{{}, Of(cfgs[1]), {Epoch: "other", Rev: 9}} {
		if got, err := nextWithin(src, have, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("held edge with %+v: Next = rev %v, %v; want to wait", have, revOf(got), err)
		}
	}
	ch := async(func() (*edgeconfig.Config, error) { return src.Next(context.Background(), Version{}) })
	assertPending(t, ch)
	h.Publish(testConfig("e1", 3, "c")) // a publish alone does not release it
	assertPending(t, ch)
	tt.set("edge-1", 1, true)
	h.Retarget()
	if r := await(t, ch, 5*time.Second); r.err != nil || r.v != cfgs[1] {
		t.Fatalf("Next after the hold = rev %v, %v; want rev 1", revOf(r.v), r.err)
	}
	mustReport(t, h, Status{EdgeID: "held"})
	tt.set("held", 0, true)
	for _, e := range h.Edges() {
		if e.EdgeID == "held" && e.Target != 0 {
			t.Fatalf("held edge reported with target %d", e.Target)
		}
	}
}

// A target that is not retained falls back to the latest config, served
// only when it is newer than the edge's (today's behaviour).
func TestHubUnretainedTargetFallsBackToLatest(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 99, ok: true})
	h, _ := newTestHub(HubOptions{Target: tt.Target})
	cfgs := publishRevs(h, 1, 2)
	src := h.SourceFor("edge-1")
	if got, err := nextWithin(src, Of(cfgs[1]), time.Second); err != nil || got != cfgs[2] {
		t.Fatalf("Next = rev %v, %v; want the latest", revOf(got), err)
	}
	if got, err := nextWithin(src, Version{Epoch: "e1", Rev: 5}, 30*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Next with a newer version = rev %v, %v; want to wait", revOf(got), err)
	}
}

// Retention: the latest plus the pinned revisions plus the newest others,
// MaxRetained in all; a new epoch drops the old one's.
func TestHubRetentionCap(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	publishRevs(h, 1, 3)
	h.Pin(2, 0, 2)
	cfgs := publishRevs(h, 4, 40)
	held := 0
	for r := uint64(1); r <= 40; r++ {
		if h.Retained(Version{Epoch: "e1", Rev: r}) != nil {
			held++
		}
	}
	if held != MaxRetained {
		t.Fatalf("%d configs retained, want %d", held, MaxRetained)
	}
	if h.Retained(Version{Epoch: "e1", Rev: 2}) == nil {
		t.Fatal("pinned revision 2 was evicted")
	}
	if h.Retained(Version{Epoch: "e1", Rev: 1}) != nil || h.Retained(Version{Epoch: "e1", Rev: 25}) != nil {
		t.Fatal("old unpinned revisions kept")
	}
	if got := h.Retained(Version{Epoch: "e1", Rev: 40}); got != cfgs[40] {
		t.Fatal("latest not retained")
	}
	if h.Retained(Version{Epoch: "e0", Rev: 40}) != nil {
		t.Fatal("Retained ignored the epoch")
	}
	// More pins than fit: the highest are honoured, the latest always.
	many := make([]uint64, 0, 30)
	for r := uint64(1); r <= 30; r++ {
		many = append(many, r)
	}
	h.Pin(many...)
	publishRevs(h, 41, 60)
	if h.Retained(Version{Epoch: "e1", Rev: 60}) == nil || h.Retained(Version{Epoch: "e1", Rev: 30}) == nil ||
		h.Retained(Version{Epoch: "e1", Rev: 2}) != nil {
		t.Fatal("pins over the cap not trimmed to the highest")
	}
	h.Publish(testConfig("e2", 1, "x"))
	if h.Retained(Version{Epoch: "e1", Rev: 60}) != nil || h.Retained(Version{Epoch: "e2", Rev: 1}) == nil {
		t.Fatal("epoch change did not drop the old epoch's configs")
	}
}

// Without HubOptions.Target, SourceFor behaves like the Hub: the latest
// config, only when newer.
func TestHubSourceForWithoutTarget(t *testing.T) {
	h, clk := newTestHub(HubOptions{LiveWindow: time.Minute, MaxWait: 20 * time.Millisecond})
	cfgs := publishRevs(h, 1, 2)
	src := h.SourceFor("edge-1")
	if got, err := nextWithin(src, Of(cfgs[1]), time.Second); err != nil || got != cfgs[2] {
		t.Fatalf("Next = rev %v, %v; want the latest", revOf(got), err)
	}
	if _, err := nextWithin(src, Of(cfgs[2]), 50*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Next on the latest = %v, want to wait", err)
	}
	// Report fills in the edge ID and refuses another edge's.
	if err := src.Report(context.Background(), Status{Applied: Of(cfgs[2]), Cohort: "canary"}); err != nil {
		t.Fatal(err)
	}
	if err := src.Report(context.Background(), Status{EdgeID: "edge-2"}); err == nil {
		t.Fatal("status of another edge accepted")
	}
	if e := h.Edges(); len(e) != 1 || e[0].EdgeID != "edge-1" || e[0].Applied != Of(cfgs[2]) || e[0].Target != 2 {
		t.Fatalf("Edges() = %+v", e)
	}
	// Waiting in Next counts as polling: the edge stays live.
	clk.Advance(50 * time.Second)
	_, _ = nextWithin(src, Of(cfgs[2]), 50*time.Millisecond)
	clk.Advance(50 * time.Second)
	if e := h.Edges(); !e[0].Live {
		t.Fatal("an edge waiting in Next went stale")
	}
	if _, err := h.SourceFor("").Next(context.Background(), Version{}); err == nil {
		t.Fatal("SourceFor with an empty edge ID")
	}
	if _, ok := src.(FeedSource); !ok {
		t.Fatal("SourceFor is not a FeedSource")
	}
}

// The cohort given to Target is the reported one unless the registry
// (HubOptions.Cohort) knows the edge.
func TestHubTargetCohort(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 1, ok: true})
	h, _ := newTestHub(HubOptions{Target: tt.Target, Cohort: func(id string) (string, bool) {
		return "canary", id == "registered"
	}})
	publishRevs(h, 1, 1)
	for _, id := range []string{"registered", "self"} {
		mustReport(t, h, Status{EdgeID: id, Cohort: "reported"})
		if _, err := nextWithin(h.SourceFor(id), Version{}, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if tt.cohort("registered") != "canary" || tt.cohort("self") != "reported" {
		t.Fatalf("cohorts passed: %q, %q", tt.cohort("registered"), tt.cohort("self"))
	}
}

// A Publish that evicts the revision Target just answered, between the hook
// and the lookup, makes the Hub ask again rather than fall back to the
// latest config.
func TestHubTargetRaceWithEviction(t *testing.T) {
	var (
		h     *Hub
		calls atomic.Int32
	)
	h, _ = newTestHub(HubOptions{Target: func(string, string) (uint64, bool) {
		if calls.Add(1) == 1 {
			h.Publish(testConfig("e1", MaxRetained+1, "evicts rev 1")) // the hook runs without the Hub's lock
			return 1, true
		}
		return 2, true
	}})
	cfgs := publishRevs(h, 1, MaxRetained)
	got, err := nextWithin(h.SourceFor("edge-1"), Version{}, time.Second)
	if err != nil || got != cfgs[2] {
		t.Fatalf("Next = rev %v, %v; want rev 2 (asked again), not the latest", revOf(got), err)
	}
}

// A waiter whose target is re-evaluated under constant churn (every hook
// call is raced by a Retarget, so every answer is stale) still honours its
// context: once ctx has ended it returns instead of asking again for as
// long as the churn lasts.
func TestHubTargetChurnHonoursContext(t *testing.T) {
	const churn = 1000 // bounds the loop of a waiter that ignores ctx
	var (
		h     *Hub
		calls atomic.Int32
	)
	h, _ = newTestHub(HubOptions{Target: func(string, string) (uint64, bool) {
		if calls.Add(1) <= churn {
			h.Retarget() // the hook runs without the Hub's lock
		}
		return 0, true
	}})
	publishRevs(h, 1, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.SourceFor("edge-1").Next(ctx, Version{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Next = %v, want context.Canceled", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the target was evaluated %d times after the waiter's context ended, want 1", n)
	}
}

// HTTP: per-edge targets over the poll endpoint, a held edge gets 204, and
// Retarget wakes a held long-poll with an older target.
func TestHTTPPerEdgeTargets(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 0, ok: true})
	h, srv := startHub(t, HubOptions{Target: tt.Target, MaxWait: 10 * time.Second}, nil)
	cfgs := publishRevs(h, 1, 3)
	tt.set("edge-a", 3, true)
	tt.set("edge-b", 2, true)

	srcA := newEdgeSource(t, srv, "edge-a")
	srcB := newEdgeSource(t, srv, "edge-b")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for src, want := range map[*HTTPSource]*edgeconfig.Config{srcA: cfgs[3], srcB: cfgs[2]} {
		got, err := src.Next(ctx, Version{})
		if err != nil {
			t.Fatal(err)
		}
		assertSameConfig(t, got, want)
	}
	// Held: 204 even though configs exist.
	resp := rawPoll(t, srv, http.MethodPost, "", pollBody(t, pollRequest{EdgeID: "edge-held", WaitMS: 20}))
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("held edge: status %d, want 204", resp.StatusCode)
	}
	// edge-a's long-poll on its target is woken by Retarget with an older one.
	ch := async(func() (*edgeconfig.Config, error) { return srcA.Next(ctx, Of(cfgs[3])) })
	assertPending(t, ch)
	tt.set("edge-a", 2, true)
	h.Retarget()
	r := await(t, ch, 5*time.Second)
	if r.err != nil {
		t.Fatal(r.err)
	}
	assertSameConfig(t, r.v, cfgs[2])
}

func newEdgeSource(t *testing.T, srv *httptest.Server, edgeID string) *HTTPSource {
	t.Helper()
	src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: edgeID, Client: srv.Client(), Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// HTTP with Authorize: an edge revoked while its poll waits for a new
// target gets 401, not the config.
func TestHTTPTargetReauthorizes(t *testing.T) {
	tt := newTargetTable(targetAnswer{rev: 1, ok: true})
	var revoked atomic.Bool
	h, srv := startHub(t, HubOptions{Target: tt.Target, MaxWait: 10 * time.Second,
		Authorize: func(token, edgeID string) bool { return token == "tok" && !revoked.Load() }}, nil)
	cfgs := publishRevs(h, 1, 2)
	body := pollBody(t, pollRequest{EdgeID: "edge-1", Have: Of(cfgs[1]), WaitMS: 5000})
	ch := async(func() (int, error) {
		req, err := http.NewRequest(http.MethodPost, srv.URL+PollPath, strings.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := srv.Client().Do(req)
		if err != nil {
			return 0, err
		}
		drainClose(resp.Body)
		return resp.StatusCode, nil
	})
	assertPending(t, ch)
	revoked.Store(true)
	tt.set("edge-1", 2, true)
	h.Retarget()
	if r := await(t, ch, 5*time.Second); r.err != nil || r.v != http.StatusUnauthorized {
		t.Fatalf("status %d (%v), want 401", r.v, r.err)
	}
}

// Concurrent in-process and HTTP polls, publishes and retargets (run with
// -race): every config served is the edge's target or, for edges without
// an opinion, the latest; a held edge never gets anything.
func TestHubTargetsConcurrent(t *testing.T) {
	var target atomic.Uint64 // the target of "follower" edges; 0 holds
	tt := func(edgeID, _ string) (uint64, bool) {
		switch edgeID[0] {
		case 'h':
			return 0, true // held forever
		case 'l':
			return 0, false // latest
		}
		return target.Load(), true
	}
	h, srv := startHub(t, HubOptions{Target: tt, MaxWait: 50 * time.Millisecond}, nil)
	h.Publish(testConfig("e1", 1, "r1"))
	target.Store(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		wg       sync.WaitGroup
		failMu   sync.Mutex
		failure  string
		targeted sync.Map // every revision ever stored as the followers' target
	)
	targeted.Store(uint64(1), true)
	fail := func(msg string) {
		failMu.Lock()
		defer failMu.Unlock()
		if failure == "" {
			failure = msg
		}
	}
	edge := func(src Source, id string) {
		defer wg.Done()
		var have Version
		for ctx.Err() == nil {
			cctx, ccancel := context.WithTimeout(ctx, 20*time.Millisecond)
			cfg, err := src.Next(cctx, have)
			ccancel()
			if err != nil {
				continue
			}
			switch id[0] {
			case 'h':
				fail(id + " was served rev " + fmt.Sprint(cfg.Rev))
			case 'f':
				if _, ok := targeted.Load(cfg.Rev); !ok {
					fail(fmt.Sprintf("%s served rev %d, never its target", id, cfg.Rev))
				}
			}
			have = Of(cfg)
			_ = src.Report(ctx, Status{EdgeID: id, Applied: have})
		}
	}
	for i := range 4 {
		for _, kind := range []string{"follower", "latest", "held"} {
			id := fmt.Sprintf("%s-%d", kind, i)
			wg.Add(2)
			go edge(h.SourceFor(id), id)
			src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: id + "-http", Client: srv.Client(), Wait: 30 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			go edge(src, id+"-http")
		}
	}
	h.Pin(1)
	for r := uint64(2); r <= 60; r++ {
		h.Publish(testConfig("e1", r, fmt.Sprint(r)))
		if r%3 == 0 {
			targeted.Store(r-1, true)
			target.Store(r - 1) // follow one behind
			h.Pin(1, r-1)
			h.Retarget()
		}
		if r%10 == 0 {
			target.Store(1) // revert
			h.Retarget()
		}
		_ = h.Edges()
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	wg.Wait()
	if failure != "" {
		t.Fatal(failure)
	}
}
