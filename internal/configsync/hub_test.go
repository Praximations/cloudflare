package configsync

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func newTestHub(o HubOptions) (*Hub, *fakeClock) {
	o.Logger = quietLogger()
	h := NewHub(o)
	clk := newFakeClock()
	h.now = clk.Now
	h.recheck = 5 * time.Millisecond
	return h, clk
}

func TestNewHubDefaults(t *testing.T) {
	h := NewHub(HubOptions{})
	if h.liveWindow != defaultLiveWindow || h.maxWait != defaultMaxWait || h.log == nil || h.tokenSum != nil {
		t.Fatalf("defaults not applied: live=%v wait=%v log=%v token=%v", h.liveWindow, h.maxWait, h.log, h.tokenSum)
	}
	if h.Current() != nil {
		t.Fatal("Current before Publish should be nil")
	}
}

func TestHubNextBlocksUntilPublish(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	ch := async(func() (*edgeconfig.Config, error) { return h.Next(context.Background(), Version{}) })
	assertPending(t, ch)

	c := testConfig("e1", 1, "a")
	h.Publish(c)
	r := await(t, ch, 5*time.Second)
	if r.err != nil || r.v != c {
		t.Fatalf("Next = %v, %v; want published config", r.v, r.err)
	}
	if h.Current() != c {
		t.Fatal("Current does not return the published config")
	}
}

func TestHubNextVersions(t *testing.T) {
	cur := testConfig("e1", 5, "a")
	tests := []struct {
		name  string
		have  Version
		ready bool
	}{
		{"nothing yet", Version{}, true},
		{"older rev", Version{Epoch: "e1", Rev: 4}, true},
		{"same rev", Version{Epoch: "e1", Rev: 5}, false},
		{"newer rev", Version{Epoch: "e1", Rev: 9}, false},
		{"other epoch, higher rev", Version{Epoch: "e0", Rev: 99}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			h.Publish(cur)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			got, err := h.Next(ctx, tt.have)
			if tt.ready {
				if err != nil || got != cur {
					t.Fatalf("Next = %v, %v; want current", got, err)
				}
				return
			}
			if !errors.Is(err, context.DeadlineExceeded) || got != nil {
				t.Fatalf("Next = %v, %v; want deadline exceeded", got, err)
			}
		})
	}
}

func TestHubNextWakesOnEpochChange(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 10, "a"))
	ch := async(func() (*edgeconfig.Config, error) {
		return h.Next(context.Background(), Version{Epoch: "e1", Rev: 10})
	})
	assertPending(t, ch)

	reset := testConfig("e2", 1, "b")
	h.Publish(reset)
	if r := await(t, ch, 5*time.Second); r.err != nil || r.v != reset {
		t.Fatalf("Next = %v, %v; want config from new epoch", r.v, r.err)
	}
}

func TestHubNextContextCancel(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() (*edgeconfig.Config, error) { return h.Next(ctx, Version{}) })
	assertPending(t, ch)
	cancel()
	if r := await(t, ch, 5*time.Second); !errors.Is(r.err, context.Canceled) || r.v != nil {
		t.Fatalf("Next = %v, %v; want context.Canceled", r.v, r.err)
	}
}

func TestHubPublishIgnoresStaleAndNil(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(nil) // must not panic
	if h.Current() != nil {
		t.Fatal("nil publish became current")
	}
	c5 := testConfig("e1", 5, "a")
	h.Publish(c5)
	for _, stale := range []*edgeconfig.Config{testConfig("e1", 3, "b"), testConfig("e1", 5, "c")} {
		h.Publish(stale)
		if h.Current() != c5 {
			t.Fatalf("stale rev %d replaced current", stale.Rev)
		}
	}
	reset := testConfig("e2", 1, "d")
	h.Publish(reset)
	if h.Current() != reset {
		t.Fatal("config from a new epoch was not accepted")
	}
}

func TestHubPublishUnencodable(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	good := testConfig("e1", 1, "a")
	h.Publish(good)
	bad := testConfig("e1", 2, "b")
	bad.Generated = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) // JSON cannot encode year 10000
	h.Publish(bad)
	if h.Current() != good {
		t.Fatal("unencodable config replaced current")
	}
}

func TestHubReportValidation(t *testing.T) {
	tests := []struct {
		name string
		id   string
		ok   bool
	}{
		{"valid", "edge-1", true},
		{"empty", "", false},
		{"max length", strings.Repeat("a", MaxEdgeIDLen), true},
		{"too long", strings.Repeat("a", MaxEdgeIDLen+1), false},
		{"invalid utf8", "edge\xff", false},
		{"any other text", "e d\u2028ge <é>", true},
		{"line break", "edge-1\nedge-2", false},
		{"NUL", "edge\x00", false},
		{"escape", "\x1b[2Jedge", false},
		{"DEL", "edge\x7f", false},
		{"C1 control", "edge\u0085", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			err := h.Report(context.Background(), Status{EdgeID: tt.id})
			if (err == nil) != tt.ok {
				t.Fatalf("Report(%q) error = %v, want ok=%v", tt.id, err, tt.ok)
			}
			if want := map[bool]int{true: 1, false: 0}[tt.ok]; len(h.Edges()) != want {
				t.Fatalf("Edges() has %d entries, want %d", len(h.Edges()), want)
			}
			if _, err := NewHTTPSource(HTTPSourceOptions{BaseURL: "https://cp.example", EdgeID: tt.id}); (err == nil) != tt.ok {
				t.Fatalf("NewHTTPSource(%q) error = %v, want ok=%v", tt.id, err, tt.ok)
			}
		})
	}
}

func TestHubEdges(t *testing.T) {
	h, clk := newTestHub(HubOptions{LiveWindow: time.Minute})
	t0 := clk.Now()
	rej := Version{Epoch: "e1", Rev: 2}
	unhealthy := []string{"p1/o1"}
	mustReport(t, h, Status{EdgeID: "b", Applied: Version{Epoch: "e1", Rev: 1}, Rejected: &rej, Error: "bad", Unhealthy: unhealthy})
	clk.Advance(2 * time.Minute)
	mustReport(t, h, Status{EdgeID: "a"})
	unhealthy[0] = "mutated" // the Hub must hold its own copy

	got := h.Edges()
	if len(got) != 2 || got[0].EdgeID != "a" || got[1].EdgeID != "b" {
		t.Fatalf("Edges() = %+v, want a, b in order", got)
	}
	if !got[0].Live || got[1].Live {
		t.Fatalf("liveness = %v, %v; want true, false", got[0].Live, got[1].Live)
	}
	if !got[1].LastSeen.Equal(t0) || !got[0].LastSeen.Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("LastSeen = %v, %v", got[0].LastSeen, got[1].LastSeen)
	}
	b := got[1]
	if b.Rejected == nil || *b.Rejected != rej || b.Error != "bad" || b.Unhealthy[0] != "p1/o1" {
		t.Fatalf("status not recorded faithfully: %+v", b.Status)
	}
	b.Unhealthy[0] = "changed"
	b.Rejected.Rev = 99
	if again := h.Edges()[1]; again.Unhealthy[0] != "p1/o1" || again.Rejected.Rev != 2 {
		t.Fatal("Edges() result shares memory with the Hub")
	}
}

// With HubOptions.Cohort the registry, not the edge, decides the rollout
// cohort of the edges it knows; the edge's own report counts only for
// edges it does not know.
func TestHubCohortOverride(t *testing.T) {
	registry := map[string]string{"nd_canary": "canary", "nd_plain": ""}
	h, _ := newTestHub(HubOptions{Cohort: func(id string) (string, bool) {
		c, ok := registry[id]
		return c, ok
	}})
	mustReport(t, h, Status{EdgeID: "nd_canary"})
	mustReport(t, h, Status{EdgeID: "nd_plain", Cohort: "canary"}) // claims canary
	mustReport(t, h, Status{EdgeID: "unknown", Cohort: "canary"})
	got := map[string]string{}
	for _, e := range h.Edges() {
		got[e.EdgeID] = e.Cohort
	}
	want := map[string]string{"nd_canary": "canary", "nd_plain": "", "unknown": "canary"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("cohorts = %v, want %v", got, want)
	}
	// A registry change shows at once, without a new report.
	registry["nd_plain"] = "canary"
	if e := h.Edges(); e[0].EdgeID != "nd_canary" || e[1].Cohort != "canary" {
		t.Fatalf("after the registry change: %+v", e)
	}
}

func TestHubReportTruncatesStatus(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	long := strings.Repeat("é", maxStatusError) // 2 bytes per rune
	many := make([]string, maxUnhealthy+10)
	mustReport(t, h, Status{EdgeID: "e", Error: long, Unhealthy: many})
	st := h.Edges()[0]
	if len(st.Error) > maxStatusError || !strings.HasPrefix(long, st.Error) || st.Error == "" {
		t.Fatalf("Error truncated badly: %d bytes", len(st.Error))
	}
	if len(st.Unhealthy) != maxUnhealthy {
		t.Fatalf("Unhealthy has %d entries, want %d", len(st.Unhealthy), maxUnhealthy)
	}
}

func TestHubEdgeTableLimit(t *testing.T) {
	h, clk := newTestHub(HubOptions{LiveWindow: time.Minute})
	for i := range MaxEdges {
		mustReport(t, h, Status{EdgeID: fmt.Sprintf("edge-%05d", i)})
	}
	err := h.Report(context.Background(), Status{EdgeID: "one-too-many"})
	if !errors.Is(err, errTooManyEdges) {
		t.Fatalf("Report on full table = %v, want errTooManyEdges", err)
	}
	mustReport(t, h, Status{EdgeID: "edge-00000"}) // known edges still update

	clk.Advance(2 * time.Minute) // everyone is stale now
	mustReport(t, h, Status{EdgeID: "newcomer"})
	if got := h.Edges(); len(got) != 1 || got[0].EdgeID != "newcomer" {
		t.Fatalf("stale edges not pruned: %d left", len(got))
	}
}

func mustReport(t *testing.T, h *Hub, st Status) {
	t.Helper()
	if err := h.Report(context.Background(), st); err != nil {
		t.Fatalf("Report(%q): %v", st.EdgeID, err)
	}
}

func applied(id, epoch string, rev uint64) Status {
	return Status{EdgeID: id, Applied: Version{Epoch: epoch, Rev: rev}}
}

func TestHubWaitAppliedImmediate(t *testing.T) {
	rejected := func(id string, appliedRev, rejectedRev uint64, epoch string) Status {
		st := applied(id, "e1", appliedRev)
		st.Rejected = &Version{Epoch: epoch, Rev: rejectedRev}
		st.Error = "load failed"
		return st
	}
	tests := []struct {
		name     string
		edges    []Status
		rev      uint64
		wantErr  bool   // a RejectedError
		wantEdge string // edge named in the RejectedError
		blocks   bool
	}{
		{name: "no edges", rev: 5},
		{name: "all applied", edges: []Status{applied("a", "e1", 5), applied("b", "e1", 6)}, rev: 5},
		{name: "one behind", edges: []Status{applied("a", "e1", 5), applied("b", "e1", 4)}, rev: 5, blocks: true},
		{name: "applied in old epoch", edges: []Status{applied("a", "e0", 9)}, rev: 5, blocks: true},
		{name: "never applied", edges: []Status{{EdgeID: "a"}}, rev: 1, blocks: true},
		{name: "rejected", edges: []Status{applied("a", "e1", 5), rejected("b", 4, 5, "e1")}, rev: 5, wantErr: true, wantEdge: "b"},
		{name: "rejected later rev", edges: []Status{rejected("b", 4, 7, "e1")}, rev: 5, wantErr: true, wantEdge: "b"},
		{name: "lowest rejecting edge named", edges: []Status{rejected("z", 1, 5, "e1"), rejected("m", 1, 5, "e1")}, rev: 5, wantErr: true, wantEdge: "m"},
		{name: "rejected earlier rev", edges: []Status{rejected("b", 3, 4, "e1")}, rev: 5, blocks: true},
		{name: "rejected in old epoch", edges: []Status{rejected("b", 3, 9, "e0")}, rev: 5, blocks: true},
		{name: "applied after rejecting", edges: []Status{rejected("b", 6, 5, "e1")}, rev: 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHub(HubOptions{})
			h.Publish(testConfig("e1", 5, "a"))
			for _, st := range tt.edges {
				mustReport(t, h, st)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			err := h.WaitApplied(ctx, tt.rev)
			switch {
			case tt.blocks:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("WaitApplied = %v, want it to block", err)
				}
			case tt.wantErr:
				var re *RejectedError
				if !errors.As(err, &re) || re.EdgeID != tt.wantEdge || re.Err != "load failed" || re.Version.Epoch != "e1" {
					t.Fatalf("WaitApplied = %v, want RejectedError from %q", err, tt.wantEdge)
				}
			default:
				if err != nil {
					t.Fatalf("WaitApplied = %v, want nil", err)
				}
			}
		})
	}
}

func TestHubWaitAppliedNothingPublished(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	if err := h.WaitApplied(context.Background(), 1); err != nil {
		t.Fatalf("no edges: WaitApplied = %v", err)
	}
	mustReport(t, h, applied("a", "e1", 1))
	ch := async(func() (struct{}, error) { return struct{}{}, h.WaitApplied(context.Background(), 1) })
	assertPending(t, ch)
	h.Publish(testConfig("e1", 1, "a"))
	if r := await(t, ch, 5*time.Second); r.err != nil {
		t.Fatalf("WaitApplied after Publish = %v", r.err)
	}
}

func TestHubWaitAppliedWakesOnReport(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.recheck = time.Hour // only Report may wake the waiter
	h.Publish(testConfig("e1", 2, "a"))
	mustReport(t, h, applied("a", "e1", 1))
	mustReport(t, h, applied("b", "e1", 1))

	ch := async(func() (struct{}, error) { return struct{}{}, h.WaitApplied(context.Background(), 2) })
	assertPending(t, ch)
	mustReport(t, h, applied("a", "e1", 2))
	assertPending(t, ch)
	mustReport(t, h, applied("b", "e1", 2))
	if r := await(t, ch, 5*time.Second); r.err != nil {
		t.Fatalf("WaitApplied = %v", r.err)
	}
}

func TestHubWaitAppliedNackWhileWaiting(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 2, "a"))
	mustReport(t, h, applied("a", "e1", 1))
	mustReport(t, h, applied("b", "e1", 1))
	ch := async(func() (struct{}, error) { return struct{}{}, h.WaitApplied(context.Background(), 2) })
	assertPending(t, ch)

	st := applied("b", "e1", 1)
	st.Rejected = &Version{Epoch: "e1", Rev: 2}
	st.Error = "cert parse error"
	mustReport(t, h, st)
	r := await(t, ch, 5*time.Second)
	var re *RejectedError
	if !errors.As(r.err, &re) || re.EdgeID != "b" || re.Version.Rev != 2 || re.Err != "cert parse error" {
		t.Fatalf("WaitApplied = %v, want RejectedError from b", r.err)
	}
	if !strings.Contains(re.Error(), "cert parse error") || !strings.Contains(re.Error(), `"b"`) {
		t.Fatalf("unhelpful error text: %q", re.Error())
	}
}

func TestHubWaitAppliedIgnoresStaleEdges(t *testing.T) {
	h, clk := newTestHub(HubOptions{LiveWindow: 90 * time.Second})
	h.Publish(testConfig("e1", 3, "a"))
	mustReport(t, h, applied("laggard", "e1", 1))
	clk.Advance(60 * time.Second)
	mustReport(t, h, applied("fresh", "e1", 3))

	ch := async(func() (struct{}, error) { return struct{}{}, h.WaitApplied(context.Background(), 3) })
	assertPending(t, ch) // laggard is still live

	clk.Advance(31 * time.Second) // laggard last seen 91s ago, fresh 31s ago
	if r := await(t, ch, 5*time.Second); r.err != nil {
		t.Fatalf("WaitApplied = %v, want nil once the laggard expired", r.err)
	}

	// A stale edge's rejection does not count either.
	st := applied("gone", "e1", 1)
	st.Rejected = &Version{Epoch: "e1", Rev: 3}
	mustReport(t, h, st)
	clk.Advance(91 * time.Second)
	mustReport(t, h, applied("fresh", "e1", 3))
	if err := h.WaitApplied(context.Background(), 3); err != nil {
		t.Fatalf("WaitApplied = %v, want stale rejection ignored", err)
	}
}

func TestHubWaitAppliedContextCancel(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 1, "a"))
	mustReport(t, h, applied("a", "e1", 0))
	ctx, cancel := context.WithCancel(context.Background())
	ch := async(func() (struct{}, error) { return struct{}{}, h.WaitApplied(ctx, 1) })
	assertPending(t, ch)
	cancel()
	if r := await(t, ch, 5*time.Second); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("WaitApplied = %v, want context.Canceled", r.err)
	}
}

func TestHubManyWaiters(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	const n = 50
	chans := make([]<-chan result[*edgeconfig.Config], n)
	for i := range chans {
		chans[i] = async(func() (*edgeconfig.Config, error) { return h.Next(context.Background(), Version{}) })
	}
	c := testConfig("e1", 1, "a")
	h.Publish(c)
	for _, ch := range chans {
		if r := await(t, ch, 5*time.Second); r.err != nil || r.v != c {
			t.Fatalf("waiter got %v, %v", r.v, r.err)
		}
	}
}
