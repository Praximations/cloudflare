package configsync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// askingEdge is edge "a" of a Hub: how it asks for a config that is not have,
// and how it reports.
type askingEdge struct {
	ask  func(t *testing.T, have Version) (rev uint64)
	tell func(t *testing.T, st Status)
}

// askingEdges are the ways in which an edge gets its configs from a Hub that
// notes what it serves.
var askingEdges = map[string]func(h *Hub) askingEdge{
	"poll endpoint": func(h *Hub) askingEdge {
		var last Status // a poll repeats it
		post := func(t *testing.T, path string, req pollRequest) http.Header {
			t.Helper()
			w := httptest.NewRecorder()
			h.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(pollBody(t, req))))
			if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
				t.Fatalf("%s: %d %s", path, w.Code, w.Body)
			}
			return w.Header()
		}
		return askingEdge{
			ask: func(t *testing.T, have Version) uint64 {
				got, _ := headerVersion(post(t, PollPath, pollRequest{EdgeID: "a", Have: have, Status: &last}))
				return got.Rev
			},
			tell: func(t *testing.T, st Status) {
				last = st
				post(t, ReportPath, pollRequest{EdgeID: "a", Status: &st})
			},
		}
	},
	"in-process": func(h *Hub) askingEdge {
		src := h.SourceFor("a")
		return askingEdge{
			ask: func(t *testing.T, have Version) uint64 {
				c, err := nextWithin(src, have, time.Second)
				if err != nil {
					t.Fatal(err)
				}
				return c.Rev
			},
			tell: func(t *testing.T, st Status) {
				if err := src.Report(context.Background(), st); err != nil {
					t.Fatal(err)
				}
			},
		}
	},
}

// Whoever can answer an edge in place of the control plane names any number.
// So the refusal of a revision counts only if the Hub had served the edge
// that revision before the edge first reported it, whenever it was published.
func TestHubRejectedEarly(t *testing.T) {
	const unsigned = "no signature"
	v := func(rev uint64) Version { return Version{Epoch: "e1", Rev: rev} }
	type env struct {
		askingEdge
		h       *Hub
		targets *targetTable
	}
	newEnv := func(asking func(*Hub) askingEdge) env {
		targets := newTargetTable(targetAnswer{}) // no target: the latest config
		h, _ := newTestHub(HubOptions{Target: targets.Target})
		return env{asking(h), h, targets}
	}
	type step = func(*testing.T, env)
	says := func(st Status) step {
		return func(t *testing.T, e env) { e.tell(t, st) }
	}
	refusesVersion := func(r Version, why string) step {
		st := applied("a", "e1", 4)
		st.Rejected, st.Error = &r, why
		return says(st)
	}
	refuses := func(rev uint64, why string) step { return refusesVersion(v(rev), why) }
	runs4 := says(applied("a", "e1", 4))
	publish := func(rev uint64) step {
		return func(_ *testing.T, e env) { e.h.Publish(testConfig("e1", rev, "x")) }
	}
	gets := func(rev uint64) step {
		return func(t *testing.T, e env) {
			if got := e.ask(t, v(4)); got != rev {
				t.Fatalf("served %d, want %d", got, rev)
			}
		}
	}
	goesBackTo4 := func(t *testing.T, e env) {
		e.targets.set("a", 4, true)
		if got := e.ask(t, v(5)); got != 4 {
			t.Fatalf("served %d, want 4", got)
		}
	}
	type steps []step
	for name, tt := range map[string]struct {
		steps steps // the edge runs 4, and says so
		early bool
	}{
		"before the publish":              {steps{publish(4), refuses(5, unsigned), publish(5)}, true},
		"after the publish, not served":   {steps{publish(4), publish(5), refuses(5, unsigned)}, true},
		"far ahead":                       {steps{publish(5), gets(5), refuses(1<<60, unsigned)}, true},
		"nothing is published":            {steps{refuses(5, unsigned), publish(5)}, true},
		"told again after it was served":  {steps{publish(4), refuses(5, unsigned), publish(5), gets(5), refuses(5, unsigned)}, true},
		"another one, neither was served": {steps{publish(5), refuses(5, unsigned), refuses(6, unsigned), refuses(5, unsigned)}, true},

		"served":                             {steps{publish(5), gets(5), refuses(5, unsigned)}, false},
		"served, and an earlier one before":  {steps{publish(5), gets(5), publish(7), gets(7), refuses(7, unsigned)}, false},
		"served, and an earlier one after":   {steps{publish(4), publish(5), gets(5), goesBackTo4, refuses(5, unsigned)}, false},
		"served, for another reason":         {steps{publish(4), refuses(5, unsigned), publish(5), gets(5), refuses(5, "cert parse error")}, false},
		"served, after a report without it":  {steps{publish(4), refuses(5, unsigned), publish(5), gets(5), runs4, refuses(5, unsigned)}, false},
		"served, after a refusal of another": {steps{publish(4), refuses(5, unsigned), refuses(6, unsigned), publish(5), gets(5), refuses(5, unsigned)}, false},
	} {
		for how, asking := range askingEdges {
			t.Run(name+"/"+how, func(t *testing.T) {
				e := newEnv(asking)
				h := e.h
				runs4(t, e)
				for _, step := range tt.steps {
					step(t, e)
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
				e.tell(t, applied("a", "e1", 5))
				if err := h.WaitApplied(context.Background(), 5); err != nil || h.Edges()[0].RejectedEarly {
					t.Errorf("once it runs 5: WaitApplied = %v, RejectedEarly = %t", err, h.Edges()[0].RejectedEarly)
				}
			})
		}
	}

	// A refusal that names no revision is not judged here.
	for _, r := range []Version{{}, {Epoch: "e1"}, {Rev: 5}} {
		e := newEnv(askingEdges["poll endpoint"])
		publish(4)(t, e)
		refusesVersion(r, unsigned)(t, e)
		if e.h.Edges()[0].RejectedEarly {
			t.Errorf("a refusal of %+v is early", r)
		}
	}
}

// Hub.Next does not know who asks: an edge that reports with Hub.Report may
// have any published config.
func TestHubRejectedEarlyWithoutSource(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	st := applied("a", "e1", 4)
	for _, tt := range []struct {
		refuses uint64
		early   bool
	}{{4, true}, {5, false}, {6, true}, {4, false}} {
		st.Rejected = &Version{Epoch: "e1", Rev: tt.refuses}
		mustReport(t, h, st)
		if got := h.Edges()[0].RejectedEarly; got != tt.early {
			t.Errorf("refusal of %d with %v published: early = %t, want %t", tt.refuses, h.Current() != nil, got, tt.early)
		}
		h.Publish(testConfig("e1", 5, "x"))
	}
}

// An edge whose watchdog refuses the config that it runs took that config: the
// refusal is genuine, whichever process of the control plane served it.
func TestHubWatchdogVerdict(t *testing.T) {
	for _, tt := range []struct {
		refuses uint64
		alarms  []string
		early   bool
	}{
		{5, []string{"stale", AlarmWatchdogNoFallback}, false},
		{5, []string{"stale"}, true}, // an edge of an earlier build goes on reporting a claim after it took the revision
		{6, []string{AlarmWatchdogNoFallback}, true},
	} {
		h, _ := newTestHub(HubOptions{})
		h.Publish(testConfig("e1", 6, "x"))
		st := applied("a", "e1", 5)
		st.Rejected, st.Error, st.Alarms = &Version{Epoch: "e1", Rev: tt.refuses}, "why", tt.alarms
		askingEdges["poll endpoint"](h).tell(t, st)
		if got := h.Edges()[0].RejectedEarly; got != tt.early {
			t.Errorf("runs 5, refuses %d, alarms %v: early = %t, want %t", tt.refuses, tt.alarms, got, tt.early)
		}
	}
}

// A report can be held up on its way until the edge has sent a later one. The
// refusal in it may be of a claim, while the edge has taken the genuine
// revision since. A refusal that still holds comes again with the next request.
func TestHubOvertakenRefusal(t *testing.T) {
	h, _ := newTestHub(HubOptions{})
	h.Publish(testConfig("e1", 5, "x"))
	start := time.Now()
	post := func(path string, sent int, st Status) {
		t.Helper()
		w := httptest.NewRecorder()
		h.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(pollBody(t, pollRequest{EdgeID: "a", Have: st.Applied, Status: &st,
			Sent: start.Add(time.Duration(sent) * time.Second)}))))
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	refuses := applied("a", "e1", 4)
	refuses.Rejected, refuses.Error = &Version{Epoch: "e1", Rev: 5}, "no signature"
	refused := func() bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		re, err := (*RejectedError)(nil), h.WaitApplied(ctx, 5)
		return errors.As(err, &re)
	}
	post(PollPath, 6, refuses) // served 5, after it refused a claim of 5
	post(ReportPath, 7, applied("a", "e1", 5))
	post(ReportPath, 1, refuses) // the first report of that refusal, which the edge gave up on
	if got := h.Edges()[0]; got.Rejected != nil || got.Error != "" || refused() {
		t.Errorf("the overtaken refusal of a claim counts: %+v", got.Status)
	}
	post(ReportPath, 8, applied("a", "e1", 5))
	post(ReportPath, 2, refuses) // the edge was started again, and its clock is behind
	post(PollPath, 3, refuses)
	if got := h.Edges()[0]; got.Rejected == nil || got.RejectedEarly || !refused() {
		t.Errorf("a genuine refusal does not count after the edge's clock went back: %+v", got)
	}
}

// An edge of an earlier build that refused a claim of a revision says that it
// has it, and would never ask for the genuine one. It is served the config it
// runs, once, and then asks for that one.
func TestHubOffersAgainAfterAClaim(t *testing.T) {
	v := func(rev uint64) Version { return Version{Epoch: "e1", Rev: rev} }
	refuses5 := func(runs Version) Status {
		st := applied("a", runs.Epoch, runs.Rev)
		st.Rejected, st.Error = &Version{Epoch: "e1", Rev: 5}, "no signature"
		return st
	}
	newEdge := func(st Status) askingEdge {
		targets := newTargetTable(targetAnswer{})
		targets.set("a", 5, true)
		h, _ := newTestHub(HubOptions{Target: targets.Target})
		h.Publish(testConfig("e1", 4, "x"))
		h.Publish(testConfig("e1", 5, "x"))
		e := askingEdges["poll endpoint"](h)
		e.tell(t, st)
		return e
	}
	e := newEdge(refuses5(v(4)))
	for i, step := range []struct{ have, want uint64 }{
		{5, 4}, {4, 5},
		{5, 0}, // it refuses the genuine one too: enough
	} {
		if got := e.ask(t, v(step.have)); got != step.want {
			t.Fatalf("step %d: has %d, served %d, want %d", i, step.have, got, step.want)
		}
	}
	for name, st := range map[string]Status{
		"runs it, and still reports the claim": refuses5(v(5)),
		"runs nothing":                         refuses5(Version{}),
		"runs a config of another store":       refuses5(Version{Epoch: "e0", Rev: 4}),
		"runs one that is not retained":        refuses5(v(3)),
		"refuses nothing":                      applied("a", "e1", 4),
	} {
		if got := newEdge(st).ask(t, v(5)); got != 0 {
			t.Errorf("%s: says it has 5, served %d", name, got)
		}
	}
}
