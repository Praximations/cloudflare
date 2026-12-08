package replay

import (
	"context"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

// maxSamples bounds the samples one Traffic keeps.
const maxSamples = 500_000

// RevHeader is the response header the Generations hook sets to the
// revision of the generation that served the request.
const RevHeader = "X-Replay-Rev"

// Target is one stream of requests: GET URL through Client, one request
// at a time, every Interval (or back to back when a request takes longer).
type Target struct {
	// Name labels the samples (e.g. "edge-2 shop.test").
	Name   string
	Edge   int
	Client *http.Client
	URL    string
	Header http.Header
	// Interval between request starts. Default 20ms.
	Interval time.Duration
}

// Sample is one request's outcome.
type Sample struct {
	Target  int // index into the targets
	Edge    int
	Start   time.Time
	Latency time.Duration
	// Status is the HTTP status, 0 for a transport error.
	Status    int
	EdgeError string // X-Edge-Error
	Rev       string // RevHeader
	Err       string
}

// OK reports a 2xx answer.
func (s Sample) OK() bool { return s.Status >= 200 && s.Status <= 299 }

// Traffic sends steady requests to targets until Stop. Pause skips a
// target's requests (e.g. while its edge restarts).
type Traffic struct {
	targets []Target
	stop    chan struct{}
	once    sync.Once
	wg      sync.WaitGroup

	mu       sync.Mutex
	samples  []Sample
	dropped  int
	paused   map[int]bool
	inflight map[int]bool
}

// StartTraffic starts one goroutine per target.
func StartTraffic(targets []Target) *Traffic {
	tr := &Traffic{targets: targets, stop: make(chan struct{}), paused: map[int]bool{}, inflight: map[int]bool{}}
	for i := range targets {
		tr.wg.Add(1)
		go tr.run(i)
	}
	return tr
}

func (tr *Traffic) run(i int) {
	defer tr.wg.Done()
	tg := tr.targets[i]
	every := tg.Interval
	if every <= 0 {
		every = 20 * time.Millisecond
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if tr.begin(i) {
			s := do(i, tg)
			tr.end(i, s)
		}
		select {
		case <-tr.stop:
			return
		case <-tick.C:
		}
	}
}

// do sends one request; the client's timeout bounds it (Stop lets the
// requests in flight finish).
func do(i int, tg Target) Sample {
	s := Sample{Target: i, Edge: tg.Edge, Start: time.Now()}
	req, err := http.NewRequest(http.MethodGet, tg.URL, nil)
	if err != nil {
		s.Err = err.Error()
		return s
	}
	for k, v := range tg.Header {
		req.Header[k] = v
	}
	resp, err := tg.Client.Do(req)
	if err != nil {
		s.Latency = time.Since(s.Start)
		s.Err = err.Error()
		return s
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	s.Latency = time.Since(s.Start)
	s.Status = resp.StatusCode
	s.EdgeError = resp.Header.Get("X-Edge-Error")
	s.Rev = resp.Header.Get(RevHeader)
	return s
}

// begin marks target i's request in flight unless the target is paused.
func (tr *Traffic) begin(i int) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.paused[i] {
		return false
	}
	tr.inflight[i] = true
	return true
}

// end records s and ends target i's request.
func (tr *Traffic) end(i int, s Sample) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.inflight[i] = false
	if len(tr.samples) >= maxSamples {
		tr.dropped++
		return
	}
	tr.samples = append(tr.samples, s)
}

// PauseEdge pauses (or resumes) every target of edge. Pausing returns once
// none of the edge's requests is in flight any more.
func (tr *Traffic) PauseEdge(edge int, paused bool) {
	tr.mu.Lock()
	for i, tg := range tr.targets {
		if tg.Edge == edge {
			tr.paused[i] = paused
		}
	}
	tr.mu.Unlock()
	for paused && tr.busy(edge) {
		time.Sleep(2 * time.Millisecond)
	}
}

// busy reports whether a request of edge is in flight.
func (tr *Traffic) busy(edge int) bool {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for i, tg := range tr.targets {
		if tg.Edge == edge && tr.inflight[i] {
			return true
		}
	}
	return false
}

// Stop stops starting requests and waits for those in flight (bounded by
// their clients' timeouts), whose samples are kept.
func (tr *Traffic) Stop() {
	tr.once.Do(func() { close(tr.stop) })
	tr.wg.Wait()
}

// Samples returns the samples whose request started in [from, to) (a zero
// to means no upper bound).
func (tr *Traffic) Samples(from, to time.Time) []Sample {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	var out []Sample
	for _, s := range tr.samples {
		if s.Start.Before(from) || (!to.IsZero() && !s.Start.Before(to)) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Dropped returns how many samples did not fit.
func (tr *Traffic) Dropped() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return tr.dropped
}

// Summary counts samples.
type Summary struct {
	Total, OK, Failed int
	// ByStatus counts samples by HTTP status (0: transport error).
	ByStatus map[int]int
}

// Summarize counts samples.
func Summarize(samples []Sample) Summary {
	sum := Summary{ByStatus: map[int]int{}}
	for _, s := range samples {
		sum.Total++
		if s.OK() {
			sum.OK++
		} else {
			sum.Failed++
		}
		sum.ByStatus[s.Status]++
	}
	return sum
}

// OKPercent is the share of 2xx answers in percent (100 when empty).
func (s Summary) OKPercent() float64 {
	if s.Total == 0 {
		return 100
	}
	return 100 * float64(s.OK) / float64(s.Total)
}

// Percentile returns the p-th percentile (0..100, nearest rank) of d, or 0
// for no values.
func Percentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	rank := int(p/100*float64(len(s))+0.999999) - 1
	rank = max(0, min(rank, len(s)-1))
	return s[rank]
}

// Latencies returns the latencies of samples.
func Latencies(samples []Sample) []time.Duration {
	out := make([]time.Duration, 0, len(samples))
	for _, s := range samples {
		out = append(out, s.Latency)
	}
	return out
}

// Histogram counts times into buckets of width w from start; times before
// start are ignored.
func Histogram(times []time.Time, start time.Time, w time.Duration) []int {
	var out []int
	for _, at := range times {
		if at.Before(start) {
			continue
		}
		i := int(at.Sub(start) / w)
		for len(out) <= i {
			out = append(out, 0)
		}
		out[i]++
	}
	return out
}

// DialClient returns an HTTP client that sends every request to the TCP
// address addr() returns at dial time, whatever the URL's host (so that a
// request for http://www.example.test/ reaches an edge on a loopback
// port). It keeps connections alive; CloseIdleConnections releases them.
// Redirects are not followed.
func DialClient(addr func() string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "tcp", addr())
			},
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     30 * time.Second,
		},
	}
}
