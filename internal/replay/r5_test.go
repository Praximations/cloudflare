package replay

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR5 = Scenario{
	ID:         "R5",
	Name:       "topology shrinks to one location",
	FaultClass: "the health/topology feed marks all but one (then all) locations down; then the feed goes stale",
	Incident:   "2025-07-14 (1.1.1.1: a topology change withdrew the resolver prefixes from every location)",
	Protection: "DNS steering floors: at most 50% removed, at least 2 answers, all down = fail open, stale feed ignored",
	Hypotheses: "H2 (topology shrink); O10's approach (answer-set floors; H10 itself is about RTT, failover time and mis-mapping)",
}

// dnsProbe queries www.<zone> A on every edge every 10ms and records the
// answer sizes.
type dnsProbe struct {
	mu      sync.Mutex
	answers []dnsAnswer
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

type dnsAnswer struct {
	edge  int
	at    time.Time
	n     int // A records; -1 on a transport error
	rcode int
}

func startDNSProbe(env *testenv.Env, name string) *dnsProbe {
	ctx, cancel := context.WithCancel(context.Background())
	p := &dnsProbe{cancel: cancel}
	for i := range env.Edges() {
		c := env.DNS(i)
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			tick := time.NewTicker(10 * time.Millisecond)
			defer tick.Stop()
			for {
				m := new(dns.Msg)
				m.SetQuestion(dns.Fqdn(name), dns.TypeA)
				m.RecursionDesired = false
				a := dnsAnswer{edge: i, at: time.Now(), n: -1}
				if in, err := c.Exchange("udp", m); err == nil {
					a.rcode = in.Rcode
					a.n = 0
					for _, rr := range in.Answer {
						if _, ok := rr.(*dns.A); ok {
							a.n++
						}
					}
				}
				p.mu.Lock()
				if len(p.answers) < maxSamples {
					p.answers = append(p.answers, a)
				}
				p.mu.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
	return p
}

func (p *dnsProbe) stop() {
	p.cancel()
	p.wg.Wait()
}

// since returns the answers at or after t.
func (p *dnsProbe) since(t time.Time) []dnsAnswer {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []dnsAnswer
	for _, a := range p.answers {
		if !a.at.Before(t) {
			out = append(out, a)
		}
	}
	return out
}

// settled waits until every edge's latest n answers all had want A
// records, and reports whether they did in time.
func (p *dnsProbe) settled(edges, want int, from time.Time) (bool, time.Time) {
	return WaitUntil(10*time.Second, func() bool {
		last := map[int][]int{}
		for _, a := range p.since(from) {
			last[a.edge] = append(last[a.edge], a.n)
		}
		for i := range edges {
			l := last[i]
			if len(l) < 3 {
				return false
			}
			for _, n := range l[len(l)-3:] {
				if n != want {
					return false
				}
			}
		}
		return true
	})
}

// testR5: two edges answer for a proxied name whose platform addresses
// sit in five locations (pop-0..pop-4, one IPv4 and one IPv6 address
// each). A feed marks pop-1..pop-4 down, then all five, then (all but one
// again) goes stale. The A answers must never be empty nor drop below the
// floor (2), all-down must fail open to all five, and a stale feed must be
// ignored once its MaxStale passed.
func testR5(t *testing.T, res *Result) {
	const pops = 5
	feed := NewFeed()
	var addrs []edgeconfig.EdgeAddr
	for i := range pops {
		id := fmt.Sprintf("pop-%d", i)
		addrs = append(addrs,
			edgeconfig.EdgeAddr{IP: fmt.Sprintf("192.0.2.%d", 81+i), NodeID: id},
			edgeconfig.EdgeAddr{IP: fmt.Sprintf("2001:db8::%d", 81+i), NodeID: id})
	}
	env := testenv.Start(t, testenv.Options{
		Edges: 2,
		Control: func(o *control.Options) {
			p := testenv.Platform()
			p.EdgeAddrs = addrs
			o.Platform = p
		},
		Edge: withChaos(nil, false, func(_ int, o *edge.Options) { o.Feed = feed }),
	})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	_, rev := Site(env, "steer.test", origin, nil)
	env.WaitApplied(rev)
	feed.Set(nil, time.Now(), time.Hour)
	probe := startDNSProbe(env, "www.steer.test")
	t.Cleanup(probe.stop)
	start := time.Now()
	all := []string{"pop-0", "pop-1", "pop-2", "pop-3", "pop-4"}

	healthy, _ := probe.settled(2, pops, start)
	t1 := time.Now()
	feed.Set(all[1:], time.Now(), time.Hour)
	shrunk, _ := probe.settled(2, 3, t1)
	shrunkAnswers := lastAnswers(probe.since(t1))

	t2 := time.Now()
	feed.Set(all, time.Now(), time.Hour)
	failOpen, _ := probe.settled(2, pops, t2)

	t3 := time.Now()
	const feedStale = time.Second
	generated := time.Now()
	feed.Set(all[1:], generated, feedStale)
	staleShrunk, _ := probe.settled(2, 3, t3)
	t4 := time.Now()
	ignored, ignoredAt := probe.settled(2, pops, t4)
	probe.stop()

	answers := probe.since(start)
	minN, empty, errs := -1, 0, 0
	for _, a := range answers {
		switch {
		case a.n < 0:
			errs++
		case a.n == 0:
			empty++
		}
		if a.n >= 0 && (minN < 0 || a.n < minN) {
			minN = a.n
		}
	}
	staleAfter := time.Duration(0)
	if ignored {
		staleAfter = ignoredAt.Sub(generated)
	}
	res.KeyMetric("A answers: healthy / 4 of 5 down / 5 of 5 down", "%d / %s / %d", pops, shrunkAnswers, pops)
	res.KeyMetric("fewest A records in any answer", "%d (empty answers %d of %d)", minN, empty, len(answers))
	res.Metric("stale feed (MaxStale "+ms(feedStale)+") ignored after", "%s from its generation", ms(staleAfter))
	res.Metric("DNS queries", "%d, transport errors %d", len(answers), errs)
	res.Check("healthy feed: every location answered", "5", healthy, "%t", healthy)
	res.Check("4 of 5 locations down: floor keeps the answer at 3", "3 (remove at most 50%, keep >= 2)", shrunk, "%s", shrunkAnswers)
	res.Check("5 of 5 down: fail open to the full set", "5", failOpen, "%t", failOpen)
	res.Check("never empty, never below the floor", ">= 2 A records, 0 empty answers", minN >= 2 && empty == 0, "min %d, empty %d", minN, empty)
	res.Check("stale feed ignored (fail open)", "full set within MaxStale + 1 s", staleShrunk && ignored && staleAfter <= feedStale+time.Second, "%s", msIf(ignored, staleAfter))
	res.Note("The feed is observed state (contract C4): it is not held for approval like a config change; its protection is the edge-side floors replayed here. A topology change made through config (fewer platform addresses) goes through the diff guard, whose shrink rule only applies to sections of at least 10 items.")
}

// lastAnswers formats the distinct answer sizes of the last answers per
// edge.
func lastAnswers(as []dnsAnswer) string {
	last := map[int]int{}
	for _, a := range as {
		last[a.edge] = a.n
	}
	var out []string
	for _, e := range slices.Sorted(maps.Keys(last)) {
		out = append(out, fmt.Sprintf("edge-%d: %d", e, last[e]))
	}
	return fmt.Sprint(out)
}
