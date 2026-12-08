package e2e

import (
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// lbSite creates a route for host to the pools (failover order) and waits
// until the edges run it.
func lbSite(t *testing.T, env *testenv.Env, zoneID, host string, pools ...*model.Pool) {
	t.Helper()
	ids := make([]string, len(pools))
	for i, p := range pools {
		ids[i] = p.ID
	}
	_, rev := env.CreateRoute(zoneID, model.Route{Host: host, Pools: ids})
	env.WaitApplied(rev)
}

// tally sends n requests and counts the answers by body; any answer other
// than a 200 from an origin fails the test.
func tally(t *testing.T, client *http.Client, url string, n int) map[string]int {
	t.Helper()
	out := map[string]int{}
	for range n {
		r := send(t, client, visit{url: url})
		if r.status != http.StatusOK || r.header.Get(hdrEdgeError) != "" {
			t.Fatalf("GET %s: %s", url, r.describe())
		}
		out[r.body]++
	}
	return out
}

// within reports whether got is within tol (a fraction of n) of want.
func within(got int, want float64, n int, tol float64) bool {
	return math.Abs(float64(got)-want) <= tol*float64(n)
}

// TestFeatureLoadBalancing checks how the edge spreads requests over a
// pool's origins and fails over between pools: weighted round robin is
// exact over a cycle of the weights; weighted random stays within a wide
// statistical tolerance; ip_hash keeps each client on one origin and
// spreads the clients by weight; with active health checks, a pool keeps
// serving from its healthy origins, fails over to the fallback pool when
// all its origins are down, and takes the traffic back when they recover.
func TestFeatureLoadBalancing(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	zone, _ := env.CreateZone("lb.test", map[string]any{"ssl_mode": "flexible"})
	a, b := env.Origin(text("a")), env.Origin(text("b"))
	weighted := func(name string, s model.LBStrategy) *model.Pool {
		pa, pb := a.PoolOrigin("a"), b.PoolOrigin("b")
		pa.Weight, pb.Weight = 3, 1
		p, _ := env.CreatePool(model.Pool{Name: name, Strategy: s, Origins: []model.Origin{pa, pb}})
		return p
	}
	lbSite(t, env, zone.ID, "rr.lb.test", weighted("rr", model.LBRoundRobin))
	lbSite(t, env, zone.ID, "random.lb.test", weighted("random", model.LBRandom))
	lbSite(t, env, zone.ID, "hash.lb.test", weighted("hash", model.LBIPHash))
	c := env.HTTPClient(0)

	// Smooth weighted round robin: every cycle of 4 picks is 3 a + 1 b.
	const n = 400
	if got := tally(t, c, "http://rr.lb.test/", n); !within(got["a"], 0.75*n, n, 0.02) || got["a"]+got["b"] != n {
		t.Errorf("round robin 3:1 over %d requests: %v", n, got)
	}
	// Weighted random: expectation 300 a, standard deviation under 9; the
	// tolerance is over 6 standard deviations.
	if got := tally(t, c, "http://random.lb.test/", n); !within(got["a"], 0.75*n, n, 0.15) || got["a"]+got["b"] != n {
		t.Errorf("random 3:1 over %d requests: %v", n, got)
	}
	// ip_hash: each client address sticks to one origin, and the clients
	// spread over the origins by weight (weighted rendezvous hashing puts a
	// client on a with probability 3/4; the origins' keys differ per run).
	// Over 64 clients, all on one origin has a probability under 1e-7
	// (0.75^64), half or fewer on a under 1e-5 (4.4 standard deviations).
	const clients = 64
	perOrigin := map[string]int{}
	for i := range clients {
		src := netip.AddrFrom4([4]byte{127, 0, 10, byte(i + 1)})
		got := tally(t, env.HTTPClientFrom(0, src), "http://hash.lb.test/", 4)
		if len(got) != 1 {
			t.Errorf("ip_hash from %s: %v; want one origin", src, got)
		}
		for o := range got {
			perOrigin[o]++
		}
	}
	if perOrigin["a"]+perOrigin["b"] != clients || perOrigin["b"] == 0 || perOrigin["a"] <= clients/2 {
		t.Errorf("ip_hash over %d client addresses: %v clients per origin; want both origins, more than half on a (weight 3:1)", clients, perOrigin)
	}

	// Failover with active health checks (1s interval, one failed or
	// passed check flips an origin). Passive health stays on with the
	// shortest ejection: an origin it ejected while down stays out for the
	// ejection even after the active check sees it recover (by design: an
	// ejection lasts BaseEjection, doubling on repeats).
	p1, p2 := newSwitchOrigin(env, "p1"), newSwitchOrigin(env, "p2")
	check := &model.HealthCheck{Type: "http", Path: "/health", ExpectStatus: "200",
		Interval: model.Duration(model.MinHealthInterval), Timeout: model.Duration(model.MinHealthInterval / 2), Rise: 1, Fall: 1}
	primary, _ := env.CreatePool(model.Pool{Name: "primary", Origins: []model.Origin{p1.PoolOrigin("p1"), p2.PoolOrigin("p2")}, HealthCheck: check, Outlier: &model.OutlierDetection{BaseEjection: model.Duration(time.Second)}})
	fallback, _ := env.CreatePool(model.Pool{Name: "fallback", Origins: []model.Origin{env.Origin(text("fallback")).PoolOrigin("f")}})
	lbSite(t, env, zone.ID, "www.lb.test", primary, fallback)
	// servedBy waits until a batch of requests is answered by exactly the
	// origins in want.
	servedBy := func(what string, want ...string) {
		t.Helper()
		env.Eventually(what, func() error {
			got := map[string]int{}
			for range 8 {
				r := send(t, c, visit{url: "http://www.lb.test/"})
				if r.status != http.StatusOK {
					return fmt.Errorf("%s", r.describe())
				}
				got[r.body]++
			}
			if len(got) != len(want) {
				return fmt.Errorf("served by %v", got)
			}
			for _, w := range want {
				if got[w] == 0 {
					return fmt.Errorf("served by %v", got)
				}
			}
			return nil
		})
	}
	servedBy("the primary pool's two origins", "p1", "p2")
	p1.down.Store(true)
	servedBy("the primary pool's healthy origin", "p2")
	p2.down.Store(true)
	servedBy("the fallback pool, every primary origin down", "fallback")
	// Once failed over, no visitor sees an error.
	if got := tally(t, c, "http://www.lb.test/", 20); got["fallback"] != 20 {
		t.Errorf("after failover: %v", got)
	}
	p1.down.Store(false)
	p2.down.Store(false)
	servedBy("the recovered primary pool", "p1", "p2")
	before := p1.hits.Load() + p2.hits.Load()
	if got := tally(t, c, "http://www.lb.test/", 20); got["fallback"] != 0 || p1.hits.Load()+p2.hits.Load()-before != 20 {
		t.Errorf("after recovery: %v", got)
	}
}
