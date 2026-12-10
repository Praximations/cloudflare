package edge

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// stepClock advances by step at every reading (so a policy phase "takes"
// the readings it makes), and by Advance.
type stepClock struct {
	mu   sync.Mutex
	t    time.Time
	step time.Duration
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(c.step)
	return c.t
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// throttlingEdge returns an edge whose zone has a block rule and whose
// security runtime has a tiny policy CPU share on its own stepping clock:
// a phase evaluated puts the zone seconds ahead of its share, so the
// phases after it are throttled (503 policy_limited) until the clock
// catches up.
func throttlingEdge(t *testing.T) (*Edge, *stepClock) {
	t.Helper()
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{Now: newClock().Now})
	clk := &stepClock{t: t0, step: time.Millisecond}
	e.rts.sec = security.NewRuntime(security.Options{
		Logger: quietLogger(), Now: clk.Now,
		ZoneCPUShare: 0.001 / float64(runtime.GOMAXPROCS(0)), ZoneCPUBurst: 100 * time.Millisecond,
	})
	mustLoad(t, e, testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "admin", Expression: `http.path starts_with "/admin"`, Action: "block"},
		}}}}
	}))
	return e, clk
}

// throttleOnce sends requests until one is throttled.
func throttleOnce(t *testing.T, e *Edge) {
	t.Helper()
	before := e.rts.sec.Stats().ZoneThrottled
	for range 20 {
		rec := do(e.Handler(), "GET", "http://"+testHost+"/")
		if e.rts.sec.Stats().ZoneThrottled > before {
			if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("X-Edge-Error") != security.ErrPolicyLimited {
				t.Fatalf("throttled request: %d %q; want 503 policy_limited", rec.Code, rec.Header().Get("X-Edge-Error"))
			}
			return
		}
	}
	t.Fatalf("no request was throttled (stats %+v)", e.rts.sec.Stats())
}

// TestPolicyLimitedIsNotAnEdgeFault pins what security.ErrPolicyLimited
// documents (review finding costfix-5: it claimed the rollout gates ignore
// it too). A request a limit answers 503 policy_limited is not an edge
// fault: the gate counters the edge reports leave it out of EdgeErrors, so
// the watchdog never reverts a configuration for it, and count it in
// Errors5xx, which the rollout gates compare between a candidate and the
// control group, like any 5xx.
func TestPolicyLimitedIsNotAnEdgeFault(t *testing.T) {
	e, _ := throttlingEdge(t)
	gate := func() configsync.GateMetrics {
		st, _ := e.buildStatus(time.Now())
		return st.Gate
	}
	before := gate()
	throttleOnce(t, e)
	after := gate()
	if after.EdgeErrors != before.EdgeErrors {
		t.Errorf("edge errors %d -> %d after a 503 policy_limited; want unchanged (not an edge fault)", before.EdgeErrors, after.EdgeErrors)
	}
	if after.Errors5xx <= before.Errors5xx {
		t.Errorf("5xx %d -> %d after a 503 policy_limited; want it counted (the rollout gates compare 5xx rates)", before.Errors5xx, after.Errors5xx)
	}
}

// TestSecurityLimitMetrics: the security stage's limit counters, the
// zones' policy CPU and the zones being throttled are exported.
func TestSecurityLimitMetrics(t *testing.T) {
	e, _ := throttlingEdge(t)
	throttleOnce(t, e)
	st := e.rts.sec.Stats()
	body := admin(e.AdminHandler(), "/metrics", "").Body.String()
	for _, want := range []string{
		fmt.Sprintf("\nedge_security_zone_throttled_total %d\n", st.ZoneThrottled),
		fmt.Sprintf("\nedge_security_limit_fail_closed_total %d\n", st.LimitFailClosed),
		"\nedge_security_budget_exceeded_total 0\n",
		"\nedge_security_zones_throttled 1\n",
		"# TYPE edge_security_zone_cpu_seconds_total counter",
		"# TYPE edge_security_zones_throttled gauge",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if st.ZoneThrottled == 0 || st.LimitFailClosed == 0 {
		t.Errorf("stats %+v", st)
	}
	z, _ := e.rts.sec.ZoneCPU(testZoneID)
	if want := fmt.Sprintf("\nedge_security_zone_cpu_seconds_total %g\n", z.Used.Seconds()); z.Used <= 0 || !strings.Contains(body, want) {
		t.Errorf("/metrics lacks %q (zone %+v)", want, z)
	}
	if err := e.reg.Err(); err != nil {
		t.Fatalf("registry error: %v", err)
	}
}
