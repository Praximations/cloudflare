package replay

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// okHandler answers 200 with body.
func okHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, body)
	})
}

// stagedPlan is the normal lane's plan (canary, 10%, 50%, 100%) with
// every bake shortened to bake.
func stagedPlan(bake time.Duration) map[rollout.Lane][]rollout.Stage {
	return map[rollout.Lane][]rollout.Stage{rollout.LaneNormal: {
		{Name: "canary", Bake: bake},
		{Name: "10%", Percent: 10, Bake: bake},
		{Name: "50%", Percent: 50, Bake: bake},
		{Name: "100%", Percent: 100},
	}}
}

// canaryPlan is a two-stage plan: canary (baking bake), then every edge.
func canaryPlan(bake time.Duration) map[rollout.Lane][]rollout.Stage {
	return map[rollout.Lane][]rollout.Stage{rollout.LaneNormal: {
		{Name: "canary", Bake: bake},
		{Name: "100%", Percent: 100},
	}}
}

// withChaos returns an Options.Edge func that makes edge 0 the canary
// (when canary is set) and installs gens' Chaos hook on every edge,
// keeping the Tune testenv sets.
func withChaos(gens *Generations, canary bool, more func(i int, o *edge.Options)) func(int, *assemble.EdgeConfig) {
	return func(i int, cfg *assemble.EdgeConfig) {
		if canary && i == 0 {
			cfg.Cohort = "canary"
		}
		tune := cfg.Tune
		cfg.Tune = func(o *edge.Options) {
			if tune != nil {
				tune(o)
			}
			if gens != nil {
				o.Chaos = gens.Hook(i)
			}
			if more != nil {
				more(i, o)
			}
		}
	}
}

// envClient returns a keep-alive client of testenv edge i's HTTP listener,
// closed at the end of the test.
func envClient(t *testing.T, env *testenv.Env, i int) *http.Client {
	e := env.Edge(i)
	c := DialClient(func() string { return e.Addrs().HTTP }, 10*time.Second)
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// envClients returns envClient of every edge.
func envClients(t *testing.T, env *testenv.Env) []*http.Client {
	var out []*http.Client
	for i := range env.Edges() {
		out = append(out, envClient(t, env, i))
	}
	return out
}

// fleetClients returns the client of every Fleet edge, closed at the end
// of the test.
func fleetClients(t *testing.T, f *Fleet) []*http.Client {
	var out []*http.Client
	for i := range f.Edges() {
		out = append(out, fleetClient(t, f, i))
	}
	return out
}

// fleetClient is envClient for a Fleet edge.
func fleetClient(t *testing.T, f *Fleet, i int) *http.Client {
	c := f.Edge(i).Client()
	t.Cleanup(c.CloseIdleConnections)
	return c
}

// steady starts traffic: every client GETs http://www.<host>/ for every
// host every interval. It is stopped at the end of the test (before the
// platform's teardown, registered earlier).
func steady(t *testing.T, clients []*http.Client, hosts []string, interval time.Duration) *Traffic {
	var targets []Target
	for i, c := range clients {
		for _, h := range hosts {
			targets = append(targets, Target{Name: fmt.Sprintf("edge-%d %s", i, h), Edge: i, Client: c, URL: "http://www." + h + "/", Interval: interval})
		}
	}
	tr := StartTraffic(targets)
	t.Cleanup(tr.Stop)
	return tr
}

// waitTraffic waits until every edge of tr answered n requests with 2xx
// since from.
func waitTraffic(t *testing.T, tr *Traffic, edges int, from time.Time, n int) {
	t.Helper()
	Eventually(t, 10*time.Second, "steady traffic answered by every edge", func() error {
		ok := make([]int, edges)
		for _, s := range tr.Samples(from, time.Time{}) {
			if s.OK() && s.Edge < edges {
				ok[s.Edge]++
			}
		}
		for i, c := range ok {
			if c < n {
				return fmt.Errorf("edge %d answered %d requests with 2xx (of %d wanted); samples %v", i, c, n, Summarize(tr.Samples(from, time.Time{})).ByStatus)
			}
		}
		return nil
	})
}

// rolloutOf returns the rollout status of svc.
func rolloutOf(t *testing.T, svc *control.Service) control.RolloutStatus {
	t.Helper()
	st, err := svc.RolloutStatus(context.Background())
	if err != nil {
		t.Fatalf("rollout status: %v", err)
	}
	return st
}

// held formats the violations the candidate was held for.
func held(st control.RolloutStatus) string {
	var parts []string
	for _, v := range st.Held {
		parts = append(parts, v.Message)
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

// killswitchZone returns zone when cfg's policy for zone carries a managed
// ruleset execute rule with disabled rules (the killswitch of the Dec 5
// replay), else "".
func killswitchZone(cfg *edgeconfig.Config, zone string) string {
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		if z.Name != zone || z.Policy == nil {
			continue
		}
		for _, ph := range z.Policy.Phases {
			for _, r := range ph.Rules {
				if r.Action == policy.ActionExecute && r.Params != nil && r.Params.Execute != nil && len(r.Params.Execute.Disabled) > 0 {
					return zone
				}
			}
		}
	}
	return ""
}

// storeRev returns the store's latest revision (GET /config/status).
func storeRev(c Caller) uint64 {
	var st struct {
		StoreRev uint64 `json:"store_rev"`
	}
	c.Call("GET", "/api/v1/config/status", nil, &st)
	return st.StoreRev
}

// ms formats d in milliseconds (two decimals below 10 ms).
func ms(d time.Duration) string {
	if d < 10*time.Millisecond && d > -10*time.Millisecond {
		return fmt.Sprintf("%.2f ms", float64(d)/float64(time.Millisecond))
	}
	return fmt.Sprintf("%d ms", d.Milliseconds())
}

// pct formats a share in percent.
func pct(part, total float64) string {
	if total == 0 {
		return "0.00%"
	}
	return fmt.Sprintf("%.2f%%", 100*part/total)
}

// appliedRevs returns every edge's applied revision.
func appliedRevs(env *testenv.Env) []uint64 {
	var out []uint64
	for _, e := range env.Edges() {
		out = append(out, e.Status().Applied.Rev)
	}
	return out
}
