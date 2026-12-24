package replay

import (
	"crypto/ed25519"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR8e = Scenario{
	ID:         "R8e",
	Name:       "a later build's settings in a mixed fleet",
	FaultClass: "the control plane sends settings that part of the fleet does not have",
	Incident:   "none (an upgrade that is not finished)",
	Protection: "an edge ignores a setting it does not know, answers 503 edge_too_old for a zone that needs one, and reports both; the rollout gate counts those answers as requests and not as errors",
	Hypotheses: "none",
}

func init() {
	i := slices.IndexFunc(scenarios, func(s struct {
		sc Scenario
		fn func(t *testing.T, res *Result)
	}) bool {
		return s.sc.ID == "R9"
	})
	if i < 0 {
		i = len(scenarios)
	}
	scenarios = slices.Insert(scenarios, i, struct {
		sc Scenario
		fn func(t *testing.T, res *Result)
	}{scR8e, testR8e})
}

// testR8e: edges 0 (the canary) to 2 run this build and edges 3 and 4 the
// control plane's later one (testenv.LaterBuild). One zone gets a setting
// this build does not know, then another zone one it may not ignore. Both
// changes must reach the whole fleet in stages, although the canary answers
// 503 for the second zone, and no other zone may lose a request.
func testR8e(t *testing.T, res *Result) {
	const (
		edges   = 5
		earlier = 3 // edges 0 to 2
		minReqs = 20
		bake    = 600 * time.Millisecond
		every   = 20 * time.Millisecond
	)
	key := replayKey("A")
	later := &testenv.LaterBuild{Key: key}
	f := StartFleet(t, FleetOptions{
		Edges: edges,
		Control: func(o *control.Options) {
			o.RolloutLane = rollout.LaneNormal
			o.RolloutPlans = stagedPlan(bake)
			o.RolloutSeedWait = 300 * time.Millisecond
			o.RolloutGate = rollout.GateOptions{ApplyTimeout: 5 * time.Second, MinRequests: minReqs}
			o.SigningKeys = []ed25519.PrivateKey{key}
		},
		Edge: func(i int, cfg *assemble.EdgeConfig) {
			if i == 0 {
				cfg.Cohort = "canary"
			}
			cfg.TrustedKeys = edgeconfig.NewKeys(pub(key))
			cfg.Tune = func(o *edge.Options) {
				o.Watchdog.Window = FleetWatchdogWindow
				o.ReportInterval = 50 * time.Millisecond
				if i < earlier {
					o.Source = later.Wrap(o.Source)
				}
			}
		},
	})
	origin := f.Origin(okHandler("origin"))
	settingZone, _ := Site(f, "setting.test", origin, nil)
	needZone, _ := Site(f, "need.test", origin, nil)
	_, rev := Site(f, "plain.test", origin, nil)
	hosts := []string{"setting.test", "need.test", "plain.test"}
	const needTarget = 1 // index in hosts
	f.WaitApplied(rev, 30*time.Second)
	waitSettled(t, f, rev)

	tr := steady(t, fleetClients(t, f), hosts, every)
	warm := time.Now()
	waitTraffic(t, tr, edges, warm, 10)

	var problems, misreported []string
	// roll waits until the rollout of rev ended and the watchdogs judged it.
	roll := func(step string, rev uint64, started time.Time) time.Duration {
		t.Helper()
		var st control.RolloutStatus
		Eventually(t, 30*time.Second, "the rollout of "+step+" ends", func() error {
			st = f.Rollout()
			if st.Phase == rollout.PhaseHalted || st.Phase == rollout.PhaseHeld || st.Phase == rollout.PhaseComplete && st.Stable >= rev {
				return nil
			}
			return fmt.Errorf("phase %s, stable %d, want %d", st.Phase, st.Stable, rev)
		})
		took := time.Since(started)
		if st.Phase != rollout.PhaseComplete {
			problems = append(problems, fmt.Sprintf("%s: %s at stage %d (halt %q, held for %s)", step, st.Phase, st.Stage, st.Halt, held(st)))
			return took
		}
		time.Sleep(2 * FleetWatchdogWindow)
		for i := range edges {
			if s := f.Edge(i).Status(); s.Applied.Rev < rev || s.Rejected != nil || s.Reverted != nil {
				problems = append(problems, fmt.Sprintf("%s: %s applied %d, rejected %v, reverted %v", step, f.Edge(i).ID(), s.Applied.Rev, s.Rejected, s.Reverted))
			}
		}
		return took
	}
	// lists checks the reports of every edge and the status lines.
	lists := func(step string, ignored, unmet []string, lines ...string) {
		t.Helper()
		for i := range edges {
			s, ign, un := f.Edge(i).Status(), ignored, unmet
			if i >= earlier {
				ign, un = nil, nil
			}
			if !slices.Equal(s.IgnoredSettings, ign) || !slices.Equal(s.UnmetRequirements, un) {
				misreported = append(misreported, fmt.Sprintf("%s: %s ignores %q and lacks %q", step, f.Edge(i).ID(), s.IgnoredSettings, s.UnmetRequirements))
			}
		}
		var st control.ConfigStatus
		f.Call("GET", "/api/v1/config/status", nil, &st)
		ok := len(st.Warnings) == len(lines)
		for i := 0; ok && i < len(lines); i++ {
			ok = strings.HasPrefix(st.Warnings[i], lines[i])
		}
		if !ok {
			misreported = append(misreported, fmt.Sprintf("%s: config status warnings %q", step, st.Warnings))
		}
	}
	setting, need := []string{testenv.LaterSetting}, []string{"x-test-need"}
	ignoredLine := fmt.Sprintf("ignored_settings: %d connected edge(s) ", earlier)
	unmetLine := fmt.Sprintf("unmet_requirements: %d connected edge(s) ", earlier)
	record := func(zone, content string) (string, uint64) {
		var r model.Record
		rev := f.Call("POST", "/api/v1/zones/"+zone+"/dns_records", model.Record{Name: "later", Type: "TXT", Content: content}, &r)
		return "/api/v1/zones/" + zone + "/dns_records/" + r.ID, rev
	}

	at := time.Now()
	settingRec, rev := record(settingZone, "x_test_setting")
	res.KeyMetric("setting it may ignore: change to complete", "%s", ms(roll("the setting to ignore", rev, at)))
	lists("the setting to ignore", setting, nil, ignoredLine)

	at = time.Now()
	needRec, rev := record(needZone, "requires=x-test-need")
	res.KeyMetric("setting it may not ignore: change to complete", "%s", ms(roll("the requirement", rev, at)))
	res.Check("both rollouts complete, no halt, no hold, no rejection, no watchdog revert", "none", len(problems) == 0, "%s", orNone(problems))
	res.StopIfGap(t)
	lists("the requirement", setting, need, ignoredLine, unmetLine)
	canary, st := f.Edge(0).Status().Gate, tr.Samples(at, time.Time{})

	back := time.Now()
	f.Call("DELETE", needRec, nil, nil)
	rev = f.Call("DELETE", settingRec, nil, nil)
	roll("an ordinary config", rev, back)
	lists("an ordinary config", nil, nil)
	normal := time.Now()
	waitTraffic(t, tr, edges, normal, 10)
	tr.Stop()
	res.Check("every edge reports exactly what it ignores and lacks, and the config status sums it up", "3 of 5 edges, then none", len(misreported) == 0, "%s", orNone(misreported))
	res.Check("the ordinary config reaches every edge, with no halt, hold, rejection or watchdog revert", "none", len(problems) == 0, "%s", orNone(problems))

	// What visitors got. A target is (edge, host).
	var others, wrong, tooOld, needLater int
	first := map[int]time.Time{} // edge -> its first edge_too_old
	after := Summarize(tr.Samples(normal, time.Time{}))
	for _, s := range tr.Samples(warm, time.Time{}) {
		switch host := s.Target % len(hosts); {
		case s.OK():
		case host != needTarget:
			others++
		case s.Edge >= earlier:
			needLater++
		case s.Status == http.StatusServiceUnavailable && s.EdgeError == "edge_too_old":
			tooOld++
			if _, ok := first[s.Edge]; !ok {
				first[s.Edge] = s.Start
			}
		default:
			wrong++
		}
	}
	all := Summarize(tr.Samples(warm, time.Time{}))
	res.Metric("requests", "%d (%d answered 503 edge_too_old)", all.Total, tooOld)
	res.Check("requests of the other zones that failed, on any edge", "0", others == 0, "%d", others)
	res.Check("requests of the zone that failed on the edges of the later build", "0", needLater == 0, "%d", needLater)
	res.Check("edges of this build that answered 503 edge_too_old for the zone, and nothing else that failed", "3, 0 others", len(first) == earlier && wrong == 0, "%d, %d others", len(first), wrong)
	var alone time.Duration // how long the canary answered 503 alone
	for i := 1; i < earlier; i++ {
		if d := first[i].Sub(first[0]); alone == 0 || d < alone {
			alone = d
		}
	}
	res.Check("the canary answered 503 alone for a bake before the next edge", ">= "+ms(bake), alone >= bake, "%s", ms(alone))
	res.Check("the canary's gate counters hold its requests and no error", fmt.Sprintf(">= %d requests, 0 errors", minReqs),
		canary.Requests >= minReqs && canary.Errors5xx == 0, "%d requests, %d errors (%d of the fleet's answers were not 2xx)", canary.Requests, canary.Errors5xx, Summarize(st).Failed)
	res.Check("failed requests after the ordinary config, on every edge and zone", "0", after.Failed == 0 && after.Total > 0, "%d of %d", after.Failed, after.Total)
}
