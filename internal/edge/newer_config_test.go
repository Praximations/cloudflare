package edge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// newerConfig returns c as this build decodes it when a later build wrote
// it: edit adds settings to the encoding, and the digest covers them.
func newerConfig(t testing.TB, c *edgeconfig.Config, edit func(string) string) *edgeconfig.Config {
	t.Helper()
	bare := *c
	bare.Rev, bare.Digest, bare.Generated, bare.Signatures = 0, "", time.Time{}, nil
	sum := sha256.Sum256([]byte(laterEncoding(t, bare, edit)))
	full := *c
	full.Digest = hex.EncodeToString(sum[:])
	out, err := edgeconfig.Decode(strings.NewReader(laterEncoding(t, full, edit)))
	if err != nil {
		t.Fatal(err)
	}
	if !out.NewerContent() {
		t.Fatal("the edit adds no setting this build does not know")
	}
	return out
}

// laterEncoding is the encoding of c with the settings edit adds.
func laterEncoding(t testing.TB, c edgeconfig.Config, edit func(string) string) string {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, &c); err != nil {
		t.Fatal(err)
	}
	return edit(strings.TrimSuffix(b.String(), "\n"))
}

// laterSettings adds two settings of a later build: one of the platform and
// one of every zone.
func laterSettings(s string) string {
	s = strings.ReplaceAll(s, `"ssl_mode":`, `"x_test_setting":true,"ssl_mode":`)
	return strings.Replace(s, `,"zones":`, `,"x_test_list":[{"id":"eu"}],"zones":`, 1)
}

var laterPaths = []string{"x_test_list", "zones[].settings.x_test_setting"}

// requires makes the config's first zone need names.
func requires(names ...string) func(*edgeconfig.Config) {
	return func(c *edgeconfig.Config) { c.Zones[0].Requires = names }
}

const tooOldWarning = `proxy: zone example.com needs "x-test-need", which this edge does not have: its requests are answered 503 edge_too_old; upgrade this edge`

func wantTooOld(t *testing.T, e *Edge, what string) {
	t.Helper()
	rec := do(e.Handler(), "GET", "http://"+testHost+"/")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("X-Edge-Error") != "edge_too_old" {
		t.Fatalf("%s: %d %q, want 503 edge_too_old", what, rec.Code, rec.Header().Get("X-Edge-Error"))
	}
}

// The status says which schema this build runs, always, and which settings
// the live config has that it ignores or lacks.
func TestStatusOfNewerConfig(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	check := func(when string, ignored, unmet []string) {
		t.Helper()
		st := e.Status()
		if st.MaxSchema != edgeconfig.SchemaVersion || !slices.Equal(st.IgnoredSettings, ignored) || !slices.Equal(st.UnmetRequirements, unmet) {
			t.Fatalf("%s: max schema %d, ignored %q, unmet %q; want %d %q %q", when, st.MaxSchema, st.IgnoredSettings, st.UnmetRequirements,
				edgeconfig.SchemaVersion, ignored, unmet)
		}
	}
	check("before the first load", nil, nil)
	mustLoad(t, e, newerConfig(t, testConfig(t, 1, origin.URL), laterSettings))
	check("settings of a later build", laterPaths, nil)
	if st := e.Status(); len(st.Alarms) != 0 {
		t.Fatalf("ignored settings raised %v", st.Alarms)
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:a" {
		t.Fatalf("the config is not served: %d %q", rec.Code, rec.Body.String())
	}

	mustLoad(t, e, testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) {
		second := c.Zones[0]
		second.ID, second.Name, second.Hosts, second.Proxied, second.Records = "z2", "other.test", nil, nil, []string{soa("other.test")}
		second.Requires = []string{"b", "a"}
		c.Zones = append(c.Zones, second)
	}, requires("c", "b")))
	check("two zones with requirements", nil, []string{"a", "b", "c"})
	st := e.Status()
	if ws := e.live.Load().warnings; !slices.Contains(st.Alarms, "load_warnings") || len(ws) != 2 || !strings.HasPrefix(ws[0], `proxy: zone example.com needs "c", "b", which this edge does not have`) {
		t.Fatalf("alarms %v, warnings %q", st.Alarms, ws)
	}

	many := make([]string, 100)
	for i := range many {
		many[i] = fmt.Sprintf("feature-%03d-%s", i, strings.Repeat("x", maxStatusEntryLen))
	}
	mustLoad(t, e, testConfig(t, 3, origin.URL, requires(many...)))
	st = e.Status()
	if len(st.UnmetRequirements) != configsync.MaxListedSettings || len(st.UnmetRequirements[0]) > maxStatusEntryLen+len("...") {
		t.Fatalf("%d unmet requirements listed, the first of %d bytes", len(st.UnmetRequirements), len(st.UnmetRequirements[0]))
	}

	mustLoad(t, e, testConfig(t, 4, origin.URL))
	check("a config of this build", nil, nil)
}

// A zone that needs what this edge lacks gets no origin traffic and
// nothing from the cache, its 503 is not cached, its DNS answers stay, and
// it is served again as soon as a config stops asking.
func TestEdgeTooOldZone(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	cached := func(c *edgeconfig.Config) {
		c.Zones[0].Cache = &edgeconfig.Cache{MaxObjectSize: 1 << 20, QueryString: "include",
			StaleWhileRevalidate: edgeconfig.Duration(time.Hour), StaleIfError: edgeconfig.Duration(time.Hour)}
		c.Zones[0].Policy = &edgeconfig.Policy{Phases: []edgeconfig.Phase{{Name: "cache", Rules: []edgeconfig.Rule{
			{ID: "all", Expression: "true", Action: "cache", Params: &edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{EdgeTTL: edgeconfig.Duration(time.Hour)}}},
		}}}}
	}
	get := func(want string) {
		t.Helper()
		rec := do(e.Handler(), "GET", "http://"+testHost+"/")
		if rec.Code != http.StatusOK || rec.Header().Get(cache.HeaderCacheStatus) != want {
			t.Fatalf("%d, cache %q (warnings %q); want 200 %s", rec.Code, rec.Header().Get(cache.HeaderCacheStatus), e.live.Load().warnings, want)
		}
	}
	mustLoad(t, e, testConfig(t, 1, origin.URL, cached))
	get("MISS")
	get("HIT")

	mustLoad(t, e, testConfig(t, 2, origin.URL, cached, requires("x-test-need")))
	for range 3 {
		wantTooOld(t, e, "with a stored answer")
	}
	if n := origin.hits.Load(); n != 1 {
		t.Fatalf("%d origin requests, want 1", n)
	}
	if ws := e.live.Load().warnings; !slices.Equal(ws, []string{tooOldWarning}) {
		t.Fatalf("warnings %q", ws)
	}
	q := new(dns.Msg)
	q.SetQuestion(testHost+".", dns.TypeA)
	if got := answerIPs(e.dnsView().Resolve(q, false)); len(got) != 4 {
		t.Fatalf("DNS answers %v, want the edge addresses", got)
	}

	mustLoad(t, e, testConfig(t, 3, origin.URL, cached))
	get("HIT")
}

// threeZones is a config with example.com, which mods can refuse, dead.test,
// whose requests all fail (at the origin, or with failClosed at the edge),
// and other.test, whose origin fails on /fail.
func threeZones(t *testing.T, rev uint64, failClosed bool, mods ...func(*edgeconfig.Config)) *edgeconfig.Config {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(origin.Close)
	return testConfig(t, rev, origin.URL, append(mods, func(c *edgeconfig.Config) {
		add := func(name, pool string) *edgeconfig.Zone {
			c.Zones = append(c.Zones, edgeconfig.Zone{ID: name, Name: name, Settings: c.Zones[0].Settings, Records: []string{soa(name)},
				Hosts: []edgeconfig.Host{{Name: "www." + name, Routes: []edgeconfig.Route{{ID: name, PathPrefix: "/", Pools: []string{pool}}}}}})
			return &c.Zones[len(c.Zones)-1]
		}
		c.Pools = append(c.Pools, testPool("pdead", "127.0.0.1", 1))
		if dead := add("dead.test", "pdead"); failClosed {
			dead.Policy = &edgeconfig.Policy{FailMode: "closed", ChallengeKey: challengeKey,
				Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{{ID: "bad", Expression: "nonsense ==", Action: "block"}}}}}
		}
		add("other.test", "p1")
	})...)
}

// sendMix sends 200 requests: of 100, first go to example.com, dead to
// dead.test, and of those to other.test fail fail.
func sendMix(e *Edge, first, dead, fail int) {
	for i := range 200 {
		url := "http://www.other.test/"
		switch i %= 100; {
		case i < first:
			url = "http://" + testHost + "/"
		case i < first+dead:
			url = "http://www.dead.test/"
		case i < first+dead+fail:
			url += "fail"
		}
		do(e.Handler(), "GET", url)
	}
}

// Answers 503 edge_too_old are requests without an error for the rollout
// gate. Requests and errors of the other zones weigh as much on an edge that
// refuses a zone as on one that serves it: a tenant that always fails halts no
// rollout, and a new fault does.
func TestEdgeTooOldIsNoErrorInTheGate(t *testing.T) {
	need, none := requires("x-test-need"), func(*edgeconfig.Config) {}
	for _, tc := range []struct {
		name              string
		stable, candidate func(*edgeconfig.Config)
		dead              int // per 100 requests, on both
		fail, failNow     int // per 100 requests, on the stable revision and the candidate
		errors, tooOld    uint64
		halted            bool
	}{
		{"nothing else fails", none, need, 0, 0, 0, 0, 100, false},
		{"another zone starts to fail", none, need, 0, 0, 10, 20, 100, true},
		{"a tenant always fails", none, need, 5, 0, 0, 10, 100, false},
		{"served again, and another zone fails more", need, none, 5, 2, 7, 24, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			control := newTestEdge(t, Options{EdgeID: "a", Now: clock.Now})
			canary := newTestEdge(t, Options{EdgeID: "b", Cohort: rollout.CohortCanary, Now: clock.Now})
			ctl := rollout.New(rollout.Options{Now: clock.Now, Gate: rollout.GateOptions{MinRequests: 20}})
			observe := func() rollout.State {
				ctl.Observe([]configsync.Status{control.Status(), canary.Status()}, clock.Now())
				return ctl.State()
			}
			observe()
			ctl.Propose(testEpoch, 1, rollout.LaneNormal, nil)
			mustLoad(t, control, threeZones(t, 1, false, tc.stable))
			mustLoad(t, canary, threeZones(t, 1, false, tc.stable))
			if st := observe(); st.Stable != 1 {
				t.Fatalf("setup: %+v", st)
			}

			ctl.Propose(testEpoch, 2, rollout.LaneNormal, nil)
			observe()
			mustLoad(t, canary, threeZones(t, 2, false, tc.candidate))
			clock.Advance(time.Second)
			sendMix(control, 50, tc.dead, tc.fail)
			sendMix(canary, 50, tc.dead, tc.failNow)
			if g := canary.Status().Gate; g.Requests != 200 || g.Errors5xx != tc.errors || g.EdgeErrors != 0 || g.Panics != 0 {
				t.Fatalf("gate %+v, want 200 requests, %d 5xx", g, tc.errors)
			}
			if s := canary.rts.proxy.Stats(); s.EdgeTooOld != tc.tooOld || s.Requests != 200 || s.Errors5xx != tc.errors+tc.tooOld {
				t.Fatalf("proxy stats %+v, want 200 requests, %d edge_too_old", s, tc.tooOld)
			}
			canary.checkWatchdog()
			if st := canary.Status(); st.Applied.Rev != 2 || st.Reverted != nil {
				t.Fatalf("the watchdog acted: %+v", st.Reverted)
			}
			observe()
			clock.Advance(5 * time.Minute)
			st := observe()
			if tc.halted {
				if st.Phase != rollout.PhaseHalted || !strings.Contains(st.Halt, "5xx ratio") {
					t.Fatalf("rollout %+v, want halted for the origin's errors", st)
				}
				return
			}
			if st.Phase != rollout.PhaseRolling || st.Stage == 0 {
				t.Fatalf("rollout %+v, want past the canary stage", st)
			}
		})
	}
}

// Edge errors that an earlier revision had as well do not trip the watchdog
// because a revision refuses a zone: going back would serve that zone without
// what it needs.
func TestEdgeTooOldDoesNotTripTheWatchdog(t *testing.T) {
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, threeZones(t, 1, true))
	sendMix(e, 50, 3, 0)
	markGood(t, e, clock)
	mustLoad(t, e, threeZones(t, 2, true, requires("x-test-need")))
	sendMix(e, 50, 3, 0)
	if g := e.Status().Gate; g.EdgeErrors != 6 {
		t.Fatalf("gate %+v, want 6 edge errors", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 2 {
		t.Fatalf("runs revision %d, reverted %+v", st.Applied.Rev, st.Reverted)
	}
	wantTooOld(t, e, "after the watchdog's check")
}

// A zone that needs something for DNS is refused by the DNS server and
// nowhere else: its hosts are served, and http-01 answers too. The refused
// queries are no fault: neither the gate nor the watchdog sees them.
func TestZoneRefusedForDNS(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, testConfig(t, 1, origin.URL, requires("dns:x-test-need"), func(c *edgeconfig.Config) {
		c.Zones[0].Records = append(c.Zones[0].Records, `_acme-challenge.www.example.com. 60 IN TXT "x"`)
		c.HTTPChallenges = []edgeconfig.HTTPChallenge{{Host: testHost, Token: "tok", KeyAuth: "tok.thumb"}}
	}))
	for name, qtype := range map[string]uint16{testHost + ".": dns.TypeA, "_acme-challenge.www.example.com.": dns.TypeTXT} {
		q := new(dns.Msg)
		q.SetQuestion(name, qtype)
		w := &fakeDNSWriter{}
		e.dns.ServeDNS(w, q)
		if m := w.msgs[0]; m.Rcode != dns.RcodeRefused || len(m.Answer)+len(m.Ns) != 0 {
			t.Fatalf("%s:\n%s", name, m)
		}
	}
	for path, want := range map[string]string{"/": "origin:a", "/.well-known/acme-challenge/tok": "tok.thumb"} {
		if rec := do(e.Handler(), "GET", "http://"+testHost+path); rec.Code != http.StatusOK || rec.Body.String() != want {
			t.Fatalf("%s: %d %q", path, rec.Code, rec.Body.String())
		}
	}
	st := e.Status()
	if g := st.Gate; g.Requests != 2 || g.Errors5xx+g.EdgeErrors+g.Panics != 0 {
		t.Fatalf("gate %+v", g)
	}
	if !slices.Equal(st.UnmetRequirements, []string{"dns:x-test-need"}) || !slices.Contains(st.Alarms, AlarmLoadWarnings) {
		t.Fatalf("unmet %q, alarms %q", st.UnmetRequirements, st.Alarms)
	}
	want := []string{`dns: zone example.com needs "dns:x-test-need", which this edge does not have: its DNS queries are answered REFUSED; upgrade this edge`}
	if ws := e.live.Load().warnings; !slices.Equal(ws, want) {
		t.Fatalf("warnings %q", ws)
	}
	markGood(t, e, clock)
}

// However many zones this edge refuses and however many pools have a check
// of a type it does not know, its warnings count them right, and those of
// the refused zones leave room for the others.
func TestManyRefusedZonesAndUnknownChecks(t *testing.T) {
	origin := newOrigin(t, "a")
	const n = 1200
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		for i := range n {
			name := fmt.Sprintf("z%04d.test", i)
			c.Zones = append(c.Zones, edgeconfig.Zone{ID: name, Name: name, Settings: c.Zones[0].Settings, Requires: []string{"x-test-need", "dns:x-test-need"}})
			p := testPool(name, "127.0.0.1", 1)
			p.Origins, p.HealthCheck = nil, &edgeconfig.HealthCheck{Type: "x-test-check"}
			c.Pools = append(c.Pools, p)
		}
		c.Certs = append(c.Certs, edgeconfig.Cert{ID: "broken"})
	})
	rep, err := CheckConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, d, h := rep.Warnings[modProxy], rep.Warnings[modDNS], rep.Warnings[modHealth]; len(p) != 10 || len(d) != 9 || len(h) != n {
		t.Fatalf("%d proxy, %d DNS, %d health warnings; want 10, 9, %d\n%q\n%q", len(p), len(d), len(h), n, p, d)
	}
	e := newTestEdge(t, Options{})
	mustLoad(t, e, cfg)
	g := e.live.Load()
	for _, want := range []string{
		"proxy: 1192 more zone(s) need something this edge does not have: their requests are answered 503 edge_too_old; upgrade this edge",
		"dns: 1192 more zone(s) need something this edge does not have: their DNS queries are answered REFUSED; upgrade this edge",
		fmt.Sprintf("%d further warnings not listed", n+19-maxGenWarnings),
	} {
		if !slices.Contains(g.warnings, want) {
			t.Fatalf("no warning %q in %q", want, g.warnings)
		}
	}
	if !slices.ContainsFunc(g.warnings, func(w string) bool { return strings.Contains(w, "broken") }) {
		t.Fatalf("the broken certificate is not in %q", g.warnings)
	}
}

// check-config looks at what the zones of a config need only once its
// signatures are verified.
func TestCheckConfigVerifiesFirst(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := testConfig(t, 1, newOrigin(t, "a").URL, requires("x-test-need", "dns:x-test-need"))
	if rep, err := CheckConfig(cfg, edgeconfig.NewKeys(pub)); err == nil || rep.UnmetRequirements != nil {
		t.Fatalf("unsigned: %v, unmet %q", err, rep.UnmetRequirements)
	}
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	if rep, err := CheckConfig(cfg, edgeconfig.NewKeys(pub)); err != nil || !slices.Equal(rep.UnmetRequirements, []string{"dns:x-test-need", "x-test-need"}) {
		t.Fatalf("signed: %v, unmet %q", err, rep.UnmetRequirements)
	}
}

// Ignored settings are logged once per content, at info, by name.
func TestIgnoredSettingsAreLoggedOnce(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	var logs bytes.Buffer
	e := newTestEdge(t, Options{Now: clock.Now, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	const line = "settings this edge does not know"
	load := func(rev uint64, records string, want int) {
		t.Helper()
		mustLoad(t, e, newerConfig(t, testConfig(t, rev, origin.URL, func(c *edgeconfig.Config) {
			c.Zones[0].Records = append(c.Zones[0].Records, records)
		}), laterSettings))
		if got := logLines(logs.String(), line); len(got) != want {
			t.Fatalf("rev %d: %d lines, want %d:\n%s", rev, len(got), want, strings.Join(got, ""))
		}
	}
	load(1, "a.example.com. 300 IN A 192.0.2.1", 1)
	load(2, "a.example.com. 300 IN A 192.0.2.1", 1) // same content
	load(3, "a.example.com. 300 IN A 192.0.2.2", 2)
	for _, l := range logLines(logs.String(), line) {
		if !strings.Contains(l, "level=INFO") || !strings.Contains(l, `ignored_settings="[x_test_list zones[].settings.x_test_setting]"`) {
			t.Fatalf("log line %s", l)
		}
	}
	mustLoad(t, e, testConfig(t, 4, origin.URL))
	if got := logLines(logs.String(), line); len(got) != 2 {
		t.Fatalf("a config without such settings was logged:\n%s", strings.Join(got, ""))
	}
}

// The last-known-good file of a config of a later build holds what that
// build wrote: a restart runs it with its signatures checked, and an
// upgraded edge finds the settings in it.
func TestLKGKeepsIgnoredSettings(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	clock := newClock()
	dir := t.TempDir()
	o := Options{Now: clock.Now, StateDir: dir, TrustedKeys: trustBoth(t, pub), RequiredSigAlgs: bothAlgs}

	// Lists in an order no module may change in place.
	known := testConfig(t, 7, origin.URL, func(c *edgeconfig.Config) {
		z := &c.Zones[0]
		z.Cache = &edgeconfig.Cache{MaxObjectSize: 1 << 20, QueryString: "sort", Purges: []edgeconfig.Purge{
			{Kind: "prefix", Values: []string{"www.example.com/b", "www.example.com/a"}, At: t0.Add(-time.Hour)},
			{Kind: "url", Values: []string{"www.example.com/a?b=1&a=2"}, At: t0.Add(-2 * time.Hour)},
		}}
		z.Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "b", Expression: `ip.src in $bad`, Action: "block"},
			{ID: "a", Expression: `http.path == "/x"`, Action: "block"},
		}}}}
		z.Hosts[0].Routes = append(z.Hosts[0].Routes, edgeconfig.Route{ID: "r0", PathPrefix: "/long/prefix", Pools: []string{"p2", "p1"}})
		z.Hosts = append(z.Hosts, edgeconfig.Host{Name: "*.example.com", Routes: []edgeconfig.Route{{ID: "r9", PathPrefix: "/", Pools: []string{"p2"}}}})
		c.Platform.EdgeAddrs = append(c.Platform.EdgeAddrs, edgeconfig.EdgeAddr{IP: "198.51.100.0", NodeID: "n0"})
		c.Lists = []edgeconfig.List{{Name: "bad", Kind: "ip", Items: []string{"203.0.113.9", "192.0.2.0/28"}}}
		p := c.Pools[0]
		p.ID, p.Name = "p2", "p2"
		p.Origins = []edgeconfig.Origin{p.Origins[0], p.Origins[0]}
		p.Origins[0].Key, p.Origins[0].Name, p.Origins[0].Weight = "p2/z", "z", 1
		p.Origins[1].Key, p.Origins[1].Name, p.Origins[1].Weight = "p2/a", "a", 5
		p.HealthCheck = &edgeconfig.HealthCheck{Type: "x-test-check", Interval: edgeconfig.Duration(time.Second), Timeout: edgeconfig.Duration(time.Second)}
		c.Pools = append(c.Pools, p)
	})
	cfg := newerConfig(t, known, laterSettings)
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	dualSign(t, cfg)
	known.Digest, known.Signatures = cfg.Digest, cfg.Signatures
	wrote := laterEncoding(t, *known, laterSettings) + "\n" // what the later build published

	e := newTestEdge(t, o)
	mustLoad(t, e, cfg)
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/long/prefix/x"); rec.Body.String() != "origin:a" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	if ws := e.live.Load().warnings; !slices.Equal(ws, []string{`health: pool p2: unknown health check type "x-test-check": it runs as a tcp check, which only sees whether an origin accepts connections; upgrade this edge`}) {
		t.Fatalf("warnings %q", ws)
	}
	markGood(t, e, clock)
	saved, err := os.ReadFile(filepath.Join(dir, lkgFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) != wrote {
		t.Fatalf("the file holds\n%s\nthe later build wrote\n%s", saved, wrote)
	}

	// The same build after a restart.
	again := newTestEdge(t, o)
	if v, ok := again.loadLKG(); !ok || v != configsync.Of(cfg) {
		t.Fatalf("restart: %+v %v", v, ok)
	}
	if st := again.Status(); st.AppliedDigest != cfg.Digest || !slices.Equal(st.IgnoredSettings, laterPaths) {
		t.Fatalf("restart: digest %s, ignored %q", st.AppliedDigest, st.IgnoredSettings)
	}

	// A later build, which has fields for the settings.
	var later struct {
		List  []struct{ ID string } `json:"x_test_list"`
		Zones []struct {
			Settings struct {
				XTestSetting bool `json:"x_test_setting"`
			}
		}
	}
	if err := json.Unmarshal(saved, &later); err != nil {
		t.Fatal(err)
	}
	if len(later.List) != 1 || later.List[0].ID != "eu" || !later.Zones[0].Settings.XTestSetting {
		t.Fatalf("a later build reads %+v", later)
	}

	// A file whose unknown setting was changed is refused like any other
	// damaged one.
	bad := bytes.Replace(saved, []byte(`"x_test_setting":true`), []byte(`"x_test_setting":null`), 1)
	if err := os.WriteFile(filepath.Join(dir, lkgFile), bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if v, ok := newTestEdge(t, o).loadLKG(); ok {
		t.Fatalf("a changed file loaded: %+v", v)
	}
}

// The watchdog can go back to a config with ignored settings and to one
// with unmet requirements.
func TestWatchdogRevertsToNewerConfig(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now, StateDir: t.TempDir(), Chaos: func(cfg *edgeconfig.Config, next http.Handler) http.Handler {
		if cfg.Rev == 1 {
			return next
		}
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("chaos: injected fault") })
	}})
	v1 := newerConfig(t, testConfig(t, 1, origin.URL, requires("x-test-need")), laterSettings)
	mustLoad(t, e, v1)
	wantTooOld(t, e, "rev 1")
	markGood(t, e, clock)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	if st := e.Status(); st.IgnoredSettings != nil || st.UnmetRequirements != nil {
		t.Fatalf("rev 2 reports %q %q", st.IgnoredSettings, st.UnmetRequirements)
	}
	clock.Advance(time.Second)
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	st := e.Status()
	if st.Reverted == nil || st.Applied != configsync.Of(v1) || st.AppliedDigest != v1.Digest ||
		!slices.Equal(st.IgnoredSettings, laterPaths) || !slices.Equal(st.UnmetRequirements, []string{"x-test-need"}) {
		t.Fatalf("after the revert: %+v", st)
	}
	wantTooOld(t, e, "after the revert")
	if got, err := configsync.ReadFile(e.lkgPath()); err != nil || got.Rev != 1 || !got.NewerContent() {
		t.Fatalf("LKG %+v, %v", got, err)
	}
}

// An accepted config is downloaded once, whatever it holds, and what the
// edge ignores or lacks reaches the control plane; an edge restarted on it
// does not download it again.
func TestNewerConfigIsFetchedOnce(t *testing.T) {
	origin := newOrigin(t, "a")
	for _, tc := range []struct {
		name    string
		cfg     *edgeconfig.Config
		ignored []string
		unmet   []string
	}{
		{"ignored settings", newerConfig(t, testConfig(t, 3, origin.URL), laterSettings), laterPaths, nil},
		{"unmet requirement", testConfig(t, 3, origin.URL, requires("x-test-need")), nil, []string{"x-test-need"}},
		{"both", newerConfig(t, testConfig(t, 3, origin.URL, requires("x-test-need")), laterSettings), laterPaths, []string{"x-test-need"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
			hub.Publish(tc.cfg)
			var sent, empty atomic.Int64
			inner := hub.Handler()
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sw := &statusRecorder{ResponseWriter: w}
				inner.ServeHTTP(sw, r)
				if r.URL.Path == configsync.PollPath {
					switch sw.status {
					case http.StatusOK:
						sent.Add(1)
					case http.StatusNoContent:
						empty.Add(1)
					}
				}
			}))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.Start()
			defer srv.Close()

			dir := t.TempDir()
			run := func(downloads int64) {
				t.Helper()
				sent.Store(0)
				empty.Store(0)
				src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Wait: 20 * time.Millisecond})
				if err != nil {
					t.Fatal(err)
				}
				defer src.Close()
				e := newTestEdge(t, Options{Source: src, StateDir: dir, Listeners: Listeners{HTTP: listen(t)}, ReportInterval: 20 * time.Millisecond})
				stop := runEdge(t, e)
				waitFor(t, 10*time.Second, "five polls without a config", func() bool { return empty.Load() >= 5 })
				if n := sent.Load(); n != downloads {
					t.Fatalf("downloaded %d times, want %d", n, downloads)
				}
				if st := e.Status(); st.Applied != configsync.Of(tc.cfg) || st.Rejected != nil {
					t.Fatalf("status %+v", st)
				}
				waitFor(t, 10*time.Second, "the report", func() bool {
					es := hub.Edges()
					return len(es) == 1 && es[0].Status.MaxSchema == edgeconfig.SchemaVersion && es[0].Status.Applied == configsync.Of(tc.cfg) &&
						slices.Equal(es[0].Status.IgnoredSettings, tc.ignored) && slices.Equal(es[0].Status.UnmetRequirements, tc.unmet)
				})
				if err := stop(); err != nil {
					t.Fatal(err)
				}
			}
			run(1)
			if err := configsync.WriteFile(filepath.Join(dir, lkgFile), tc.cfg); err != nil {
				t.Fatal(err)
			}
			run(0)
		})
	}
}

// statusRecorder notes the status an HTTP handler answers with.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
