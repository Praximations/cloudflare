package control

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// platformLines returns ConfigStatus's lines about platform parameters.
func platformLines(t *testing.T, s *Service) []string {
	t.Helper()
	st, err := s.ConfigStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, w := range st.Warnings {
		if strings.HasPrefix(w, "platform parameters: ") {
			out = append(out, w)
		}
	}
	return out
}

// A restart that changes a platform parameter publishes nothing: the edges
// keep the old value until the next write. ConfigStatus and the start-up
// log say so until then, and say nothing when only time has passed.
func TestPlatformParameterChangeIsPending(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }

	// A stable revision with everything the compiler reads the clock for: a
	// tunnel secret's grace, a purge and an ACME challenge.
	a := newRolloutEnv(t, st, withFile)
	z, _, err := a.svc.CreateZone(ctx, "example.com",
		hstsSettings(model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge}, true))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.svc.CreateRecord(ctx, z.ID, &model.Record{Name: "www", Type: model.TypeA, Content: "198.51.100.7", Proxied: true}); err != nil {
		t.Fatal(err)
	}
	id, _ := a.tunnel(t, "office", "")
	if _, err := a.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: []string{"product"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Update(ctx, func(tx store.Tx) error {
		return store.Create(tx, model.KindChallenge, &model.Challenge{Meta: model.Meta{ID: "ch_1"}, ZoneID: z.ID, Type: "http-01",
			Name: "www.example.com", Token: "tok", Value: "tok.auth", ExpiresAt: a.clk.Now().Add(time.Hour)})
	}); err != nil {
		t.Fatal(err)
	}
	stable := a.publish(t)
	if auth, err := stable.Tunnels[0].Auth(); err != nil || auth.PreviousSecretSHA256 == "" || len(stable.HTTPChallenges) != 1 {
		t.Fatalf("test bug: %d challenges, tunnel %+v (%v)", len(stable.HTTPChallenges), auth, err)
	}
	a.report(t, "edge-1", rollout.CohortCanary, stable.Rev)
	a.tick()

	for name, c := range map[string]struct {
		mod  func(*compile.Platform)
		want bool
	}{
		"nothing":     {func(*compile.Platform) {}, false},
		"-zone-hsts":  {func(p *compile.Platform) { p.ZoneHSTS = true }, false}, // has its own lines
		"-edge-addr":  {func(p *compile.Platform) { p.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "192.0.2.99"}} }, true},
		"-hostmaster": {func(p *compile.Platform) { p.Hostmaster = "ops.platform.test" }, true},
		"-nameserver": {func(p *compile.Platform) {
			for i := range p.Nameservers {
				p.Nameservers[i].Addrs = []netip.Addr{netip.MustParseAddr("192.0.2.200")}
			}
		}, true},
		"-platform-zone":  {func(p *compile.Platform) { p.Zone = "other.test" }, true},
		"-proxied-ttl":    {func(p *compile.Platform) { p.ProxiedTTL = 60 }, true},
		"-cdn-loop-token": {func(p *compile.Platform) { p.CDNLoopToken = "other" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			var logs hstsLog
			b := newRolloutEnv(t, st, withFile, func(o *Options) {
				o.Platform = testPlatform()
				c.mod(&o.Platform)
				o.Logger = slog.New(slog.NewTextHandler(&logs, nil))
			})
			b.clk.Advance(48 * time.Hour) // the grace and the challenge have ended
			b.start(t)
			if cur := b.hub.Current(); cur.Rev != stable.Rev || cur.Digest != stable.Digest {
				t.Fatalf("the restart published rev %d", cur.Rev)
			}
			lines := platformLines(t, b.svc)
			if logged := strings.Contains(logs.String(), "platform parameters: "); logged != c.want || (len(lines) == 1) != c.want {
				t.Fatalf("logged %t, status lines %q; want %t", logged, lines, c.want)
			}
		})
	}

	// The next write publishes the new value and ends the warning.
	b := newRolloutEnv(t, st, withFile, func(o *Options) { o.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "192.0.2.99"}} })
	b.report(t, "edge-1", rollout.CohortCanary, stable.Rev)
	b.start(t)
	b.endRound()
	if l := platformLines(t, b.svc); len(l) != 1 {
		t.Fatalf("status lines %q", l)
	}
	cz, err := b.svc.GetZone(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.svc.UpdateZoneSettings(ctx, z.ID, cz.Settings, 0); err != nil {
		t.Fatal(err)
	}
	if next := b.publish(t); next.Rev <= stable.Rev || len(next.Platform.EdgeAddrs) != 1 || next.Platform.EdgeAddrs[0].IP != "192.0.2.99" {
		t.Fatalf("after a write: rev %d, edge addresses %v", next.Rev, next.Platform.EdgeAddrs)
	}
	if l := platformLines(t, b.svc); l != nil {
		t.Fatalf("status lines after the write: %q", l)
	}
}

// The publisher makes the check when it starts.
func TestPlatformParameterChangePublisherStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	a := newRolloutEnv(t, st, func(o *Options) { o.RolloutStateFile = file })
	a.zone(t, "example.com")
	stable := a.publish(t)
	a.report(t, "edge-1", rollout.CohortCanary, stable.Rev)
	a.tick()

	b := newRolloutEnv(t, st, func(o *Options) { o.RolloutStateFile, o.Platform.ProxiedTTL = file, 60 })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.svc.runPublisher(ctx) }()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); len(platformLines(t, b.svc)) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no status line after the publisher's start")
		}
	}
}

// Edges that have not reported since the control plane started are missing
// from the crypto report, which says so for one live window.
func TestCryptoReportNamesTheStartGap(t *testing.T) {
	clk := newFakeClock()
	hub := configsync.NewHub(configsync.HubOptions{Now: clk.Now, Logger: quietLogger(), LiveWindow: time.Minute})
	e := newEnv(t, func(o *Options) { o.Hub = hub; o.Now = clk.Now })
	gap := func() (note, reason bool) {
		rep := crReport(t, e.svc, CryptoLive{})
		for _, n := range rep.Notes {
			note = note || strings.Contains(n, "edges that have not reported since then are missing")
		}
		return note, strings.HasPrefix(crItem(t, rep, "edges").Reason, "edges that have not reported since the control plane started are missing; ")
	}
	if note, reason := gap(); note || reason {
		t.Fatal("a start gap although the loops do not run")
	}
	e.svc.secrets.mu.Lock()
	e.svc.secrets.started = clk.Now() // as Run sets it
	e.svc.secrets.mu.Unlock()
	clk.Advance(59 * time.Second)
	if note, reason := gap(); !note || !reason {
		t.Fatalf("within the live window: note %t, reason %t", note, reason)
	}
	clk.Advance(time.Second)
	if note, reason := gap(); note || reason {
		t.Fatal("a start gap after the live window")
	}
}

// An enrolled node that has sent no report since the control plane started
// counts as silent once it had its time; the Hub does not know it.
func TestCryptoReportNodesNeverHeardOf(t *testing.T) {
	clk := newFakeClock()
	hub := configsync.NewHub(configsync.HubOptions{Now: clk.Now, Logger: quietLogger(), LiveWindow: time.Minute})
	e := newEnv(t, func(o *Options) { o.Hub = hub; o.Now = clk.Now })
	node := func(id string, state model.NodeState) *model.Node {
		return &model.Node{Meta: model.Meta{ID: id}, Name: id, State: state,
			TokenSHA256: strings.Repeat(id[len(id)-1:], 64), TokenExpiresAt: clk.Now().Add(24 * time.Hour)}
	}
	// The store stamps them as created now, by the real clock.
	putDocs(t, e.store, model.KindNode, node("nd_a", model.NodeActive), node("nd_b", model.NodeActive), node("nd_c", model.NodeDisabled))
	started := func(at time.Time) { // as Run sets it
		e.svc.secrets.mu.Lock()
		e.svc.secrets.started = at
		e.svc.secrets.mu.Unlock()
	}
	want := func(what string, unheard uint64) {
		t.Helper()
		if err := hub.Report(context.Background(), configsync.Status{EdgeID: "nd_a", Reported: clk.Now()}); err != nil {
			t.Fatal(err)
		}
		it := crItem(t, crReport(t, e.svc, CryptoLive{}), "edges")
		status := CryptoOK
		if unheard > 0 {
			status = CryptoWarn
		}
		if it.Counts["not_live"] != unheard || it.Status != status || (unheard > 0) != strings.Contains(it.Reason, "1 enrolled nodes have not reported since") {
			t.Fatalf("%s: edges = %+v, want %d nodes not heard of", what, it, unheard)
		}
		// Any global read token may read the item, but only the fleet
		// permission shows nodes.
		if strings.Contains(it.Reason, "nd_") {
			t.Fatalf("%s: the reason names a node: %s", what, it.Reason)
		}
	}
	want("the loops do not run", 0)
	// The control plane started long before the nodes were enrolled.
	started(clk.Now().Add(-time.Hour))
	clk.Advance(55 * time.Second)
	want("within the live window of a new node", 0)
	clk.Advance(time.Hour)
	want("after it", 1) // nd_b; nd_c is disabled
	started(clk.Now())
	clk.Advance(59 * time.Second)
	want("within the live window of the start", 0)
	clk.Advance(time.Second)
	want("after it", 1)
}
