package control

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// fakeEdge follows the Hub like a real edge: it applies every config after
// a delay and reports the applied version. It runs until the test ends.
type fakeEdge struct {
	applied atomic.Uint64
}

func startFakeEdge(t *testing.T, hub *configsync.Hub, epoch string, delay time.Duration) *fakeEdge {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	fe := &fakeEdge{}
	// Report once so the edge is live before the first wait.
	if err := hub.Report(ctx, configsync.Status{EdgeID: "edge-1", Applied: configsync.Version{Epoch: epoch}}); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(done)
		have := configsync.Version{Epoch: epoch}
		for {
			cfg, err := hub.Next(ctx, have)
			if err != nil {
				return
			}
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
			have = configsync.Of(cfg)
			fe.applied.Store(cfg.Rev)
			_ = hub.Report(ctx, configsync.Status{EdgeID: "edge-1", Applied: have})
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return fe
}

func solverOf(t *testing.T, s *Service, typ string) certs.Solver {
	t.Helper()
	for _, v := range s.Solvers() {
		if v.Type() == typ {
			return v
		}
	}
	t.Fatalf("no %s solver", typ)
	return nil
}

func challenges(t *testing.T, e *testEnv) []*model.Challenge {
	t.Helper()
	var out []*model.Challenge
	err := e.store.View(context.Background(), func(tx store.Tx) error {
		var err error
		out, err = store.List[*model.Challenge](tx, model.KindChallenge, "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSolverDNS01(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	e.zone(t, "example.com")
	sub := e.zone(t, "dev.example.net")
	edge := startFakeEdge(t, e.hub, e.store.Epoch(), 30*time.Millisecond)
	v := solverOf(t, e.svc, "dns-01")

	ch := certs.Challenge{Type: "dns-01", Domain: "*.API.dev.example.net", Value: "txt-value"}
	if err := v.Present(ctx, ch); err != nil {
		t.Fatalf("Present: %v", err)
	}
	list := challenges(t, e)
	if len(list) != 1 {
		t.Fatalf("%d challenges stored, want 1", len(list))
	}
	c := list[0]
	if c.ZoneID != sub.ID || c.Name != "_acme-challenge.api.dev.example.net" || c.Value != "txt-value" || c.Token != "" {
		t.Errorf("challenge = %+v", c)
	}
	if c.ExpiresAt.Sub(e.svc.now()) > challengeLifetime || c.ExpiresAt.Before(e.svc.now()) {
		t.Errorf("expires_at = %v", c.ExpiresAt)
	}
	// Present returned only after the edge applied the revision.
	if got := edge.applied.Load(); got < uint64(c.ModRev) {
		t.Fatalf("Present returned before the edge applied rev %d (edge at %d)", c.ModRev, got)
	}
	if !hasRecordLine(e.hub.Current(), "_acme-challenge.api.dev.example.net.", `"txt-value"`) {
		t.Error("the TXT record is not in the published config")
	}
	if cr := e.zoneContentRev(t, sub.ID); cr != c.ModRev {
		t.Errorf("content_rev = %d, want %d", cr, c.ModRev)
	}

	if err := v.CleanUp(ctx, ch); err != nil {
		t.Fatalf("CleanUp: %v", err)
	}
	if n := len(challenges(t, e)); n != 0 {
		t.Fatalf("%d challenges after CleanUp", n)
	}
	if err := v.CleanUp(ctx, ch); err != nil {
		t.Errorf("second CleanUp: %v", err)
	}
	if err := v.Present(ctx, certs.Challenge{Type: "dns-01", Domain: "www.unknown.org", Value: "x"}); err == nil {
		t.Error("Present for a domain without a zone succeeded")
	}
	if err := v.Present(ctx, certs.Challenge{Type: "http-01", Domain: "www.example.com", Token: "t", Value: "x"}); err == nil {
		t.Error("the dns-01 solver accepted an http-01 challenge")
	}
}

func TestSolverHTTP01(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	e.zone(t, "example.com")
	startFakeEdge(t, e.hub, e.store.Epoch(), 0)
	v := solverOf(t, e.svc, "http-01")

	ch := certs.Challenge{Type: "http-01", Domain: "www.example.com", Token: "tok", Value: "tok.thumb"}
	other := certs.Challenge{Type: "http-01", Domain: "www.example.com", Token: "tok2", Value: "tok2.thumb"}
	for _, c := range []certs.Challenge{ch, other} {
		if err := v.Present(ctx, c); err != nil {
			t.Fatalf("Present: %v", err)
		}
	}
	cfg := e.hub.Current()
	if !hasHTTPChallenge(cfg, "www.example.com", "tok", "tok.thumb") {
		t.Fatalf("http-01 challenge not published: %+v", cfg.HTTPChallenges)
	}
	if err := v.CleanUp(ctx, ch); err != nil {
		t.Fatal(err)
	}
	list := challenges(t, e)
	if len(list) != 1 || list[0].Token != "tok2" {
		t.Fatalf("CleanUp removed the wrong challenges: %+v", list)
	}
	waitFor(t, 5*time.Second, "the cleaned-up challenge to leave the config", func() bool {
		cfg := e.hub.Current()
		return !hasHTTPChallenge(cfg, "www.example.com", "tok", "tok.thumb") && hasHTTPChallenge(cfg, "www.example.com", "tok2", "tok2.thumb")
	})
}

func hasHTTPChallenge(cfg *edgeconfig.Config, host, token, keyAuth string) bool {
	for _, c := range cfg.HTTPChallenges {
		if strings.EqualFold(c.Host, host) && c.Token == token && c.KeyAuth == keyAuth {
			return true
		}
	}
	return false
}
