package control

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// waitPublished waits until the Hub serves revision rev or later.
func (e *testEnv) waitPublished(t *testing.T, rev model.Rev) *edgeconfig.Config {
	t.Helper()
	var cfg *edgeconfig.Config
	waitFor(t, 5*time.Second, "publish", func() bool {
		cfg = e.hub.Current()
		return cfg != nil && cfg.Rev >= uint64(rev)
	})
	return cfg
}

func TestPublisher(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)

	first := e.waitPublished(t, 0)
	if first.Epoch != e.store.Epoch() {
		t.Errorf("epoch = %q, want the store's %q", first.Epoch, e.store.Epoch())
	}

	z, rev, err := e.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	if !hasZone(cfg, "example.com") {
		t.Fatalf("published config lacks the new zone: %+v", cfg.Zones)
	}
	if cfg.Digest == first.Digest {
		t.Error("digest did not change with the new zone")
	}

	// A write that changes nothing compiled advances the revision but keeps
	// the digest, so edges can skip the reload.
	_, rev2, err := e.svc.CreatePool(ctx, &model.Pool{Name: "unused", Origins: []model.Origin{{Name: "a", Address: "192.0.2.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := e.waitPublished(t, rev2)
	if cfg2.Rev != uint64(rev2) || cfg2.Digest != cfg.Digest {
		t.Errorf("rev %d digest %s, want rev %d and unchanged digest %s", cfg2.Rev, cfg2.Digest, rev2, cfg.Digest)
	}

	r, rev3, err := e.svc.CreateRecord(ctx, z.ID, &model.Record{Name: "www", Type: model.TypeA, Content: "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	cfg3 := e.waitPublished(t, rev3)
	if cfg3.Digest == cfg2.Digest || !hasRecordLine(cfg3, "www.example.com.", "192.0.2.7") {
		t.Errorf("record %s not published", r.ID)
	}

	st, err := e.svc.ConfigStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Epoch != e.store.Epoch() || st.StoreRev != uint64(rev3) || st.PublishedRev != uint64(rev3) || st.Digest != cfg3.Digest || st.LastError != "" {
		t.Errorf("status = %+v", st)
	}
}

func hasZone(cfg *edgeconfig.Config, name string) bool {
	for _, z := range cfg.Zones {
		if z.Name == name {
			return true
		}
	}
	return false
}

func hasRecordLine(cfg *edgeconfig.Config, owner, content string) bool {
	for _, z := range cfg.Zones {
		for _, l := range z.Records {
			if strings.HasPrefix(l, owner+" ") && strings.HasSuffix(l, " "+content) {
				return true
			}
		}
	}
	return false
}

func TestPublishFailureKeepsLastConfig(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.svc.publish(ctx)
	good := e.hub.Current()
	if good == nil {
		t.Fatal("nothing published")
	}
	// Corrupt the store behind the service's back: two zones with one name
	// cannot compile.
	var ids []string
	_, err := e.store.Update(ctx, func(tx store.Tx) error {
		for range 2 {
			z := &model.Zone{Meta: model.Meta{ID: model.NewID(model.PrefixZone)}, Name: "dup.test", Status: model.ZonePending, Settings: model.DefaultZoneSettings()}
			ids = append(ids, z.ID)
			if err := store.Create(tx, model.KindZone, z); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.publish(ctx)
	if e.hub.Current() != good {
		t.Fatal("a failed compile replaced the published config")
	}
	st, _ := e.svc.ConfigStatus(ctx)
	if !strings.Contains(st.LastError, "duplicate zone") || st.PublishedRev != good.Rev {
		t.Errorf("status = %+v", st)
	}
	if _, err := e.svc.DeleteZone(ctx, ids[0], 0); err != nil {
		t.Fatal(err)
	}
	e.svc.publish(ctx)
	if st, _ := e.svc.ConfigStatus(ctx); st.LastError != "" || st.PublishedRev != st.StoreRev {
		t.Errorf("after the fix: %+v", st)
	}
}

func TestWaitApplied(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	_, rev, err := e.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	// No live edge: returns once published.
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := e.svc.WaitApplied(wctx, uint64(rev)); err != nil {
		t.Fatalf("WaitApplied without edges: %v", err)
	}
	if err := e.svc.WaitApplied(ctx, uint64(rev)+100); err == nil {
		t.Fatal("waiting for an uncommitted revision succeeded")
	} else {
		wantValidation(t, err, "has not been committed")
	}

	// A live edge that has not applied rev holds the wait until it reports.
	if err := e.hub.Report(ctx, configsync.Status{EdgeID: "edge-1"}); err != nil {
		t.Fatal(err)
	}
	short, cancelShort := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelShort()
	if err := e.svc.WaitApplied(short, uint64(rev)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitApplied with a lagging edge = %v, want DeadlineExceeded", err)
	}
	done := make(chan error, 1)
	go func() { done <- e.svc.WaitApplied(wctx, uint64(rev)) }()
	applied := configsync.Version{Epoch: e.store.Epoch(), Rev: uint64(rev)}
	if err := e.hub.Report(ctx, configsync.Status{EdgeID: "edge-1", Applied: applied}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("WaitApplied after the edge applied: %v", err)
	}
}

// TestPublisherRefusesOversizedConfig: a compiled config whose encoding
// exceeds MaxConfigBytes is not published (an edge could not decode one
// over edgeconfig.MaxEncodedSize, which would stop every config change);
// the error shows in ConfigStatus.LastError and the Hub keeps serving the
// last config.
func TestPublisherRefusesOversizedConfig(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) { o.MaxConfigBytes = 16 << 10 })
	e.run(t)
	z, rev, err := e.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	good := e.waitPublished(t, rev)
	var tags []string
	for i := range model.MaxPurgeValues {
		tags = append(tags, fmt.Sprintf("%s-%03d", strings.Repeat("t", 200), i))
	}
	if _, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: tags}); err != nil {
		t.Fatal(err)
	}
	var st ConfigStatus
	waitFor(t, 5*time.Second, "publish error", func() bool {
		st, err = e.svc.ConfigStatus(ctx)
		return err == nil && st.LastError != ""
	})
	if !strings.Contains(st.LastError, "not published") || !strings.Contains(st.LastError, "16384") {
		t.Errorf("last error = %q", st.LastError)
	}
	if cur := e.hub.Current(); cur.Rev != good.Rev || st.PublishedRev != good.Rev {
		t.Errorf("published rev %d (status %d), want the last good %d", cur.Rev, st.PublishedRev, good.Rev)
	}
	// Bad limits are rejected.
	for _, n := range []int64{-1, edgeconfig.MaxEncodedSize + 1} {
		if _, err := New(Options{Store: e.store, Hub: e.hub, MaxConfigBytes: n}); err == nil {
			t.Errorf("MaxConfigBytes %d accepted", n)
		}
	}
}
