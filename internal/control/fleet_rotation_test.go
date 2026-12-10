package control

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// restart returns a new Service over e's store (and a new Hub), as after a
// control-plane restart: the auth index is rebuilt from the store.
func (e *testEnv) restart(t *testing.T, clk *fakeClock, mod ...func(*Options)) *testEnv {
	t.Helper()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	o := Options{Store: e.store, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now}
	for _, m := range mod {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &testEnv{svc: svc, store: e.store, hub: hub}
}

func sameIdentity(a, b *configsync.Identity) bool {
	return a.NodeID == b.NodeID && a.Token == b.Token && a.IssuedAt.Equal(b.IssuedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

// TestRotateNodeTokenLostAnswer: the answer of a rotation is lost; the
// edge still holds only its previous token, which keeps working, and a
// retry with it gets the same identity without committing anything, as
// often as needed while the window is open.
func TestRotateNodeTokenLostAnswer(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenTTL = 10 * time.Hour })
	old := e.enroll(t, "edge-1", "192.0.2.1")
	clk.Advance(5 * time.Hour)

	lost, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	if lost.Token == old.Token || !lost.ExpiresAt.Equal(clk.Now().Add(10*time.Hour)) {
		t.Fatalf("rotated identity %+v", lost)
	}
	if !e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the previous token stopped working although the new one was never used: the edge is stranded")
	}
	rev := e.store.Rev()
	clk.Advance(30 * time.Minute) // the edge's retry backoff
	again, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatalf("retry with the previous token: %v", err)
	}
	if !sameIdentity(again, lost) {
		t.Fatalf("retry answered %+v, want the lost identity %+v", again, lost)
	}
	if e.store.Rev() != rev {
		t.Fatal("a retry committed a change")
	}
	// The retried identity works, and its use ends the window.
	if !e.svc.Authorize(again.Token, old.NodeID) {
		t.Fatal("the retried token does not work")
	}
	if e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the previous token works after the new one was used")
	}
	if _, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("retry after the new token was used = %v, want ErrUnauthorized", err)
	}
}

// TestRotateNodeTokenRestartInWindow: the window survives a control-plane
// restart (the previous token works and a retry gets the same identity),
// and so does its end (after the new token was used, the previous one is
// refused after a restart too).
func TestRotateNodeTokenRestartInWindow(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	old := e.enroll(t, "edge-1", "192.0.2.1")
	lost, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatal(err)
	}

	clk.Advance(time.Minute)
	r1 := e.restart(t, clk)
	if !r1.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("after a restart in the window the previous token is refused")
	}
	again, err := r1.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil || !sameIdentity(again, lost) {
		t.Fatalf("retry after a restart = %+v, %v; want %+v", again, err, lost)
	}
	if !r1.svc.Authorize(again.Token, old.NodeID) || r1.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the new token's first use did not end the window")
	}

	r2 := r1.restart(t, clk)
	if r2.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("after a restart the previous token works again, although the new one was used")
	}
	if _, err := r2.svc.RotateNodeToken(ctx, old.NodeID, old.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("retry after the window ended and a restart = %v", err)
	}
	if !r2.svc.Authorize(again.Token, old.NodeID) {
		t.Fatal("the new token does not work after a restart")
	}
	var n int
	_ = e.store.View(ctx, func(tx store.Tx) error {
		docs, err := tx.List(tokenRotationKind, "")
		n = len(docs)
		return err
	})
	if n != 0 {
		t.Fatalf("%d rotation records left after the window ended", n)
	}
}

// TestRotateNodeTokenGraceExpiry: unused, the previous token works for the
// grace only, never past its own expiry, and retries do not extend it.
func TestRotateNodeTokenGraceExpiry(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenTTL = 10 * time.Hour; o.NodeTokenRotateGrace = time.Hour })
	old := e.enroll(t, "edge-1", "192.0.2.1")
	clk.Advance(5 * time.Hour)
	lost, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(59 * time.Minute)
	if again, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token); err != nil || !sameIdentity(again, lost) {
		t.Fatalf("retry at 59m = %+v, %v", again, err)
	}
	clk.Advance(time.Minute) // the grace ends: retries did not extend it
	if e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the previous token works after the grace")
	}
	if _, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("retry after the grace = %v", err)
	}
	if !e.svc.Authorize(lost.Token, old.NodeID) {
		t.Fatal("the new token does not work after the grace")
	}

	// The window never outlives the previous token: rotated 30 minutes
	// before it expires, with a 24h grace, it works 30 minutes more.
	clk2 := newFakeClock()
	e2 := newFleetEnv(t, clk2, func(o *Options) { o.NodeTokenTTL = time.Hour })
	old2 := e2.enroll(t, "edge-2", "192.0.2.2")
	clk2.Advance(30 * time.Minute)
	if _, err := e2.svc.RotateNodeToken(ctx, old2.NodeID, old2.Token); err != nil {
		t.Fatal(err)
	}
	clk2.Advance(29 * time.Minute)
	if !e2.svc.Authorize(old2.Token, old2.NodeID) {
		t.Fatal("the previous token stopped before its own expiry")
	}
	clk2.Advance(time.Minute)
	if e2.svc.Authorize(old2.Token, old2.NodeID) {
		t.Fatal("the previous token works past its own expiry")
	}
}

// TestRotateNodeTokenStolenPrevious: a stolen previous token cannot start
// a rotation of its own (a "rotation" with it is a retry that keeps the
// window as it is; for a rotation sent without a request ID, as here and
// by older edges, it returns the node's new token: whoever presents it
// within the window gets the node's live identity, see fleet_rotation.go
// and TestRotateNodeTokenStolenPreviousWithRequestID for the bound case),
// and once the window ends the stolen token is refused everywhere. An
// admin rotation, disabling or deleting the node also end the window at
// once.
func TestRotateNodeTokenStolenPrevious(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenRotateGrace = time.Hour })
	stolen := e.enroll(t, "edge-1", "192.0.2.1")
	issued, err := e.svc.RotateNodeToken(ctx, stolen.NodeID, stolen.Token)
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	thief, err := e.svc.RotateNodeToken(ctx, stolen.NodeID, stolen.Token)
	if err != nil || !sameIdentity(thief, issued) {
		t.Fatalf("rotation with the previous token = %+v, %v; want the issued identity (no fresh token)", thief, err)
	}
	clk.Advance(50 * time.Minute)
	if e.svc.Authorize(stolen.Token, stolen.NodeID) {
		t.Fatal("the window was extended by a rotation with the previous token")
	}

	for name, end := range map[string]func(t *testing.T, e *testEnv, id string){
		"admin rotation": func(t *testing.T, e *testEnv, id string) {
			if _, _, err := e.svc.RotateNodeTokenAdmin(ctx, id); err != nil {
				t.Fatal(err)
			}
		},
		"disable": func(t *testing.T, e *testEnv, id string) {
			if _, _, err := e.svc.SetNodeState(ctx, id, model.NodeDisabled); err != nil {
				t.Fatal(err)
			}
		},
		"delete": func(t *testing.T, e *testEnv, id string) {
			if _, err := e.svc.DeleteNode(ctx, id, 0); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			clk := newFakeClock()
			e := newFleetEnv(t, clk)
			old := e.enroll(t, "edge-1", "192.0.2.1")
			if _, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token); err != nil {
				t.Fatal(err)
			}
			end(t, e, old.NodeID)
			if e.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("the previous token works")
			}
			if _, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("retry = %v", err)
			}
			if r := e.restart(t, clk); r.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("the previous token works after a restart")
			}
		})
	}
}

// TestRotateNodeTokenWindowKeptByOtherWrites: the window survives the
// publisher's reloads of the auth index and unrelated node writes, and a
// rotation with the new token starts a new window (closing the old one).
func TestRotateNodeTokenWindowKeptByOtherWrites(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	old := e.enroll(t, "edge-1", "192.0.2.1")
	next, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	region := "eu-west"
	if _, _, err := e.svc.UpdateNode(ctx, old.NodeID, NodePatch{Region: &region}, 0); err != nil {
		t.Fatal(err)
	}
	e.svc.publish(ctx) // reloads the auth index from its snapshot
	if !e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("a node write or a publish closed the window")
	}
	third, err := e.svc.RotateNodeToken(ctx, old.NodeID, next.Token)
	if err != nil {
		t.Fatal(err)
	}
	if e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the first token works after the node rotated again")
	}
	if !e.svc.Authorize(next.Token, old.NodeID) || !e.svc.Authorize(third.Token, old.NodeID) || e.svc.Authorize(next.Token, old.NodeID) {
		t.Fatal("second window: the previous token must work until the new one is used, then not")
	}
}

// commitHookStore runs its hook once, right after the next Update commits
// and before Update returns.
type commitHookStore struct {
	store.Store
	hook atomic.Pointer[func()]
}

func (s *commitHookStore) Update(ctx context.Context, fn func(store.Tx) error) (model.Rev, error) {
	rev, err := s.Store.Update(ctx, fn)
	if h := s.hook.Swap(nil); h != nil && err == nil {
		(*h)()
	}
	return rev, err
}

// TestRotateNodeTokenPublisherSnapshotRace: the publisher (woken by the
// rotation's commit, and not serialized with node writes) installs its
// snapshot of the auth index, which carries no rotation records, between
// a rotation's commit and the rotation's own patch of the index, at the
// rotation's revision or a later one. The window must survive: the
// previous token keeps working and a retry gets the same identity (not a
// stranded edge); and once the new token is used the rotation record is
// deleted, so a restart does not accept the previous token again.
func TestRotateNodeTokenPublisherSnapshotRace(t *testing.T) {
	for _, later := range []bool{false, true} {
		name := "snapshot at the rotation's revision"
		if later {
			name = "snapshot at a later revision"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			clk := newFakeClock()
			var hs *commitHookStore
			e := newFleetEnv(t, clk, func(o *Options) { hs = &commitHookStore{Store: o.Store}; o.Store = hs })
			old := e.enroll(t, "edge-1", "192.0.2.1")
			snapshot := func() { // the publisher's step: loadInput -> fleetInputs
				if later {
					e.zone(t, "unrelated.example") // a write that does not take the fleet's writeMu
				}
				var (
					rev   model.Rev
					nodes []*model.Node
				)
				err := e.store.View(ctx, func(tx store.Tx) error {
					rev = tx.Rev()
					var err error
					nodes, err = store.List[*model.Node](tx, model.KindNode, "")
					return err
				})
				if err != nil {
					t.Error(err)
					return
				}
				e.svc.fleetInputs(rev, nodes)
			}
			hs.hook.Store(&snapshot)
			lost, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
			if err != nil {
				t.Fatal(err)
			}
			if hs.hook.Load() != nil {
				t.Fatal("the snapshot did not run between the commit and the patch")
			}
			if !e.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("the publisher's snapshot closed the window: the previous token is refused right after the rotation")
			}
			again, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
			if err != nil || !sameIdentity(again, lost) {
				t.Fatalf("retry = %+v, %v; want the lost identity %+v (the edge is stranded)", again, err, lost)
			}
			e.svc.publish(ctx) // a later snapshot keeps the window too
			if !e.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("a later publish closed the window")
			}
			if !e.svc.Authorize(lost.Token, old.NodeID) || e.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("the new token's first use did not end the window")
			}
			var n int
			_ = e.store.View(ctx, func(tx store.Tx) error {
				docs, err := tx.List(tokenRotationKind, "")
				n = len(docs)
				return err
			})
			if n != 0 {
				t.Fatalf("%d rotation records left after the new token was used", n)
			}
			if r := e.restart(t, clk); r.svc.Authorize(old.Token, old.NodeID) {
				t.Fatal("after a restart the previous token works again, although the new one was used")
			}
		})
	}
}
