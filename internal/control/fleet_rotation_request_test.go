package control

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func rotationRecord(t *testing.T, e *testEnv, id string) *tokenRotation {
	t.Helper()
	var r *tokenRotation
	if err := e.store.View(context.Background(), func(tx store.Tx) error {
		var err error
		r, err = getRotation(tx, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestRotateNodeTokenRequestIDBindsRetry (PD-1): a rotation sent with a
// request ID can be retried with the previous token only with the same
// request ID. Without it, or with another one, the retry is refused and
// changes nothing: the window stays open for the node, whose own retry
// (before or after a control-plane restart) still gets the same identity.
// The store holds only the request ID's digest, and the new token is
// derived from the request ID, so the previous token and the stored record
// together do not yield it.
func TestRotateNodeTokenRequestIDBindsRetry(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	logs := &syncBuffer{}
	e := newFleetEnv(t, clk, func(o *Options) {
		o.NodeTokenRotateGrace = time.Hour
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
	})
	old := e.enroll(t, "edge-1", "192.0.2.1")
	const rid = "request-id-of-the-node"
	req := configsync.RotateRequest{EdgeID: old.NodeID, RequestID: rid}
	lost, err := e.svc.RotateNodeTokenFor(ctx, req, old.Token)
	if err != nil {
		t.Fatal(err)
	}

	rec := rotationRecord(t, e, old.NodeID)
	if rec == nil || rec.RequestSHA256 != sha256Hex(rid) {
		t.Fatalf("rotation record %+v: want the request ID's digest", rec)
	}
	if rotatedToken(old.Token, old.NodeID, rec.Seed, "") == lost.Token {
		t.Fatal("the new token can be derived from the previous token and the record without the request ID")
	}
	if rotatedToken(old.Token, old.NodeID, rec.Seed, rid) != lost.Token {
		t.Fatal("the new token is not derived from the request ID")
	}
	var raw []byte
	_ = e.store.View(ctx, func(tx store.Tx) error {
		d, err := tx.Get(tokenRotationKind, old.NodeID)
		raw = d.Data
		return err
	})
	if bytes.Contains(raw, []byte(rid)) || bytes.Contains(raw, []byte(lost.Token)) {
		t.Fatalf("the rotation record holds the request ID or the new token: %s", raw)
	}

	rev := e.store.Rev()
	clk.Advance(10 * time.Minute)
	for _, bad := range []configsync.RotateRequest{
		{EdgeID: old.NodeID},                       // a thief without the request ID
		{EdgeID: old.NodeID, RequestID: "guess"},   // or with a wrong one
		{EdgeID: old.NodeID, RequestID: rid + "x"}, // or a near miss
		{EdgeID: old.NodeID, RequestID: rid[:len(rid)-1]},
	} {
		if got, err := e.svc.RotateNodeTokenFor(ctx, bad, old.Token); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("retry with request ID %q = %+v, %v; want ErrUnauthorized", bad.RequestID, got, err)
		}
	}
	if e.store.Rev() != rev {
		t.Fatal("a refused retry committed a change")
	}
	if !strings.Contains(logs.String(), "without the rotation's request ID") {
		t.Fatalf("refused retries were not logged:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), rid) || strings.Contains(logs.String(), lost.Token) {
		t.Fatal("the logs hold the request ID or the new token")
	}
	if !e.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("a refused retry closed the window")
	}

	// The node's retry, before and after a restart, gets its identity.
	again, err := e.svc.RotateNodeTokenFor(ctx, req, old.Token)
	if err != nil || !sameIdentity(again, lost) {
		t.Fatalf("retry with the request ID = %+v, %v; want %+v", again, err, lost)
	}
	r1 := e.restart(t, clk, func(o *Options) { o.NodeTokenRotateGrace = time.Hour })
	if _, err := r1.svc.RotateNodeTokenFor(ctx, configsync.RotateRequest{EdgeID: old.NodeID}, old.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("retry without the request ID after a restart = %v", err)
	}
	again, err = r1.svc.RotateNodeTokenFor(ctx, req, old.Token)
	if err != nil || !sameIdentity(again, lost) {
		t.Fatalf("retry with the request ID after a restart = %+v, %v; want %+v", again, err, lost)
	}
	// Refused retries did not extend the window either: it ends at the
	// grace (1h after the rotation).
	clk.Advance(50 * time.Minute)
	if r1.svc.Authorize(old.Token, old.NodeID) {
		t.Fatal("the window outlived the grace")
	}
	if !r1.svc.Authorize(lost.Token, old.NodeID) {
		t.Fatal("the new token does not work")
	}
}

// TestRotateNodeTokenStolenPreviousWithRequestID replays PD-1: a thief
// holding the previous token during the window of a rotation sent with a
// request ID gets nothing, cannot lock the node out, and the node's own
// retry still works.
func TestRotateNodeTokenStolenPreviousWithRequestID(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenRotateGrace = time.Hour })
	t0 := e.enroll(t, "edge-1", "192.0.2.1")
	req := configsync.RotateRequest{EdgeID: t0.NodeID, RequestID: "the-node-saved-this"}
	if _, err := e.svc.RotateNodeTokenFor(ctx, req, t0.Token); err != nil { // the answer is lost
		t.Fatal(err)
	}
	if _, err := e.svc.RotateNodeToken(ctx, t0.NodeID, t0.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("the thief's rotation with the previous token = %v, want ErrUnauthorized", err)
	}
	clk.Advance(30 * time.Minute)
	t1, err := e.svc.RotateNodeTokenFor(ctx, req, t0.Token)
	if err != nil {
		t.Fatalf("the node's retry after the thief's attempt = %v (the node is locked out)", err)
	}
	if !e.svc.Authorize(t1.Token, t0.NodeID) {
		t.Fatal("the node's new token does not work")
	}
}

// TestRotateNodeTokenWithoutRequestID: rotations from older edges (no
// request ID) keep working as before (retries answered unbound), and are
// logged. A record stored without a request ID answers a retry that now
// carries one (an edge upgraded between sending and retrying) with the
// token derived without it.
func TestRotateNodeTokenWithoutRequestID(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	logs := &syncBuffer{}
	e := newFleetEnv(t, clk, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	old := e.enroll(t, "edge-1", "192.0.2.1")
	lost, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil {
		t.Fatal(err)
	}
	if rec := rotationRecord(t, e, old.NodeID); rec == nil || rec.RequestSHA256 != "" {
		t.Fatalf("record %+v", rec)
	}
	if !strings.Contains(logs.String(), "rotated without a request ID") {
		t.Fatalf("a rotation without a request ID was not logged:\n%s", logs.String())
	}
	again, err := e.svc.RotateNodeToken(ctx, old.NodeID, old.Token)
	if err != nil || !sameIdentity(again, lost) {
		t.Fatalf("unbound retry = %+v, %v", again, err)
	}
	if !strings.Contains(logs.String(), "retried without a request ID") {
		t.Fatalf("an unbound retry was not logged:\n%s", logs.String())
	}
	upgraded, err := e.svc.RotateNodeTokenFor(ctx, configsync.RotateRequest{EdgeID: old.NodeID, RequestID: "new-edge"}, old.Token)
	if err != nil || !sameIdentity(upgraded, lost) {
		t.Fatalf("retry with a request ID of a rotation sent without one = %+v, %v", upgraded, err)
	}

	long := configsync.RotateRequest{EdgeID: old.NodeID, RequestID: strings.Repeat("r", configsync.MaxRequestIDLen+1)}
	var ve *model.ValidationError
	if _, err := e.svc.RotateNodeTokenFor(ctx, long, lost.Token); !errors.As(err, &ve) {
		t.Fatalf("oversized request ID = %v, want a validation error", err)
	}
}
