package control

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/store"
)

// fakeACMEKeys is an "acme" issuer with account key operations.
type fakeACMEKeys struct {
	rollErr  error
	rolled   atomic.Int32
	expect   atomic.Value // string: the last expectThumbprint
	resolves atomic.Int32
	block    chan struct{} // if set, ResolvePendingAccountKey waits on it

	mu      sync.Mutex
	pending bool
}

func (f *fakeACMEKeys) Name() string { return "acme" }

func (f *fakeACMEKeys) Issue(context.Context, certs.IssueRequest) (*certs.Issued, error) {
	return nil, errors.New("fake: no issuance")
}

func (f *fakeACMEKeys) RolloverAccountKey(_ context.Context, expect string) (*certs.AccountRollover, error) {
	f.rolled.Add(1)
	f.expect.Store(expect)
	if f.rollErr != nil {
		return nil, f.rollErr
	}
	return &certs.AccountRollover{AccountURL: "https://ca.test/acct/1", KeyType: "ecdsa-p256", KeyThumbprint: "new-tp",
		PreviousKeyThumbprint: "old-tp", At: time.Unix(1700000000, 0), Warnings: []string{"w"}}, nil
}

func (f *fakeACMEKeys) ResolvePendingAccountKey(ctx context.Context) (bool, error) {
	f.resolves.Add(1)
	if f.block != nil {
		select {
		case <-f.block:
		case <-ctx.Done():
			return true, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pending, nil
}

func (f *fakeACMEKeys) AccountStatus() certs.AccountStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := certs.AccountStatus{AccountURL: "https://ca.test/acct/1", KeyType: "ecdsa-p256", KeyThumbprint: "old-tp", KeyFile: "/k", Pending: f.pending}
	if f.pending {
		st.UnresolvedSince, st.Unresolved = time.Unix(1700000000, 0), "the CA is unreachable"
	}
	return st
}

func (f *fakeACMEKeys) AccountWarnings() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.pending {
		return nil
	}
	return []string{"ACME account key rollover unresolved since x (acme_account_key_rollover_unresolved)"}
}

func TestRolloverACMEAccountKeyErrors(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if _, err := e.svc.RolloverACMEAccountKey(ctx, ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("without an ACME issuer: %v", err)
	}
	if st := e.svc.ACMEAccountStatus(); st.Configured {
		t.Fatalf("status %+v", st)
	}
	for _, c := range []struct {
		err  error
		want error
	}{
		{certs.ErrRolloverBusy, ErrACMERolloverBusy},
		{fmt.Errorf("%w: no file", certs.ErrRolloverUnavailable), ErrACMERolloverUnavailable},
		{fmt.Errorf("%w: kept", certs.ErrRolloverUnresolved), ErrACMERolloverUnresolved},
		{&certs.RolloverRefusedError{Err: errors.New("badPublicKey")}, ErrACMERolloverRefused},
		{&certs.KeyChangedError{Current: "tp"}, ErrACMEKeyChanged},
		{context.DeadlineExceeded, context.DeadlineExceeded},
	} {
		f := &fakeACMEKeys{rollErr: c.err}
		e.svc.RegisterIssuer(f)
		_, err := e.svc.RolloverACMEAccountKey(ctx, "tp")
		if !errors.Is(err, c.want) || err.Error() != c.err.Error() {
			t.Errorf("%v: got %v", c.err, err)
		}
		if got, _ := f.expect.Load().(string); got != "tp" {
			t.Errorf("expect thumbprint %q not passed", got)
		}
	}
	f := &fakeACMEKeys{}
	e.svc.RegisterIssuer(f)
	r, err := e.svc.RolloverACMEAccountKey(ctx, "")
	if err != nil || r.Outcome != "rolled_over" || r.KeyThumbprint != "new-tp" || r.PreviousKeyThumbprint != "old-tp" || len(r.Warnings) != 1 {
		t.Fatalf("rollover %+v, %v", r, err)
	}
	if st := e.svc.ACMEAccountStatus(); !st.Configured || !st.RolloverAvailable || st.Pending || st.KeyThumbprint != "old-tp" {
		t.Fatalf("status %+v", st)
	}
}

// TestACMEAccountLoop: the ACME loop resolves a pending key at start and
// every tick while one is pending, apart from the rotation loop: a slow
// CA does not delay the rotation's steps. The alarm reaches ConfigStatus.
func TestACMEAccountLoop(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), LiveWindow: 20 * time.Millisecond})
	svc, err := New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), SecretRotationTick: 5 * time.Millisecond,
		SecretRotationSettleHold: -1})
	if err != nil {
		t.Fatal(err)
	}
	svc.secrets.acmeTick = 10 * time.Millisecond
	e := &testEnv{svc: svc, store: st, hub: hub}
	f := &fakeACMEKeys{pending: true, block: make(chan struct{})}
	e.svc.RegisterIssuer(f)
	e.run(t)
	waitFor(t, 5*time.Second, "a resolution", func() bool { return f.resolves.Load() >= 1 })
	cs, _ := e.svc.ConfigStatus(ctx)
	if !hasWarning(cs.Warnings, "(acme_account_key_rollover_unresolved)") {
		t.Fatalf("warnings %q", cs.Warnings)
	}
	as := e.svc.ACMEAccountStatus()
	if !as.Pending || as.UnresolvedSince == nil || as.UnresolvedError == "" {
		t.Fatalf("status %+v", as)
	}
	// The CA hangs; the rotation loop still takes every step (no edge
	// reports, so each phase settles once published).
	if _, _, err := e.svc.RotatePlatformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "phase sign settled", func() bool {
		s, _ := e.svc.PlatformSecretStatus(ctx)
		return s.Rotation != nil && s.Rotation.SettledAt != nil
	})
	if f.resolves.Load() != 1 {
		t.Fatalf("%d resolutions while the first one blocks", f.resolves.Load())
	}
	f.mu.Lock()
	f.pending = false
	f.mu.Unlock()
	close(f.block)
	time.Sleep(50 * time.Millisecond)
	n := f.resolves.Load()
	time.Sleep(50 * time.Millisecond)
	if f.resolves.Load() != n {
		t.Fatal("the loop keeps resolving without a pending key")
	}
}
