package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// runUntilStopped starts e's background loops and returns a function that
// stops them and waits until Run returned (a control-plane shutdown).
func runUntilStopped(t *testing.T, e *testEnv) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.svc.Run(ctx) }()
	stopped := false
	stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not return after cancel")
		}
	}
	t.Cleanup(stop)
	return stop
}

// TestActivationReschedulesACMECertsAcrossRestart: when a zone becomes
// active (by a delegation check, or forced in dev mode), its ACME
// certificates that failed before the delegation are due at once with
// their attempts reset, in the activation's own transaction, so a control
// plane restarted right after the activation does not keep their old
// backoff. Before, only the certificate manager's next round reset them,
// from what it remembered in memory of the previous round; a restart in
// between lost the reset, and the certificate waited out its backoff (up
// to a day) although dns-01 would now pass.
func TestActivationReschedulesACMECertsAcrossRestart(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dev      bool
		activate func(t *testing.T, e *testEnv, fd *fakeDelegation, id string)
	}{
		{"delegation check", false, activateZone},
		{"forced in dev mode", true, func(t *testing.T, e *testEnv, _ *fakeDelegation, id string) {
			if z, _, err := e.svc.ForceActivate(context.Background(), id); err != nil || z.Status != model.ZoneActive {
				t.Fatalf("ForceActivate = %+v, %v", z, err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			clock := newFakeClock() // never advanced: no backoff ever runs out
			fd := &fakeDelegation{}
			opts := func(o *Options) {
				o.Now = clock.Now
				o.CertLoopInterval = time.Hour // only start and nudges drive the manager
				o.CheckDelegation = fd.check
				o.DevMode = tc.dev
			}
			e := newEnv(t, opts)
			fi := &fakeIssuer{name: "acme", err: errors.New("acme: http-01 for www.example.com failed: connection refused")}
			e.svc.RegisterIssuer(fi)
			z := e.zone(t, "example.com")
			if z.Status != model.ZonePending {
				t.Fatalf("new zone is %s, want pending", z.Status)
			}
			www, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
			if err != nil {
				t.Fatal(err)
			}
			wild, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"*.example.com"}, "acme")
			if err != nil {
				t.Fatal(err)
			}
			// A certificate of another issuer, and one of another zone, are
			// not the activation's business.
			fi2 := &fakeIssuer{name: "devca", err: errors.New("dev CA unavailable")}
			e.svc.RegisterIssuer(fi2)
			other, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"api.example.com"}, "devca")
			if err != nil {
				t.Fatal(err)
			}
			z2 := e.zone(t, "example.net")
			elsewhere, _, err := e.svc.CreateManagedCert(ctx, z2.ID, []string{"www.example.net"}, "acme")
			if err != nil {
				t.Fatal(err)
			}

			stop := runUntilStopped(t, e)
			failed := func(id, zoneID string) *model.Certificate {
				t.Helper()
				var got *model.Certificate
				waitFor(t, 5*time.Second, "a failed attempt of "+id, func() bool {
					got, err = e.svc.GetCert(ctx, zoneID, id)
					return err == nil && got.Attempts == 1
				})
				return got
			}
			before := failed(www.ID, z.ID)
			if !before.NextTry.After(clock.Now()) {
				t.Fatalf("failed certificate due at %v, want a backoff past %v", before.NextTry, clock.Now())
			}
			otherBefore := failed(other.ID, z.ID)
			elsewhereBefore := failed(elsewhere.ID, z2.ID)
			stop()

			// The activation commits, and the control plane restarts before
			// its certificate manager runs another round.
			tc.activate(t, e, fd, z.ID)
			now := clock.Now()
			stored := func(id string) *model.Certificate {
				t.Helper()
				var c *model.Certificate
				if err := e.store.View(ctx, func(tx store.Tx) error {
					var err error
					c, err = store.Get[*model.Certificate](tx, model.KindCertificate, id)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				return c
			}
			if c := stored(www.ID); c.Attempts != 0 || !c.NextTry.Equal(now) || c.LastError == "" {
				t.Errorf("after the activation: attempts %d, next try %v (now %v), last error %q; want 0, now and the last error kept",
					c.Attempts, c.NextTry, now, c.LastError)
			}
			if c := stored(wild.ID); c.LastError == delegationWait || c.Attempts != 0 {
				t.Errorf("after the activation the wildcard certificate still says %q (attempts %d)", c.LastError, c.Attempts)
			}
			for _, b := range []*model.Certificate{otherBefore, elsewhereBefore} {
				if c := stored(b.ID); c.Attempts != b.Attempts || !c.NextTry.Equal(b.NextTry) {
					t.Errorf("certificate %s (%s) was rescheduled by the activation of another zone or issuer: attempts %d->%d, next try %v->%v",
						b.ID, b.Issuer, b.Attempts, c.Attempts, b.NextTry, c.NextTry)
				}
			}

			r := e.restart(t, clock, opts)
			fi.set(nil, testCA(t))
			r.svc.RegisterIssuer(fi)
			r.svc.RegisterIssuer(fi2)
			runUntilStopped(t, r)
			waitFor(t, 5*time.Second, "both ACME certificates issued after the restart, without waiting for the backoff", func() bool {
				a, err1 := r.svc.GetCert(ctx, z.ID, www.ID)
				b, err2 := r.svc.GetCert(ctx, z.ID, wild.ID)
				return err1 == nil && err2 == nil && a.Status == model.CertActive && b.Status == model.CertActive
			})
			fi.mu.Lock()
			prefs := fi.prefs[len(fi.prefs)-2:]
			fi.mu.Unlock()
			for _, p := range prefs {
				if p[0] != "dns-01" {
					t.Errorf("after activation the issuer was asked with %v, want dns-01 first", p)
				}
			}
		})
	}
}

// TestActivationCheckKeepsBackoffOfActiveZone: a delegation check of a
// zone that already is active changes nothing about its certificates'
// backoff; only becoming active does.
func TestActivationCheckKeepsBackoffOfActiveZone(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CheckDelegation = fd.check
	})
	e.svc.RegisterIssuer(&fakeIssuer{name: "acme"})
	z := e.zone(t, "example.com")
	activateZone(t, e, fd, z.ID)
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	next := clock.Now().Add(2 * time.Hour)
	if _, err := e.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.Certificate](tx, model.KindCertificate, c.ID)
		if err != nil {
			return err
		}
		cur.Attempts, cur.NextTry, cur.LastError = 4, next, "acme: dns-01 for www.example.com failed"
		return store.Update(tx, model.KindCertificate, cur)
	}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	if z, err := e.svc.CheckActivation(ctx, z.ID); err != nil || z.Status != model.ZoneActive {
		t.Fatalf("CheckActivation = %+v, %v", z, err)
	}
	got, err := e.svc.GetCert(ctx, z.ID, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Attempts != 4 || !got.NextTry.Equal(next) {
		t.Errorf("a check of an active zone rescheduled its certificate: attempts %d, next try %v; want 4, %v", got.Attempts, got.NextTry, next)
	}
}
