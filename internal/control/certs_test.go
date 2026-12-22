package control

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// fakeIssuer fails with err when set, else signs with ca. block, if set,
// holds every Issue call until it is closed.
type fakeIssuer struct {
	name string

	mu       sync.Mutex
	err      error
	ca       *certs.DevCA
	block    chan struct{}
	calls    int
	inFlight int
	maxSeen  int
	prefs    [][]string // IssueRequest.Challenges of each call
}

func (f *fakeIssuer) Name() string { return f.name }

func (f *fakeIssuer) Issue(ctx context.Context, req certs.IssueRequest) (*certs.Issued, error) {
	f.mu.Lock()
	f.calls++
	f.prefs = append(f.prefs, slices.Clone(req.Challenges))
	f.inFlight++
	f.maxSeen = max(f.maxSeen, f.inFlight)
	err, ca, block := f.err, f.ca, f.block
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inFlight--
		f.mu.Unlock()
	}()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err != nil {
		return nil, err
	}
	if ca == nil {
		return nil, errors.New("fake issuer has no CA")
	}
	return ca.Issue(ctx, req)
}

func (f *fakeIssuer) set(err error, ca *certs.DevCA) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err, f.ca = err, ca
}

func (f *fakeIssuer) stats() (calls, maxSeen int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls, f.maxSeen
}

// testCA returns a fresh dev CA.
func testCA(t *testing.T) *certs.DevCA {
	t.Helper()
	certPEM, keyPEM, err := certs.GenerateCA("Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := certs.NewDevCA(certPEM, keyPEM, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// leafPEM signs a leaf for hostnames with ca and returns chain and key PEM.
func leafPEM(t *testing.T, ca *certs.DevCA, hostnames ...string) (string, string) {
	t.Helper()
	key, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	iss, err := ca.Issue(context.Background(), certs.IssueRequest{Hostnames: hostnames, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certs.EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(certs.EncodeChainPEM(iss.ChainDER)), string(keyPEM)
}

// getCert reads certificate id straight from the store, key included.
func (e *testEnv) storedCert(t *testing.T, id string) *model.Certificate {
	t.Helper()
	var c *model.Certificate
	err := e.store.View(context.Background(), func(tx store.Tx) error {
		var err error
		c, err = store.Get[*model.Certificate](tx, model.KindCertificate, id)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCreateManagedCert(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	_, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	wantValidation(t, err, "not available")

	e.svc.RegisterIssuer(&fakeIssuer{name: "devca"})
	tests := []struct {
		name  string
		hosts []string
		want  string
	}{
		{"apex and wildcard", []string{"Example.com.", "*.example.com"}, ""},
		{"deep wildcard", []string{"*.dev.example.com"}, ""},
		{"outside", []string{"www.example.net"}, "hostnames[0]"},
		{"bad name", []string{"www.example.com", "a..example.com"}, "hostnames[1]"},
		{"duplicate", []string{"www.example.com", "WWW.example.com"}, "duplicate"},
		{"none", nil, "hostnames"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, rev, err := e.svc.CreateManagedCert(ctx, z.ID, tc.hosts, "")
			if tc.want != "" {
				wantValidation(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatalf("CreateManagedCert: %v", err)
			}
			if c.Status != model.CertPending || c.Issuer != "devca" || c.Source != model.CertManaged {
				t.Errorf("cert = %+v", c)
			}
			if cr := e.zoneContentRev(t, z.ID); cr != rev {
				t.Errorf("content_rev = %d, want %d", cr, rev)
			}
		})
	}
	_, _, err = e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
	wantValidation(t, err, `"acme" is not available`)
}

func TestUploadCert(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	other := e.zone(t, "example.org")
	ca := testCA(t)
	chain, key := leafPEM(t, ca, "www.example.com", "*.example.com")
	_, otherKey := leafPEM(t, ca, "www.example.com")
	outsideChain, outsideKey := leafPEM(t, ca, "www.example.com", "www.example.net")

	tests := []struct {
		name       string
		chain, key string
		want       string
	}{
		{"mismatched key", chain, otherKey, "does not match"},
		{"garbage", "nope", "nope", "chain_pem"},
		{"SAN outside zone", outsideChain, outsideKey, "www.example.net is not inside zone"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := e.svc.UploadCert(ctx, z.ID, tc.chain, tc.key)
			wantValidation(t, err, tc.want)
		})
	}

	c, rev, err := e.svc.UploadCert(ctx, z.ID, chain, key)
	if err != nil {
		t.Fatalf("UploadCert: %v", err)
	}
	if c.Source != model.CertUploaded || c.Status != model.CertActive || c.SHA256 == "" || c.NotAfter.IsZero() ||
		!slices.Equal(c.Hostnames, []string{"*.example.com", "www.example.com"}) {
		t.Errorf("cert = %+v", c)
	}
	if c.KeyPEM != "" {
		t.Error("UploadCert returned the private key")
	}
	if cr := e.zoneContentRev(t, z.ID); cr != rev {
		t.Errorf("content_rev = %d, want %d", cr, rev)
	}
	if stored := e.storedCert(t, c.ID); stored.KeyPEM == "" || stored.ChainPEM == "" {
		t.Error("key or chain not stored")
	}
	got, err := e.svc.GetCert(ctx, z.ID, c.ID)
	if err != nil || got.KeyPEM != "" || got.ChainPEM == "" {
		t.Errorf("GetCert = %+v, %v; want chain without key", got, err)
	}
	list, err := e.svc.ListCerts(ctx, z.ID)
	if err != nil || len(list) != 1 || list[0].KeyPEM != "" {
		t.Errorf("ListCerts = %+v, %v", list, err)
	}
	if _, err := e.svc.GetCert(ctx, other.ID, c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetCert in wrong zone: %v", err)
	}
	_, _, err = e.svc.RenewCert(ctx, z.ID, c.ID)
	wantValidation(t, err, "not renewed")
	if _, err := e.svc.DeleteCert(ctx, z.ID, c.ID, c.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if _, err := e.svc.DeleteCert(ctx, z.ID, c.ID, c.Version); err != nil {
		t.Errorf("DeleteCert: %v", err)
	}
}

func TestCertManagerIssuesWithDevCA(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) { o.CertLoopInterval = 20 * time.Millisecond })
	ca, err := e.svc.EnsureDevCA(ctx)
	if err != nil {
		t.Fatalf("EnsureDevCA: %v", err)
	}
	e.run(t)
	z, _, err := e.svc.CreateZone(ctx, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	var c *model.Certificate
	waitFor(t, 5*time.Second, "the automatic certificate", func() bool {
		list, err := e.svc.ListCerts(ctx, z.ID)
		if err != nil || len(list) != 1 || list[0].Status != model.CertActive {
			return false
		}
		c = list[0]
		return true
	})
	if c.Attempts != 0 || c.LastError != "" || c.SHA256 == "" || c.KeyPEM != "" {
		t.Errorf("cert = %+v", c)
	}
	lifetime := c.NotAfter.Sub(c.NotBefore)
	if want := c.NotAfter.Add(-lifetime / 3); !c.RenewAfter.Equal(want) {
		t.Errorf("renew_after = %v, want %v", c.RenewAfter, want)
	}
	chain, err := certs.ParseChainPEM([]byte(c.ChainPEM))
	if err != nil {
		t.Fatal(err)
	}
	inter := x509.NewCertPool()
	for _, ic := range chain[1:] {
		inter.AddCert(ic)
	}
	for _, host := range []string{"example.com", "www.example.com"} {
		if _, err := chain[0].Verify(x509.VerifyOptions{Roots: ca.Pool(), Intermediates: inter, DNSName: host}); err != nil {
			t.Errorf("verify %s: %v", host, err)
		}
	}
	key, err := certs.ParseKeyPEM([]byte(e.storedCert(t, c.ID).KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	if !publicKeyEqual(chain[0].PublicKey, key.Public()) {
		t.Error("stored key does not match the leaf")
	}
	if cr := e.zoneContentRev(t, z.ID); cr != c.ModRev {
		t.Errorf("content_rev = %d, want the issuance revision %d", cr, c.ModRev)
	}
	waitFor(t, 5*time.Second, "the certificate in the published config", func() bool {
		cfg := e.hub.Current()
		return cfg != nil && len(cfg.Certs) == 1 && cfg.Certs[0].ID == c.ID
	})
}

func publicKeyEqual(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

func TestEnsureDevCAIsStable(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var wg sync.WaitGroup
	pems := make([]string, 4)
	for i := range pems {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ca, err := e.svc.EnsureDevCA(ctx)
			if err != nil {
				t.Error(err)
				return
			}
			pems[i] = string(ca.CertPEM())
		}()
	}
	wg.Wait()
	for _, p := range pems[1:] {
		if p != pems[0] {
			t.Fatal("concurrent EnsureDevCA calls disagree on the CA")
		}
	}
	// A new service over the same store loads the same CA.
	svc2, err := New(Options{Store: e.store, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	ca, err := svc2.EnsureDevCA(ctx)
	if err != nil || string(ca.CertPEM()) != pems[0] {
		t.Fatalf("reloaded CA differs (%v)", err)
	}
	if svc2.issuer("devca") == nil {
		t.Error("EnsureDevCA did not register the issuer")
	}
}

func TestCertManagerBackoff(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CertLoopInterval = time.Hour // only nudges drive the loop
	})
	fi := &fakeIssuer{name: "devca", err: errors.New("CA unavailable")}
	e.svc.RegisterIssuer(fi)
	e.run(t)
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	waitAttempts := func(n int) *model.Certificate {
		t.Helper()
		var got *model.Certificate
		waitFor(t, 5*time.Second, "a failed attempt", func() bool {
			got, err = e.svc.GetCert(ctx, z.ID, c.ID)
			return err == nil && got.Attempts == n
		})
		return got
	}
	within := func(got, want time.Duration) bool {
		return got >= want*9/10 && got <= want*11/10
	}

	got := waitAttempts(1)
	if d := got.NextTry.Sub(clock.Now()); !within(d, time.Minute) {
		t.Errorf("first retry in %v, want 1m ±10%%", d)
	}
	if got.LastError != "CA unavailable" || got.Status != model.CertPending {
		t.Errorf("cert = %+v", got)
	}
	// Not due yet: a nudge does nothing.
	e.svc.nudgeCerts()
	time.Sleep(50 * time.Millisecond)
	if calls, _ := fi.stats(); calls != 1 {
		t.Fatalf("issuer called %d times before NextTry, want 1", calls)
	}

	clock.Advance(2 * time.Minute)
	e.svc.nudgeCerts()
	got = waitAttempts(2)
	if d := got.NextTry.Sub(clock.Now()); !within(d, 2*time.Minute) {
		t.Errorf("second retry in %v, want 2m ±10%%", d)
	}

	fi.set(&certs.RetryAfterError{After: 7 * time.Minute, Err: errors.New("rate limited")}, nil)
	clock.Advance(3 * time.Minute)
	e.svc.nudgeCerts()
	got = waitAttempts(3)
	if d := got.NextTry.Sub(clock.Now()); d != 7*time.Minute {
		t.Errorf("rate-limited retry in %v, want exactly 7m", d)
	}

	fi.set(nil, testCA(t))
	clock.Advance(8 * time.Minute)
	e.svc.nudgeCerts()
	waitFor(t, 5*time.Second, "issuance after the failures", func() bool {
		got, err = e.svc.GetCert(ctx, z.ID, c.ID)
		return err == nil && got.Status == model.CertActive
	})
	if got.Attempts != 0 || got.LastError != "" {
		t.Errorf("after success: attempts=%d last_error=%q", got.Attempts, got.LastError)
	}
}

// TestCertManagerChallengePrefs checks the ACME challenge preference the
// manager asks for: dns-01 first only in a zone delegated to the platform
// (active). In a pending or moved zone a public CA cannot see the
// platform's DNS records, so http-01 comes first (found against Pebble:
// a certificate for a host of a pending zone was attempted with dns-01).
func TestCertManagerChallengePrefs(t *testing.T) {
	tests := []struct {
		status model.ZoneStatus
		want   []string
	}{
		{model.ZoneActive, []string{"dns-01", "http-01"}},
		{model.ZonePending, []string{"http-01", "dns-01"}},
		{model.ZoneMoved, []string{"http-01", "dns-01"}},
	}
	for _, tc := range tests {
		t.Run(string(tc.status), func(t *testing.T) {
			if got := challengePrefs(tc.status); !slices.Equal(got, tc.want) {
				t.Errorf("challengePrefs(%s) = %v, want %v", tc.status, got, tc.want)
			}
			ctx := context.Background()
			e := newEnv(t, func(o *Options) { o.CertLoopInterval = 20 * time.Millisecond })
			fi := &fakeIssuer{name: "acme", ca: testCA(t)}
			e.svc.RegisterIssuer(fi)
			z := e.zone(t, "example.com")
			_, err := e.store.Update(ctx, func(tx store.Tx) error {
				cur, err := getZone(tx, z.ID)
				if err != nil {
					return err
				}
				cur.Status = tc.status
				return store.Update(tx, model.KindZone, cur)
			})
			if err != nil {
				t.Fatal(err)
			}
			c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
			if err != nil {
				t.Fatal(err)
			}
			e.run(t)
			waitFor(t, 5*time.Second, "issuance", func() bool {
				got, err := e.svc.GetCert(ctx, z.ID, c.ID)
				return err == nil && got.Status == model.CertActive
			})
			fi.mu.Lock()
			defer fi.mu.Unlock()
			if len(fi.prefs) != 1 || !slices.Equal(fi.prefs[0], tc.want) {
				t.Errorf("issuer asked with challenge preferences %v, want [%v]", fi.prefs, tc.want)
			}
		})
	}
}

// TestIssueTimeoutCoversStagedRollouts: an ACME issuance waits until every
// live edge serves its challenges, which on a staged lane is one rollout
// of the challenge revision, possibly queued behind one in flight. The
// bound on one issuance must leave room for both plus the CA's validation
// (found against Pebble: the former 10 minutes expired first).
func TestIssueTimeoutCoversStagedRollouts(t *testing.T) {
	const caMargin = 5 * time.Minute
	for _, lane := range []rollout.Lane{rollout.LaneNormal, rollout.LaneEmergency} {
		var bake time.Duration
		for _, st := range rollout.DefaultPlan(lane) {
			bake += st.Bake
		}
		if need := 2*bake + caMargin; issueTimeout < need {
			t.Errorf("issueTimeout %s < %s: two %s rollouts (%s of bakes each) and the CA", issueTimeout, need, lane, bake)
		}
	}
}

func TestCertManagerConcurrencyLimit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) { o.CertLoopInterval = 10 * time.Millisecond })
	block := make(chan struct{})
	fi := &fakeIssuer{name: "devca", ca: testCA(t), block: block}
	e.svc.RegisterIssuer(fi)
	z := e.zone(t, "example.com")
	const n = maxConcurrentIssuances + 3
	for range n {
		if _, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, ""); err != nil {
			t.Fatal(err)
		}
	}
	e.run(t)
	waitFor(t, 5*time.Second, "the most issuances in flight", func() bool {
		calls, _ := fi.stats()
		return calls == maxConcurrentIssuances
	})
	time.Sleep(50 * time.Millisecond) // give the loop a chance to exceed the limit
	if calls, maxSeen := fi.stats(); calls != maxConcurrentIssuances || maxSeen != maxConcurrentIssuances {
		t.Fatalf("calls=%d max concurrent=%d, want %d", calls, maxSeen, maxConcurrentIssuances)
	}
	close(block)
	waitFor(t, 5*time.Second, "every certificate issued", func() bool {
		list, err := e.svc.ListCerts(ctx, z.ID)
		if err != nil {
			return false
		}
		for _, c := range list {
			if c.Status != model.CertActive {
				return false
			}
		}
		return len(list) == n
	})
	if _, maxSeen := fi.stats(); maxSeen > maxConcurrentIssuances {
		t.Errorf("max concurrent issuances = %d", maxSeen)
	}
}

func TestRetryDelay(t *testing.T) {
	plain := errors.New("boom")
	tests := []struct {
		name     string
		attempts int
		cause    error
		u        float64
		want     time.Duration
	}{
		{"first", 1, plain, 0.5, time.Minute},
		{"second", 2, plain, 0.5, 2 * time.Minute},
		{"eleventh", 11, plain, 0.5, 1024 * time.Minute},
		{"capped", 12, plain, 0.5, 24 * time.Hour},
		{"far", 100, plain, 0.5, 24 * time.Hour},
		{"zero attempts", 0, plain, 0.5, 24 * time.Hour},
		{"low jitter", 1, plain, 0, 54 * time.Second},
		{"high jitter", 1, plain, 1, 66 * time.Second},
		{"retry-after", 5, &certs.RetryAfterError{After: 90 * time.Second, Err: plain}, 0.9, 90 * time.Second},
		{"retry-after wrapped", 1, errors.Join(plain, &certs.RetryAfterError{After: time.Hour}), 0, time.Hour},
		{"retry-after without hint", 1, &certs.RetryAfterError{Err: plain}, 0.5, time.Minute},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryDelay(tc.attempts, tc.cause, tc.u); got != tc.want {
				t.Errorf("retryDelay = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWantsIssuance(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	tests := []struct {
		name   string
		status model.CertStatus
		renew  time.Time
		zone   model.ZoneStatus
		want   bool
	}{
		{"pending", model.CertPending, time.Time{}, model.ZonePending, true},
		{"pending in moved zone", model.CertPending, time.Time{}, model.ZoneMoved, true},
		{"active early", model.CertActive, future, model.ZoneActive, false},
		{"active due", model.CertActive, past, model.ZoneActive, true},
		{"active due at boundary", model.CertActive, now, model.ZoneActive, true},
		{"active due in moved zone", model.CertActive, past, model.ZoneMoved, false},
		{"expired due", model.CertExpired, past, model.ZonePending, true},
		{"failed", model.CertFailed, past, model.ZoneActive, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &model.Certificate{Status: tc.status, RenewAfter: tc.renew}
			if got := wantsIssuance(c, tc.zone, now); got != tc.want {
				t.Errorf("wantsIssuance = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCertHousekeeping(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	e.run(t) // Present waits for the publisher
	z := e.zone(t, "example.com")
	ca := testCA(t)
	chain, key := leafPEM(t, ca, "www.example.com")
	c, _, err := e.svc.UploadCert(ctx, z.ID, chain, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Solvers()[0].Present(ctx, presentDNS("www.example.com", "token")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.certHousekeeping(ctx, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetCert(ctx, z.ID, c.ID); got.Status != model.CertActive {
		t.Fatalf("status = %s before expiry", got.Status)
	}
	before := e.zoneContentRev(t, z.ID)
	if err := e.svc.certHousekeeping(ctx, c.NotAfter.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.svc.GetCert(ctx, z.ID, c.ID); got.Status != model.CertExpired {
		t.Errorf("status = %s after NotAfter, want expired", got.Status)
	}
	var chs []*model.Challenge
	_ = e.store.View(ctx, func(tx store.Tx) error {
		chs, err = store.List[*model.Challenge](tx, model.KindChallenge, "")
		return err
	})
	if len(chs) != 0 {
		t.Errorf("%d expired challenges left", len(chs))
	}
	if after := e.zoneContentRev(t, z.ID); after <= before {
		t.Errorf("content_rev %d -> %d; deleting a challenge must touch the zone", before, after)
	}
}

func TestRenewCert(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	e.svc.RegisterIssuer(&fakeIssuer{name: "devca"})
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	// Pretend it was issued long ago and is not due.
	_, err = e.store.Update(ctx, func(tx store.Tx) error {
		cur, err := store.Get[*model.Certificate](tx, model.KindCertificate, c.ID)
		if err != nil {
			return err
		}
		cur.Status, cur.ChainPEM, cur.KeyPEM = model.CertActive, "x", "y"
		cur.RenewAfter = clock.Now().Add(240 * time.Hour)
		cur.Attempts, cur.LastError = 3, "old"
		return store.Update(tx, model.KindCertificate, cur)
	})
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	got, _, err := e.svc.RenewCert(ctx, z.ID, c.ID)
	if err != nil {
		t.Fatalf("RenewCert: %v", err)
	}
	now := clock.Now()
	if !got.NextTry.Equal(now) || !got.RenewAfter.Equal(now) || got.Attempts != 0 || got.LastError != "" || got.Status != model.CertActive {
		t.Errorf("renewed = %+v", got)
	}
	if !wantsIssuance(got, model.ZoneActive, now) {
		t.Error("a renewed certificate is not due")
	}
	if _, _, err := e.svc.RenewCert(ctx, z.ID, "ct_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

// activateZone makes zone id active through the delegation check, as the
// activation checker does once the parent delegates to the platform.
func activateZone(t *testing.T, e *testEnv, fd *fakeDelegation, id string) {
	t.Helper()
	z, err := e.svc.GetZone(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	fd.set(z.Nameservers, nil)
	if z, err = e.svc.CheckActivation(context.Background(), id); err != nil || z.Status != model.ZoneActive {
		t.Fatalf("CheckActivation = %+v, %v; want an active zone", z, err)
	}
}

// TestCertManagerACMEWaitsForDelegation: in a zone not delegated to the
// platform, an ACME certificate with a wildcard name is not attempted (a
// wildcard needs dns-01, which a CA cannot see before delegation), and
// says why. Once the zone becomes active, every ACME certificate of the
// zone is tried at once, whatever its backoff: before, the wildcard was
// attempted and failed at the CA on every retry, and a certificate that
// had failed with http-01 before delegation waited out its backoff (up to
// 24h) although dns-01 would now pass.
func TestCertManagerACMEWaitsForDelegation(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock() // never advanced: no backoff ever runs out
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CertLoopInterval = 5 * time.Millisecond
		o.CheckDelegation = fd.check
	})
	fi := &fakeIssuer{name: "acme", err: errors.New("acme: authorization for www.example.com failed: unauthorized")}
	e.svc.RegisterIssuer(fi)
	z := e.zone(t, "example.com")
	if z.Status != model.ZonePending {
		t.Fatalf("new zone is %s, want pending", z.Status)
	}
	wild, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"example.com", "*.example.com"}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if wild.LastError != delegationWait {
		t.Errorf("new wildcard certificate of a pending zone: last error %q, want the delegation note", wild.LastError)
	}
	www, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	e.run(t)
	waitFor(t, 5*time.Second, "the failed http-01 attempt", func() bool {
		got, err := e.svc.GetCert(ctx, z.ID, www.ID)
		return err == nil && got.Attempts == 1
	})
	renewed, _, err := e.svc.RenewCert(ctx, z.ID, wild.ID)
	if err != nil || renewed.LastError != delegationWait {
		t.Errorf("RenewCert of the waiting wildcard certificate = %+v, %v; want the delegation note kept", renewed, err)
	}
	time.Sleep(100 * time.Millisecond) // many rounds
	if calls, _ := fi.stats(); calls != 1 {
		t.Fatalf("issuer called %d times while the zone is pending, want 1 (www only, never the wildcard)", calls)
	}
	got, err := e.svc.GetCert(ctx, z.ID, wild.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.CertPending || got.Attempts != 0 || !strings.Contains(got.LastError, "delegat") {
		t.Errorf("wildcard certificate of a pending zone = status %s, attempts %d, last error %q; want pending, 0 and a delegation note",
			got.Status, got.Attempts, got.LastError)
	}

	fi.set(nil, testCA(t))
	activateZone(t, e, fd, z.ID)
	waitFor(t, 5*time.Second, "both certificates issued after activation, without waiting for the backoff", func() bool {
		a, err1 := e.svc.GetCert(ctx, z.ID, wild.ID)
		b, err2 := e.svc.GetCert(ctx, z.ID, www.ID)
		return err1 == nil && err2 == nil && a.Status == model.CertActive && b.Status == model.CertActive
	})
	fi.mu.Lock()
	defer fi.mu.Unlock()
	if len(fi.prefs) != 3 {
		t.Fatalf("issuer called %d times, want 3", len(fi.prefs))
	}
	for _, p := range fi.prefs[1:] {
		if p[0] != "dns-01" {
			t.Errorf("after activation the issuer was asked with %v, want dns-01 first", p)
		}
	}
}

// TestCertManagerACMEActivationDuringAttempt: an attempt that began before
// the zone was delegated and fails after its activation is retried at
// once, not after a backoff.
func TestCertManagerACMEActivationDuringAttempt(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CertLoopInterval = 5 * time.Millisecond
		o.CheckDelegation = fd.check
	})
	block := make(chan struct{})
	fi := &fakeIssuer{name: "acme", err: errors.New("acme: http-01 for www.example.com failed: connection refused"), block: block}
	e.svc.RegisterIssuer(fi)
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "acme")
	if err != nil {
		t.Fatal(err)
	}
	e.run(t)
	waitFor(t, 5*time.Second, "the attempt in a pending zone", func() bool {
		calls, _ := fi.stats()
		return calls == 1
	})
	activateZone(t, e, fd, z.ID)
	time.Sleep(50 * time.Millisecond) // rounds that see the activation while the attempt runs
	fi.set(nil, testCA(t))            // the next call succeeds; the running one fails
	close(block)
	waitFor(t, 5*time.Second, "issuance right after the failed pre-delegation attempt", func() bool {
		got, err := e.svc.GetCert(ctx, z.ID, c.ID)
		return err == nil && got.Status == model.CertActive
	})
	if calls, _ := fi.stats(); calls != 2 {
		t.Errorf("issuer called %d times, want 2", calls)
	}
}

// TestRenewCertDuringIssuance: RenewCert on a certificate whose issuance is
// in flight must not make the manager discard the certificate that
// issuance obtains (and order another one, which counts against the CA's
// duplicate-certificate limit).
func TestRenewCertDuringIssuance(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) { o.CertLoopInterval = 5 * time.Millisecond })
	block := make(chan struct{})
	fi := &fakeIssuer{name: "devca", ca: testCA(t), block: block}
	e.svc.RegisterIssuer(fi)
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	e.run(t)
	waitFor(t, 5*time.Second, "the issuance in flight", func() bool {
		calls, _ := fi.stats()
		return calls == 1
	})
	if _, _, err := e.svc.RenewCert(ctx, z.ID, c.ID); err != nil {
		t.Fatalf("RenewCert: %v", err)
	}
	close(block)
	var got *model.Certificate
	waitFor(t, 5*time.Second, "the certificate issued", func() bool {
		got, err = e.svc.GetCert(ctx, z.ID, c.ID)
		return err == nil && got.Status == model.CertActive
	})
	if calls, _ := fi.stats(); calls != 1 {
		t.Errorf("the CA was asked for %d certificates for one renew during issuance, want 1 (the first was discarded)", calls)
	}
	lifetime := got.NotAfter.Sub(got.NotBefore)
	if want := got.NotAfter.Add(-lifetime / 3); !got.RenewAfter.Equal(want) || got.Attempts != 0 || !got.NextTry.IsZero() {
		t.Errorf("cert = renew_after %v (want %v), attempts %d, next_try %v", got.RenewAfter, want, got.Attempts, got.NextTry)
	}
}

// TestCertManagerWaitingIssuancesRunTogether: an ACME issuance mostly
// waits (for a staged rollout of its challenges, then for the CA), so a
// dozen zones onboarded together must not queue behind two issuance
// slots, one rollout per pair.
func TestCertManagerWaitingIssuancesRunTogether(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) { o.CertLoopInterval = 5 * time.Millisecond })
	block := make(chan struct{})
	fi := &fakeIssuer{name: "acme", ca: testCA(t), block: block}
	e.svc.RegisterIssuer(fi)
	const n = 12
	for i := range n {
		z := e.zone(t, fmt.Sprintf("example%d.com", i))
		if _, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www." + z.Name}, "acme"); err != nil {
			t.Fatal(err)
		}
	}
	e.run(t)
	waitFor(t, 5*time.Second, fmt.Sprintf("%d issuances in flight together", n), func() bool {
		_, maxSeen := fi.stats()
		return maxSeen == n
	})
	close(block)
}

// levelRecorder is a slog.Handler that keeps the level of every record
// with message msg.
type levelRecorder struct {
	msg    string
	mu     sync.Mutex
	levels []slog.Level
}

func (h *levelRecorder) Enabled(context.Context, slog.Level) bool { return true }
func (h *levelRecorder) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h *levelRecorder) WithGroup(string) slog.Handler            { return h }
func (h *levelRecorder) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.mu.Lock()
		h.levels = append(h.levels, r.Level)
		h.mu.Unlock()
	}
	return nil
}

func (h *levelRecorder) get() []slog.Level {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.levels)
}

// TestCertIssuanceFailureSignals: an issuance that keeps failing is
// reported to the operator, not only stored on the certificate: from the
// warnAttempts-th failure in a row the log says so at ERROR, and
// CertWarnings lists the certificate with its last error.
func TestCertIssuanceFailureSignals(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	rec := &levelRecorder{msg: "certificate issuance failed"}
	e := newEnv(t, func(o *Options) {
		o.Now = clock.Now
		o.CertLoopInterval = time.Hour // only nudges drive the loop
		o.Logger = slog.New(rec)
	})
	fi := &fakeIssuer{name: "devca", err: errors.New("urn:ietf:params:acme:error:connection: port 80 refused")}
	e.svc.RegisterIssuer(fi)
	e.run(t)
	z := e.zone(t, "example.com")
	c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= warnAttempts; n++ {
		if n > 1 {
			clock.Advance(retryMax + time.Hour)
			e.svc.nudgeCerts()
		}
		waitFor(t, 5*time.Second, fmt.Sprintf("failed attempt %d", n), func() bool {
			got, err := e.svc.GetCert(ctx, z.ID, c.ID)
			return err == nil && got.Attempts == n
		})
		ws, err := e.svc.CertWarnings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n < warnAttempts && len(ws) != 0 {
			t.Errorf("after %d failures: warnings %q, want none yet", n, ws)
		}
		if n == warnAttempts && (len(ws) != 1 || !strings.Contains(ws[0], c.ID) || !strings.Contains(ws[0], "www.example.com") ||
			!strings.Contains(ws[0], "port 80 refused") || !strings.Contains(ws[0], fmt.Sprintf("failed %d times", n))) {
			t.Errorf("after %d failures: warnings %q, want one line naming the certificate, its names and its last error", n, ws)
		}
	}
	waitFor(t, 5*time.Second, "the log records", func() bool { return len(rec.get()) == warnAttempts })
	want := []slog.Level{slog.LevelWarn, slog.LevelWarn, slog.LevelError}
	if got := rec.get(); !slices.Equal(got, want) {
		t.Errorf("log levels of the failures = %v, want %v", got, want)
	}
}

// TestCertStaleDueList: a round reads which certificates are due and then
// claims them. An attempt that finishes in between, failed or not, must not
// be followed by another one at once.
func TestCertStaleDueList(t *testing.T) {
	for name, issueErr := range map[string]error{"failed": errors.New("port 80 refused"), "issued": nil} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			clock := newFakeClock()
			e := newEnv(t, func(o *Options) { o.Now = clock.Now })
			fi := &fakeIssuer{name: "devca", err: issueErr, ca: testCA(t)}
			e.svc.RegisterIssuer(fi)
			z := e.zone(t, "example.com")
			c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, "")
			if err != nil {
				t.Fatal(err)
			}
			due, err := e.svc.dueCerts(ctx, clock.Now())
			if err != nil || len(due) != 1 {
				t.Fatalf("%d certificates due (%v), want 1", len(due), err)
			}
			start := func() {
				var wg sync.WaitGroup
				e.svc.startIssuances(ctx, &wg, make(chan struct{}, 1), due)
				wg.Wait()
			}
			start()
			first, err := e.svc.GetCert(ctx, z.ID, c.ID)
			if calls, _ := fi.stats(); err != nil || calls != 1 {
				t.Fatalf("the issuer was asked %d times (%v), want once", calls, err)
			}
			if issued := first.Status == model.CertActive; issued != (issueErr == nil) {
				t.Fatalf("test bug: the first attempt left the certificate %s", first.Status)
			}
			for len(e.svc.certNudge) > 0 {
				<-e.svc.certNudge
			}
			start() // a round that read the list before the attempt finished
			if calls, _ := fi.stats(); calls != 1 {
				t.Errorf("the issuer was asked again right after an attempt (%d times)", calls)
			}
			if got, err := e.svc.GetCert(ctx, z.ID, c.ID); err != nil || got.Version != first.Version {
				t.Errorf("the certificate changed after the first attempt (%v)", err)
			}
			if e.svc.isInFlight(c.ID) {
				t.Error("the certificate is still claimed")
			}
			if len(e.svc.certNudge) == 0 {
				t.Error("no new round looks at the certificate as it is now")
			}
		})
	}
}

func TestCertWarningsBounded(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.svc.RegisterIssuer(&fakeIssuer{name: "devca"})
	z := e.zone(t, "example.com")
	for i := range maxCertWarnings + 3 {
		c, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{fmt.Sprintf("h%d.example.com", i)}, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.store.Update(ctx, func(tx store.Tx) error {
			cur, err := store.Get[*model.Certificate](tx, model.KindCertificate, c.ID)
			if err != nil {
				return err
			}
			cur.Attempts, cur.LastError = warnAttempts+i, "boom"
			return store.Update(tx, model.KindCertificate, cur)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	ws, err := e.svc.CertWarnings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != maxCertWarnings+1 || ws[maxCertWarnings] != "and 3 more certificates whose issuance keeps failing" {
		t.Errorf("%d warnings, last %q", len(ws), ws[len(ws)-1])
	}
}
