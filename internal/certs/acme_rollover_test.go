package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// rolloverEnv is a fake CA that checks every JWS signature and an issuer
// whose account key lives in a file. The CA validates key authorizations
// against the issuer's current account key.
type rolloverEnv struct {
	ca      *fakeACME
	solver  *memSolver
	keyFile string
	iss     atomic.Pointer[ACMEIssuer]
	logs    *lockedBuffer
}

// lockedBuffer is a goroutine-safe log sink.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newRolloverEnv(t *testing.T, key crypto.Signer) *rolloverEnv {
	t.Helper()
	e := &rolloverEnv{ca: newFakeACME(t), solver: newMemSolver(challengeHTTP01), logs: &lockedBuffer{}}
	e.ca.locked(func(f *fakeACME) {
		f.rollover.verifySigs = true
		f.validate = func(typ, domain, token string) bool {
			got, ok := e.solver.lookup(domain, token)
			if !ok {
				return false
			}
			want, _ := (&acme.Client{Key: e.iss.Load().cur.Load().client.Key}).HTTP01ChallengeResponse(token)
			return got == want
		}
	})
	e.keyFile = filepath.Join(t.TempDir(), "acme-account.key")
	pemBytes, err := EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.keyFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	return e
}

// start creates an issuer from the key file, as a (re)started control
// plane does.
func (e *rolloverEnv) start(t *testing.T) *ACMEIssuer {
	t.Helper()
	b, err := os.ReadFile(e.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := NewACMEIssuer(ACMEOptions{
		DirectoryURL: e.ca.url("/dir"), AccountKey: key, AccountKeyFile: e.keyFile, Email: "ops@example.com",
		HTTPClient: e.ca.srv.Client(), Solvers: []Solver{e.solver},
		Logger: slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.iss.Store(iss)
	return iss
}

func (e *rolloverEnv) issuer() *ACMEIssuer { return e.iss.Load() }

// issue issues a certificate for example.com.
func (e *rolloverEnv) issue(t *testing.T) error {
	t.Helper()
	certKey := mustECKey(t)
	iss, err := e.issuer().Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: certKey})
	if err == nil {
		checkIssuedChain(t, e.ca.ca, iss, certKey)
	}
	return err
}

// fileKey returns the key in the key file.
func (e *rolloverEnv) fileKey(t *testing.T) crypto.Signer {
	t.Helper()
	b, err := os.ReadFile(e.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func thumbprint(t *testing.T, k crypto.Signer) string {
	t.Helper()
	tp, err := acme.JWKThumbprint(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	return tp
}

// pendingExists reports whether the pending key file exists.
func (e *rolloverEnv) pendingExists() bool {
	_, err := os.Lstat(e.keyFile + pendingSuffix)
	return err == nil
}

// caAccounts returns the CA's accounts (JWK -> URL) and its registrations.
func (e *rolloverEnv) caAccounts() (map[string]string, int) {
	out := map[string]string{}
	var regs int
	e.ca.locked(func(f *fakeACME) {
		for k, v := range f.accounts {
			out[k] = v
		}
		regs = f.accountRequests
	})
	return out, regs
}

// boundTo returns the URL of the account the CA binds to key, or "".
func (e *rolloverEnv) boundTo(t *testing.T, key crypto.Signer) string {
	t.Helper()
	url, found, err := e.issuer().probe(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		return ""
	}
	return url
}

func TestACMERolloverFake(t *testing.T) {
	ctx := t.Context()
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	acctURL := e.boundTo(t, key)
	if acctURL == "" {
		t.Fatal("no account")
	}
	r, err := e.issuer().RolloverAccountKey(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	newKey := e.fileKey(t)
	if r.AccountURL != acctURL || r.KeyType != "ecdsa-p256" || r.PreviousKeyThumbprint != thumbprint(t, key) ||
		r.KeyThumbprint != thumbprint(t, newKey) || r.KeyThumbprint == r.PreviousKeyThumbprint || r.At.IsZero() {
		t.Fatalf("rollover %+v", r)
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "secret store") {
		t.Fatalf("warnings %q", r.Warnings)
	}
	if fi, err := os.Stat(e.keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, %v", fi.Mode(), err)
	}
	if e.pendingExists() {
		t.Fatal("pending file left")
	}
	if e.boundTo(t, newKey) != acctURL || e.boundTo(t, key) != "" {
		t.Fatal("the CA does not bind the account to the new key alone")
	}
	_, regs := e.caAccounts()
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance with the new key: %v", err)
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatal("an account was registered after the rollover")
	}
	st := e.issuer().AccountStatus()
	if st.AccountURL != acctURL || st.KeyThumbprint != r.KeyThumbprint || st.Pending || st.LastRollover == nil ||
		st.LastRollover.PreviousKeyThumbprint != r.PreviousKeyThumbprint {
		t.Fatalf("status %+v", st)
	}
	// The retry of a request whose answer was lost does not roll over again.
	if _, err := e.issuer().RolloverAccountKey(ctx, r.PreviousKeyThumbprint); err == nil {
		t.Fatal("a stale expected thumbprint was accepted")
	} else if ke := (*KeyChangedError)(nil); !errors.As(err, &ke) || ke.Current != r.KeyThumbprint {
		t.Fatalf("err = %v", err)
	}
	// A restart reads the new key from the file and keeps issuing.
	e.start(t)
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance after restart: %v", err)
	}
	// It finds the same account (newAccount returns the existing one).
	if accts, _ := e.caAccounts(); len(accts) != 1 || e.issuer().AccountStatus().AccountURL != acctURL {
		t.Fatalf("%d accounts after restart, account %q", len(accts), e.issuer().AccountStatus().AccountURL)
	}
	if out := e.logs.String(); strings.Contains(out, "PRIVATE KEY") {
		t.Fatalf("key material logged:\n%s", out)
	}
}

func TestACMERolloverKeyTypes(t *testing.T) {
	for _, c := range []struct {
		name string
		key  func(t *testing.T) crypto.Signer
		want string
	}{
		{"p256", func(t *testing.T) crypto.Signer { return mustECKey(t) }, "ecdsa-p256"},
		{"p384", func(t *testing.T) crypto.Signer {
			k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			return k
		}, "ecdsa-p384"},
		{"rsa2048", func(t *testing.T) crypto.Signer { return mustRSAKey(t) }, "rsa-2048"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRolloverEnv(t, c.key(t))
			if err := e.issue(t); err != nil {
				t.Fatal(err)
			}
			r, err := e.issuer().RolloverAccountKey(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			if r.KeyType != c.want || KeyType(e.fileKey(t)) != c.want {
				t.Fatalf("key type %s (file %s), want %s", r.KeyType, KeyType(e.fileKey(t)), c.want)
			}
			if err := e.issue(t); err != nil {
				t.Fatalf("issuance with the new key: %v", err)
			}
		})
	}
}

// TestACMERolloverRefused: a definite refusal changes nothing.
func TestACMERolloverRefused(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	e.ca.locked(func(f *fakeACME) { f.rollover.keyChange = "refuse" })
	_, err := e.issuer().RolloverAccountKey(t.Context(), "")
	var re *RolloverRefusedError
	if !errors.As(err, &re) {
		t.Fatalf("err = %v", err)
	}
	if e.pendingExists() || thumbprint(t, e.fileKey(t)) != thumbprint(t, key) || e.issuer().AccountStatus().Pending {
		t.Fatal("a refused rollover changed something")
	}
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance after a refused rollover: %v", err)
	}
}

// TestACMERolloverLostResponse: the CA applied the change but its answer
// was lost; the check finds the new key active and the rollover completes.
func TestACMERolloverLostResponse(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	e.ca.locked(func(f *fakeACME) { f.rollover.keyChange = "lost" })
	r, err := e.issuer().RolloverAccountKey(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Warnings) != 2 || !strings.Contains(r.Warnings[0], "answer to the key change was lost") {
		t.Fatalf("warnings %q", r.Warnings)
	}
	if e.pendingExists() || thumbprint(t, e.fileKey(t)) != r.KeyThumbprint {
		t.Fatal("the new key is not in place")
	}
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
}

// TestACMERolloverDelayedCommit: the client gave up on a key change the CA
// commits later. The pending key is kept (never removed by a check right
// after the failure) and promoted once the CA reports it; no account is
// registered.
func TestACMERolloverDelayedCommit(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	_, regs := e.caAccounts()
	e.ca.locked(func(f *fakeACME) { f.rollover.keyChange = "delayed" })
	_, err := e.issuer().RolloverAccountKey(t.Context(), "")
	if !errors.Is(err, ErrRolloverUnresolved) {
		t.Fatalf("err = %v", err)
	}
	if !e.pendingExists() || !e.issuer().AccountStatus().Pending {
		t.Fatal("the pending key was dropped while the change may still apply")
	}
	if ws := e.issuer().AccountWarnings(); len(ws) != 1 || !strings.Contains(ws[0], "(acme_account_key_rollover_unresolved)") {
		t.Fatalf("warnings %q", ws)
	}
	// Issuance goes on with the current key meanwhile.
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance while unresolved: %v", err)
	}
	e.ca.applyDelayed()
	pending, err := e.issuer().ResolvePendingAccountKey(t.Context())
	if err != nil || pending {
		t.Fatalf("resolve: pending %v, %v", pending, err)
	}
	newKey := e.fileKey(t)
	if thumbprint(t, newKey) == thumbprint(t, key) || e.pendingExists() || e.boundTo(t, newKey) == "" {
		t.Fatal("the pending key was not promoted")
	}
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance after promotion: %v", err)
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatalf("%d registrations, want %d", regs2, regs)
	}
	if len(e.issuer().AccountWarnings()) != 0 {
		t.Fatal("alarm stays")
	}
}

// TestACMERolloverGivesUpAfterConfirmDelay: a key change that never
// applies: the pending key is removed only by a check the confirm delay
// after the failure.
func TestACMERolloverGivesUpAfterConfirmDelay(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	e.ca.locked(func(f *fakeACME) { f.rollover.keyChange = "unavailable" })
	if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); !errors.Is(err, ErrRolloverUnresolved) {
		t.Fatalf("err = %v", err)
	}
	if pending, _ := e.issuer().ResolvePendingAccountKey(t.Context()); !pending || !e.pendingExists() {
		t.Fatal("given up before the confirm delay")
	}
	e.issuer().confirmDelay = 0
	if pending, err := e.issuer().ResolvePendingAccountKey(t.Context()); pending || err != nil || e.pendingExists() {
		t.Fatalf("not given up after the confirm delay: %v", err)
	}
	if thumbprint(t, e.fileKey(t)) != thumbprint(t, key) {
		t.Fatal("the key file changed")
	}
	if !strings.Contains(e.logs.String(), "the CA kept the current key") {
		t.Fatal("decision not logged")
	}
}

// crashAfterCA writes a pending key and has the CA apply the key change,
// as a process that crashed right after the CA answered.
func (e *rolloverEnv) crashAfterCA(t *testing.T) crypto.Signer {
	t.Helper()
	old := e.issuer().cur.Load().client.Key
	newKey := mustECKey(t)
	if err := writePendingKey(e.keyFile+pendingSuffix, newKey); err != nil {
		t.Fatal(err)
	}
	c := e.issuer().newClient(old, e.boundTo(t, old))
	if err := c.AccountKeyRollover(t.Context(), newKey); err != nil {
		t.Fatal(err)
	}
	return newKey
}

// TestACMERolloverCrashAfterCA: a restart finds the pending key the CA has;
// it is promoted before anything else, and issuance works.
func TestACMERolloverCrashAfterCA(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	_, regs := e.caAccounts()
	newKey := e.crashAfterCA(t)
	e.start(t)
	if !e.issuer().AccountStatus().Pending {
		t.Fatal("the pending key was not found at start")
	}
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance after the restart: %v", err)
	}
	if thumbprint(t, e.fileKey(t)) != thumbprint(t, newKey) || e.pendingExists() {
		t.Fatal("the pending key was not promoted")
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatal("an account was registered")
	}
	if !strings.Contains(e.logs.String(), "the CA has the new key") {
		t.Fatal("decision not logged")
	}
}

// TestACMERolloverCrashBeforeCA: a restart finds a pending key that never
// reached the CA. Issuance goes on with the current key at once (the CA
// confirms it); the pending key is removed once the confirm delay passed.
func TestACMERolloverCrashBeforeCA(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	_, regs := e.caAccounts()
	if err := writePendingKey(e.keyFile+pendingSuffix, mustECKey(t)); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	if err := e.issue(t); err != nil {
		t.Fatalf("issuance with the pending key undecided: %v", err)
	}
	if !e.pendingExists() || !e.issuer().AccountStatus().Pending {
		t.Fatal("a fresh pending key was given up before the confirm delay")
	}
	// The file is older than the confirm delay at the next start.
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(e.keyFile+pendingSuffix, old, old); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	if e.pendingExists() || thumbprint(t, e.fileKey(t)) != thumbprint(t, key) || e.issuer().AccountStatus().Pending {
		t.Fatal("the pending key that never reached the CA was not removed")
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatal("an account was registered")
	}
}

// TestACMERolloverUnresolvedNoRegister: while the CA cannot be asked, no
// account is registered (the CA might bind the account to the pending
// key), the alarm is raised and the pending key kept; the operator's
// removal of the file ends it.
func TestACMERolloverUnresolvedNoRegister(t *testing.T) {
	key := mustECKey(t)
	e := newRolloverEnv(t, key)
	if err := writePendingKey(e.keyFile+pendingSuffix, mustECKey(t)); err != nil {
		t.Fatal(err)
	}
	e.ca.locked(func(f *fakeACME) { f.rollover.lookupFail = true })
	e.start(t)
	err := e.issue(t)
	if !errors.Is(err, ErrRolloverUnresolved) {
		t.Fatalf("issue: %v", err)
	}
	if _, regs := e.caAccounts(); regs != 0 {
		t.Fatal("an account was registered while a pending key is unresolved")
	}
	ws := e.issuer().AccountWarnings()
	if len(ws) != 1 || !strings.Contains(ws[0], "acme_account_key_rollover_unresolved") || !strings.Contains(ws[0], filepath.Base(e.keyFile)+".pending") {
		t.Fatalf("warnings %q", ws)
	}
	if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); !errors.Is(err, ErrRolloverUnresolved) {
		t.Fatalf("rollover while unresolved: %v", err)
	}
	// The operator checks the CA and removes the file.
	if err := os.Remove(e.keyFile + pendingSuffix); err != nil {
		t.Fatal(err)
	}
	if pending, err := e.issuer().ResolvePendingAccountKey(t.Context()); pending || err != nil {
		t.Fatalf("after removal: %v %v", pending, err)
	}
	if len(e.issuer().AccountWarnings()) != 0 || !strings.Contains(e.logs.String(), "removed by the operator") {
		t.Fatal("removal not taken")
	}
	e.ca.locked(func(f *fakeACME) { f.rollover.lookupFail = false })
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
}

// TestACMERolloverNeitherKey: the CA knows neither key (a CA reset) once
// the confirm delay passed: the pending key is removed and the current key
// registered again.
func TestACMERolloverNeitherKey(t *testing.T) {
	e := newRolloverEnv(t, mustECKey(t))
	if err := writePendingKey(e.keyFile+pendingSuffix, mustECKey(t)); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(e.keyFile+pendingSuffix, old, old); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	if _, regs := e.caAccounts(); regs != 1 || e.pendingExists() {
		t.Fatalf("%d registrations, pending %v", regs, e.pendingExists())
	}
}

// TestACMERolloverNeverOverwritesPending: a pending file is never
// overwritten; an unparsable one found at start (it never reached the CA:
// it is synced before the CA is asked) is removed.
func TestACMERolloverNeverOverwritesPending(t *testing.T) {
	e := newRolloverEnv(t, mustECKey(t))
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	p := e.keyFile + pendingSuffix
	if err := os.WriteFile(p, []byte("operator's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writePendingKey(p, mustECKey(t)); err == nil {
		t.Fatal("writePendingKey overwrote a file")
	}
	if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); !errors.Is(err, ErrRolloverUnavailable) {
		t.Fatalf("rollover over an existing pending file: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "operator's" {
		t.Fatal("the pending file was changed")
	}
	e.start(t)
	if e.pendingExists() || e.issuer().AccountStatus().Pending {
		t.Fatal("an unparsable pending file was kept")
	}
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
}

// TestACMERolloverBusy: one rollover at a time.
func TestACMERolloverBusy(t *testing.T) {
	e := newRolloverEnv(t, mustECKey(t))
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	e.start(t) // the account URL is not known yet: the rollover looks it up
	e.ca.locked(func(f *fakeACME) { f.rollover.lookupDelay = 300 * time.Millisecond })
	done := make(chan error, 1)
	go func() {
		_, err := e.issuer().RolloverAccountKey(context.Background(), "")
		done <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !e.issuer().rolling.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); !errors.Is(err, ErrRolloverBusy) {
		t.Fatalf("concurrent rollover: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// blockingSolver blocks Present until released, once.
type blockingSolver struct {
	*memSolver
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingSolver) Present(ctx context.Context, ch Challenge) error {
	err := b.memSolver.Present(ctx, ch)
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return err
}

// TestACMERolloverInFlightIssuanceRetries: an issuance that started with
// the previous key fails at the CA after the rollover and is retried once
// with the new key.
func TestACMERolloverInFlightIssuanceRetries(t *testing.T) {
	e := newRolloverEnv(t, mustECKey(t))
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	bs := &blockingSolver{memSolver: e.solver, entered: make(chan struct{}), release: make(chan struct{})}
	iss := e.issuer()
	iss.solvers[challengeHTTP01] = bs
	done := make(chan error, 1)
	go func() {
		_, err := iss.Issue(context.Background(), IssueRequest{Hostnames: []string{"www.example.com"}, Key: mustECKey(t)})
		done <- err
	}()
	<-bs.entered
	if _, err := iss.RolloverAccountKey(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	close(bs.release)
	if err := <-done; err != nil {
		t.Fatalf("the in-flight issuance failed: %v", err)
	}
	if !strings.Contains(e.logs.String(), "retrying with the new key") {
		t.Fatal("the issuance was not retried")
	}
}

// TestACMERolloverUnavailable: no key file, a symbolic link, or no
// account at the CA yet; and a failing account lookup is the CA's error,
// not "no account".
func TestACMERolloverUnavailable(t *testing.T) {
	ctx := t.Context()
	e := newRolloverEnv(t, mustECKey(t))
	// No account yet.
	if _, err := e.issuer().RolloverAccountKey(ctx, ""); !errors.Is(err, ErrRolloverUnavailable) || !strings.Contains(err.Error(), "no account") {
		t.Fatalf("no account: %v", err)
	}
	if e.pendingExists() {
		t.Fatal("pending file written")
	}
	// The lookup fails.
	e.ca.locked(func(f *fakeACME) { f.rollover.lookupFail = true })
	_, err := e.issuer().RolloverAccountKey(ctx, "")
	var re *RolloverRefusedError
	if !errors.As(err, &re) || strings.Contains(err.Error(), "no account") || !strings.Contains(err.Error(), "looking up the account") {
		t.Fatalf("lookup failure: %v", err)
	}
	e.ca.locked(func(f *fakeACME) {
		f.rollover.lookupFail = false
		if f.rollover.keyChanges != 0 {
			t.Error("a key change was sent")
		}
	})
	// A symbolic link.
	link := filepath.Join(filepath.Dir(e.keyFile), "link.key")
	if err := os.Symlink(e.keyFile, link); err != nil {
		t.Fatal(err)
	}
	e.keyFile = link
	e.start(t)
	if _, err := e.issuer().RolloverAccountKey(ctx, ""); !errors.Is(err, ErrRolloverUnavailable) || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("symlink: %v", err)
	}
	// No key file.
	iss, err := NewACMEIssuer(ACMEOptions{DirectoryURL: e.ca.url("/dir"), AccountKey: mustECKey(t), HTTPClient: e.ca.srv.Client(), Solvers: []Solver{e.solver}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.RolloverAccountKey(ctx, ""); !errors.Is(err, ErrRolloverUnavailable) {
		t.Fatalf("no key file: %v", err)
	}
}

// TestACMERolloverUnreadablePendingKept: a crash after the CA applied the
// key change, then a pending file that cannot be opened at the restart
// (another user, a security label, an I/O error). It may hold the key the
// CA now binds to the account, so it is kept: the alarm is raised and no
// account is registered (a new one would leave the CA's account without
// its key). Once the file can be read again the pending key is resolved
// without a restart. A pending file too large to be a key file is kept as
// well: it was not read in full.
func TestACMERolloverUnreadablePendingKept(t *testing.T) {
	e := newRolloverEnv(t, mustECKey(t))
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	_, regs := e.caAccounts()
	newKey := e.crashAfterCA(t)
	pending := e.keyFile + pendingSuffix
	openPendingFile = func(name string) (*os.File, error) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	t.Cleanup(func() { openPendingFile = os.Open })
	e.start(t)
	if !e.pendingExists() || !e.issuer().AccountStatus().Pending {
		t.Fatal("a pending key file that could not be opened was removed")
	}
	ws := e.issuer().AccountWarnings()
	if len(ws) != 1 || !strings.Contains(ws[0], "acme_account_key_rollover_unresolved") || !strings.Contains(ws[0], "permission denied") {
		t.Fatalf("warnings %q", ws)
	}
	if err := e.issue(t); !errors.Is(err, ErrRolloverUnresolved) {
		t.Fatalf("issue with an unreadable pending key: %v", err)
	}
	if pending, err := e.issuer().ResolvePendingAccountKey(t.Context()); !pending || err == nil {
		t.Fatalf("resolve with the file still unreadable: %v %v", pending, err)
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatal("an account was registered while the pending key could not be read")
	}
	if e.boundTo(t, newKey) == "" {
		t.Fatal("the CA lost the account's key")
	}

	// The file can be read again: no restart needed.
	openPendingFile = os.Open
	if pending, err := e.issuer().ResolvePendingAccountKey(t.Context()); pending || err != nil {
		t.Fatalf("resolve once readable: %v %v", pending, err)
	}
	if e.pendingExists() || thumbprint(t, e.fileKey(t)) != thumbprint(t, newKey) {
		t.Fatal("the pending key the CA has was not promoted")
	}
	if !strings.Contains(e.logs.String(), "can be read now") {
		t.Fatal("re-reading the file was not logged")
	}
	if err := e.issue(t); err != nil {
		t.Fatal(err)
	}
	if _, regs2 := e.caAccounts(); regs2 != regs {
		t.Fatal("an account was registered")
	}

	// Too large to be a key file: kept, not removed.
	big := bytes.Repeat([]byte{'x'}, maxPendingFileSize+1)
	if err := os.WriteFile(pending, big, 0o600); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	if !e.pendingExists() || !e.issuer().AccountStatus().Pending {
		t.Fatal("a pending file that was not read in full was removed")
	}
}

// TestACMERolloverPendingFileStates: what a start does with each state of
// the pending file. Only a file read in full that holds no complete PEM
// block is removed (empty or cut short: the crash came before the file was
// synced, so before the CA was asked). Everything else may hold the key the
// CA binds to the account and is kept with the alarm: a directory, a
// symbolic link, a file that fails to read midway, and a complete key this
// build cannot use. An issuance goes on with the current key once the CA
// confirmed it still has that account, and never registers one.
func TestACMERolloverPendingFileStates(t *testing.T) {
	full, err := EncodeKeyPEM(mustECKey(t))
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := EncodeKeyPEM(edKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name  string
		make  func(t *testing.T, path string)
		kept  bool
		cause string // in the alarm, when kept
	}{
		{"empty", write(nil), false, ""},
		{"zeros", write(make([]byte, len(full))), false, ""},
		{"cut short", write(full[:len(full)/2]), false, ""},
		{"cut inside the end line", write(full[:len(full)-3]), false, ""},
		{"unsupported key", write(other), true, "unsupported ACME account key type"},
		{"directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}, true, "not a regular file"},
		{"symbolic link", func(t *testing.T, path string) {
			target := path + ".elsewhere"
			write(full)(t, target)
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}, true, "not a regular file"},
		{"read error", func(t *testing.T, path string) {
			write(full)(t, path)
			// The file opens but reading it fails (EISDIR stands in for EIO).
			openPendingFile = func(string) (*os.File, error) { return os.Open(filepath.Dir(path)) }
			t.Cleanup(func() { openPendingFile = os.Open })
		}, true, "reading"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newRolloverEnv(t, mustECKey(t))
			if err := e.issue(t); err != nil {
				t.Fatal(err)
			}
			_, regs := e.caAccounts()
			c.make(t, e.keyFile+pendingSuffix)
			e.start(t)
			st := e.issuer().AccountStatus()
			if e.pendingExists() != c.kept || st.Pending != c.kept {
				t.Fatalf("file kept %v, pending %v (%s), want %v", e.pendingExists(), st.Pending, st.Unresolved, c.kept)
			}
			if ws := e.issuer().AccountWarnings(); c.kept && (len(ws) != 1 || !strings.Contains(ws[0], c.cause)) || !c.kept && len(ws) != 0 {
				t.Fatalf("warnings %q, want %q", ws, c.cause)
			}
			if err := e.issue(t); err != nil {
				t.Fatalf("issue with the current key, whose account the CA has: %v", err)
			}
			if _, regs2 := e.caAccounts(); c.kept && regs2 != regs {
				t.Fatalf("%d registrations, want %d", regs2, regs)
			}
			if e.pendingExists() != c.kept || (len(e.issuer().AccountWarnings()) != 0) != c.kept {
				t.Fatal("the issuance changed what is kept")
			}
			if _, err := e.issuer().RolloverAccountKey(t.Context(), ""); errors.Is(err, ErrRolloverUnresolved) != c.kept {
				t.Fatalf("rollover: %v", err)
			}
		})
	}
}
