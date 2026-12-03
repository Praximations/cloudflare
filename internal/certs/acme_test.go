package certs

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// memSolver is a Solver that keeps live challenge material in memory, the
// way the control plane publishes it to edges.
type memSolver struct {
	typ        string
	presentErr error
	cleanupErr error

	mu        sync.Mutex
	live      map[string]string // domain+" "+token -> value
	presented []Challenge
	cleaned   []Challenge
	cleanErrs []error // ctx.Err() seen by each CleanUp
}

func newMemSolver(typ string) *memSolver {
	return &memSolver{typ: typ, live: map[string]string{}}
}

func (s *memSolver) Type() string { return s.typ }

func (s *memSolver) Present(_ context.Context, ch Challenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.presented = append(s.presented, ch)
	if s.presentErr != nil {
		return s.presentErr
	}
	s.live[ch.Domain+" "+ch.Token] = ch.Value
	return nil
}

func (s *memSolver) CleanUp(ctx context.Context, ch Challenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleaned = append(s.cleaned, ch)
	s.cleanErrs = append(s.cleanErrs, ctx.Err())
	delete(s.live, ch.Domain+" "+ch.Token)
	return s.cleanupErr
}

func (s *memSolver) lookup(domain, token string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.live[domain+" "+token]
	return v, ok
}

// counts returns how many challenges were presented and cleaned up, and
// how many are still live.
func (s *memSolver) counts() (presented, cleaned, live int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.presented), len(s.cleaned), len(s.live)
}

// acmeEnv wires an ACMEIssuer to a fakeACME whose validation checks the
// solvers' live material against the expected key authorizations.
type acmeEnv struct {
	ca      *fakeACME
	key     crypto.Signer
	solvers map[string]*memSolver
	issuer  *ACMEIssuer
}

func newACMEEnv(t *testing.T, solverTypes ...string) *acmeEnv {
	t.Helper()
	env := &acmeEnv{ca: newFakeACME(t), key: mustECKey(t), solvers: map[string]*memSolver{}}
	var list []Solver
	for _, typ := range solverTypes {
		s := newMemSolver(typ)
		env.solvers[typ] = s
		list = append(list, s)
	}
	env.ca.locked(func(f *fakeACME) { f.validate = env.validate })
	env.issuer = env.newIssuer(t, list)
	return env
}

func (env *acmeEnv) newIssuer(t *testing.T, solvers []Solver) *ACMEIssuer {
	t.Helper()
	iss, err := NewACMEIssuer(ACMEOptions{
		DirectoryURL: env.ca.url("/dir"),
		AccountKey:   env.key,
		Email:        "ops@example.com",
		HTTPClient:   env.ca.srv.Client(),
		Solvers:      solvers,
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewACMEIssuer: %v", err)
	}
	return iss
}

// validate plays the CA's validation step: the solver for typ must be
// serving exactly the key authorization derived from the account key.
func (env *acmeEnv) validate(typ, domain, token string) bool {
	s, ok := env.solvers[typ]
	if !ok {
		return false
	}
	got, ok := s.lookup(domain, token)
	if !ok {
		return false
	}
	ref := &acme.Client{Key: env.key}
	var want string
	switch typ {
	case challengeHTTP01:
		want, _ = ref.HTTP01ChallengeResponse(token)
	case challengeDNS01:
		want, _ = ref.DNS01ChallengeRecord(token)
	}
	return got == want
}

func (env *acmeEnv) accepted() []string {
	var out []string
	env.ca.locked(func(f *fakeACME) { out = slices.Clone(f.accepted) })
	return out
}

func TestACMEIssue(t *testing.T) {
	tests := []struct {
		name         string
		solvers      []string
		hostnames    []string
		prefs        []string
		wantAccepted []string // "type:identifier", in authorization order
		verify       []string
	}{
		{
			name:         "http-01 preferred",
			solvers:      []string{challengeHTTP01, challengeDNS01},
			hostnames:    []string{"example.com", "www.example.com"},
			prefs:        []string{challengeHTTP01, challengeDNS01},
			wantAccepted: []string{"http-01:example.com", "http-01:www.example.com"},
			verify:       []string{"example.com", "www.example.com"},
		},
		{
			name:         "dns-01 preferred",
			solvers:      []string{challengeHTTP01, challengeDNS01},
			hostnames:    []string{"example.com"},
			prefs:        []string{challengeDNS01, challengeHTTP01},
			wantAccepted: []string{"dns-01:example.com"},
			verify:       []string{"example.com"},
		},
		{
			name:         "wildcard needs dns-01",
			solvers:      []string{challengeHTTP01, challengeDNS01},
			hostnames:    []string{"example.com", "*.example.com"},
			prefs:        []string{challengeHTTP01, challengeDNS01},
			wantAccepted: []string{"http-01:example.com", "dns-01:*.example.com"},
			verify:       []string{"example.com", "www.example.com"},
		},
		{
			name:         "default preference is solver order",
			solvers:      []string{challengeDNS01, challengeHTTP01},
			hostnames:    []string{"example.com"},
			wantAccepted: []string{"dns-01:example.com"},
			verify:       []string{"example.com"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newACMEEnv(t, tt.solvers...)
			if env.issuer.Name() != "acme" {
				t.Fatalf("Name = %q", env.issuer.Name())
			}
			certKey := mustECKey(t)
			iss, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: tt.hostnames, Key: certKey, Challenges: tt.prefs})
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			leaf := checkIssuedChain(t, env.ca.ca, iss, certKey)
			if !sameSet(leaf.DNSNames, tt.hostnames) {
				t.Errorf("leaf names = %v, want %v", leaf.DNSNames, tt.hostnames)
			}
			for _, name := range tt.verify {
				if err := verifyFor(env.ca.ca, iss, name); err != nil {
					t.Errorf("Verify(%s): %v", name, err)
				}
			}
			if got := env.accepted(); !slices.Equal(got, tt.wantAccepted) {
				t.Errorf("accepted challenges = %v, want %v", got, tt.wantAccepted)
			}
			for typ, s := range env.solvers {
				presented, cleaned, live := s.counts()
				if presented != cleaned || live != 0 {
					t.Errorf("%s solver: presented %d, cleaned %d, live %d; want all cleaned", typ, presented, cleaned, live)
				}
				for _, err := range s.cleanErrs {
					if err != nil {
						t.Errorf("%s CleanUp ran on a done context: %v", typ, err)
					}
				}
				for _, ch := range s.presented {
					if ch.Type != typ || strings.HasPrefix(ch.Domain, "*.") || ch.Token == "" || ch.Value == "" {
						t.Errorf("malformed challenge %+v", ch)
					}
				}
			}
		})
	}
}

func TestACMERegistration(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	req := func(name string) IssueRequest {
		return IssueRequest{Hostnames: []string{name}, Key: mustECKey(t)}
	}
	for _, name := range []string{"a.example.com", "b.example.com"} {
		if _, err := env.issuer.Issue(t.Context(), req(name)); err != nil {
			t.Fatalf("Issue(%s): %v", name, err)
		}
	}
	env.ca.locked(func(f *fakeACME) {
		if f.accountRequests != 1 {
			t.Errorf("account requests = %d, want 1 (register once per issuer)", f.accountRequests)
		}
		if len(f.contacts) != 1 || !slices.Equal(f.contacts[0], []string{"mailto:ops@example.com"}) {
			t.Errorf("contacts = %v", f.contacts)
		}
	})

	// A second issuer with the same key finds the account already exists.
	second := env.newIssuer(t, []Solver{env.solvers[challengeHTTP01]})
	if _, err := second.Issue(t.Context(), req("c.example.com")); err != nil {
		t.Fatalf("Issue with existing account: %v", err)
	}
	env.ca.locked(func(f *fakeACME) {
		if f.accountRequests != 2 {
			t.Errorf("account requests = %d, want 2", f.accountRequests)
		}
	})
}

func TestACMERegistrationFailureIsRetried(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.rejectAccounts = true })
	req := IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)}
	_, err := env.issuer.Issue(t.Context(), req)
	if err == nil || !strings.Contains(err.Error(), "register ACME account") {
		t.Fatalf("Issue error = %v, want registration failure", err)
	}
	env.ca.locked(func(f *fakeACME) { f.rejectAccounts = false })
	if _, err := env.issuer.Issue(t.Context(), req); err != nil {
		t.Fatalf("Issue after registration recovered: %v", err)
	}
	env.ca.locked(func(f *fakeACME) {
		if f.accountRequests != 2 {
			t.Errorf("account requests = %d, want 2", f.accountRequests)
		}
	})
}

func TestACMESkipsValidAuthorizations(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.authzStatus["example.com"] = "valid" })
	_, err := env.issuer.Issue(t.Context(), IssueRequest{
		Hostnames: []string{"example.com", "www.example.com"},
		Key:       mustECKey(t),
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if got, want := env.accepted(), []string{"http-01:www.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("accepted = %v, want %v (example.com was already valid)", got, want)
	}
}

func TestACMERateLimited(t *testing.T) {
	tests := []struct {
		name       string
		retryAfter string
		want       time.Duration
	}{
		{"with retry-after", "7", 7 * time.Second},
		{"without retry-after", "", 0},
		{"retry-after in the past", "Mon, 02 Jan 2006 15:04:05 GMT", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newACMEEnv(t, challengeHTTP01)
			env.ca.locked(func(f *fakeACME) { f.rateLimited, f.retryAfter = true, tt.retryAfter })
			start := time.Now()
			_, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
			var rae *RetryAfterError
			if !errors.As(err, &rae) {
				t.Fatalf("Issue error = %v, want *RetryAfterError", err)
			}
			if rae.After != tt.want {
				t.Errorf("After = %v, want %v", rae.After, tt.want)
			}
			var ae *acme.Error
			if !errors.As(err, &ae) || ae.StatusCode != http.StatusTooManyRequests {
				t.Errorf("RetryAfterError does not wrap the CA problem: %v", err)
			}
			if !strings.Contains(err.Error(), "rate limited") {
				t.Errorf("error text %q does not mention rate limiting", err)
			}
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("Issue took %v; rate limits must not be retried in-process", d)
			}
		})
	}
}

func TestACMEFailures(t *testing.T) {
	tests := []struct {
		name        string
		solvers     []string
		setup       func(env *acmeEnv)
		hostnames   []string
		prefs       []string
		wantErr     []string
		wantPresent int // challenges presented (and therefore cleaned up)
		wantAccept  int
	}{
		{
			name:        "validation fails",
			solvers:     []string{challengeHTTP01},
			setup:       func(env *acmeEnv) { env.ca.locked(func(f *fakeACME) { f.validate = rejectAll }) },
			hostnames:   []string{"example.com"},
			wantErr:     []string{"validate http-01 challenge for example.com", "challenge material not found"},
			wantPresent: 1,
			wantAccept:  1,
		},
		{
			name:        "present fails",
			solvers:     []string{challengeHTTP01},
			setup:       func(env *acmeEnv) { env.solvers[challengeHTTP01].presentErr = errors.New("edges unreachable") },
			hostnames:   []string{"example.com"},
			wantErr:     []string{"present http-01 challenge for example.com", "edges unreachable"},
			wantPresent: 1,
		},
		{
			name:      "wildcard without dns-01 solver",
			solvers:   []string{challengeHTTP01},
			hostnames: []string{"*.example.com"},
			wantErr:   []string{"no usable ACME challenge for *.example.com", "wildcards need dns-01"},
		},
		{
			name:      "type not offered by the CA",
			solvers:   []string{challengeHTTP01},
			setup:     func(env *acmeEnv) { env.ca.locked(func(f *fakeACME) { f.offer = []string{challengeDNS01} }) },
			hostnames: []string{"example.com"},
			wantErr:   []string{"no usable ACME challenge for example.com", "CA offers [dns-01]"},
		},
		{
			name:      "request excludes every solver",
			solvers:   []string{challengeHTTP01},
			hostnames: []string{"example.com"},
			prefs:     []string{challengeDNS01},
			wantErr:   []string{"no usable ACME challenge for example.com", "request accepts [dns-01]"},
		},
		{
			name:      "authorization deactivated",
			solvers:   []string{challengeHTTP01},
			setup:     func(env *acmeEnv) { env.ca.locked(func(f *fakeACME) { f.authzStatus["example.com"] = "deactivated" }) },
			hostnames: []string{"example.com"},
			wantErr:   []string{"ACME authorization for example.com is deactivated"},
		},
		{
			name:        "certificate for another key",
			solvers:     []string{challengeHTTP01},
			setup:       func(env *acmeEnv) { env.ca.locked(func(f *fakeACME) { f.signOtherKey = true }) },
			hostnames:   []string{"example.com"},
			wantErr:     []string{"different key"},
			wantPresent: 1,
			wantAccept:  1,
		},
		{
			name:      "invalid request",
			solvers:   []string{challengeHTTP01},
			hostnames: []string{"bad..example.com"},
			wantErr:   []string{"empty label"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := newACMEEnv(t, tt.solvers...)
			if tt.setup != nil {
				tt.setup(env)
			}
			_, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: tt.hostnames, Key: mustECKey(t), Challenges: tt.prefs})
			if err == nil {
				t.Fatal("Issue succeeded")
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not contain %q", err, want)
				}
			}
			var rae *RetryAfterError
			if errors.As(err, &rae) {
				t.Errorf("non-rate-limit failure reported as RetryAfterError: %v", err)
			}
			presented, cleaned := 0, 0
			for _, s := range env.solvers {
				p, c, live := s.counts()
				presented, cleaned = presented+p, cleaned+c
				if live != 0 {
					t.Errorf("%s solver still has %d live challenges", s.typ, live)
				}
			}
			if presented != tt.wantPresent || cleaned != tt.wantPresent {
				t.Errorf("presented %d, cleaned %d; want %d each", presented, cleaned, tt.wantPresent)
			}
			if got := len(env.accepted()); got != tt.wantAccept {
				t.Errorf("accepted %d challenges, want %d", got, tt.wantAccept)
			}
		})
	}
}

func rejectAll(string, string, string) bool { return false }

// TestACMECleanupFailureIsLogged checks that a failed CleanUp does not fail
// an otherwise successful issuance but is logged.
func TestACMECleanupFailureIsLogged(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.solvers[challengeHTTP01].cleanupErr = errors.New("store unavailable")
	var logs bytes.Buffer
	iss := env.newIssuer(t, []Solver{env.solvers[challengeHTTP01]})
	iss.log = slog.New(slog.NewTextHandler(&logs, nil))
	if _, err := iss.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)}); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "challenge cleanup failed") || !strings.Contains(out, "store unavailable") {
		t.Fatalf("cleanup failure not logged:\n%s", out)
	}
}

// TestACMEContextCancelled checks that Issue returns once its context is
// done, and that challenge material is still withdrawn on a live context.
func TestACMEContextCancelled(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.holdValidation = true })
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := env.issuer.Issue(ctx, IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Issue error = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Issue returned %v after the deadline", d)
	}
	s := env.solvers[challengeHTTP01]
	presented, cleaned, live := s.counts()
	if presented != 1 || cleaned != 1 || live != 0 {
		t.Fatalf("presented %d, cleaned %d, live %d; want 1, 1, 0", presented, cleaned, live)
	}
	if s.cleanErrs[0] != nil {
		t.Fatalf("CleanUp context was already done: %v", s.cleanErrs[0])
	}
}

func TestACMEIssueCancelledBeforeStart(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := env.issuer.Issue(ctx, IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Issue error = %v, want context.Canceled", err)
	}
}

func TestNewACMEIssuerErrors(t *testing.T) {
	key := mustECKey(t)
	http01 := newMemSolver(challengeHTTP01)
	good := ACMEOptions{DirectoryURL: "https://ca.example/dir", AccountKey: key, Solvers: []Solver{http01}}
	if iss, err := NewACMEIssuer(good); err != nil || iss.Name() != "acme" {
		t.Fatalf("NewACMEIssuer(good) = %v, %v", iss, err)
	}
	rsaOK := good
	rsaOK.AccountKey = mustRSAKey(t)
	if _, err := NewACMEIssuer(rsaOK); err != nil {
		t.Fatalf("NewACMEIssuer(RSA account key): %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(o *ACMEOptions)
		wantErr string
	}{
		{"empty directory", func(o *ACMEOptions) { o.DirectoryURL = "" }, "directory URL"},
		{"relative directory", func(o *ACMEOptions) { o.DirectoryURL = "/dir" }, "directory URL"},
		{"ftp directory", func(o *ACMEOptions) { o.DirectoryURL = "ftp://ca.example/dir" }, "directory URL"},
		{"no host", func(o *ACMEOptions) { o.DirectoryURL = "https:///dir" }, "directory URL"},
		{"nil key", func(o *ACMEOptions) { o.AccountKey = nil }, "account key is required"},
		{"ed25519 key", func(o *ACMEOptions) { o.AccountKey = mustEd25519Key(t) }, "unsupported ACME account key"},
		{"bad email", func(o *ACMEOptions) { o.Email = "nobody" }, "contact email"},
		{"no solvers", func(o *ACMEOptions) { o.Solvers = nil }, "at least one"},
		{"nil solver", func(o *ACMEOptions) { o.Solvers = []Solver{nil} }, "solver 0 is nil"},
		{"unsupported solver", func(o *ACMEOptions) { o.Solvers = []Solver{newMemSolver("tls-alpn-01")} }, "unsupported ACME solver type"},
		{"duplicate solver", func(o *ACMEOptions) { o.Solvers = []Solver{http01, newMemSolver(challengeHTTP01)} }, "duplicate ACME solver"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := good
			tt.mutate(&o)
			_, err := NewACMEIssuer(o)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("NewACMEIssuer error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestChooseChallenge(t *testing.T) {
	http01 := &acme.Challenge{Type: challengeHTTP01, Token: "h"}
	dns01 := &acme.Challenge{Type: challengeDNS01, Token: "d"}
	alpn := &acme.Challenge{Type: "tls-alpn-01", Token: "t"}
	both := map[string]Solver{challengeHTTP01: newMemSolver(challengeHTTP01), challengeDNS01: newMemSolver(challengeDNS01)}
	httpOnly := map[string]Solver{challengeHTTP01: both[challengeHTTP01]}
	authz := func(ident string, wildcard bool, chals ...*acme.Challenge) *acme.Authorization {
		return &acme.Authorization{Identifier: acme.AuthzID{Type: "dns", Value: ident}, Wildcard: wildcard, Challenges: chals}
	}

	tests := []struct {
		name    string
		authz   *acme.Authorization
		prefs   []string
		solvers map[string]Solver
		want    *acme.Challenge
		wantErr []string
	}{
		{"first preference", authz("example.com", false, alpn, dns01, http01), []string{"http-01", "dns-01"}, both, http01, nil},
		{"preference order wins over offer order", authz("example.com", false, http01, dns01), []string{"dns-01", "http-01"}, both, dns01, nil},
		{"skip preference without solver", authz("example.com", false, http01, dns01), []string{"dns-01", "http-01"}, httpOnly, http01, nil},
		{"skip preference not offered", authz("example.com", false, dns01), []string{"http-01", "dns-01"}, both, dns01, nil},
		{"skip unknown type", authz("example.com", false, alpn, http01), []string{"tls-alpn-01", "http-01"}, both, http01, nil},
		{"tolerate nil entries", authz("example.com", false, nil, http01), []string{"http-01"}, both, http01, nil},
		{"wildcard flag forces dns-01", authz("example.com", true, http01, dns01), []string{"http-01", "dns-01"}, both, dns01, nil},
		{"wildcard identifier forces dns-01", authz("*.example.com", false, http01, dns01), []string{"http-01", "dns-01"}, both, dns01, nil},
		{"wildcard without dns solver", authz("example.com", true, http01, dns01), []string{"http-01", "dns-01"}, httpOnly, nil,
			[]string{"*.example.com", "wildcards need dns-01"}},
		{"wildcard only http preferred", authz("example.com", true, dns01), []string{"http-01"}, both, nil,
			[]string{"*.example.com", "request accepts [http-01]"}},
		{"no preferences", authz("example.com", false, http01), nil, both, nil, []string{"example.com"}},
		{"nothing offered", authz("example.com", false), []string{"http-01"}, both, nil, []string{"CA offers []"}},
		{"no solvers", authz("example.com", false, http01), []string{"http-01"}, nil, nil, []string{"example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := chooseChallenge(tt.authz, tt.prefs, tt.solvers)
			if tt.wantErr != nil {
				if err == nil {
					t.Fatalf("chooseChallenge = %+v, want error", got)
				}
				for _, w := range tt.wantErr {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("error %q does not contain %q", err, w)
					}
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("chooseChallenge = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestAsRetryAfter(t *testing.T) {
	limited := func(h http.Header) *acme.Error {
		return &acme.Error{StatusCode: 429, ProblemType: "urn:ietf:params:acme:error:rateLimited", Header: h}
	}
	plain := errors.New("boom")
	other := &acme.Error{StatusCode: 400, ProblemType: "urn:ietf:params:acme:error:malformed"}
	tests := []struct {
		name      string
		err       error
		wantAfter time.Duration
		wantRAE   bool
	}{
		{"plain error", plain, 0, false},
		{"other acme error", other, 0, false},
		{"rate limited", limited(http.Header{"Retry-After": {"120"}}), 2 * time.Minute, true},
		{"rate limited wrapped", wrapErr(limited(http.Header{"Retry-After": {"3"}})), 3 * time.Second, true},
		{"rate limited without header", limited(nil), 0, true},
		{"rate limited with past date", limited(http.Header{"Retry-After": {"Mon, 02 Jan 2006 15:04:05 GMT"}}), 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := asRetryAfter(tt.err)
			var rae *RetryAfterError
			if errors.As(got, &rae) != tt.wantRAE {
				t.Fatalf("asRetryAfter(%v) = %v; RetryAfterError wanted: %v", tt.err, got, tt.wantRAE)
			}
			if !tt.wantRAE {
				if got != tt.err {
					t.Fatalf("non-rate-limit error was changed: %v", got)
				}
				return
			}
			if rae.After != tt.wantAfter || !errors.Is(got, tt.err) {
				t.Fatalf("RetryAfterError{After: %v, Err: %v}, want After %v wrapping the original", rae.After, rae.Err, tt.wantAfter)
			}
		})
	}
}

func wrapErr(err error) error { return fmt.Errorf("certs: create ACME order: %w", err) }

func TestRetryBackoff(t *testing.T) {
	ok := &http.Response{StatusCode: http.StatusServiceUnavailable}
	for n := 0; n <= maxRequestRetries; n++ {
		d := retryBackoff(n, nil, ok)
		if d <= 0 || d > maxRetryDelay*3/2 {
			t.Errorf("retryBackoff(%d) = %v, want in (0, %v]", n, d, maxRetryDelay*3/2)
		}
	}
	if d := retryBackoff(maxRequestRetries+1, nil, ok); d != 0 {
		t.Errorf("retryBackoff past the limit = %v, want 0", d)
	}
	if d := retryBackoff(1, nil, &http.Response{StatusCode: http.StatusTooManyRequests}); d != 0 {
		t.Errorf("retryBackoff(429) = %v, want 0", d)
	}
	if d := retryBackoff(1, nil, nil); d <= 0 {
		t.Errorf("retryBackoff(nil response) = %v, want > 0", d)
	}
}
