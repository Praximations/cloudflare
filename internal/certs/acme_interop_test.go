package certs

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// Regression tests for what running the issuer against Pebble, Let's
// Encrypt's test CA, found (internal/e2e/acme_pebble_test.go). The fake CA
// reproduces each CA behaviour.

// TestACMEAsyncFinalizeWithoutLocation: a CA that finalizes asynchronously
// answers the finalize request with a "processing" order and, as RFC 8555
// allows, no Location header. x/crypto/acme then polled an empty URL and
// every issuance failed with `Post "": unsupported protocol scheme ""`.
// The issuer must poll the order URL it got when creating the order.
func TestACMEAsyncFinalizeWithoutLocation(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.asyncFinalize = true })
	key := mustECKey(t)
	iss, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: key})
	if err != nil {
		t.Fatalf("Issue with an asynchronous finalize: %v", err)
	}
	checkIssuedChain(t, env.ca.ca, iss, key)
	if err := verifyFor(env.ca.ca, iss, "example.com"); err != nil {
		t.Errorf("Verify: %v", err)
	}
}

// TestACMEFinalizeRefusedStands: when the CA refuses the CSR the order
// stays "ready"; polling it must not hide the CA's error or wait forever.
func TestACMEFinalizeRefusedStands(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.rejectFinalize = true })
	_, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
	if err == nil || !strings.Contains(err.Error(), "finalize ACME order") || !strings.Contains(err.Error(), "badCSR") {
		t.Fatalf("Issue error = %v, want the CA's badCSR from finalize", err)
	}
}

// TestACMEBadNoncesAreRetried: CAs reject nonces (Pebble 5% of good ones
// by default); each rejected request is retried with a fresh nonce.
func TestACMEBadNoncesAreRetried(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01)
	env.ca.locked(func(f *fakeACME) { f.rejectNonces = 2 })
	if _, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)}); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	env.ca.locked(func(f *fakeACME) {
		if f.badNonces != 2 {
			t.Errorf("bad nonces answered = %d, want 2", f.badNonces)
		}
	})
}

// TestACMEAccountForgotten: a CA that no longer knows the account (Pebble
// after a restart, a staging reset, an account deleted by the CA) answers
// accountDoesNotExist to every request signed with its URL. The issuer
// used to keep that URL until the process restarted, so every issuance and
// renewal failed; it must register the key again and retry, once.
func TestACMEAccountForgotten(t *testing.T) {
	env := newACMEEnv(t, challengeHTTP01, challengeDNS01)
	req := func(name string) IssueRequest {
		return IssueRequest{Hostnames: []string{name}, Key: mustECKey(t)}
	}
	if _, err := env.issuer.Issue(t.Context(), req("a.example.com")); err != nil {
		t.Fatalf("first Issue: %v", err)
	}
	env.ca.forgetAccounts()
	key := mustECKey(t)
	iss, err := env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"b.example.com"}, Key: key})
	if err != nil {
		t.Fatalf("Issue after the CA forgot the account: %v", err)
	}
	checkIssuedChain(t, env.ca.ca, iss, key)
	env.ca.locked(func(f *fakeACME) {
		if f.accountRequests != 2 || f.unknownKIDs != 1 {
			t.Errorf("account requests %d, requests with an unknown account %d; want 2 and 1", f.accountRequests, f.unknownKIDs)
		}
	})
	if _, err := env.issuer.Issue(t.Context(), req("c.example.com")); err != nil {
		t.Fatalf("Issue with the new registration: %v", err)
	}
	env.ca.locked(func(f *fakeACME) {
		if f.accountRequests != 2 {
			t.Errorf("account requests %d, want 2 (the new registration is kept)", f.accountRequests)
		}
	})

	// If registering again fails, the issuance fails (no loop) and the
	// next one tries again.
	env.ca.forgetAccounts()
	env.ca.locked(func(f *fakeACME) { f.rejectAccounts = true })
	_, err = env.issuer.Issue(t.Context(), req("d.example.com"))
	if err == nil || !strings.Contains(err.Error(), "register ACME account") {
		t.Fatalf("Issue error = %v, want the registration failure", err)
	}
	env.ca.locked(func(f *fakeACME) {
		f.rejectAccounts = false
		if f.accountRequests != 3 {
			t.Errorf("account requests %d, want 3 (one new attempt)", f.accountRequests)
		}
	})
	if _, err := env.issuer.Issue(t.Context(), req("e.example.com")); err != nil {
		t.Fatalf("Issue once the CA accepts accounts again: %v", err)
	}
}

// batchSolver is a memSolver that also publishes in batches, recording the
// size of each batch.
type batchSolver struct {
	*memSolver
	presentBatches []int
	cleanupBatches []int
}

func (s *batchSolver) PresentAll(ctx context.Context, chs []Challenge) error {
	s.mu.Lock()
	s.presentBatches = append(s.presentBatches, len(chs))
	s.mu.Unlock()
	for _, ch := range chs {
		if err := s.Present(ctx, ch); err != nil {
			return err
		}
	}
	return nil
}

func (s *batchSolver) CleanUpAll(ctx context.Context, chs []Challenge) error {
	s.mu.Lock()
	s.cleanupBatches = append(s.cleanupBatches, len(chs))
	s.mu.Unlock()
	var errs []error
	for _, ch := range chs {
		errs = append(errs, s.CleanUp(ctx, ch))
	}
	return errors.Join(errs...)
}

// TestACMEPresentsAnOrderTogether: the challenges of an order are published
// together (one PresentAll per type for a BatchSolver) before any is
// submitted to the CA. Publishing one authorization at a time cost one
// staged rollout each: against Pebble on the normal lane, the automatic
// [apex, *.apex] certificate took about 3 rollouts, some 19 minutes at the
// default 2-minute bakes, beyond the certificate manager's 10-minute bound.
func TestACMEPresentsAnOrderTogether(t *testing.T) {
	dns := &batchSolver{memSolver: newMemSolver(challengeDNS01)}
	http := newMemSolver(challengeHTTP01)
	env := &acmeEnv{ca: newFakeACME(t), key: mustECKey(t), solvers: map[string]*memSolver{
		challengeDNS01: dns.memSolver, challengeHTTP01: http,
	}}
	env.issuer = env.newIssuer(t, []Solver{dns, http})

	// Every challenge must be live when the CA is first asked to validate
	// (validate runs with the fake CA locked).
	var acceptedEarly bool
	env.ca.locked(func(f *fakeACME) {
		f.validate = func(typ, domain, token string) bool {
			_, _, liveDNS := dns.counts()
			_, _, liveHTTP := http.counts()
			if liveDNS+liveHTTP != 3 {
				acceptedEarly = true
			}
			return env.validate(typ, domain, token)
		}
	})
	key := mustECKey(t)
	iss, err := env.issuer.Issue(t.Context(), IssueRequest{
		Hostnames:  []string{"example.com", "*.example.com", "www.example.org"},
		Key:        key,
		Challenges: []string{challengeDNS01, challengeHTTP01},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	checkIssuedChain(t, env.ca.ca, iss, key)
	env.ca.locked(func(*fakeACME) {
		if acceptedEarly {
			t.Error("a challenge was submitted before every challenge of the order was published")
		}
	})
	if !slices.Equal(dns.presentBatches, []int{3}) || !slices.Equal(dns.cleanupBatches, []int{3}) {
		t.Errorf("dns-01 batches: presented %v, cleaned up %v; want [3] and [3]", dns.presentBatches, dns.cleanupBatches)
	}
	if p, c, live := dns.counts(); p != 3 || c != 3 || live != 0 {
		t.Errorf("dns-01: presented %d, cleaned %d, live %d", p, c, live)
	}

	// A failed batch is withdrawn whole.
	dns.presentErr = errors.New("edges unreachable")
	_, err = env.issuer.Issue(t.Context(), IssueRequest{Hostnames: []string{"a.example.com", "b.example.com"}, Key: mustECKey(t), Challenges: []string{challengeDNS01}})
	if err == nil || !strings.Contains(err.Error(), "present dns-01 challenge for a.example.com, b.example.com") {
		t.Fatalf("Issue error = %v, want the failed batch named", err)
	}
	if got := dns.cleanupBatches[len(dns.cleanupBatches)-1]; got != 2 {
		t.Errorf("the failed batch's cleanup withdrew %d challenges, want 2", got)
	}
}

// TestNewACMEHTTPClient: the issuer's HTTP client trusts the roots it is
// given, for the issuer alone (Pebble's listener, an internal CA), and
// bounds every request. The issuer used to default to http.DefaultClient,
// which has no timeout and offers no way to trust a private ACME CA but
// the process-wide trust store.
func TestNewACMEHTTPClient(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the refused handshake
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	trusting := NewACMEHTTPClient(roots)
	t.Cleanup(trusting.CloseIdleConnections)
	resp, err := trusting.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET with the server's root: %v", err)
	}
	resp.Body.Close()
	if trusting.Timeout <= 0 {
		t.Errorf("client timeout %s, want a bound", trusting.Timeout)
	}

	system := NewACMEHTTPClient(nil)
	t.Cleanup(system.CloseIdleConnections)
	if resp, err := system.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("a client with the system roots trusted a private CA")
	}

	iss, err := NewACMEIssuer(ACMEOptions{
		DirectoryURL: srv.URL + "/dir",
		AccountKey:   mustECKey(t),
		Solvers:      []Solver{newMemSolver(challengeHTTP01)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if hc := iss.client.HTTPClient; hc == nil || hc == http.DefaultClient || hc.Timeout <= 0 {
		t.Errorf("the issuer's default HTTP client is %v, want a bounded client of its own", hc)
	}
}
