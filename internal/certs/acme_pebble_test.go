package certs

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"
)

// TestACMEPebble runs a real issuance against Pebble, Let's Encrypt's test
// CA. It is skipped unless PLATFORM_TEST_ACME_DIR names Pebble's directory.
// Run Pebble with PEBBLE_VA_ALWAYS_VALID=1: the solvers here only record
// what they would publish, so Pebble must not try to reach them.
//
//	PEBBLE_VA_ALWAYS_VALID=1 pebble -config test/config/pebble-config.json &
//	PLATFORM_TEST_ACME_DIR=https://127.0.0.1:14000/dir \
//	PLATFORM_TEST_ACME_CA=test/certs/pebble.minica.pem \
//	go test -race -run Pebble ./internal/certs/
//
// PLATFORM_TEST_ACME_CA is the PEM root for Pebble's HTTPS listener
// (trusted through NewACMEHTTPClient); when it is unset, the listener's
// certificate is not verified. The end-to-end test with Pebble validating
// against real edges is internal/e2e/acme_pebble_test.go.
func TestACMEPebble(t *testing.T) {
	dir := os.Getenv("PLATFORM_TEST_ACME_DIR")
	if dir == "" {
		t.Skip("set PLATFORM_TEST_ACME_DIR to a Pebble directory URL to run")
	}
	client, err := pebbleHTTPClient(os.Getenv("PLATFORM_TEST_ACME_CA"))
	if err != nil {
		t.Fatal(err)
	}
	http01, dns01 := newMemSolver(challengeHTTP01), newMemSolver(challengeDNS01)
	issuer, err := NewACMEIssuer(ACMEOptions{
		DirectoryURL: dir,
		AccountKey:   mustECKey(t),
		Email:        "test@example.com",
		HTTPClient:   client,
		Solvers:      []Solver{http01, dns01},
		Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	key := mustECKey(t)
	names := []string{"pebble.example.com", "*.pebble.example.com"}
	iss, err := issuer.Issue(ctx, IssueRequest{Hostnames: names, Key: key, Challenges: []string{challengeHTTP01, challengeDNS01}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(iss.ChainDER) < 2 {
		t.Fatalf("chain has %d certificates, want leaf and issuer", len(iss.ChainDER))
	}
	leaf, err := x509.ParseCertificate(iss.ChainDER[0])
	if err != nil {
		t.Fatal(err)
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) || !sameSet(leaf.DNSNames, names) {
		t.Fatalf("leaf is for %v / another key, want %v", leaf.DNSNames, names)
	}
	if err := leaf.CheckSignatureFrom(mustParse(t, iss.ChainDER[1])); err != nil {
		t.Fatalf("chain[1] did not sign the leaf: %v", err)
	}
	for _, s := range []*memSolver{http01, dns01} {
		if p, c, live := s.counts(); p != c || live != 0 {
			t.Errorf("%s: presented %d, cleaned %d, live %d", s.typ, p, c, live)
		}
	}
	// The wildcard can only have been authorized with dns-01.
	if !slices.ContainsFunc(dns01.presented, func(ch Challenge) bool { return ch.Domain == "pebble.example.com" }) {
		t.Errorf("dns-01 was not used for the wildcard: %+v", dns01.presented)
	}
}

func pebbleHTTPClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		// Test only: Pebble serves its API with a throwaway certificate.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		return &http.Client{Transport: tr, Timeout: 30 * time.Second}, nil
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("PLATFORM_TEST_ACME_CA holds no PEM certificates")
	}
	return NewACMEHTTPClient(pool), nil
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
