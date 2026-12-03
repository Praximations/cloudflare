package certs

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestGenerateCA(t *testing.T) {
	before := time.Now()
	certPEM, keyPEM, err := GenerateCA("Platform Dev CA", 48*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	chain, err := ParseChainPEM(certPEM)
	if err != nil || len(chain) != 1 {
		t.Fatalf("ParseChainPEM = %d certs, %v; want 1", len(chain), err)
	}
	c := chain[0]
	if !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero {
		t.Errorf("CA constraints: IsCA=%v valid=%v maxPathLen=%d zero=%v", c.IsCA, c.BasicConstraintsValid, c.MaxPathLen, c.MaxPathLenZero)
	}
	if want := x509.KeyUsageCertSign | x509.KeyUsageCRLSign; c.KeyUsage != want {
		t.Errorf("KeyUsage = %v, want %v", c.KeyUsage, want)
	}
	if c.Subject.CommonName != "Platform Dev CA" {
		t.Errorf("CN = %q", c.Subject.CommonName)
	}
	if c.PublicKeyAlgorithm != x509.ECDSA {
		t.Errorf("key algorithm = %v, want ECDSA", c.PublicKeyAlgorithm)
	}
	if err := c.CheckSignatureFrom(c); err != nil {
		t.Errorf("CA is not self-signed: %v", err)
	}
	assertNear(t, "NotBefore", c.NotBefore, before.Add(-time.Hour))
	assertNear(t, "NotAfter", c.NotAfter, before.Add(48*time.Hour))
	if c.SerialNumber.BitLen() > 128 {
		t.Errorf("serial has %d bits, want <= 128", c.SerialNumber.BitLen())
	}
	key, err := ParseKeyPEM(keyPEM)
	if err != nil {
		t.Fatalf("ParseKeyPEM: %v", err)
	}
	if !publicKeysEqual(c.PublicKey, key.Public()) {
		t.Error("CA key does not match its certificate")
	}
}

func TestGenerateCAErrors(t *testing.T) {
	tests := []struct {
		name     string
		cn       string
		validity time.Duration
	}{
		{"empty cn", "", time.Hour},
		{"long cn", strings.Repeat("a", 65), time.Hour},
		{"zero validity", "ca", 0},
		{"negative validity", "ca", -time.Hour},
	}
	for _, tt := range tests {
		if _, _, err := GenerateCA(tt.cn, tt.validity); err == nil {
			t.Errorf("%s: GenerateCA succeeded", tt.name)
		}
	}
}

func TestNewDevCAErrors(t *testing.T) {
	caPEM, caKey, err := GenerateCA("ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, err := GenerateCA("other", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := makeCert(t, certOpts{cn: "leaf", dnsNames: []string{"example.com"}}, nil)
	expired := makeCert(t, certOpts{cn: "old", isCA: true,
		notBefore: time.Now().Add(-48 * time.Hour), notAfter: time.Now().Add(-time.Hour)}, nil)

	tests := []struct {
		name     string
		cert     []byte
		key      []byte
		validity time.Duration
		wantErr  string
	}{
		{"negative validity", caPEM, caKey, -time.Second, "must not be negative"},
		{"bad cert pem", []byte("x"), caKey, 0, "dev CA certificate"},
		{"two certs", append(append([]byte(nil), caPEM...), caPEM...), caKey, 0, "want 1"},
		{"not a CA", chainPEMOf(leaf), mustKeyPEM(t, leaf.key), 0, "not a CA"},
		{"bad key pem", caPEM, []byte("x"), 0, "dev CA key"},
		{"mismatched key", caPEM, otherKey, 0, "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewDevCA(tt.cert, tt.key, tt.validity)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("NewDevCA error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}

	// An expired CA loads but refuses to issue.
	ca, err := NewDevCA(chainPEMOf(expired), mustKeyPEM(t, expired.key), 0)
	if err != nil {
		t.Fatalf("NewDevCA(expired): %v", err)
	}
	if _, err := ca.Issue(t.Context(), IssueRequest{Hostnames: []string{"a.example"}, Key: mustECKey(t)}); err == nil {
		t.Fatal("expired CA issued a certificate")
	}
}

func TestDevCAIssueVerify(t *testing.T) {
	ca := newTestCA(t, 0)
	if ca.Name() != "devca" {
		t.Fatalf("Name = %q", ca.Name())
	}
	tests := []struct {
		name      string
		hostnames []string
		key       crypto.Signer
		verify    []string // must verify
		reject    []string // must not verify
		wantKU    x509.KeyUsage
	}{
		{
			name:      "exact",
			hostnames: []string{"example.com"},
			key:       mustECKey(t),
			verify:    []string{"example.com"},
			reject:    []string{"www.example.com", "example.org"},
			wantKU:    x509.KeyUsageDigitalSignature,
		},
		{
			name:      "wildcard only",
			hostnames: []string{"*.example.com"},
			key:       mustECKey(t),
			verify:    []string{"www.example.com", "api.example.com"},
			reject:    []string{"example.com", "a.b.example.com"},
			wantKU:    x509.KeyUsageDigitalSignature,
		},
		{
			name:      "apex and wildcard",
			hostnames: []string{"example.com", "*.example.com"},
			key:       mustECKey(t),
			verify:    []string{"example.com", "www.example.com"},
			reject:    []string{"a.b.example.com"},
			wantKU:    x509.KeyUsageDigitalSignature,
		},
		{
			name:      "rsa key",
			hostnames: []string{"rsa.example.com"},
			key:       mustRSAKey(t),
			verify:    []string{"rsa.example.com"},
			wantKU:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		},
		{
			name:      "long first name has no CN",
			hostnames: []string{strings.Repeat("a", 60) + ".example.com"},
			key:       mustECKey(t),
			verify:    []string{strings.Repeat("a", 60) + ".example.com"},
			wantKU:    x509.KeyUsageDigitalSignature,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Now()
			iss, err := ca.Issue(t.Context(), IssueRequest{Hostnames: tt.hostnames, Key: tt.key, Challenges: []string{"http-01"}})
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			leaf := checkIssuedChain(t, ca, iss, tt.key)
			if len(tt.hostnames[0]) <= maxCommonNameLen && leaf.Subject.CommonName != tt.hostnames[0] {
				t.Errorf("CN = %q, want %q", leaf.Subject.CommonName, tt.hostnames[0])
			}
			if len(tt.hostnames[0]) > maxCommonNameLen && leaf.Subject.CommonName != "" {
				t.Errorf("CN = %q, want empty for an over-long name", leaf.Subject.CommonName)
			}
			if !slices.Equal(leaf.DNSNames, tt.hostnames) {
				t.Errorf("DNSNames = %v, want %v", leaf.DNSNames, tt.hostnames)
			}
			if leaf.KeyUsage != tt.wantKU {
				t.Errorf("KeyUsage = %v, want %v", leaf.KeyUsage, tt.wantKU)
			}
			if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
				t.Errorf("ExtKeyUsage = %v, want [ServerAuth]", leaf.ExtKeyUsage)
			}
			if leaf.IsCA {
				t.Error("leaf is a CA")
			}
			assertNear(t, "NotBefore", leaf.NotBefore, start.Add(-time.Hour))
			assertNear(t, "NotAfter", leaf.NotAfter, start.Add(DefaultLeafValidity))
			for _, name := range tt.verify {
				if err := verifyFor(ca, iss, name); err != nil {
					t.Errorf("Verify(%s): %v", name, err)
				}
			}
			for _, name := range tt.reject {
				if err := verifyFor(ca, iss, name); err == nil {
					t.Errorf("Verify(%s) succeeded, want failure", name)
				}
			}
		})
	}
}

func TestDevCALeafValidity(t *testing.T) {
	// The CA lives 24h, so a 1h leaf is honoured and a 72h leaf is clamped.
	for _, tt := range []struct {
		validity time.Duration
		want     time.Duration
	}{
		{time.Hour, time.Hour},
		{72 * time.Hour, 24 * time.Hour},
	} {
		ca := newTestCAValid(t, 24*time.Hour, tt.validity)
		start := time.Now()
		iss, err := ca.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		assertNear(t, "NotAfter", iss.NotAfter, start.Add(tt.want))
	}
}

func TestDevCAIssueUniqueSerials(t *testing.T) {
	ca := newTestCA(t, 0)
	key := mustECKey(t)
	seen := map[string]bool{}
	for range 5 {
		iss, err := ca.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: key})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(iss.ChainDER[0])
		if err != nil {
			t.Fatal(err)
		}
		if leaf.SerialNumber.BitLen() > 128 {
			t.Fatalf("serial has %d bits", leaf.SerialNumber.BitLen())
		}
		s := leaf.SerialNumber.String()
		if seen[s] {
			t.Fatalf("duplicate serial %s", s)
		}
		seen[s] = true
	}
}

func TestDevCAIssueErrors(t *testing.T) {
	ca := newTestCA(t, 0)
	key := mustECKey(t)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	tooMany := make([]string, maxHostnames+1)
	for i := range tooMany {
		tooMany[i] = strings.Repeat("a", i+1) + ".example.com"
	}
	tests := []struct {
		name string
		ctx  context.Context
		req  IssueRequest
	}{
		{"cancelled", cancelled, IssueRequest{Hostnames: []string{"example.com"}, Key: key}},
		{"no key", t.Context(), IssueRequest{Hostnames: []string{"example.com"}}},
		{"no hostnames", t.Context(), IssueRequest{Key: key}},
		{"too many hostnames", t.Context(), IssueRequest{Hostnames: tooMany, Key: key}},
		{"empty hostname", t.Context(), IssueRequest{Hostnames: []string{""}, Key: key}},
		{"empty label", t.Context(), IssueRequest{Hostnames: []string{"a..example.com"}, Key: key}},
		{"inner wildcard", t.Context(), IssueRequest{Hostnames: []string{"a.*.example.com"}, Key: key}},
		{"double wildcard", t.Context(), IssueRequest{Hostnames: []string{"*.*.example.com"}, Key: key}},
		{"bad character", t.Context(), IssueRequest{Hostnames: []string{"exa mple.com"}, Key: key}},
		{"too long", t.Context(), IssueRequest{Hostnames: []string{strings.Repeat("a.", 127) + "com"}, Key: key}},
		{"duplicate", t.Context(), IssueRequest{Hostnames: []string{"example.com", "example.com"}, Key: key}},
	}
	for _, tt := range tests {
		if iss, err := ca.Issue(tt.ctx, tt.req); err == nil {
			t.Errorf("%s: Issue succeeded with %d certs", tt.name, len(iss.ChainDER))
		}
	}
}

func TestDevCACertPEMAndPool(t *testing.T) {
	ca := newTestCA(t, 0)
	p1 := ca.CertPEM()
	p1[0] = 'X' // callers cannot corrupt the CA's copy
	if bytes.Equal(p1, ca.CertPEM()) {
		t.Fatal("CertPEM returned shared storage")
	}
	chain, err := ParseChainPEM(ca.CertPEM())
	if err != nil || len(chain) != 1 {
		t.Fatalf("CertPEM does not parse to one certificate: %v", err)
	}
	if ca.Pool().Equal(x509.NewCertPool()) {
		t.Fatal("Pool is empty")
	}
}

// checkIssuedChain checks the [leaf, CA] shape of iss and returns the leaf.
func checkIssuedChain(t *testing.T, ca *DevCA, iss *Issued, key crypto.Signer) *x509.Certificate {
	t.Helper()
	if len(iss.ChainDER) != 2 {
		t.Fatalf("chain has %d certificates, want 2", len(iss.ChainDER))
	}
	if !bytes.Equal(iss.ChainDER[1], ca.cert.Raw) {
		t.Fatal("chain[1] is not the CA certificate")
	}
	leaf, err := x509.ParseCertificate(iss.ChainDER[0])
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if !publicKeysEqual(leaf.PublicKey, key.Public()) {
		t.Fatal("leaf is not for the request key")
	}
	if !leaf.NotBefore.Equal(iss.NotBefore) || !leaf.NotAfter.Equal(iss.NotAfter) {
		t.Fatalf("Issued validity %v..%v differs from leaf %v..%v", iss.NotBefore, iss.NotAfter, leaf.NotBefore, leaf.NotAfter)
	}
	return leaf
}

// verifyFor verifies the issued leaf for name against the CA's pool.
func verifyFor(ca *DevCA, iss *Issued, name string) error {
	leaf, err := x509.ParseCertificate(iss.ChainDER[0])
	if err != nil {
		return err
	}
	_, err = leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: ca.Pool()})
	return err
}

func assertNear(t *testing.T, what string, got, want time.Time) {
	t.Helper()
	if d := got.Sub(want); d < -5*time.Second || d > 5*time.Second {
		t.Errorf("%s = %v, want about %v", what, got, want)
	}
}
