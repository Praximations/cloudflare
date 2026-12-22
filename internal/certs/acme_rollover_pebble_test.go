package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The TestACMEPebbleRollover* tests roll the account key over against
// Pebble, Let's Encrypt's ACME test server, and issue with the new key, in
// process and across a restart in the middle of a rollover. They are
// skipped unless PLATFORM_PEBBLE names a Pebble binary (see
// internal/e2e/acme_pebble_test.go for building one). Pebble runs with
// PEBBLE_VA_ALWAYS_VALID=1: these tests are about the account key, not
// about validation (internal/e2e covers that).

// certsPebble is a Pebble process for this package's tests.
type certsPebble struct {
	dirURL string
	client *http.Client
	mu     sync.Mutex
	out    bytes.Buffer
}

func (p *certsPebble) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.Write(b)
}

func startCertsPebble(t *testing.T) *certsPebble {
	t.Helper()
	bin := os.Getenv("PLATFORM_PEBBLE")
	if bin == "" {
		t.Skip("set PLATFORM_PEBBLE to a Pebble binary to run")
	}
	dir := t.TempDir()
	pool := writePebbleListenerCert(t, dir)
	listen, mgmt := pebbleFreeAddr(t), pebbleFreeAddr(t)
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress": listen, "managementListenAddress": mgmt,
		"certificate": filepath.Join(dir, "cert.pem"), "privateKey": filepath.Join(dir, "key.pem"),
		"httpPort": 5002, "tlsPort": 5001, "ocspResponderURL": "", "keyAlgorithm": "ecdsa",
		"retryAfter": map[string]int{"authz": 1, "order": 1},
	}}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgFile := filepath.Join(dir, "pebble.json")
	if err := os.WriteFile(cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &certsPebble{dirURL: "https://" + listen + "/dir", client: NewACMEHTTPClient(pool)}
	cmd := exec.Command(bin, "-config", cfgFile)
	cmd.Dir = dir
	// Pebble keeps its default rejection of 5% of good nonces.
	cmd.Env = []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_VA_ALWAYS_VALID=1"}
	cmd.Stdout, cmd.Stderr = p, p
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		p.client.CloseIdleConnections()
		if t.Failed() {
			p.mu.Lock()
			t.Logf("pebble output:\n%s", p.out.String())
			p.mu.Unlock()
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := p.client.Get(p.dirURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return p
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pebble did not answer: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// writePebbleListenerCert writes cert.pem and key.pem for 127.0.0.1 into
// dir, signed by a fresh CA, and returns a pool holding only that CA.
func writePebbleListenerCert(t *testing.T, dir string) *x509.CertPool {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble listener test CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

func pebbleFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// pebbleKeyEnv is an issuer on Pebble whose account key lives in a file.
type pebbleKeyEnv struct {
	p       *certsPebble
	keyFile string
	logs    *lockedBuffer
}

func newPebbleKeyEnv(t *testing.T) *pebbleKeyEnv {
	t.Helper()
	p := startCertsPebble(t)
	e := &pebbleKeyEnv{p: p, keyFile: filepath.Join(t.TempDir(), "acme-account.key"), logs: &lockedBuffer{}}
	b, err := EncodeKeyPEM(mustECKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.keyFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

// start creates an issuer from the key file, as a (re)started control
// plane does.
func (e *pebbleKeyEnv) start(t *testing.T) *ACMEIssuer {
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
		DirectoryURL: e.p.dirURL, AccountKey: key, AccountKeyFile: e.keyFile, HTTPClient: e.p.client,
		Solvers: []Solver{newMemSolver(challengeHTTP01)},
		Logger:  slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	return iss
}

func (e *pebbleKeyEnv) issue(t *testing.T, iss *ACMEIssuer, name string) {
	t.Helper()
	got, err := iss.Issue(t.Context(), IssueRequest{Hostnames: []string{name}, Key: mustECKey(t)})
	if err != nil {
		t.Fatalf("issue %s: %v\n%s", name, err, e.logs.String())
	}
	if len(got.ChainDER) == 0 {
		t.Fatalf("issue %s: no chain", name)
	}
}

func (e *pebbleKeyEnv) fileThumbprint(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(e.keyFile)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	return thumbprint(t, k)
}

// TestACMEPebbleRollover rolls the key over in process: the account keeps
// its URL, the file holds the new key, issuance works with it, and after a
// restart too.
func TestACMEPebbleRollover(t *testing.T) {
	e := newPebbleKeyEnv(t)
	iss := e.start(t)
	e.issue(t, iss, "before.rollover.test")
	acct := iss.AccountStatus().AccountURL
	r, err := iss.RolloverAccountKey(t.Context(), "")
	if err != nil {
		t.Fatalf("rollover: %v\n%s", err, e.logs.String())
	}
	if r.AccountURL != acct || r.KeyThumbprint != e.fileThumbprint(t) || r.KeyThumbprint == r.PreviousKeyThumbprint {
		t.Fatalf("rollover %+v (account was %s)", r, acct)
	}
	e.issue(t, iss, "after.rollover.test")
	iss2 := e.start(t)
	e.issue(t, iss2, "restart.rollover.test")
	if got := iss2.AccountStatus().AccountURL; got != acct {
		t.Fatalf("account after restart %s, want %s", got, acct)
	}
}

// TestACMEPebbleRolloverRestartAfterCA: the process died after Pebble
// applied the key change; the restart promotes the pending key and issues
// with it, keeping the account.
func TestACMEPebbleRolloverRestartAfterCA(t *testing.T) {
	e := newPebbleKeyEnv(t)
	iss := e.start(t)
	e.issue(t, iss, "before.crash.test")
	acct := iss.AccountStatus().AccountURL
	newKey := mustECKey(t)
	if err := writePendingKey(e.keyFile+pendingSuffix, newKey); err != nil {
		t.Fatal(err)
	}
	c := iss.newClient(iss.cur.Load().client.Key, acct)
	if err := keyChange(t.Context(), c, newKey); err != nil {
		t.Fatal(err)
	}
	iss2 := e.start(t)
	e.issue(t, iss2, "after.crash.test")
	if e.fileThumbprint(t) != thumbprint(t, newKey) {
		t.Fatal("the pending key was not promoted")
	}
	if _, err := os.Stat(e.keyFile + pendingSuffix); err == nil {
		t.Fatal("pending file left")
	}
	if got := iss2.AccountStatus().AccountURL; got != acct {
		t.Fatalf("account %s, want %s", got, acct)
	}
	if !strings.Contains(e.logs.String(), "the CA has the new key") {
		t.Fatal("decision not logged")
	}
}

// TestACMEPebbleRolloverRestartBeforeCA: the process died before the key
// change reached Pebble; the restart keeps issuing with the current key
// and gives the pending key up at a start after the confirm delay.
func TestACMEPebbleRolloverRestartBeforeCA(t *testing.T) {
	e := newPebbleKeyEnv(t)
	iss := e.start(t)
	e.issue(t, iss, "before.crash.test")
	acct := iss.AccountStatus().AccountURL
	before := e.fileThumbprint(t)
	if err := writePendingKey(e.keyFile+pendingSuffix, mustECKey(t)); err != nil {
		t.Fatal(err)
	}
	iss2 := e.start(t)
	e.issue(t, iss2, "after.crash.test")
	if !iss2.AccountStatus().Pending {
		t.Fatal("the pending key was given up before the confirm delay")
	}
	// At a later start the file is older than the confirm delay.
	old := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(e.keyFile+pendingSuffix, old, old); err != nil {
		t.Fatal(err)
	}
	iss3 := e.start(t)
	if pending, err := iss3.ResolvePendingAccountKey(t.Context()); pending || err != nil {
		t.Fatalf("resolve: %v %v", pending, err)
	}
	if _, err := os.Stat(e.keyFile + pendingSuffix); err == nil || e.fileThumbprint(t) != before {
		t.Fatal("the pending key was not given up, or the key file changed")
	}
	e.issue(t, iss3, "later.crash.test")
	if got := iss3.AccountStatus().AccountURL; got != acct {
		t.Fatalf("account %s, want %s", got, acct)
	}
}
