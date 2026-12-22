package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
)

// The live report shows what changes while a control plane runs: the ACME
// account key in use, a pending one, and a platform secret rotation.

// TestCryptoReportACMEIssuer uses the real ACME issuer: the report shows a
// pending account key while it waits for the CA (its file's path to admins
// only), and the key in use once the CA answered that the account has the
// pending one, not the key loaded at start.
func TestCryptoReportACMEIssuer(t *testing.T) {
	var up atomic.Bool // the CA answers account lookups, and knows every key
	mux := http.NewServeMux()
	ca := httptest.NewServer(mux)
	defer ca.Close()
	mux.HandleFunc("GET /dir", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": ca.URL + "/nonce", "newAccount": ca.URL + "/account",
			"newOrder": ca.URL + "/order", "keyChange": ca.URL + "/key-change", "revokeCert": ca.URL + "/revoke"})
	})
	mux.HandleFunc("GET /nonce", func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Replay-Nonce", "n") })
	mux.HandleFunc("POST /account", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Replay-Nonce", "n")
		if !up.Load() {
			http.Error(w, "not now", http.StatusForbidden)
			return
		}
		w.Header().Set("Location", ca.URL+"/acct/1")
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	})

	keyFile := filepath.Join(t.TempDir(), "acme.key")
	atStart, pending := crKey(t, elliptic.P256()), crKey(t, elliptic.P256())
	for path, key := range map[string]*ecdsa.PrivateKey{keyFile: atStart, keyFile + ".pending": pending} {
		pemBytes, err := certs.EncodeKeyPEM(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	iss, err := certs.NewACMEIssuer(certs.ACMEOptions{DirectoryURL: ca.URL + "/dir", AccountKey: atStart, AccountKeyFile: keyFile,
		HTTPClient: ca.Client(), Logger: quietLogger(), Solvers: []certs.Solver{noSolver{}}})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) {
		o.Crypto = CryptoFacts{Known: true, ACME: &CryptoACME{Directory: ca.URL + "/dir", KeyFile: keyFile, Public: &atStart.PublicKey}}
	})
	e.svc.RegisterIssuer(iss)
	item := func(live CryptoLive) CryptoItem {
		t.Helper()
		return crItem(t, crReport(t, e.svc, live), "acme_account_key")
	}

	if _, err := iss.ResolvePendingAccountKey(t.Context()); err == nil {
		t.Fatal("the CA answered")
	}
	const says = "every minute"
	it := item(CryptoLive{Fleet: true})
	if it.Status != CryptoWarn || !strings.Contains(it.Reason, "a key rollover is pending ("+keyFile+".pending)") || !strings.Contains(it.Reason, says) ||
		strings.Contains(it.Reason, "next start") || it.Fingerprint != fingerprintSPKI(&atStart.PublicKey) || strings.Contains(it.Reason, "as loaded at start") {
		t.Errorf("with a pending key, to an admin: %+v", it)
	}
	it = item(CryptoLive{})
	if it.Status != CryptoWarn || !strings.Contains(it.Reason, "a key rollover is pending (next to the key file)") || strings.Contains(it.Reason+it.UsedFor, filepath.Dir(keyFile)) {
		t.Errorf("with a pending key, to a viewer: %+v", it)
	}

	up.Store(true)
	if still, err := iss.ResolvePendingAccountKey(t.Context()); still || err != nil {
		t.Fatalf("pending %v, err %v", still, err)
	}
	it = item(CryptoLive{Fleet: true})
	if it.Status != CryptoOK || it.Fingerprint != fingerprintSPKI(&pending.PublicKey) || strings.Contains(it.Reason, "pending") || strings.Contains(it.Reason, "as loaded at start") {
		t.Errorf("after the CA answered: %+v, want the fingerprint %s", it, fingerprintSPKI(&pending.PublicKey))
	}
	if e.svc.crypto.facts.ACME.Pending != "" {
		t.Error("the report changed the service's facts")
	}
}

// noSolver is a challenge solver nothing asks.
type noSolver struct{}

func (noSolver) Type() string                                   { return "http-01" }
func (noSolver) Present(context.Context, certs.Challenge) error { return errors.ErrUnsupported }
func (noSolver) CleanUp(context.Context, certs.Challenge) error { return nil }

// TestCryptoReportSecretRotation: a platform secret rotation is an item of
// its own in every phase, warn when config/status raises its alarm; the
// offline report shows what is stored of it. None holds a secret.
func TestCryptoReportSecretRotation(t *testing.T) {
	const name = "platform_secret_rotation"
	ctx := context.Background()
	f := newEdgeFleet(t, nil, nil)
	report := func() *CryptoReport {
		t.Helper()
		rep := crReport(t, f.svc, CryptoLive{Fleet: true})
		crCheckShape(t, rep)
		out, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecrets(t, "the live report", out, storedSecrets(t, f.store))
		return rep
	}
	offline := func() *CryptoReport {
		t.Helper()
		rep, err := OfflineCryptoReport(ctx, f.store, Options{Platform: testPlatform(), Now: f.clk.Now}, CryptoLive{Fleet: true})
		if err != nil {
			t.Fatal(err)
		}
		crCheckShape(t, rep)
		out, err := json.Marshal(rep)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecrets(t, "the offline report", out, storedSecrets(t, f.store))
		return rep
	}
	want := func(rep *CryptoReport, status string, count int, reasons ...string) CryptoItem {
		t.Helper()
		it := crItem(t, rep, name)
		if it.Status != status || it.Count != count || it.Section != "platform_secret" || crItem(t, rep, "platform_secret").Status != status {
			t.Errorf("%s = %+v, want %s and count %d (platform_secret %+v)", name, it, status, count, crItem(t, rep, "platform_secret"))
		}
		for _, r := range reasons {
			if !strings.Contains(it.Reason, r) {
				t.Errorf("%s: reason %q lacks %q", name, it.Reason, r)
			}
		}
		return it
	}

	if _, err := f.svc.platformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	if crHas(report(), name) || crHas(offline(), name) {
		t.Fatal("a rotation item without a rotation")
	}

	accept, sign := f.toSign(t, "edge-1", "edge-2")
	started := f.rotation(t, "sign").StartedAt
	if it := want(report(), CryptoOK, 2, "phase sign since ", "waiting for "); !it.CreatedAt.Equal(started) || !it.NotAfter.IsZero() {
		t.Errorf("created_at %v not_after %v, want %v and none", it.CreatedAt, it.NotAfter, started)
	}
	want(offline(), CryptoOK, 2, "phase sign since ", "as stored")

	// Stalled: an edge does not take phase sign.
	f.set(t, sign, "edge-1")
	f.pass(t, 3*time.Hour)
	want(report(), CryptoWarn, 2, "stalled", "edge-2 (runs "+itoa(accept)+")")

	// Settled: the retire time is known.
	f.set(t, sign, "edge-2")
	f.tick()
	f.pass(t, hold)
	due := f.rotation(t, "sign").NextPhaseDue
	if due == nil {
		t.Fatal("not settled")
	}
	for _, rep := range []*CryptoReport{report(), offline()} {
		if it := want(rep, CryptoOK, 2, "the previous secret retires at "+due.UTC().Format(time.RFC3339)); !it.NotAfter.Equal(*due) || it.DaysLeft == nil {
			t.Errorf("%s: not_after %v, want %v", rep.Source, it.NotAfter, *due)
		}
	}

	// Retired, but edge-2 does not take the revision that says so.
	f.pass(t, 37*time.Minute)
	f.rotation(t, "")
	last := f.doc(t).data.LastRotation
	f.set(t, last.Rev, "edge-1")
	want(report(), CryptoOK, 0, "still accepted by edge-2 (runs "+itoa(sign)+")")
	f.pass(t, 2*time.Hour)
	want(report(), CryptoWarn, 0, "the secret retired at "+last.CompletedAt.UTC().Format(time.RFC3339)+" is still accepted by edge-2")
	f.set(t, last.Rev, "edge-2")
	if rep := report(); crHas(rep, name) || crItem(t, rep, "platform_secret").Status != CryptoOK {
		t.Errorf("after every edge refuses the retired key: %+v", crItem(t, rep, "platform_secret"))
	}

	// A rotation of another format.
	putSecretDoc(t, f.store, map[string]any{"secret": base64.StdEncoding.EncodeToString(f.doc(t).secret),
		"rotation": secretRotation{Format: secretRotationFormat + 1, ID: "psr_x", Phase: "sign", StartedAt: f.clk.Now()}})
	want(report(), CryptoWarn, 0, "this build cannot use the stored rotation (rotation format")
	want(offline(), CryptoWarn, 0, "this build cannot use the stored rotation")
}
