package e2e

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestACMEPebbleAccountKeyRollover rolls the ACME account key over through
// the API (POST /api/v1/acme_account/rollover) against Pebble: the account
// keeps its URL, the key file holds the new key, a certificate ordered
// afterwards is issued (signed with the new key) and served, and a retry
// that names the previous key is refused instead of rolling over again.
func TestACMEPebbleAccountKeyRollover(t *testing.T) {
	p := newPebble(t, 0)
	keyFile := filepath.Join(t.TempDir(), "acme-account.key")
	key, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := certs.EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	env, logs := startACMEEnv(t, p, func(o *testenv.Options) {
		o.ACME.AccountKey, o.ACME.AccountKeyFile = key, keyFile
	})
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "rollover.test", "hello after the rollover", map[string]any{"always_use_https": true})
	order := func(host string) *model.Certificate {
		t.Helper()
		var created model.Certificate
		env.Call("POST", "/api/v1/zones/"+zone.ID+"/certificates", map[string]any{"type": "managed", "hostnames": []string{host}}, &created)
		cert := waitACMECert(t, env, zone.ID, []string{host}, created.ID)
		checkServed(t, env, host, p.roots(t), cert.SHA256)
		return cert
	}
	order("www.rollover.test")

	var acct struct {
		AccountURL    string `json:"account_url"`
		KeyType       string `json:"key_type"`
		KeyThumbprint string `json:"key_thumbprint"`
		Rollover      bool   `json:"rollover_available"`
		Pending       bool   `json:"pending"`
	}
	env.Call("GET", "/api/v1/acme_account", nil, &acct)
	oldTP, _ := acme.JWKThumbprint(key.Public())
	if acct.AccountURL == "" || acct.KeyThumbprint != oldTP || !acct.Rollover || acct.Pending || acct.KeyType != "ecdsa-p256" {
		t.Fatalf("account %+v", acct)
	}
	var res struct {
		Outcome               string   `json:"outcome"`
		AccountURL            string   `json:"account_url"`
		KeyThumbprint         string   `json:"key_thumbprint"`
		PreviousKeyThumbprint string   `json:"previous_key_thumbprint"`
		Warnings              []string `json:"warnings"`
	}
	env.Call("POST", "/api/v1/acme_account/rollover", map[string]string{"expect_key_thumbprint": oldTP}, &res)
	if res.Outcome != "rolled_over" || res.AccountURL != acct.AccountURL || res.PreviousKeyThumbprint != oldTP || res.KeyThumbprint == oldTP {
		t.Fatalf("rollover %+v", res)
	}
	b, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := certs.ParseKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	if tp, _ := acme.JWKThumbprint(newKey.Public()); tp != res.KeyThumbprint {
		t.Fatal("the key file does not hold the new key")
	}
	if fi, err := os.Stat(keyFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, %v", fi.Mode(), err)
	}
	if _, err := os.Stat(keyFile + ".pending"); err == nil {
		t.Fatal("pending file left")
	}
	// The retry of the same request does not roll over again.
	r := env.Do("POST", "/api/v1/acme_account/rollover", map[string]string{"expect_key_thumbprint": oldTP})
	if r.Status != http.StatusConflict || !strings.Contains(string(r.Body), "acme_key_changed") || !strings.Contains(string(r.Body), res.KeyThumbprint) {
		t.Fatalf("retry: %d %s", r.Status, r.Body)
	}
	// Issuance goes on with the new key, on the same account.
	order("rollover.test")
	env.Call("GET", "/api/v1/acme_account", nil, &acct)
	if acct.AccountURL != res.AccountURL || acct.KeyThumbprint != res.KeyThumbprint {
		t.Fatalf("account after the rollover %+v", acct)
	}
	if n := logs.count("acme: registered account"); n > 1 {
		t.Errorf("%d account registrations, want at most 1", n)
	}
}
