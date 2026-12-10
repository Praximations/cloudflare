package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// The TestACMEPebble* tests obtain certificates from Pebble, Let's
// Encrypt's ACME test server, through the platform's real ACME issuer: the
// control plane's certificate manager orders the certificate, Pebble
// validates http-01 by fetching the token from the edge's HTTP listener and
// dns-01 by asking the edge's authoritative DNS for the _acme-challenge
// TXT record (Pebble resolves every name through the edge's DNS, where
// proxied names point at the edge, 127.0.0.1), then the edge serves the
// certificate over HTTPS, chained to Pebble's root. Pebble rejects 5% of
// good nonces, reuses authorizations at random, finalizes orders
// asynchronously and forgets everything when restarted; the issuer has to
// cope. Covered: dns-01 (apex and wildcard), http-01 (a zone not delegated
// yet), a failed validation, renewal of short-lived certificates, a CA
// restart, and issuance on a staged rollout lane with two edges.
//
// They are skipped unless PLATFORM_PEBBLE names a Pebble binary, so the
// normal suite stays hermetic. Build one outside the repository, so that
// go.mod is not touched (Pebble v2.10.1 is the last release that builds
// with Go 1.24), then run the tests from the repository:
//
//	(cd "$(mktemp -d)" && GOTOOLCHAIN=local GOBIN=/tmp/pebble-bin GOFLAGS=-mod=mod \
//	  go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.10.1)
//	PLATFORM_PEBBLE=/tmp/pebble-bin/pebble go test -race -count=1 -run ACMEPebble ./internal/e2e/
//
// Each test starts its own Pebble on 127.0.0.1 with a listener certificate
// from a throwaway CA that only the issuer's HTTP client trusts
// (certs.NewACMEHTTPClient), with PEBBLE_VA_NOSLEEP=1 and
// PEBBLE_VA_ALWAYS_VALID=0.
const pebbleEnvVar = "PLATFORM_PEBBLE"

// acmeWait bounds the waits for issuance and renewal (Pebble answers in
// seconds; the bound only catches a hang).
const acmeWait = time.Minute

// TestACMEPebbleDNS01 activates a zone whose issuer is ACME: its automatic
// [apex, *.apex] certificate needs dns-01 (the wildcard), answered by the
// edge's DNS. The edge then serves it, chained to Pebble's root, and the
// challenge records are withdrawn.
func TestACMEPebbleDNS01(t *testing.T) {
	p := newPebble(t, 0)
	env, logs := startACMEEnv(t, p)
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "dns01.test", "hello over dns-01")
	var active model.Zone
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, &active)
	if active.Status != model.ZoneActive {
		t.Fatalf("zone status %q after activation", active.Status)
	}

	cert := waitACMECert(t, env, zone.ID, []string{"dns01.test", "*.dns01.test"}, "")
	roots := p.roots(t)
	for _, host := range []string{"www.dns01.test", "dns01.test"} {
		leaf := checkServed(t, env, host, roots, cert.SHA256)
		if host == "www.dns01.test" {
			if !leaf.NotAfter.Equal(cert.NotAfter) {
				t.Errorf("served NotAfter %v, stored %v", leaf.NotAfter, cert.NotAfter)
			}
		}
	}
	// Pebble does not check CAA, but Let's Encrypt does, at every name
	// and its parents: the platform's DNS must answer (no record is an
	// empty NOERROR); an error answer would block issuance.
	for _, name := range []string{"www.dns01.test", "dns01.test"} {
		if m := env.DNS(0).Query(name, dns.TypeCAA); m.Rcode != dns.RcodeSuccess {
			t.Errorf("CAA %s: %s, want NOERROR", name, dns.RcodeToString[m.Rcode])
		}
	}
	if got := logs.challenges("dns-01"); !containsAll(got, "dns01.test") {
		t.Errorf("dns-01 challenges presented for %v, want dns01.test", got)
	}
	if got := logs.challenges("http-01"); len(got) != 0 {
		t.Errorf("http-01 challenges presented for %v, want none (the wildcard needs dns-01)", got)
	}
	// The challenge material is withdrawn once the order is done.
	env.Eventually("the _acme-challenge TXT records are withdrawn", func() error {
		m := env.DNS(0).Query("_acme-challenge.dns01.test", dns.TypeTXT)
		if len(m.Answer) != 0 {
			return fmt.Errorf("still answered: %v", answers(m))
		}
		return nil
	})
}

// TestACMEPebbleHTTP01 orders a certificate for a host of a zone that is
// not delegated to the platform (pending): dns-01 cannot work for such a
// zone on the public internet, so the issuer must use http-01, answered by
// the edge's HTTP listener, over plain HTTP although the zone redirects
// every other request to HTTPS.
func TestACMEPebbleHTTP01(t *testing.T) {
	p := newPebble(t, 0)
	env, logs := startACMEEnv(t, p)
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "http01.test", "hello over http-01", map[string]any{"always_use_https": true})
	if zone.Status != model.ZonePending {
		t.Fatalf("zone status %q, want pending", zone.Status)
	}
	resp, err := env.HTTPClient(0).Get("http://www.http01.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("GET http://www.http01.test/: %d, want the HTTPS redirect", resp.StatusCode)
	}
	var created model.Certificate
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/certificates",
		map[string]any{"type": "managed", "hostnames": []string{"www.http01.test"}}, &created)
	if created.Issuer != "acme" {
		t.Fatalf("certificate issuer %q, want acme (the zone's cert_issuer)", created.Issuer)
	}

	cert := waitACMECert(t, env, zone.ID, []string{"www.http01.test"}, created.ID)
	checkServed(t, env, "www.http01.test", p.roots(t), cert.SHA256)
	if got := logs.challenges("http-01"); !containsAll(got, "www.http01.test") {
		t.Errorf("http-01 challenges presented for %v, want www.http01.test", got)
	}
	if got := logs.challenges("dns-01"); len(got) != 0 {
		t.Errorf("dns-01 challenges presented for %v in a zone that is not delegated, want none", got)
	}
	// The token is withdrawn once the order is done.
	env.Eventually("the http-01 challenge is withdrawn", func() error {
		return noChallenges(env)
	})
}

// TestACMEPebbleValidationFailure orders a certificate for a name that
// does not point at the edges (a DNS-only record): Pebble cannot fetch the
// http-01 token, the order fails, and the certificate manager records the
// CA's reason, schedules a retry with backoff and withdraws the challenge.
func TestACMEPebbleValidationFailure(t *testing.T) {
	p := newPebble(t, 0)
	env, _ := startACMEEnv(t, p)
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "fail.test", "unused")
	// Nothing listens on 127.0.0.2 at the edge's HTTP port.
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "elsewhere", Type: "A", Content: "127.0.0.2"})
	env.WaitApplied(rev)
	var created model.Certificate
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/certificates",
		map[string]any{"type": "managed", "hostnames": []string{"elsewhere.fail.test"}}, &created)

	var c *model.Certificate
	deadline := time.Now().Add(acmeWait)
	for {
		c = getCert(t, env, zone.ID, created.ID)
		if c.Attempts > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no failed attempt recorded within %s: %+v", acmeWait, c)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c.Status != model.CertPending || c.Attempts != 1 {
		t.Errorf("status %s, attempts %d; want pending after one attempt", c.Status, c.Attempts)
	}
	if !strings.Contains(c.LastError, "validate http-01 challenge for elsewhere.fail.test") || !strings.Contains(c.LastError, "127.0.0.2") {
		t.Errorf("last error %q does not give the CA's reason", c.LastError)
	}
	if wait := time.Until(c.NextTry); wait < 50*time.Second || wait > 70*time.Second {
		t.Errorf("next try in %s, want about a minute (backoff)", wait)
	}
	env.Eventually("the failed challenge is withdrawn", func() error { return noChallenges(env) })
}

// TestACMEPebbleRenewal issues short-lived certificates (Pebble's validity
// period of 20s) and checks that the certificate manager renews before
// expiry and that the edge switches to the new certificate while the old
// one is still valid.
func TestACMEPebbleRenewal(t *testing.T) {
	const validity = 20 * time.Second
	p := newPebble(t, validity)
	env, _ := startACMEEnv(t, p)
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "renew.test", "hello renewed")
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, nil)
	first := waitACMECert(t, env, zone.ID, []string{"renew.test", "*.renew.test"}, "")
	if life := first.NotAfter.Sub(first.NotBefore); life > validity {
		t.Fatalf("certificate lifetime %s, want at most Pebble's %s", life, validity)
	}
	roots := p.roots(t)
	checkServed(t, env, "www.renew.test", roots, first.SHA256)

	var second *model.Certificate
	deadline := time.Now().Add(acmeWait)
	for {
		c := getCert(t, env, zone.ID, first.ID)
		if c.SHA256 != first.SHA256 && c.Status == model.CertActive {
			second = c
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not renewed within %s: status %s, attempts %d, last error %q", acmeWait, c.Status, c.Attempts, c.LastError)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !second.NotAfter.After(first.NotAfter) {
		t.Errorf("renewed NotAfter %v is not after the first one's %v", second.NotAfter, first.NotAfter)
	}
	env.WaitApplied(uint64(second.ModRev))
	checkServed(t, env, "www.renew.test", roots, second.SHA256)
	if now := time.Now(); !now.Before(first.NotAfter) {
		t.Errorf("the edge switched at %v, after the first certificate expired at %v", now, first.NotAfter)
	}
}

// TestACMEPebbleCARestart restarts Pebble between two issuances. The new
// Pebble has forgotten the account, the nonces and its root: the issuer
// must register again (it used to keep signing with the old account URL,
// so every later issuance and renewal failed with accountDoesNotExist
// until the control plane restarted), and the renewed certificate must
// chain to the new root.
func TestACMEPebbleCARestart(t *testing.T) {
	p := newPebble(t, 0)
	env, logs := startACMEEnv(t, p)
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "restart.test", "hello again")
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, nil)
	first := waitACMECert(t, env, zone.ID, []string{"restart.test", "*.restart.test"}, "")
	checkServed(t, env, "www.restart.test", p.roots(t), first.SHA256)

	p.restart(t)
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/certificates/"+first.ID+"/renew", nil, nil)
	var second *model.Certificate
	deadline := time.Now().Add(acmeWait)
	for {
		c := getCert(t, env, zone.ID, first.ID)
		if c.SHA256 != first.SHA256 && c.Status == model.CertActive {
			second = c
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not reissued after the CA restart within %s: status %s, attempts %d, last error %q", acmeWait, c.Status, c.Attempts, c.LastError)
		}
		time.Sleep(100 * time.Millisecond)
	}
	env.WaitApplied(uint64(second.ModRev))
	checkServed(t, env, "www.restart.test", p.roots(t), second.SHA256)
	if n := logs.count("acme: the CA no longer knows the account; registering it again"); n == 0 {
		t.Error("the issuer did not report registering its account again")
	}
}

// TestACMEPebbleStagedRollout issues the automatic [apex, *.apex]
// certificate on the normal (staged) rollout lane, scaled down to stageBake
// per stage, with two edges: challenge material rolls out in stages like
// any other change, and the solvers wait until every live edge serves it.
// Both challenges are published in one revision (certs.BatchSolver). It
// logs the time from activation until every edge serves the certificate,
// in rollouts: the activation's, the challenges' (queued behind it) and
// the certificate's. At the production default (2m per stage, three baked
// stages) each is at least 6 minutes; the challenges alone took longer
// than the certificate manager's former 10-minute bound on one issuance.
func TestACMEPebbleStagedRollout(t *testing.T) {
	const stageBake = time.Second
	p := newPebble(t, 0)
	env, logs := startACMEEnv(t, p, func(o *testenv.Options) {
		o.Edges = 2
		o.Lane = rollout.LaneNormal
		prev := o.Control
		o.Control = func(co *control.Options) {
			prev(co)
			// Both staged lanes: changes of SOA serials only (the zone
			// touched when a challenge is withdrawn) take the emergency one.
			plan := []rollout.Stage{
				{Name: "canary", Bake: stageBake},
				{Name: "10%", Percent: 10, Bake: stageBake},
				{Name: "50%", Percent: 50, Bake: stageBake},
				{Name: "100%", Percent: 100},
			}
			co.RolloutPlans = map[rollout.Lane][]rollout.Stage{rollout.LaneNormal: plan, rollout.LaneEmergency: plan}
		}
	})
	p.start(t, env.Edge(0).Addrs())

	zone := acmeZone(t, env, "staged.test", "hello in stages")
	start := time.Now()
	env.Call("POST", "/api/v1/zones/"+zone.ID+"/activate", nil, nil)
	cert := waitACMECert(t, env, zone.ID, []string{"staged.test", "*.staged.test"}, "")
	took := time.Since(start)
	for i := range 2 {
		checkServedBy(t, env, i, "www.staged.test", p.roots(t), cert.SHA256)
	}
	rollouts := float64(took) / float64(3*stageBake)
	t.Logf("activation to certificate on every edge took %s, %.1f staged rollouts of %s; at the default 2m bakes: about %s",
		took.Round(time.Millisecond), rollouts, 3*stageBake, time.Duration(rollouts*float64(6*time.Minute)).Round(time.Minute))
	if got := logs.challenges("dns-01"); len(got) != 2 {
		t.Errorf("dns-01 challenges presented for %v, want the apex and the wildcard", got)
	}
}

// ---- helpers ----------------------------------------------------------------

// acmeZone creates zone name with the ACME issuer (and the settings in
// extra), proxied apex and www records and routes to an origin answering
// body, and waits until the edge runs it.
func acmeZone(t *testing.T, env *testenv.Env, name, body string, extra ...map[string]any) *model.Zone {
	t.Helper()
	settings := map[string]any{"ssl_mode": "flexible", "cert_issuer": "acme"}
	for _, m := range extra {
		maps.Copy(settings, m)
	}
	zone, _ := env.CreateZone(name, settings)
	origin := env.Origin(text(body))
	env.CreateRecord(zone.ID, model.Record{Name: "@", Type: "A", Content: "192.0.2.10", Proxied: true})
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	pool, _ := env.CreatePool(model.Pool{Name: strings.ReplaceAll(name, ".", "-"), Origins: []model.Origin{origin.PoolOrigin("o1")}})
	env.CreateRoute(zone.ID, model.Route{Host: name, Pools: []string{pool.ID}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www." + name, Pools: []string{pool.ID}})
	env.WaitApplied(rev)
	return zone
}

// startACMEEnv starts a platform whose control plane has the ACME issuer
// pointed at p and whose edge addresses are 127.0.0.1, so that Pebble's
// validation reaches the edge for every proxied name. It returns the
// platform and its recorded logs.
func startACMEEnv(t *testing.T, p *pebble, mod ...func(*testenv.Options)) (*testenv.Env, *recordedLogs) {
	t.Helper()
	key, err := certs.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	logs := newRecordedLogs()
	o := testenv.Options{
		ACME: &assemble.ACMEConfig{
			DirectoryURL: p.dirURL,
			Email:        "ops@platform.test",
			AccountKey:   key,
			HTTPClient:   p.client,
		},
		Control: func(o *control.Options) {
			o.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{{IP: "127.0.0.1"}}
			o.CertLoopInterval = 200 * time.Millisecond
		},
		Logger: slog.New(logs),
	}
	for _, m := range mod {
		m(&o)
	}
	env := testenv.Start(t, o)
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("platform logs (most recent last):\n%s", logs.tail(400))
		}
	})
	return env, logs
}

// waitACMECert waits until the zone has an active ACME certificate for
// exactly names (certificate id, if not empty) and every edge runs the
// revision that stored it.
func waitACMECert(t *testing.T, env *testenv.Env, zoneID string, names []string, id string) *model.Certificate {
	t.Helper()
	deadline := time.Now().Add(acmeWait)
	for {
		var list struct {
			Items []*model.Certificate `json:"items"`
		}
		env.Call("GET", "/api/v1/zones/"+zoneID+"/certificates", nil, &list)
		var last string
		for _, c := range list.Items {
			if c.Issuer != "acme" || (id != "" && c.ID != id) || !sameNames(c.Hostnames, names) {
				continue
			}
			if c.Status == model.CertActive {
				env.WaitApplied(uint64(c.ModRev))
				return c
			}
			last = fmt.Sprintf("status %s, attempts %d, last error %q", c.Status, c.Attempts, c.LastError)
		}
		if time.Now().After(deadline) {
			t.Fatalf("no active ACME certificate for %v within %s (%s)", names, acmeWait, last)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// noChallenges reports an error while the control plane holds ACME
// challenge material.
func noChallenges(env *testenv.Env) error {
	var n int
	err := env.Control.Store.View(context.Background(), func(tx store.Tx) error {
		chs, err := store.List[*model.Challenge](tx, model.KindChallenge, "")
		n = len(chs)
		return err
	})
	if err == nil && n != 0 {
		err = fmt.Errorf("%d challenges remain", n)
	}
	return err
}

func getCert(t *testing.T, env *testenv.Env, zoneID, id string) *model.Certificate {
	t.Helper()
	var c model.Certificate
	env.Call("GET", "/api/v1/zones/"+zoneID+"/certificates/"+id, nil, &c)
	return &c
}

func sameNames(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	return containsAll(a, b...)
}

func containsAll(have []string, want ...string) bool {
	set := make(map[string]bool, len(have))
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

// checkServed fetches https://host/ from edge 0, trusting only roots
// (Pebble's root: the edge must send the intermediate), and checks that
// the edge presents the certificate with SHA-256 fingerprint sha and
// proxies to the origin. It returns the served leaf.
func checkServed(t *testing.T, env *testenv.Env, host string, roots *x509.CertPool, sha string) *x509.Certificate {
	t.Helper()
	return checkServedBy(t, env, 0, host, roots, sha)
}

// checkServedBy is checkServed through edge i.
func checkServedBy(t *testing.T, env *testenv.Env, i int, host string, roots *x509.CertPool, sha string) *x509.Certificate {
	t.Helper()
	addr := env.Edge(i).Addrs().HTTPS
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dialer.DialContext(ctx, "tcp", addr) },
		TLSClientConfig:   &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + host + "/")
	if err != nil {
		t.Fatalf("GET https://%s/ through the edge, trusting only Pebble's root: %v", host, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "hello") {
		t.Errorf("GET https://%s/: %d %q", host, resp.StatusCode, body)
	}
	leaf := resp.TLS.PeerCertificates[0]
	if got := certs.Fingerprint(leaf); got != sha {
		t.Fatalf("https://%s/: the edge serves the certificate %s (%v, not after %v), want %s", host, got, leaf.DNSNames, leaf.NotAfter, sha)
	}
	if n := len(resp.TLS.VerifiedChains); n == 0 || len(resp.TLS.VerifiedChains[0]) < 3 {
		t.Errorf("https://%s/: verified chains %d; want leaf, intermediate and Pebble's root", host, n)
	}
	return leaf
}

// ---- Pebble -----------------------------------------------------------------

// pebble is one Pebble process.
type pebble struct {
	bin      string
	dir      string // its configuration and listener certificate
	dirURL   string // ACME directory
	mgmtURL  string // management interface (roots, intermediates)
	client   *http.Client
	validity time.Duration
	listen   string // 127.0.0.1:port of the ACME API
	mgmt     string // 127.0.0.1:port of the management interface
	cfgFile  string // written by start
	dnsAddr  string // the resolver Pebble validates with (the edge's DNS)
	problems *problemCounter

	mu     sync.Mutex
	out    bytes.Buffer
	cmd    *exec.Cmd
	exited chan struct{}
}

// newPebble prepares a Pebble (skipping the test without PLATFORM_PEBBLE):
// a listener certificate from a throwaway CA, two free ports and an HTTP
// client trusting only that CA. validity, if not zero, is the validity
// period of the certificates it issues (whole seconds).
func newPebble(t *testing.T, validity time.Duration) *pebble {
	t.Helper()
	bin := os.Getenv(pebbleEnvVar)
	if bin == "" {
		t.Skipf("set %s to a Pebble binary to run (see acme_pebble_test.go)", pebbleEnvVar)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("%s: %v", pebbleEnvVar, err)
	}
	p := &pebble{bin: bin, dir: t.TempDir(), validity: validity}
	pool := writeListenerCert(t, p.dir)
	p.listen, p.mgmt = freeAddr(t), freeAddr(t)
	p.dirURL = "https://" + p.listen + "/dir"
	p.mgmtURL = "https://" + p.mgmt
	p.client = certs.NewACMEHTTPClient(pool)
	p.problems = &problemCounter{next: p.client.Transport}
	p.client.Transport = p.problems
	t.Cleanup(p.client.CloseIdleConnections)
	t.Cleanup(func() {
		// Evidence that the run exercised the issuer's nonce handling.
		t.Logf("pebble answered %d requests with badNonce; the issuer retried them", p.problems.badNonces.Load())
	})
	return p
}

// start runs Pebble, validating http-01 at the edge's HTTP port and
// resolving through the edge's DNS, and waits until its directory answers.
func (p *pebble) start(t *testing.T, edge assemble.ListenAddrs) {
	t.Helper()
	_, httpPort, err := net.SplitHostPort(edge.HTTP)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(httpPort)
	cfg := map[string]any{"pebble": map[string]any{
		"listenAddress":           p.listen,
		"managementListenAddress": p.mgmt,
		"certificate":             filepath.Join(p.dir, "cert.pem"),
		"privateKey":              filepath.Join(p.dir, "key.pem"),
		"httpPort":                port,
		"tlsPort":                 0, // tls-alpn-01 is not used
		"ocspResponderURL":        "",
		"retryAfter":              map[string]int{"authz": 1, "order": 1},
		"keyAlgorithm":            "ecdsa",
	}}
	if p.validity > 0 {
		cfg["pebble"].(map[string]any)["profiles"] = map[string]any{
			"default": map[string]any{"description": "short-lived", "validityPeriod": int(p.validity / time.Second)},
		}
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p.cfgFile = filepath.Join(p.dir, "pebble-config.json")
	if err := os.WriteFile(p.cfgFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	p.dnsAddr = edge.DNS
	p.run(t)
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			t.Logf("pebble output:\n%s", p.output())
		}
	})
}

// run starts the Pebble process and waits until its directory answers.
func (p *pebble) run(t *testing.T) {
	t.Helper()
	cmd := exec.Command(p.bin, "-config", p.cfgFile, "-dnsserver", p.dnsAddr)
	cmd.Dir = p.dir
	// No proxy or other inherited settings: only what Pebble reads. Pebble
	// keeps its default rejection of 5% of good nonces.
	cmd.Env = []string{"PEBBLE_VA_NOSLEEP=1", "PEBBLE_VA_ALWAYS_VALID=0"}
	w := &lockedWriter{mu: &p.mu, buf: &p.out}
	cmd.Stdout, cmd.Stderr = w, w
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pebble: %v", err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	p.mu.Lock()
	p.cmd, p.exited = cmd, exited
	p.mu.Unlock()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := p.client.Get(p.dirURL)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-exited:
			t.Fatalf("pebble exited at start (a port taken?):\n%s", p.output())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("pebble's directory %s did not answer: %v\n%s", p.dirURL, err, p.output())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// stop kills the Pebble process, if one runs, and waits for it to exit.
func (p *pebble) stop() {
	p.mu.Lock()
	cmd, exited := p.cmd, p.exited
	p.cmd = nil
	p.mu.Unlock()
	if cmd == nil {
		return
	}
	_ = cmd.Process.Kill()
	<-exited
}

// restart replaces the Pebble process by a new one on the same addresses:
// it has a new root and has forgotten every account, nonce and order. The
// issuer's idle connections to the old process are closed first, as a
// CA's load balancer would close them; only the CA's state is under test.
func (p *pebble) restart(t *testing.T) {
	t.Helper()
	p.stop()
	p.client.CloseIdleConnections()
	p.run(t)
}

func (p *pebble) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

// roots returns Pebble's issuing root (management interface /roots/0).
func (p *pebble) roots(t *testing.T) *x509.CertPool {
	t.Helper()
	resp, err := p.client.Get(p.mgmtURL + "/roots/0")
	if err != nil {
		t.Fatalf("pebble root: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pebble root: %d %v", resp.StatusCode, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		t.Fatalf("pebble root: no PEM certificate in %q", raw)
	}
	return pool
}

// writeListenerCert writes cert.pem and key.pem for 127.0.0.1 into dir,
// signed by a fresh CA, and returns a pool holding only that CA.
func writeListenerCert(t *testing.T, dir string) *x509.CertPool {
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
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := certs.EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

// freeAddr returns a 127.0.0.1 address with a port that was free a moment
// ago (Pebble takes fixed ports from its configuration).
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *lockedWriter) Write(b []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() > 4<<20 {
		return len(b), nil // bounded: Pebble logs every request
	}
	return w.buf.Write(b)
}

// problemCounter is the issuer's HTTP transport in these tests: it counts
// the badNonce problems the CA answers (the issuer must retry them).
type problemCounter struct {
	next      http.RoundTripper
	badNonces atomic.Int64
}

func (c *problemCounter) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.next.RoundTrip(r)
	if err != nil || resp.StatusCode != http.StatusBadRequest {
		return resp, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if err == nil && bytes.Contains(body, []byte("urn:ietf:params:acme:error:badNonce")) {
		c.badNonces.Add(1)
	}
	return resp, nil
}

func (c *problemCounter) CloseIdleConnections() {
	if ci, ok := c.next.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

// ---- logs -------------------------------------------------------------------

// recordedLogs is a slog.Handler that keeps the platform's log records,
// with their attributes flattened, so tests can see which challenges the
// ACME issuer presented. It is bounded and safe for concurrent use.
type recordedLogs struct {
	attrs []slog.Attr // of this handler (WithAttrs)
	root  *logStore
}

type logStore struct {
	mu      sync.Mutex
	records []loggedRecord
}

type loggedRecord struct {
	msg   string
	attrs map[string]string
	text  string
}

const maxLoggedRecords = 20000

func newRecordedLogs() *recordedLogs { return &recordedLogs{root: &logStore{}} }

func (h *recordedLogs) Enabled(context.Context, slog.Level) bool { return true }

func (h *recordedLogs) Handle(_ context.Context, r slog.Record) error {
	rec := loggedRecord{msg: r.Message, attrs: map[string]string{}}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %q", r.Time.Format("15:04:05.000"), r.Level, r.Message)
	add := func(a slog.Attr) bool {
		v := a.Value.Resolve().String()
		rec.attrs[a.Key] = v
		fmt.Fprintf(&b, " %s=%q", a.Key, v)
		return true
	}
	for _, a := range h.attrs {
		add(a)
	}
	r.Attrs(add)
	rec.text = b.String()
	s := h.root
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.records) >= maxLoggedRecords {
		s.records = append(s.records[:0], s.records[len(s.records)/2:]...)
	}
	s.records = append(s.records, rec)
	return nil
}

func (h *recordedLogs) WithAttrs(as []slog.Attr) slog.Handler {
	return &recordedLogs{attrs: append(append([]slog.Attr(nil), h.attrs...), as...), root: h.root}
}

func (h *recordedLogs) WithGroup(string) slog.Handler { return h } // groups are not used by the platform

// challenges returns the domains the ACME issuer presented challenges of
// type typ for.
func (h *recordedLogs) challenges(typ string) []string {
	s := h.root
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.records {
		if r.msg == "acme: presenting challenge" && r.attrs["challenge"] == typ {
			out = append(out, r.attrs["domain"])
		}
	}
	return out
}

// count returns how many records have message msg.
func (h *recordedLogs) count(msg string) int {
	s := h.root
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.records {
		if r.msg == msg {
			n++
		}
	}
	return n
}

// tail returns the last n log lines, without the API's access log (the
// tests poll the API).
func (h *recordedLogs) tail(n int) string {
	s := h.root
	s.mu.Lock()
	defer s.mu.Unlock()
	var recs []string
	for i := len(s.records) - 1; i >= 0 && len(recs) < n; i-- {
		if s.records[i].msg != "http request" {
			recs = append(recs, s.records[i].text)
		}
	}
	slices.Reverse(recs)
	return strings.Join(recs, "\n")
}
