package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

func cryptoItem(rep *control.CryptoReport, name string) (control.CryptoItem, bool) {
	for _, it := range rep.Items {
		if it.Name == name {
			return it, true
		}
	}
	return control.CryptoItem{}, false
}

// TestCryptoRoutePermissions: GET /api/v1/crypto is a global read; the
// fleet and admin-token items are only in the report for the admin role.
// Zone-scoped tokens are refused (the report covers every tenant).
func TestCryptoRoutePermissions(t *testing.T) {
	e := newAuthEnv(t)
	fleetItems := []string{"node_tokens", "admin_tokens"}
	for _, c := range []struct {
		secret string
		status int
		fleet  bool
	}{
		{sV2Admin, http.StatusOK, true},
		{testToken, http.StatusOK, true},
		{sOper, http.StatusOK, false},
		{sApprove, http.StatusOK, false},
		{sViewer, http.StatusOK, false},
		{sScoped, http.StatusForbidden, false},
		{sEditor, http.StatusForbidden, false},
	} {
		r := e.as(t, c.secret, "GET", "/api/v1/crypto", nil).want(t, c.status)
		if c.status != http.StatusOK {
			continue
		}
		var rep control.CryptoReport
		r.decode(t, &rep)
		for _, n := range fleetItems {
			if _, ok := cryptoItem(&rep, n); ok != c.fleet {
				t.Errorf("%s: item %s present %v, want %v", c.secret, n, ok, c.fleet)
			}
		}
	}
	e.doAuth(t, "", "GET", "/api/v1/crypto", nil).want(t, http.StatusUnauthorized)
	e.as(t, sV2Admin, "HEAD", "/api/v1/crypto", nil).want(t, http.StatusOK)
	e.as(t, sV2Admin, "POST", "/api/v1/crypto", nil).want(t, http.StatusMethodNotAllowed)
	if rule, ok := routePermissions["GET /api/v1/crypto"]; !ok || rule != globalRead {
		t.Errorf("permission rule = %+v (present %v)", rule, ok)
	}
}

// TestCryptoRoute: the live report with the API's key-exchange monitor
// and token inventory; not cached.
func TestCryptoRoute(t *testing.T) {
	e := newAPI(t)
	dir := t.TempDir()
	v2 := writeTokenFile(t, filepath.Join(dir, "v2"),
		tokDef{name: "admin", secret: sV2Admin, role: RoleAdmin},
		tokDef{name: "viewer", secret: sViewer, role: RoleViewer, expires: time.Now().Add(48 * time.Hour)})
	legacy := filepath.Join(dir, "legacy")
	if err := os.WriteFile(legacy, []byte("legacy-admin-token-0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewTokenStore([]string{v2, legacy}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	mon := tlskex.NewMonitor(nil)
	mon.Record(tlskex.PathControlServer, tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768})
	mon.Record(tlskex.PathControlServer, tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519})
	mon.SetSelfTest(nil)
	api := e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store, TLSKex: mon})

	r := api.as(t, sV2Admin, "GET", "/api/v1/crypto", nil).want(t, http.StatusOK)
	if cc := r.header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	var rep control.CryptoReport
	r.decode(t, &rep)
	if rep.Source != control.CryptoSourceLive || rep.Format != control.CryptoReportFormat {
		t.Errorf("source %q format %d", rep.Source, rep.Format)
	}
	if it, _ := cryptoItem(&rep, "kex:control_server"); it.Count != 2 || it.Counts["X25519MLKEM768"] != 1 || it.Quantum != control.QuantumClassical {
		t.Errorf("kex:control_server = %+v", it)
	}
	if it, _ := cryptoItem(&rep, "kex_self_test"); it.Status != control.CryptoOK {
		t.Errorf("kex_self_test = %+v", it)
	}
	at, _ := cryptoItem(&rep, "admin_tokens")
	if at.Count != 4 || at.Counts["admin"] != 3 || at.Counts["viewer"] != 1 || at.Status != control.CryptoWarn ||
		!strings.Contains(at.Reason, "2 legacy tokens") || !strings.Contains(at.Reason, "1 tokens expire within 7 days") {
		t.Errorf("admin_tokens = %+v", at)
	}
	if it, _ := cryptoItem(&rep, "dev_ca"); it.Status != control.CryptoOK || it.Algorithm != "ECDSA" {
		t.Errorf("dev_ca = %+v", it)
	}

	none := e.withOptions(t, Options{Tokens: []string{testToken}})
	none.do(t, "GET", "/api/v1/crypto", nil).want(t, http.StatusOK).decode(t, &rep)
	if _, ok := cryptoItem(&rep, "kex_self_test"); ok || !slices.ContainsFunc(rep.Notes, func(n string) bool { return strings.Contains(n, "key-exchange monitor") }) {
		t.Errorf("without a monitor: notes %q", rep.Notes)
	}
}

func TestCryptoKexConversion(t *testing.T) {
	r := tlskex.Report{
		SelfTest: tlskex.SelfTestReport{Ran: true, Error: fmt.Errorf("self-test: %w", tlskex.ErrDefaultClassical).Error()},
		Paths: map[tlskex.Path]tlskex.PathReport{
			tlskex.PathACME: {Total: 9, Hybrid: 3, Counts: map[string]uint64{
				"X25519MLKEM768": 1, "SecP256r1MLKEM768": 1, "SecP384r1MLKEM1024": 1,
				"X25519": 1, "P256": 1, "tls12": 1, "other": 1, "unknown": 1, "plaintext": 1,
			}, Last: tlskex.Result{Label: "other"}},
			tlskex.PathControlServer: {Total: 1, Hybrid: 1, Counts: map[string]uint64{"X25519MLKEM768": 1}},
		},
	}
	k := CryptoKex(r)
	if !k.SelfTest.Ran || k.SelfTest.OK || !k.SelfTest.DefaultsClassical {
		t.Errorf("self-test = %+v", k.SelfTest)
	}
	if len(k.Paths) != 2 || k.Paths[0].Path != "control_server" || k.Paths[1].Path != "acme" {
		t.Fatalf("paths = %+v (want tlskex.Paths order)", k.Paths)
	}
	if p := k.Paths[1]; p.Hybrid != 3 || p.Classical != 3 || p.Other != 2 || p.Plaintext != 1 || p.Total != 9 || p.Last != "other" {
		t.Errorf("acme = %+v", p)
	}
	r.SelfTest.Error = errors.New("handshake failed").Error()
	if CryptoKex(r).SelfTest.DefaultsClassical {
		t.Error("another failure counts as DefaultsClassical")
	}
}

// TestCryptoRouteHasNoSecrets: credentials created through the API (and a
// node enrolled with a join token) appear in the report in no form, nor
// do their digests or the admin tokens.
func TestCryptoRouteHasNoSecrets(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "s.test")
	var tun struct {
		TunnelSecret string `json:"tunnel_secret"`
	}
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "t1"}).want(t, http.StatusCreated).decode(t, &tun)
	var st struct {
		ClientSecret string `json:"client_secret"`
	}
	e.do(t, "POST", "/api/v1/zones/"+z.ID+"/service_tokens", map[string]any{"name": "svc"}).want(t, http.StatusCreated).decode(t, &st)
	var jt struct {
		Token string `json:"token"`
	}
	e.do(t, "POST", "/api/v1/join_tokens", map[string]any{"max_uses": 2}).want(t, http.StatusCreated).decode(t, &jt)
	id, err := e.svc.Enroll(context.Background(), configsync.EnrollRequest{JoinToken: jt.Token, Name: "edge-a"}, "192.0.2.7")
	if err != nil {
		t.Fatal(err)
	}
	if tun.TunnelSecret == "" || st.ClientSecret == "" || jt.Token == "" || id.Token == "" {
		t.Fatalf("missing secrets: %q %q %q %q", tun.TunnelSecret, st.ClientSecret, jt.Token, id.Token)
	}
	body := e.do(t, "GET", "/api/v1/crypto", nil).want(t, http.StatusOK).body
	for name, s := range map[string]string{
		"tunnel secret": tun.TunnelSecret, "service token": st.ClientSecret, "join token": jt.Token,
		"node token": id.Token, "admin token": testToken,
	} {
		sum := sha256.Sum256([]byte(s))
		for _, form := range []string{s, hex.EncodeToString(sum[:]), strings.ToUpper(hex.EncodeToString(sum[:])),
			base64.StdEncoding.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(sum[:]),
			base64.RawURLEncoding.EncodeToString([]byte(s)), hex.EncodeToString([]byte(s))} {
			if bytes.Contains(body, []byte(form)) {
				t.Errorf("the report holds the %s (as %q)", name, form)
			}
		}
	}
	var rep control.CryptoReport
	e.do(t, "GET", "/api/v1/crypto", nil).decode(t, &rep)
	for _, n := range []string{"tunnel_auth", "service_tokens", "join_tokens", "node_tokens"} {
		if _, ok := cryptoItem(&rep, n); !ok {
			t.Errorf("no %s item", n)
		}
	}
}
