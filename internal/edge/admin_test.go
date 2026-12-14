package edge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const adminToken = "admin-token-0123456789abcdef"

func admin(h http.Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://127.0.0.1"+path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestAdminEndpointsAndToken(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{AdminToken: adminToken + "\n"}) // as read from a file
	h := e.AdminHandler()

	if rec := admin(h, "/livez", ""); rec.Code != http.StatusOK {
		t.Fatalf("/livez = %d", rec.Code)
	}
	rec := admin(h, "/readyz", "")
	var rz struct {
		Ready  bool   `json:"ready"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rz); err != nil || rec.Code != http.StatusServiceUnavailable || rz.Ready || rz.Reason != "no configuration loaded" {
		t.Fatalf("/readyz before load = %d %s (%v)", rec.Code, rec.Body, err)
	}
	if rec := admin(h, "/debug/config", adminToken); rec.Code != http.StatusNotFound {
		t.Fatalf("/debug/config before load = %d", rec.Code)
	}

	mustLoad(t, e, testConfig(t, 7, origin.URL))
	rec = admin(h, "/readyz", "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "listeners not open") {
		t.Fatalf("/readyz without listeners = %d %s", rec.Code, rec.Body)
	}
	e.serving.Store(true)
	if rec := admin(h, "/readyz", ""); rec.Code != http.StatusOK {
		t.Fatalf("/readyz serving = %d %s", rec.Code, rec.Body)
	}
	e.serving.Store(false)

	// Token protection: /status and /debug/* only.
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/status", "", http.StatusUnauthorized},
		{"/status", "wrong", http.StatusUnauthorized},
		{"/status", adminToken + "x", http.StatusUnauthorized},
		{"/status", adminToken, http.StatusOK},
		{"/debug/config", "", http.StatusUnauthorized},
		{"/debug/config", adminToken, http.StatusOK},
		{"/debug/pprof/", "", http.StatusUnauthorized},
		{"/debug/pprof/", adminToken, http.StatusNotFound},
		{"/metrics", "", http.StatusOK},
		{"/livez", "", http.StatusOK},
		{"/nope", "", http.StatusNotFound},
	} {
		rec := admin(h, tc.path, tc.token)
		if rec.Code != tc.want {
			t.Errorf("GET %s (token %q) = %d, want %d", tc.path, tc.token, rec.Code, tc.want)
		}
		if rec.Code == http.StatusUnauthorized && !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("GET %s: 401 without a Bearer challenge", tc.path)
		}
	}
	// Basic auth or a bare token is not a bearer token.
	r := httptest.NewRequest("GET", "/status", nil)
	r.Header.Set("Authorization", adminToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("bare token accepted: %d", w.Code)
	}
	if e.o.AdminToken != "" {
		t.Fatal("the admin token is kept in clear")
	}

	// /status: Status without the summary, plus the operator's extras.
	do(e.Handler(), "GET", "http://"+testHost+"/")
	rec = admin(h, "/status", adminToken)
	var st AdminStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Applied.Rev != 7 || st.EdgeID != "edge-1" || st.Summary != nil || st.Watchdog.State != "watching" || st.Proxy.Requests != 1 || st.Gate.Requests != 1 {
		t.Fatalf("/status = %s", rec.Body)
	}
	if rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", rec.Header())
	}
}

// Without the token, no admin endpoint publishes the Go toolchain version
// (runtime.Version): a caller must not pick known toolchain bugs from it.
// Only token-protected reports (/status, /debug/*) may carry it.
func TestAdminDoesNotRevealTheToolchain(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{AdminToken: adminToken})
	mustLoad(t, e, testConfig(t, 7, origin.URL))
	h := e.AdminHandler()
	ver := runtime.Version()
	for _, path := range []string{"/livez", "/readyz", "/metrics", "/status", "/debug/config", "/debug/pprof/", "/nope"} {
		rec := admin(h, path, "")
		if strings.Contains(rec.Body.String(), ver) {
			t.Errorf("GET %s without the token reveals %s: %s", path, ver, rec.Body)
		}
		for k, vv := range rec.Header() {
			if strings.Contains(strings.Join(vv, " "), ver) {
				t.Errorf("GET %s without the token: header %s reveals %s", path, k, ver)
			}
		}
	}
}

func TestAdminWithoutTokenIsOpen(t *testing.T) {
	e := newTestEdge(t, Options{})
	if rec := admin(e.AdminHandler(), "/status", ""); rec.Code != http.StatusOK {
		t.Fatalf("/status = %d", rec.Code)
	}
}

func TestAdminMetrics(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	src := &contactSource{}
	src.setContact(clock.Now())
	e := newTestEdge(t, Options{Source: src, Now: clock.Now})
	mustLoad(t, e, testConfig(t, 7, origin.URL))
	_ = e.Load(testConfig(t, 8, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) }))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	clock.Advance(90 * time.Second)

	body := admin(e.AdminHandler(), "/metrics", "").Body.String()
	for _, want := range []string{
		"\nedge_config_rev 7\n",
		"\nedge_config_age_seconds 90\n",
		"\nedge_last_contact_age_seconds 90\n",
		"\nedge_alarms 0\n",
		"\nedge_rejects_total 1\n",
		"\nedge_reverts_total 0\n",
		"\nedge_watchdog_state 1\n",
		"\nedge_ready 0\n",
		"\nedge_proxy_requests_total 1\n",
		"# TYPE edge_proxy_requests_total counter",
		"# TYPE edge_config_rev gauge",
		"edge_requests_total{", // the collector's metrics
		"\nedge_dns_steering_feed_seq 0\n",
		"\nedge_security_fail_closed_total 0\n",
		"\nedge_cache_hits_total 0\n",
		"\nedge_dns_answered_total 0\n",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics lacks %q", want)
		}
	}
	if err := e.reg.Err(); err != nil {
		t.Fatalf("registry error: %v", err)
	}
}

func TestAdminRedaction(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "edge-ca")
	clock := newClock()
	now := clock.Now()
	cert := ca.edgeCert(t, "c-www", []string{testHost}, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	const (
		challengeKeyB64 = "c2VjcmV0LWNoYWxsZW5nZS1rZXktMDEyMzQ1Njc4OWFi"
		keyAuth         = "acme-token.key-authorization-thumbprint-secret"
	)
	tunnelSecretHash := hashHex("tunnel-secret")
	serviceTokenHash := hashHex("service-token-secret")
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Certs = []edgeconfig.Cert{cert}
		c.Tunnels = []edgeconfig.Tunnel{{ID: "t1", Name: "office", SecretSHA256: tunnelSecretHash}}
		c.HTTPChallenges = []edgeconfig.HTTPChallenge{{Host: testHost, Token: "acme-token", KeyAuth: keyAuth}}
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKeyB64, Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "r1", Expression: `http.request.uri.path eq "/blocked"`, Action: "block"},
		}}}}
		c.Zones[0].Access = &edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "st1", Name: "ci", SecretSHA256: serviceTokenHash}}}
	})
	e := newTestEdge(t, Options{Now: clock.Now, AdminToken: adminToken})
	mustLoad(t, e, cfg)

	secrets := []string{challengeKeyB64, keyAuth, tunnelSecretHash, serviceTokenHash, adminToken}
	for _, line := range strings.Split(cert.KeyPEM, "\n") {
		if len(line) > 20 && !strings.HasPrefix(line, "-----") {
			secrets = append(secrets, line)
		}
	}
	statusJSON, err := json.Marshal(e.Status())
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{
		"/debug/config": admin(e.AdminHandler(), "/debug/config", adminToken).Body.String(),
		"/status":       admin(e.AdminHandler(), "/status", adminToken).Body.String(),
		"/metrics":      admin(e.AdminHandler(), "/metrics", "").Body.String(),
		"Status()":      string(statusJSON),
	}
	for name, out := range outputs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s leaks a secret (%.12s…)", name, s)
			}
		}
	}

	// What /debug/config does carry.
	var dc configSummary
	if err := json.Unmarshal([]byte(outputs["/debug/config"]), &dc); err != nil {
		t.Fatal(err)
	}
	if dc.Rev != 1 || dc.Epoch != testEpoch || dc.Digest != cfg.Digest || len(dc.Zones) != 1 || dc.Zones[0].Name != testZoneName ||
		len(dc.Zones[0].Hosts) != 1 || dc.Zones[0].Hosts[0] != testHost || dc.Sections["certs"] != 1 || len(dc.Certs) != 1 ||
		dc.Certs[0].ID != "c-www" || len(dc.Tunnels) != 1 || dc.Tunnels[0].Name != "office" || !dc.Zones[0].Access {
		t.Fatalf("/debug/config = %s", outputs["/debug/config"])
	}
	if strings.Contains(outputs["/debug/config"], "IN A") || strings.Contains(outputs["/debug/config"], "192.0.2.10") {
		t.Fatal("/debug/config carries record data")
	}
}
