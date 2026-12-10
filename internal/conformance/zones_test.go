package conformance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
)

// corpusRequest is a request of internal/compile/managed/testdata/corpus.json.
type corpusRequest struct {
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

func loadCorpus(t *testing.T) (attacks, benign []corpusRequest) {
	t.Helper()
	b, err := os.ReadFile("../compile/managed/testdata/corpus.json")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Attacks []corpusRequest `json:"attacks"`
		Benign  []corpusRequest `json:"benign"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Attacks) == 0 || len(c.Benign) == 0 {
		t.Fatal("empty corpus")
	}
	return c.Attacks, c.Benign
}

func testCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "clients"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func dur(d time.Duration) model.Duration { return model.Duration(d) }

// edgeViews builds cfg with the edge security and cache runtimes and fails
// on any warning (a broken phase, a rule or managed ruleset that does not
// compile, an unusable verifier, a skipped purge).
func edgeViews(t *testing.T, c *cp, cfg *edgeconfig.Config) (*security.View, *cache.View) {
	t.Helper()
	sv, err := security.NewRuntime(security.Options{Logger: quietLogger(), Now: c.clock.Now}).Build(cfg)
	if err != nil {
		t.Fatalf("security Build: %v", err)
	}
	if w := sv.Warnings(); len(w) != 0 {
		t.Errorf("security warnings for config revision %d:\n%s", cfg.Rev, strings.Join(w, "\n"))
	}
	cv, err := cache.NewRuntime(cache.Options{Logger: quietLogger(), Now: c.clock.Now}).Build(cfg)
	if err != nil {
		t.Fatalf("cache Build: %v", err)
	}
	if w := cv.Warnings(); len(w) != 0 {
		t.Errorf("cache warnings for config revision %d:\n%s", cfg.Rev, strings.Join(w, "\n"))
	}
	return sv, cv
}

// Zones configured through the control plane, with every feature in use,
// build at the edge without warnings or broken phases, and behave as
// configured.
func TestCompiledZonesBuildAtEdge(t *testing.T) {
	ctx := context.Background()
	c := newCP(t)
	svc := c.svc

	// A zone using every security, access and cache feature.
	st := model.DefaultZoneSettings()
	st.Security = model.SecuritySettings{
		FailMode: model.FailClosed,
		Bot:      model.BotSettings{Mode: model.BotChallenge, Threshold: 10},
		WAF:      model.WAFSettings{Mode: model.WAFBlock, Paranoia: 4, Disabled: model.NewRuleIDs("scanner-empty-user-agent", "sensitive-dumps")},
	}
	st.Cache = model.CacheSettings{Enabled: true, QueryString: model.CacheQuerySort, StaleWhileRevalidate: dur(time.Minute), StaleIfError: dur(time.Hour)}
	full := c.zone(t, "full.example", &st)
	if _, err := svc.CreateList(ctx, &model.List{Name: "office", Kind: model.ListKindIP, Items: []string{"192.0.2.0/24", "2001:db8::/32"}}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateList(ctx, &model.List{Name: "bad_agents", Kind: model.ListKindString, Items: []string{"evilbot"}}, false); err != nil {
		t.Fatal(err)
	}
	ed := edSigner(t, "k1", true)
	if _, err := svc.PutAccessConfig(ctx, full.ID, &model.AccessConfig{
		JWT:       []model.JWTValidator{{Name: "sso", Issuer: "https://idp.example.com", Audiences: []string{"app"}, JWKS: jwks(ed.jwk), Cookie: "session"}},
		ClientCAs: testCA(t),
	}, 0); err != nil {
		t.Fatal(err)
	}
	exp := c.clock.Now().Add(24 * time.Hour)
	tok, secret, _, err := svc.CreateServiceToken(ctx, full.ID, control.ServiceTokenRequest{Name: "ci", ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	put := func(z *model.Zone, phase string, rules ...model.Rule) {
		t.Helper()
		res, err := svc.PutRuleset(ctx, z.ID, phase, rules, 0, false)
		if err != nil {
			t.Fatalf("PutRuleset %s: %v", phase, err)
		}
		for _, w := range res.Warnings {
			if w.Kind == compile.FindingNoAccess || w.Kind == compile.FindingNoClientCAs {
				t.Errorf("unexpected access warning: %+v", w)
			}
		}
	}
	r := func(id, expr, action string, p *model.RuleParams) model.Rule {
		return model.Rule{ID: id, Expression: expr, Action: action, Params: p}
	}
	put(full, policy.PhaseAccess,
		r("api-auth", `http.path starts_with "/api/" and not auth.valid`, "block", &model.RuleParams{Status: 401}),
		r("admin-mtls", `http.path starts_with "/admin/" and not tls.client.verified`, "block", nil),
		r("office", `ip.src in $office`, "skip", &model.RuleParams{Phases: []string{policy.PhaseRateLimit}}),
	)
	put(full, policy.PhaseFirewall,
		r("agents", `lower(http.user_agent) in $bad_agents`, "block", nil),
		r("geo-log", `ip.src.country == "XX"`, "log", nil),
	)
	put(full, policy.PhaseFirewallManaged,
		r("health-skip", `http.path == "/healthz"`, "skip", &model.RuleParams{Phases: []string{policy.PhaseRateLimit}}),
		r("waf-log", `http.request.headers["x-debug"] == "1"`, "log", nil),
	)
	put(full, policy.PhaseRateLimit,
		r("login", `http.path == "/login" and http.method == "POST"`, "rate_limit", &model.RuleParams{RateLimit: &model.RateLimitParams{
			Characteristics: []string{"ip.src", `http.request.headers["x-api-key"]`, "auth.subject"},
			Period:          dur(time.Minute), Requests: 10, Mitigation: "challenge", Timeout: dur(time.Minute),
		}}),
	)
	put(full, policy.PhaseCache,
		r("static", `http.path ends_with ".css"`, "cache", &model.RuleParams{Cache: &model.CacheParams{EdgeTTL: dur(time.Hour), BrowserTTL: dur(time.Minute), IgnoreQuery: true}}),
		r("api-bypass", `http.path starts_with "/api/"`, "cache", &model.RuleParams{Cache: &model.CacheParams{Bypass: true}}),
	)
	for _, req := range []control.PurgeRequest{
		{URLs: []string{"https://full.example/a?b=1", "full.example/r?to=https://x.test/"}},
		{Prefixes: []string{"full.example/static/"}},
		{Tags: []string{"Product-1"}},
		{Hosts: []string{"full.example"}},
		{PurgeEverything: true},
		{URLs: []string{"https://full.example/after-everything"}},
	} {
		if _, _, err := svc.PurgeCache(ctx, full.ID, req); err != nil {
			t.Fatalf("PurgeCache %+v: %v", req, err)
		}
		c.clock.Advance(time.Second)
	}

	// A zone with the default WAF (block at paranoia 1), nothing else.
	wst := model.DefaultZoneSettings()
	wst.Security.WAF = model.WAFSettings{Mode: model.WAFBlock, Paranoia: 1}
	waf := c.zone(t, "waf.example", &wst)

	// A zone with the WAF at paranoia 4 and firewall_managed rules up to
	// the tenant phase cost limit: the managed rules are accounted apart,
	// so they take none of it.
	nst := model.DefaultZoneSettings()
	nst.Security.WAF = model.WAFSettings{Mode: model.WAFLog, Paranoia: 4}
	near := c.zone(t, "near-limit.example", &nst)
	// Body regexes of about 100k cost units each.
	expr := `http.request.body matches "a.*b.*c"`
	prog, err := policy.Compile(expr, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := compile.ReservedPhaseCost(policy.PhaseFirewallManaged)
	if err != nil {
		t.Fatal(err)
	}
	n := (policy.MaxPhaseCost - reserved) / prog.Cost()
	heavy := func(n int) []model.Rule {
		out := make([]model.Rule, n)
		for i := range out {
			out[i] = r(fmt.Sprintf("heavy-%d", i), expr, "log", nil)
		}
		return out
	}
	if _, err := svc.PutRuleset(ctx, near.ID, policy.PhaseFirewallManaged, heavy(n+1), 0, false); err == nil {
		t.Fatalf("the control plane accepted %d rules over the phase cost limit", n+1)
	}
	res, err := svc.PutRuleset(ctx, near.ID, policy.PhaseFirewallManaged, heavy(n), 0, false)
	if err != nil {
		t.Fatalf("near-limit ruleset: %v", err)
	}
	if res.PhaseCost > policy.MaxPhaseCost || res.PhaseCost < policy.MaxPhaseCost-prog.Cost()-reserved {
		t.Errorf("phase_cost = %d; want just under %d", res.PhaseCost, policy.MaxPhaseCost)
	}

	cfg := c.published(t)
	sv, cv := edgeViews(t, c, cfg)
	fz := zoneOf(t, cfg, "full.example")
	if fz.Access == nil || fz.Policy == nil || fz.Cache == nil || len(fz.Cache.Purges) == 0 || fz.Cache.PurgedBefore.IsZero() {
		t.Fatalf("full.example is missing features: %+v", fz)
	}

	// The edge accounts the phase as the control plane does, but a rule
	// over the tenant limit (as stored under earlier limits) does not
	// break the phase: the edge builds it, and its budget stops such rules
	// on inputs too long for it.
	broken := *cfg
	broken.Zones = append([]edgeconfig.Zone(nil), cfg.Zones...)
	for i := range broken.Zones {
		if broken.Zones[i].Name != "near-limit.example" {
			continue
		}
		pol := *broken.Zones[i].Policy
		pol.Phases = append([]edgeconfig.Phase(nil), pol.Phases...)
		for j := range pol.Phases {
			if pol.Phases[j].Name == policy.PhaseFirewallManaged {
				ph := pol.Phases[j]
				ph.Rules = append(append([]edgeconfig.Rule(nil), ph.Rules...), edgeconfig.Rule{ID: "one-more", Expression: expr, Action: "log"})
				pol.Phases[j] = ph
			}
		}
		broken.Zones[i].Policy = &pol
	}
	bv, err := security.NewRuntime(security.Options{Logger: quietLogger()}).Build(&broken)
	if err != nil {
		t.Fatal(err)
	}
	// The phase is reported (review finding costfix-4), not broken: its
	// rules keep running.
	if w := bv.Warnings(); len(w) != 1 || !strings.HasPrefix(w[0], "zone near-limit.example: phase firewall_managed: its rules cost ") ||
		!strings.Contains(w[0], fmt.Sprintf("over the evaluation budget of %d", policy.MaxPhaseCost)) {
		t.Errorf("one rule over the control plane's limit: edge warnings %q, want one reporting the phase over the evaluation budget", w)
	}

	// full.example behaves as configured.
	h := sv.Security(sv.CachePhase(cv.Stage(&origin{})))
	browser := map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}
	cases := []struct {
		name    string
		target  string
		headers map[string]string
		want    int
	}{
		{"public page", "/index.html", nil, http.StatusOK},
		{"api without credentials", "/api/v1/me", nil, http.StatusUnauthorized},
		{"api with a service token", "/api/v1/me", map[string]string{access.HeaderClientID: tok.ID, access.HeaderClientSecret: secret}, http.StatusOK},
		{"api with a JWT", "/api/v1/me", map[string]string{"Authorization": "Bearer " + ed.token("https://idp.example.com", "app", "u1", c.clock.Now())}, http.StatusOK},
		{"admin without a client certificate", "/admin/", nil, http.StatusForbidden},
		{"WAF at paranoia 4", "/search?q=a%3Cb", nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		hdr := map[string]string{}
		for k, v := range browser {
			hdr[k] = v
		}
		for k, v := range tc.headers {
			hdr[k] = v
		}
		rec := serve(h, cfg, fz, newRequest(http.MethodGet, "full.example", tc.target, "", hdr))
		if rec.Code != tc.want {
			t.Errorf("full.example %s (%s): %d, want %d; body %.200s", tc.name, tc.target, rec.Code, tc.want, rec.Body.String())
		}
	}

	// The managed WAF at its default level, run by the edge on the request
	// corpus of internal/compile/managed: every attack is blocked, no
	// benign request is.
	wz := zoneOf(t, cfg, waf.Name)
	attacks, benign := loadCorpus(t)
	o := &origin{}
	wh := sv.Security(sv.CachePhase(o))
	run := func(q corpusRequest) int {
		method := q.Method
		if method == "" {
			method = http.MethodGet
		}
		return serve(wh, cfg, wz, newRequest(method, waf.Name, q.URI, q.Body, q.Headers)).Code
	}
	for _, q := range attacks {
		if code := run(q); code != http.StatusForbidden {
			t.Errorf("attack %s %s (headers %v, body %q): %d, want 403", q.Method, q.URI, q.Headers, q.Body, code)
		}
	}
	if o.count() != 0 {
		t.Errorf("%d attacks reached the origin", o.count())
	}
	for _, q := range benign {
		if code := run(q); code != http.StatusOK {
			t.Errorf("benign %s %s (headers %v, body %q): %d, want 200", q.Method, q.URI, q.Headers, q.Body, code)
		}
	}
	if o.count() != len(benign) {
		t.Errorf("%d of %d benign requests reached the origin", o.count(), len(benign))
	}
}
