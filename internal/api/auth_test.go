package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// withOptions serves the API of e's service and Hub with o (other
// options), on a new server; the copy shares e's store.
func (e *apiEnv) withOptions(t *testing.T, o Options) *apiEnv {
	t.Helper()
	o.Service, o.Hub = e.svc, e.hub
	if o.Logger == nil {
		o.Logger = quietLogger()
	}
	srv := httptest.NewServer(New(o))
	t.Cleanup(srv.Close)
	c := *e
	c.srv = srv
	return &c
}

// as sends a request with the bearer token secret.
func (e *apiEnv) as(t *testing.T, secret, method, path string, body any) *response {
	t.Helper()
	return e.doAuth(t, "Bearer "+secret, method, path, body)
}

// TestRoutePermissionTableComplete: every route handle registers is in
// the permission table, and every table entry is a registered route.
func TestRoutePermissionTableComplete(t *testing.T) {
	var logs logBuffer
	s := &server{log: logs.logger()}
	s.routes(http.NewServeMux())
	if len(s.registered) < 70 {
		t.Fatalf("only %d routes registered: %v", len(s.registered), s.registered)
	}
	seen := map[string]bool{}
	for _, k := range s.registered {
		if seen[k] {
			t.Errorf("route %s registered twice", k)
		}
		seen[k] = true
		if _, ok := routePermissions[k]; !ok {
			t.Errorf("route %s is not in the permission table (it needs admin)", k)
		}
	}
	for k := range routePermissions {
		if !seen[k] {
			t.Errorf("permission table entry %s is not a registered route", k)
		}
	}
	if strings.Contains(logs.String(), "missing from the permission table") {
		t.Errorf("registration logged a missing route:\n%s", logs.String())
	}
	// Deliberate mappings the brief names.
	for k, want := range map[string]routeRule{
		"POST /api/v1/config/preview":                   {perm: PermRead},
		"POST /api/v1/config/rollout/approve":           {perm: PermRollout},
		"POST /api/v1/config/rollout/abort":             {perm: PermRollout},
		"GET /api/v1/join_tokens":                       {perm: PermFleet},
		"GET /api/v1/fleet/plan":                        {perm: PermFleet},
		"POST /api/v1/tunnels":                          {perm: PermGlobalWrite},
		"POST /api/v1/lists/{list_id}/items":            {perm: PermGlobalWrite},
		"PUT /api/v1/pools/{pool_id}":                   {perm: PermGlobalWrite},
		"POST /api/v1/zones":                            {perm: PermGlobalWrite},
		"PATCH /api/v1/zones/{zone_id}/settings":        {perm: PermZoneWrite, zoneParam: "zone_id"},
		"POST /api/v1/zones/{zone_id}/dns_records":      {perm: PermZoneWrite, zoneParam: "zone_id"},
		"GET /api/v1/zones":                             {perm: PermRead, zoneList: true},
		"GET /api/v1/analytics":                         {perm: PermRead},
		"POST /api/v1/zones/{zone_id}/rulesets/{phase}": {perm: PermRead, zoneParam: "zone_id"},
		// Secrets and the ACME account key: unscoped admin only (secrets.go).
		"GET /api/v1/platform_secret/rotation":        {perm: PermRead},
		"POST /api/v1/platform_secret/rotation":       {perm: permUnmapped},
		"POST /api/v1/platform_secret/rotation/abort": {perm: permUnmapped},
		"GET /api/v1/acme_account":                    {perm: PermRead},
		"POST /api/v1/acme_account/rollover":          {perm: permUnmapped},
	} {
		if got := routePermissions[k]; got != want {
			t.Errorf("%s = %+v, want %+v", k, got, want)
		}
	}
	// Every route under a zone names its zone parameter.
	for k, rule := range routePermissions {
		if strings.Contains(k, "{zone_id}") != (rule.zoneParam == "zone_id") {
			t.Errorf("%s: zoneParam %q", k, rule.zoneParam)
		}
	}
}

// TestUnmappedRouteNeedsAdmin: a route missing from the table is served
// to admin tokens only, and logged at registration.
func TestUnmappedRouteNeedsAdmin(t *testing.T) {
	dir := t.TempDir()
	path := writeTokenFile(t, filepath.Join(dir, "tokens"),
		tokDef{name: "op", secret: "s-op", role: RoleOperator},
		tokDef{name: "boss", secret: "s-admin", role: RoleAdmin})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	var logs logBuffer
	s := &server{log: logs.logger(), store: store}
	mux := http.NewServeMux()
	called := 0
	s.handle(mux, "/api/v1/brand_new", methods{"GET": func(w http.ResponseWriter, _ *http.Request) { called++; w.WriteHeader(http.StatusOK) }})
	if !strings.Contains(logs.String(), "route missing from the permission table") || !strings.Contains(logs.String(), "GET /api/v1/brand_new") {
		t.Fatalf("not logged:\n%s", logs.String())
	}
	h := s.authenticate(mux)
	for _, c := range []struct {
		secret string
		want   int
	}{{"s-op", http.StatusForbidden}, {"s-admin", http.StatusOK}} {
		req := httptest.NewRequest("GET", "/api/v1/brand_new", nil)
		req.Header.Set("Authorization", "Bearer "+c.secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d", c.secret, rec.Code, c.want)
		}
	}
	if called != 1 {
		t.Errorf("handler called %d times, want once (admin)", called)
	}
}

// authEnv is a dev control plane served with a token file holding one
// token of each kind, and the legacy admin token testToken.
type authEnv struct {
	*apiEnv
	a, b *model.Zone // zones; the editor and the scoped viewer hold a
}

const (
	sEditor  = "secret-editor-zone-a"
	sViewer  = "secret-viewer-global"
	sScoped  = "secret-viewer-zone-a"
	sApprove = "secret-approver"
	sOper    = "secret-operator"
	sV2Admin = "secret-v2-admin"
)

func newAuthEnv(t *testing.T) *authEnv {
	t.Helper()
	e := newAPI(t)
	za := e.createZone(t, "a.test")
	zb := e.createZone(t, "b.test")
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "editor-a", secret: sEditor, role: RoleEditor, zones: []string{za.ID}},
		tokDef{name: "viewer", secret: sViewer, role: RoleViewer},
		tokDef{name: "viewer-a", secret: sScoped, role: RoleViewer, zones: []string{za.ID}},
		tokDef{name: "approver", secret: sApprove, role: RoleApprover},
		tokDef{name: "operator", secret: sOper, role: RoleOperator},
		tokDef{name: "admin", secret: sV2Admin, role: RoleAdmin})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	return &authEnv{apiEnv: e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store}), a: za, b: zb}
}

func zoneIDs(t *testing.T, r *response) []string {
	t.Helper()
	var ids []string
	for _, z := range decodeList[model.Zone](t, r) {
		ids = append(ids, z.ID)
	}
	slices.Sort(ids)
	return ids
}

// TestEditorZoneScope: an editor token on zone A changes A only; it is
// 403 on zone B, on zone creation, on pools and on rollout approval; it
// lists only A.
func TestEditorZoneScope(t *testing.T) {
	e := newAuthEnv(t)
	a, b := "/api/v1/zones/"+e.a.ID, "/api/v1/zones/"+e.b.ID
	record := map[string]any{"name": "www", "type": "A", "content": "192.0.2.1"}

	// Allowed: its own zone.
	e.as(t, sEditor, "PATCH", a+"/settings", map[string]any{"ssl_mode": "full"}).write(t, http.StatusOK)
	e.as(t, sEditor, "POST", a+"/dns_records", record).write(t, http.StatusCreated)
	e.as(t, sEditor, "GET", a, nil).want(t, http.StatusOK)
	e.as(t, sEditor, "GET", a+"/dns_records", nil).want(t, http.StatusOK)
	e.as(t, sEditor, "GET", a+"/dns_records/rr_missing", nil).want(t, http.StatusNotFound)
	if got := zoneIDs(t, e.as(t, sEditor, "GET", "/api/v1/zones", nil).want(t, http.StatusOK)); !slices.Equal(got, []string{e.a.ID}) {
		t.Errorf("editor lists %v, want only %s", got, e.a.ID)
	}

	// Refused: other zones, global routes (writes and reads), rollout.
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"PATCH", b + "/settings", map[string]any{"ssl_mode": "full"}},
		{"POST", b + "/dns_records", record},
		{"GET", b, nil},
		{"GET", b + "/dns_records", nil},
		{"DELETE", a, nil}, // deleting a zone is a global write
		{"GET", "/api/v1/zones/zn_doesnotexist", nil},
		{"POST", "/api/v1/zones", map[string]any{"name": "c.test"}},
		{"GET", "/api/v1/pools", nil},
		{"POST", "/api/v1/pools", map[string]any{"name": "p"}},
		{"GET", "/api/v1/lists", nil},
		{"GET", "/api/v1/tunnels", nil},
		{"GET", "/api/v1/analytics", nil},
		{"GET", "/api/v1/config/status", nil},
		{"POST", "/api/v1/config/rollout/approve", map[string]any{"rev": 1}},
		{"GET", "/api/v1/join_tokens", nil},
		{"GET", "/api/v1/nodes", nil},
	} {
		r := e.as(t, sEditor, c.method, c.path, c.body)
		if r.status != http.StatusForbidden || r.errCode(t) != "forbidden" {
			t.Errorf("editor %s %s: %d %s, want 403 forbidden", c.method, c.path, r.status, r.body)
		}
	}
	// Nothing changed in zone B.
	if n := len(decodeList[model.Record](t, e.do(t, "GET", b+"/dns_records", nil).want(t, http.StatusOK))); n != 0 {
		t.Errorf("zone B has %d records", n)
	}
	// A 403 does not reveal whether the object exists: same body for an
	// existing and a missing zone.
	r1 := e.as(t, sEditor, "GET", b, nil)
	r2 := e.as(t, sEditor, "GET", "/api/v1/zones/zn_doesnotexist", nil)
	if r1.status != r2.status || string(r1.body) != string(r2.body) {
		t.Errorf("403 differs for an existing zone: %s vs %s", r1.body, r2.body)
	}
}

// TestViewerAndScopedViewer: a global viewer reads everything and writes
// nothing; a zone-scoped viewer reads its zones only.
func TestViewerAndScopedViewer(t *testing.T) {
	e := newAuthEnv(t)
	a, b := "/api/v1/zones/"+e.a.ID, "/api/v1/zones/"+e.b.ID
	for _, path := range []string{"/api/v1/zones", a, b, b + "/dns_records", "/api/v1/pools", "/api/v1/lists", "/api/v1/tunnels",
		"/api/v1/config/status", "/api/v1/config/rollout", "/api/v1/managed_rulesets", "/api/v1/analytics"} {
		e.as(t, sViewer, "GET", path, nil).want(t, http.StatusOK)
	}
	e.as(t, sViewer, "POST", "/api/v1/config/preview", nil).want(t, http.StatusOK)
	if got := zoneIDs(t, e.as(t, sViewer, "GET", "/api/v1/zones", nil)); len(got) != 2 {
		t.Errorf("global viewer lists %v", got)
	}
	for _, c := range []struct{ method, path string }{
		{"PATCH", a + "/settings"}, {"POST", a + "/dns_records"}, {"DELETE", b}, {"POST", "/api/v1/zones"},
		{"POST", "/api/v1/pools"}, {"POST", "/api/v1/config/rollout/approve"}, {"POST", "/api/v1/join_tokens"},
		{"GET", "/api/v1/join_tokens"}, {"GET", "/api/v1/nodes"}, {"GET", "/api/v1/fleet/feed"},
	} {
		e.as(t, sViewer, c.method, c.path, map[string]any{}).want(t, http.StatusForbidden)
	}

	e.as(t, sScoped, "GET", a, nil).want(t, http.StatusOK)
	e.as(t, sScoped, "GET", a+"/dns_records", nil).want(t, http.StatusOK)
	for _, path := range []string{b, b + "/dns_records", "/api/v1/pools", "/api/v1/config/status", "/api/v1/analytics", "/api/v1/dev_ca"} {
		e.as(t, sScoped, "GET", path, nil).want(t, http.StatusForbidden)
	}
	e.as(t, sScoped, "PATCH", a+"/settings", map[string]any{}).want(t, http.StatusForbidden)
	if got := zoneIDs(t, e.as(t, sScoped, "GET", "/api/v1/zones", nil)); !slices.Equal(got, []string{e.a.ID}) {
		t.Errorf("scoped viewer lists %v", got)
	}
}

// TestOperatorAndAdminRoles: an operator writes zones and global objects
// but not the fleet nor rollouts; admins (v2 and legacy) do everything.
func TestOperatorAndAdminRoles(t *testing.T) {
	e := newAuthEnv(t)
	b := "/api/v1/zones/" + e.b.ID
	e.as(t, sOper, "POST", "/api/v1/zones", map[string]any{"name": "op.test", "settings": map[string]any{"auto_certificates": false}}).write(t, http.StatusCreated)
	e.as(t, sOper, "PATCH", b+"/settings", map[string]any{"ssl_mode": "full"}).write(t, http.StatusOK)
	e.as(t, sOper, "POST", "/api/v1/lists", map[string]any{"name": "ops", "kind": "ip", "items": []any{}}).want(t, http.StatusCreated)
	e.as(t, sOper, "GET", "/api/v1/join_tokens", nil).want(t, http.StatusForbidden)
	e.as(t, sOper, "POST", "/api/v1/join_tokens", map[string]any{}).want(t, http.StatusForbidden)
	e.as(t, sOper, "POST", "/api/v1/config/rollout/abort", nil).want(t, http.StatusForbidden)

	for _, secret := range []string{sV2Admin, testToken} {
		e.as(t, secret, "GET", "/api/v1/join_tokens", nil).want(t, http.StatusOK)
		e.as(t, secret, "POST", "/api/v1/join_tokens", map[string]any{}).want(t, http.StatusCreated)
		// Past authorization: the rollout answers (nothing is held).
		if code := e.as(t, secret, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": 1 << 40}).want(t, http.StatusConflict).errCode(t); code != "rollout_conflict" {
			t.Errorf("approve: code %q", code)
		}
	}
}

// TestApproverApprovesRollout: an approver approves a held candidate; it
// cannot change a zone; an editor cannot approve.
func TestApproverApprovesRollout(t *testing.T) {
	var zones []*model.Zone
	e := newRolloutAPI(t, func(svc *control.Service) {
		for i := range 12 {
			set := model.DefaultZoneSettings()
			set.AutoCertificates = false
			z, _, err := svc.CreateZone(context.Background(), fmt.Sprintf("z%d.test", i), &set)
			if err != nil {
				t.Fatal(err)
			}
			zones = append(zones, z)
		}
	})
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "approver", secret: sApprove, role: RoleApprover},
		tokDef{name: "editor", secret: sEditor, role: RoleEditor, zones: []string{zones[11].ID}})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	a := e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store})
	a.waitRollout(t, "the first revision", func(s rolloutBody) bool { return s.Phase == rollout.PhaseComplete })
	for _, z := range zones[:10] {
		a.do(t, "DELETE", "/api/v1/zones/"+z.ID, nil).want(t, http.StatusNoContent)
	}
	latest := uint64(a.store.Rev())
	a.waitRollout(t, "the held candidate", func(s rolloutBody) bool { return s.Phase == rollout.PhaseHeld && s.Candidate == latest })

	a.as(t, sEditor, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusForbidden)
	a.as(t, sApprove, "PATCH", "/api/v1/zones/"+zones[11].ID+"/settings", map[string]any{"ssl_mode": "full"}).want(t, http.StatusForbidden)
	a.as(t, sApprove, "DELETE", "/api/v1/zones/"+zones[10].ID, nil).want(t, http.StatusForbidden)
	var approved rolloutBody
	a.as(t, sApprove, "POST", "/api/v1/config/rollout/approve", map[string]uint64{"rev": latest}).want(t, http.StatusOK).decode(t, &approved)
	if approved.Phase != rollout.PhaseRolling || approved.Candidate != latest {
		t.Fatalf("after the approver's approve: %+v", approved)
	}
	a.as(t, sApprove, "GET", "/api/v1/config/rollout", nil).want(t, http.StatusOK)
}

// TestAccessLogNamesPrincipal: the access log line carries the principal
// and its role.
func TestAccessLogNamesPrincipal(t *testing.T) {
	e := newAuthEnv(t)
	var logs logBuffer
	l := e.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: e.store(t), Logger: logs.logger()})
	l.as(t, sEditor, "GET", "/api/v1/zones", nil).want(t, http.StatusOK)
	l.as(t, testToken, "GET", "/api/v1/zones", nil).want(t, http.StatusOK)
	out := logs.String()
	if !strings.Contains(out, "principal=editor-a role=editor") || !strings.Contains(out, "principal=token:0 role=admin") {
		t.Fatalf("access log lacks principal and role:\n%s", out)
	}
	if strings.Contains(out, sEditor) || strings.Contains(out, testToken) {
		t.Fatal("the access log holds a token")
	}
}

// store returns a TokenStore with the tokens of newAuthEnv (for a second
// server over the same service).
func (e *authEnv) store(t *testing.T) *TokenStore {
	t.Helper()
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "editor-a", secret: sEditor, role: RoleEditor, zones: []string{e.a.ID}})
	s, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestPrincipalRoleAndZones: the Principal in the context carries the
// token's role and zones; legacy Options.Tokens are admins.
func TestPrincipalRoleAndZones(t *testing.T) {
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "ed", secret: "s-ed", role: RoleEditor, zones: []string{"zn_a", "zn_b"}})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	s := &server{log: quietLogger(), store: store}
	s.tokens = append(s.tokens, sumOf("legacy"))
	var got Principal
	h := s.authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = PrincipalFromContext(r.Context())
	}))
	for _, c := range []struct {
		token string
		want  Principal
	}{
		{"s-ed", Principal{Name: "ed", Role: RoleEditor, Zones: []string{"zn_a", "zn_b"}}},
		{"legacy", Principal{Name: "token:0", Role: RoleAdmin}},
	} {
		req := httptest.NewRequest("GET", "/api/v1/zones", nil)
		req.Header.Set("Authorization", "Bearer "+c.token)
		h.ServeHTTP(httptest.NewRecorder(), req)
		if got.Name != c.want.Name || got.Role != c.want.Role || !slices.Equal(got.Zones, c.want.Zones) {
			t.Errorf("%s: principal %+v, want %+v", c.token, got, c.want)
		}
	}
}
