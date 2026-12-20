package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// sameAnswer fails unless a and b have the same status and the same body,
// byte for byte (the "does not exist" and "not shared" answers).
func sameAnswer(t *testing.T, what string, a, b *response) {
	t.Helper()
	if a.status != b.status || string(a.body) != string(b.body) {
		t.Fatalf("%s: the answers differ:\n%d %s\n%d %s", what, a.status, a.body, b.status, b.body)
	}
}

// testOutcome is what a rules test answers besides the derived fields
// (which echo the request): the rule outcomes and the terminating rule.
func testOutcome(t *testing.T, r *response) string {
	t.Helper()
	r.want(t, http.StatusOK)
	var res control.RuleTestResult
	r.decode(t, &res)
	b, err := json.Marshal(struct {
		Phases           any `json:"phases"`
		FirstTerminating any `json:"first_terminating"`
	}{res.Phases, res.FirstTerminating})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestZoneTokensCannotProbeOrPinGlobalLists reproduces the four global
// list oracles a zone-scoped token had, and the pool pinning, and checks
// that each now answers as for an object that does not exist:
//  1. an editor's rule naming a list: 422 "unknown list $office" whether
//     the list exists (not shared with the zone) or not (same status and
//     body, dry run too);
//  2. and 3. the rules test of an editor and of a zone-scoped viewer: a
//     rule naming a list not shared with the zone (an operator's) answers
//     the same for an address in the list and one outside it;
//  4. the operator deletes a list (and a pool) an editor tried to use: no
//     409 in_use, nothing is pinned;
//
// and a route naming a pool not shared with the zone answers exactly as
// one naming a pool that does not exist. The admin path is unchanged:
// the admin's rule and test see the list.
func TestZoneTokensCannotProbeOrPinGlobalLists(t *testing.T) {
	e := newAuthEnv(t)
	a := "/api/v1/zones/" + e.a.ID
	rules := map[string]any{"rules": []map[string]any{{"id": "office", "expression": "ip.src in $office", "action": "block"}}}

	// 1. Existence oracle by name.
	missing := e.as(t, sEditor, "PUT", a+"/rulesets/firewall", rules).want(t, http.StatusUnprocessableEntity)
	missingDry := e.as(t, sEditor, "PUT", a+"/rulesets/firewall?dry_run=true", rules).want(t, http.StatusUnprocessableEntity)
	if !strings.Contains(string(missing.body), "unknown list $office") {
		t.Fatalf("missing list: %s", missing.body)
	}
	var office model.List
	e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "office", "kind": "ip", "items": []string{"203.0.113.0/24"}}).
		write(t, http.StatusCreated).decode(t, &office)
	if office.Zones == nil || len(office.Zones) != 0 {
		t.Fatalf("a new list is shared with %#v, want []", office.Zones)
	}
	sameAnswer(t, "editor rule naming an unshared list vs a missing one",
		missing, e.as(t, sEditor, "PUT", a+"/rulesets/firewall", rules))
	sameAnswer(t, "the same, dry run",
		missingDry, e.as(t, sEditor, "PUT", a+"/rulesets/firewall?dry_run=true", rules))

	// 4. Nothing is pinned: the operator deletes the list.
	e.do(t, "DELETE", "/api/v1/lists/"+office.ID, nil).want(t, http.StatusNoContent)
	sameAnswer(t, "after the delete", missing, e.as(t, sEditor, "PUT", a+"/rulesets/firewall", rules))

	// 2. and 3. The rules test, with an operator's rule naming a list not
	// shared with the zone.
	e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "office", "kind": "ip", "items": []string{"203.0.113.0/24"}}).
		write(t, http.StatusCreated).decode(t, &office)
	e.do(t, "PUT", a+"/rulesets/firewall", rules).write(t, http.StatusCreated) // admin: unchanged
	// The editor may keep the operator's rule as it is, not add a rule
	// on its list: that answers as a rule naming a missing list ($offic3).
	kept := map[string]any{"id": "office", "expression": "ip.src in $office", "action": "block"}
	withProbe := func(list string) map[string]any {
		return map[string]any{"rules": []map[string]any{kept, {"id": "probe", "expression": "ip.src in $" + list, "action": "block"}}}
	}
	e.as(t, sEditor, "PUT", a+"/rulesets/firewall?dry_run=true", map[string]any{"rules": []map[string]any{kept,
		{"id": "admin", "expression": `http.path == "/admin"`, "action": "block"}}}).want(t, http.StatusOK)
	probeUnshared := e.as(t, sEditor, "PUT", a+"/rulesets/firewall?dry_run=true", withProbe("office")).want(t, http.StatusUnprocessableEntity)
	probeMissing := e.as(t, sEditor, "PUT", a+"/rulesets/firewall?dry_run=true", withProbe("offic3")).want(t, http.StatusUnprocessableEntity)
	probeMissing.body = []byte(strings.ReplaceAll(string(probeMissing.body), "$offic3", "$office"))
	sameAnswer(t, "editor's new rule on the list of an operator's rule vs on a missing list", probeMissing, probeUnshared)
	in := map[string]any{"url": "https://www.a.test/", "client_ip": "203.0.113.7"}
	out := map[string]any{"url": "https://www.a.test/", "client_ip": "198.51.100.7"}
	if got := testOutcome(t, e.do(t, "POST", a+"/rulesets/test", in)); !strings.Contains(got, `"first_terminating":{"phase":"firewall","rule_id":"office"`) {
		t.Fatalf("admin test, address in the list: %s", got)
	}
	if got := testOutcome(t, e.as(t, sViewer, "POST", a+"/rulesets/test", in)); !strings.Contains(got, `"rule_id":"office","action":"block"}`) {
		t.Fatalf("global viewer test, address in the list: %s", got)
	}
	for _, tok := range []string{sEditor, sScoped} {
		gotIn := testOutcome(t, e.as(t, tok, "POST", a+"/rulesets/test", in))
		gotOut := testOutcome(t, e.as(t, tok, "POST", a+"/rulesets/test", out))
		if gotIn != gotOut {
			t.Fatalf("%s: rules test answers differ by address:\nin:  %s\nout: %s", tok, gotIn, gotOut)
		}
		if !strings.Contains(gotIn, `"result":"unknown"`) || !strings.Contains(gotIn, "unknown list $office") || !strings.Contains(gotIn, `"first_terminating":null`) {
			t.Fatalf("%s: rules test %s, want the rule unknown (unknown list)", tok, gotIn)
		}
	}
	e.do(t, "DELETE", a+"/rulesets/firewall", nil).want(t, http.StatusNoContent)
	e.do(t, "DELETE", "/api/v1/lists/"+office.ID, nil).want(t, http.StatusNoContent)

	// Pools: the same for routes.
	var pool model.Pool
	e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "web", "origins": []map[string]any{{"name": "o1", "address": "192.0.2.80"}}}).
		write(t, http.StatusCreated).decode(t, &pool)
	if pool.Zones == nil || len(pool.Zones) != 0 {
		t.Fatalf("a new pool is shared with %#v, want []", pool.Zones)
	}
	route := map[string]any{"host": "www.a.test", "pools": []string{pool.ID}}
	unshared := e.as(t, sEditor, "POST", a+"/routes", route).want(t, http.StatusUnprocessableEntity)
	e.do(t, "DELETE", "/api/v1/pools/"+pool.ID, nil).want(t, http.StatusNoContent) // not pinned
	sameAnswer(t, "editor route naming an unshared pool vs a missing one", unshared, e.as(t, sEditor, "POST", a+"/routes", route))
	if !strings.Contains(string(unshared.body), `unknown pool \"`+pool.ID+`\"`) {
		t.Fatalf("unshared pool: %s", unshared.body)
	}
}

// TestAdminSharesListsAndPools: the operator shares lists and pools with
// zones (PATCH, or zones in POST and PUT; global writes, audited); the
// zone's tokens may then use them; unsharing a zone that uses one is 409
// in_use naming the zone; PUT without zones keeps the sharing; zone
// tokens cannot change sharing.
func TestAdminSharesListsAndPools(t *testing.T) {
	base := newAPI(t)
	za, zb := base.createZone(t, "a.test"), base.createZone(t, "b.test")
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "editor-a", secret: sEditor, role: RoleEditor, zones: []string{za.ID}},
		tokDef{name: "viewer-a", secret: sScoped, role: RoleViewer, zones: []string{za.ID}},
		tokDef{name: "operator", secret: sOper, role: RoleOperator})
	store, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	e := base.withOptions(t, Options{Tokens: []string{testToken}, TokenStore: store, Audit: openTestAudit(t, auditPath, AuditOptions{})})
	a := "/api/v1/zones/" + za.ID

	for k, want := range map[string]routeRule{
		"PATCH /api/v1/lists/{list_id}": {perm: PermGlobalWrite},
		"PATCH /api/v1/pools/{pool_id}": {perm: PermGlobalWrite},
	} {
		if got, ok := routePermissions[k]; !ok || got != want {
			t.Errorf("%s = %+v, want %+v", k, got, want)
		}
	}

	var office model.List
	e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "office", "kind": "ip", "items": []string{"203.0.113.0/24"}}).
		write(t, http.StatusCreated).decode(t, &office)
	// Zone tokens cannot share.
	for _, tok := range []string{sEditor, sScoped} {
		e.as(t, tok, "PATCH", "/api/v1/lists/"+office.ID, map[string]any{"zones": []string{za.ID}}).want(t, http.StatusForbidden)
	}
	// The operator shares it with zone A (If-Match applies).
	e.doAuth(t, "Bearer "+sOper, "PATCH", "/api/v1/lists/"+office.ID, map[string]any{"zones": []string{za.ID}}, "If-Match", etag(office.Version+5)).
		want(t, http.StatusPreconditionFailed)
	var shared model.List
	r := e.doAuth(t, "Bearer "+sOper, "PATCH", "/api/v1/lists/"+office.ID, map[string]any{"zones": []string{za.ID}}, "If-Match", etag(office.Version)).write(t, http.StatusOK)
	r.decode(t, &shared)
	if !slices.Equal(shared.Zones, []string{za.ID}) || shared.Version != office.Version+1 || r.header.Get("ETag") != etag(shared.Version) {
		t.Fatalf("PATCH answered %s (ETag %s)", r.body, r.header.Get("ETag"))
	}
	if !strings.Contains(string(e.do(t, "GET", "/api/v1/lists", nil).want(t, http.StatusOK).body), `"zones":["`+za.ID+`"]`) {
		t.Error("GET /lists does not show the sharing")
	}
	// Zone A's tokens may use it now.
	rules := map[string]any{"rules": []map[string]any{{"id": "office", "expression": "ip.src in $office", "action": "block"}}}
	e.as(t, sEditor, "PUT", a+"/rulesets/firewall", rules).write(t, http.StatusCreated)
	if got := testOutcome(t, e.as(t, sScoped, "POST", a+"/rulesets/test", map[string]any{"url": "https://www.a.test/", "client_ip": "203.0.113.7"})); !strings.Contains(got, `"first_terminating":{"phase":"firewall","rule_id":"office"`) {
		t.Fatalf("scoped viewer test with a shared list: %s", got)
	}
	// Unsharing zone A is refused while its rules use the list.
	r = e.as(t, sOper, "PATCH", "/api/v1/lists/"+office.ID, map[string]any{"zones": []string{zb.ID}}).want(t, http.StatusConflict)
	if r.errCode(t) != "in_use" || !strings.Contains(string(r.body), za.ID+" (a.test)") {
		t.Fatalf("unsharing a zone that uses the list: %s", r.body)
	}
	// PUT without zones keeps the sharing; with zones it is checked.
	var put model.List
	e.do(t, "PUT", "/api/v1/lists/"+office.ID, map[string]any{"name": "office", "kind": "ip", "items": []string{"203.0.113.0/24", "192.0.2.1"}}).
		write(t, http.StatusOK).decode(t, &put)
	if !slices.Equal(put.Zones, []string{za.ID}) {
		t.Fatalf("PUT without zones: shared with %v", put.Zones)
	}
	e.do(t, "PUT", "/api/v1/lists/"+office.ID, map[string]any{"name": "office", "kind": "ip", "zones": []string{}, "items": []string{}}).want(t, http.StatusConflict)
	// Malformed sharing.
	for _, body := range []any{map[string]any{"zones": nil}, map[string]any{"zones": []string{"*", za.ID}}, map[string]any{"zones": []string{"zn_nosuchzone"}}} {
		e.do(t, "PATCH", "/api/v1/lists/"+office.ID, body).want(t, http.StatusUnprocessableEntity)
	}
	e.do(t, "PATCH", "/api/v1/lists/"+office.ID, map[string]any{"name": "x"}).want(t, http.StatusBadRequest)
	// An error names the element as sent, although zones are sorted
	// ("zn_0..." sorts before every zone ID).
	for _, req := range []struct{ path, body string }{
		{"/api/v1/lists", `{"name":"x","kind":"ip","zones":["` + za.ID + `","zn_00000000000000000000"]}`},
		{"/api/v1/pools", `{"name":"x","zones":["` + za.ID + `","zn_00000000000000000000"],"origins":[{"name":"o1","address":"192.0.2.80"}]}`},
	} {
		r := e.do(t, "POST", req.path, json.RawMessage(req.body)).want(t, http.StatusUnprocessableEntity)
		if !strings.Contains(string(r.body), `"field":"zones[1]","message":"unknown zone \"zn_00000000000000000000\""`) {
			t.Errorf("POST %s: %s, want the unknown zone at zones[1]", req.path, r.body)
		}
	}

	// A list created shared with every zone.
	e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "all", "kind": "string", "zones": []string{"*"}, "items": []string{"bot"}}).write(t, http.StatusCreated)
	e.as(t, sEditor, "PUT", a+"/rulesets/firewall", map[string]any{"rules": []map[string]any{
		{"id": "office", "expression": "ip.src in $office", "action": "block"},
		{"id": "all", "expression": "http.user_agent in $all", "action": "block"},
	}}).write(t, http.StatusOK)

	// Pools.
	var pool model.Pool
	e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "web", "zones": []string{za.ID}, "origins": []map[string]any{{"name": "o1", "address": "192.0.2.80"}}}).
		write(t, http.StatusCreated).decode(t, &pool)
	e.as(t, sEditor, "POST", a+"/routes", map[string]any{"host": "www.a.test", "pools": []string{pool.ID}}).write(t, http.StatusCreated)
	e.as(t, sEditor, "PATCH", "/api/v1/pools/"+pool.ID, map[string]any{"zones": []string{}}).want(t, http.StatusForbidden)
	r = e.as(t, sOper, "PATCH", "/api/v1/pools/"+pool.ID, map[string]any{"zones": []string{}}).want(t, http.StatusConflict)
	if r.errCode(t) != "in_use" || !strings.Contains(string(r.body), za.ID+" (a.test)") {
		t.Fatalf("unsharing a pool zone A's route uses: %s", r.body)
	}
	var patched model.Pool
	e.as(t, sOper, "PATCH", "/api/v1/pools/"+pool.ID, map[string]any{"zones": []string{za.ID, zb.ID}}).write(t, http.StatusOK).decode(t, &patched)
	if len(patched.Zones) != 2 || len(patched.Origins) != 1 {
		t.Fatalf("PATCH pool: %+v", patched)
	}

	// Every sharing change is audited (intent and outcome), refusals too.
	n := 0
	for _, en := range readAudit(t, auditPath) {
		if en.Method == "PATCH" && en.Kind == AuditOutcome {
			n++
		}
	}
	if n != 9 {
		t.Errorf("%d PATCH outcomes audited, want 9 (refused, accepted and failed changes)", n)
	}
}
