package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestAdminListPoolSharing runs the platform with a v2 token file holding
// an editor and a viewer of zone A. A list or pool the operator has not
// shared with zone A answers them exactly as one that does not exist: the
// editor's rule naming the list gets the same 422 (status and body), the
// viewer's rules test cannot tell an address in the list from one outside
// it, the editor's route naming the pool gets "unknown pool", and nothing
// they tried pins the object. Once the operator shares them (PATCH, a
// global write, audited), the editor's rule reaches the edge and blocks
// the listed visitor, and the editor's route is accepted; unsharing zone
// A then is refused (409 in_use) naming the zone.
func TestAdminListPoolSharing(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "tokens.jsonl")
	auditPath := filepath.Join(dir, "audit.jsonl")
	writeTokenLines(t, tokenFile, "# zone tokens follow")
	env := testenv.Start(t, testenv.Options{AdminAuth: func(c *assemble.ControlConfig) {
		c.AdminTokenFiles = []string{tokenFile}
		c.TokenReload = 20 * time.Millisecond
		c.AuditLog = auditPath
	}})
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok "+r.URL.Path)
	}))
	za := webSite(t, env, "share.test", nil, origin)
	zoneA := "/api/v1/zones/" + za.ID

	editor, editorLine := newScopedToken(t, "editor-a", api.RoleEditor, za.ID)
	viewer, viewerLine := newScopedToken(t, "viewer-a", api.RoleViewer, za.ID)
	writeTokenLines(t, tokenFile, editorLine, viewerLine)
	env.Eventually("the zone tokens are loaded", func() error {
		for _, tok := range []string{editor, viewer} {
			if r := callAs(t, env, tok, "GET", zoneA, nil); r.status != http.StatusOK {
				return fmt.Errorf("status %d", r.status)
			}
		}
		return nil
	})

	rules := map[string]any{"rules": []model.Rule{
		{ID: "deny-listed", Expression: "ip.src in $blocked_visitors", Action: "block", Params: &model.RuleParams{Status: 451}},
	}}
	missing := callAs(t, env, editor, "PUT", zoneA+"/rulesets/firewall", rules)
	if missing.status != http.StatusUnprocessableEntity || !strings.Contains(string(missing.body), "unknown list $blocked_visitors") {
		t.Fatalf("editor rule naming a missing list: %d %s", missing.status, missing.body)
	}
	var list model.List
	env.Call("POST", "/api/v1/lists", map[string]any{"name": "blocked_visitors", "kind": "ip", "items": []string{"127.0.1.0/24"}}, &list)
	if list.Zones == nil || len(list.Zones) != 0 {
		t.Fatalf("a new list is shared with %#v, want no zone", list.Zones)
	}
	sameAdminAnswer(t, "editor rule naming an unshared list vs a missing one", missing,
		callAs(t, env, editor, "PUT", zoneA+"/rulesets/firewall", rules))

	// The viewer's rules test, with the operator's rule naming the list:
	// the same outcome for an address in the list and one outside it.
	opRules := map[string]any{"rules": []model.Rule{{ID: "op-listed", Expression: "ip.src in $blocked_visitors", Action: "block"}}}
	env.WaitApplied(env.Call("PUT", zoneA+"/rulesets/firewall", opRules, nil))
	in := map[string]any{"url": "http://www.share.test/", "client_ip": visitorB.String()}
	out := map[string]any{"url": "http://www.share.test/", "client_ip": "127.0.0.1"}
	gotIn, gotOut := ruleTestOutcome(t, env, viewer, zoneA, in), ruleTestOutcome(t, env, viewer, zoneA, out)
	if gotIn != gotOut || !strings.Contains(gotIn, `"result":"unknown"`) || !strings.Contains(gotIn, "unknown list $blocked_visitors") {
		t.Fatalf("viewer rules test with an unshared list:\nin:  %s\nout: %s", gotIn, gotOut)
	}
	if got := ruleTestOutcome(t, env, env.AdminToken, zoneA, in); !strings.Contains(got, `"first_terminating":{"phase":"firewall","rule_id":"op-listed"`) {
		t.Fatalf("admin rules test: %s", got)
	}
	// The operator's rule is enforced as before: zones are no limit for it.
	b := env.HTTPClientFrom(0, visitorB)
	expectBlocked(t, "listed visitor, operator's rule", send(t, b, visit{url: "http://www.share.test/hello"}), http.StatusForbidden, "op-listed")
	env.Call("DELETE", zoneA+"/rulesets/firewall", nil, nil)

	// The operator shares the list with zone A.
	r := callAs(t, env, env.AdminToken, "PATCH", "/api/v1/lists/"+list.ID, map[string]any{"zones": []string{za.ID}})
	var shared model.List
	if r.status != http.StatusOK || json.Unmarshal(r.body, &shared) != nil || !slices.Equal(shared.Zones, []string{za.ID}) || !slices.Equal(shared.Items, list.Items) {
		t.Fatalf("PATCH sharing: %d %s", r.status, r.body)
	}
	put := callAs(t, env, editor, "PUT", zoneA+"/rulesets/firewall", rules)
	if put.status != http.StatusCreated {
		t.Fatalf("editor rule naming a shared list: %d %s", put.status, put.body)
	}
	var rev uint64
	if _, err := fmt.Sscan(put.header.Get("X-Config-Revision"), &rev); err != nil {
		t.Fatalf("X-Config-Revision: %v", err)
	}
	env.WaitApplied(rev)
	expectBlocked(t, "listed visitor, editor's rule", send(t, b, visit{url: "http://www.share.test/hello"}), 451, "deny-listed")
	expectOrigin(t, "unlisted visitor", send(t, env.HTTPClient(0), visit{url: "http://www.share.test/hello"}), "ok /hello")
	if got := ruleTestOutcome(t, env, viewer, zoneA, in); !strings.Contains(got, `"first_terminating":{"phase":"firewall","rule_id":"deny-listed"`) {
		t.Fatalf("viewer rules test with a shared list: %s", got)
	}

	// Unsharing zone A is refused while its rules use the list.
	unshare := callAs(t, env, env.AdminToken, "PATCH", "/api/v1/lists/"+list.ID, map[string]any{"zones": []string{}})
	if unshare.status != http.StatusConflict || !strings.Contains(string(unshare.body), `"in_use"`) || !strings.Contains(string(unshare.body), za.ID+" (share.test)") {
		t.Fatalf("unsharing a zone that uses the list: %d %s", unshare.status, unshare.body)
	}
	// Zone tokens cannot change sharing.
	if r := callAs(t, env, editor, "PATCH", "/api/v1/lists/"+list.ID, map[string]any{"zones": []string{"*"}}); r.status != http.StatusForbidden {
		t.Fatalf("editor PATCH sharing: %d %s", r.status, r.body)
	}

	// Pools: a route naming a pool not shared with zone A.
	pool, _ := env.CreatePool(model.Pool{Name: "spare", Origins: []model.Origin{origin.PoolOrigin("o1")}})
	route := map[string]any{"host": "api.share.test", "pools": []string{pool.ID}}
	r = callAs(t, env, editor, "POST", zoneA+"/routes", route)
	if r.status != http.StatusUnprocessableEntity || !strings.Contains(string(r.body), `unknown pool \"`+pool.ID+`\"`) {
		t.Fatalf("editor route naming an unshared pool: %d %s", r.status, r.body)
	}
	if r := callAs(t, env, env.AdminToken, "PATCH", "/api/v1/pools/"+pool.ID, map[string]any{"zones": []string{za.ID}}); r.status != http.StatusOK {
		t.Fatalf("PATCH pool sharing: %d %s", r.status, r.body)
	}
	if r := callAs(t, env, editor, "POST", zoneA+"/routes", route); r.status != http.StatusCreated {
		t.Fatalf("editor route naming a shared pool: %d %s", r.status, r.body)
	}
	unshare = callAs(t, env, env.AdminToken, "PATCH", "/api/v1/pools/"+pool.ID, map[string]any{"zones": []string{}})
	if unshare.status != http.StatusConflict || !strings.Contains(string(unshare.body), za.ID+" (share.test)") {
		t.Fatalf("unsharing a zone whose routes use the pool: %d %s", unshare.status, unshare.body)
	}

	// The sharing changes are global writes in the audit log.
	_, entries := readAuditEntries(t, env, auditPath)
	outcomes := map[string][]int{}
	for _, e := range entries {
		if e.Kind == api.AuditOutcome && e.Method == "PATCH" {
			outcomes[e.Path] = append(outcomes[e.Path], e.Status)
		}
	}
	for path, want := range map[string][]int{
		"/api/v1/lists/" + list.ID: {http.StatusOK, http.StatusConflict},
		"/api/v1/pools/" + pool.ID: {http.StatusOK, http.StatusConflict},
	} {
		if !slices.Equal(outcomes[path], want) {
			t.Errorf("audited PATCH %s outcomes %v, want %v", path, outcomes[path], want)
		}
	}
	if !slices.ContainsFunc(entries, func(e api.AuditEntry) bool {
		return e.Kind == api.AuditAuthFailure && e.Principal == "editor-a" && e.Method == "PATCH" && e.Status == http.StatusForbidden
	}) {
		t.Error("the audit log lacks the refusal of the editor's PATCH")
	}
}

// sameAdminAnswer fails unless a and b have the same status and body,
// byte for byte.
func sameAdminAnswer(t *testing.T, what string, a, b adminAnswer) {
	t.Helper()
	if a.status != b.status || string(a.body) != string(b.body) {
		t.Fatalf("%s: the answers differ:\n%d %s\n%d %s", what, a.status, a.body, b.status, b.body)
	}
}

// ruleTestOutcome runs POST <zone>/rulesets/test with token and returns
// the answer without the derived fields (which echo the request).
func ruleTestOutcome(t *testing.T, env *testenv.Env, token, zone string, req map[string]any) string {
	t.Helper()
	r := callAs(t, env, token, "POST", zone+"/rulesets/test", req)
	var res control.RuleTestResult
	if r.status != http.StatusOK || json.Unmarshal(r.body, &res) != nil {
		t.Fatalf("rules test: %d %s", r.status, r.body)
	}
	b, err := json.Marshal(struct {
		Phases           any `json:"phases"`
		FirstTerminating any `json:"first_terminating"`
	}{res.Phases, res.FirstTerminating})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
