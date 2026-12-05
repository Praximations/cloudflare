package api

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

type listResp struct {
	model.List
	UsedBy []control.ListUse `json:"used_by"`
	DryRun bool              `json:"dry_run"`
}

func TestListsAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	zp := "/api/v1/zones/" + z.ID

	// Dry-run create.
	var l listResp
	r := e.do(t, "POST", "/api/v1/lists?dry_run=true", map[string]any{"name": "office", "kind": "ip", "items": []string{"192.0.2.9", "192.0.2.0/24"}}).want(t, 200)
	r.decode(t, &l)
	if !l.DryRun || !slices.Equal(l.Items, []string{"192.0.2.0/24", "192.0.2.9"}) || l.UsedBy == nil {
		t.Fatalf("dry run = %s", r.body)
	}
	if all := decodeList[listSummary](t, e.do(t, "GET", "/api/v1/lists", nil).want(t, 200)); len(all) != 0 {
		t.Fatal("dry run stored the list")
	}

	// Create.
	r = e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "office", "kind": "ip", "description": "office ranges", "items": []string{"192.0.2.0/24"}}).write(t, http.StatusCreated)
	l = listResp{}
	r.decode(t, &l)
	if l.ID == "" || r.header.Get("Location") != "/api/v1/lists/"+l.ID || l.DryRun {
		t.Fatalf("created = %s (Location %q)", r.body, r.header.Get("Location"))
	}
	e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "office", "kind": "string"}).want(t, 409)
	eb := errorBodyOf(t, e.do(t, "POST", "/api/v1/lists", map[string]any{"name": "x", "kind": "ip", "items": []string{"192.0.2.1", "bad"}}).want(t, 422))
	if len(eb.Details) != 1 || eb.Details[0].Field != "items[1]" {
		t.Errorf("details = %+v", eb.Details)
	}

	// GET /lists summarises; GET /lists/{id} has the items.
	sums := decodeList[listSummary](t, e.do(t, "GET", "/api/v1/lists", nil).want(t, 200))
	if len(sums) != 1 || sums[0].ItemCount != 1 || sums[0].Name != "office" || sums[0].Description != "office ranges" {
		t.Errorf("summaries = %+v", sums)
	}
	if strings.Contains(string(e.do(t, "GET", "/api/v1/lists", nil).body), "192.0.2.0/24") {
		t.Error("the list index carries items")
	}
	var full model.List
	e.do(t, "GET", "/api/v1/lists/"+l.ID, nil).want(t, 200).decode(t, &full)
	if len(full.Items) != 1 {
		t.Errorf("list = %+v", full)
	}
	e.do(t, "GET", "/api/v1/lists/ls_missing", nil).want(t, 404)

	// Reference it from a rule.
	e.do(t, "PUT", zp+"/rulesets/firewall", map[string]any{"rules": []map[string]any{{"id": "office", "expression": "ip.src in $office", "action": "allow"}}}).write(t, 201)

	// PUT: kind change while referenced is refused; dry run reports users.
	e.do(t, "PUT", "/api/v1/lists/"+l.ID, map[string]any{"name": "office", "kind": "string", "items": []string{"a"}}).want(t, 422)
	r = e.do(t, "PUT", "/api/v1/lists/"+l.ID+"?dry_run=true", map[string]any{"name": "office", "kind": "ip", "items": []string{"198.51.100.0/24"}}).want(t, 200)
	r.decode(t, &l)
	if !l.DryRun || len(l.UsedBy) != 1 || l.UsedBy[0].RuleID != "office" || l.UsedBy[0].ZoneID != z.ID {
		t.Errorf("dry run = %s", r.body)
	}
	e.do(t, "PUT", "/api/v1/lists/"+l.ID, map[string]any{"name": "office", "kind": "ip"}, "If-Match", etag(full.Version+1)).want(t, 412)
	r = e.do(t, "PUT", "/api/v1/lists/"+l.ID, map[string]any{"name": "office", "kind": "ip", "items": []string{"198.51.100.0/24"}}, "If-Match", etag(full.Version)).write(t, 200)
	l = listResp{}
	r.decode(t, &l)
	if !slices.Equal(l.Items, []string{"198.51.100.0/24"}) || l.Version == full.Version {
		t.Errorf("updated = %s", r.body)
	}

	// Incremental items.
	r = e.do(t, "POST", "/api/v1/lists/"+l.ID+"/items", map[string]any{"add": []string{"203.0.113.5"}, "remove": []string{"198.51.100.0/24"}}).write(t, 200)
	r.decode(t, &l)
	if !slices.Equal(l.Items, []string{"203.0.113.5"}) || len(l.UsedBy) != 1 {
		t.Errorf("items = %s", r.body)
	}
	e.do(t, "POST", "/api/v1/lists/"+l.ID+"/items", map[string]any{}).want(t, 422)
	e.do(t, "POST", "/api/v1/lists/"+l.ID+"/items", map[string]any{"add": []string{"x"}}).want(t, 422)
	e.do(t, "POST", "/api/v1/lists/"+l.ID+"/items", map[string]any{"add": []string{"192.0.2.1"}}, "If-Match", etag(1)).want(t, 412)

	// Delete: in use, then free.
	r = e.do(t, "DELETE", "/api/v1/lists/"+l.ID, nil).want(t, 409)
	if code := r.errCode(t); code != "in_use" {
		t.Errorf("code = %q", code)
	}
	e.do(t, "DELETE", zp+"/rulesets/firewall", nil).write(t, 204)
	e.do(t, "DELETE", "/api/v1/lists/"+l.ID, nil).write(t, 204)
	e.do(t, "DELETE", "/api/v1/lists/"+l.ID, nil).want(t, 404)
	e.do(t, "PATCH", "/api/v1/lists", `{}`).want(t, 405)
}
