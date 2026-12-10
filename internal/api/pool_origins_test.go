package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// TestPoolOriginChecks: POST and PUT /pools refuse (422, naming the field)
// an origin no edge will ever dial, and save one the edges refuse by
// default with a non-blocking warning naming the edge option. A pool with
// nothing to warn about has no "warnings" member, as before.
func TestPoolOriginChecks(t *testing.T) {
	e := newAPI(t)
	r := e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "meta", "origins": []map[string]any{
		{"name": "a", "address": "192.0.2.1"}, {"name": "b", "address": "169.254.169.254"},
	}}).want(t, http.StatusUnprocessableEntity)
	if code := r.errCode(t); code != "validation_failed" {
		t.Fatalf("code %q", code)
	}
	var env struct {
		Error struct {
			Details []model.FieldError `json:"details"`
		} `json:"error"`
	}
	r.decode(t, &env)
	if d := env.Error.Details; len(d) != 1 || d[0].Field != "origins[1].address" {
		t.Fatalf("details %+v, want origins[1].address", d)
	}

	type poolBody struct {
		model.Pool
		Warnings []control.OriginWarning `json:"warnings"`
	}
	var p poolBody
	e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "lo", "origins": []map[string]any{
		{"name": "a", "address": "127.0.0.1", "port": 3000},
	}}).write(t, http.StatusCreated).decode(t, &p)
	if p.ID == "" || len(p.Origins) != 1 || len(p.Warnings) != 1 {
		t.Fatalf("created %+v", p)
	}
	if w := p.Warnings[0]; w.Kind != control.WarnOriginLoopback || w.Field != "origins[0].address" || w.EdgeOption != "-origin-allow-loopback" || w.Address != "127.0.0.1" {
		t.Fatalf("warning %+v", w)
	}

	// PUT: a private origin warns; a metadata origin is refused.
	var up poolBody
	e.do(t, "PUT", "/api/v1/pools/"+p.ID, map[string]any{"name": "lo", "origins": []map[string]any{{"name": "a", "address": "10.0.0.5"}}}).
		write(t, http.StatusOK).decode(t, &up)
	if len(up.Warnings) != 1 || up.Warnings[0].EdgeOption != "-origin-allow-private" {
		t.Fatalf("PUT warnings %+v", up.Warnings)
	}
	e.do(t, "PUT", "/api/v1/pools/"+p.ID, map[string]any{"name": "lo", "origins": []map[string]any{{"name": "a", "address": "fd00:ec2::254"}}}).
		want(t, http.StatusUnprocessableEntity)

	// Nothing to warn about: no warnings member.
	raw := e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "pub", "origins": []map[string]any{{"name": "a", "address": "192.0.2.9"}}}).
		write(t, http.StatusCreated).body
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["warnings"]; ok || m["id"] == nil || m["origins"] == nil {
		t.Fatalf("public pool response %s", raw)
	}
}
