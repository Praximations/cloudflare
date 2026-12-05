package api

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
)

type tunnelSecretResp struct {
	TunnelID     string       `json:"tunnel_id"`
	TunnelSecret string       `json:"tunnel_secret"`
	Tunnel       model.Tunnel `json:"tunnel"`
}

func TestTunnelsAPI(t *testing.T) {
	e := newAPI(t)
	var tn tunnelSecretResp
	r := e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office", "description": "office connector"}).write(t, http.StatusCreated)
	r.decode(t, &tn)
	if raw, err := base64.RawURLEncoding.DecodeString(tn.TunnelSecret); err != nil || len(raw) != 32 || tn.TunnelID != tn.Tunnel.ID {
		t.Fatalf("create = %s", r.body)
	}
	if strings.Contains(string(r.body), "secret_sha256") {
		t.Errorf("create leaks the hash: %s", r.body)
	}
	for _, path := range []string{"/api/v1/tunnels", "/api/v1/tunnels/" + tn.TunnelID} {
		body := string(e.do(t, "GET", path, nil).want(t, 200).body)
		if strings.Contains(body, tn.TunnelSecret) || strings.Contains(body, "secret") {
			t.Errorf("GET %s leaks the secret: %s", path, body)
		}
	}
	if all := decodeList[model.Tunnel](t, e.do(t, "GET", "/api/v1/tunnels", nil).want(t, 200)); len(all) != 1 || all[0].Name != "office" {
		t.Errorf("tunnels = %+v", all)
	}
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).want(t, 409)
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "Bad Name"}).want(t, 422)

	// Rotate.
	var rot tunnelSecretResp
	e.do(t, "POST", "/api/v1/tunnels/"+tn.TunnelID+"/rotate_secret", nil, "If-Match", etag(tn.Tunnel.Version+1)).want(t, 412)
	e.do(t, "POST", "/api/v1/tunnels/"+tn.TunnelID+"/rotate_secret", nil).write(t, 200).decode(t, &rot)
	if rot.TunnelSecret == "" || rot.TunnelSecret == tn.TunnelSecret {
		t.Errorf("rotate = %+v", rot)
	}

	// Pools must reference existing tunnels; referenced tunnels stay.
	eb := errorBodyOf(t, e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "p", "origins": []map[string]any{{"name": "o", "address": "tunnel:tn_missing"}}}).want(t, 422))
	if len(eb.Details) != 1 || eb.Details[0].Field != "origins[0].address" {
		t.Errorf("details = %+v", eb.Details)
	}
	var p model.Pool
	e.do(t, "POST", "/api/v1/pools", map[string]any{"name": "p", "origins": []map[string]any{{"name": "o", "address": "tunnel:" + tn.TunnelID}}}).write(t, 201).decode(t, &p)
	if code := e.do(t, "DELETE", "/api/v1/tunnels/"+tn.TunnelID, nil).want(t, 409).errCode(t); code != "in_use" {
		t.Errorf("code = %q", code)
	}
	e.do(t, "DELETE", "/api/v1/pools/"+p.ID, nil).write(t, 204)
	e.do(t, "DELETE", "/api/v1/tunnels/"+tn.TunnelID, nil).write(t, 204)
	e.do(t, "GET", "/api/v1/tunnels/"+tn.TunnelID, nil).want(t, 404)
	e.do(t, "PUT", "/api/v1/tunnels/"+tn.TunnelID, `{}`).want(t, 405)
}
