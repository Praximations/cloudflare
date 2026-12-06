package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func okpJWKS(kid string) string {
	x := make([]byte, 32)
	for i := range x {
		x[i] = byte(i + 3)
	}
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"` + base64.RawURLEncoding.EncodeToString(x) + `"}]}`
}

func TestAccessAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	ap := "/api/v1/zones/" + z.ID + "/access"
	e.do(t, "GET", ap, nil).want(t, 404)
	cfg := map[string]any{"jwt": []map[string]any{{"name": "sso", "issuer": "https://idp.example.com", "audiences": []string{"app"}, "jwks": okpJWKS("k1")}}}
	var ac model.AccessConfig
	e.do(t, "PUT", ap, cfg).write(t, http.StatusCreated).decode(t, &ac)
	if ac.ID == "" || ac.ZoneID != z.ID || len(ac.JWT) != 1 {
		t.Fatalf("access = %+v", ac)
	}
	e.do(t, "PUT", ap, cfg, "If-Match", etag(ac.Version+1)).want(t, 412)
	cfg["jwt"].([]map[string]any)[0]["header"] = "X-Token"
	r := e.do(t, "PUT", ap, cfg, "If-Match", etag(ac.Version)).write(t, 200)
	r.decode(t, &ac)
	if ac.JWT[0].Header != "X-Token" {
		t.Errorf("access = %+v", ac)
	}
	e.do(t, "GET", ap, nil).want(t, 200).decode(t, &ac)

	eb := errorBodyOf(t, e.do(t, "PUT", ap, map[string]any{"jwt": []map[string]any{{"name": "sso", "issuer": "i", "jwks": `{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`}}}).want(t, 422))
	if len(eb.Details) != 1 || eb.Details[0].Field != "jwt[0].jwks" || !strings.Contains(eb.Details[0].Message, "symmetric") {
		t.Errorf("details = %+v", eb.Details)
	}
	e.do(t, "PUT", ap, map[string]any{"client_cas": "not pem"}).want(t, 422)
	e.do(t, "PUT", "/api/v1/zones/zn_missing/access", cfg).want(t, 404)
	e.do(t, "DELETE", ap, nil, "If-Match", etag(ac.Version+1)).want(t, 412)
	e.do(t, "DELETE", ap, nil).write(t, 204)
	e.do(t, "DELETE", ap, nil).want(t, 404)
}

type tokenSecretResp struct {
	ClientID     string             `json:"client_id"`
	ClientSecret string             `json:"client_secret"`
	ServiceToken model.ServiceToken `json:"service_token"`
}

func TestServiceTokensAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	tp := "/api/v1/zones/" + z.ID + "/service_tokens"

	var created tokenSecretResp
	r := e.do(t, "POST", tp, map[string]any{"name": "ci"}).write(t, http.StatusCreated)
	r.decode(t, &created)
	raw, err := base64.RawURLEncoding.DecodeString(created.ClientSecret)
	if err != nil || len(raw) != 32 || created.ClientID == "" || created.ClientID != created.ServiceToken.ID {
		t.Fatalf("create = %s", r.body)
	}
	if strings.Contains(string(r.body), "secret_sha256") || r.header.Get("Location") != tp+"/"+created.ClientID {
		t.Errorf("create body/Location: %s %q", r.body, r.header.Get("Location"))
	}
	secret := created.ClientSecret
	sum := sha256.Sum256([]byte(secret))

	// The secret never appears again: not in lists, gets, or the store.
	for _, path := range []string{tp, tp + "/" + created.ClientID} {
		body := string(e.do(t, "GET", path, nil).want(t, 200).body)
		if strings.Contains(body, secret) || strings.Contains(body, hex.EncodeToString(sum[:])) || strings.Contains(body, "secret") {
			t.Errorf("GET %s leaks the secret: %s", path, body)
		}
	}
	if toks := decodeList[model.ServiceToken](t, e.do(t, "GET", tp, nil).want(t, 200)); len(toks) != 1 || toks[0].Name != "ci" {
		t.Errorf("tokens = %+v", toks)
	}
	var stored *model.ServiceToken
	_ = e.store.View(t.Context(), func(tx store.Tx) error {
		stored, err = store.Get[*model.ServiceToken](tx, model.KindServiceToken, created.ClientID)
		return err
	})
	if stored == nil || stored.SecretSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("stored = %+v", stored)
	}

	// Validation.
	e.do(t, "POST", tp, map[string]any{"name": "CI"}).want(t, 409)
	e.do(t, "POST", tp, map[string]any{"name": "old", "expires_at": "2001-01-01T00:00:00Z"}).want(t, 422)
	e.do(t, "POST", tp, map[string]any{"name": "far", "expires_at": "2099-01-01T00:00:00Z"}).want(t, 422)
	e.do(t, "POST", tp, map[string]any{"name": "x", "secret_sha256": strings.Repeat("a", 64)}).want(t, 400)
	e.do(t, "POST", "/api/v1/zones/zn_missing/service_tokens", map[string]any{"name": "x"}).want(t, 404)

	// Rotate.
	var rot tokenSecretResp
	e.do(t, "POST", tp+"/"+created.ClientID+"/rotate", nil, "If-Match", etag(created.ServiceToken.Version+1)).want(t, 412)
	r = e.do(t, "POST", tp+"/"+created.ClientID+"/rotate", nil).write(t, 200)
	r.decode(t, &rot)
	if rot.ClientSecret == "" || rot.ClientSecret == secret || rot.ClientID != created.ClientID || strings.Contains(string(r.body), "secret_sha256") {
		t.Errorf("rotate = %s", r.body)
	}
	e.do(t, "POST", tp+"/st_missing/rotate", nil).want(t, 404)
	e.do(t, "GET", tp+"/"+created.ClientID+"/rotate", nil).want(t, 405)

	// Delete.
	e.do(t, "DELETE", tp+"/"+created.ClientID, nil).write(t, 204)
	e.do(t, "GET", tp+"/"+created.ClientID, nil).want(t, 404)
}

// accessWarningsOf decodes the "warnings" of a response body as
// "kind:rule_id".
func accessWarningsOf(t *testing.T, r *response) []string {
	t.Helper()
	var body struct {
		Warnings *[]struct {
			Kind   string `json:"kind"`
			Phase  string `json:"phase"`
			RuleID string `json:"rule_id"`
		} `json:"warnings"`
	}
	r.decode(t, &body)
	if body.Warnings == nil {
		t.Fatalf("no warnings field: %s", r.body)
	}
	var out []string
	for _, w := range *body.Warnings {
		out = append(out, w.Kind+":"+w.RuleID)
	}
	return out
}

// The API shows when rules read access signals the zone cannot produce
// (they fail closed), and whether each service token is active.
func TestAccessWarningsAPI(t *testing.T) {
	e := newAPI(t)
	z := e.createZone(t, "example.com")
	ap := "/api/v1/zones/" + z.ID + "/access"
	tp := "/api/v1/zones/" + z.ID + "/service_tokens"

	var created tokenSecretResp
	e.do(t, "POST", tp, map[string]any{"name": "ci"}).write(t, http.StatusCreated).decode(t, &created)
	if created.ServiceToken.Status != model.TokenActive {
		t.Errorf("created token status = %q", created.ServiceToken.Status)
	}
	rules := map[string]any{"rules": []map[string]any{
		{"id": "need-auth", "expression": `not auth.valid`, "action": "block"},
		{"id": "need-cert", "expression": `not tls.client.verified`, "action": "block"},
	}}
	r := e.do(t, "PUT", "/api/v1/zones/"+z.ID+"/rulesets/access", rules).write(t, http.StatusCreated)
	if got := strings.Join(accessWarningsOf(t, r), ","); got != "no_client_cas:need-cert" {
		t.Errorf("PUT ruleset warnings = %q", got)
	}
	r = e.do(t, "GET", tp, nil).want(t, 200)
	if got := strings.Join(accessWarningsOf(t, r), ","); got != "no_client_cas:need-cert" {
		t.Errorf("GET tokens warnings = %q", got)
	}
	if toks := decodeList[model.ServiceToken](t, r); len(toks) != 1 || toks[0].Status != model.TokenActive {
		t.Errorf("tokens = %+v", toks)
	}
	if one := e.do(t, "GET", tp+"/"+created.ClientID, nil).want(t, 200); !strings.Contains(string(one.body), `"status":"active"`) {
		t.Errorf("GET token = %s", one.body)
	}

	// PUT access reports what remains unsatisfied.
	cfg := map[string]any{"jwt": []map[string]any{{"name": "sso", "issuer": "https://idp.example.com", "jwks": okpJWKS("k1")}}}
	r = e.do(t, "PUT", ap, cfg).write(t, http.StatusCreated)
	var ac model.AccessConfig
	r.decode(t, &ac)
	if ac.ID == "" || len(ac.JWT) != 1 {
		t.Errorf("PUT access body = %s", r.body)
	}
	if got := strings.Join(accessWarningsOf(t, r), ","); got != "no_client_cas:need-cert" {
		t.Errorf("PUT access warnings = %q", got)
	}

	// Deleting the last token while the access config remains: auth still
	// works, no new warning; deleting the config then leaves nothing.
	r = e.do(t, "DELETE", tp+"/"+created.ClientID, nil).write(t, 200)
	if got := strings.Join(accessWarningsOf(t, r), ","); got != "no_client_cas:need-cert" {
		t.Errorf("DELETE token warnings = %q", got)
	}
	r = e.do(t, "DELETE", ap, nil).write(t, 200)
	if got := strings.Join(accessWarningsOf(t, r), ","); got != "no_access:need-auth,no_client_cas:need-cert" {
		t.Errorf("DELETE access warnings = %q", got)
	}

	// Without rules reading access signals, deletes stay 204 No Content.
	e.do(t, "DELETE", "/api/v1/zones/"+z.ID+"/rulesets/access", nil).write(t, 204)
	e.do(t, "POST", tp, map[string]any{"name": "ci2"}).write(t, http.StatusCreated).decode(t, &created)
	e.do(t, "DELETE", tp+"/"+created.ClientID, nil).write(t, 204)
	e.do(t, "PUT", ap, cfg).write(t, http.StatusCreated)
	e.do(t, "DELETE", ap, nil).write(t, 204)
}
