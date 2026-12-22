package api

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// connectorPEM returns the PEM of a connector's public key.
func connectorPEM(t *testing.T, alg string, seed byte) string {
	t.Helper()
	b := slices.Repeat([]byte{seed}, 32)
	var pub crypto.PublicKey = ed25519.NewKeyFromSeed(b).Public()
	if alg == edgeconfig.AlgMLDSA65 {
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
		if err != nil {
			t.Fatal(err)
		}
		pub = priv.PublicKey()
	}
	out, err := edgeconfig.EncodeTunnelKeyPEM(edgeconfig.TrustedKey{Alg: alg, Pub: pub})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// tunnelResp is every response about a tunnel's authentication.
type tunnelResp struct {
	tunnelSecretResp
	Key      model.TunnelKey         `json:"key"`
	Warnings []control.TunnelWarning `json:"warnings"`
}

func (r tunnelResp) kinds() string {
	var out []string
	for _, w := range r.Warnings {
		out = append(out, w.Kind)
	}
	return strings.Join(out, " ")
}

// noDigest fails if b shows what no response may.
func noDigest(t *testing.T, r *response) *response {
	t.Helper()
	for _, s := range []string{"secret_sha256", model.NoTunnelSecret} {
		if strings.Contains(string(r.body), s) {
			t.Errorf("the response shows %q: %s", s, r.body)
		}
	}
	return r
}

// waitStarted waits until the control plane's loops run: tunnel id, which has
// no other warning, then shows that edges may not have reported yet.
func waitStarted(t *testing.T, e *apiEnv, id string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		st, err := e.svc.TunnelStatus(t.Context(), id)
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("the control plane did not start: %+v, %v", st, err)
		}
		if len(st.Warnings) == 1 && st.Warnings[0].Kind == control.WarnTunnelConnsIncomplete {
			return
		}
	}
}

// newReportedAPI is newAPI once the edges had their time to report since the
// control plane started (control.WarnTunnelConnsIncomplete no longer shows).
func newReportedAPI(t *testing.T) *apiEnv {
	t.Helper()
	var started atomic.Bool
	e := newAPIWith(t, func(o *control.Options) {
		o.Now = func() time.Time {
			if started.Load() {
				return time.Now()
			}
			return time.Now().Add(-time.Hour)
		}
	})
	tn, _, _, err := e.svc.CreateTunnel(t.Context(), control.TunnelRequest{Name: "probe"})
	if err != nil {
		t.Fatal(err)
	}
	waitStarted(t, e, tn.ID)
	started.Store(true)
	if _, err := e.svc.DeleteTunnel(t.Context(), tn.ID, 0); err != nil {
		t.Fatal(err)
	}
	return e
}

// TestTunnelJustStartedAPI: just after a start GET and every change say that
// edges may be missing in the connections. A deletion of a key then answers
// 200 with that warning, not 204.
func TestTunnelJustStartedAPI(t *testing.T) {
	e := newAPI(t)
	var tn, c tunnelResp
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).write(t, http.StatusCreated).decode(t, &tn)
	path := "/api/v1/tunnels/" + tn.TunnelID
	waitStarted(t, e, tn.TunnelID)
	e.do(t, "GET", path, nil).want(t, 200).decode(t, &c)
	if c.kinds() != "connections_incomplete" {
		t.Fatalf("GET: %+v", c.Warnings)
	}
	if w := c.Warnings[0]; w.Field != "connections" || !strings.Contains(w.Message, "the control plane started at ") {
		t.Errorf("%+v", w)
	}
	e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": connectorPEM(t, edgeconfig.AlgEd25519, 1)}).write(t, http.StatusCreated).decode(t, &c)
	if c.kinds() != "keys_unused connections_incomplete" {
		t.Errorf("add key: %+v", c.Warnings)
	}
	e.do(t, "DELETE", path+"/keys/"+c.Key.ID, nil).write(t, http.StatusOK).decode(t, &c)
	if c.kinds() != "connections_incomplete" {
		t.Errorf("delete key: %+v", c.Warnings)
	}
}

func TestTunnelRotateGraceAPI(t *testing.T) {
	e := newReportedAPI(t)
	var tn tunnelResp
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).write(t, http.StatusCreated).decode(t, &tn)
	path := "/api/v1/tunnels/" + tn.TunnelID

	for _, body := range []string{`{"grace":"-1h"}`, `{"grace":"169h"}`, `{"grace":"1ms"}`, `{"grace":""}`, `{"grace":"soon"}`} {
		r := e.do(t, "POST", path+"/rotate_secret", body).want(t, http.StatusUnprocessableEntity)
		if eb := errorBodyOf(t, r); len(eb.Details) != 1 || eb.Details[0].Field != "grace" {
			t.Errorf("%s: %s", body, r.body)
		}
	}
	e.do(t, "POST", path+"/rotate_secret", `{"grace":24}`).want(t, http.StatusBadRequest)
	e.do(t, "POST", path+"/rotate_secret", `{"keep":"1h"}`).want(t, http.StatusBadRequest)

	// Without a body the previous secret stays valid for a day, and the
	// response says so.
	var rot tunnelResp
	before := time.Now()
	r := noDigest(t, e.do(t, "POST", path+"/rotate_secret", nil).write(t, http.StatusOK))
	r.decode(t, &rot)
	end := rot.Tunnel.PreviousSecretExpiresAt
	if d := end.Sub(before); d < 24*time.Hour-2*time.Second || d > 24*time.Hour+time.Minute || rot.TunnelSecret == "" || rot.TunnelSecret == tn.TunnelSecret {
		t.Fatalf("%s", r.body)
	}
	if rot.kinds() != "previous_secret_valid grace_old_edges" || !strings.Contains(rot.Warnings[0].Message, end.Format(time.RFC3339)) ||
		!strings.Contains(rot.Warnings[0].Message, path+"/end_secret_grace") || rot.Warnings[0].Field != "previous_secret_expires_at" {
		t.Errorf("warnings %+v", rot.Warnings)
	}
	var got tunnelResp
	noDigest(t, e.do(t, "GET", path, nil).want(t, http.StatusOK)).decode(t, &got)
	if got.kinds() != "previous_secret_valid grace_old_edges" {
		t.Errorf("GET during the grace: %+v", got.Warnings)
	}

	r = e.do(t, "POST", path+"/rotate_secret", `{"grace":"1h"}`).want(t, http.StatusConflict)
	if r.errCode(t) != "grace_active" || r.header.Get("X-Config-Revision") != "" {
		t.Errorf("%s", r.body)
	}
	r = noDigest(t, e.do(t, "POST", path+"/end_secret_grace", nil, "If-Match", etag(rot.Tunnel.Version+1)).want(t, http.StatusPreconditionFailed))
	if r.errCode(t) != "precondition_failed" {
		t.Errorf("%s", r.body)
	}
	var ended tunnelResp
	r = noDigest(t, e.do(t, "POST", path+"/end_secret_grace", nil, "If-Match", etag(rot.Tunnel.Version)).write(t, http.StatusOK))
	r.decode(t, &ended)
	if !ended.Tunnel.PreviousSecretExpiresAt.IsZero() || ended.TunnelSecret != "" || strings.Contains(string(r.body), "tunnel_secret") || len(ended.Warnings) != 0 {
		t.Errorf("%s", r.body)
	}
	if r = e.do(t, "POST", path+"/end_secret_grace", nil).want(t, http.StatusOK); r.header.Get("X-Config-Revision") != "" {
		t.Error("ending no grace reports a revision")
	}

	// "0s" revokes at once, a running grace included.
	e.do(t, "POST", path+"/rotate_secret", `{"grace":"1h"}`).write(t, http.StatusOK)
	var now tunnelResp
	e.do(t, "POST", path+"/rotate_secret", `{"grace":"0s"}`).write(t, http.StatusOK).decode(t, &now)
	if now.TunnelSecret == "" || !now.Tunnel.PreviousSecretExpiresAt.IsZero() || len(now.Warnings) != 0 {
		t.Errorf("%+v", now)
	}
	e.do(t, "POST", "/api/v1/tunnels/tn_missing/end_secret_grace", nil).want(t, http.StatusNotFound)
	e.do(t, "GET", path+"/end_secret_grace", nil).want(t, http.StatusMethodNotAllowed)
}

func TestTunnelKeysAPI(t *testing.T) {
	e := newReportedAPI(t)
	var tn tunnelResp
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).write(t, http.StatusCreated).decode(t, &tn)
	path := "/api/v1/tunnels/" + tn.TunnelID

	r := e.do(t, "PATCH", path, map[string]any{"auth": "key"}).want(t, http.StatusUnprocessableEntity)
	if eb := errorBodyOf(t, r); len(eb.Details) != 1 || eb.Details[0].Field != "auth" || !strings.Contains(eb.Message, path+"/keys") {
		t.Errorf("key without a key: %s", r.body)
	}
	e.do(t, "PATCH", path, map[string]any{"auth": "none"}).want(t, http.StatusUnprocessableEntity)
	e.do(t, "PATCH", path, `{}`).want(t, http.StatusUnprocessableEntity)
	e.do(t, "PATCH", path, map[string]any{"name": "x"}).want(t, http.StatusBadRequest)

	pub := connectorPEM(t, edgeconfig.AlgMLDSA65, 1)
	var added tunnelResp
	r = noDigest(t, e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": pub}).write(t, http.StatusCreated))
	r.decode(t, &added)
	keyPath := path + "/keys/" + added.Key.ID
	if added.Key.Alg != "mldsa65" || added.Key.PublicKeyPEM != pub || !strings.HasPrefix(added.Key.Fingerprint, "sha256:") ||
		r.header.Get("Location") != keyPath || r.header.Get("ETag") != etag(added.Tunnel.Version) || added.kinds() != "keys_unused" {
		t.Errorf("add: %s", r.body)
	}
	if code := e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": pub}).want(t, http.StatusConflict).errCode(t); code != "already_exists" {
		t.Errorf("duplicate: %s", code)
	}
	r = e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": "nonsense"}).want(t, http.StatusUnprocessableEntity)
	if eb := errorBodyOf(t, r); len(eb.Details) != 1 || eb.Details[0].Field != "public_key_pem" {
		t.Errorf("bad key: %s", r.body)
	}
	if keys := decodeList[model.TunnelKey](t, e.do(t, "GET", path+"/keys", nil).want(t, 200)); len(keys) != 1 || keys[0].PublicKeyPEM != pub {
		t.Errorf("list: %+v", keys)
	}
	var k model.TunnelKey
	e.do(t, "GET", keyPath, nil).want(t, 200).decode(t, &k)
	if k != added.Key {
		t.Errorf("get: %+v", k)
	}
	e.do(t, "GET", path+"/keys/0000000000000000", nil).want(t, http.StatusNotFound)
	e.do(t, "GET", "/api/v1/tunnels/tn_missing/keys", nil).want(t, http.StatusNotFound)
	// The tunnel lists its keys without their PEM.
	if b := string(noDigest(t, e.do(t, "GET", path, nil).want(t, 200)).body); strings.Contains(b, "BEGIN PUBLIC KEY") || !strings.Contains(b, added.Key.ID) {
		t.Errorf("tunnel: %s", b)
	}

	var mode tunnelResp
	r = noDigest(t, e.do(t, "PATCH", path, map[string]any{"auth": "key"}, "If-Match", etag(added.Tunnel.Version)).write(t, 200))
	r.decode(t, &mode)
	if mode.TunnelSecret != "" || strings.Contains(string(r.body), "tunnel_secret") || mode.Tunnel.Auth != "key" || mode.kinds() != "key_auth_old_edges" {
		t.Errorf("key: %s", r.body)
	}
	if r = e.do(t, "PATCH", path, map[string]any{"auth": "key"}).want(t, 200); r.header.Get("X-Config-Revision") != "" {
		t.Error("an unchanged mode reports a revision")
	}
	r = e.do(t, "POST", path+"/rotate_secret", nil).want(t, http.StatusUnprocessableEntity)
	if eb := errorBodyOf(t, r); len(eb.Details) != 1 || eb.Details[0].Field != "auth" {
		t.Errorf("rotate on key: %s", r.body)
	}
	e.do(t, "DELETE", keyPath, nil, "If-Match", etag(1)).want(t, http.StatusPreconditionFailed)
	var del tunnelResp
	e.do(t, "DELETE", keyPath, nil).write(t, 200).decode(t, &del)
	if del.kinds() != "no_keys key_auth_old_edges" {
		t.Errorf("delete the last key: %+v", del.Warnings)
	}
	e.do(t, "DELETE", keyPath, nil).want(t, http.StatusNotFound)
	var back tunnelResp
	e.do(t, "PATCH", path, map[string]any{"auth": "secret"}).write(t, 200).decode(t, &back)
	if back.TunnelSecret == "" || back.TunnelSecret == tn.TunnelSecret || back.Tunnel.Auth != "" {
		t.Errorf("back to secret: %+v", back)
	}
	// With nothing to say, a delete answers 204.
	e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": pub}).write(t, http.StatusCreated)
	e.do(t, "DELETE", keyPath, nil).write(t, http.StatusNoContent)

	var lab tunnelResp
	r = noDigest(t, e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "lab", "auth": "key"}).write(t, http.StatusCreated))
	r.decode(t, &lab)
	if lab.TunnelSecret != "" || strings.Contains(string(r.body), "tunnel_secret") || lab.kinds() != "no_keys key_auth_old_edges" {
		t.Errorf("created on key: %s", r.body)
	}
	e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "bad", "auth": "none"}).want(t, http.StatusUnprocessableEntity)
}

func TestTunnelConnectionsAPI(t *testing.T) {
	e := newReportedAPI(t)
	var tn tunnelResp
	r := e.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).write(t, http.StatusCreated)
	r.decode(t, &tn)
	if err := e.hub.Report(context.Background(), configsync.Status{
		EdgeID: "e1", Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: r.rev(t)}, Tunnels: []string{tn.TunnelID},
		TunnelAuth: []configsync.TunnelAuthCount{{ID: tn.TunnelID, Secret: 2, Key: 1}},
	}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		model.Tunnel
		Connections map[string]int `json:"connections"`
	}
	r = e.do(t, "GET", "/api/v1/tunnels/"+tn.TunnelID, nil).want(t, 200)
	r.decode(t, &got)
	if got.Name != "office" || len(got.Connections) != 3 || got.Connections["edges"] != 1 || got.Connections["secret"] != 2 || got.Connections["key"] != 1 {
		t.Errorf("%s", r.body)
	}
	if r.header.Get("ETag") != etag(tn.Tunnel.Version) {
		t.Errorf("ETag %s", r.header.Get("ETag"))
	}

	// Every change says that the live edge does not run it yet, a deletion
	// included, and GET goes on saying so while it does not, even when it
	// has no connection of the tunnel left.
	path := "/api/v1/tunnels/" + tn.TunnelID
	var c tunnelResp
	e.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": connectorPEM(t, edgeconfig.AlgEd25519, 1)}).write(t, http.StatusCreated).decode(t, &c)
	if c.kinds() != "keys_unused edges_pending" || c.Warnings[1].Field != "connections" {
		t.Errorf("add key: %+v", c.Warnings)
	}
	e.do(t, "DELETE", path+"/keys/"+c.Key.ID, nil).write(t, http.StatusOK).decode(t, &c)
	if c.kinds() != "edges_pending" {
		t.Errorf("delete key: %+v", c.Warnings)
	}
	if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: "e1", Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: 1}}); err != nil {
		t.Fatal(err)
	}
	r = e.do(t, "GET", path, nil).want(t, 200)
	got.Connections = nil
	r.decode(t, &got)
	if len(got.Connections) != 2 || got.Connections["edges"] != 0 || got.Connections["pending_edges"] != 1 || !strings.Contains(string(r.body), `"kind":"edges_pending"`) {
		t.Errorf("GET: %s", r.body)
	}
}

// TestTunnelAuthAudited: every change is in the audit log, whose entry
// leads to the control plane's log line that says what changed.
func TestTunnelAuthAudited(t *testing.T) {
	e := newAPI(t)
	var logs logBuffer
	svc, err := control.New(control.Options{Store: e.store, Hub: e.hub, Logger: logs.logger()})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	logged := *e
	logged.svc = svc
	a := logged.withOptions(t, Options{Tokens: []string{testToken}, Audit: openTestAudit(t, file, AuditOptions{})})

	var tn, added tunnelResp
	a.do(t, "POST", "/api/v1/tunnels", map[string]any{"name": "office"}).write(t, http.StatusCreated).decode(t, &tn)
	path := "/api/v1/tunnels/" + tn.TunnelID
	r := a.do(t, "POST", path+"/keys", map[string]any{"public_key_pem": connectorPEM(t, edgeconfig.AlgEd25519, 1)}).write(t, http.StatusCreated)
	r.decode(t, &added)
	ids := map[string]string{r.header.Get("X-Request-ID"): "tunnel key added"}
	do := func(msg, method, p string, body any) {
		t.Helper()
		ids[a.do(t, method, p, body).want(t, 200).header.Get("X-Request-ID")] = msg
	}
	do("tunnel secret rotated", "POST", path+"/rotate_secret", nil)
	do("tunnel secret grace ended", "POST", path+"/end_secret_grace", nil)
	do("tunnel auth changed", "PATCH", path, map[string]any{"auth": "key"})
	do("tunnel key deleted", "DELETE", path+"/keys/"+added.Key.ID, nil)

	outcomes := map[string]int{}
	for _, en := range readAudit(t, file) {
		if en.Kind == AuditOutcome && en.Status < 300 {
			outcomes[en.RequestID]++
		}
	}
	for id, msg := range ids {
		if len(id) != 16 || outcomes[id] != 1 {
			t.Errorf("%s: request %q has %d outcomes in the audit log", msg, id, outcomes[id])
		}
		found := false
		for line := range strings.Lines(logs.String()) {
			found = found || strings.Contains(line, msg) && strings.Contains(line, id)
		}
		if !found {
			t.Errorf("no log line %q with request %s", msg, id)
		}
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{tn.TunnelSecret, sha256Hex(tn.TunnelSecret), "BEGIN PUBLIC KEY"} {
		if bytes.Contains(raw, []byte(s)) || strings.Contains(logs.String(), s) {
			t.Errorf("a log holds %.12s...", s)
		}
	}
}

// TestTunnelAuthPermissions: reading a tunnel's keys takes an unscoped
// token, changing how it authenticates an operator.
func TestTunnelAuthPermissions(t *testing.T) {
	e := newAuthEnv(t)
	const path = "/api/v1/tunnels/tn_missing"
	for _, tc := range []struct {
		method, path string
		allowed      []string
	}{
		{"GET", path + "/keys", []string{sViewer, sApprove, sOper, sV2Admin}},
		{"GET", path + "/keys/0000000000000000", []string{sViewer, sApprove, sOper, sV2Admin}},
		{"PATCH", path, []string{sOper, sV2Admin}},
		{"POST", path + "/rotate_secret", []string{sOper, sV2Admin}},
		{"POST", path + "/end_secret_grace", []string{sOper, sV2Admin}},
		{"POST", path + "/keys", []string{sOper, sV2Admin}},
		{"DELETE", path + "/keys/0000000000000000", []string{sOper, sV2Admin}},
	} {
		for _, token := range []string{sViewer, sScoped, sEditor, sApprove, sOper, sV2Admin} {
			body := map[string]map[string]any{"PATCH": {"auth": "secret"}, "POST": {"public_key_pem": connectorPEM(t, edgeconfig.AlgEd25519, 1)}}[tc.method]
			var b any
			if body != nil && !strings.Contains(tc.path, "secret") {
				b = body
			}
			want := http.StatusForbidden
			if slices.Contains(tc.allowed, token) {
				want = http.StatusNotFound
			}
			if r := e.as(t, token, tc.method, tc.path, b); r.status != want {
				t.Errorf("%s %s with %s: %d, want %d", tc.method, tc.path, token, r.status, want)
			}
		}
	}
}
