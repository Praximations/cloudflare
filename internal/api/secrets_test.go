package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// secretsEnv is newAuthEnv with other options (an audit log).
type secretsEnv struct {
	*authEnv
}

func newSecretsEnv(t *testing.T, o Options) *secretsEnv {
	t.Helper()
	e := newAPI(t)
	za := e.createZone(t, "a.test")
	path := writeTokenFile(t, filepath.Join(t.TempDir(), "tokens"),
		tokDef{name: "editor-a", secret: sEditor, role: RoleEditor, zones: []string{za.ID}},
		tokDef{name: "viewer", secret: sViewer, role: RoleViewer},
		tokDef{name: "viewer-a", secret: sScoped, role: RoleViewer, zones: []string{za.ID}},
		tokDef{name: "approver", secret: sApprove, role: RoleApprover},
		tokDef{name: "operator", secret: sOper, role: RoleOperator},
		tokDef{name: "admin", secret: sV2Admin, role: RoleAdmin})
	ts, err := NewTokenStore([]string{path}, 0, nil, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	o.Tokens, o.TokenStore = []string{testToken}, ts
	return &secretsEnv{&authEnv{apiEnv: e.withOptions(t, o), a: za}}
}

// storedSecrets returns the secrets the store holds (signing, next,
// previous), base64 as stored.
func storedSecrets(t *testing.T, st *store.Memory) []string {
	t.Helper()
	var out []string
	err := st.View(context.Background(), func(tx store.Tx) error {
		item, err := store.Get[*model.SystemItem](tx, model.KindSystem, "platform_secret")
		if err != nil {
			return err
		}
		var d map[string]any
		if err := json.Unmarshal(item.Data, &d); err != nil {
			return err
		}
		for _, k := range []string{"secret", "next_secret", "previous_secret"} {
			if s, ok := d[k].(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestPlatformSecretRoutesPermissions: every unscoped token reads the
// states; only an admin token (never limited to zones) changes them.
func TestPlatformSecretRoutesPermissions(t *testing.T) {
	e := newSecretsEnv(t, Options{})
	for _, path := range []string{"/api/v1/platform_secret/rotation", "/api/v1/acme_account"} {
		for _, sec := range []string{sViewer, sApprove, sOper, sV2Admin} {
			e.as(t, sec, "GET", path, nil).want(t, http.StatusOK)
		}
		for _, sec := range []string{sEditor, sScoped} {
			e.as(t, sec, "GET", path, nil).want(t, http.StatusForbidden)
		}
	}
	for _, path := range []string{"/api/v1/platform_secret/rotation", "/api/v1/platform_secret/rotation/abort", "/api/v1/acme_account/rollover"} {
		for _, sec := range []string{sViewer, sApprove, sOper, sEditor, sScoped} {
			if r := e.as(t, sec, "POST", path, nil); r.status != http.StatusForbidden {
				t.Errorf("%s by %s: %d, want 403", path, sec, r.status)
			}
		}
	}
	if st, _ := e.svc.PlatformSecretStatus(context.Background()); st.Rotation != nil {
		t.Fatal("a refused request started a rotation")
	}
	e.as(t, sV2Admin, "POST", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusAccepted)
	e.as(t, sV2Admin, "POST", "/api/v1/platform_secret/rotation/abort", nil).want(t, http.StatusOK)
	e.as(t, sV2Admin, "POST", "/api/v1/acme_account/rollover", nil).want(t, http.StatusNotFound) // no ACME issuer
}

// TestPlatformSecretRotateStatusCodes: 202 with warnings and the phase's
// revision, 409 while a rotation runs, 400 for a body other than {}, and
// abort's answers.
func TestPlatformSecretRotateStatusCodes(t *testing.T) {
	e := newAPI(t)
	var st struct {
		Rotation *struct {
			ID        string `json:"id"`
			Phase     string `json:"phase"`
			PhaseRev  uint64 `json:"phase_rev"`
			NextPhase string `json:"next_phase"`
		} `json:"rotation"`
		LastRotation *struct {
			ID        string    `json:"id"`
			AbortedAt time.Time `json:"aborted_at"`
		} `json:"last_rotation"`
		SecretSince *time.Time `json:"secret_since"`
		RetireGrace string     `json:"retire_grace"`
		StallAfter  string     `json:"stall_after"`
		Warnings    []string   `json:"warnings"`
	}
	e.do(t, "GET", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusOK).decode(t, &st)
	if st.Rotation != nil || st.RetireGrace != "37m0s" || st.StallAfter != "1h0m0s" || st.SecretSince == nil {
		t.Fatalf("status %+v", st)
	}
	if code := e.do(t, "POST", "/api/v1/platform_secret/rotation", `{"now":true}`).want(t, http.StatusBadRequest).errCode(t); code != "bad_request" {
		t.Fatalf("code %q", code)
	}
	r := e.do(t, "POST", "/api/v1/platform_secret/rotation", "{}").want(t, http.StatusAccepted)
	r.decode(t, &st)
	if st.Rotation == nil || st.Rotation.Phase != "accept" || st.Rotation.NextPhase != "sign" ||
		r.header.Get("X-Config-Revision") != strconv.FormatUint(st.Rotation.PhaseRev, 10) {
		t.Fatalf("rotation %+v, revision header %q", st.Rotation, r.header.Get("X-Config-Revision"))
	}
	// Every edge accepts what the previous key signs until the rotation
	// takes that key from it: no warning may promise otherwise.
	if len(st.Warnings) != 3 || !strings.Contains(st.Warnings[0], "signed with the new key") || !strings.Contains(st.Warnings[0], "signed with the previous key") ||
		!strings.Contains(st.Warnings[1], "forged with the previous key pass until") || strings.Contains(strings.Join(st.Warnings, " "), "never accept") {
		t.Fatalf("warnings %q", st.Warnings)
	}
	id := st.Rotation.ID
	r = e.do(t, "POST", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusConflict)
	if code := r.errCode(t); code != "rotation_in_progress" || !strings.Contains(string(r.body), id) {
		t.Fatalf("second rotation: %s %s", code, r.body)
	}
	r = e.do(t, "POST", "/api/v1/platform_secret/rotation/abort", nil).want(t, http.StatusOK)
	r.decode(t, &st)
	if st.Rotation != nil || st.LastRotation == nil || st.LastRotation.ID != id || st.LastRotation.AbortedAt.IsZero() || r.header.Get("X-Config-Revision") == "" {
		t.Fatalf("after abort: %s", r.body)
	}
	if code := e.do(t, "POST", "/api/v1/platform_secret/rotation/abort", nil).want(t, http.StatusConflict).errCode(t); code != "no_rotation" {
		t.Fatalf("abort without a rotation: %q", code)
	}
	e.do(t, "POST", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusAccepted)
}

// apiFakeACME is an "acme" issuer whose rollover answers err.
type apiFakeACME struct {
	err    error
	expect string
}

func (f *apiFakeACME) Name() string { return "acme" }

func (f *apiFakeACME) Issue(context.Context, certs.IssueRequest) (*certs.Issued, error) {
	return nil, errors.New("no issuance")
}

func (f *apiFakeACME) RolloverAccountKey(ctx context.Context, expect string) (*certs.AccountRollover, error) {
	f.expect = expect
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	return &certs.AccountRollover{AccountURL: "https://ca.test/acct/7", KeyType: "ecdsa-p256", KeyThumbprint: "tp-new",
		PreviousKeyThumbprint: "tp-old", At: time.Unix(1700000000, 0).UTC(), Warnings: []string{"store the new key"}}, nil
}

func (f *apiFakeACME) ResolvePendingAccountKey(context.Context) (bool, error) { return false, nil }

func (f *apiFakeACME) AccountStatus() certs.AccountStatus {
	return certs.AccountStatus{AccountURL: "https://ca.test/acct/7", KeyType: "ecdsa-p256", KeyThumbprint: "tp-old", KeyFile: "/k"}
}

func (f *apiFakeACME) AccountWarnings() []string { return nil }

// TestACMERolloverStatusCodes maps every outcome of a rollover.
func TestACMERolloverStatusCodes(t *testing.T) {
	e := newAPI(t)
	var acct map[string]any
	e.do(t, "GET", "/api/v1/acme_account", nil).want(t, http.StatusOK).decode(t, &acct)
	if acct["configured"] != false {
		t.Fatalf("account %v", acct)
	}
	if code := e.do(t, "POST", "/api/v1/acme_account/rollover", nil).want(t, http.StatusNotFound).errCode(t); code != "not_configured" {
		t.Fatalf("code %q", code)
	}
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{certs.ErrRolloverBusy, http.StatusConflict, "acme_rollover_in_progress"},
		{fmt.Errorf("%w: no account yet", certs.ErrRolloverUnavailable), http.StatusConflict, "rollover_unavailable"},
		{&certs.KeyChangedError{Current: "tp-now"}, http.StatusConflict, "acme_key_changed"},
		{&certs.RolloverRefusedError{Err: errors.New("badPublicKey")}, http.StatusBadGateway, "acme_ca_error"},
		{fmt.Errorf("%w: kept", certs.ErrRolloverUnresolved), http.StatusServiceUnavailable, "acme_rollover_unresolved"},
		{context.DeadlineExceeded, http.StatusGatewayTimeout, "timeout"},
	} {
		f := &apiFakeACME{err: c.err}
		e.svc.RegisterIssuer(f)
		r := e.do(t, "POST", "/api/v1/acme_account/rollover", map[string]string{"expect_key_thumbprint": "tp-old"})
		if r.status != c.status || r.errCode(t) != c.code {
			t.Errorf("%v: %d %s, want %d %s", c.err, r.status, r.body, c.status, c.code)
		}
		if f.expect != "tp-old" {
			t.Errorf("expect_key_thumbprint not passed: %q", f.expect)
		}
	}
	f := &apiFakeACME{}
	e.svc.RegisterIssuer(f)
	e.do(t, "POST", "/api/v1/acme_account/rollover", `{"expect":"x"}`).want(t, http.StatusBadRequest)
	var res map[string]any
	e.do(t, "POST", "/api/v1/acme_account/rollover", nil).want(t, http.StatusOK).decode(t, &res)
	if res["outcome"] != "rolled_over" || res["key_thumbprint"] != "tp-new" || res["previous_key_thumbprint"] != "tp-old" ||
		res["key_type"] != "ecdsa-p256" || res["account_url"] != "https://ca.test/acct/7" || res["at"] != "2023-11-14T22:13:20Z" {
		t.Fatalf("result %v", res)
	}
	e.do(t, "GET", "/api/v1/acme_account", nil).want(t, http.StatusOK).decode(t, &acct)
	if acct["configured"] != true || acct["rollover_available"] != true || acct["key_thumbprint"] != "tp-old" || acct["pending"] != false {
		t.Fatalf("account %v", acct)
	}
}

// TestSecretRoutesAuditNoSecrets: the changes are audited (intent and
// outcome), and neither the audit log nor any answer holds a secret.
func TestSecretRoutesAuditNoSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := newSecretsEnv(t, Options{Audit: openTestAudit(t, path, AuditOptions{})})
	e.svc.RegisterIssuer(&apiFakeACME{})
	var bodies [][]byte
	keep := func(r *response) { bodies = append(bodies, r.body) }
	keep(e.as(t, sV2Admin, "POST", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusAccepted))
	secrets := storedSecrets(t, e.apiEnv.store)
	if len(secrets) != 2 {
		t.Fatalf("%d stored secrets during phase accept, want 2", len(secrets))
	}
	keep(e.as(t, sV2Admin, "POST", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusConflict))
	keep(e.as(t, sViewer, "GET", "/api/v1/platform_secret/rotation", nil).want(t, http.StatusOK))
	keep(e.as(t, sV2Admin, "POST", "/api/v1/platform_secret/rotation/abort", nil).want(t, http.StatusOK))
	keep(e.as(t, sV2Admin, "POST", "/api/v1/acme_account/rollover", nil).want(t, http.StatusOK))
	keep(e.as(t, sViewer, "GET", "/api/v1/acme_account", nil).want(t, http.StatusOK))
	keep(e.as(t, sViewer, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK))
	entries := readAudit(t, path)
	var got []string
	for _, en := range entries {
		got = append(got, fmt.Sprintf("%s %s %s %d", en.Kind, en.Method, en.Path, en.Status))
	}
	want := []string{
		"intent POST /api/v1/platform_secret/rotation 0", "outcome POST /api/v1/platform_secret/rotation 202",
		"intent POST /api/v1/platform_secret/rotation 0", "outcome POST /api/v1/platform_secret/rotation 409",
		"intent POST /api/v1/platform_secret/rotation/abort 0", "outcome POST /api/v1/platform_secret/rotation/abort 200",
		"intent POST /api/v1/acme_account/rollover 0", "outcome POST /api/v1/acme_account/rollover 200",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("audit entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		for _, b := range append(bodies, raw) {
			if bytes.Contains(b, []byte(s)) || bytes.Contains(b, []byte(strings.TrimRight(s, "="))) {
				t.Fatalf("a secret reached an answer or the audit log: %s", b)
			}
		}
	}
}
