package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/policy"
	"github.com/Praximations/cloudflare/internal/store"
)

// testJWKS is a fixed Ed25519 JWKS.
func testJWKS(kid string) string {
	x := make([]byte, 32)
	for i := range x {
		x[i] = byte(i + 7)
	}
	return `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"` + base64.RawURLEncoding.EncodeToString(x) + `"}]}`
}

func accessTestCA(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAccessConfig(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	if _, err := e.svc.GetAccessConfig(ctx, z.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetAccessConfig before create: %v", err)
	}
	if _, err := e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{JWT: []model.JWTValidator{{Name: "sso", Issuer: "i", JWKS: testJWKS("k")}}}, 4); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("If-Match without a config: %v", err)
	}
	ac := &model.AccessConfig{ZoneID: "ignored", JWT: []model.JWTValidator{
		{Name: "sso", Issuer: " https://idp.example.com ", Audiences: []string{"app"}, JWKS: testJWKS("k1")},
	}}
	res, err := e.svc.PutAccessConfig(ctx, z.ID, ac, 0)
	if err != nil {
		t.Fatal(err)
	}
	out, created, rev := res.Config, res.Created, res.Rev
	if !created || out.ZoneID != z.ID || out.ID == "" || out.JWT[0].Issuer != "https://idp.example.com" {
		t.Fatalf("created %v config %+v", created, out)
	}
	if e.zoneContentRev(t, z.ID) != rev {
		t.Error("access writes must bump the zone's content revision")
	}
	if ac.ZoneID != "ignored" {
		t.Error("PutAccessConfig modified its argument")
	}
	// Replace with a CA bundle, If-Match.
	ac2 := &model.AccessConfig{ClientCAs: accessTestCA(t)}
	if _, err := e.svc.PutAccessConfig(ctx, z.ID, ac2, out.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale If-Match: %v", err)
	}
	res, err = e.svc.PutAccessConfig(ctx, z.ID, ac2, out.Version)
	if err != nil {
		t.Fatal(err)
	}
	out2 := res.Config
	if res.Created || out2.ID != out.ID || len(out2.JWT) != 0 || out2.ClientCAs == "" {
		t.Fatalf("replace: %+v %v", out2, res.Created)
	}
	got, err := e.svc.GetAccessConfig(ctx, z.ID)
	if err != nil || got.Version != out2.Version {
		t.Fatalf("GetAccessConfig = %+v, %v", got, err)
	}

	// Validation.
	_, err = e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{JWT: []model.JWTValidator{{Name: "a", Issuer: "i", JWKS: `{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`}}}, 0)
	wantValidation(t, err, "jwt[0].jwks")
	_, err = e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{}, 0)
	wantValidation(t, err, "at least one JWT validator or client_cas")
	_, err = e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{ClientCAs: "not pem"}, 0)
	wantValidation(t, err, "client_cas")
	if _, err := e.svc.PutAccessConfig(ctx, "zn_missing", ac, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown zone: %v", err)
	}

	// Delete.
	if _, _, err := e.svc.DeleteAccessConfig(ctx, z.ID, out2.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	_, rev, err = e.svc.DeleteAccessConfig(ctx, z.ID, out2.Version)
	if err != nil || e.zoneContentRev(t, z.ID) != rev {
		t.Fatalf("delete: %v", err)
	}
	if _, _, err := e.svc.DeleteAccessConfig(ctx, z.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestServiceTokens(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	z := e.zone(t, "example.com")

	exp := clock.Now().Add(time.Hour)
	tok, secret, rev, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: " ci ", ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil || len(raw) != 32 {
		t.Fatalf("secret %q is not 32 bytes of base64url: %v", secret, err)
	}
	if tok.SecretSHA256 != "" || tok.Name != "ci" || !strings.HasPrefix(tok.ID, model.PrefixServiceToken+"_") {
		t.Errorf("token = %+v; want it redacted", tok)
	}
	if e.zoneContentRev(t, z.ID) != rev {
		t.Error("token writes must bump the zone's content revision")
	}
	// Only the hash is stored.
	var stored *model.ServiceToken
	_ = e.store.View(ctx, func(tx store.Tx) error {
		stored, err = store.Get[*model.ServiceToken](tx, model.KindServiceToken, tok.ID)
		return err
	})
	if stored == nil || stored.SecretSHA256 != sha256Hex(secret) {
		t.Fatalf("stored = %+v", stored)
	}
	// Lists and gets never carry the hash.
	all, _, err := e.svc.ListServiceTokens(ctx, z.ID)
	if err != nil || len(all) != 1 || all[0].SecretSHA256 != "" {
		t.Fatalf("ListServiceTokens = %+v, %v", all, err)
	}
	one, err := e.svc.GetServiceToken(ctx, z.ID, tok.ID)
	if err != nil || one.SecretSHA256 != "" {
		t.Fatalf("GetServiceToken = %+v, %v", one, err)
	}
	if _, err := e.svc.GetServiceToken(ctx, "zn_other", tok.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token of another zone: %v", err)
	}

	// Validation and uniqueness.
	past := clock.Now().Add(-time.Second)
	_, _, _, err = e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "old", ExpiresAt: &past})
	wantValidation(t, err, "expires_at")
	far := clock.Now().Add(model.MaxServiceTokenTTL + time.Hour)
	_, _, _, err = e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "far", ExpiresAt: &far})
	wantValidation(t, err, "expires_at")
	_, _, _, err = e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: ""})
	wantValidation(t, err, "name")
	if _, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "CI"}); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate name: %v", err)
	}
	if _, _, _, err := e.svc.CreateServiceToken(ctx, "zn_missing", ServiceTokenRequest{Name: "x"}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown zone: %v", err)
	}

	// Rotate.
	if _, _, _, err := e.svc.RotateServiceToken(ctx, z.ID, tok.ID, tok.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale rotate: %v", err)
	}
	rot, secret2, _, err := e.svc.RotateServiceToken(ctx, z.ID, tok.ID, tok.Version)
	if err != nil || secret2 == secret || rot.SecretSHA256 != "" || rot.Version == tok.Version {
		t.Fatalf("rotate: %+v, %v", rot, err)
	}
	_ = e.store.View(ctx, func(tx store.Tx) error {
		stored, err = store.Get[*model.ServiceToken](tx, model.KindServiceToken, tok.ID)
		return err
	})
	if stored.SecretSHA256 != sha256Hex(secret2) {
		t.Error("rotation did not store the new hash")
	}
	// An expired token cannot be rotated, and is not published.
	clock.Advance(2 * time.Hour)
	_, _, _, err = e.svc.RotateServiceToken(ctx, z.ID, tok.ID, 0)
	wantValidation(t, err, "expired")
	keep, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	in, err := e.svc.loadInput(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(in.ServiceTokens) != 2 {
		t.Fatalf("input tokens = %d", len(in.ServiceTokens))
	}
	cfg, err := compile.Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, zc := range cfg.Zones {
		if zc.Name != "example.com" {
			continue
		}
		if zc.Access == nil || len(zc.Access.ServiceTokens) != 1 || zc.Access.ServiceTokens[0].ID != keep.ID {
			t.Errorf("published access = %+v; want only the unexpired token", zc.Access)
		}
	}

	// Delete.
	if _, _, err := e.svc.DeleteServiceToken(ctx, z.ID, keep.ID, keep.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if _, _, err := e.svc.DeleteServiceToken(ctx, z.ID, keep.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.DeleteServiceToken(ctx, z.ID, keep.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestServiceTokenLimit(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	for i := range model.MaxServiceTokens {
		if _, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: fmt.Sprintf("t%d", i)}); err != nil {
			t.Fatalf("token %d: %v", i, err)
		}
	}
	_, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "one-too-many"})
	wantValidation(t, err, "limit")
}

// accessWarningKinds returns "kind:rule" for each warning of the access
// kinds.
func accessWarningKinds(ws []RuleWarning) []string {
	var out []string
	for _, w := range ws {
		if w.Kind == compile.FindingNoAccess || w.Kind == compile.FindingNoClientCAs {
			out = append(out, w.Kind+":"+w.RuleID)
		}
	}
	return out
}

func wantAccessWarnings(t *testing.T, what string, ws []RuleWarning, want ...string) {
	t.Helper()
	got := accessWarningKinds(ws)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("%s: access warnings = %q, want %q (all: %+v)", what, got, want, ws)
	}
	for _, w := range ws {
		if w.Phase == "" || w.Message == "" {
			t.Errorf("%s: warning %+v lacks a phase or message", what, w)
		}
	}
}

// Writes that leave rules reading auth.* or tls.client.* without a way to
// authenticate (they then fail closed at the edge) say so, and service
// tokens show whether they are active.
func TestAccessWarnings(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	z := e.zone(t, "example.com")

	rules := []model.Rule{
		fwRule("need-auth", `http.path starts_with "/api" and not auth.valid`, "block"),
		fwRule("need-cert", `http.path starts_with "/admin" and not tls.client.verified`, "block"),
		fwRule("plain", `http.path == "/health"`, "allow"),
	}
	res, err := e.svc.PutRuleset(ctx, z.ID, policy.PhaseAccess, rules, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT ruleset without access", res.Warnings,
		compile.FindingNoAccess+":need-auth", compile.FindingNoClientCAs+":need-cert")

	exp := clock.Now().Add(time.Hour)
	tok, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "ci", ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Status != model.TokenActive {
		t.Errorf("created token status = %q, want %q", tok.Status, model.TokenActive)
	}
	ar, err := e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{
		JWT:       []model.JWTValidator{{Name: "sso", Issuer: "i", JWKS: testJWKS("k")}},
		ClientCAs: accessTestCA(t),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT access with JWT and CAs", ar.Warnings)
	res, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseAccess, rules, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT ruleset with access", res.Warnings)

	// Dropping the client CAs leaves need-cert unable to pass.
	ar, err = e.svc.PutAccessConfig(ctx, z.ID, &model.AccessConfig{
		JWT: []model.JWTValidator{{Name: "sso", Issuer: "i", JWKS: testJWKS("k")}},
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT access without CAs", ar.Warnings, compile.FindingNoClientCAs+":need-cert")

	// Deleting the configuration: the token still authenticates.
	ws, _, err := e.svc.DeleteAccessConfig(ctx, z.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "DELETE access", ws, compile.FindingNoClientCAs+":need-cert")
	toks, ws, err := e.svc.ListServiceTokens(ctx, z.ID)
	if err != nil || len(toks) != 1 || toks[0].Status != model.TokenActive {
		t.Fatalf("ListServiceTokens = %+v, %v", toks, err)
	}
	wantAccessWarnings(t, "GET tokens (active)", ws, compile.FindingNoClientCAs+":need-cert")

	// The last token expiring leaves nothing that authenticates.
	clock.Advance(2 * time.Hour)
	toks, ws, err = e.svc.ListServiceTokens(ctx, z.ID)
	if err != nil || len(toks) != 1 || toks[0].Status != model.TokenExpired {
		t.Fatalf("ListServiceTokens after expiry = %+v, %v", toks, err)
	}
	wantAccessWarnings(t, "GET tokens (expired)", ws,
		compile.FindingNoAccess+":need-auth", compile.FindingNoClientCAs+":need-cert")
	if one, err := e.svc.GetServiceToken(ctx, z.ID, tok.ID); err != nil || one.Status != model.TokenExpired {
		t.Errorf("GetServiceToken = %+v, %v", one, err)
	}

	// Deleting the last unexpired token.
	keep, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "keep"})
	if err != nil {
		t.Fatal(err)
	}
	_, ws, _ = e.svc.ListServiceTokens(ctx, z.ID)
	wantAccessWarnings(t, "GET tokens (one active)", ws, compile.FindingNoClientCAs+":need-cert")
	ws, _, err = e.svc.DeleteServiceToken(ctx, z.ID, keep.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "DELETE last token", ws,
		compile.FindingNoAccess+":need-auth", compile.FindingNoClientCAs+":need-cert")

	// Disabled rules and other phases are covered too: a disabled rule
	// never runs, so it does not warn.
	off := false
	res, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseAccess, []model.Rule{
		{ID: "need-auth", Expression: `not auth.valid`, Action: "block", Enabled: &off},
	}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT disabled rule", res.Warnings)
	res, err = e.svc.PutRuleset(ctx, z.ID, policy.PhaseFirewall, []model.Rule{
		fwRule("fw-auth", `auth.subject == "x"`, "allow"),
	}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	wantAccessWarnings(t, "PUT firewall rule", res.Warnings, compile.FindingNoAccess+":fw-auth")
}
