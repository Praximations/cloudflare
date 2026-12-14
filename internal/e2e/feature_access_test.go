package e2e

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// Service token headers (the edge strips them before the origin).
const (
	hdrClientID     = "Platform-Access-Client-Id"
	hdrClientSecret = "Platform-Access-Client-Secret"
)

var b64u = base64.RawURLEncoding

// signer is a test identity provider key: it publishes its public half as
// a JWK and signs compact JWS tokens.
type signer struct {
	kid, alg string
	key      crypto.Signer
}

func newSigner(t *testing.T, kid, alg string) *signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch alg {
	case "EdDSA":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case "ES256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "RS256":
		k, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil || k == nil {
		t.Fatalf("key %s: %v", alg, err)
	}
	return &signer{kid: kid, alg: alg, key: k}
}

// jwk is the public key as a JSON Web Key.
func (s *signer) jwk() map[string]string {
	m := map[string]string{"kid": s.kid, "alg": s.alg, "use": "sig"}
	switch pub := s.key.Public().(type) {
	case ed25519.PublicKey:
		m["kty"], m["crv"], m["x"] = "OKP", "Ed25519", b64u.EncodeToString(pub)
	case *ecdsa.PublicKey:
		p, err := pub.Bytes() // 0x04 || x || y
		if err != nil {
			panic(err)
		}
		m["kty"], m["crv"], m["x"], m["y"] = "EC", "P-256", b64u.EncodeToString(p[1:33]), b64u.EncodeToString(p[33:])
	case *rsa.PublicKey:
		m["kty"], m["n"], m["e"] = "RSA", b64u.EncodeToString(pub.N.Bytes()), b64u.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	}
	return m
}

// token signs claims as a compact JWS.
func (s *signer) token(t *testing.T, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": s.alg, "typ": "JWT", "kid": s.kid})
	p, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64u.EncodeToString(h) + "." + b64u.EncodeToString(p)
	var sig []byte
	switch k := s.key.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(input))
	case *ecdsa.PrivateKey:
		sum := sha256.Sum256([]byte(input))
		r, ss, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		ss.FillBytes(sig[32:])
	case *rsa.PrivateKey:
		sum := sha256.Sum256([]byte(input))
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:]); err != nil {
			t.Fatal(err)
		}
	}
	return input + "." + b64u.EncodeToString(sig)
}

func jwks(keys ...*signer) string {
	var set struct {
		Keys []map[string]string `json:"keys"`
	}
	for _, k := range keys {
		set.Keys = append(set.Keys, k.jwk())
	}
	b, _ := json.Marshal(set)
	return string(b)
}

// TestFeatureAccess protects a zone's /app/ paths with access rules over
// the auth.* signals: JWTs (RS256, ES256 and EdDSA keys from a JWKS in the
// zone's access configuration) and service tokens created through the API.
// Valid credentials pass; a wrong audience or issuer, an expired token, a
// forged signature, a wrong service token secret and no credentials at all
// are denied; a failing credential next to a valid one fails the request
// (fail closed); the edge strips the service token headers before the
// origin; a rotated secret replaces the old one.
func TestFeatureAccess(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	var mu sync.Mutex
	var seen []http.Header
	origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		_, _ = w.Write([]byte("app"))
	}))
	lastSeen := func() http.Header {
		mu.Lock()
		defer mu.Unlock()
		if len(seen) == 0 {
			return http.Header{}
		}
		return seen[len(seen)-1]
	}
	zone := webSite(t, env, "access.test", nil, origin)
	base := "/api/v1/zones/" + zone.ID

	ed, ec, rs := newSigner(t, "ed-1", "EdDSA"), newSigner(t, "ec-1", "ES256"), newSigner(t, "rs-1", "RS256")
	rogue := newSigner(t, "ed-1", "EdDSA") // same kid, unpublished key
	const issuer = "https://idp.access.test"
	if r := env.Do("PUT", base+"/access", model.AccessConfig{JWT: []model.JWTValidator{{
		Name: "idp", Issuer: issuer, Audiences: []string{"app"}, JWKS: jwks(ed, ec, rs),
	}}}); r.Status != http.StatusCreated {
		t.Fatalf("PUT access: %d %s", r.Status, r.Body)
	}
	var st struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	env.Call("POST", base+"/service_tokens", map[string]any{"name": "ci"}, &st)
	if st.ClientID == "" || len(st.ClientSecret) < 32 {
		t.Fatalf("service token: id %q, secret of %d bytes", st.ClientID, len(st.ClientSecret))
	}
	env.WaitApplied(putRules(t, env, zone.ID, "access",
		model.Rule{ID: "deny-anonymous", Expression: `http.path starts_with "/app/" and not auth.valid`, Action: "block"},
		model.Rule{ID: "admins-only", Expression: `http.path starts_with "/app/admin" and (auth.method != "jwt" or auth.claims["role"] != "admin")`, Action: "block"},
	))

	c := env.HTTPClient(0)
	const page, admin = "http://www.access.test/app/home", "http://www.access.test/app/admin/users"
	now := time.Now()
	claims := func(mod map[string]any) map[string]any {
		m := map[string]any{"iss": issuer, "aud": "app", "sub": "alice", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix()}
		for k, v := range mod {
			if v == nil {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	bearer := func(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }
	token := func(id, secret string) map[string]string {
		return map[string]string{hdrClientID: id, hdrClientSecret: secret}
	}

	expectOrigin(t, "public page", send(t, c, visit{url: "http://www.access.test/"}), "app")
	expectBlocked(t, "no credentials", send(t, c, visit{url: page}), http.StatusForbidden, "deny-anonymous")

	// JWTs of every supported algorithm.
	for _, s := range []*signer{ed, ec, rs} {
		tok := s.token(t, claims(nil))
		expectOrigin(t, s.alg+" token", send(t, c, visit{url: page, header: bearer(tok)}), "app")
		if got := lastSeen().Get("Authorization"); got != "Bearer "+tok {
			t.Errorf("%s: the origin got Authorization %q, want the visitor's token", s.alg, got)
		}
	}
	expectOrigin(t, "an audience list containing app", send(t, c, visit{url: page, header: bearer(ed.token(t, claims(map[string]any{"aud": []string{"other", "app"}})))}), "app")
	expectOrigin(t, "expired within the 60s leeway", send(t, c, visit{url: page, header: bearer(ed.token(t, claims(map[string]any{"exp": now.Add(-20 * time.Second).Unix()})))}), "app")

	rejected := map[string]string{
		"wrong audience":         ed.token(t, claims(map[string]any{"aud": "billing"})),
		"no audience":            ed.token(t, claims(map[string]any{"aud": nil})),
		"wrong issuer":           ec.token(t, claims(map[string]any{"iss": "https://evil.test"})),
		"expired":                rs.token(t, claims(map[string]any{"exp": now.Add(-5 * time.Minute).Unix()})),
		"no exp":                 ed.token(t, claims(map[string]any{"exp": nil})),
		"not yet valid":          ed.token(t, claims(map[string]any{"nbf": now.Add(10 * time.Minute).Unix()})),
		"unpublished key":        rogue.token(t, claims(nil)),
		"alg none":               b64u.EncodeToString([]byte(`{"alg":"none","kid":"ed-1"}`)) + "." + b64u.EncodeToString(mustJSON(t, claims(nil))) + ".",
		"tampered payload":       tamper(ed.token(t, claims(nil)), claims(map[string]any{"sub": "mallory"})),
		"garbage":                "not-a-token",
		"HS256 with the JWK's x": hs256(t, ed.jwk()["x"], claims(nil)),
	}
	for what, tok := range rejected {
		expectBlocked(t, what, send(t, c, visit{url: page, header: bearer(tok)}), http.StatusForbidden, "deny-anonymous")
	}

	// Claims drive the rules: only an admin JWT reaches /app/admin.
	expectOrigin(t, "admin JWT", send(t, c, visit{url: admin, header: bearer(ec.token(t, claims(map[string]any{"role": "admin"})))}), "app")
	expectBlocked(t, "user JWT on the admin path", send(t, c, visit{url: admin, header: bearer(ec.token(t, claims(map[string]any{"role": "user"})))}), http.StatusForbidden, "admins-only")

	// Service tokens.
	expectOrigin(t, "service token", send(t, c, visit{url: page, header: token(st.ClientID, st.ClientSecret)}), "app")
	if h := lastSeen(); h.Get(hdrClientID) != "" || h.Get(hdrClientSecret) != "" {
		t.Errorf("the origin got the service token headers %q / %q", h.Get(hdrClientID), clipBody(h.Get(hdrClientSecret)))
	}
	expectBlocked(t, "service token on the admin path", send(t, c, visit{url: admin, header: token(st.ClientID, st.ClientSecret)}), http.StatusForbidden, "admins-only")
	wrong := st.ClientSecret[:len(st.ClientSecret)-1] + "a"
	if wrong == st.ClientSecret {
		wrong = st.ClientSecret[:len(st.ClientSecret)-1] + "b"
	}
	expectBlocked(t, "wrong secret", send(t, c, visit{url: page, header: token(st.ClientID, wrong)}), http.StatusForbidden, "deny-anonymous")
	expectBlocked(t, "unknown client ID", send(t, c, visit{url: page, header: token("st_unknown", st.ClientSecret)}), http.StatusForbidden, "deny-anonymous")
	expectBlocked(t, "client ID without secret", send(t, c, visit{url: page, header: map[string]string{hdrClientID: st.ClientID}}), http.StatusForbidden, "deny-anonymous")
	// A failing credential is not outvoted by a valid one: fail closed.
	both := bearer(ed.token(t, claims(nil)))
	both[hdrClientID], both[hdrClientSecret] = st.ClientID, wrong
	expectBlocked(t, "valid JWT next to a wrong service token secret", send(t, c, visit{url: page, header: both}), http.StatusForbidden, "deny-anonymous")
	both = bearer(ed.token(t, claims(map[string]any{"aud": "billing"})))
	both[hdrClientID], both[hdrClientSecret] = st.ClientID, st.ClientSecret
	expectBlocked(t, "valid service token next to a wrong-audience JWT", send(t, c, visit{url: page, header: both}), http.StatusForbidden, "deny-anonymous")

	// Rotating the secret through the API retires the old one.
	var rot struct {
		ClientSecret string `json:"client_secret"`
	}
	rev := env.Call("POST", base+"/service_tokens/"+st.ClientID+"/rotate", nil, &rot)
	if rev == 0 || rot.ClientSecret == "" || rot.ClientSecret == st.ClientSecret {
		t.Fatalf("rotate: rev %d, new secret differs: %v", rev, rot.ClientSecret != st.ClientSecret)
	}
	env.WaitApplied(rev)
	expectBlocked(t, "the old secret after rotation", send(t, c, visit{url: page, header: token(st.ClientID, st.ClientSecret)}), http.StatusForbidden, "deny-anonymous")
	expectOrigin(t, "the rotated secret", send(t, c, visit{url: page, header: token(st.ClientID, rot.ClientSecret)}), "app")

	// Over HTTPS as well.
	env.WaitCertificate(zone.ID, "www.access.test")
	expectBlocked(t, "HTTPS without credentials", send(t, c, visit{url: "https://www.access.test/app/home"}), http.StatusForbidden, "deny-anonymous")
	expectOrigin(t, "HTTPS with a JWT", send(t, c, visit{url: "https://www.access.test/app/home", header: bearer(ed.token(t, claims(nil)))}), "app")
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// tamper replaces the payload of a signed token, keeping its signature.
func tamper(tok string, claims map[string]any) string {
	parts := strings.Split(tok, ".")
	p, _ := json.Marshal(claims)
	return parts[0] + "." + b64u.EncodeToString(p) + "." + parts[2]
}

// hs256 is the algorithm confusion attack: an HMAC token keyed with the
// public key's bytes.
func hs256(t *testing.T, key string, claims map[string]any) string {
	t.Helper()
	h := b64u.EncodeToString([]byte(`{"alg":"HS256","kid":"ed-1"}`))
	input := h + "." + b64u.EncodeToString(mustJSON(t, claims))
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(input))
	return input + "." + b64u.EncodeToString(m.Sum(nil))
}
