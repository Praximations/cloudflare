package conformance

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

var b64 = base64.RawURLEncoding

// signer is a key the tests sign JWTs with, and its public JWK.
type signer struct {
	name string
	alg  string         // JWS alg of the tokens
	jwk  map[string]any // public JWK as published
	sign func(input []byte) []byte
}

func rsaSigner(t *testing.T, name string, bits int, alg string) signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "RSA", "kid": name, "n": b64.EncodeToString(k.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(k.E)).Bytes())}
	if alg != "" {
		jwk["alg"] = alg
	}
	return signer{name: name, alg: "RS256", jwk: jwk, sign: func(in []byte) []byte {
		h := sha256.Sum256(in)
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

func ecSigner(t *testing.T, name string, withAlg bool) signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := k.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	raw := pub.Bytes() // 0x04 || X || Y
	jwk := map[string]any{"kty": "EC", "crv": "P-256", "kid": name, "x": b64.EncodeToString(raw[1:33]), "y": b64.EncodeToString(raw[33:]), "use": "sig"}
	if withAlg {
		jwk["alg"] = "ES256"
	}
	return signer{name: name, alg: "ES256", jwk: jwk, sign: func(in []byte) []byte {
		h := sha256.Sum256(in)
		r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return sig
	}}
}

func edSigner(t *testing.T, name string, withAlg bool) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": name, "x": b64.EncodeToString(pub)}
	if withAlg {
		jwk["alg"] = "EdDSA"
	}
	return signer{name: name, alg: "EdDSA", jwk: jwk, sign: func(in []byte) []byte { return ed25519.Sign(priv, in) }}
}

func jwks(keys ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return string(b)
}

// token returns a JWT signed by s for issuer and audience, valid at now.
func (s signer) token(issuer, audience, subject string, now time.Time) string {
	h, _ := json.Marshal(map[string]any{"alg": s.alg, "typ": "JWT", "kid": s.name})
	c, _ := json.Marshal(map[string]any{"iss": issuer, "aud": audience, "sub": subject, "exp": now.Add(time.Hour).Unix(), "iat": now.Unix()})
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	return input + "." + b64.EncodeToString(s.sign([]byte(input)))
}

// Every key the control plane accepts is usable at the edge: the published
// Access section compiles at the edge without error or skipped key, and a
// token signed with each key authenticates.
func TestJWKSAcceptedByControlPlaneVerifyAtEdge(t *testing.T) {
	signers := []signer{
		rsaSigner(t, "rsa-2048", 2048, ""),
		rsaSigner(t, "rsa-3072-rs256", 3072, "RS256"),
		rsaSigner(t, "rsa-4096", 4096, "RS256"),
		ecSigner(t, "p256-es256", true),
		ecSigner(t, "p256", false),
		edSigner(t, "ed25519-eddsa", true),
		edSigner(t, "ed25519", false),
	}
	const issuer, audience = "https://idp.example.com", "app"
	c := newCP(t)
	z := c.zone(t, "example.com", nil)
	var validators []model.JWTValidator
	for i, s := range signers {
		doc := jwks(s.jwk)
		if err := model.ValidateJWKS(doc); err != nil {
			t.Fatalf("%s: the control plane rejects %s: %v", s.name, doc, err)
		}
		validators = append(validators, model.JWTValidator{Name: s.name, Issuer: issuer + "/" + s.name, Audiences: []string{audience}, JWKS: doc})
		if i == 0 {
			// One validator with every key, so kid selection is covered.
			var all []map[string]any
			for _, o := range signers {
				all = append(all, o.jwk)
			}
			validators = append(validators, model.JWTValidator{Name: "all", Issuer: issuer, Audiences: []string{audience}, JWKS: jwks(all...)})
		}
	}
	if _, err := c.svc.PutAccessConfig(context.Background(), z.ID, &model.AccessConfig{JWT: validators}, 0); err != nil {
		t.Fatal(err)
	}
	ez := zoneOf(t, c.published(t), "example.com")
	if ez.Access == nil || len(ez.Access.JWT) != len(validators) {
		t.Fatalf("published access = %+v", ez.Access)
	}
	v, warnings, err := access.New(ez.Access, c.clock.Now)
	if err != nil {
		t.Fatalf("edge: access.New: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("edge skipped keys the control plane accepted: %q", warnings)
	}
	now := c.clock.Now()
	for _, s := range signers {
		for _, iss := range []string{issuer + "/" + s.name, issuer} {
			r, _ := http.NewRequest("GET", "https://example.com/", nil)
			r.Header.Set("Authorization", "Bearer "+s.token(iss, audience, "user-"+s.name, now))
			res := v.Verify(r)
			if !res.Valid || res.Method != access.MethodJWT || res.Subject != "user-"+s.name {
				t.Errorf("%s (issuer %s): edge verification = %+v", s.name, iss, res)
			}
		}
	}
}

// Keys the edge cannot use (it would fail the whole Access section or skip
// the key) are rejected by the control plane at write time.
func TestJWKSUnusableAtEdgeRejectedByControlPlane(t *testing.T) {
	rs := rsaSigner(t, "rsa", 2048, "")
	ec := ecSigner(t, "ec", false)
	ed := edSigner(t, "ed", false)
	with := func(base map[string]any, kv ...any) map[string]any {
		m := map[string]any{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	big6000 := new(big.Int).Lsh(big.NewInt(1), 5999)
	big6000.Add(big6000, big.NewInt(12345))
	// sloppy sets the unused low bits of the last base64url character.
	sloppy := func(s string) string {
		const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
		last := strings.IndexByte(alphabet, s[len(s)-1])
		return s[:len(s)-1] + string(alphabet[last|1])
	}
	cases := map[string]map[string]any{
		"RS384":          with(rs.jwk, "alg", "RS384"),
		"PS256":          with(rs.jwk, "alg", "PS256"),
		"ES384 on P-256": with(ec.jwk, "alg", "ES384"),
		"P-384": {"kty": "EC", "crv": "P-384", "kid": "p384",
			"x": b64.EncodeToString(make([]byte, 48)), "y": b64.EncodeToString(make([]byte, 48))},
		"6000-bit RSA":   with(rs.jwk, "n", b64.EncodeToString(big6000.Bytes())),
		"e=65539":        with(rs.jwk, "e", b64.EncodeToString(big.NewInt(65539).Bytes())),
		"e=2^31+1":       with(rs.jwk, "e", b64.EncodeToString(big.NewInt(1<<31+1).Bytes())),
		"sloppy Ed25519": with(ed.jwk, "x", sloppy(ed.jwk["x"].(string))),
		"sloppy EC x":    with(ec.jwk, "x", sloppy(ec.jwk["x"].(string))),
		"use enc":        with(ed.jwk, "use", "enc"),
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			doc := jwks(key)
			cpErr := model.ValidateJWKS(doc)
			if cpErr == nil {
				t.Errorf("the control plane accepts %s", doc)
			}
			// The rejection is needed: the edge fails or skips the key.
			_, warnings, err := access.New(&edgeconfig.Access{JWT: []edgeconfig.JWTValidator{{Name: "v", Issuer: "i", JWKS: doc, Header: "Authorization"}}}, nil)
			if err == nil && len(warnings) == 0 {
				t.Errorf("the edge uses %s without complaint, but the control plane rejects it: %v", doc, cpErr)
			}
		})
	}
}
