package model

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding.EncodeToString

var testRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func rsaJWK(kid string) map[string]any {
	k := testRSAKey()
	return map[string]any{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(t *testing.T, kid string, c elliptic.Curve, crv string) map[string]any {
	t.Helper()
	k, err := ecdsa.GenerateKey(c, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (c.Params().BitSize + 7) / 8
	return map[string]any{"kty": "EC", "kid": kid, "crv": crv,
		"x": b64(k.X.FillBytes(make([]byte, size))), "y": b64(k.Y.FillBytes(make([]byte, size)))}
}

func edJWK(t *testing.T, kid string) map[string]any {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": b64(pub)}
}

func jwks(t *testing.T, keys ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func with(k map[string]any, kv ...any) map[string]any {
	cp := map[string]any{}
	for n, v := range k {
		cp[n] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == nil {
			delete(cp, kv[i].(string))
		} else {
			cp[kv[i].(string)] = kv[i+1]
		}
	}
	return cp
}

func TestValidateJWKS(t *testing.T) {
	rsaKey := rsaJWK("r1")
	p256 := ecJWK(t, "e1", elliptic.P256(), "P-256")
	p384 := ecJWK(t, "e2", elliptic.P384(), "P-384")
	ed := edJWK(t, "o1")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		doc  string
		want string // error substring; "" = valid
	}{
		{"rsa", jwks(t, rsaKey), ""},
		{"single key without kid", jwks(t, with(rsaKey, "kid", nil)), ""},
		{"mixed", jwks(t, rsaKey, p256, p384, ed), ""},
		{"empty", "", "required"},
		{"not json", "{", "not a JSON Web Key Set"},
		{"no keys", `{"keys":[]}`, "between 1 and"},
		{"too many keys", jwks(t, func() []map[string]any {
			out := make([]map[string]any, MaxJWKSKeys+1)
			for i := range out {
				out[i] = with(ed, "kid", fmt.Sprint(i))
			}
			return out
		}()...), "between 1 and"},
		{"too large", `{"keys":[` + strings.Repeat(" ", MaxJWKSBytes) + `]}`, "larger than"},
		{"symmetric", jwks(t, map[string]any{"kty": "oct", "k": "c2VjcmV0"}), "symmetric"},
		{"private rsa", jwks(t, with(rsaKey, "d", "AQAB")), "private key material"},
		{"private okp", jwks(t, with(ed, "d", "AQAB")), "private key material"},
		{"unknown kty", jwks(t, map[string]any{"kty": "XYZ"}), "not allowed"},
		{"use enc", jwks(t, with(rsaKey, "use", "enc")), `"use"`},
		{"small rsa", jwks(t, with(rsaKey, "n", b64(small.N.Bytes()))), "at least 2048"},
		{"even exponent", jwks(t, with(rsaKey, "e", b64([]byte{4}))), "exponent"},
		{"bad n", jwks(t, with(rsaKey, "n", "!!")), `"n"`},
		{"rsa with es alg", jwks(t, with(rsaKey, "alg", "ES256")), `"alg"`},
		{"hs256 alg", jwks(t, with(rsaKey, "alg", "HS256")), `"alg"`},
		{"ec alg mismatch", jwks(t, with(p256, "alg", "ES384")), "does not match"},
		{"ec bad curve", jwks(t, with(p256, "crv", "P-521")), "not allowed"},
		{"ec off curve", jwks(t, with(p256, "y", b64(make([]byte, 32)))), "not on curve"},
		{"ec short x", jwks(t, with(p256, "x", b64(make([]byte, 31)))), "32-byte"},
		{"okp bad curve", jwks(t, with(ed, "crv", "X25519")), "not allowed"},
		{"okp short", jwks(t, with(ed, "x", b64(make([]byte, 31)))), "32-byte"},
		{"missing kid in set", jwks(t, rsaKey, with(p256, "kid", nil)), `"kid" is required`},
		{"duplicate kid", jwks(t, rsaKey, with(p256, "kid", "r1")), "duplicate kid"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateJWKS(tc.doc)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// testCert returns a PEM certificate; ca selects a CA certificate.
func testCert(t *testing.T, cn string, ca bool) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		BasicConstraintsValid: true, IsCA: ca,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseClientCAs(t *testing.T) {
	ca1, ca2 := testCert(t, "ca1", true), testCert(t, "ca2", true)
	leaf := testCert(t, "leaf", false)
	many := strings.Repeat(ca1, MaxClientCAs+1)
	tests := []struct {
		name   string
		bundle string
		want   string
	}{
		{"one", ca1, ""},
		{"two", ca1 + ca2, ""},
		{"limit", strings.Repeat(ca1, MaxClientCAs), ""},
		{"too many", many, "more than"},
		{"empty", "", "no PEM certificates"},
		{"garbage", "hello", "unexpected data"},
		{"trailing garbage", ca1 + "junk", "unexpected data"},
		{"leaf", ca1 + leaf, "not a CA certificate"},
		{"private key", ca1 + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "only CERTIFICATE"},
		{"bad der", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "does not parse"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseClientCAs(tc.bundle)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestAccessConfigValidate(t *testing.T) {
	doc := jwks(t, rsaJWK("k1"))
	ca := testCert(t, "ca", true)
	valid := func() AccessConfig {
		return AccessConfig{ZoneID: "zn_1", JWT: []JWTValidator{
			{Name: "sso", Issuer: "https://idp.example.com", Audiences: []string{"app"}, JWKS: doc},
			{Name: "ci", Issuer: "https://ci.example.com", JWKS: doc, Header: "X-CI-Token", Cookie: "ci_token"},
		}}
	}
	tests := []struct {
		name   string
		mutate func(*AccessConfig)
		want   []string
	}{
		{"valid", func(*AccessConfig) {}, nil},
		{"cas only", func(a *AccessConfig) { a.JWT, a.ClientCAs = nil, ca }, nil},
		{"both", func(a *AccessConfig) { a.ClientCAs = ca }, nil},
		{"empty", func(a *AccessConfig) { a.JWT = nil }, []string{""}},
		{"no zone", func(a *AccessConfig) { a.ZoneID = "" }, []string{"zone_id"}},
		{"bad name", func(a *AccessConfig) { a.JWT[0].Name = "SSO" }, []string{"jwt[0].name"}},
		{"duplicate name", func(a *AccessConfig) { a.JWT[1].Name = "sso" }, []string{"jwt[1].name"}},
		{"no issuer", func(a *AccessConfig) { a.JWT[0].Issuer = "" }, []string{"jwt[0].issuer"}},
		{"bad audience", func(a *AccessConfig) { a.JWT[0].Audiences = []string{"a", ""} }, []string{"jwt[0].audiences[1]"}},
		{"duplicate audience", func(a *AccessConfig) { a.JWT[0].Audiences = []string{"a", "a"} }, []string{"jwt[0].audiences[1]"}},
		{"bad jwks", func(a *AccessConfig) { a.JWT[1].JWKS = `{"keys":[]}` }, []string{"jwt[1].jwks"}},
		{"bad header", func(a *AccessConfig) { a.JWT[0].Header = "X Bad" }, []string{"jwt[0].header"}},
		{"bad cookie", func(a *AccessConfig) { a.JWT[0].Cookie = "a;b" }, []string{"jwt[0].cookie"}},
		{"bad cas", func(a *AccessConfig) { a.ClientCAs = "nope" }, []string{"client_cas"}},
		{"too many validators", func(a *AccessConfig) {
			a.JWT = make([]JWTValidator, MaxJWTValidators+1)
		}, []string{"jwt"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := valid()
			tc.mutate(&a)
			checkFields(t, a.Validate(), tc.want...)
		})
	}
}

func TestAccessConfigNormalize(t *testing.T) {
	ca := testCert(t, "ca", true)
	a := AccessConfig{ZoneID: "zn_1", ClientCAs: "\n\n" + ca + "\n", JWT: []JWTValidator{{
		Name: " sso ", Issuer: " iss ", Audiences: []string{" a "}, Header: " X-T ",
		JWKS: "{\n  \"keys\": [" + jwks(t, rsaJWK("k"))[len(`{"keys":[`):],
	}}}
	a.Normalize()
	j := a.JWT[0]
	if j.Name != "sso" || j.Issuer != "iss" || j.Audiences[0] != "a" || j.Header != "X-T" {
		t.Errorf("validator not trimmed: %+v", j)
	}
	if strings.ContainsAny(j.JWKS, "\n ") {
		t.Errorf("JWKS not compacted: %q", j.JWKS)
	}
	if a.ClientCAs != ca {
		t.Errorf("CA bundle not canonical: %q", a.ClientCAs)
	}
	checkFields(t, a.Validate())
	empty := AccessConfig{}
	empty.Normalize()
	if empty.JWT == nil {
		t.Error("jwt must never be null")
	}
}

func TestServiceToken(t *testing.T) {
	sum := sha256.Sum256([]byte("secret"))
	hash := hex.EncodeToString(sum[:])
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.FixedZone("x", 3600))
	tok := ServiceToken{ZoneID: "zn_1", Name: " ci ", SecretSHA256: hash, ExpiresAt: &exp}
	tok.Normalize()
	if tok.Name != "ci" || tok.ExpiresAt.Location() != time.UTC {
		t.Errorf("normalized = %+v", tok)
	}
	checkFields(t, tok.Validate())
	r := tok.Redacted()
	if r.SecretSHA256 != "" || tok.SecretSHA256 != hash || r.ExpiresAt == tok.ExpiresAt {
		t.Error("Redacted must drop the hash from a deep copy")
	}
	if tok.Expired(exp.Add(-time.Second)) || !tok.Expired(exp) {
		t.Error("Expired is wrong at the boundary")
	}
	if (&ServiceToken{}).Expired(time.Now()) {
		t.Error("a token without expiry never expires")
	}
	zero := ServiceToken{ExpiresAt: &time.Time{}}
	zero.Normalize()
	if zero.ExpiresAt != nil {
		t.Error("a zero expiry must be dropped")
	}
	tests := []struct {
		name   string
		mutate func(*ServiceToken)
		want   []string
	}{
		{"no zone", func(s *ServiceToken) { s.ZoneID = "" }, []string{"zone_id"}},
		{"no name", func(s *ServiceToken) { s.Name = "" }, []string{"name"}},
		{"control char", func(s *ServiceToken) { s.Name = "a\nb" }, []string{"name"}},
		{"long name", func(s *ServiceToken) { s.Name = strings.Repeat("n", 200) }, []string{"name"}},
		{"no hash", func(s *ServiceToken) { s.SecretSHA256 = "" }, []string{"secret_sha256"}},
		{"uppercase hash", func(s *ServiceToken) { s.SecretSHA256 = strings.ToUpper(hash) }, []string{"secret_sha256"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := tok
			tc.mutate(&s)
			checkFields(t, s.Validate(), tc.want...)
		})
	}
}
