package access

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

var (
	t0      = time.Unix(1_700_000_000, 0)
	now     = func() time.Time { return t0 }
	keyOnce sync.Once
	rsaKey  *rsa.PrivateKey
	rsaKey2 *rsa.PrivateKey
	ecKey   *ecdsa.PrivateKey
	edKey   ed25519.PrivateKey
)

func keys(t *testing.T) {
	t.Helper()
	keyOnce.Do(func() {
		var err error
		if rsaKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if rsaKey2, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			panic(err)
		}
		if _, edKey, err = ed25519.GenerateKey(rand.Reader); err != nil {
			panic(err)
		}
	})
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig", "n": b64u(k.N.Bytes()), "e": b64u(big.NewInt(int64(k.E)).Bytes())}
}

func ecJWK(kid string, k *ecdsa.PublicKey) map[string]any {
	p, err := k.Bytes() // 0x04 || x || y
	if err != nil {
		panic(err)
	}
	return map[string]any{"kty": "EC", "kid": kid, "crv": "P-256", "x": b64u(p[1:33]), "y": b64u(p[33:])}
}

func edJWK(kid string, k ed25519.PublicKey) map[string]any {
	return map[string]any{"kty": "OKP", "kid": kid, "crv": "Ed25519", "x": b64u(k)}
}

func jwks(keys ...map[string]any) string {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return string(b)
}

// sign builds a compact JWS. hdr is merged into {"alg": alg}; signer nil
// leaves the signature empty.
func sign(t *testing.T, alg string, hdr map[string]any, claims any, key any) string {
	t.Helper()
	h := map[string]any{"alg": alg, "typ": "JWT"}
	for k, v := range hdr {
		if v == nil {
			delete(h, k)
		} else {
			h[k] = v
		}
	}
	hb, _ := json.Marshal(h)
	var pb []byte
	if s, ok := claims.(string); ok {
		pb = []byte(s)
	} else {
		pb, _ = json.Marshal(claims)
	}
	input := b64u(hb) + "." + b64u(pb)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:]); err != nil {
			t.Fatal(err)
		}
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(input))
	case []byte: // HMAC
		m := hmac.New(sha256.New, k)
		m.Write([]byte(input))
		sig = m.Sum(nil)
	}
	return input + "." + b64u(sig)
}

func claims(extra map[string]any) map[string]any {
	c := map[string]any{"iss": "https://idp.example", "aud": "app", "sub": "alice", "exp": t0.Add(time.Hour).Unix(), "nbf": t0.Add(-time.Minute).Unix()}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func newVerifier(t *testing.T, a *edgeconfig.Access) *Verifier {
	t.Helper()
	v, _, err := New(a, now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v
}

func stdValidator() edgeconfig.JWTValidator {
	return edgeconfig.JWTValidator{
		Name: "idp", Issuer: "https://idp.example", Audiences: []string{"app", "other"},
		JWKS: jwks(rsaJWK("r1", &rsaKey.PublicKey), ecJWK("e1", &ecKey.PublicKey), edJWK("d1", edKey.Public().(ed25519.PublicKey))),
	}
}

func bearer(tok string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func TestJWT(t *testing.T) {
	keys(t)
	v := newVerifier(t, &edgeconfig.Access{JWT: []edgeconfig.JWTValidator{stdValidator()}})
	rsaPubDER := x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)
	tests := []struct {
		name string
		tok  string
		ok   bool
		why  string // substring of the failure detail
	}{
		{"RS256", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(nil), rsaKey), true, ""},
		{"ES256", sign(t, "ES256", map[string]any{"kid": "e1"}, claims(nil), ecKey), true, ""},
		{"EdDSA", sign(t, "EdDSA", map[string]any{"kid": "d1"}, claims(nil), edKey), true, ""},
		{"no kid, one key of the type", sign(t, "ES256", nil, claims(nil), ecKey), true, ""},
		{"audience list", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"aud": []string{"x", "other"}}), rsaKey), true, ""},
		{"expired within leeway", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"exp": t0.Add(-30 * time.Second).Unix()}), rsaKey), true, ""},
		{"expired", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"exp": t0.Add(-2 * time.Minute).Unix()}), rsaKey), false, "expired"},
		{"not yet valid", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"nbf": t0.Add(2 * time.Minute).Unix()}), rsaKey), false, "not yet valid"},
		{"nbf within leeway", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"nbf": t0.Add(30 * time.Second).Unix()}), rsaKey), true, ""},
		{"wrong audience", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"aud": "evil"}), rsaKey), false, "audience"},
		{"audience list without match", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"aud": []string{"x"}}), rsaKey), false, "audience"},
		{"missing audience", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"aud": nil}), rsaKey), false, "audience"},
		{"wrong issuer", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"iss": "https://evil.example"}), rsaKey), false, "issuer"},
		{"missing exp", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"exp": nil}), rsaKey), false, "exp"},
		{"non-numeric exp", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(map[string]any{"exp": "tomorrow"}), rsaKey), false, "malformed"},
		{"alg none", sign(t, "none", map[string]any{"kid": "r1"}, claims(nil), nil), false, "algorithm"},
		{"alg None", sign(t, "None", map[string]any{"kid": "r1"}, claims(nil), nil), false, "algorithm"},
		{"HS256 with the RSA public key as secret", sign(t, "HS256", map[string]any{"kid": "r1"}, claims(nil), rsaPubDER), false, "algorithm"},
		{"RS384", sign(t, "RS384", map[string]any{"kid": "r1"}, claims(nil), rsaKey), false, "algorithm"},
		{"kid miss", sign(t, "RS256", map[string]any{"kid": "nope"}, claims(nil), rsaKey), false, "no matching key"},
		{"kid of another key type", sign(t, "RS256", map[string]any{"kid": "e1"}, claims(nil), rsaKey), false, "no matching key"},
		{"signed by another key", sign(t, "RS256", map[string]any{"kid": "r1"}, claims(nil), rsaKey2), false, "signature"},
		{"ES256 signed by the RSA key", sign(t, "ES256", map[string]any{"kid": "e1"}, claims(nil), rsaKey), false, "signature"},
		{"crit header", sign(t, "RS256", map[string]any{"kid": "r1", "crit": []string{"exp"}}, claims(nil), rsaKey), false, "critical"},
		{"duplicate claim", sign(t, "RS256", map[string]any{"kid": "r1"}, `{"iss":"https://idp.example","aud":"app","exp":1700003600,"sub":"alice","sub":"admin"}`, rsaKey), false, "malformed"},
		{"payload not an object", sign(t, "RS256", map[string]any{"kid": "r1"}, `["a"]`, rsaKey), false, "malformed"},
		{"two segments", "a.b", false, "malformed"},
		{"padded base64", strings.Replace(sign(t, "RS256", map[string]any{"kid": "r1"}, claims(nil), rsaKey), ".", "=.", 1), false, "malformed"},
		{"oversized", strings.Repeat("a", MaxTokenBytes) + "..", false, "malformed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := v.Verify(bearer(tc.tok))
			if res.Valid != tc.ok {
				t.Fatalf("Valid = %v, want %v (details %v)", res.Valid, tc.ok, res.Details)
			}
			if tc.ok {
				if res.Method != MethodJWT || res.Subject != "alice" {
					t.Errorf("result = %+v", res)
				}
				return
			}
			if res.Method != "" || res.Subject != "" || res.Claims != nil {
				t.Errorf("failed verification leaks identity: %+v", res)
			}
			if !strings.Contains(strings.Join(res.Details, ";"), tc.why) {
				t.Errorf("details %q lack %q", res.Details, tc.why)
			}
		})
	}
}

func TestJWTKidAmbiguity(t *testing.T) {
	keys(t)
	jv := stdValidator()
	jv.JWKS = jwks(rsaJWK("r1", &rsaKey.PublicKey), rsaJWK("r2", &rsaKey2.PublicKey))
	v := newVerifier(t, &edgeconfig.Access{JWT: []edgeconfig.JWTValidator{jv}})
	if res := v.Verify(bearer(sign(t, "RS256", nil, claims(nil), rsaKey))); res.Valid {
		t.Error("token without kid accepted with two RSA keys")
	}
	if res := v.Verify(bearer(sign(t, "RS256", map[string]any{"kid": "r2"}, claims(nil), rsaKey2))); !res.Valid {
		t.Errorf("rotated key rejected: %v", res.Details)
	}
}

func TestJWTClaimsAndSources(t *testing.T) {
	keys(t)
	jv := stdValidator()
	jv.Cookie = "session"
	hv := stdValidator()
	hv.Name, hv.Header = "hdr", "Cf-Access-Jwt-Assertion"
	v := newVerifier(t, &edgeconfig.Access{JWT: []edgeconfig.JWTValidator{jv, hv}})
	tok := sign(t, "EdDSA", map[string]any{"kid": "d1"}, claims(map[string]any{
		"email": "alice@example.com", "groups": []string{"a", "b"}, "admin": true, "n": 3, "obj": map[string]any{"k": "v"},
	}), edKey)

	res := v.Verify(bearer(tok))
	want := map[string]string{"email": "alice@example.com", "groups": `["a","b"]`, "admin": "true", "n": "3", "obj": `{"k":"v"}`, "sub": "alice", "aud": "app"}
	for k, w := range want {
		if got := res.Claims[k]; got != w {
			t.Errorf("claim %s = %q, want %q", k, got, w)
		}
	}
	// Lowercase scheme.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "bearer "+tok)
	if !v.Verify(r).Valid {
		t.Error("lowercase bearer scheme rejected")
	}
	// Authorization without the Bearer scheme is not a token.
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", tok)
	if v.Verify(r).Valid {
		t.Error("Authorization without Bearer accepted")
	}
	// Cookie.
	r = httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: "session", Value: tok})
	if !v.Verify(r).Valid {
		t.Error("token in the cookie rejected")
	}
	// A different token in the header next to the good cookie token is
	// ambiguous (the origin may read either): not authenticated.
	r.Header.Set("Authorization", "Bearer garbage")
	if res := v.Verify(r); res.Valid || !strings.Contains(strings.Join(res.Details, ";"), "different tokens") {
		t.Errorf("bad header token next to a good cookie token: %+v", res)
	}
	// Custom header, raw token.
	r = httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Cf-Access-Jwt-Assertion", tok)
	if !v.Verify(r).Valid {
		t.Error("raw token in the custom header rejected")
	}
	// No credentials at all.
	res = v.Verify(httptest.NewRequest("GET", "/", nil))
	if res.Valid || res.Method != "" || len(res.Details) != 0 {
		t.Errorf("no credentials: %+v", res)
	}
}

func TestJWKSParsing(t *testing.T) {
	keys(t)
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	good := rsaJWK("r1", &rsaKey.PublicKey)
	notOnCurve := ecJWK("e1", &ecKey.PublicKey)
	notOnCurve["y"] = b64u(make([]byte, 32))
	tests := []struct {
		name     string
		doc      string
		err      string
		warnings int
	}{
		{"good", jwks(good), "", 2}, // no issuer, no audiences warnings come from the validator below
		{"unsupported types skipped", jwks(good, map[string]any{"kty": "oct", "k": "AAAA"}, map[string]any{"kty": "EC", "crv": "P-384", "x": "", "y": ""},
			map[string]any{"kty": "RSA", "alg": "PS256", "n": "AQAB", "e": "AQAB"}, map[string]any{"kty": "RSA", "use": "enc"}), "", 6},
		{"only unsupported", jwks(map[string]any{"kty": "oct", "k": "AAAA"}), "no usable", 0},
		{"empty", `{"keys":[]}`, "no usable", 0},
		{"not json", `{`, "jwks", 0},
		{"small RSA", jwks(rsaJWK("s", &small.PublicKey)), "modulus", 0},
		{"bad base64", jwks(map[string]any{"kty": "RSA", "n": "!!", "e": "AQAB"}), "n:", 0},
		{"even exponent", jwks(map[string]any{"kty": "RSA", "n": good["n"], "e": b64u([]byte{4})}), "exponent", 0},
		{"EC point not on curve", jwks(notOnCurve), "not on P-256", 0},
		{"short Ed25519", jwks(map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}), "x:", 0},
		{"non-string field", `{"keys":[{"kty":"RSA","n":1}]}`, "key 0", 0},
		{"too many keys", jwks(func() []map[string]any {
			var ks []map[string]any
			for i := 0; i <= MaxJWKSKeys; i++ {
				ks = append(ks, good)
			}
			return ks
		}()...), "limit", 0},
		{"oversized", `{"keys":[],"pad":"` + strings.Repeat("a", MaxJWKSBytes) + `"}`, "limit", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, warnings, err := New(&edgeconfig.Access{JWT: []edgeconfig.JWTValidator{{Name: "v", JWKS: tc.doc}}}, now)
			if tc.err == "" {
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if len(warnings) != tc.warnings {
					t.Errorf("warnings = %q, want %d", warnings, tc.warnings)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("New error = %v, want %q", err, tc.err)
			}
		})
	}
}

func TestConfigErrors(t *testing.T) {
	keys(t)
	good := stdValidator()
	tests := []struct {
		name string
		a    edgeconfig.Access
	}{
		{"duplicate validator", edgeconfig.Access{JWT: []edgeconfig.JWTValidator{good, good}}},
		{"too many validators", edgeconfig.Access{JWT: make([]edgeconfig.JWTValidator, MaxJWTValidators+1)}},
		{"bad secret hash", edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "a", SecretSHA256: "zz"}}}},
		{"short secret hash", edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "a", SecretSHA256: "abcd"}}}},
		{"empty token ID", edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{SecretSHA256: hexSHA("x")}}}},
		{"duplicate token", edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{{ID: "a", SecretSHA256: hexSHA("x")}, {ID: "a", SecretSHA256: hexSHA("y")}}}},
		{"bad client CAs", edgeconfig.Access{ClientCAs: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"}},
		{"client CAs without certificates", edgeconfig.Access{ClientCAs: "just text"}},
		{"client CAs with a key", edgeconfig.Access{ClientCAs: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := New(&tc.a, now); err == nil {
				t.Error("New succeeded")
			}
		})
	}
	if v, w, err := New(nil, nil); err != nil || v == nil || w != nil || v.MTLS() {
		t.Errorf("New(nil) = %v, %v, %v", v, w, err)
	}
}

func hexSHA(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestServiceTokens(t *testing.T) {
	clock := t0
	v, _, err := New(&edgeconfig.Access{ServiceTokens: []edgeconfig.ServiceToken{
		{ID: "ci", Name: "CI", SecretSHA256: hexSHA("s3cret")},
		{ID: "old", Name: "Old", SecretSHA256: hexSHA("s3cret"), ExpiresAt: t0.Add(time.Hour)},
	}}, func() time.Time { return clock })
	if err != nil {
		t.Fatal(err)
	}
	req := func(id, secret string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		if id != "" {
			r.Header.Set(HeaderClientID, id)
		}
		if secret != "" {
			r.Header.Set(HeaderClientSecret, secret)
		}
		return r
	}
	tests := []struct {
		name, id, secret string
		at               time.Time
		ok               bool
	}{
		{"valid", "ci", "s3cret", t0, true},
		{"valid until expiry", "old", "s3cret", t0.Add(59 * time.Minute), true},
		{"expired", "old", "s3cret", t0.Add(time.Hour), false},
		{"wrong secret", "ci", "s3cret!", t0, false},
		{"unknown ID", "nobody", "s3cret", t0, false},
		{"missing secret", "ci", "", t0, false},
		{"missing ID", "", "s3cret", t0, false},
		{"oversized secret", "ci", strings.Repeat("x", maxSecretLen+1), t0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock = tc.at
			res := v.Verify(req(tc.id, tc.secret))
			if res.Valid != tc.ok {
				t.Fatalf("Valid = %v, want %v (%v)", res.Valid, tc.ok, res.Details)
			}
			if tc.ok && (res.Method != MethodServiceToken || res.Subject != tc.id) {
				t.Errorf("result = %+v", res)
			}
		})
	}
}

// ---- mTLS ---------------------------------------------------------------------

type pki struct {
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	caPEM   string
	cliCert tls.Certificate
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name + " client", Organization: []string{"Example"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pki{
		caCert: caCert, caKey: caKey,
		caPEM:   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		cliCert: tls.Certificate{Certificate: [][]byte{cliDER}, PrivateKey: cliKey},
	}
}

func TestMTLS(t *testing.T) {
	zoneCA := newPKI(t, "zone")
	otherCA := newPKI(t, "other")
	v := newVerifier(t, &edgeconfig.Access{ClientCAs: "subject=zone CA\n" + zoneCA.caPEM})
	if !v.MTLS() {
		t.Fatal("MTLS() = false")
	}

	type outcome struct {
		cc  ClientCert
		res *Result
	}
	got := make(chan outcome, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- outcome{v.ClientCert(r), v.Verify(r)}
	}))
	// The server trusts both CAs (as a TLS layer shared by several zones
	// might); the verifier must only accept chains ending at the zone's CA.
	pool := x509.NewCertPool()
	pool.AddCert(zoneCA.caCert)
	pool.AddCert(otherCA.caCert)
	srv.TLS = &tls.Config{ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()

	do := func(cert *tls.Certificate) outcome {
		t.Helper()
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = nil
		if cert != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return <-got
	}

	o := do(&zoneCA.cliCert)
	leaf, _ := x509.ParseCertificate(zoneCA.cliCert.Certificate[0])
	fp := sha256.Sum256(leaf.Raw)
	if !o.cc.Requested || !o.cc.Verified || o.cc.Subject != "CN=zone client,O=Example" || o.cc.Fingerprint != hex.EncodeToString(fp[:]) {
		t.Errorf("zone client: %+v", o.cc)
	}
	if !o.res.Valid || o.res.Method != MethodMTLS || o.res.Subject != "CN=zone client,O=Example" {
		t.Errorf("zone client auth: %+v", o.res)
	}

	o = do(&otherCA.cliCert)
	if !o.cc.Requested || o.cc.Verified || o.cc.Subject != "" || o.res.Valid {
		t.Errorf("client of another CA: %+v %+v", o.cc, o.res)
	}

	o = do(nil)
	if !o.cc.Requested || o.cc.Verified || o.res.Valid {
		t.Errorf("no client certificate: %+v %+v", o.cc, o.res)
	}

	// Plain HTTP and zones without client CAs.
	if cc := v.ClientCert(httptest.NewRequest("GET", "/", nil)); !cc.Requested || cc.Verified {
		t.Errorf("plain HTTP: %+v", cc)
	}
	none := newVerifier(t, &edgeconfig.Access{})
	if cc := none.ClientCert(httptest.NewRequest("GET", "/", nil)); cc.Requested {
		t.Errorf("zone without client CAs: %+v", cc)
	}
}

func TestErrorsAreDistinct(t *testing.T) {
	all := []error{ErrMalformed, ErrAlgorithm, ErrUnknownKey, ErrSignature, ErrExpired, ErrNotYetValid, ErrIssuer, ErrAudience, ErrMissingClaim}
	for i, a := range all {
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Errorf("%v is %v", a, b)
			}
		}
	}
}
