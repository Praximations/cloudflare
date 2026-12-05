package access

import (
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestAmbiguousCredentialsAreInvalid(t *testing.T) {
	keys(t)
	jv := stdValidator()
	jv.Cookie = "session"
	hv := stdValidator()
	hv.Name, hv.Header = "hdr", "Cf-Access-Jwt-Assertion"
	v := newVerifier(t, &edgeconfig.Access{
		JWT:           []edgeconfig.JWTValidator{jv, hv},
		ServiceTokens: []edgeconfig.ServiceToken{{ID: "ci", SecretSHA256: hexSHA("s3cret")}},
	})
	good := sign(t, "EdDSA", map[string]any{"kid": "d1"}, claims(nil), edKey)
	other := sign(t, "EdDSA", map[string]any{"kid": "d1"}, claims(map[string]any{"sub": "bob"}), edKey)
	forged := good[:strings.LastIndexByte(good, '.')] + ".AAAA"
	expired := sign(t, "EdDSA", map[string]any{"kid": "d1"}, claims(map[string]any{"exp": t0.Add(-2 * time.Minute).Unix()}), edKey)
	svc := func(r *http.Request) {
		r.Header.Set(HeaderClientID, "ci")
		r.Header.Set(HeaderClientSecret, "s3cret")
	}
	tests := []struct {
		name   string
		build  func(r *http.Request)
		valid  bool
		method string
		why    string
	}{
		{"one bearer token", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+good) }, true, MethodJWT, ""},
		{"same token in header and cookie", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cookie", "session="+good)
		}, true, MethodJWT, ""},
		{"same token in two configured headers", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cf-Access-Jwt-Assertion", good)
		}, true, MethodJWT, ""},
		{"two Authorization headers", func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+good)
			r.Header.Add("Authorization", "Bearer forged.admin.token")
		}, false, "", "more than one"},
		{"two identical Authorization headers", func(r *http.Request) {
			r.Header.Add("Authorization", "Bearer "+good)
			r.Header.Add("Authorization", "Bearer "+good)
		}, false, "", "more than one"},
		{"two token cookies", func(r *http.Request) { r.Header.Set("Cookie", "session="+good+"; session="+other) }, false, "", "more than one"},
		{"second token cookie hidden from a strict parser", func(r *http.Request) {
			r.Header.Add("Cookie", "session="+good)
			r.Header.Add("Cookie", `session=x"`+forged)
		}, false, "", "more than one"},
		{"header and cookie carry different tokens", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cookie", "session="+other)
		}, false, "", "different tokens"},
		{"bad header token next to a good cookie token", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer garbage")
			r.Header.Set("Cookie", "session="+good)
		}, false, "", "different tokens"},
		{"two configured headers carry different tokens", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+good)
			r.Header.Set("Cf-Access-Jwt-Assertion", other)
		}, false, "", "different tokens"},
		{"forged JWT next to a valid service token", func(r *http.Request) {
			svc(r)
			r.Header.Set("Authorization", "Bearer "+forged)
		}, false, "", "signature"},
		{"expired JWT next to a valid service token", func(r *http.Request) {
			svc(r)
			r.Header.Set("Authorization", "Bearer "+expired)
		}, false, "", "expired"},
		{"valid JWT next to a wrong service secret", func(r *http.Request) {
			svc(r)
			r.Header.Set(HeaderClientSecret, "guess")
			r.Header.Set("Authorization", "Bearer "+good)
		}, false, "", "service token"},
		{"valid JWT and valid service token", func(r *http.Request) {
			svc(r)
			r.Header.Set("Authorization", "Bearer "+good)
		}, true, MethodJWT, ""},
		{"Basic credentials for the origin next to a service token", func(r *http.Request) {
			svc(r)
			r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
		}, true, MethodServiceToken, ""},
		{"duplicate client ID headers", func(r *http.Request) {
			svc(r)
			r.Header.Add(HeaderClientID, "ci")
		}, false, "", "more than one"},
		{"duplicate secret headers", func(r *http.Request) {
			svc(r)
			r.Header.Add(HeaderClientSecret, "other")
		}, false, "", "more than one"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			tc.build(r)
			res := v.Verify(r)
			if res.Valid != tc.valid || res.Method != tc.method {
				t.Fatalf("result = %+v, want valid %v method %q", res, tc.valid, tc.method)
			}
			if !tc.valid && (res.Subject != "" || res.Claims != nil) {
				t.Errorf("invalid result leaks identity: %+v", res)
			}
			if !strings.Contains(strings.Join(res.Details, ";"), tc.why) {
				t.Errorf("details %q lack %q", res.Details, tc.why)
			}
		})
	}
}

func TestRSAKeyCostLimits(t *testing.T) {
	keys(t)
	n8192 := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 8191), big.NewInt(1))
	n4096 := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 4095), big.NewInt(1))
	good := rsaJWK("r1", &rsaKey.PublicKey)
	withE := func(e int64) map[string]any {
		k := rsaJWK("e", &rsaKey.PublicKey)
		k["e"] = b64u(big.NewInt(e).Bytes())
		return k
	}
	withN := func(n *big.Int) map[string]any {
		return map[string]any{"kty": "RSA", "kid": "big", "n": b64u(n.Bytes()), "e": "AQAB"}
	}
	tests := []struct {
		name     string
		keys     []map[string]any
		skipped  string // substring of a warning
		errorStr string
	}{
		{name: "8192-bit modulus skipped", keys: []map[string]any{good, withN(n8192)}, skipped: "8192 bits"},
		{name: "4096-bit modulus accepted", keys: []map[string]any{withN(n4096)}},
		{name: "exponent 2^31-1 skipped", keys: []map[string]any{good, withE(1<<31 - 1)}, skipped: "exponent"},
		{name: "exponent 65537 accepted", keys: []map[string]any{withE(65537)}},
		{name: "exponent 3 accepted", keys: []map[string]any{withE(3)}},
		{name: "only an oversized key", keys: []map[string]any{withN(n8192)}, errorStr: "no usable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, warnings, err := New(&edgeconfig.Access{JWT: []edgeconfig.JWTValidator{{Name: "v", Issuer: "i", Audiences: []string{"a"}, JWKS: jwks(tc.keys...)}}}, now)
			if tc.errorStr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errorStr) {
					t.Fatalf("New error = %v, want %q", err, tc.errorStr)
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			w := strings.Join(warnings, ";")
			if tc.skipped != "" && !strings.Contains(w, tc.skipped) {
				t.Errorf("warnings %q lack %q", warnings, tc.skipped)
			}
			if tc.skipped == "" && w != "" {
				t.Errorf("unexpected warnings %q", warnings)
			}
		})
	}
}

func TestSignatureChecksPerRequestBounded(t *testing.T) {
	keys(t)
	calls := 0
	orig := verifySignature
	verifySignature = func(k *jwk, alg string, input, sig []byte) bool {
		calls++
		return orig(k, alg, input, sig)
	}
	t.Cleanup(func() { verifySignature = orig })

	// 16 validators accept the same issuer and kid with different keys: a
	// token signed by none of them costs at most MaxSignatureChecks.
	var same, distinct []edgeconfig.JWTValidator
	for i := range MaxJWTValidators {
		key := &rsaKey2.PublicKey
		same = append(same, edgeconfig.JWTValidator{Name: fmt.Sprint("v", i), Issuer: "https://idp.example", JWKS: jwks(rsaJWK("k", key))})
		distinct = append(distinct, edgeconfig.JWTValidator{Name: fmt.Sprint("v", i), Issuer: "https://idp.example", JWKS: jwks(rsaJWK(fmt.Sprint("k", i), &rsaKey.PublicKey))})
	}
	v := newVerifier(t, &edgeconfig.Access{JWT: same})
	res := v.Verify(bearer(sign(t, "RS256", map[string]any{"kid": "k"}, claims(nil), rsaKey)))
	if res.Valid || calls > MaxSignatureChecks {
		t.Errorf("garbage-signed token: valid %v after %d signature checks (limit %d)", res.Valid, calls, MaxSignatureChecks)
	}
	// Selecting validators by kid keeps the last one reachable.
	calls = 0
	v = newVerifier(t, &edgeconfig.Access{JWT: distinct})
	res = v.Verify(bearer(sign(t, "RS256", map[string]any{"kid": fmt.Sprint("k", MaxJWTValidators-1)}, claims(nil), rsaKey)))
	if !res.Valid || calls != 1 {
		t.Errorf("token for the last validator: valid %v after %d signature checks (%v)", res.Valid, calls, res.Details)
	}
}
