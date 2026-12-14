package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// privateCA is a CA that no edge trusts by default.
type privateCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newPrivateCA(t *testing.T) *privateCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "private origin ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &privateCA{cert: cert, key: key}
}

func (ca *privateCA) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw}))
}

// leaf issues a server certificate for host.
func (ca *privateCA) leaf(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsOrigin starts an HTTPS origin answering body with conf (httptest's
// certificate unless conf has one).
func tlsOrigin(t *testing.T, conf *tls.Config, h http.Handler) model.Origin {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // expected handshake failures
	srv.TLS = conf
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	return model.Origin{Name: "o1", Address: ap.Addr().String(), Port: ap.Port()}
}

// zoneWarnings reads the warnings of zone id from GET /zones/{id}.
func zoneWarnings(t *testing.T, env *testenv.Env, id string) []control.ZoneWarning {
	t.Helper()
	var z struct {
		model.Zone
		Warnings []control.ZoneWarning `json:"warnings"`
	}
	env.Call("GET", "/api/v1/zones/"+id, nil, &z)
	return z.Warnings
}

// statusWarnings reads ConfigStatus.Warnings.
func statusWarnings(t *testing.T, env *testenv.Env) []string {
	t.Helper()
	var st control.ConfigStatus
	env.Call("GET", "/api/v1/config/status", nil, &st)
	return st.Warnings
}

// TestOriginHygiene runs the origin-side defenses through the real control
// plane and edge: visitor-sent client-IP headers are overwritten, an origin
// TLS failure is reported as one, a private-CA origin passes strict with
// its pool's CA bundle (and only with it), and zones on full are flagged.
func TestOriginHygiene(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})

	t.Run("client-IP headers", func(t *testing.T) {
		origin := env.Origin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var underscore []string // header names a CGI-style server would read as the ones above
			for k := range r.Header {
				if strings.Contains(k, "_") {
					underscore = append(underscore, k)
				}
			}
			slices.Sort(underscore)
			_ = json.NewEncoder(w).Encode(map[string][]string{
				"real":       r.Header.Values("X-Real-IP"),
				"true":       r.Header.Values("True-Client-IP"),
				"edge":       r.Header.Values("X-Edge-Client-IP"),
				"forward":    r.Header.Values("X-Forwarded-For"),
				"underscore": underscore,
			})
		}))
		webSite(t, env, "ip.test", nil, origin)
		r := send(t, env.HTTPClient(0), visit{url: "http://www.ip.test/", header: map[string]string{
			"X-Real-IP": "203.0.113.9", "True-Client-IP": "203.0.113.9", "X-Forwarded-For": "198.51.100.1",
			"X_Real_IP": "203.0.113.9", "True_Client_IP": "203.0.113.9", "X_Edge_Client_IP": "203.0.113.9",
			"X_Forwarded_For": "203.0.113.9", "X_App": "kept",
		}})
		var seen map[string][]string
		if err := json.Unmarshal([]byte(r.body), &seen); err != nil {
			t.Fatalf("origin answer %s: %v", r.describe(), err)
		}
		for k, want := range map[string]string{"real": "127.0.0.1", "true": "127.0.0.1", "edge": "127.0.0.1", "forward": "198.51.100.1, 127.0.0.1", "underscore": "X_app"} {
			if got := strings.Join(seen[k], ","); got != want {
				t.Errorf("origin saw %s = %q, want %q", k, got, want)
			}
		}
	})

	t.Run("origin TLS failure", func(t *testing.T) {
		// TLS 1.2 only, and only the TLS 1.3 hybrid group: no common group.
		o := tlsOrigin(t, &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, text("never"))
		zone, _ := env.CreateZone("tlsfail.test", nil) // ssl_mode full
		pool, _ := env.CreatePool(model.Pool{Name: "tlsfail", Origins: []model.Origin{o}})
		env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
		_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.tlsfail.test", Pools: []string{pool.ID}})
		env.WaitApplied(rev)
		r := send(t, env.HTTPClient(0), visit{url: "http://www.tlsfail.test/"})
		if r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != reqctx.ErrOriginTLSInvalid {
			t.Fatalf("group mismatch: %s, want 502 %s", r.describe(), reqctx.ErrOriginTLSInvalid)
		}

		// The zone is on full: its responses and the config status say so,
		// until it switches to strict.
		line := "zone tlsfail.test: ssl_mode full does not verify the origin certificate (origin_unverified)"
		if ws := zoneWarnings(t, env, zone.ID); len(ws) != 1 || ws[0].Kind != control.WarnOriginUnverified || ws[0].Field != "settings.ssl_mode" {
			t.Fatalf("GET zone warnings %+v, want origin_unverified on settings.ssl_mode", ws)
		}
		if ws := statusWarnings(t, env); !slices.Contains(ws, line) {
			t.Fatalf("config status warnings %q, want %q", ws, line)
		}
		var patched struct {
			Warnings []control.ZoneWarning `json:"warnings"`
		}
		resp := env.Do("PATCH", "/api/v1/zones/"+zone.ID+"/settings", map[string]any{"ssl_mode": "strict"})
		resp.Decode(t, &patched)
		if resp.Status != http.StatusOK || patched.Warnings != nil || strings.Contains(string(resp.Body), `"warnings"`) {
			t.Fatalf("PATCH to strict: %d %s, want 200 without warnings", resp.Status, resp.Body)
		}
		env.WaitApplied(resp.Rev)
		if ws := zoneWarnings(t, env, zone.ID); ws != nil {
			t.Fatalf("GET zone warnings on strict: %+v", ws)
		}
		if ws := statusWarnings(t, env); slices.ContainsFunc(ws, func(s string) bool { return strings.Contains(s, "tlsfail.test") }) {
			t.Fatalf("config status warnings on strict: %q", ws)
		}
	})

	t.Run("private CA on strict", func(t *testing.T) {
		ca := newPrivateCA(t)
		cert := ca.leaf(t, "www.private.test")
		o := tlsOrigin(t, &tls.Config{Certificates: []tls.Certificate{cert}}, text("private origin"))

		// A bad bundle is refused at save; nothing reaches the edges.
		resp := env.Do("POST", "/api/v1/pools", model.Pool{Name: "bad", Origins: []model.Origin{o}, OriginCAPEM: ca.pem() + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"})
		var refused struct {
			Error struct {
				Code    string             `json:"code"`
				Details []model.FieldError `json:"details"`
			} `json:"error"`
		}
		resp.Decode(t, &refused)
		if resp.Status != http.StatusUnprocessableEntity || len(refused.Error.Details) != 1 ||
			refused.Error.Details[0].Field != "origin_ca_pem" || !strings.HasPrefix(refused.Error.Details[0].Message, model.InvalidOriginCA+":") {
			t.Fatalf("pool with a private key in its bundle: %d %s, want 422 on origin_ca_pem (%s)", resp.Status, resp.Body, model.InvalidOriginCA)
		}

		var created struct {
			model.Pool
			Warnings []control.OriginWarning `json:"warnings"`
		}
		env.Call("POST", "/api/v1/pools", model.Pool{Name: "private", Origins: []model.Origin{o}, OriginCAPEM: ca.pem()}, &created)
		if !slices.ContainsFunc(created.Warnings, func(w control.OriginWarning) bool { return w.Kind == control.WarnOriginCAUnused }) {
			t.Fatalf("new pool with a bundle: warnings %+v, want %s", created.Warnings, control.WarnOriginCAUnused)
		}
		zone, _ := env.CreateZone("private.test", map[string]any{"ssl_mode": "strict"})
		env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
		_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www.private.test", Pools: []string{created.ID}})
		env.WaitApplied(rev)
		expectOrigin(t, "strict with the pool's bundle", send(t, env.HTTPClient(0), visit{url: "http://www.private.test/"}), "private origin")

		// Without the bundle the edge verifies against its own roots, which
		// do not hold the private CA: fail closed.
		p := created.Pool
		p.OriginCAPEM = ""
		_, rev = env.UpdatePool(p)
		env.WaitApplied(rev)
		if r := send(t, env.HTTPClient(0), visit{url: "http://www.private.test/"}); r.status != http.StatusBadGateway || r.header.Get(hdrEdgeError) != reqctx.ErrOriginTLSInvalid {
			t.Fatalf("strict without the bundle: %s, want 502 %s", r.describe(), reqctx.ErrOriginTLSInvalid)
		}
	})
}
