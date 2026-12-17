package assemble

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestKexClientCompletedHandshakesOnly: the control-plane client (path
// control_client) and the ACME client (path acme) record a connection
// only once its handshake completed. A server whose certificate the edge
// trusts but whose handshake signature does not verify (another key, as an
// on-path party replaying the server's public chain would) is never
// counted; a good one is counted once per connection, not once per
// request on a reused connection.
func TestKexClientCompletedHandshakesOnly(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "control"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	client := func() *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	}

	for _, c := range []struct {
		name string
		key  *ecdsa.PrivateKey
		want uint64
	}{
		{"bad signature", other, 0},
		{"good", key, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			srv.Config.ErrorLog = slog.NewLogLogger(quiet().Handler(), slog.LevelError) // expected handshake failures
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: c.key}}}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			mon := tlskex.NewMonitor(nil)
			e := &Edge{log: quiet()}
			cfg := &EdgeConfig{ControlURL: srv.URL, HTTPClient: client()}
			if _, err := e.observeControl(cfg, mon, nil); err != nil {
				t.Fatal(err)
			}
			a := observeACME(&ACMEConfig{DirectoryURL: srv.URL + "/dir", HTTPClient: client()}, mon)
			for _, cl := range []*http.Client{cfg.HTTPClient, a.HTTPClient} {
				for range 3 {
					resp, err := cl.Get(srv.URL)
					if c.want == 0 {
						if err == nil || !strings.Contains(err.Error(), "invalid signature") {
							t.Fatalf("err %v, want an invalid signature", err)
						}
						continue
					}
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
				}
				cl.CloseIdleConnections()
			}
			for _, p := range []tlskex.Path{tlskex.PathControlClient, tlskex.PathACME} {
				if got := mon.Snapshot().Paths[p]; got.Total != c.want || got.Hybrid != c.want {
					t.Errorf("%s %+v, want %d recorded (hybrid)", p, got, c.want)
				}
			}
		})
	}
}
