package health

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TestProbeKexCompletedHandshakesOnly: an https probe of an origin whose
// certificate the edge trusts but whose handshake signature does not
// verify (another key) records nothing under path probe; probes of a good
// origin are recorded.
func TestProbeKexCompletedHandshakesOnly(t *testing.T) {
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
		Subject:               pkix.Name{CommonName: "origin"},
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
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, c := range []struct {
		name string
		key  *ecdsa.PrivateKey
		want state
	}{
		{"bad signature", other, stateUnhealthy},
		{"good", key, stateHealthy},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			srv.Config.ErrorLog = log.New(io.Discard, "", 0) // expected handshake failures
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: c.key}}}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			addr, port := hostPort(t, srv.URL)
			mon := tlskex.NewMonitor(nil)
			ch := newTestChecker(t, Options{RootCAs: roots, TLSKex: mon})
			ch.Reconcile([]edgeconfig.Pool{poolWith("p", fastCheck("https"), edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
			waitState(t, ch, "p/a", c.want)
			got := mon.Snapshot().Paths[tlskex.PathProbe]
			if c.want == stateUnhealthy && got.Total != 0 {
				t.Fatalf("probes that failed the signature check were recorded: %+v", got)
			}
			if c.want == stateHealthy && (got.Total == 0 || got.Hybrid != got.Total) {
				t.Fatalf("probe %+v, want hybrid records", got)
			}
		})
	}
}
