package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func helloFor(name string, schemes ...tls.SignatureScheme) *tls.ClientHelloInfo {
	if len(schemes) == 0 {
		schemes = []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.PSSWithSHA256, tls.PKCS1WithSHA256}
	}
	var suites []uint16
	for _, s := range tls.CipherSuites() {
		suites = append(suites, s.ID)
	}
	return &tls.ClientHelloInfo{
		ServerName:        name,
		SupportedVersions: []uint16{tls.VersionTLS13, tls.VersionTLS12},
		SignatureSchemes:  schemes,
		SupportedCurves:   []tls.CurveID{tls.X25519, tls.CurveP256},
		SupportedPoints:   []uint8{0},
		CipherSuites:      suites,
	}
}

// leafID returns the cert ID whose leaf matches c.
func leafID(t *testing.T, certs []edgeconfig.Cert, c *tls.Certificate) string {
	t.Helper()
	for _, ec := range certs {
		kp, err := tls.X509KeyPair([]byte(ec.ChainPEM), []byte(ec.KeyPEM))
		if err == nil && string(kp.Certificate[0]) == string(c.Certificate[0]) {
			return ec.ID
		}
	}
	t.Fatal("selected certificate is not one of the configured ones")
	return ""
}

func TestCertSelection(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	now := time.Now()
	valid := func(dns ...string) leafOpts {
		return leafOpts{dns: dns, notBefore: now.Add(-time.Hour), notAfter: now.Add(30 * 24 * time.Hour)}
	}
	expiring := func(days int, dns ...string) leafOpts {
		return leafOpts{dns: dns, notBefore: now.Add(-time.Hour), notAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
	}
	expired := func(dns ...string) leafOpts {
		return leafOpts{dns: dns, notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-24 * time.Hour)}
	}
	future := func(dns ...string) leafOpts {
		return leafOpts{dns: dns, notBefore: now.Add(24 * time.Hour), notAfter: now.Add(48 * time.Hour)}
	}
	rsaValid := func(dns ...string) leafOpts { o := valid(dns...); o.rsa = true; return o }

	tests := []struct {
		name    string
		certs   []edgeconfig.Cert
		sni     string
		schemes []tls.SignatureScheme
		want    string // cert ID, "" = error
		expired bool
	}{
		{
			name:  "exact beats wildcard regardless of priority",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "wild", 2, valid("*.example.com")), ca.edgeCert(t, "exact", 1, valid("www.example.com"))},
			sni:   "www.example.com", want: "exact",
		},
		{
			name:  "wildcard for other names",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "wild", 1, valid("*.example.com", "example.com")), ca.edgeCert(t, "exact", 1, valid("www.example.com"))},
			sni:   "api.example.com", want: "wild",
		},
		{
			name:  "apex via SAN, not wildcard",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "wild", 1, valid("*.example.com", "example.com"))},
			sni:   "example.com", want: "wild",
		},
		{
			name:  "wildcard covers one label only",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "wild", 1, valid("*.example.com"))},
			sni:   "a.b.example.com", want: "",
		},
		{
			name:  "higher priority wins",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "managed", 1, expiring(80, "www.example.com")), ca.edgeCert(t, "uploaded", 2, expiring(10, "www.example.com"))},
			sni:   "www.example.com", want: "uploaded",
		},
		{
			name:  "later NotAfter wins at equal priority",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "old", 1, expiring(5, "www.example.com")), ca.edgeCert(t, "new", 1, expiring(60, "www.example.com"))},
			sni:   "www.example.com", want: "new",
		},
		{
			name:  "valid preferred over expired with higher priority",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "expired", 2, expired("www.example.com")), ca.edgeCert(t, "ok", 1, valid("www.example.com"))},
			sni:   "www.example.com", want: "ok",
		},
		{
			name:  "valid wildcard preferred over expired exact",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "expired", 1, expired("www.example.com")), ca.edgeCert(t, "wild", 1, valid("*.example.com"))},
			sni:   "www.example.com", want: "wild",
		},
		{
			name:  "expired served as last resort",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "expired", 1, expired("www.example.com"))},
			sni:   "www.example.com", want: "expired", expired: true,
		},
		{
			name:  "not yet valid served as last resort",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "future", 1, future("www.example.com"))},
			sni:   "www.example.com", want: "future", expired: true,
		},
		{
			name:  "RSA-only client gets the RSA cert",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "ecdsa", 2, valid("www.example.com")), ca.edgeCert(t, "rsa", 1, rsaValid("www.example.com"))},
			sni:   "www.example.com", schemes: []tls.SignatureScheme{tls.PSSWithSHA256, tls.PKCS1WithSHA256}, want: "rsa",
		},
		{
			name:  "ECDSA-capable client gets the preferred ECDSA cert",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "ecdsa", 2, valid("www.example.com")), ca.edgeCert(t, "rsa", 1, rsaValid("www.example.com"))},
			sni:   "www.example.com", schemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256}, want: "ecdsa",
		},
		{
			name:  "no supported cert",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "ecdsa", 1, valid("www.example.com"))},
			sni:   "www.example.com", schemes: []tls.SignatureScheme{tls.PSSWithSHA256}, want: "",
		},
		{
			name:  "SNI normalised",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "exact", 1, valid("www.example.com"))},
			sni:   "WWW.Example.COM.", want: "exact",
		},
		{
			name:  "unknown name",
			certs: []edgeconfig.Cert{ca.edgeCert(t, "exact", 1, valid("www.example.com"))},
			sni:   "other.example.com", want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full")})
			cfg.Certs = tt.certs
			v := mustBuild(t, newRT(Options{}), cfg)
			if w := v.Warnings(); len(w) != 0 {
				t.Fatalf("warnings: %v", w)
			}
			hello := helloFor(tt.sni, tt.schemes...)
			conf, err := v.GetConfigForClient(hello)
			if err != nil {
				t.Fatalf("GetConfigForClient: %v", err)
			}
			c, err := conf.GetCertificate(hello)
			if tt.want == "" {
				if err == nil {
					t.Fatalf("got cert %s, want an error", leafID(t, tt.certs, c))
				}
				return
			}
			if err != nil {
				t.Fatalf("GetCertificate: %v", err)
			}
			if got := leafID(t, tt.certs, c); got != tt.want {
				t.Fatalf("selected %s, want %s", got, tt.want)
			}
			_, exp, _ := v.selectCert(normalizeHost(tt.sni), hello)
			if (exp != "") != tt.expired {
				t.Fatalf("expired fallback = %q, want %v", exp, tt.expired)
			}
			// CertCandidates predicts the selection for a client that
			// supports every certificate.
			if tt.schemes == nil {
				if got := servedCandidate(v.CertCandidates(), normalizeHost(tt.sni), time.Now()); got != tt.want {
					t.Fatalf("CertCandidates predicts %q, want %q", got, tt.want)
				}
			}
		})
	}
}

// servedCandidate is the selection rule over CertCandidates: the name's own
// group (or its parent's wildcard group), first candidate valid at now, else
// the first one.
func servedCandidate(c map[string][]CertCandidate, name string, now time.Time) string {
	list, ok := c[name]
	if !ok {
		if p := parentName(name); p != "" {
			list = c["*."+p]
		}
	}
	for _, e := range list {
		if !now.Before(e.NotBefore) && !now.After(e.NotAfter) {
			return e.ID
		}
	}
	if len(list) > 0 {
		return list[0].ID
	}
	return ""
}

func TestCertCandidates(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	now := time.Now()
	day := 24 * time.Hour
	lo := func(nb, na time.Duration, dns ...string) leafOpts {
		return leafOpts{dns: dns, notBefore: now.Add(nb), notAfter: now.Add(na)}
	}
	broken := ca.edgeCert(t, "broken-key", 9, lo(-day, 90*day, "www.example.com"))
	broken.KeyPEM = newTestCA(t, "other").edgeCertKey(t)
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full")})
	cfg.Certs = []edgeconfig.Cert{
		ca.edgeCert(t, "old", 1, lo(-90*day, 2*day, "www.example.com")),
		broken,
		ca.edgeCert(t, "wild", 1, lo(-day, 60*day, "*.example.com")),
		ca.edgeCert(t, "prio", 5, lo(-day, 10*day, "www.example.com")),
	}
	v := mustBuild(t, newRT(Options{}), cfg)
	got := v.CertCandidates()
	ids := func(l []CertCandidate) []string {
		var out []string
		for _, c := range l {
			out = append(out, c.ID)
		}
		return out
	}
	if w := ids(got["www.example.com"]); strings.Join(w, ",") != "prio,old,wild" {
		t.Errorf("www candidates = %v, want prio,old,wild (skipped certificate omitted, wildcard last)", w)
	}
	if w := ids(got["*.example.com"]); strings.Join(w, ",") != "wild" {
		t.Errorf("wildcard candidates = %v", w)
	}
	if len(got) != 2 {
		t.Errorf("candidates for %d names, want 2: %v", len(got), got)
	}
	if c := got["www.example.com"][1]; c.NotAfter.Sub(now.Add(2*day)).Abs() > time.Second {
		t.Errorf("NotAfter of old = %v", c.NotAfter)
	}
	var nilView *View
	if nilView.CertCandidates() != nil {
		t.Error("nil view")
	}
}

func TestCertSelectionUsesClock(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	now := time.Now()
	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full")})
	cfg.Certs = []edgeconfig.Cert{
		ca.edgeCert(t, "long", 1, leafOpts{dns: []string{"www.example.com"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(10 * 24 * time.Hour)}),
		ca.edgeCert(t, "short", 1, leafOpts{dns: []string{"www.example.com"}, notBefore: now.Add(-time.Hour), notAfter: now.Add(24 * time.Hour)}),
	}
	// Two days from now "long" is still valid; twenty days from now neither
	// is, and the preferred (later NotAfter) one is the last resort.
	for _, tc := range []struct {
		at      time.Time
		want    string
		expired bool
	}{{now, "long", false}, {now.Add(48 * time.Hour), "long", false}, {now.Add(20 * 24 * time.Hour), "long", true}} {
		at := tc.at
		v := mustBuild(t, newRT(Options{Now: func() time.Time { return at }}), cfg)
		c, exp, err := v.selectCert("www.example.com", helloFor("www.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		if got := leafID(t, cfg.Certs, c); got != tc.want || (exp != "") != tc.expired {
			t.Fatalf("at %v: got %s (expired %q), want %s (expired %v)", at, got, exp, tc.want, tc.expired)
		}
	}
}

func TestGetConfigForClient(t *testing.T) {
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "full"),
		zoneCfg("z2", "plain.test", "off"),
		zoneCfg("z3", "modern.test", "strict"),
		zoneCfg("z4", "sub.example.com", "flexible"),
	})
	cfg.Zones[2].Settings.MinTLSVersion = "1.3"
	v := mustBuild(t, newRT(Options{}), cfg)

	tests := []struct {
		sni     string
		wantErr bool
		minVer  uint16
	}{
		{"example.com", false, tls.VersionTLS12},
		{"www.example.com", false, tls.VersionTLS12},
		{"deep.www.sub.example.com", false, tls.VersionTLS12},
		{"www.plain.test", true, 0},
		{"modern.test", false, tls.VersionTLS13},
		{"unknown.test", true, 0},
		{"", true, 0},
		{"com", true, 0},
		{"notexample.com", true, 0},
	}
	for _, tt := range tests {
		conf, err := v.GetConfigForClient(&tls.ClientHelloInfo{ServerName: tt.sni})
		if (err != nil) != tt.wantErr {
			t.Errorf("%q: err = %v, wantErr %v", tt.sni, err, tt.wantErr)
			continue
		}
		if err != nil {
			continue
		}
		if conf.MinVersion != tt.minVer {
			t.Errorf("%q: MinVersion = %x, want %x", tt.sni, conf.MinVersion, tt.minVer)
		}
		if strings.Join(conf.NextProtos, ",") != "h2,http/1.1" {
			t.Errorf("%q: NextProtos = %v", tt.sni, conf.NextProtos)
		}
		if conf.GetCertificate == nil {
			t.Errorf("%q: no GetCertificate", tt.sni)
		}
	}
	// The longest suffix wins: sub.example.com is its own zone.
	if z := v.zoneFor("a.sub.example.com"); z == nil || z.name != "sub.example.com" {
		t.Fatalf("zoneFor = %+v", z)
	}
	if _, err := v.GetConfigForClient(nil); err == nil {
		t.Fatal("nil hello accepted")
	}
}

func TestTLSHandshake(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "full", hostCfg("www.example.com")),
		zoneCfg("z2", "plain.test", "off", hostCfg("www.plain.test")),
		zoneCfg("z3", "modern.test", "full", hostCfg("www.modern.test")),
	})
	cfg.Zones[2].Settings.MinTLSVersion = "1.3"
	cfg.Certs = []edgeconfig.Cert{
		ca.edgeCert(t, "ecdsa", 2, leafOpts{dns: []string{"*.example.com", "example.com"}}),
		ca.edgeCert(t, "rsa", 1, leafOpts{dns: []string{"*.example.com", "example.com"}, rsa: true}),
		ca.edgeCert(t, "plain", 1, leafOpts{dns: []string{"www.plain.test"}}),
		ca.edgeCert(t, "modern", 1, leafOpts{dns: []string{"www.modern.test"}}),
	}
	v := mustBuild(t, newRT(Options{}), cfg)
	edge := newTLSEdge(t, v)
	addr := edge.Listener.Addr().String()

	dial := func(conf *tls.Config) (*tls.ConnectionState, error) {
		conn, err := tls.Dial("tcp", addr, conf)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		st := conn.ConnectionState()
		return &st, nil
	}

	st, err := dial(&tls.Config{ServerName: "www.example.com", RootCAs: ca.pool})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if st.PeerCertificates[0].PublicKeyAlgorithm != x509.ECDSA {
		t.Fatalf("modern client got %v, want the preferred ECDSA cert", st.PeerCertificates[0].PublicKeyAlgorithm)
	}

	// A TLS 1.2 client offering only RSA key exchange gets the RSA cert.
	st, err = dial(&tls.Config{ServerName: "api.example.com", RootCAs: ca.pool, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
	if err != nil {
		t.Fatalf("RSA-only handshake: %v", err)
	}
	if st.PeerCertificates[0].PublicKeyAlgorithm != x509.RSA {
		t.Fatalf("RSA-only client got %v", st.PeerCertificates[0].PublicKeyAlgorithm)
	}

	// ssl_mode off: no TLS at all.
	if _, err := dial(&tls.Config{ServerName: "www.plain.test", RootCAs: ca.pool}); err == nil {
		t.Fatal("handshake succeeded for an ssl_mode=off zone")
	}
	// Unknown SNI and no SNI fail.
	if _, err := dial(&tls.Config{ServerName: "www.unknown.test", InsecureSkipVerify: true}); err == nil {
		t.Fatal("handshake succeeded for an unknown zone")
	}
	if _, err := dial(&tls.Config{InsecureSkipVerify: true}); err == nil {
		t.Fatal("handshake succeeded without SNI")
	}
	// min_tls_version 1.3 rejects a TLS 1.2-only client.
	if _, err := dial(&tls.Config{ServerName: "www.modern.test", RootCAs: ca.pool, MaxVersion: tls.VersionTLS12}); err == nil {
		t.Fatal("TLS 1.2 accepted by a 1.3-only zone")
	}
	if st, err := dial(&tls.Config{ServerName: "www.modern.test", RootCAs: ca.pool}); err != nil || st.Version != tls.VersionTLS13 {
		t.Fatalf("TLS 1.3 handshake: %v", err)
	}
	// ALPN offers h2 and http/1.1.
	st, err = dial(&tls.Config{ServerName: "www.example.com", RootCAs: ca.pool, NextProtos: []string{"http/1.1"}})
	if err != nil || st.NegotiatedProtocol != "http/1.1" {
		t.Fatalf("ALPN: %v %q", err, st.NegotiatedProtocol)
	}
}

func TestCorruptCertSkipped(t *testing.T) {
	ca := newTestCA(t, "edge ca")
	good := ca.edgeCert(t, "good", 1, leafOpts{dns: []string{"www.example.com"}})
	other := newTestCA(t, "other")
	mismatched := ca.edgeCert(t, "mismatch", 1, leafOpts{dns: []string{"www.example.com"}})
	mismatched.KeyPEM = other.edgeCertKey(t)
	noSAN := ca.edgeCert(t, "nosan", 1, leafOpts{ips: nil})
	many := make([]string, 0, maxCertSANs+1)
	for i := 0; i <= maxCertSANs; i++ {
		many = append(many, "h"+strings.Repeat("x", i%5)+string(rune('a'+i%26))+".example.com")
	}
	tooMany := ca.edgeCert(t, "toomany", 1, leafOpts{dns: many})

	cfg := baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full")})
	cfg.Certs = []edgeconfig.Cert{
		{ID: "garbage", ChainPEM: "not pem", KeyPEM: "nope"},
		mismatched,
		noSAN,
		tooMany,
		good,
	}
	v := mustBuild(t, newRT(Options{}), cfg)
	w := v.Warnings()
	if len(w) != 4 {
		t.Fatalf("warnings = %q, want 4", w)
	}
	for i, id := range []string{"garbage", "mismatch", "nosan", "toomany"} {
		if !strings.Contains(w[i], "cert "+id+" skipped") {
			t.Errorf("warning %d = %q, want it to name %s", i, w[i], id)
		}
	}
	c, _, err := v.selectCert("www.example.com", helloFor("www.example.com"))
	if err != nil || leafID(t, cfg.Certs[4:], c) != "good" {
		t.Fatalf("good cert not served: %v", err)
	}
}

// edgeCertKey returns a fresh, unrelated private key PEM.
func (ca *testCA) edgeCertKey(t *testing.T) string {
	_, k := ca.issue(t, leafOpts{dns: []string{"x.test"}})
	return k
}
