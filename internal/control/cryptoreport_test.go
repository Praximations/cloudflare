package control

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

const day = 24 * time.Hour

// ---- fixtures ---------------------------------------------------------------------

// crKey generates an ECDSA key on curve.
func crKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// crIssue creates a certificate for pub signed by parentKey (self-signed
// when parent is nil) and returns it with its PEM.
func crIssue(t *testing.T, cn string, names []string, pub crypto.PublicKey, parent *x509.Certificate, parentKey crypto.Signer, nb, na time.Time, isCA bool) (*x509.Certificate, string) {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: nb, NotAfter: na, BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	if err != nil {
		t.Fatalf("create %s: %v", cn, err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// crCA is a test CA.
type crCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newCrCA(t *testing.T, cn string) *crCA {
	t.Helper()
	k := crKey(t, elliptic.P256())
	now := time.Now()
	c, p := crIssue(t, cn, nil, &k.PublicKey, nil, k, now.Add(-400*day), now.Add(4000*day), true)
	return &crCA{cert: c, key: k, pem: p}
}

// cert returns a stored certificate for names, valid from nb to na, with
// a leaf key of type key (default ECDSA P-256), and the private key's PEM.
func (ca *crCA) issue(t *testing.T, id, zoneID string, names []string, nb, na time.Time, key crypto.Signer) *model.Certificate {
	t.Helper()
	if key == nil {
		key = crKey(t, elliptic.P256())
	}
	leaf, leafPEM := crIssue(t, names[0], names, key.Public(), ca.cert, ca.key, nb, na, false)
	kp, err := certs.EncodeKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.Raw)
	return &model.Certificate{
		Meta: model.Meta{ID: id}, ZoneID: zoneID, Hostnames: names, Source: model.CertManaged, Issuer: "devca",
		Status: model.CertActive, ChainPEM: leafPEM + ca.pem, KeyPEM: string(kp),
		NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter, SHA256: hex.EncodeToString(sum[:]),
	}
}

// putDocs stores objects directly (no validation): the report reads what
// is stored, whatever wrote it.
func putDocs(t *testing.T, st store.Store, kind string, objs ...model.Entity) {
	t.Helper()
	_, err := st.Update(context.Background(), func(tx store.Tx) error {
		for _, o := range objs {
			if err := store.Create(tx, kind, o); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func crItem(t *testing.T, rep *CryptoReport, name string) CryptoItem {
	t.Helper()
	for _, it := range rep.Items {
		if it.Name == name {
			return it
		}
	}
	t.Fatalf("no item %q in %v", name, crNames(rep))
	return CryptoItem{}
}

func crHas(rep *CryptoReport, name string) bool {
	return slices.ContainsFunc(rep.Items, func(it CryptoItem) bool { return it.Name == name })
}

func crNames(rep *CryptoReport) []string {
	var out []string
	for _, it := range rep.Items {
		out = append(out, it.Name)
	}
	return out
}

func crReport(t *testing.T, s *Service, live CryptoLive) *CryptoReport {
	t.Helper()
	rep, err := s.CryptoReport(context.Background(), live)
	if err != nil {
		t.Fatalf("CryptoReport: %v", err)
	}
	return rep
}

// crCheckShape checks the rules every report follows: names unique,
// sections in order and known, fingerprints well-formed with what they are
// of, statuses known, the summary consistent with the items.
func crCheckShape(t *testing.T, rep *CryptoReport) {
	t.Helper()
	if rep.Format != CryptoReportFormat {
		t.Errorf("format = %d", rep.Format)
	}
	fp := regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	seen := map[string]bool{}
	last := -1
	var sum CryptoSummary
	sum.Status = CryptoOK
	for _, it := range rep.Items {
		if seen[it.Name] {
			t.Errorf("duplicate item %q", it.Name)
		}
		seen[it.Name] = true
		idx := slices.Index(cryptoSections, it.Section)
		if idx < 0 || idx < last {
			t.Errorf("item %q: section %q out of order", it.Name, it.Section)
		}
		last = idx
		if it.Fingerprint != "" && (!fp.MatchString(it.Fingerprint) || it.FingerprintOf == "") {
			t.Errorf("item %q: fingerprint %q of %q", it.Name, it.Fingerprint, it.FingerprintOf)
		}
		if it.FingerprintOf != "" && it.Fingerprint == "" {
			t.Errorf("item %q: fingerprint_of without a fingerprint", it.Name)
		}
		if rank(it.Status) == 0 && it.Status != CryptoOK {
			t.Errorf("item %q: status %q", it.Name, it.Status)
		}
		if it.Reason == "" {
			t.Errorf("item %q has no reason", it.Name)
		}
		if !it.NotAfter.IsZero() && it.DaysLeft == nil {
			t.Errorf("item %q: not_after without days_left", it.Name)
		}
		if it.Group != "" {
			if !seen[it.Group] {
				t.Errorf("item %q: its group %q does not precede it", it.Name, it.Group)
			}
			continue
		}
		switch it.Status {
		case CryptoOK:
			sum.OK++
		case CryptoWarn:
			sum.Warn++
		case CryptoBad:
			sum.Bad++
		}
		sum.Status = worst(sum.Status, it.Status)
	}
	got := rep.Summary
	got.PostQuantum, got.Hybrid, got.NotPostQuantum = 0, 0, 0
	if got != sum {
		t.Errorf("summary = %+v, items say %+v", rep.Summary, sum)
	}
}

// ---- the inventory ------------------------------------------------------------------

func TestCryptoReportItems(t *testing.T) {
	ctx := context.Background()
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	mk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	ms, err := edgeconfig.NewMLDSA65Signer(mk)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{ed}; o.Signers = []edgeconfig.Signer{ms} })
	ca, err := e.svc.EnsureDevCA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.platformSecret(ctx); err != nil {
		t.Fatal(err)
	}
	z := e.zone(t, "example.com")
	now := time.Now()
	up := newCrCA(t, "Upload CA")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	c1 := up.issue(t, "ct_rsa", z.ID, []string{"rsa.example.com"}, now.Add(-day), now.Add(200*day), rsaKey)
	c1.Source, c1.Issuer = model.CertUploaded, ""
	c2 := up.issue(t, "ct_p384", z.ID, []string{"p384.example.com"}, now.Add(-day), now.Add(300*day), crKey(t, elliptic.P384()))
	c2.Source, c2.Issuer = model.CertUploaded, ""
	c3 := up.issue(t, "ct_dev", z.ID, []string{"dev.example.com"}, now.Add(-day), now.Add(80*day), nil)
	c4 := up.issue(t, "ct_pending", z.ID, []string{"pending.example.com"}, now.Add(-day), now.Add(80*day), nil)
	c4.Status, c4.KeyPEM, c4.ChainPEM, c4.Attempts = model.CertPending, "", "", 4
	putDocs(t, e.store, model.KindCertificate, c1, c2, c3, c4)
	if _, _, _, err := e.svc.CreateJoinToken(ctx, "j", time.Hour, 2, model.NodeDefaults{}); err != nil {
		t.Fatal(err)
	}
	putDocs(t, e.store, model.KindNode,
		&model.Node{Meta: model.Meta{ID: "nd_a"}, Name: "a", State: model.NodeActive, TokenSHA256: strings.Repeat("a", 64), TokenExpiresAt: now.Add(day)},
		&model.Node{Meta: model.Meta{ID: "nd_b"}, Name: "b", State: model.NodeDisabled, TokenSHA256: strings.Repeat("b", 64), TokenExpiresAt: now.Add(-day)})
	if _, _, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: "t1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "svc"}); err != nil {
		t.Fatal(err)
	}
	jwks := `{"keys":[{"kty":"RSA","alg":"RS256"},{"kty":"EC","alg":"ES256"},{"kty":"OKP"}]}`
	putDocs(t, e.store, model.KindAccessConfig, &model.AccessConfig{Meta: model.Meta{ID: "ac_1"}, ZoneID: z.ID,
		JWT: []model.JWTValidator{{Name: "v", Issuer: "https://idp.example", JWKS: jwks}}, ClientCAs: up.pem})

	rep := crReport(t, e.svc, CryptoLive{Fleet: true, AdminTokens: &CryptoAdminTokens{ByRole: map[string]int{"admin": 1, "viewer": 2}}})
	crCheckShape(t, rep)
	if rep.Source != CryptoSourceLive {
		t.Errorf("source = %q", rep.Source)
	}

	// Signing: the parent, then the keys in configuration order.
	cs := crItem(t, rep, "config_signing")
	if cs.Quantum != QuantumHybrid || cs.Status != CryptoOK || cs.Count != 2 || cs.Algorithm != "Ed25519 + ML-DSA-65" {
		t.Errorf("config_signing = %+v", cs)
	}
	for i, k := range []struct {
		alg  string
		pub  crypto.PublicKey
		name string
		q    string
	}{{edgeconfig.AlgEd25519, ed.Public(), "Ed25519", QuantumClassical}, {edgeconfig.AlgMLDSA65, ms.Public(), "ML-DSA-65", QuantumPost}} {
		id, _ := edgeconfig.KeyIDFor(k.alg, k.pub)
		fp, _ := edgeconfig.PublicKeyFingerprint(k.alg, k.pub)
		it := crItem(t, rep, "signing_key:"+id)
		if it.KeyID != id || it.Fingerprint != fp || it.FingerprintOf != FingerprintOfPublicKey || it.Algorithm != k.name ||
			it.Quantum != k.q || it.Group != "config_signing" || it.Status != CryptoOK {
			t.Errorf("signing key %d = %+v", i, it)
		}
		if got := slices.IndexFunc(rep.Items, func(x CryptoItem) bool { return x.Name == it.Name }); got != 1+i {
			t.Errorf("signing key %d at index %d", i, got)
		}
	}
	if it := crItem(t, rep, "signing_key:"+mustKeyID(t, edgeconfig.AlgEd25519, ed.Public())); !strings.Contains(it.Reason, "not post-quantum") {
		t.Errorf("ed25519 reason = %q", it.Reason)
	}

	// The dev CA.
	dc := crItem(t, rep, "dev_ca")
	caCert, _ := certs.ParseChainPEM(ca.CertPEM())
	if dc.Algorithm != "ECDSA" || dc.Params != "P-256" || dc.Status != CryptoOK || dc.Quantum != QuantumClassical ||
		dc.Fingerprint != "sha256:"+certs.Fingerprint(caCert[0]) || !dc.NotAfter.Equal(caCert[0].NotAfter.UTC()) ||
		dc.DaysLeft == nil || *dc.DaysLeft < 3640 || *dc.DaysLeft > 3650 {
		t.Errorf("dev_ca = %+v", dc)
	}

	// Zone certificates: grouped by leaf key and issuer.
	zc := crItem(t, rep, "zone_certificates")
	if zc.Count != 4 || zc.Counts["active"] != 3 || zc.Counts["pending"] != 1 || zc.Counts["published"] != 3 ||
		zc.Counts["issuance_failing"] != 1 || zc.Counts["names"] != 3 || zc.Status != CryptoWarn || zc.Quantum != QuantumClassical {
		t.Errorf("zone_certificates = %+v", zc)
	}
	for name, want := range map[string]string{
		"zone_certificates:rsa-2048:uploaded":   "2048 bits",
		"zone_certificates:ecdsa-p384:uploaded": "P-384",
		"zone_certificates:ecdsa-p256:devca":    "P-256",
	} {
		if it := crItem(t, rep, name); it.Params != want || it.Count != 1 || it.Group != "zone_certificates" || it.Status != CryptoOK {
			t.Errorf("%s = %+v", name, it)
		}
	}
	// Soonest: the certificates that end a name's coverage, by not_after.
	var soon []string
	for _, it := range rep.Items {
		if strings.HasPrefix(it.Name, "zone_certificate:") {
			soon = append(soon, it.Name)
			if it.FingerprintOf != FingerprintOfCertificate {
				t.Errorf("%s: fingerprint_of %q", it.Name, it.FingerprintOf)
			}
		}
	}
	if want := []string{"zone_certificate:ct_dev", "zone_certificate:ct_rsa", "zone_certificate:ct_p384"}; !slices.Equal(soon, want) {
		t.Errorf("soonest = %v, want %v", soon, want)
	}

	// Fleet, tokens, tunnels, access, secret.
	if it := crItem(t, rep, "node_tokens"); it.Counts["valid"] != 1 || it.Counts["expired"] != 1 || it.Status != CryptoOK {
		t.Errorf("node_tokens = %+v", it)
	}
	if it := crItem(t, rep, "join_tokens"); it.Counts["usable"] != 1 || it.Quantum != QuantumSymmetric {
		t.Errorf("join_tokens = %+v", it)
	}
	if it := crItem(t, rep, "admin_tokens"); it.Count != 3 || it.Counts["viewer"] != 2 || it.Status != CryptoOK {
		t.Errorf("admin_tokens = %+v", it)
	}
	if it := crItem(t, rep, "tunnel_auth"); it.Counts["secret"] != 1 || it.Count != 1 {
		t.Errorf("tunnel_auth = %+v", it)
	}
	if it := crItem(t, rep, "access_jwt_keys"); it.Count != 3 || it.Counts["RS256"] != 1 || it.Counts["ES256"] != 1 || it.Counts["EdDSA"] != 1 ||
		it.Quantum != QuantumClassical || it.Status != CryptoOK {
		t.Errorf("access_jwt_keys = %+v", it)
	}
	if it := crItem(t, rep, "access_client_cas"); it.Count != 1 || it.Counts["ecdsa-p256"] != 1 {
		t.Errorf("access_client_cas = %+v", it)
	}
	if it := crItem(t, rep, "service_tokens"); it.Counts["active"] != 1 {
		t.Errorf("service_tokens = %+v", it)
	}
	if it := crItem(t, rep, "platform_secret"); it.Algorithm != "HMAC-SHA256" || it.CreatedAt.IsZero() || !strings.HasPrefix(it.Reason, "current secret since") {
		t.Errorf("platform_secret = %+v", it)
	}
	if it := crItem(t, rep, "edges"); it.Counts["live"] != 0 || it.Status != CryptoOK {
		t.Errorf("edges = %+v", it)
	}
	if it := crItem(t, rep, "go_toolchain"); it.Section != "toolchain" || !strings.HasPrefix(it.Params, runtime.Version()+" ") {
		t.Errorf("go_toolchain = %+v", it)
	}
	if it := crItem(t, rep, "fips140"); it.Section != "toolchain" {
		t.Errorf("fips140 = %+v", it)
	}
	// Without Options.Crypto: listener, ACME, shared token and audit log
	// are omitted, with a note; no monitor: no kex items, with a note.
	for _, n := range []string{"api_listener_cert", "api_listener", "acme_account_key", "shared_edge_token", "audit_log", "kex_self_test"} {
		if crHas(rep, n) {
			t.Errorf("%s present without its facts", n)
		}
	}
	if !slices.ContainsFunc(rep.Notes, func(n string) bool { return strings.Contains(n, "Options.Crypto") }) {
		t.Errorf("notes = %q", rep.Notes)
	}
	// Quantum counts: keys and paths, not rows: 1 ML-DSA; ed25519, the dev
	// CA, 3 zone certificates, 3 JWT keys and 1 client CA classical.
	if s := rep.Summary; s.PostQuantum != 1 || s.Hybrid != 0 || s.NotPostQuantum != 9 {
		t.Errorf("summary = %+v", s)
	}
}

func mustKeyID(t *testing.T, alg string, pub crypto.PublicKey) string {
	t.Helper()
	id, err := edgeconfig.KeyIDFor(alg, pub)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// Concurrent reports of one store revision share one store read.
func TestCryptoReportCachesPerRevision(t *testing.T) {
	e := newEnv(t)
	a := crReport(t, e.svc, CryptoLive{})
	f1 := e.svc.crypto.cached
	b := crReport(t, e.svc, CryptoLive{})
	if e.svc.crypto.cached != f1 || len(a.Items) != len(b.Items) {
		t.Fatal("a second report of the same revision read the store again")
	}
	e.zone(t, "cache.example")
	crReport(t, e.svc, CryptoLive{})
	if e.svc.crypto.cached == f1 {
		t.Fatal("a new revision did not refresh the store facts")
	}
	// Concurrent reports while the store changes (run under -race).
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			if _, err := e.svc.CryptoReport(context.Background(), CryptoLive{Fleet: i%2 == 0}); err != nil {
				t.Error(err)
			}
		})
	}
	e.zone(t, "cache2.example")
	wg.Wait()
}

// ---- dev CA -----------------------------------------------------------------------

func TestCryptoReportDevCAThresholds(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clk.Now })
	ca, err := e.svc.EnsureDevCA(ctx)
	if err != nil {
		t.Fatal(err)
	}
	chain, _ := certs.ParseChainPEM(ca.CertPEM())
	end := chain[0].NotAfter
	for _, c := range []struct {
		at   time.Duration // relative to the CA's end
		want string
		days int
	}{
		{-366 * day, CryptoOK, 366},
		{-365 * day, CryptoWarn, 365},
		{-364 * day, CryptoWarn, 364},
		{-31 * day, CryptoWarn, 31},
		{-30 * day, CryptoBad, 30},
		{-29 * day, CryptoBad, 29},
		{day, CryptoBad, -1},
	} {
		clk.mu.Lock()
		clk.t = end.Add(c.at)
		clk.mu.Unlock()
		it := crItem(t, crReport(t, e.svc, CryptoLive{}), "dev_ca")
		if it.Status != c.want || it.DaysLeft == nil || *it.DaysLeft != c.days {
			t.Errorf("at end%+v: dev_ca %s (%v days): %s", c.at, it.Status, *it.DaysLeft, it.Reason)
		}
		w := DevCAExpiryWarning(ca.CertPEM(), end.Add(c.at))
		if (w == "") != (c.want == CryptoOK) || (w != "" && !strings.HasPrefix(it.Reason, w)) {
			t.Errorf("at end%+v: DevCAExpiryWarning = %q, item reason %q", c.at, w, it.Reason)
		}
		if c.want != CryptoOK && !strings.Contains(it.Reason, "no make-before-break rotation") {
			t.Errorf("reason does not say there is no rotation: %q", it.Reason)
		}
	}
	if DevCAExpiryWarning([]byte("garbage"), time.Now()) != "" {
		t.Error("an unparsable certificate warns")
	}
}

// Without -dev-ca and without a stored CA, no dev_ca item; a stored CA
// whose certificate does not decode is bad without its content.
func TestCryptoReportDevCAStates(t *testing.T) {
	e := newEnv(t)
	if crHas(crReport(t, e.svc, CryptoLive{}), "dev_ca") {
		t.Error("dev_ca without a CA or the devca issuer")
	}
	putDocs(t, e.store, model.KindSystem, &model.SystemItem{Meta: model.Meta{ID: devCAItemID}, Data: json.RawMessage(`{"cert_pem":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n","key_pem":"KEYMATERIAL"}`)})
	it := crItem(t, crReport(t, e.svc, CryptoLive{}), "dev_ca")
	if it.Status != CryptoBad || strings.Contains(it.Reason, "KEYMATERIAL") || strings.Contains(it.Reason, "AAAA") {
		t.Errorf("dev_ca = %+v", it)
	}
}

// ---- zone certificates --------------------------------------------------------------

func TestCryptoReportZoneCertExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca := newCrCA(t, "Zone CA")
	type certSpec struct {
		id, name string
		nb, na   time.Duration
		uploaded bool
		status   model.CertStatus
	}
	for _, c := range []struct {
		name     string
		certs    []certSpec
		want     string            // the zone_certificates row's status
		rows     map[string]string // zone_certificate:<id> -> status
		summary  int               // summary.Bad
		notInRow []string
	}{
		{name: "replaced upload expired", certs: []certSpec{
			{"ct_old", "a.example.com", -100 * day, -10 * day, true, model.CertExpired},
			{"ct_new", "a.example.com", -11 * day, 300 * day, true, model.CertActive},
		}, want: CryptoOK, rows: map[string]string{"ct_new": CryptoOK}, notInRow: []string{"ct_old"}},
		{name: "only cover expired", certs: []certSpec{
			{"ct_exp", "b.example.com", -100 * day, -2 * day, false, model.CertExpired},
		}, want: CryptoBad, rows: map[string]string{"ct_exp": CryptoBad}, summary: 1},
		{name: "6-day cert with 2 days left", certs: []certSpec{
			{"ct_short", "c.example.com", -4 * day, 2 * day, false, model.CertActive},
		}, want: CryptoWarn, rows: map[string]string{"ct_short": CryptoWarn}},
		{name: "90-day cert with 20 days left", certs: []certSpec{
			{"ct_90", "d.example.com", -70 * day, 20 * day, false, model.CertActive},
		}, want: CryptoWarn, rows: map[string]string{"ct_90": CryptoWarn}},
		{name: "healthy", certs: []certSpec{
			{"ct_ok", "e.example.com", -30 * day, 60 * day, false, model.CertActive},
		}, want: CryptoOK, rows: map[string]string{"ct_ok": CryptoOK}},
		{name: "renewal takes over", certs: []certSpec{
			{"ct_cur", "f.example.com", -88 * day, 2 * day, false, model.CertActive},
			{"ct_next", "f.example.com", -day, 89 * day, false, model.CertActive},
		}, want: CryptoOK, rows: map[string]string{"ct_next": CryptoOK}, notInRow: []string{"ct_cur"}},
		{name: "served past expiry while status is active", certs: []certSpec{
			{"ct_stale", "g.example.com", -100 * day, -time.Minute, false, model.CertActive},
		}, want: CryptoBad, rows: map[string]string{"ct_stale": CryptoBad}, summary: 1},
		{name: "pending and failed are not served", certs: []certSpec{
			{"ct_fail", "h.example.com", -100 * day, -time.Minute, false, model.CertFailed},
		}, want: CryptoOK, rows: map[string]string{}, notInRow: []string{"ct_fail"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := &fakeClock{t: now}
			e := newEnv(t, func(o *Options) { o.Now = clk.Now })
			z := e.zone(t, "example.com")
			for _, s := range c.certs {
				mc := ca.issue(t, s.id, z.ID, []string{s.name}, now.Add(s.nb), now.Add(s.na), nil)
				mc.Status = s.status
				if s.uploaded {
					mc.Source, mc.Issuer = model.CertUploaded, ""
				}
				putDocs(t, e.store, model.KindCertificate, mc)
			}
			rep := crReport(t, e.svc, CryptoLive{})
			crCheckShape(t, rep)
			if it := crItem(t, rep, "zone_certificates"); it.Status != c.want {
				t.Errorf("zone_certificates %s: %s", it.Status, it.Reason)
			}
			for id, st := range c.rows {
				if it := crItem(t, rep, "zone_certificate:"+id); it.Status != st {
					t.Errorf("%s: %s (%s)", id, it.Status, it.Reason)
				}
			}
			for _, id := range c.notInRow {
				if crHas(rep, "zone_certificate:"+id) {
					t.Errorf("%s is listed, but no handshake serves it", id)
				}
			}
			if rep.Summary.Bad != c.summary {
				t.Errorf("summary.bad = %d, want %d (one problem counts once)", rep.Summary.Bad, c.summary)
			}
		})
	}
}

// The soonest list holds at most 5 certificates, by not_after, then ID.
func TestCryptoReportZoneCertSoonest(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clk := &fakeClock{t: now}
	e := newEnv(t, func(o *Options) { o.Now = clk.Now })
	z := e.zone(t, "example.com")
	ca := newCrCA(t, "Zone CA")
	ends := map[string]time.Duration{"ct_g": 70 * day, "ct_a": 60 * day, "ct_b": 50 * day, "ct_c": 50 * day, "ct_d": 80 * day, "ct_e": 40 * day, "ct_f": 90 * day}
	for id, end := range ends {
		putDocs(t, e.store, model.KindCertificate, ca.issue(t, id, z.ID, []string{id[3:] + ".example.com"}, now.Add(-day), now.Add(end), nil))
	}
	var got []string
	for _, it := range crReport(t, e.svc, CryptoLive{}).Items {
		if strings.HasPrefix(it.Name, "zone_certificate:") {
			got = append(got, strings.TrimPrefix(it.Name, "zone_certificate:"))
		}
	}
	if want := []string{"ct_e", "ct_b", "ct_c", "ct_a", "ct_g"}; !slices.Equal(got, want) {
		t.Errorf("soonest = %v, want %v", got, want)
	}
}

// The report judges zone certificates as the edges' certAlarms do: the
// fixtures of internal/edge TestCertAlarmsFollowWhatHandshakesServe (less
// its renewal with a mismatched key, which the report cannot see), at the
// same steps, give the same cert_expired/cert_expiring verdicts.
func TestCryptoZoneCertsMirrorEdgeAlarms(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	clk := &fakeClock{t: now}
	e := newEnv(t, func(o *Options) { o.Now = clk.Now })
	z := e.zone(t, "example.com")
	ca := newCrCA(t, "edge-ca")
	mk := func(id, name string, nb, na time.Duration, prio int) *model.Certificate {
		c := ca.issue(t, id, z.ID, []string{name}, now.Add(nb), now.Add(na), nil)
		if prio == 2 {
			c.Source, c.Issuer = model.CertUploaded, ""
		}
		return c
	}
	putDocs(t, e.store, model.KindCertificate,
		mk("c-old", "renew.example.com", -60*day, 2*day, 1),
		mk("c-cur", "gap.example.com", -60*day, 2*day, 1),
		mk("c-staged", "gap.example.com", 3*day, 90*day, 1),
		mk("c-up", "prio.example.com", -day, 2*day, 2),
		mk("c-managed", "prio.example.com", -day, 60*day, 1),
		mk("c-a", "chain.example.com", -day, day, 2),
		mk("c-b", "chain.example.com", 0, 5*day, 1),
		mk("c-exact", "a.w.example.com", -60*day, 2*day, 1),
		mk("c-wild", "*.w.example.com", -day, 60*day, 1),
	)
	for _, step := range []struct {
		advance time.Duration
		want    []string
	}{
		{0, []string{"cert_expiring:c-b", "cert_expiring:c-cur", "cert_expiring:c-old"}},
		{2*day + 12*time.Hour, []string{"cert_expired:c-old", "cert_expired:c-staged", "cert_expiring:c-b"}},
		{day, []string{"cert_expired:c-old", "cert_expiring:c-b"}},
	} {
		clk.Advance(step.advance)
		var got []string
		for _, it := range crReport(t, e.svc, CryptoLive{}).Items {
			id, ok := strings.CutPrefix(it.Name, "zone_certificate:")
			switch {
			case !ok:
			case it.Status == CryptoBad:
				got = append(got, "cert_expired:"+id)
			case it.Status == CryptoWarn:
				got = append(got, "cert_expiring:"+id)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, step.want) {
			t.Fatalf("at %s: report verdicts %v, edges alarm %v", clk.Now().Sub(now), got, step.want)
		}
	}
}

// ---- classical is not broken; unsigned ----------------------------------------------

func TestCryptoReportClassicalIsNotBroken(t *testing.T) {
	ctx := context.Background()
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	e := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{ed} })
	if _, err := e.svc.EnsureDevCA(ctx); err != nil {
		t.Fatal(err)
	}
	z := e.zone(t, "example.com")
	ca := newCrCA(t, "CA")
	putDocs(t, e.store, model.KindCertificate, ca.issue(t, "ct_1", z.ID, []string{"x.example.com"}, time.Now().Add(-day), time.Now().Add(200*day), nil))
	rep := crReport(t, e.svc, CryptoLive{Fleet: true, Kex: &CryptoKex{SelfTest: CryptoSelfTest{Ran: true, OK: true},
		Paths: []CryptoKexPath{{Path: "control_server", Total: 3, Classical: 3, Counts: map[string]uint64{"X25519": 3}}}}})
	crCheckShape(t, rep)
	banned := regexp.MustCompile(`(?i)\b(broken|insecure|weak)\b`)
	n := 0
	for _, it := range rep.Items {
		if banned.MatchString(it.Reason) {
			t.Errorf("%s: reason %q", it.Name, it.Reason)
		}
		if it.Quantum != QuantumClassical {
			continue
		}
		n++
		if it.Status != CryptoOK {
			t.Errorf("%s: classical item is %s: %s", it.Name, it.Status, it.Reason)
		}
		if !strings.Contains(it.Reason, "not post-quantum") {
			t.Errorf("%s: reason does not say not post-quantum: %q", it.Name, it.Reason)
		}
	}
	if n < 4 {
		t.Errorf("only %d classical items", n)
	}
}

func TestCryptoReportUnsigned(t *testing.T) {
	rep := crReport(t, newEnv(t).svc, CryptoLive{})
	it := crItem(t, rep, "config_signing")
	if it.Status != CryptoWarn || it.Reason != unsignedWarning || it.Count != 0 {
		t.Errorf("config_signing = %+v", it)
	}
}

// ---- edges ------------------------------------------------------------------------

func TestCryptoReportEdgeAlarms(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	hub := configsync.NewHub(configsync.HubOptions{Now: clk.Now, Logger: quietLogger(), LiveWindow: time.Minute})
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))
	e := newEnv(t, func(o *Options) { o.Hub = hub; o.Now = clk.Now; o.SigningKeys = []ed25519.PrivateKey{ed} })
	e.zone(t, "example.com")
	e.zone(t, "example.org")
	e.svc.publish(ctx)
	cur := hub.Current()
	if cur == nil {
		t.Fatal("nothing published")
	}
	// An edge that stopped reporting, then two live ones (80e418e alarm
	// strings).
	report := func(id string, rev uint64, alarms ...string) {
		t.Helper()
		if err := hub.Report(ctx, configsync.Status{EdgeID: id, Applied: configsync.Version{Epoch: cur.Epoch, Rev: rev}, Alarms: alarms, Reported: clk.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	report("edge-silent", cur.Rev, "lkg_corrupt", "unsigned_config")
	clk.Advance(2 * time.Minute)
	report("edge-1", cur.Rev, "sig_alg_requirable:mldsa65", "sig_alg_unsigned:ed25519", "tunnel_kex_classical:tn_a", "tunnel_kex_classical:tn_b",
		"cert_expiring:ct_1", "pq_unavailable", "sig_alg_unsigned:future-alg", "stale", "no_such_alarm")
	report("edge-2", cur.Rev-1, "sig_alg_requirable:mldsa65", "control_link_plaintext", "cert_expired:ct_2", "admin_plaintext")
	rep := crReport(t, e.svc, CryptoLive{})
	crCheckShape(t, rep)
	edges := crItem(t, rep, "edges")
	if edges.Counts["live"] != 2 || edges.Counts["not_live"] != 1 || edges.Status != CryptoBad ||
		!strings.Contains(edges.Reason, "edge-silent") || !strings.Contains(edges.Reason, "control_kex_refused") {
		t.Errorf("edges = %+v", edges)
	}
	want := []struct{ name, status, quantum string }{
		{"edge_alarm:sig_alg_requirable:mldsa65", CryptoOK, QuantumPost},
		{"edge_alarm:sig_alg_unsigned:ed25519", CryptoWarn, QuantumClassical},
		{"edge_alarm:sig_alg_unsigned:other", CryptoWarn, ""},
		{"edge_alarm:pq_unavailable", CryptoWarn, QuantumClassical},
		{"edge_alarm:control_link_plaintext", CryptoBad, ""},
		{"edge_alarm:admin_plaintext", CryptoBad, ""},
		{"edge_alarm:tunnel_kex_classical", CryptoWarn, QuantumClassical},
		{"edge_alarm:cert_expired", CryptoBad, ""},
		{"edge_alarm:cert_expiring", CryptoWarn, ""},
	}
	var got []string
	for _, it := range rep.Items {
		if it.Group == "edges" {
			got = append(got, it.Name)
		}
	}
	var names []string
	for _, w := range want {
		names = append(names, w.name)
		it := crItem(t, rep, w.name)
		if it.Status != w.status || it.Quantum != w.quantum {
			t.Errorf("%s = %s/%s, want %s/%s", w.name, it.Status, it.Quantum, w.status, w.quantum)
		}
	}
	if !slices.Equal(got, names) {
		t.Errorf("edge alarm rows %v, want %v (table order; the silent edge's alarms not counted)", got, names)
	}
	if it := crItem(t, rep, "edge_alarm:sig_alg_requirable:mldsa65"); it.Count != 2 || !strings.Contains(it.Reason, "edge-1, edge-2") {
		t.Errorf("requirable = %+v", it)
	}
	if it := crItem(t, rep, "edge_alarm:tunnel_kex_classical"); it.Count != 1 {
		t.Errorf("tunnel alarms are not folded per edge: %+v", it)
	}
	// KeysSince: edge-1 runs it, edge-2 an older revision.
	if it := crItem(t, rep, "config_signing"); it.Counts["edges_on_all_keys"] != 1 || it.Counts["edges_older"] != 1 {
		t.Errorf("config_signing = %+v", it)
	}
}

// ---- key exchange -----------------------------------------------------------------

func TestCryptoReportKex(t *testing.T) {
	ca := newCrCA(t, "Listener CA")
	k := crKey(t, elliptic.P256())
	leaf, _ := crIssue(t, "api.example", []string{"api.example"}, &k.PublicKey, ca.cert, ca.key, time.Now().Add(-day), time.Now().Add(200*day), false)
	for _, c := range []struct {
		name     string
		mode     string
		self     CryptoSelfTest
		self1    string // kex_self_test status
		lq, ls   string // kex_listener quantum and status
		listener bool
	}{
		{"prefer ok", "prefer", CryptoSelfTest{Ran: true, OK: true}, CryptoOK, QuantumHybrid, CryptoOK, true},
		{"require", "require", CryptoSelfTest{Ran: true, OK: true}, CryptoOK, QuantumHybrid, CryptoOK, true},
		{"prefer defaults classical", "prefer", CryptoSelfTest{Ran: true, DefaultsClassical: true, Error: "tlskex: the default key exchange is classical"},
			CryptoWarn, QuantumClassical, CryptoWarn, true},
		{"prefer failed", "prefer", CryptoSelfTest{Ran: true, Error: "handshake: boom"}, CryptoBad, "", CryptoWarn, true},
		{"prefer not run", "", CryptoSelfTest{}, CryptoWarn, "", CryptoWarn, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) {
				o.Crypto = CryptoFacts{Known: true, Listener: &CryptoListener{Addr: "127.0.0.1:8443", Loopback: true, Chain: []*x509.Certificate{leaf, ca.cert}, Kex: c.mode}}
			})
			rep := crReport(t, e.svc, CryptoLive{Kex: &CryptoKex{SelfTest: c.self, Paths: []CryptoKexPath{
				{Path: "control_server", Total: 10, Hybrid: 6, Classical: 3, Other: 1, Counts: map[string]uint64{"X25519MLKEM768": 6, "X25519": 2, "tls12": 1, "other": 1}},
				{Path: "acme", Total: 2, Hybrid: 2, Counts: map[string]uint64{"X25519MLKEM768": 2}},
				{Path: "connector", Total: 1, Other: 1, Counts: map[string]uint64{"other": 1}},
			}}})
			crCheckShape(t, rep)
			if it := crItem(t, rep, "kex_self_test"); it.Status != c.self1 || it.Section != "key_exchange" {
				t.Errorf("kex_self_test = %+v", it)
			}
			if it := crItem(t, rep, "kex_listener"); it.Quantum != c.lq || it.Status != c.ls {
				t.Errorf("kex_listener = %+v", it)
			}
			cs := crItem(t, rep, "kex:control_server")
			if cs.Quantum != QuantumClassical || cs.Status != CryptoOK || !strings.Contains(cs.Reason, "X25519, tls12") || !strings.Contains(cs.Reason, "MLKEM1024") {
				t.Errorf("kex:control_server = %+v", cs)
			}
			if it := crItem(t, rep, "kex:acme"); it.Quantum != QuantumHybrid {
				t.Errorf("kex:acme = %+v", it)
			}
			if it := crItem(t, rep, "kex:connector"); it.Quantum != "" || !strings.Contains(it.Reason, "outside tlskex's list") {
				t.Errorf("an 'other' group is not classical: %+v", it)
			}
		})
	}
}

// ---- the API listener -------------------------------------------------------------

func TestCryptoReportListener(t *testing.T) {
	now := time.Now()
	ca := newCrCA(t, "Root")
	ik := crKey(t, elliptic.P256())
	inter, _ := crIssue(t, "Old Intermediate", nil, &ik.PublicKey, ca.cert, ca.key, now.Add(-400*day), now.Add(-day), true)
	lk := crKey(t, elliptic.P256())
	leaf, _ := crIssue(t, "api.example", []string{"api.example"}, &lk.PublicKey, inter, ik, now.Add(-day), now.Add(200*day), false)
	expired, _ := crIssue(t, "api.example", []string{"api.example"}, &lk.PublicKey, ca.cert, ca.key, now.Add(-90*day), now.Add(-day), false)
	mlk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlLeaf, _ := crIssue(t, "pq.example", []string{"pq.example"}, mlk.Public(), ca.cert, ca.key, now.Add(-day), now.Add(200*day), false)
	for _, c := range []struct {
		name      string
		l         *CryptoListener
		status, q string
		reason    string
	}{
		{"expired extra intermediate", &CryptoListener{Addr: "a", Chain: []*x509.Certificate{leaf, inter, ca.cert}}, CryptoWarn, QuantumClassical, "before the leaf"},
		{"expired leaf", &CryptoListener{Addr: "a", Chain: []*x509.Certificate{expired}}, CryptoBad, QuantumClassical, "expired"},
		{"ML-DSA leaf under a P-256 CA", &CryptoListener{Addr: "a", Chain: []*x509.Certificate{mlLeaf, ca.cert}}, CryptoOK, QuantumClassical, "authentication is not post-quantum"},
		{"plain HTTP on loopback", &CryptoListener{Addr: "127.0.0.1:1", Loopback: true}, CryptoOK, "", "loopback"},
		{"plain HTTP on the network", &CryptoListener{Addr: "0.0.0.0:1"}, CryptoBad, "", "clear text"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) { o.Crypto = CryptoFacts{Known: true, Listener: c.l} })
			rep := crReport(t, e.svc, CryptoLive{})
			name := "api_listener_cert"
			if len(c.l.Chain) == 0 {
				name = "api_listener"
			}
			it := crItem(t, rep, name)
			if it.Status != c.status || it.Quantum != c.q || !strings.Contains(it.Reason, c.reason) {
				t.Errorf("%s = %+v", name, it)
			}
			if len(c.l.Chain) > 0 && !it.NotAfter.Equal(c.l.Chain[0].NotAfter.UTC()) {
				t.Errorf("not_after %v is not the leaf's %v", it.NotAfter, c.l.Chain[0].NotAfter)
			}
		})
	}
	if it := describeKey(mlk.Public()); it.alg != "ML-DSA" || it.params != "ML-DSA-65" || it.quantum != QuantumPost {
		t.Errorf("describeKey(ML-DSA-65) = %+v", it)
	}
	if it := describeKey(&mldsa.PublicKey{}); it.status != CryptoWarn {
		t.Errorf("describeKey(zero ML-DSA) = %+v", it)
	}
}

// ---- fleet filter, audit log, ACME ----------------------------------------------------

func TestCryptoReportFleetFilter(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) {
		o.Crypto = CryptoFacts{Known: true, SharedEdgeToken: true, AuditLog: "/var/lib/platform/audit.log",
			ACME: &CryptoACME{Directory: "https://acme.example/dir", KeyFile: "/etc/platform/acme.key", Public: &crKey(t, elliptic.P256()).PublicKey}}
	})
	if _, _, _, err := e.svc.CreateJoinToken(ctx, "j", time.Hour, 1, model.NodeDefaults{}); err != nil {
		t.Fatal(err)
	}
	admin := crReport(t, e.svc, CryptoLive{Fleet: true, AdminTokens: &CryptoAdminTokens{ByRole: map[string]int{"admin": 1}, Legacy: 1}})
	viewer := crReport(t, e.svc, CryptoLive{})
	fleet := []string{"node_tokens", "join_tokens", "shared_edge_token", "admin_tokens"}
	for _, n := range fleet {
		if !crHas(admin, n) {
			t.Errorf("admin report lacks %s", n)
		}
		if crHas(viewer, n) {
			t.Errorf("viewer report has %s", n)
		}
	}
	if it := crItem(t, admin, "shared_edge_token"); it.Status != CryptoWarn {
		t.Errorf("shared_edge_token = %+v", it)
	}
	if it := crItem(t, admin, "admin_tokens"); it.Status != CryptoWarn || !strings.Contains(it.Reason, "legacy") {
		t.Errorf("admin_tokens = %+v", it)
	}
	for _, rep := range []*CryptoReport{admin, viewer} {
		crCheckShape(t, rep)
		a := crItem(t, rep, "acme_account_key")
		if a.Algorithm != "ECDSA" || a.FingerprintOf != FingerprintOfSPKI || !strings.Contains(a.Reason, "as loaded at start") {
			t.Errorf("acme_account_key = %+v", a)
		}
		if it := crItem(t, rep, "audit_log"); it.Algorithm != "SHA-256 hash chain (unkeyed)" || it.Quantum != QuantumSymmetric {
			t.Errorf("audit_log = %+v", it)
		}
	}
	b, _ := json.Marshal(viewer)
	for _, p := range []string{"/var/lib/platform", "/etc/platform"} {
		if bytes.Contains(b, []byte(p)) {
			t.Errorf("the viewer report shows the path %s", p)
		}
	}
	if !slices.ContainsFunc(viewer.Notes, func(n string) bool { return strings.Contains(n, "admin role") }) {
		t.Errorf("viewer notes = %q", viewer.Notes)
	}
	b, _ = json.Marshal(admin)
	if !bytes.Contains(b, []byte("/etc/platform/acme.key")) || !bytes.Contains(b, []byte("/var/lib/platform/audit.log")) {
		t.Error("the admin report lacks the file paths")
	}
}

// The live report prefers the ACME issuer's current account key.
func TestCryptoReportACMECurrentKey(t *testing.T) {
	start := crKey(t, elliptic.P256())
	cur := crKey(t, elliptic.P384())
	e := newEnv(t, func(o *Options) {
		o.Crypto = CryptoFacts{Known: true, ACME: &CryptoACME{Directory: "https://acme.example/dir", Public: &start.PublicKey}}
	})
	e.svc.RegisterIssuer(fakeAccountIssuer{pub: &cur.PublicKey})
	it := crItem(t, crReport(t, e.svc, CryptoLive{}), "acme_account_key")
	if it.Params != "P-384" || strings.Contains(it.Reason, "as loaded at start") || it.Fingerprint != fingerprintSPKI(&cur.PublicKey) {
		t.Errorf("acme_account_key = %+v", it)
	}
}

type fakeAccountIssuer struct{ pub crypto.PublicKey }

func (fakeAccountIssuer) Name() string { return "acme" }
func (fakeAccountIssuer) Issue(context.Context, certs.IssueRequest) (*certs.Issued, error) {
	return nil, context.Canceled
}
func (f fakeAccountIssuer) AccountPublicKey() crypto.PublicKey { return f.pub }

// ---- GODEBUG ----------------------------------------------------------------------

func TestGodebugItems(t *testing.T) {
	v := godebugValues("tlsmlkem=1,tlsmlkem=0,http2client=0,x509sha1=1#bisect", "tlsmlkem=1,tlssha1=1,tlsrsakex=1")
	if v["tlsmlkem"] != (godebugValue{"0", true}) || v["tlssha1"] != (godebugValue{"1", false}) || v["x509sha1"].value != "1" {
		t.Errorf("values = %+v", v)
	}
	b := &cryptoBuilder{src: cryptoSources{source: CryptoSourceLive, process: cryptoProcess{
		goVersion: "go1.27.5", goos: "linux", goarch: "amd64", fipsVersion: "latest",
		godebugEnv:     "tlsmlkem=0,http2client=0,x509sha1=1,tlsfuture=1,tlskex=pq,tlsauth=all",
		godebugDefault: "tlssha1=1,tlsrsakex=1,tlsmlkem=1,fips140=on",
	}}}
	b.toolchain()
	got := map[string]CryptoItem{}
	for _, it := range b.items {
		got[it.Name] = it
	}
	for name, want := range map[string]string{
		"godebug:tlsmlkem":  CryptoWarn, // the environment beats the default
		"godebug:tlssha1":   CryptoWarn,
		"godebug:x509sha1":  CryptoWarn, // removed
		"godebug:tlsrsakex": CryptoWarn, // removed
		"godebug:tlsfuture": CryptoWarn, // unknown, crypto-looking
		"godebug:tlskex":    CryptoOK,
		"go_toolchain":      CryptoOK,
		"fips140":           CryptoOK,
	} {
		if it, ok := got[name]; !ok || it.Status != want || it.Section != "toolchain" {
			t.Errorf("%s = %+v (present %v), want %s", name, it, ok, want)
		}
	}
	for _, n := range []string{"godebug:http2client", "godebug:tlsauth", "godebug:fips140"} {
		if _, ok := got[n]; ok {
			t.Errorf("%s listed (not crypto's, default or the fips140 item's)", n)
		}
	}
	if !strings.Contains(got["godebug:tlsmlkem"].Reason, "prefer") || !strings.Contains(got["godebug:tlsmlkem"].UsedFor, "environment") {
		t.Errorf("tlsmlkem = %+v", got["godebug:tlsmlkem"])
	}
	// At most 32 items.
	var env []string
	for i := range 40 {
		env = append(env, "tlsx"+strings.Repeat("y", i)+"=1")
	}
	b = &cryptoBuilder{src: cryptoSources{process: cryptoProcess{godebugEnv: strings.Join(env, ",")}}}
	b.toolchain()
	if n := len(b.items) - 2; n != maxCryptoGodebug || len(b.notes) != 1 {
		t.Errorf("%d godebug items, notes %q", n, b.notes)
	}
}

// ---- offline ------------------------------------------------------------------------

// The offline report reads the store file without changing it (bytes,
// mtime, directory listing) and creates no dev CA or platform secret; its
// process-scoped items say so.
func TestOfflineCryptoReportReadsOnly(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st, err := store.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	putDocs(t, st, model.KindZone, &model.Zone{Meta: model.Meta{ID: "zn_1"}, Name: "example.com", Status: model.ZonePending, Settings: model.DefaultZoneSettings()})
	st.Close()
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	snap := func() string {
		var b strings.Builder
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			fi, _ := e.Info()
			data, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			sum := sha256.Sum256(data)
			b.WriteString(e.Name() + " " + fi.ModTime().String() + " " + hex.EncodeToString(sum[:]) + "\n")
		}
		return b.String()
	}
	before := snap()
	st, err = store.OpenFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := OfflineCryptoReport(ctx, st, Options{Platform: testPlatform(), Crypto: CryptoFacts{Known: true, DevCA: true}}, CryptoLive{Fleet: true})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if after := snap(); after != before {
		t.Errorf("the directory changed:\n%s\nwas\n%s", after, before)
	}
	crCheckShape(t, rep)
	if rep.Source != CryptoSourceOffline {
		t.Errorf("source %q", rep.Source)
	}
	if it := crItem(t, rep, "dev_ca"); it.Status != CryptoOK || !strings.Contains(it.Reason, "not created yet") {
		t.Errorf("dev_ca = %+v", it)
	}
	if it := crItem(t, rep, "platform_secret"); !strings.Contains(it.Reason, "not created yet") {
		t.Errorf("platform_secret = %+v", it)
	}
	err = st.View(ctx, func(tx store.Tx) error {
		for _, id := range []string{devCAItemID, platformSecretItemID} {
			if _, err := tx.Get(model.KindSystem, id); err == nil {
				t.Errorf("%s was created", id)
			}
		}
		return nil
	})
	if err != nil && !strings.Contains(err.Error(), "closed") {
		t.Fatal(err)
	}
	for _, n := range []string{"go_toolchain", "fips140", "kex_self_test"} {
		if !crHas(rep, n) && n == "kex_self_test" {
			continue // no monitor given here
		}
		if it := crItem(t, rep, n); it.Section != "report_process" || !strings.HasPrefix(it.UsedFor, "this report process") {
			t.Errorf("%s = %+v", n, it)
		}
	}
	if !slices.ContainsFunc(rep.Notes, func(n string) bool { return strings.Contains(n, "systemd-run") }) {
		t.Errorf("notes = %q", rep.Notes)
	}
	for _, n := range []string{"edges", "kex:control_server"} {
		if crHas(rep, n) {
			t.Errorf("offline report has %s", n)
		}
	}
}

// Offline GODEBUG and self-test items are the report process's.
func TestOfflineCryptoReportProcessScoped(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	rep, err := OfflineCryptoReport(context.Background(), store.NewMemory(), Options{Platform: testPlatform()},
		CryptoLive{Kex: &CryptoKex{SelfTest: CryptoSelfTest{Ran: true, OK: true}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"godebug:tlsmlkem", "kex_self_test", "go_toolchain"} {
		if it := crItem(t, rep, n); it.Section != "report_process" || !strings.HasPrefix(it.UsedFor, offlineProcessPrefix) {
			t.Errorf("%s = %+v", n, it)
		}
	}
}

// The offline report refuses what New refuses, with New's errors.
func TestOfflineCryptoReportRejectsBadOptions(t *testing.T) {
	k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	bad := testPlatform()
	bad.Nameservers = append(bad.Nameservers, compile.Nameserver{Host: "bad host!", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	for _, c := range []struct {
		name string
		o    Options
	}{
		{"repeated key", Options{Platform: testPlatform(), SigningKeys: []ed25519.PrivateKey{k, k}}},
		{"bad nameserver", Options{Platform: bad}},
		{"bad issuer", Options{Platform: testPlatform(), DefaultIssuer: "nope"}},
		{"rollout state dir", Options{Platform: testPlatform(), RolloutStateFile: filepath.Join(t.TempDir(), "missing", "state")}},
		{"negative TTL", Options{Platform: testPlatform(), NodeTokenTTL: -time.Second}},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := store.NewMemory()
			defer st.Close()
			o := c.o
			o.Store, o.Hub, o.Logger = st, configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}), quietLogger()
			_, newErr := New(o)
			_, repErr := OfflineCryptoReport(context.Background(), st, c.o, CryptoLive{})
			if newErr == nil || repErr == nil || newErr.Error() != repErr.Error() {
				t.Errorf("New: %v; OfflineCryptoReport: %v", newErr, repErr)
			}
		})
	}
}

// Options.Crypto never reaches a published config: what an 80e418e edge
// receives is byte-identical with and without it.
func TestCryptoFactsDoNotChangePublishedConfig(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	ca := newCrCA(t, "CA")
	encode := func(facts CryptoFacts) []byte {
		hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
		svc, err := New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now,
			SigningKeys: []ed25519.PrivateKey{ed}, Crypto: facts})
		if err != nil {
			t.Fatal(err)
		}
		svc.publish(ctx)
		cfg := hub.Current()
		if cfg == nil {
			t.Fatal("nothing published")
		}
		var b bytes.Buffer
		if err := edgeconfig.Encode(&b, cfg); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	putDocs(t, st, model.KindZone, &model.Zone{Meta: model.Meta{ID: "zn_1"}, Name: "example.com", Status: model.ZoneActive, Settings: *noAutoCert()})
	encode(CryptoFacts{}) // the first publish creates the platform secret
	zero := encode(CryptoFacts{})
	full := encode(CryptoFacts{Known: true, DevCA: true, SharedEdgeToken: true, AuditLog: "/x/audit.log",
		Listener: &CryptoListener{Addr: "0.0.0.0:443", Chain: []*x509.Certificate{ca.cert}, Kex: "require"},
		ACME:     &CryptoACME{Directory: "https://acme.example/dir", KeyFile: "/x/acme.key", Public: &ca.key.PublicKey}})
	if !bytes.Equal(zero, full) {
		i := 0
		for i < len(zero) && zero[i] == full[i] {
			i++
		}
		t.Fatalf("published configs differ with Options.Crypto set (%d vs %d bytes) at %d: %q vs %q", len(zero), len(full), i, zero[max(0, i-80):min(len(zero), i+80)], full[max(0, i-80):min(len(full), i+80)])
	}
}

// The platform secret's age counts whole days since the current secret
// became current (data.secret_since, else Meta.CreatedAt), rounded down
// (TestCryptoReportPlatformSecretSince covers a rotation).
func TestCryptoReportPlatformSecretAge(t *testing.T) {
	clk := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clk.Now })
	if _, err := e.svc.platformSecret(context.Background()); err != nil {
		t.Fatal(err)
	}
	created := crItem(t, crReport(t, e.svc, CryptoLive{}), "platform_secret").CreatedAt
	for _, c := range []struct {
		after time.Duration
		want  string
	}{
		{time.Minute, "(0 days)"},
		{day - time.Second, "(0 days)"},
		{10*day + time.Hour, "(10 days)"},
	} {
		clk.mu.Lock()
		clk.t = created.Add(c.after)
		clk.mu.Unlock()
		if it := crItem(t, crReport(t, e.svc, CryptoLive{}), "platform_secret"); !strings.HasSuffix(it.Reason, c.want) || it.Status != CryptoOK {
			t.Errorf("after %v: %q, want %s", c.after, it.Reason, c.want)
		}
	}
}
