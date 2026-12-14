package control

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// selfSignedPEM returns a fresh self-signed CA certificate and its key, as
// PEM.
func selfSignedPEM(t *testing.T, cn string) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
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
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

// TestPoolOriginCARefusedAtSave: a bad origin CA bundle is a validation
// error on origin_ca_pem whose message starts with invalid_origin_ca, on
// create and on update; nothing is stored.
func TestPoolOriginCARefusedAtSave(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cert, key := selfSignedPEM(t, "ca")
	withHeader := strings.Replace(cert, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1)
	for _, tc := range []struct{ name, bundle, reason string }{
		{"private key", cert + key, `PEM type "PRIVATE KEY" is not allowed`},
		{"private key alone", key, `PEM type "PRIVATE KEY" is not allowed`},
		{"21 certificates", strings.Repeat(cert, 21), "more than 20 certificates"},
		{"over 64 KiB", cert + strings.Repeat("#", 64<<10), "more than the limit of 65536"},
		{"garbage", "hello", "not a PEM block"},
		{"text between blocks", cert + "junk\n" + cert, "block 2: not a PEM block"},
		{"corrupt certificate", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})), "not a valid certificate"},
		{"PEM headers", withHeader, "headers are not allowed"},
		{"no END line", "-----BEGIN CERTIFICATE-----\nMIIB\n", "malformed PEM"},
		{"a malformed block hiding a key", "-----BEGIN CERTIFICATE\n" + key, "malformed PEM"},
	} {
		p := originPool("192.0.2.1")
		p.OriginCAPEM = tc.bundle
		_, _, err := e.svc.CreatePool(ctx, p)
		if err == nil {
			t.Errorf("%s: saved", tc.name)
			continue
		}
		fields := fieldErrors(t, err)
		msg := fields["origin_ca_pem"]
		if len(fields) != 1 || !strings.HasPrefix(msg, model.InvalidOriginCA+": ") || !strings.Contains(msg, tc.reason) {
			t.Errorf("%s: field errors %v, want origin_ca_pem: %s: ...%s...", tc.name, fields, model.InvalidOriginCA, tc.reason)
		}
		if strings.Contains(msg, "BEGIN") || strings.Contains(msg, "MII") {
			t.Errorf("%s: the error quotes the bundle: %q", tc.name, msg)
		}
	}

	// The limits themselves, and surrounding whitespace, are accepted; the
	// stored bundle is trimmed and ends with one newline.
	p := originPool("192.0.2.1")
	p.OriginCAPEM = "\n  " + strings.Repeat(cert, 20) + "\n\n"
	saved, _, err := e.svc.CreatePool(ctx, p)
	if err != nil {
		t.Fatalf("20 certificates: %v", err)
	}
	if want := strings.TrimSpace(strings.Repeat(cert, 20)) + "\n"; saved.OriginCAPEM != want {
		t.Fatal("stored bundle not normalised")
	}

	// Update refuses as create does, and keeps the stored bundle.
	bad := *saved
	bad.OriginCAPEM = key
	if _, _, err := e.svc.UpdatePool(ctx, &bad); err == nil || !strings.Contains(err.Error(), model.InvalidOriginCA) {
		t.Fatalf("update with a private key: %v", err)
	}
	cur, err := e.svc.GetPool(ctx, saved.ID)
	if err != nil || cur.OriginCAPEM != saved.OriginCAPEM {
		t.Fatalf("stored bundle changed by a refused update (err %v)", err)
	}
}

// TestOriginCAUnusedWarning: a pool's bundle warns origin_ca_unused until
// an enabled route of a zone in ssl_mode strict uses the pool.
func TestOriginCAUnusedWarning(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	cert, _ := selfSignedPEM(t, "ca")
	p := originPool("192.0.2.1")
	p.OriginCAPEM = cert
	pool, _, err := e.svc.CreatePool(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	unused := func() bool {
		return slices.ContainsFunc(e.svc.PoolWarnings(pool), func(w OriginWarning) bool {
			return w.Kind == WarnOriginCAUnused && w.Field == "origin_ca_pem" && w.Address == "" && w.EdgeOption == ""
		})
	}
	if !unused() {
		t.Fatalf("new pool: warnings %+v, want %s", e.svc.PoolWarnings(pool), WarnOriginCAUnused)
	}
	// The message must not claim the bundle has no effect: the pool's
	// verifying https health checks use it in every ssl_mode (an operator
	// adding a bundle before switching to strict would otherwise not
	// expect its origins to turn unhealthy).
	for _, w := range e.svc.PoolWarnings(pool) {
		if w.Kind == WarnOriginCAUnused && (strings.Contains(w.Message, "verifies nothing") || !strings.Contains(w.Message, "health checks")) {
			t.Fatalf("origin_ca_unused message %q does not say that health checks use the bundle", w.Message)
		}
	}
	if slices.ContainsFunc(e.svc.PoolWarnings(originPool("192.0.2.1")), func(w OriginWarning) bool { return w.Kind == WarnOriginCAUnused }) {
		t.Fatal("a pool without a bundle warned origin_ca_unused")
	}

	z := e.zone(t, "example.com") // ssl_mode full (the default)
	rt, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{pool.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if !unused() {
		t.Fatal("a route of a zone on full uses the bundle")
	}
	st := z.Settings
	st.SSLMode = model.SSLStrict
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, 0); err != nil {
		t.Fatal(err)
	}
	if unused() {
		t.Fatal("still unused with a route of a zone on strict")
	}
	rt.Disabled = true
	if _, _, err := e.svc.UpdateRoute(ctx, z.ID, rt); err != nil {
		t.Fatal(err)
	}
	if !unused() {
		t.Fatal("a disabled route uses the bundle")
	}
}

func TestZoneWarnings(t *testing.T) {
	e := newEnv(t)
	for mode, want := range map[model.SSLMode]bool{model.SSLFull: true, model.SSLStrict: false, model.SSLFlexible: false, model.SSLOff: false} {
		z := &model.Zone{Name: "example.com", Settings: model.DefaultZoneSettings()}
		z.Settings.SSLMode = mode
		ws := e.svc.ZoneWarnings(z)
		got := len(ws) == 1 && ws[0].Kind == WarnOriginUnverified && ws[0].Field == "settings.ssl_mode" && ws[0].Message != ""
		if got != want || (!want && ws != nil) {
			t.Errorf("%s: warnings %+v, want origin_unverified %v", mode, ws, want)
		}
	}
	if e.svc.ZoneWarnings(nil) != nil {
		t.Error("nil zone warned")
	}
}

// TestOriginUnverifiedStatus: the config status lists a zone on full with
// a proxied route to an https origin until it switches to strict.
func TestOriginUnverifiedStatus(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	line := "zone example.com: ssl_mode full does not verify the origin certificate (origin_unverified)"
	status := func() []string {
		st, err := e.svc.ConfigStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return st.Warnings
	}

	z := e.zone(t, "example.com")
	e.zone(t, "example.net") // on full, but routes nothing: not listed
	pool := e.pool(t, "web", "192.0.2.1")
	_, rev, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{pool.ID}})
	if err != nil {
		t.Fatal(err)
	}
	e.waitPublished(t, rev)
	if ws := status(); !slices.Contains(ws, line) || slices.ContainsFunc(ws, func(s string) bool { return strings.Contains(s, "example.net") }) {
		t.Fatalf("status warnings %q, want %q only", ws, line)
	}

	st := z.Settings
	st.SSLMode = model.SSLStrict
	_, rev, err = e.svc.UpdateZoneSettings(ctx, z.ID, st, 0)
	if err != nil {
		t.Fatal(err)
	}
	e.waitPublished(t, rev)
	if ws := status(); slices.ContainsFunc(ws, func(s string) bool { return strings.Contains(s, WarnOriginUnverified) }) {
		t.Fatalf("status warnings %q after the switch to strict, want no origin_unverified", ws)
	}
}

// TestOriginUnverifiedWarningsBound: one line per zone on full with a
// route to a non-tunnel origin, in name order, at most 20, then a count.
func TestOriginUnverifiedWarningsBound(t *testing.T) {
	if originUnverifiedWarnings(nil) != nil {
		t.Fatal("nil config warned")
	}
	cfg := &edgeconfig.Config{Pools: []edgeconfig.Pool{
		{ID: "web", Origins: []edgeconfig.Origin{{Key: "web/a", Address: "192.0.2.1"}}},
		{ID: "tun", Origins: []edgeconfig.Origin{{Key: "tun/a", Address: "tunnel:tn_1"}}},
	}}
	zone := func(name, mode string, pools ...string) edgeconfig.Zone {
		z := edgeconfig.Zone{Name: name, Settings: edgeconfig.ZoneSettings{SSLMode: mode}}
		if len(pools) > 0 {
			z.Hosts = []edgeconfig.Host{{Name: "www." + name, Routes: []edgeconfig.Route{{ID: "r", PathPrefix: "/", Pools: pools}}}}
		}
		return z
	}
	cfg.Zones = append(cfg.Zones,
		zone("a-strict.test", "strict", "web"),
		zone("a-tunnel.test", "full", "tun"),
		zone("a-noroute.test", "full"),
		zone("a-failover.test", "full", "tun", "web"),
	)
	for i := range 24 {
		cfg.Zones = append(cfg.Zones, zone(fmt.Sprintf("z%02d.test", i), "full", "web"))
	}
	got := originUnverifiedWarnings(cfg)
	if len(got) != maxOriginUnverifiedWarnings+1 {
		t.Fatalf("%d lines, want %d: %q", len(got), maxOriginUnverifiedWarnings+1, got)
	}
	if want := "zone a-failover.test: ssl_mode full does not verify the origin certificate (origin_unverified)"; got[0] != want {
		t.Errorf("first line %q, want %q", got[0], want)
	}
	if want := "zone z18.test: ssl_mode full does not verify the origin certificate (origin_unverified)"; got[19] != want {
		t.Errorf("line 20 %q, want %q", got[19], want)
	}
	if want := "... and 5 more zones (origin_unverified)"; got[20] != want {
		t.Errorf("last line %q, want %q", got[20], want)
	}
	for _, l := range got {
		if strings.Contains(l, "a-strict") || strings.Contains(l, "a-tunnel") || strings.Contains(l, "a-noroute") {
			t.Errorf("listed %q", l)
		}
	}
}

// TestCompiledOriginCA: a pool's bundle reaches the published config with
// its ID.
func TestCompiledOriginCA(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	cert, _ := selfSignedPEM(t, "ca")
	p := originPool("192.0.2.1")
	p.OriginCAPEM = cert
	pool, _, err := e.svc.CreatePool(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	z := e.zone(t, "example.com")
	_, rev, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{pool.ID}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	i := slices.IndexFunc(cfg.Pools, func(cp edgeconfig.Pool) bool { return cp.ID == pool.ID })
	if i < 0 {
		t.Fatal("pool not published")
	}
	if cp := cfg.Pools[i]; cp.OriginCAPEM != pool.OriginCAPEM || cp.OriginCAID != compile.OriginCAID(pool.OriginCAPEM) || len(cp.OriginCAID) != 16 {
		t.Fatalf("published pool CA %q (id %q)", cp.OriginCAPEM, cp.OriginCAID)
	}
}
