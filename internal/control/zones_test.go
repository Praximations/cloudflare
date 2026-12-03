package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func TestNewRejectsBadOptions(t *testing.T) {
	st := store.NewMemory()
	defer st.Close()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	tests := []struct {
		name string
		o    Options
	}{
		{"no store", Options{Hub: hub}},
		{"no hub", Options{Store: st}},
		{"bad issuer", Options{Store: st, Hub: hub, DefaultIssuer: "vault"}},
		{"bad nameserver", Options{Store: st, Hub: hub, Platform: compile.Platform{Nameservers: []compile.Nameserver{{Host: "bad host"}}}}},
		{"bad edge address", Options{Store: st, Hub: hub, Platform: compile.Platform{EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "not-an-ip"}}}}},
		{"bad platform zone", Options{Store: st, Hub: hub, Platform: compile.Platform{Zone: "a..b"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.o); err == nil {
				t.Fatal("New succeeded, want an error")
			}
		})
	}
}

func TestCreateZone(t *testing.T) {
	e := newEnv(t)
	z, rev, err := e.svc.CreateZone(context.Background(), " Example.COM. ", nil)
	if err != nil {
		t.Fatalf("CreateZone: %v", err)
	}
	if z.Name != "example.com" || z.Status != model.ZonePending {
		t.Errorf("zone = %s/%s, want example.com/pending", z.Name, z.Status)
	}
	if z.ContentRev != rev || z.Version != 1 || z.ID == "" {
		t.Errorf("content_rev=%d version=%d id=%q, want %d, 1, non-empty", z.ContentRev, z.Version, z.ID, rev)
	}
	if z.Settings != model.DefaultZoneSettings() {
		t.Errorf("settings = %+v, want defaults", z.Settings)
	}
	if len(z.Nameservers) != 2 {
		t.Fatalf("nameservers = %v, want 2", z.Nameservers)
	}
	got, err := e.svc.GetZone(context.Background(), z.ID)
	if err != nil || got.Name != z.Name {
		t.Fatalf("GetZone = %v, %v", got, err)
	}
	if _, err := e.svc.GetZone(context.Background(), "zn_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetZone(missing) = %v, want ErrNotFound", err)
	}
}

func TestCreateZoneRejectsInvalid(t *testing.T) {
	bad := model.DefaultZoneSettings()
	bad.SSLMode = "bogus"
	tests := []struct {
		name     string
		zone     string
		settings *model.ZoneSettings
		want     string
	}{
		{"empty", "", nil, "empty"},
		{"single label", "com", nil, "too few labels"},
		{"empty label", "a..com", nil, "empty label"},
		{"bad char", "ex_ample.com", nil, "invalid character"},
		{"platform zone", "platform.test", nil, "reserved"},
		{"under platform zone", "ns9.platform.test", nil, "reserved"},
		{"bad settings", "example.com", &bad, "settings.ssl_mode"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			_, _, err := e.svc.CreateZone(context.Background(), tc.zone, tc.settings)
			wantValidation(t, err, tc.want)
		})
	}
}

func TestCreateZoneOverlap(t *testing.T) {
	e := newEnv(t)
	e.zone(t, "example.com")
	e.zone(t, "a.b.org")
	tests := []struct {
		name    string
		zone    string
		wantErr bool
	}{
		{"duplicate", "EXAMPLE.com", true},
		{"child", "sub.example.com", true},
		{"grandchild", "x.y.example.com", true},
		{"parent", "b.org", true},
		{"sibling suffix", "anexample.com", false},
		{"unrelated", "example.net", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := e.svc.CreateZone(context.Background(), tc.zone, noAutoCert())
			if tc.wantErr != errors.Is(err, store.ErrExists) {
				t.Fatalf("CreateZone(%s) = %v, want ErrExists=%v", tc.zone, err, tc.wantErr)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("CreateZone(%s): %v", tc.zone, err)
			}
		})
	}
}

func TestAssignNameservers(t *testing.T) {
	plat := testPlatform()
	a := newEnv(t)
	b := newEnv(t, func(o *Options) {
		// Same hosts in a different order: the result must not change.
		slices.Reverse(o.Platform.Nameservers)
	})
	hosts := map[string]int{}
	for i := range 60 {
		name := fmt.Sprintf("zone%d.example", i)
		got := a.svc.assignNameservers(name)
		if again := b.svc.assignNameservers(name); !slices.Equal(got, again) {
			t.Fatalf("%s: %v vs %v; assignment is not deterministic", name, got, again)
		}
		if len(got) != 2 || got[0] == got[1] {
			t.Fatalf("%s: %v, want 2 distinct hosts", name, got)
		}
		for _, h := range got {
			if !slices.ContainsFunc(plat.Nameservers, func(n compile.Nameserver) bool { return n.Host == h }) {
				t.Fatalf("%s: %s is not a platform nameserver", name, h)
			}
			hosts[h]++
		}
	}
	if len(hosts) != 3 {
		t.Errorf("hosts used = %v, want all 3 to receive zones", hosts)
	}

	tests := []struct {
		name  string
		hosts []string
		want  int
	}{
		{"none", nil, 0},
		{"one", []string{"ns1.p.test"}, 1},
		{"duplicates", []string{"ns1.p.test", "ns1.p.test"}, 1},
		{"two", []string{"ns1.p.test", "ns2.p.test"}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) {
				o.Platform = compile.Platform{}
				for _, h := range tc.hosts {
					o.Platform.Nameservers = append(o.Platform.Nameservers, compile.Nameserver{Host: h})
				}
			})
			if got := e.svc.assignNameservers("example.com"); len(got) != tc.want {
				t.Fatalf("got %v, want %d hosts", got, tc.want)
			}
		})
	}
}

func TestCreateZoneAutoCert(t *testing.T) {
	acme := model.DefaultZoneSettings()
	acme.CertIssuer = "acme"
	off := noAutoCert()
	tests := []struct {
		name     string
		settings *model.ZoneSettings
		issuer   string // Options.DefaultIssuer
		want     int
	}{
		{"devca default", nil, "", 1},
		{"acme setting", &acme, "", 0},
		{"acme default issuer", nil, "acme", 0},
		{"disabled", off, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, func(o *Options) { o.DefaultIssuer = tc.issuer })
			z, _, err := e.svc.CreateZone(context.Background(), "example.com", tc.settings)
			if err != nil {
				t.Fatalf("CreateZone: %v", err)
			}
			list, err := e.svc.ListCerts(context.Background(), z.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(list) != tc.want {
				t.Fatalf("certs = %d, want %d", len(list), tc.want)
			}
			if tc.want == 1 {
				c := list[0]
				if c.Source != model.CertManaged || c.Issuer != "devca" || c.Status != model.CertPending ||
					!slices.Equal(c.Hostnames, []string{"example.com", "*.example.com"}) {
					t.Errorf("auto cert = %+v", c)
				}
			}
		})
	}
}

func TestUpdateZoneSettings(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")

	st := z.Settings
	st.SSLMode = model.SSLStrict
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, z.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale version: err = %v, want ErrConflict", err)
	}
	bad := st
	bad.MinTLSVersion = "1.0"
	_, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, bad, 0)
	wantValidation(t, err, "settings.min_tls_version")
	if _, _, err := e.svc.UpdateZoneSettings(ctx, "zn_missing", st, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing zone: err = %v, want ErrNotFound", err)
	}

	st.AutoCertificates = true
	got, rev, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, z.Version)
	if err != nil {
		t.Fatalf("UpdateZoneSettings: %v", err)
	}
	if got.Settings.SSLMode != model.SSLStrict || got.ContentRev != rev || got.Version != z.Version+1 {
		t.Errorf("zone = %+v (rev %d)", got, rev)
	}
	list, _ := e.svc.ListCerts(ctx, z.ID)
	if len(list) != 1 {
		t.Fatalf("enabling auto certificates created %d certs, want 1", len(list))
	}
	// Applying the same settings again does not create a second certificate.
	if _, _, err := e.svc.UpdateZoneSettings(ctx, z.ID, st, 0); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.svc.ListCerts(ctx, z.ID); len(list) != 1 {
		t.Fatalf("certs = %d after repeating settings, want 1", len(list))
	}
}

func TestDeleteZoneCascades(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t) // Present waits for the publisher
	z := e.zone(t, "example.com")
	other := e.zone(t, "example.net")
	p := e.pool(t, "web", "192.0.2.1")
	e.record(t, z.ID, "www", model.TypeA, "192.0.2.1", false)
	keep := e.record(t, other.ID, "www", model.TypeA, "192.0.2.1", false)
	if _, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{p.ID}}); err != nil {
		t.Fatal(err)
	}
	e.svc.RegisterIssuer(&fakeIssuer{name: "devca"})
	if _, _, err := e.svc.CreateManagedCert(ctx, z.ID, []string{"www.example.com"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Solvers()[0].Present(ctx, presentDNS("www.example.com", "v")); err != nil {
		t.Fatal(err)
	}
	z, _ = e.svc.GetZone(ctx, z.ID)

	if _, err := e.svc.DeleteZone(ctx, z.ID, z.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale version: err = %v, want ErrConflict", err)
	}
	if _, err := e.svc.DeleteZone(ctx, z.ID, z.Version); err != nil {
		t.Fatalf("DeleteZone: %v", err)
	}
	err := e.store.View(ctx, func(tx store.Tx) error {
		for _, kind := range []string{model.KindRecord, model.KindRoute, model.KindCertificate, model.KindChallenge} {
			docs, err := tx.List(kind, z.ID)
			if err != nil {
				return err
			}
			if len(docs) != 0 {
				t.Errorf("%d %s left after zone delete", len(docs), kind)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GetPool(ctx, p.ID); err != nil {
		t.Errorf("pool deleted with the zone: %v", err)
	}
	if _, err := e.svc.GetRecord(ctx, other.ID, keep.ID); err != nil {
		t.Errorf("other zone's record: %v", err)
	}
	if _, err := e.svc.DeleteZone(ctx, z.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("second delete: err = %v, want ErrNotFound", err)
	}
	// The name is free again.
	if _, _, err := e.svc.CreateZone(ctx, "example.com", noAutoCert()); err != nil {
		t.Errorf("re-create: %v", err)
	}
}

func TestListZones(t *testing.T) {
	e := newEnv(t)
	for _, n := range []string{"a.test", "b.test", "c.test"} {
		e.zone(t, n)
	}
	zones, err := e.svc.ListZones(context.Background())
	if err != nil || len(zones) != 3 {
		t.Fatalf("ListZones = %d zones, %v", len(zones), err)
	}
	if !slices.IsSortedFunc(zones, func(a, b *model.Zone) int { return strings.Compare(a.ID, b.ID) }) {
		t.Error("zones are not ordered by ID")
	}
}

// presentDNS is a dns-01 challenge for domain.
func presentDNS(domain, value string) certs.Challenge {
	return certs.Challenge{Type: "dns-01", Domain: domain, Value: value}
}
