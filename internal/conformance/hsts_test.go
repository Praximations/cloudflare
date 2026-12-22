package conformance

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// newHSTSCP is newCP with -zone-hsts: the zones' hsts settings are
// published.
func newHSTSCP(t *testing.T) *cp {
	t.Helper()
	st := store.NewMemory()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	c := &cp{store: st, hub: hub, clock: newClock()}
	svc, err := control.New(control.Options{
		Store: st, Hub: hub, Logger: quietLogger(), Now: c.clock.Now,
		Platform: compile.Platform{
			EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}},
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone:     "platform.test",
			ZoneHSTS: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.svc = svc
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- svc.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		st.Close()
	})
	return c
}

// stsRendering is the header RFC 6797 section 6.1 defines for h, written
// independently of the edge's code.
func stsRendering(h model.HSTSSettings) string {
	v := fmt.Sprintf("max-age=%d", h.MaxAge)
	if h.IncludeSubdomains {
		v += "; includeSubDomains"
	}
	if h.Preload {
		v += "; preload"
	}
	return v
}

// TestHSTSConformance: every policy the control plane accepts compiles
// and builds at the edge without warnings, and the edge sends exactly
// its rendering over HTTPS on the zone's connections and nothing over
// plain HTTP; a disabled zone leaves the origin's header alone. Every
// policy the edge would have to correct is refused by the control plane.
func TestHSTSConformance(t *testing.T) {
	ctx := context.Background()
	c := newHSTSCP(t)
	year := int64(model.DefaultHSTSMaxAge)
	policies := []model.HSTSSettings{
		{Enabled: true, MaxAge: 0},
		{Enabled: true, MaxAge: 1},
		{Enabled: true, MaxAge: 300},
		{Enabled: true, MaxAge: year},
		{Enabled: true, MaxAge: year, IncludeSubdomains: true},
		{Enabled: true, MaxAge: model.MaxHSTSMaxAge, IncludeSubdomains: true},
		{Enabled: true, MaxAge: model.MinHSTSPreloadMaxAge, IncludeSubdomains: true, Preload: true},
		{Enabled: true, MaxAge: model.MaxHSTSMaxAge, IncludeSubdomains: true, Preload: true},
		{Enabled: false, MaxAge: model.MaxHSTSMaxAge, IncludeSubdomains: true, Preload: true}, // stored, not sent
		{}, // the zero policy (a zone stored before the field): disabled
	}
	type zoneCase struct {
		name string
		h    model.HSTSSettings
	}
	var zones []zoneCase
	for i, h := range policies {
		name := fmt.Sprintf("hsts%d.test", i)
		st := model.DefaultZoneSettings()
		st.AutoCertificates = false
		st.SSLMode = model.SSLStrict
		st.AlwaysUseHTTPS = h.Enabled // a disabled zone's HTTP answer comes from the origin
		st.HSTS = h
		z := c.zone(t, name, &st)
		if _, _, err := c.svc.CreateRecord(ctx, z.ID, &model.Record{Name: "www." + name, Type: model.TypeA, Content: "192.0.2.80", Proxied: true}); err != nil {
			t.Fatal(err)
		}
		stored, err := c.svc.GetZone(ctx, z.ID)
		if err != nil {
			t.Fatal(err)
		}
		zones = append(zones, zoneCase{name, stored.Settings.HSTS})
	}
	cfg := c.published(t)
	v, err := proxy.NewRuntime(proxy.Options{Logger: quietLogger()}).Build(cfg)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if ws := v.Warnings(); len(ws) != 0 {
		t.Fatalf("the edge builds the compiled config with warnings: %q", ws)
	}

	const originSTS = "max-age=5"
	stage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", originSTS)
		w.WriteHeader(http.StatusOK)
	})
	h := v.Ingress(stage)
	for _, zc := range zones {
		host := "www." + zc.name
		compiled := zoneOf(t, cfg, zc.name).Settings.HSTS
		if zc.h.Enabled != (compiled != nil) {
			t.Fatalf("%s: stored %+v, compiled %+v", zc.name, zc.h, compiled)
		}
		var https, plain []string
		if zc.h.Enabled {
			https = []string{stsRendering(zc.h)}
		} else {
			https, plain = []string{originSTS}, []string{originSTS}
		}
		r := httptest.NewRequest("GET", "http://"+host+"/", nil)
		r.TLS = &tls.ConnectionState{ServerName: host, HandshakeComplete: true, Version: tls.VersionTLS13}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Header().Values("Strict-Transport-Security"); w.Code != 200 || !slices.Equal(got, https) {
			t.Errorf("%s over HTTPS: %d %q, want 200 %q (stored %+v)", host, w.Code, got, https, zc.h)
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "http://"+host+"/", nil))
		if got := w.Header().Values("Strict-Transport-Security"); !slices.Equal(got, plain) {
			t.Errorf("%s over HTTP: %d %q, want %q", host, w.Code, got, plain)
		}
	}

	// What the edge would correct (a negative max_age, more than two
	// years) the control plane refuses.
	for _, h := range []model.HSTSSettings{
		{Enabled: true, MaxAge: -1},
		{Enabled: true, MaxAge: edgeconfig.MaxHSTSMaxAge + 1},
	} {
		st := model.DefaultZoneSettings()
		st.HSTS = h
		_, _, err := c.svc.CreateZone(ctx, "refused.test", &st)
		var ve *model.ValidationError
		if !errors.As(err, &ve) || !strings.Contains(err.Error(), "settings.hsts.max_age") {
			t.Errorf("CreateZone with %+v: %v, want a validation error on settings.hsts.max_age", h, err)
		}
	}
}
