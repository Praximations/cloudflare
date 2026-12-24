package control

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
	"github.com/miekg/dns"
)

// hstsOn is an Options mod for a control plane that publishes HSTS: platform
// control without -zone-hsts=false.
func hstsOn(o *Options) { o.Platform.ZoneHSTS = true }

// hstsSettings are zone settings without automatic certificates and with
// HSTS enabled as h says.
func hstsSettings(h model.HSTSSettings, alwaysHTTPS bool) *model.ZoneSettings {
	st := noAutoCert()
	st.HSTS = h
	st.AlwaysUseHTTPS = alwaysHTTPS
	return st
}

func hstsKinds(ws []ZoneWarning) []string {
	var out []string
	for _, w := range ws {
		out = append(out, w.Kind)
	}
	return out
}

func TestHSTSWarningKinds(t *testing.T) {
	ctx := context.Background()
	year := int64(model.DefaultHSTSMaxAge)
	for _, tc := range []struct {
		name   string
		flag   bool
		h      model.HSTSSettings
		always bool
		want   []string
	}{
		{"disabled", false, model.HSTSSettings{MaxAge: year, IncludeSubdomains: true, Preload: true}, false, nil},
		{"not published, no redirect", false, model.HSTSSettings{Enabled: true, MaxAge: year}, false,
			[]string{WarnHSTSNotPublished, WarnHSTSNoRedirect}},
		{"not published", false, model.HSTSSettings{Enabled: true, MaxAge: year}, true, []string{WarnHSTSNotPublished}},
		{"published, no redirect", true, model.HSTSSettings{Enabled: true, MaxAge: year}, false, []string{WarnHSTSNoRedirect}},
		{"published, redirect", true, model.HSTSSettings{Enabled: true, MaxAge: year}, true, nil},
		{"subdomains", true, model.HSTSSettings{Enabled: true, MaxAge: 300, IncludeSubdomains: true}, true,
			[]string{WarnHSTSSubdomains}},
		{"subdomains, max_age 0 withdraws", true, model.HSTSSettings{Enabled: true, MaxAge: 0, IncludeSubdomains: true}, true, nil},
		{"preload", true, model.HSTSSettings{Enabled: true, MaxAge: year, IncludeSubdomains: true, Preload: true}, true,
			[]string{WarnHSTSSubdomains, WarnHSTSPreload}},
		{"everything", false, model.HSTSSettings{Enabled: true, MaxAge: 2 * year, IncludeSubdomains: true, Preload: true}, false,
			[]string{WarnHSTSNotPublished, WarnHSTSNoRedirect, WarnHSTSSubdomains, WarnHSTSPreload}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mods []func(*Options)
			if tc.flag {
				mods = append(mods, hstsOn)
			}
			e := newEnv(t, mods...)
			z, _, err := e.svc.CreateZone(ctx, "example.com", hstsSettings(tc.h, tc.always))
			if err != nil {
				t.Fatal(err)
			}
			// One name that cannot serve HTTPS, for hsts_subdomains_not_https.
			e.record(t, z.ID, "mail.example.com", model.TypeA, "192.0.2.25", false)
			ws := e.svc.HSTSWarnings(ctx, z)
			if got := hstsKinds(ws); !slices.Equal(got, tc.want) {
				t.Fatalf("warnings %v, want %v (%+v)", got, tc.want, ws)
			}
			fields := map[string]string{
				WarnHSTSNotPublished: "settings.hsts.enabled",
				WarnHSTSNoRedirect:   "settings.always_use_https",
				WarnHSTSSubdomains:   "settings.hsts.include_subdomains",
				WarnHSTSPreload:      "settings.hsts.preload",
			}
			for _, w := range ws {
				if w.Field != fields[w.Kind] || w.Message == "" {
					t.Errorf("%s: field %q (want %q), message %q", w.Kind, w.Field, fields[w.Kind], w.Message)
				}
				// A tenant reads these: no operator flag, no edge builds.
				if strings.Contains(w.Message, ControlOptionZoneHSTS) || strings.Contains(w.Message, "edge build") {
					t.Errorf("%s: message shows platform internals: %q", w.Kind, w.Message)
				}
				// The operator turns it off most likely because it was on.
				if w.Kind == WarnHSTSNotPublished && !strings.Contains(w.Message, "If it was sent before, that ends with the platform's next configuration, "+
					"and browsers that received it keep it for its max_age") {
					t.Errorf("%s: %q says nothing about a policy that was sent", w.Kind, w.Message)
				}
			}
		})
	}
	e := newEnv(t)
	if e.svc.HSTSWarnings(ctx, nil) != nil {
		t.Fatal("warnings for a nil zone")
	}
}

// putCert stores a certificate as the issuers do, without a chain (the
// warnings read the hostnames, status and not_after only).
func putCert(t *testing.T, e *testEnv, zoneID string, status model.CertStatus, notAfter time.Time, hosts ...string) {
	t.Helper()
	c := &model.Certificate{
		Meta: model.Meta{ID: model.NewID(model.PrefixCertificate)}, ZoneID: zoneID, Hostnames: hosts,
		Source: model.CertManaged, Status: status, NotAfter: notAfter,
	}
	if _, err := e.store.Update(context.Background(), func(tx store.Tx) error {
		return store.Create(tx, model.KindCertificate, c)
	}); err != nil {
		t.Fatal(err)
	}
}

// The names of hsts_subdomains_not_https: unproxied, delegated, served
// without a usable certificate (none, two labels below a wildcard, only
// pending or failed ones, or only expired ones, by status or by date),
// sorted, at most five and then a count.
func TestHSTSSubdomainNames(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, hstsOn)
	h := model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge, IncludeSubdomains: true}
	z, _, err := e.svc.CreateZone(ctx, "example.com", hstsSettings(h, true))
	if err != nil {
		t.Fatal(err)
	}
	now := e.svc.now()
	// Served and covered: no warning.
	e.record(t, z.ID, "example.com", model.TypeA, "192.0.2.1", true)
	e.record(t, z.ID, "www.example.com", model.TypeA, "192.0.2.1", true)
	e.record(t, z.ID, "txt.example.com", model.TypeTXT, "v=x", false) // not a web name
	// Not proxied: DNS answers the record, also where a route matches.
	e.record(t, z.ID, "routed.example.com", model.TypeA, "192.0.2.1", false)
	e.record(t, z.ID, "direct.example.com", model.TypeA, "192.0.2.2", false)
	e.record(t, z.ID, "alias.example.com", model.TypeCNAME, "target.other.test", false)
	// Delegated.
	e.record(t, z.ID, "sub.example.com", model.TypeNS, "ns1.other.test", false)
	// Served, certificate problems.
	e.record(t, z.ID, "old.example.com", model.TypeA, "192.0.2.1", true)
	e.record(t, z.ID, "late.example.com", model.TypeA, "192.0.2.1", true)
	p := e.pool(t, "web", "192.0.2.1")
	for _, host := range []string{"routed.example.com", "api.b.example.com"} {
		if _, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: host, Pools: []string{p.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "off.example.com", Pools: []string{p.ID}, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	year := now.Add(365 * 24 * time.Hour)
	putCert(t, e, z.ID, model.CertActive, year, "example.com", "*.example.com")
	putCert(t, e, z.ID, model.CertExpired, now.Add(-time.Hour), "old.example.com")
	putCert(t, e, z.ID, model.CertActive, now.Add(-time.Hour), "late.example.com")
	// The active wildcard also covers old and late, so they are not listed
	// (an expired certificate next to a valid one is not a problem).
	names, more, err := e.svc.hstsUnsafeNames(ctx, z)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"alias.example.com (not proxied)", "api.b.example.com (no certificate)",
		"direct.example.com (not proxied)", "routed.example.com (not proxied; a route alone does not send it to the edge)",
		"sub.example.com (delegated)"}
	if !slices.Equal(names, want) || more != 0 {
		t.Fatalf("names %q (+%d), want %q", names, more, want)
	}

	// A second zone with no wildcard: expired certificates, pending and
	// failed ones, and more names than one warning lists.
	z2, _, err := e.svc.CreateZone(ctx, "example.net", hstsSettings(h, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"old", "late", "pend", "fail", "none", "ok"} {
		e.record(t, z2.ID, n+".example.net", model.TypeA, "192.0.2.1", true)
	}
	e.record(t, z2.ID, "a.example.net", model.TypeA, "192.0.2.3", false)
	e.record(t, z2.ID, "z.example.net", model.TypeNS, "ns1.other.test", false)
	putCert(t, e, z2.ID, model.CertExpired, now.Add(-time.Hour), "old.example.net")
	putCert(t, e, z2.ID, model.CertActive, now.Add(-time.Second), "late.example.net")
	putCert(t, e, z2.ID, model.CertPending, time.Time{}, "pend.example.net")
	putCert(t, e, z2.ID, model.CertFailed, time.Time{}, "fail.example.net")
	putCert(t, e, z2.ID, model.CertActive, year, "ok.example.net")
	names, more, err = e.svc.hstsUnsafeNames(ctx, z2)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"a.example.net (not proxied)", "fail.example.net (no certificate)",
		"late.example.net (certificate expired)", "none.example.net (no certificate)", "old.example.net (certificate expired)"}
	if !slices.Equal(names, want) || more != 2 {
		t.Fatalf("names %q (+%d), want %q (+2)", names, more, want)
	}
	ws := e.svc.HSTSWarnings(ctx, z2)
	if len(ws) != 1 || ws[0].Kind != WarnHSTSSubdomains {
		t.Fatalf("warnings %+v", ws)
	}
	wantMsg := "7 names of the zone cannot serve HTTPS through the edge: " + strings.Join(want, ", ") + ", and 2 more"
	if !strings.HasSuffix(ws[0].Message, wantMsg) {
		t.Fatalf("message %q\nwant suffix %q", ws[0].Message, wantMsg)
	}
	// The same answer every time (map order must not leak).
	for range 20 {
		if again := e.svc.HSTSWarnings(ctx, z2); again[0].Message != ws[0].Message {
			t.Fatalf("message changed: %q", again[0].Message)
		}
	}
}

// A route never changes DNS: an unproxied name keeps answering its own
// record, so a route that matches it (exactly or by *.parent) does not let
// it serve HTTPS through the edge, and hsts_subdomains_not_https lists it.
// Only an unproxied CNAME chain of the zone that ends at a proxied name
// (or at a name a proxied *.parent record answers) reaches the edge; with
// a route it is served and checked for a certificate. The published
// config's DNS answers prove each premise.
func TestHSTSSubdomainNamesRoutes(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, hstsOn)
	h := model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge, IncludeSubdomains: true}
	z, _, err := e.svc.CreateZone(ctx, "example.com", hstsSettings(h, true))
	if err != nil {
		t.Fatal(err)
	}
	now := e.svc.now()
	e.record(t, z.ID, "example.com", model.TypeA, "192.0.2.1", true)
	e.record(t, z.ID, "www.example.com", model.TypeA, "192.0.2.1", true)
	e.record(t, z.ID, "legacy.example.com", model.TypeA, "198.51.100.7", false)
	e.record(t, z.ID, "intranet.example.com", model.TypeA, "198.51.100.8", false)
	e.record(t, z.ID, "ext.example.com", model.TypeCNAME, "target.other.test", false)
	e.record(t, z.ID, "shop.example.com", model.TypeCNAME, "www.example.com", false) // to a proxied name
	e.record(t, z.ID, "docs.example.com", model.TypeCNAME, "mid.example.com", false) // a chain to one
	e.record(t, z.ID, "mid.example.com", model.TypeCNAME, "www.example.com", false)
	p := e.pool(t, "web", "192.0.2.1")
	for _, host := range []string{"legacy.example.com", "*.example.com"} {
		if _, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: host, Pools: []string{p.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	putCert(t, e, z.ID, model.CertActive, now.Add(365*24*time.Hour), "example.com", "*.example.com")

	const routedWhy = " (not proxied; a route alone does not send it to the edge)"
	names, more, err := e.svc.hstsUnsafeNames(ctx, z)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ext.example.com" + routedWhy, "intranet.example.com" + routedWhy, "legacy.example.com" + routedWhy}
	if !slices.Equal(names, want) || more != 0 {
		t.Fatalf("names %q (+%d), want %q", names, more, want)
	}
	ws := e.svc.HSTSWarnings(ctx, z)
	if len(ws) != 1 || ws[0].Kind != WarnHSTSSubdomains ||
		!strings.HasSuffix(ws[0].Message, "3 names of the zone cannot serve HTTPS through the edge: "+strings.Join(want, ", ")) {
		t.Fatalf("warnings %+v", ws)
	}

	// What the published config's DNS answers: the routed unproxied names
	// their own records, the CNAMEs of the zone the edge's address.
	e.svc.publish(ctx)
	cfg := e.hub.Current()
	if cfg == nil {
		t.Fatal("nothing published")
	}
	v, err := dnsserver.Build(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, wantA := range map[string]string{
		"legacy.example.com":   "198.51.100.7",
		"intranet.example.com": "198.51.100.8",
		"shop.example.com":     "192.0.2.10", // testPlatform's edge address
		"docs.example.com":     "192.0.2.10",
	} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), dns.TypeA)
		var got []string
		for _, rr := range v.Resolve(q, false).Answer {
			if a, ok := rr.(*dns.A); ok {
				got = append(got, a.A.String())
			}
		}
		if !slices.Equal(got, []string{wantA}) {
			t.Errorf("DNS %s A = %v, want [%s]", name, got, wantA)
		}
	}

	// Without the *.example.com route, shop and docs are not served by the
	// edge either (it has no host for them): listed as not proxied.
	z2, _, err := e.svc.CreateZone(ctx, "example.org", hstsSettings(h, true))
	if err != nil {
		t.Fatal(err)
	}
	e.record(t, z2.ID, "www.example.org", model.TypeA, "192.0.2.1", true)
	e.record(t, z2.ID, "*.app.example.org", model.TypeA, "192.0.2.1", true)
	e.record(t, z2.ID, "w.example.org", model.TypeCNAME, "www.example.org", false)        // routed, covered
	e.record(t, z2.ID, "portal.example.org", model.TypeCNAME, "x.app.example.org", false) // routed, no certificate
	e.record(t, z2.ID, "plain.example.org", model.TypeCNAME, "www.example.org", false)    // no route
	for _, host := range []string{"w.example.org", "portal.example.org"} {
		if _, _, err := e.svc.CreateRoute(ctx, z2.ID, &model.Route{Host: host, Pools: []string{p.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	putCert(t, e, z2.ID, model.CertActive, now.Add(365*24*time.Hour), "www.example.org", "*.app.example.org", "w.example.org")
	names, more, err = e.svc.hstsUnsafeNames(ctx, z2)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"plain.example.org (not proxied)", "portal.example.org (no certificate)"}
	if !slices.Equal(names, want) || more != 0 {
		t.Fatalf("example.org names %q (+%d), want %q", names, more, want)
	}
}

// hsts_withdrawn: a PATCH that stops sending a published policy with a
// max_age above 0 (disables it, or drops include_subdomains) is warned
// about; the safe withdrawal (enabled with max_age 0), a lower max_age and
// a control plane that does not publish HSTS are not.
func TestHSTSChangeWarnings(t *testing.T) {
	year := int64(model.DefaultHSTSMaxAge)
	settings := func(h model.HSTSSettings, ssl model.SSLMode) model.ZoneSettings {
		st := model.DefaultZoneSettings()
		st.SSLMode, st.HSTS = ssl, h
		return st
	}
	on := model.HSTSSettings{Enabled: true, MaxAge: year, IncludeSubdomains: true}
	host := model.HSTSSettings{Enabled: true, MaxAge: year}
	for _, tc := range []struct {
		name      string
		flag      bool
		prev, cur model.ZoneSettings
		field     string   // "" = no warning
		contains  []string // in the message
	}{
		{"disabled", true, settings(on, model.SSLFull), settings(model.HSTSSettings{MaxAge: year, IncludeSubdomains: true}, model.SSLFull),
			"settings.hsts.enabled", []string{"31536000 seconds", "every name below them", "max_age 0"}},
		{"disabled, host only", true, settings(host, model.SSLFull), settings(model.HSTSSettings{MaxAge: year}, model.SSLFull),
			"settings.hsts.enabled", []string{"on the zone's hosts for up to 31536000 seconds"}},
		{"disabled with ssl_mode off", true, settings(on, model.SSLStrict), settings(model.HSTSSettings{MaxAge: year}, model.SSLOff),
			"settings.hsts.enabled", []string{"with ssl_mode off the edge refuses HTTPS for the zone"}},
		{"subdomains dropped", true, settings(on, model.SSLFull), settings(host, model.SSLFull),
			"settings.hsts.include_subdomains", []string{"include_subdomains", "31536000 seconds"}},
		{"withdrawn with max_age 0", true, settings(on, model.SSLFull),
			settings(model.HSTSSettings{Enabled: true}, model.SSLFull), "", nil},
		{"disabled after max_age 0", true, settings(model.HSTSSettings{Enabled: true}, model.SSLFull),
			settings(model.HSTSSettings{MaxAge: year}, model.SSLFull), "", nil},
		{"max_age lowered", true, settings(on, model.SSLFull),
			settings(model.HSTSSettings{Enabled: true, MaxAge: 300, IncludeSubdomains: true}, model.SSLFull), "", nil},
		{"widened", true, settings(host, model.SSLFull), settings(on, model.SSLFull), "", nil},
		{"was disabled", true, settings(model.HSTSSettings{MaxAge: year, IncludeSubdomains: true}, model.SSLFull),
			settings(model.HSTSSettings{MaxAge: year}, model.SSLOff), "", nil},
		{"not published", false, settings(on, model.SSLFull), settings(model.HSTSSettings{MaxAge: year}, model.SSLFull), "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mods []func(*Options)
			if tc.flag {
				mods = append(mods, hstsOn)
			}
			e := newEnv(t, mods...)
			ws := e.svc.HSTSChangeWarnings(tc.prev, &model.Zone{Name: "example.com", Settings: tc.cur})
			if tc.field == "" {
				if ws != nil {
					t.Fatalf("warnings %+v, want none", ws)
				}
				return
			}
			if len(ws) != 1 || ws[0].Kind != WarnHSTSWithdrawn || ws[0].Field != tc.field {
				t.Fatalf("warnings %+v, want one %s on %s", ws, WarnHSTSWithdrawn, tc.field)
			}
			for _, c := range tc.contains {
				if !strings.Contains(ws[0].Message, c) {
					t.Errorf("message %q lacks %q", ws[0].Message, c)
				}
			}
			if strings.Contains(ws[0].Message, ControlOptionZoneHSTS) || strings.Contains(ws[0].Message, "edge build") {
				t.Errorf("message shows platform internals: %q", ws[0].Message)
			}
		})
	}
	if newEnv(t, hstsOn).svc.HSTSChangeWarnings(model.ZoneSettings{HSTS: on}, nil) != nil {
		t.Fatal("warnings for a nil zone")
	}
}

func TestHSTSCertCovers(t *testing.T) {
	for _, tc := range []struct {
		hosts []string
		name  string
		want  bool
	}{
		{[]string{"www.example.com"}, "www.example.com", true},
		{[]string{"WWW.Example.com."}, "www.example.com", true},
		{[]string{"*.example.com"}, "www.example.com", true},
		{[]string{"*.example.com"}, "a.b.example.com", false},
		{[]string{"*.example.com"}, "example.com", false},
		{[]string{"*.example.com"}, "*.example.com", true},
		{[]string{"*.b.example.com"}, "*.example.com", false},
		{[]string{"example.com"}, "www.example.com", false},
	} {
		if got := certCovers(tc.hosts, tc.name); got != tc.want {
			t.Errorf("certCovers(%q, %q) = %v, want %v", tc.hosts, tc.name, got, tc.want)
		}
	}
}

// hstsLog is a goroutine-safe log sink.
type hstsLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *hstsLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *hstsLog) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func TestHSTSStartupSummary(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, hstsOn)
	year := int64(model.DefaultHSTSMaxAge)
	for name, h := range map[string]model.HSTSSettings{
		"a.test": {Enabled: true, MaxAge: year},
		"b.test": {Enabled: true, MaxAge: year, IncludeSubdomains: true, Preload: true},
		"c.test": {Enabled: true, MaxAge: 300, IncludeSubdomains: true},
		"d.test": {MaxAge: year, IncludeSubdomains: true}, // disabled
	} {
		z, _, err := e.svc.CreateZone(ctx, name, hstsSettings(h, true))
		if err != nil {
			t.Fatal(err)
		}
		if name == "c.test" {
			e.record(t, z.ID, "mail.c.test", model.TypeA, "192.0.2.25", false)
		}
	}
	sum, err := e.svc.ZoneHSTSSummary(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if want := (HSTSSummary{Enabled: 3, IncludeSubdomains: 2, Preload: 1, NotHTTPS: 1}); sum != want {
		t.Fatalf("summary %+v, want %+v", sum, want)
	}
}

// statusLines returns ConfigStatus's warnings that start with one of
// prefixes.
func statusLines(t *testing.T, svc *Service, prefixes ...string) []string {
	t.Helper()
	st, err := svc.ConfigStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, w := range st.Warnings {
		if slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(w, p) }) {
			out = append(out, w)
		}
	}
	return out
}

func hstsStatusLines(t *testing.T, svc *Service) []string {
	t.Helper()
	return statusLines(t, svc, "zone hsts: ")
}

// oldEdge reports the canary as an edge built before HSTS support: it runs
// runs and, if refused is not 0, refused that revision.
func oldEdge(t *testing.T, e *rolloutEnv, runs, refused uint64) {
	t.Helper()
	st := configsync.Status{EdgeID: "edge-canary", Cohort: rollout.CohortCanary, Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: runs}}
	if refused != 0 {
		st.Rejected = &configsync.Version{Epoch: e.store.Epoch(), Rev: refused}
		st.Error = "configsync: poll: " + edgeconfig.ErrDigestMismatch.Error() + " (have 00, computed 11)"
	}
	if err := e.hub.Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

// An edge built before HSTS support rejects a config that carries it with
// a digest mismatch, which halts the rollout; ConfigStatus names the edge,
// the cause and both ways out. Both work: after a restart with
// -zone-hsts=false the store's latest revision compiles without HSTS (it takes
// a new number, since the edges rejected the old one, rollout_renumber.go), and
// after an upgrade of the edge the next write carries it; the halt holds
// either for approval.
func TestHSTSOldEdgeRejectsAndBackOut(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }

	var logs hstsLog
	a := newRolloutEnv(t, st, withFile, hstsOn, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	z, _, err := a.svc.CreateZone(ctx, "example.com", noAutoCert())
	if err != nil {
		t.Fatal(err)
	}
	stable := a.publish(t)
	oldEdge(t, a, stable.Rev, 0)
	a.report(t, "edge-1", "", stable.Rev)
	a.tick()
	if l := hstsStatusLines(t, a.svc); l != nil {
		t.Fatalf("status lines before HSTS: %q", l)
	}

	zs := *hstsSettings(model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge}, true)
	if _, _, err := a.svc.UpdateZoneSettings(ctx, z.ID, zs, 0); err != nil {
		t.Fatal(err)
	}
	cand := a.publish(t)
	if hstsZones(cand) != 1 {
		t.Fatal("the candidate carries no HSTS")
	}
	a.wantPhase(t, rollout.PhaseRolling, cand.Rev)
	a.tick()
	// The fleet line names the edge before it refuses anything.
	if l := hstsStatusLines(t, a.svc); len(l) != 1 || !strings.HasPrefix(l[0], "zone hsts: 1 connected edge(s) are too old for HSTS: edge-canary. ") {
		t.Fatalf("status lines while the candidate rolls: %q", l)
	}
	// The canary runs an old build: its decoder rejects the candidate.
	oldEdge(t, a, stable.Rev, cand.Rev)
	a.tick()
	a.wantPhase(t, rollout.PhaseHalted, cand.Rev)
	a.tick()
	lines := statusLines(t, a.svc, "edge_refuses_config: ")
	want := []string{
		fmt.Sprintf("edge edge-canary refused revision %d and still runs revision %d", cand.Rev, stable.Rev),
		"digest mismatch", "too old for HSTS, which the published config has for 1 zone(s)", "Upgrade the edge, or restart the control plane with -zone-hsts=false, or stop the edge", "Then make any write",
	}
	if len(lines) != 1 || slices.ContainsFunc(want, func(w string) bool { return !strings.Contains(lines[0], w) }) {
		t.Fatalf("status lines %q, want one with each of %q", lines, want)
	}
	if n := strings.Count(logs.String(), "edge_refuses_config"); n != 1 || !strings.Contains(logs.String(), `level=WARN msg="edge_refuses_config: edge edge-canary`) {
		t.Fatalf("the refusal is logged %d times, want once as a warning:\n%s", n, logs.String())
	}

	// Back out: restart with -zone-hsts=false. The latest revision now
	// compiles without HSTS, yet the halt of its first content holds it.
	b := newRolloutEnv(t, st, withFile)
	oldEdge(t, b, stable.Rev, cand.Rev)
	b.report(t, "edge-1", "", stable.Rev)
	b.start(t)
	b.endRound()
	b.tick()
	cur := b.hub.Current()
	if cur.Rev != cand.Rev+1 || hstsZones(cur) != 0 {
		t.Fatalf("after the restart the hub serves rev %d with %d HSTS zones; want rev %d without", cur.Rev, hstsZones(cur), cand.Rev+1)
	}
	s := b.wantPhase(t, rollout.PhaseHeld, cur.Rev)
	if len(s.Held) == 0 || !strings.Contains(s.Held[0].Message, fmt.Sprintf("candidate %d was halted", cand.Rev)) {
		t.Fatalf("held for %+v, want the halt notice", s.Held)
	}
	if tg, _ := b.svc.RolloutTarget("edge-canary", ""); tg != stable.Rev {
		t.Fatalf("canary target %d before approval, want the stable %d", tg, stable.Rev)
	}
	if l := hstsStatusLines(t, b.svc); l != nil {
		t.Fatalf("status lines after the back-out: %q", l)
	}
	// This process does not know what the refused revision held. The approval
	// is enough if it was HSTS.
	notNeeded := "that config probably has a setting that the edge does not know. If that is HSTS, the edge needs no upgrade: this control plane does not send it (-zone-hsts=false). Then make any write "
	if l := statusLines(t, b.svc, "edge_refuses_config: "); len(l) != 1 || !strings.Contains(l[0], notNeeded) {
		t.Fatalf("status lines after the back-out: %q, want one with %q", l, notNeeded)
	}
	if _, err := b.svc.ApproveRollout(ctx, cur.Rev); err != nil {
		t.Fatal(err)
	}
	b.tick()
	if tg, _ := b.svc.RolloutTarget("edge-canary", ""); tg != cur.Rev {
		t.Fatalf("canary target %d after approval, want %d", tg, cur.Rev)
	}
	oldEdge(t, b, cur.Rev, cand.Rev)
	if l := statusLines(t, b.svc, "edge_refuses_config: "); l != nil {
		t.Fatalf("status lines although the edge runs a later revision: %q", l)
	}

	// The other way out, instead: upgrade the edge, write, approve.
	a.report(t, "edge-canary", rollout.CohortCanary, stable.Rev)
	a.tick()
	if l := statusLines(t, a.svc, "edge_refuses_config: ", "zone hsts: "); l != nil {
		t.Fatalf("status lines after the upgrade: %q", l)
	}
	a.wantPhase(t, rollout.PhaseHalted, cand.Rev) // the halt stays until somebody acts
	if _, _, err := a.svc.UpdateZoneSettings(ctx, z.ID, zs, 0); err != nil {
		t.Fatal(err)
	}
	next := a.publish(t)
	a.wantPhase(t, rollout.PhaseHeld, next.Rev)
	if _, err := a.svc.ApproveRollout(ctx, next.Rev); err != nil {
		t.Fatal(err)
	}
	walkRollout(t, a, next.Rev)
	if hstsZones(next) != 1 {
		t.Fatal("the revision after the upgrade carries no HSTS")
	}
}

// An installation that stored HSTS while it was not sent is upgraded to a
// control plane that sends it (the default). The start publishes nothing and
// says once what the next write does; the next write, of another tenant,
// rolls out in stages like any change.
func TestHSTSStoredBeforeUpgrade(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	year := int64(model.DefaultHSTSMaxAge)
	edges := []string{"edge-canary", "edge-1", "edge-2"}

	old := newRolloutEnv(t, st, withFile)
	for name, h := range map[string]model.HSTSSettings{
		"a.test": {Enabled: true, MaxAge: year},
		"b.test": {Enabled: true, MaxAge: year, IncludeSubdomains: true, Preload: true},
	} {
		z, _, err := old.svc.CreateZone(ctx, name, hstsSettings(h, true))
		if err != nil {
			t.Fatal(err)
		}
		old.record(t, z.ID, "mail."+name, model.TypeA, "192.0.2.25", false)
	}
	other := old.zone(t, "c.test") // another tenant's
	stable := old.publish(t)
	for _, e := range edges {
		old.report(t, e, cohortOf(e), stable.Rev)
	}
	old.tick()
	old.wantPhase(t, rollout.PhaseComplete, stable.Rev)
	if hstsZones(stable) != 0 {
		t.Fatal("test bug: the old control plane publishes HSTS")
	}

	var logs hstsLog
	e := newRolloutEnv(t, st, withFile, hstsOn, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	for _, id := range edges {
		e.report(t, id, cohortOf(id), stable.Rev)
	}
	e.start(t)
	e.endRound()
	for range 3 {
		e.tick()
	}
	if cur := e.hub.Current(); cur.Rev != stable.Rev || cur.Digest != stable.Digest || uint64(st.Rev()) != stable.Rev {
		t.Fatalf("the start published rev %d (store %d), want the stable %d unchanged", cur.Rev, st.Rev(), stable.Rev)
	}
	e.wantPhase(t, rollout.PhaseComplete, stable.Rev)
	var warned []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "zone hsts") {
			warned = append(warned, l)
		}
	}
	for _, want := range []string{
		"level=WARN", "2 zones enable HSTS", "The next write to the store", "or one that the control plane makes itself", "keep it for its max_age", "restart the control plane with -zone-hsts=false now",
		"zones_enabled=2", "include_subdomains=1", "preload=1", "zones_with_names_not_https=1",
	} {
		if len(warned) != 1 || !strings.Contains(warned[0], want) {
			t.Fatalf("logged %q, want one line with %q", warned, want)
		}
	}
	if l := hstsStatusLines(t, e.svc); len(l) != 1 || !strings.HasPrefix(l[0], fmt.Sprintf("zone hsts: 2 zones enable HSTS but the published config (rev %d) carries none", stable.Rev)) {
		t.Fatalf("status lines %q", l)
	}

	e.record(t, other.ID, "www.c.test", model.TypeA, "192.0.2.80", false)
	next := e.publish(t)
	e.tick()
	e.wantPhase(t, rollout.PhaseRolling, next.Rev)
	if tg := e.targets(); hstsZones(next) != 2 || tg[next.Rev] != 1 || tg[stable.Rev] != 2 {
		t.Fatalf("rev %d with %d HSTS zones reaches %v, want 2 zones on the canary alone first", next.Rev, hstsZones(next), tg)
	}
	walkRollout(t, e, next.Rev)
	if l := hstsStatusLines(t, e.svc); l != nil {
		t.Fatalf("status lines after the rollout: %q", l)
	}
}

// The start warns of HSTS that the edges may not have, whatever happens
// between its first publish and the warning, and each start does until they
// have it.
func TestHSTSStartWarns(t *testing.T) {
	ctx := context.Background()
	// An installation of a control plane that stored HSTS and did not send it.
	old := func(t *testing.T) (*midRollout, *rolloutEnv) {
		m := &midRollout{st: store.NewMemory(), file: filepath.Join(t.TempDir(), "rollout.json"), on: []string{"edge-canary", "edge-1"}}
		t.Cleanup(func() { m.st.Close() })
		e := newRolloutEnv(t, m.st, m.withFile)
		if _, _, err := e.svc.CreateZone(ctx, "example.com", hstsSettings(model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge}, true)); err != nil {
			t.Fatal(err)
		}
		e.zones(t, 12)
		m.rev = e.publish(t).Rev
		for _, id := range m.on {
			e.report(t, id, cohortOf(id), m.rev)
		}
		e.tick()
		e.wantPhase(t, rollout.PhaseComplete, m.rev)
		return m, e
	}
	process := func(t *testing.T, m *midRollout, logs *hstsLog) *rolloutEnv {
		return m.newProcess(t, hstsOn, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(logs, nil)) })
	}
	want := func(t *testing.T, logs *hstsLog, line string) {
		t.Helper()
		l := logs.String()
		if strings.Count(l, "zone hsts: ") != 1 || !strings.Contains(l, `level=WARN msg="zone hsts: 1 zones enable HSTS`+line) ||
			!strings.Contains(l, "To prevent that, restart the control plane with -zone-hsts=false now") || !strings.Contains(l, "zones_enabled=1") {
			t.Fatalf("logged:\n%s\nwant one warning with %q and the counts", l, line)
		}
	}

	t.Run("a write comes in between", func(t *testing.T) {
		m, _ := old(t)
		var logs hstsLog
		b := process(t, m, &logs)
		if tm := b.svc.rolloutStart(); tm != nil {
			tm.Stop()
		}
		saved := b.hub.Current() // the rest is startPublishing
		b.svc.renumberLatest(ctx)
		b.svc.publish(ctx)
		b.zone(t, "late.test") // e.g. of the certificate manager
		b.svc.warnHSTSPending(ctx, saved)
		want(t, &logs, fmt.Sprintf(" but the published config (rev %d) carries none", m.rev))
		if next := b.publish(t); hstsZones(next) != 1 {
			t.Fatal("test bug: the write does not send HSTS")
		}
	})

	t.Run("the first publish fails", func(t *testing.T) {
		m, e := old(t)
		e.zone(t, "late.test")
		e.publish(t) // edges may run it without HSTS: with HSTS it needs a new number
		e.tick()
		var logs hstsLog
		b := process(t, m, &logs)
		b.svc.store = failingStore{m.st, fs.ErrPermission}
		m.begin(t, b)
		if cur := b.hub.Current(); cur.Rev != m.rev {
			t.Fatalf("test bug: rev %d is published", cur.Rev)
		}
		want(t, &logs, fmt.Sprintf(" but the published config (rev %d) carries none", m.rev))
	})

	t.Run("no usable state file", func(t *testing.T) {
		m, _ := old(t)
		if err := os.WriteFile(m.file, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		var logs hstsLog
		m.begin(t, process(t, m, &logs))
		want(t, &logs, ". Without a usable rollout state file it is not known whether the edges have it already. If they do, there is nothing to do. "+
			"If not, the rollout that follows this start sends it to the edges, ")
	})

	t.Run("while the first revision with it is held", func(t *testing.T) {
		m, _ := old(t)
		var logs hstsLog
		b := process(t, m, &logs)
		m.begin(t, b)
		want(t, &logs, " but the published config")
		zs, err := b.svc.ListZones(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, z := range zs { // another tenant's guarded change
			if z.Name != "example.com" {
				if _, err := b.svc.DeleteZone(ctx, z.ID, 0); err != nil {
					t.Fatal(err)
				}
			}
		}
		check := func(b *rolloutEnv, held *edgeconfig.Config) {
			t.Helper()
			b.wantPhase(t, rollout.PhaseHeld, held.Rev)
			line := fmt.Sprintf("zone hsts: the held revision %d carries HSTS for 1 zones, the stable revision %d for none. Its approval sends it to the edges, ", held.Rev, m.rev)
			if l := hstsStatusLines(t, b.svc); len(l) != 1 || !strings.HasPrefix(l[0], line) || !strings.Contains(l[0], "To prevent that, restart the control plane with -zone-hsts=false now") {
				t.Fatalf("status lines %q, want one with %q", l, line)
			}
		}
		held := b.publish(t)
		check(b, held)

		var again hstsLog
		c := process(t, m, &again)
		m.begin(t, c)
		want(t, &again, fmt.Sprintf(" and the edges may not have it yet: the rollout of rev %d, which this start published, ", held.Rev))
		check(c, held)
		if _, err := c.svc.ApproveRollout(ctx, held.Rev); err != nil {
			t.Fatal(err)
		}
		if l := hstsStatusLines(t, c.svc); l != nil {
			t.Fatalf("status lines after the approval: %q", l)
		}
		walkRollout(t, c, held.Rev)

		// The edges have it: nothing to warn of any more.
		var quiet hstsLog
		m.rev = held.Rev
		d := process(t, m, &quiet)
		m.begin(t, d)
		if l := hstsStatusLines(t, d.svc); l != nil || strings.Contains(quiet.String(), "zone hsts: ") {
			t.Fatalf("status lines %q, logged:\n%s", l, quiet.String())
		}
	})
}

// walkRollout applies every target and passes every bake until the
// rollout of rev completes.
func walkRollout(t *testing.T, e *rolloutEnv, rev uint64) {
	t.Helper()
	bake := rollout.DefaultPlan(rollout.LaneNormal)[0].Bake
	for range 10 {
		e.applyTargets(t)
		e.tick()
		e.clk.Advance(bake)
		e.tick()
		if s := e.state(); s.Stable == rev {
			return
		}
	}
	t.Fatalf("rollout of %d did not complete: %+v", rev, e.state())
}

// A restart that only turns -zone-hsts off or on changes nothing published: the
// saved stable revision is served again until the next write to the
// store. ConfigStatus (and the start-up log) say so, and also that the
// stable revision still carries HSTS until the fleet runs one without it.
func TestHSTSFlagChangeTakesEffectWithNextWrite(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "rollout.json")
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	withFile := func(o *Options) { o.RolloutStateFile = file }
	edges := func(e *rolloutEnv, rev uint64) {
		e.report(t, "edge-canary", rollout.CohortCanary, rev)
		e.report(t, "edge-1", "", rev)
		e.report(t, "edge-2", "", rev)
	}

	// Published.
	a := newRolloutEnv(t, st, withFile, hstsOn)
	z, _, err := a.svc.CreateZone(ctx, "example.com",
		hstsSettings(model.HSTSSettings{Enabled: true, MaxAge: model.DefaultHSTSMaxAge}, true))
	if err != nil {
		t.Fatal(err)
	}
	stable := a.publish(t)
	if hstsZones(stable) != 1 {
		t.Fatal("the stable revision carries no HSTS")
	}
	edges(a, stable.Rev)
	a.tick()
	if l := hstsStatusLines(t, a.svc); l != nil {
		t.Fatalf("status lines while flag and config agree: %q", l)
	}

	// Restart with -zone-hsts=false: nothing changes until a write.
	var logs hstsLog
	b := newRolloutEnv(t, st, withFile, func(o *Options) { o.Logger = slog.New(slog.NewTextHandler(&logs, nil)) })
	edges(b, stable.Rev)
	b.start(t)
	b.endRound()
	b.tick()
	if cur := b.hub.Current(); cur.Rev != stable.Rev || cur.Digest != stable.Digest || hstsZones(cur) != 1 {
		t.Fatalf("after the restart the hub serves rev %d (digest %s, %d HSTS zones); want the stable %d unchanged",
			cur.Rev, cur.Digest, hstsZones(cur), stable.Rev)
	}
	lines := hstsStatusLines(t, b.svc)
	wantLine := fmt.Sprintf("zone hsts: the published config (rev %d) carries HSTS for 1 zones although this control plane runs with -zone-hsts=false", stable.Rev)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], wantLine) {
		t.Fatalf("status lines %q, want %q", lines, wantLine)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "carries HSTS for 1 zones although") {
		t.Fatalf("start-up log %q lacks the warning", logs.String())
	}

	// One write: the next revision carries no HSTS; until the fleet runs
	// it, the stable revision edges fall back to still does.
	cz, err := b.svc.GetZone(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	oldEdge(t, b, 0, stable.Rev) // joins and refuses the stable revision
	takeOut := "It may be too old for HSTS, which the published config has for 1 zone(s). Upgrade the edge, or let the next write take HSTS out (this control plane runs with -zone-hsts=false), or stop the edge "
	if l := statusLines(t, b.svc, "edge_refuses_config: "); len(l) != 1 || !strings.Contains(l[0], takeOut) {
		t.Fatalf("status lines %q, want one with %q", l, takeOut)
	}
	edges(b, stable.Rev)
	if _, _, err := b.svc.UpdateZoneSettings(ctx, z.ID, cz.Settings, 0); err != nil {
		t.Fatal(err)
	}
	next := b.publish(t)
	if next.Rev <= stable.Rev || hstsZones(next) != 0 {
		t.Fatalf("after a write: rev %d with %d HSTS zones", next.Rev, hstsZones(next))
	}
	b.wantPhase(t, rollout.PhaseRolling, next.Rev)
	lines = hstsStatusLines(t, b.svc)
	wantLine = fmt.Sprintf("zone hsts: the stable revision %d carries HSTS for 1 zones", stable.Rev)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], wantLine) {
		t.Fatalf("status lines %q, want %q", lines, wantLine)
	}
	walkRollout(t, b, next.Rev)
	if l := hstsStatusLines(t, b.svc); l != nil {
		t.Fatalf("status lines after the rollout: %q", l)
	}
	oldEdge(t, b, 0, next.Rev) // refuses the published config, which has no HSTS
	if l := statusLines(t, b.svc, "edge_refuses_config: "); len(l) != 1 || strings.Contains(l[0], "HSTS") {
		t.Fatalf("status lines %q, want one without HSTS, which is not the cause", l)
	}

	// The other way: publish HSTS again over a stable without it.
	c := newRolloutEnv(t, st, withFile, hstsOn)
	edges(c, next.Rev)
	c.start(t)
	c.endRound()
	c.tick()
	if cur := c.hub.Current(); cur.Rev != next.Rev || hstsZones(cur) != 0 {
		t.Fatalf("after the restart with -zone-hsts the hub serves rev %d with %d HSTS zones", cur.Rev, hstsZones(cur))
	}
	lines = hstsStatusLines(t, c.svc)
	wantLine = fmt.Sprintf("zone hsts: 1 zones enable HSTS but the published config (rev %d) carries none", next.Rev)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], wantLine) {
		t.Fatalf("status lines %q, want %q", lines, wantLine)
	}
	cz, err = c.svc.GetZone(ctx, z.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.svc.UpdateZoneSettings(ctx, z.ID, cz.Settings, 0); err != nil {
		t.Fatal(err)
	}
	if last := c.publish(t); hstsZones(last) != 1 {
		t.Fatal("the write after the restart with -zone-hsts publishes no HSTS")
	}
	if l := hstsStatusLines(t, c.svc); l != nil {
		t.Fatalf("status lines after the write: %q", l)
	}
}
