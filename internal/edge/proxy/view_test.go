package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestBuildEmpty(t *testing.T) {
	v := mustBuild(t, newRT(Options{}), edgeconfig.Empty())
	if len(v.Warnings()) != 0 {
		t.Fatalf("warnings %v", v.Warnings())
	}
	w := httptest.NewRecorder()
	v.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil))
	assertEdgeError(t, w, http.StatusMisdirectedRequest, "unknown_host")
	if _, err := newRT(Options{}).Build(nil); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestBuildStructuralErrors(t *testing.T) {
	o := edgeconfig.Origin{Name: "a", Address: "127.0.0.1", Port: 1}
	tests := []struct {
		name string
		cfg  *edgeconfig.Config
		want string
	}{
		{"duplicate zone", baseConfig([]edgeconfig.Zone{zoneCfg("z1", "example.com", "full"), zoneCfg("z2", "Example.com.", "full")}), "duplicate zone"},
		{"empty zone name", baseConfig([]edgeconfig.Zone{zoneCfg("z1", "", "full")}), "invalid name"},
		{"duplicate host across zones", baseConfig([]edgeconfig.Zone{
			zoneCfg("z1", "example.com", "full", hostCfg("www.sub.example.com")),
			zoneCfg("z2", "sub.example.com", "full", hostCfg("www.sub.example.com")),
		}), "duplicate host"},
		{"duplicate host in a zone", baseConfig([]edgeconfig.Zone{
			zoneCfg("z1", "example.com", "full", hostCfg("*.example.com"), hostCfg("*.EXAMPLE.com")),
		}), "duplicate host"},
		{"duplicate pool", baseConfig(nil, poolCfg("p1", "", o), poolCfg("p1", "", o)), "duplicate pool"},
		{"empty pool id", baseConfig(nil, poolCfg("", "", o)), "empty ID"},
		{"duplicate origin key", baseConfig(nil, poolCfg("p1", "", o, o)), "duplicate origin key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newRT(Options{}).Build(tt.cfg)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestBuildSkipsBadItems(t *testing.T) {
	good := edgeconfig.Origin{Name: "good", Address: "192.0.2.1", Port: 8080}
	bad := []edgeconfig.Origin{
		{Name: "empty", Address: ""},
		{Name: "tunnel-no-id", Address: "tunnel:"},
		{Name: "url", Address: "http://x/"},
		{Name: "hostport", Address: "host.test:80"},
	}
	p1 := poolCfg("p1", "fastest", append([]edgeconfig.Origin{good}, bad...)...)
	big := make([]edgeconfig.Origin, maxPoolOrigins+3)
	for i := range big {
		big[i] = edgeconfig.Origin{Name: strings.Repeat("o", 1) + string(rune('A'+i%26)) + string(rune('a'+i/26)), Address: "192.0.2.2"}
	}
	p2 := poolCfg("p2", "random", big...)
	cfg := baseConfig([]edgeconfig.Zone{
		zoneCfg("z1", "example.com", "bogus",
			hostCfg("www.example.com",
				routeCfg("ok", "/", "p1", "missing", "p2", "p1"),
				routeCfg("ok", "/dup", "p1"),
				routeCfg("badprefix", "api", "p1"),
			),
			hostCfg("www.elsewhere.test", routeCfg("r", "/", "p1")),
			hostCfg("a.*.example.com"),
		),
	}, p1, p2)
	cfg.Zones[0].Settings.MinTLSVersion = "1.0"
	cfg.HTTPChallenges = []edgeconfig.HTTPChallenge{{Host: "", Token: "x"}, {Host: "www.example.com", Token: "a/b"}}

	v := mustBuild(t, newRT(Options{}), cfg)
	w := strings.Join(v.Warnings(), "\n")
	for _, want := range []string{
		`unknown ssl_mode "bogus"`,
		`unknown min_tls_version "1.0"`,
		`unknown strategy "fastest"`,
		"origin p1/empty skipped",
		"origin p1/tunnel-no-id skipped",
		"origin p1/url skipped",
		"origin p1/hostport skipped",
		"pool p2: 67 origins exceed the limit of 64",
		`unknown pool "missing" ignored`,
		`duplicate route "ok" skipped`,
		`route "badprefix" skipped`,
		"host www.elsewhere.test skipped: not in zone example.com",
		`host "a.*.example.com" skipped`,
		"http challenge",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("warnings lack %q:\n%s", want, w)
		}
	}
	// What survived is usable.
	if n := len(v.pools["p1"].origins); n != 1 {
		t.Errorf("p1 has %d origins, want 1", n)
	}
	if n := len(v.pools["p2"].origins); n != maxPoolOrigins {
		t.Errorf("p2 has %d origins, want %d", n, maxPoolOrigins)
	}
	hv := v.hosts["www.example.com"]
	if hv == nil || len(hv.routes) != 1 || strings.Join(hv.routes[0].pools, ",") != "p1,p2" {
		t.Fatalf("routes = %+v", hv)
	}
	if v.zones["example.com"].mode != sslFull {
		t.Error("unknown ssl_mode should fall back to full")
	}
	// Warnings() returns a copy.
	ws := v.Warnings()
	ws[0] = "mutated"
	if v.Warnings()[0] == "mutated" {
		t.Error("Warnings exposes internal state")
	}
}

func TestOriginAddresses(t *testing.T) {
	tests := []struct {
		addr      string
		port      uint16
		http, tls string
		tunnel    string
		wantErr   bool
	}{
		{addr: "192.0.2.1", http: "192.0.2.1:80", tls: "192.0.2.1:443"},
		{addr: "192.0.2.1", port: 8443, http: "192.0.2.1:8443", tls: "192.0.2.1:8443"},
		{addr: "2001:db8::1", http: "[2001:db8::1]:80", tls: "[2001:db8::1]:443"},
		{addr: "[2001:db8::1]", port: 81, http: "[2001:db8::1]:81", tls: "[2001:db8::1]:81"},
		{addr: "origin.example.net", http: "origin.example.net:80", tls: "origin.example.net:443"},
		{addr: "origin.example.net.", http: "origin.example.net:80", tls: "origin.example.net:443"},
		{addr: "tunnel:abc", tunnel: "abc"},
		{addr: "tunnel:", wantErr: true},
		{addr: "", wantErr: true},
		{addr: "a b", wantErr: true},
		{addr: "host:80", wantErr: true},
	}
	for _, tt := range tests {
		ov, err := newOriginView("p/o", edgeconfig.Origin{Name: "o", Address: tt.addr, Port: tt.port})
		if (err != nil) != tt.wantErr {
			t.Errorf("%q: err %v", tt.addr, err)
			continue
		}
		if err != nil {
			continue
		}
		if ov.tunnelID != tt.tunnel || ov.hostport("http") != tt.http || ov.hostport("https") != tt.tls {
			t.Errorf("%q: tunnel %q http %q https %q", tt.addr, ov.tunnelID, ov.hostport("http"), ov.hostport("https"))
		}
	}
	// Weights are clamped.
	for in, want := range map[int]int{0: 1, -5: 1, 1: 1, 1000: 1000, 5000: 1000} {
		ov, _ := newOriginView("p/o", edgeconfig.Origin{Address: "192.0.2.1", Weight: in})
		if ov.weight != want {
			t.Errorf("weight %d -> %d, want %d", in, ov.weight, want)
		}
	}
}

func TestViewsAreIndependent(t *testing.T) {
	// A new snapshot does not disturb the old one, and runtime state (the
	// in-flight counter) is shared by origin key across snapshots.
	o := edgeconfig.Origin{Name: "a", Address: "192.0.2.1"}
	rt := newRT(Options{})
	cfg1 := simpleConfig("full", routeCfg("r1", "/", "p1"), poolCfg("p1", "", o))
	cfg2 := simpleConfig("off", routeCfg("r1", "/", "p1"), poolCfg("p1", "", o))
	cfg2.Rev = 43
	v1 := mustBuild(t, rt, cfg1)
	v2 := mustBuild(t, rt, cfg2)
	if v1.zones["example.com"].mode != sslFull || v2.zones["example.com"].mode != sslOff {
		t.Fatal("views share zone state")
	}
	if v1.pools["p1"].origins[0].inflight != v2.pools["p1"].origins[0].inflight {
		t.Fatal("in-flight counter not shared across snapshots")
	}
	// Removing the origin prunes its idle counter; the old view keeps its own.
	old := v1.pools["p1"].origins[0].inflight
	mustBuild(t, rt, simpleConfig("full", routeCfg("r1", "/", "p1"), poolCfg("p1", "")))
	v4 := mustBuild(t, rt, cfg1)
	if v4.pools["p1"].origins[0].inflight == old {
		t.Fatal("idle counter for a removed origin was not pruned")
	}
}
