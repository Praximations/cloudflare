package model

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRouteNormalize(t *testing.T) {
	tests := []struct {
		in, wantHost, wantPrefix string
		hostHeader, wantHeader   string
	}{
		{" App.Example.COM. ", "app.example.com", "/", "", ""},
		{"*.example.com", "*.example.com", "/", " Origin.Example.NET ", "origin.example.net"},
	}
	for _, tc := range tests {
		r := Route{Host: tc.in, HostHeader: tc.hostHeader}
		r.Normalize()
		if r.Host != tc.wantHost || r.PathPrefix != tc.wantPrefix || r.HostHeader != tc.wantHeader {
			t.Errorf("Normalize(%q) = %q %q %q", tc.in, r.Host, r.PathPrefix, r.HostHeader)
		}
	}
	for in, want := range map[string]string{"": "/", "/": "/", "/api": "/api", "/api/": "/api", "/a/b/": "/a/b"} {
		r := Route{Host: "example.com", PathPrefix: in}
		r.Normalize()
		if r.PathPrefix != want {
			t.Errorf("PathPrefix %q -> %q, want %q", in, r.PathPrefix, want)
		}
	}
}

func TestRouteValidate(t *testing.T) {
	base := func() Route {
		return Route{ZoneID: "zn_a", Host: "app.example.com", PathPrefix: "/", Pools: []string{"pl_a"}}
	}
	tests := []struct {
		name   string
		mutate func(*Route)
		want   []string
	}{
		{"valid", func(*Route) {}, nil},
		{"wildcard host", func(r *Route) { r.Host = "*.example.com" }, nil},
		{"path prefix", func(r *Route) { r.PathPrefix = "/api/v1" }, nil},
		{"max pools", func(r *Route) { r.Pools = []string{"a", "b", "c", "d", "e"} }, nil},
		{"host header", func(r *Route) { r.HostHeader = "origin.example.net" }, nil},
		{"missing zone", func(r *Route) { r.ZoneID = "" }, []string{"zone_id"}},
		{"invalid host", func(r *Route) { r.Host = "bad host" }, []string{"host"}},
		{"empty host", func(r *Route) { r.Host = "" }, []string{"host"}},
		{"relative path", func(r *Route) { r.PathPrefix = "api" }, []string{"path_prefix"}},
		{"empty path", func(r *Route) { r.PathPrefix = "" }, []string{"path_prefix"}},
		{"query in path", func(r *Route) { r.PathPrefix = "/a?b" }, []string{"path_prefix"}},
		{"fragment in path", func(r *Route) { r.PathPrefix = "/a#b" }, []string{"path_prefix"}},
		{"glob in path", func(r *Route) { r.PathPrefix = "/a*" }, []string{"path_prefix"}},
		{"path at limit", func(r *Route) { r.PathPrefix = "/" + strings.Repeat("p", 1023) }, nil},
		{"path too long", func(r *Route) { r.PathPrefix = "/" + strings.Repeat("p", 1024) }, []string{"path_prefix"}},
		{"no pools", func(r *Route) { r.Pools = nil }, []string{"pools"}},
		{"too many pools", func(r *Route) { r.Pools = []string{"a", "b", "c", "d", "e", "f"} }, []string{"pools"}},
		{"empty pool id", func(r *Route) { r.Pools = []string{""} }, []string{"pools[0]"}},
		{"duplicate pool", func(r *Route) { r.Pools = []string{"a", "b", "a"} }, []string{"pools[2]"}},
		{"invalid host header", func(r *Route) { r.HostHeader = "origin:8080" }, []string{"host_header"}},
		{"wildcard host header", func(r *Route) { r.HostHeader = "*.example.com" }, []string{"host_header"}},
		{"description too long", func(r *Route) { r.Description = strings.Repeat("d", 1025) }, []string{"description"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			checkFields(t, r.Validate(), tc.want...)
		})
	}
}

func TestPoolNormalize(t *testing.T) {
	p := Pool{
		Name: "  web  ",
		Origins: []Origin{
			{Name: " a ", Address: " Origin.Example.COM. "},
			{Name: "b", Address: "2001:DB8::1"},
			{Name: "c", Address: "tunnel:Abc123"},
			{Name: "d", Address: "192.0.2.1"},
		},
		HealthCheck: &HealthCheck{},
		Outlier:     &OutlierDetection{},
	}
	hc, od := p.HealthCheck, p.Outlier
	p.Normalize()

	if p.Name != "web" || p.Strategy != LBRoundRobin || p.MinHealthy != 1 {
		t.Errorf("defaults: name=%q strategy=%q min=%d", p.Name, p.Strategy, p.MinHealthy)
	}
	wantAddrs := []string{"origin.example.com", "2001:DB8::1", "tunnel:Abc123", "192.0.2.1"}
	for i, o := range p.Origins {
		if o.Address != wantAddrs[i] {
			t.Errorf("origin %d address = %q, want %q", i, o.Address, wantAddrs[i])
		}
	}
	if p.Origins[0].Name != "a" {
		t.Errorf("origin name not trimmed: %q", p.Origins[0].Name)
	}
	if *p.HealthCheck != hc.WithDefaults() || *p.Outlier != od.WithDefaults() {
		t.Errorf("health/outlier defaults not applied: %+v %+v", p.HealthCheck, p.Outlier)
	}
	if hc.Type != "" || od.ConsecutiveFailures != 0 {
		t.Error("Normalize mutated the caller's health check/outlier values in place")
	}
	checkFields(t, p.Validate())

	// Explicit values are kept; nil sub-configs stay nil.
	q := Pool{Name: "x", Strategy: LBIPHash, MinHealthy: 2, Origins: []Origin{{Name: "a", Address: "a.example"}, {Name: "b", Address: "b.example"}}}
	q.Normalize()
	if q.Strategy != LBIPHash || q.MinHealthy != 2 || q.HealthCheck != nil || q.Outlier != nil {
		t.Errorf("explicit values changed: %+v", q)
	}
}

func TestPoolValidate(t *testing.T) {
	base := func() Pool {
		return Pool{
			Name:       "web",
			Strategy:   LBRoundRobin,
			MinHealthy: 1,
			Origins: []Origin{
				{Name: "a", Address: "192.0.2.1", Port: 8080},
				{Name: "b", Address: "origin.example.com"},
			},
		}
	}
	origins := func(n int) []Origin {
		out := make([]Origin, n)
		for i := range out {
			out[i] = Origin{Name: fmt.Sprintf("o%d", i), Address: "192.0.2.1"}
		}
		return out
	}
	tests := []struct {
		name   string
		mutate func(*Pool)
		want   []string
	}{
		{"valid", func(*Pool) {}, nil},
		{"random", func(p *Pool) { p.Strategy = LBRandom }, nil},
		{"ip hash", func(p *Pool) { p.Strategy = LBIPHash }, nil},
		{"least requests", func(p *Pool) { p.Strategy = LBLeastRequests }, nil},
		{"unknown strategy", func(p *Pool) { p.Strategy = "fastest" }, []string{"strategy"}},
		{"empty name", func(p *Pool) { p.Name = "" }, []string{"name"}},
		{"long name", func(p *Pool) { p.Name = strings.Repeat("n", 129) }, []string{"name"}},
		{"no origins", func(p *Pool) { p.Origins = nil }, []string{"min_healthy", "origins"}},
		{"max origins", func(p *Pool) { p.Origins = origins(MaxPoolOrigins) }, nil},
		{"too many origins", func(p *Pool) { p.Origins = origins(MaxPoolOrigins + 1) }, []string{"origins"}},
		{"min healthy zero", func(p *Pool) { p.MinHealthy = 0 }, []string{"min_healthy"}},
		{"min healthy all", func(p *Pool) { p.MinHealthy = 2 }, nil},
		{"min healthy above origins", func(p *Pool) { p.MinHealthy = 3 }, []string{"min_healthy"}},
		{"duplicate origin name", func(p *Pool) { p.Origins[1].Name = "a" }, []string{"origins[1].name"}},
		{"empty origin name", func(p *Pool) { p.Origins[0].Name = "" }, []string{"origins[0].name"}},
		{"origin name with space", func(p *Pool) { p.Origins[0].Name = "a b" }, []string{"origins[0].name"}},
		{"origin name with slash", func(p *Pool) { p.Origins[0].Name = "a/b" }, []string{"origins[0].name"}},
		{"origin name too long", func(p *Pool) { p.Origins[0].Name = strings.Repeat("o", 65) }, []string{"origins[0].name"}},
		{"ipv6 origin", func(p *Pool) { p.Origins[0].Address = "2001:db8::1" }, nil},
		{"tunnel origin", func(p *Pool) { p.Origins[0].Address = "tunnel:t1" }, nil},
		{"empty tunnel", func(p *Pool) { p.Origins[0].Address = "tunnel:" }, []string{"origins[0].address"}},
		{"empty address", func(p *Pool) { p.Origins[0].Address = "" }, []string{"origins[0].address"}},
		{"bad address", func(p *Pool) { p.Origins[0].Address = "bad host" }, []string{"origins[0].address"}},
		{"url address", func(p *Pool) { p.Origins[0].Address = "http://origin" }, []string{"origins[0].address"}},
		{"uppercase hostname", func(p *Pool) { p.Origins[1].Address = "Origin.example.com" }, []string{"origins[1].address"}},
		{"weight default", func(p *Pool) { p.Origins[0].Weight = 0 }, nil},
		{"weight max", func(p *Pool) { p.Origins[0].Weight = MaxOriginWeight }, nil},
		{"weight negative", func(p *Pool) { p.Origins[0].Weight = -1 }, []string{"origins[0].weight"}},
		{"weight too high", func(p *Pool) { p.Origins[0].Weight = MaxOriginWeight + 1 }, []string{"origins[0].weight"}},
		{"valid health check", func(p *Pool) { h := HealthCheck{}.WithDefaults(); p.HealthCheck = &h }, nil},
		{"invalid health check", func(p *Pool) { p.HealthCheck = &HealthCheck{} }, []string{
			"health_check.fall", "health_check.interval", "health_check.rise", "health_check.timeout", "health_check.type"}},
		{"valid outlier", func(p *Pool) { o := OutlierDetection{}.WithDefaults(); p.Outlier = &o }, nil},
		{"invalid outlier", func(p *Pool) {
			o := OutlierDetection{}.WithDefaults()
			o.MaxEjectedPercent = 101
			p.Outlier = &o
		}, []string{"outlier.max_ejected_percent"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := base()
			tc.mutate(&p)
			checkFields(t, p.Validate(), tc.want...)
		})
	}
	if (&Pool{}).ScopeID() != "" {
		t.Error("pools are global")
	}
}

func TestOriginEffectiveWeight(t *testing.T) {
	for w, want := range map[int]int{-5: 1, 0: 1, 1: 1, 7: 7, MaxOriginWeight: MaxOriginWeight} {
		if got := (Origin{Weight: w}).EffectiveWeight(); got != want {
			t.Errorf("EffectiveWeight(%d) = %d, want %d", w, got, want)
		}
	}
}

func TestValidateOriginAddress(t *testing.T) {
	tests := []struct {
		in string
		ok bool
	}{
		{"192.0.2.1", true},
		{"2001:db8::1", true},
		{"::1", true},
		{"origin.example.com", true},
		{"localhost", true},
		{"tunnel:abc", true},
		{"tunnel:", false},
		{"", false},
		{"Origin.example.com", false},
		{"origin.example.com:8080", false},
		{"http://origin.example.com", false},
		{"bad host", false},
		{"*.example.com", false},
		{"_svc.example.com", false},
	}
	for _, tc := range tests {
		if err := ValidateOriginAddress(tc.in); (err == nil) != tc.ok {
			t.Errorf("ValidateOriginAddress(%q) = %v, want ok=%v", tc.in, err, tc.ok)
		}
	}
}

func TestHealthCheckWithDefaults(t *testing.T) {
	sec := func(n float64) Duration { return Duration(time.Duration(n * float64(time.Second))) }
	tests := []struct {
		name string
		in   HealthCheck
		want HealthCheck
	}{
		{"zero", HealthCheck{},
			HealthCheck{Type: "http", Path: "/", ExpectStatus: "2xx", Interval: sec(10), Timeout: sec(3), Rise: 2, Fall: 3}},
		{"tcp has no path or status", HealthCheck{Type: "tcp"},
			HealthCheck{Type: "tcp", Interval: sec(10), Timeout: sec(3), Rise: 2, Fall: 3}},
		{"short interval halves default timeout", HealthCheck{Type: "https", Interval: sec(2)},
			HealthCheck{Type: "https", Path: "/", ExpectStatus: "2xx", Interval: sec(2), Timeout: sec(1), Rise: 2, Fall: 3}},
		{"explicit values kept", HealthCheck{Type: "http", Path: "/hc", Host: "h.example", ExpectStatus: "200",
			Interval: sec(30), Timeout: sec(5), Rise: 1, Fall: 10, SkipVerify: true},
			HealthCheck{Type: "http", Path: "/hc", Host: "h.example", ExpectStatus: "200",
				Interval: sec(30), Timeout: sec(5), Rise: 1, Fall: 10, SkipVerify: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in.WithDefaults()
			if got != tc.want {
				t.Errorf("WithDefaults = %+v\nwant          %+v", got, tc.want)
			}
			checkFields(t, got.Validate())
			if again := got.WithDefaults(); again != got {
				t.Errorf("WithDefaults not idempotent: %+v", again)
			}
		})
	}
}

func TestHealthCheckValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*HealthCheck)
		want   []string
	}{
		{"defaults", func(*HealthCheck) {}, nil},
		{"https", func(h *HealthCheck) { h.Type = "https" }, nil},
		{"tcp ignores http fields", func(h *HealthCheck) { h.Type, h.Path, h.ExpectStatus = "tcp", "", "" }, nil},
		{"status range", func(h *HealthCheck) { h.ExpectStatus = "200-399" }, nil},
		{"unknown type", func(h *HealthCheck) { h.Type = "udp" }, []string{"type"}},
		{"relative path", func(h *HealthCheck) { h.Path = "health" }, []string{"path"}},
		{"bad status", func(h *HealthCheck) { h.ExpectStatus = "ok" }, []string{"expect_status"}},
		{"status with garbage", func(h *HealthCheck) { h.ExpectStatus = "200abc" }, []string{"expect_status"}},
		{"interval too short", func(h *HealthCheck) { h.Interval = Duration(MinHealthInterval / 2) }, []string{"interval", "timeout"}},
		{"interval at minimum", func(h *HealthCheck) {
			h.Interval, h.Timeout = Duration(MinHealthInterval), Duration(MinHealthInterval/2)
		}, nil},
		{"zero timeout", func(h *HealthCheck) { h.Timeout = 0 }, []string{"timeout"}},
		{"negative timeout", func(h *HealthCheck) { h.Timeout = -1 }, []string{"timeout"}},
		{"timeout equals interval", func(h *HealthCheck) { h.Timeout = h.Interval }, []string{"timeout"}},
		{"rise zero", func(h *HealthCheck) { h.Rise = 0 }, []string{"rise"}},
		{"rise eleven", func(h *HealthCheck) { h.Rise = 11 }, []string{"rise"}},
		{"fall zero", func(h *HealthCheck) { h.Fall = 0 }, []string{"fall"}},
		{"fall eleven", func(h *HealthCheck) { h.Fall = 11 }, []string{"fall"}},
		{"bounds ok", func(h *HealthCheck) { h.Rise, h.Fall = 10, 1 }, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := HealthCheck{}.WithDefaults()
			tc.mutate(&h)
			checkFields(t, h.Validate(), tc.want...)
		})
	}
}

func TestParseExpectStatus(t *testing.T) {
	tests := []struct {
		in     string
		lo, hi int
		ok     bool
	}{
		{"200", 200, 200, true},
		{" 204 ", 204, 204, true},
		{"100", 100, 100, true},
		{"599", 599, 599, true},
		{"1xx", 100, 199, true},
		{"2xx", 200, 299, true},
		{"2XX", 200, 299, true},
		{"5xx", 500, 599, true},
		{"200-399", 200, 399, true},
		{"200-200", 200, 200, true},
		{"100-599", 100, 599, true},
		{"", 0, 0, false},
		{"xx", 0, 0, false},
		{"0xx", 0, 0, false},
		{"6xx", 0, 0, false},
		{"2x", 0, 0, false},
		{"20", 0, 0, false},
		{"099", 0, 0, false},
		{"600", 0, 0, false},
		{"2000", 0, 0, false},
		{"200abc", 0, 0, false},
		{"+200", 0, 0, false},
		{"-200", 0, 0, false},
		{"200-", 0, 0, false},
		{"399-200", 0, 0, false},
		{"200-600", 0, 0, false},
		{"200-399-500", 0, 0, false},
		{"200-399x", 0, 0, false},
		{"200 - 399", 0, 0, false},
		{"2xx-3xx", 0, 0, false},
		{"ok", 0, 0, false},
	}
	for _, tc := range tests {
		lo, hi, err := ParseExpectStatus(tc.in)
		if (err == nil) != tc.ok || lo != tc.lo || hi != tc.hi {
			t.Errorf("ParseExpectStatus(%q) = %d, %d, %v; want %d, %d, ok=%v", tc.in, lo, hi, err, tc.lo, tc.hi, tc.ok)
		}
	}
}

func TestOutlierDetection(t *testing.T) {
	d := OutlierDetection{}.WithDefaults()
	if d.ConsecutiveFailures != 5 || d.BaseEjection.D() != 30*time.Second || d.MaxEjectedPercent != 50 {
		t.Errorf("defaults = %+v", d)
	}
	explicit := OutlierDetection{ConsecutiveFailures: 3, BaseEjection: Duration(time.Minute), MaxEjectedPercent: 10}
	if got := explicit.WithDefaults(); got != explicit {
		t.Errorf("explicit values changed: %+v", got)
	}

	tests := []struct {
		name   string
		mutate func(*OutlierDetection)
		want   []string
	}{
		{"defaults", func(*OutlierDetection) {}, nil},
		{"failures min", func(o *OutlierDetection) { o.ConsecutiveFailures = 1 }, nil},
		{"failures max", func(o *OutlierDetection) { o.ConsecutiveFailures = 1000 }, nil},
		{"failures zero", func(o *OutlierDetection) { o.ConsecutiveFailures = 0 }, []string{"consecutive_failures"}},
		{"failures too many", func(o *OutlierDetection) { o.ConsecutiveFailures = 1001 }, []string{"consecutive_failures"}},
		{"ejection min", func(o *OutlierDetection) { o.BaseEjection = Duration(time.Second) }, nil},
		{"ejection max", func(o *OutlierDetection) { o.BaseEjection = Duration(time.Hour) }, nil},
		{"ejection too short", func(o *OutlierDetection) { o.BaseEjection = Duration(500 * time.Millisecond) }, []string{"base_ejection"}},
		{"ejection too long", func(o *OutlierDetection) { o.BaseEjection = Duration(2 * time.Hour) }, []string{"base_ejection"}},
		{"percent zero", func(o *OutlierDetection) { o.MaxEjectedPercent = 0 }, nil},
		{"percent hundred", func(o *OutlierDetection) { o.MaxEjectedPercent = 100 }, nil},
		{"percent negative", func(o *OutlierDetection) { o.MaxEjectedPercent = -1 }, []string{"max_ejected_percent"}},
		{"percent too high", func(o *OutlierDetection) { o.MaxEjectedPercent = 101 }, []string{"max_ejected_percent"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			o := OutlierDetection{}.WithDefaults()
			tc.mutate(&o)
			checkFields(t, o.Validate(), tc.want...)
		})
	}
}
