package model

import (
	"fmt"
	"net/netip"
	"strings"
	"time"
)

// Route maps a hostname + path prefix in a zone to an ordered list of origin
// pools (failover order). Proxied DNS records create implicit routes; explicit
// routes take precedence over them.
type Route struct {
	Meta
	ZoneID      string   `json:"zone_id"`
	Host        string   `json:"host"`                  // "app.example.com" or "*.example.com"
	PathPrefix  string   `json:"path_prefix"`           // default "/"; segment-aware ("/api" matches /api, /api/x; not /apix)
	Priority    int      `json:"priority"`              // higher first; ties: longer prefix, then older ID
	Pools       []string `json:"pools"`                 // pool IDs in failover order (1..MaxRoutePools)
	HostHeader  string   `json:"host_header,omitempty"` // override Host (and TLS SNI) sent to the origin
	Disabled    bool     `json:"disabled,omitempty"`
	Description string   `json:"description,omitempty"`
}

const (
	MaxRoutePools   = 5
	MaxPoolOrigins  = 64
	MaxOriginWeight = 1000
)

func (r *Route) ScopeID() string { return r.ZoneID }

// Normalize applies defaults and canonicalises Host / PathPrefix.
func (r *Route) Normalize() {
	r.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
	if r.PathPrefix == "" {
		r.PathPrefix = "/"
	}
	if len(r.PathPrefix) > 1 {
		r.PathPrefix = strings.TrimSuffix(r.PathPrefix, "/")
	}
	r.HostHeader = strings.ToLower(strings.TrimSpace(r.HostHeader))
}

func (r *Route) Validate() error {
	ve := &ValidationError{}
	if r.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if _, err := NormalizeName(r.Host, NameOptions{AllowWildcard: true}); err != nil {
		ve.Add("host", "%s", err.Error())
	}
	if !strings.HasPrefix(r.PathPrefix, "/") {
		ve.Add("path_prefix", "must start with '/'")
	} else if len(r.PathPrefix) > 1024 {
		ve.Add("path_prefix", "longer than 1024 bytes")
	} else if strings.ContainsAny(r.PathPrefix, "?#*") {
		ve.Add("path_prefix", "must not contain '?', '#' or '*'")
	}
	if len(r.Pools) == 0 || len(r.Pools) > MaxRoutePools {
		ve.Add("pools", "must list between 1 and %d pools", MaxRoutePools)
	}
	seen := map[string]bool{}
	for i, p := range r.Pools {
		if p == "" {
			ve.Add(fmt.Sprintf("pools[%d]", i), "empty pool ID")
		}
		if seen[p] {
			ve.Add(fmt.Sprintf("pools[%d]", i), "duplicate pool %q", p)
		}
		seen[p] = true
	}
	if r.HostHeader != "" {
		if _, err := NormalizeName(r.HostHeader, NameOptions{}); err != nil {
			ve.Add("host_header", "%s", err.Error())
		}
	}
	if len(r.Description) > 1024 {
		ve.Add("description", "longer than 1024 bytes")
	}
	return ve.Err()
}

// LBStrategy selects an origin among the healthy origins of a pool.
type LBStrategy string

const (
	LBRoundRobin    LBStrategy = "round_robin"    // weighted round robin (default)
	LBRandom        LBStrategy = "random"         // weighted random
	LBIPHash        LBStrategy = "ip_hash"        // rendezvous hash of the client IP (sticky, minimal reshuffling)
	LBLeastRequests LBStrategy = "least_requests" // power-of-two-choices on in-flight requests, weight-adjusted
)

// Pool is a named group of interchangeable origins with a load-balancing
// strategy and health checking. Pools are global (account-scoped once
// accounts exist) so several zones/routes can share them.
type Pool struct {
	Meta
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Origins     []Origin          `json:"origins"`
	Strategy    LBStrategy        `json:"strategy"`               // default round_robin
	MinHealthy  int               `json:"min_healthy"`            // default 1; the pool is "down" below this
	HealthCheck *HealthCheck      `json:"health_check,omitempty"` // nil = no active checks (always healthy unless passively ejected)
	Outlier     *OutlierDetection `json:"outlier,omitempty"`      // nil = platform defaults
}

func (p *Pool) ScopeID() string { return "" }

// Origin is one upstream server.
type Origin struct {
	Name     string `json:"name"`           // unique within the pool; stable key for health state
	Address  string `json:"address"`        // IPv4/IPv6 literal, hostname, or "tunnel:<tunnel_id>"
	Port     uint16 `json:"port,omitempty"` // 0 = 80/443 by scheme
	Weight   int    `json:"weight"`         // 0 = default (1); 1..MaxOriginWeight
	Disabled bool   `json:"disabled,omitempty"`
}

// EffectiveWeight returns the weight with the default applied.
func (o Origin) EffectiveWeight() int {
	if o.Weight <= 0 {
		return 1
	}
	return o.Weight
}

// HealthCheck configures active probing of every origin in a pool, from every edge.
type HealthCheck struct {
	Type         string   `json:"type"`                    // "http" | "https" | "tcp"
	Path         string   `json:"path,omitempty"`          // default "/"
	Host         string   `json:"host,omitempty"`          // Host header for http(s) probes
	ExpectStatus string   `json:"expect_status,omitempty"` // "200" | "2xx" | "200-399"; default "2xx"
	Interval     Duration `json:"interval,omitempty"`      // default 10s; >= MinHealthInterval
	Timeout      Duration `json:"timeout,omitempty"`       // default 3s; < Interval
	Rise         int      `json:"rise,omitempty"`          // consecutive successes to become healthy (default 2)
	Fall         int      `json:"fall,omitempty"`          // consecutive failures to become unhealthy (default 3)
	SkipVerify   bool     `json:"skip_verify,omitempty"`
}

// MinHealthInterval is the smallest accepted health-check interval. Tests may
// lower it.
var MinHealthInterval = time.Second

// WithDefaults returns a copy with defaults applied.
func (h HealthCheck) WithDefaults() HealthCheck {
	if h.Type == "" {
		h.Type = "http"
	}
	if h.Path == "" && h.Type != "tcp" {
		h.Path = "/"
	}
	if h.ExpectStatus == "" && h.Type != "tcp" {
		h.ExpectStatus = "2xx"
	}
	if h.Interval == 0 {
		h.Interval = Duration(10 * time.Second)
	}
	if h.Timeout == 0 {
		h.Timeout = Duration(3 * time.Second)
		if h.Timeout >= h.Interval {
			h.Timeout = h.Interval / 2
		}
	}
	if h.Rise == 0 {
		h.Rise = 2
	}
	if h.Fall == 0 {
		h.Fall = 3
	}
	return h
}

// ParseExpectStatus parses "200", "2xx" or "200-399" into an inclusive range.
// Status codes are exactly three digits between 100 and 599; anything else,
// including trailing characters, is rejected.
func ParseExpectStatus(s string) (lo, hi int, err error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if len(s) == 3 && strings.HasSuffix(s, "xx") && s[0] >= '1' && s[0] <= '5' {
		base := int(s[0]-'0') * 100
		return base, base + 99, nil
	}
	if a, b, ok := strings.Cut(s, "-"); ok {
		lo, okLo := parseStatusCode(a)
		hi, okHi := parseStatusCode(b)
		if !okLo || !okHi || lo > hi {
			return 0, 0, fmt.Errorf("invalid status range %q", s)
		}
		return lo, hi, nil
	}
	code, ok := parseStatusCode(s)
	if !ok {
		return 0, 0, fmt.Errorf("invalid status %q", s)
	}
	return code, code, nil
}

// parseStatusCode parses exactly three ASCII digits forming a code in 100..599.
func parseStatusCode(s string) (int, bool) {
	if len(s) != 3 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, n >= 100 && n <= 599
}

func (h HealthCheck) Validate() error {
	ve := &ValidationError{}
	switch h.Type {
	case "http", "https":
		if !strings.HasPrefix(h.Path, "/") {
			ve.Add("path", "must start with '/'")
		}
		if _, _, err := ParseExpectStatus(h.ExpectStatus); err != nil {
			ve.Add("expect_status", "%s", err.Error())
		}
	case "tcp":
	default:
		ve.Add("type", "must be http, https or tcp")
	}
	if h.Interval.D() < MinHealthInterval {
		ve.Add("interval", "must be at least %s", MinHealthInterval)
	}
	if h.Timeout <= 0 || h.Timeout >= h.Interval {
		ve.Add("timeout", "must be positive and less than interval")
	}
	if h.Rise < 1 || h.Rise > 10 {
		ve.Add("rise", "must be between 1 and 10")
	}
	if h.Fall < 1 || h.Fall > 10 {
		ve.Add("fall", "must be between 1 and 10")
	}
	return ve.Err()
}

// OutlierDetection configures passive health: origins that fail real traffic
// are ejected temporarily, independently on each edge.
type OutlierDetection struct {
	ConsecutiveFailures int      `json:"consecutive_failures,omitempty"` // connect errors / 502-504 in a row; default 5
	BaseEjection        Duration `json:"base_ejection,omitempty"`        // default 30s; doubles per repeated ejection up to 10x
	MaxEjectedPercent   int      `json:"max_ejected_percent,omitempty"`  // default 50; never eject more of a pool than this
}

// WithDefaults returns a copy with defaults applied.
func (o OutlierDetection) WithDefaults() OutlierDetection {
	if o.ConsecutiveFailures == 0 {
		o.ConsecutiveFailures = 5
	}
	if o.BaseEjection == 0 {
		o.BaseEjection = Duration(30 * time.Second)
	}
	if o.MaxEjectedPercent == 0 {
		o.MaxEjectedPercent = 50
	}
	return o
}

func (o OutlierDetection) Validate() error {
	ve := &ValidationError{}
	if o.ConsecutiveFailures < 1 || o.ConsecutiveFailures > 1000 {
		ve.Add("consecutive_failures", "must be between 1 and 1000")
	}
	if o.BaseEjection.D() < time.Second || o.BaseEjection.D() > time.Hour {
		ve.Add("base_ejection", "must be between 1s and 1h")
	}
	if o.MaxEjectedPercent < 0 || o.MaxEjectedPercent > 100 {
		ve.Add("max_ejected_percent", "must be between 0 and 100")
	}
	return ve.Err()
}

// TunnelPrefix marks an origin address that is reached through a secure tunnel.
const TunnelPrefix = "tunnel:"

// ValidateOriginAddress accepts IP literals, hostnames and tunnel references.
func ValidateOriginAddress(a string) error {
	if a == "" {
		return fmt.Errorf("address is required")
	}
	if strings.HasPrefix(a, TunnelPrefix) {
		if len(a) == len(TunnelPrefix) {
			return fmt.Errorf("tunnel reference needs an ID")
		}
		return nil
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return nil
	}
	if _, err := NormalizeName(a, NameOptions{}); err != nil {
		return fmt.Errorf("must be an IP address, hostname or tunnel:<id>: %v", err)
	}
	if strings.ToLower(a) != a {
		return fmt.Errorf("hostname must be lowercase")
	}
	return nil
}

// Normalize applies defaults.
func (p *Pool) Normalize() {
	p.Name = strings.TrimSpace(p.Name)
	if p.Strategy == "" {
		p.Strategy = LBRoundRobin
	}
	if p.MinHealthy == 0 {
		p.MinHealthy = 1
	}
	if p.HealthCheck != nil {
		h := p.HealthCheck.WithDefaults()
		p.HealthCheck = &h
	}
	if p.Outlier != nil {
		o := p.Outlier.WithDefaults()
		p.Outlier = &o
	}
	for i := range p.Origins {
		p.Origins[i].Name = strings.TrimSpace(p.Origins[i].Name)
		p.Origins[i].Address = strings.TrimSpace(p.Origins[i].Address)
		if _, err := netip.ParseAddr(p.Origins[i].Address); err != nil && !strings.HasPrefix(p.Origins[i].Address, TunnelPrefix) {
			p.Origins[i].Address = strings.ToLower(strings.TrimSuffix(p.Origins[i].Address, "."))
		}
	}
}

func (p *Pool) Validate() error {
	ve := &ValidationError{}
	if p.Name == "" || len(p.Name) > 128 {
		ve.Add("name", "must be 1-128 bytes")
	}
	switch p.Strategy {
	case LBRoundRobin, LBRandom, LBIPHash, LBLeastRequests:
	default:
		ve.Add("strategy", "must be round_robin, random, ip_hash or least_requests")
	}
	if len(p.Origins) == 0 || len(p.Origins) > MaxPoolOrigins {
		ve.Add("origins", "must have between 1 and %d origins", MaxPoolOrigins)
	}
	if p.MinHealthy < 1 || p.MinHealthy > len(p.Origins) {
		ve.Add("min_healthy", "must be between 1 and the number of origins")
	}
	names := map[string]bool{}
	for i, o := range p.Origins {
		f := fmt.Sprintf("origins[%d]", i)
		if o.Name == "" || len(o.Name) > 64 || strings.ContainsAny(o.Name, "/ ") {
			ve.Add(f+".name", "must be 1-64 bytes without '/' or spaces")
		}
		if names[o.Name] {
			ve.Add(f+".name", "duplicate origin name %q", o.Name)
		}
		names[o.Name] = true
		if err := ValidateOriginAddress(o.Address); err != nil {
			ve.Add(f+".address", "%s", err.Error())
		}
		if o.Weight < 0 || o.Weight > MaxOriginWeight {
			ve.Add(f+".weight", "must be between 0 (default) and %d", MaxOriginWeight)
		}
	}
	if p.HealthCheck != nil {
		ve.Merge("health_check", p.HealthCheck.Validate())
	}
	if p.Outlier != nil {
		ve.Merge("outlier", p.Outlier.Validate())
	}
	return ve.Err()
}
