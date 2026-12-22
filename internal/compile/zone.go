package compile

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

const (
	challengeHTTP01 = "http-01"
	challengeDNS01  = "dns-01"
)

// zoneCompiler compiles one zone. It only reads its inputs.
type zoneCompiler struct {
	platform   Platform // defaults applied
	zone       *model.Zone
	records    []*model.Record
	routes     []*model.Route
	pools      map[string]*model.Pool
	challenges []*model.Challenge
	now        time.Time
	index      addrIndex // A/AAAA/CNAME records proxied CNAMEs may be followed through

	features ZoneFeatures // rulesets, access, purges, list kinds, tunnels (policy.go)
	// Filled by compile: the lists and managed rulesets the zone's
	// compiled policy references (Compile ships only those).
	usedLists   map[string]bool
	usedManaged map[string]bool
}

// compile returns the compiled zone and every pool its routes need, by ID.
func (zc *zoneCompiler) compile() (edgeconfig.Zone, map[string]edgeconfig.Pool, error) {
	z := zc.zone
	if len(zc.records) > MaxRecordsPerZone {
		return edgeconfig.Zone{}, nil, zc.errorf("%d records exceed the limit of %d", len(zc.records), MaxRecordsPerZone)
	}
	lines, proxied, err := zc.lines()
	if err != nil {
		return edgeconfig.Zone{}, nil, err
	}
	pools := make(map[string]edgeconfig.Pool)
	implicit := make(map[string]edgeconfig.Route, len(proxied))
	names := slices.Sorted(maps.Keys(proxied))
	proxiedNames := make([]edgeconfig.ProxiedName, 0, len(names))
	for _, name := range names {
		pool, err := zc.implicitPool(name, proxied[name])
		if err != nil {
			return edgeconfig.Zone{}, nil, err
		}
		pools[pool.ID] = pool
		implicit[name] = edgeconfig.Route{ID: pool.ID, PathPrefix: "/", Pools: []string{pool.ID}}
		proxiedNames = append(proxiedNames, edgeconfig.ProxiedName{Name: name})
	}
	explicit, err := zc.explicitRoutes(pools)
	if err != nil {
		return edgeconfig.Zone{}, nil, err
	}
	out := edgeconfig.Zone{
		ID:       z.ID,
		Name:     z.Name,
		Settings: compileSettings(z.Settings, zc.platform.ZoneHSTS),
		Records:  lines,
		Hosts:    buildHosts(explicit, implicit),
	}
	if len(proxiedNames) > 0 {
		out.Proxied = proxiedNames
	}
	if err := zc.compileFeatures(&out, pools); err != nil {
		return edgeconfig.Zone{}, nil, err
	}
	return out, pools, nil
}

// compileSettings copies the edge-relevant zone settings. hsts publishes
// an enabled HSTS policy (Platform.ZoneHSTS); without it the snapshot
// carries none, byte-identical to one from a compiler that predates it.
// The settings are validated by compileFeatures (a zone whose stored
// settings are invalid does not compile).
func compileSettings(s model.ZoneSettings, hsts bool) edgeconfig.ZoneSettings {
	out := edgeconfig.ZoneSettings{
		SSLMode:        string(s.SSLMode),
		AlwaysUseHTTPS: s.AlwaysUseHTTPS,
		MinTLSVersion:  s.MinTLSVersion,
		WebSockets:     s.WebSockets,
	}
	if hsts && s.HSTS.Enabled {
		out.HSTS = &edgeconfig.HSTS{
			MaxAge:            s.HSTS.MaxAge,
			IncludeSubdomains: s.HSTS.IncludeSubdomains,
			Preload:           s.HSTS.Preload,
		}
	}
	return out
}

// lines builds the zone's record lines (synthesised SOA and NS, unproxied
// records, dns-01 challenges) and collects proxied records by name.
func (zc *zoneCompiler) lines() ([]string, map[string][]*model.Record, error) {
	z := zc.zone
	var set lineSet
	if err := set.add("SOA", soaLine(z.Name, zc.mname(), zc.platform.Hostmaster, uint32(z.ContentRev))); err != nil {
		return nil, nil, zc.errorf("%w", err)
	}
	for _, ns := range z.Nameservers {
		l := rrLine{owner: z.Name, ttl: apexNSTTL, rtype: "NS", content: canonName(ns) + "."}
		if err := set.add("nameserver "+ns, l); err != nil {
			return nil, nil, zc.errorf("%w", err)
		}
	}
	proxied := make(map[string][]*model.Record)
	for _, r := range zc.records {
		if r == nil {
			continue
		}
		obj := fmt.Sprintf("record %s (%s %s)", r.ID, r.Name, r.Type)
		if !model.InZone(r.Name, z.Name) {
			return nil, nil, zc.errorf("%s: name is outside the zone", obj)
		}
		// Proxied records are checked too, so their content is known to be
		// a valid address or target before it becomes an origin.
		l := rrLine{owner: r.Name, ttl: r.EffectiveTTL(), rtype: string(r.Type), content: r.Content}
		if err := l.check(); err != nil {
			return nil, nil, zc.errorf("%s: %w", obj, err)
		}
		switch {
		case r.Type == model.TypeNS && r.Name == z.Name:
			// Apex NS is system-managed; user-supplied apex NS is ignored.
		case r.Proxied && r.Type.Proxiable():
			proxied[r.Name] = append(proxied[r.Name], r)
		default:
			set.lines = append(set.lines, l)
		}
	}
	for _, c := range zc.challenges {
		if c == nil || c.Type != challengeDNS01 || !live(c, zc.now) {
			continue
		}
		obj := fmt.Sprintf("challenge %s (%s)", c.ID, c.Name)
		if !model.InZone(c.Name, z.Name) {
			return nil, nil, zc.errorf("%s: name is outside the zone", obj)
		}
		l := rrLine{owner: c.Name, ttl: challengeTTL, rtype: "TXT", content: quoteTXT(c.Value)}
		if err := set.add(obj, l); err != nil {
			return nil, nil, zc.errorf("%w", err)
		}
	}
	return set.sorted(), proxied, nil
}

// mname is the SOA primary nameserver: the zone's first assigned nameserver,
// else the first platform nameserver, else the apex itself.
func (zc *zoneCompiler) mname() string {
	if len(zc.zone.Nameservers) > 0 {
		return canonName(zc.zone.Nameservers[0])
	}
	if len(zc.platform.Nameservers) > 0 {
		return zc.platform.Nameservers[0].Host
	}
	return zc.zone.Name
}

// implicitPool builds the pool "dns:<name>" from the proxied records at name.
func (zc *zoneCompiler) implicitPool(name string, recs []*model.Record) (edgeconfig.Pool, error) {
	addrs, err := zc.index.originAddrs(name, recs)
	if err != nil {
		return edgeconfig.Pool{}, zc.errorf("%w", err)
	}
	id := "dns:" + name
	origins := make([]edgeconfig.Origin, 0, len(addrs))
	for _, a := range addrs {
		origins = append(origins, edgeconfig.Origin{Key: id + "/" + a, Name: a, Address: a, Weight: 1})
	}
	if len(origins) > model.MaxPoolOrigins {
		return edgeconfig.Pool{}, zc.errorf("proxied name %s: %d origins exceed the limit of %d", name, len(origins), model.MaxPoolOrigins)
	}
	return edgeconfig.Pool{
		ID:         id,
		Name:       name,
		Strategy:   string(model.LBRoundRobin),
		MinHealthy: 1,
		Origins:    origins,
		Outlier:    compileOutlier(nil),
	}, nil
}

// explicitRoutes returns the enabled routes grouped by host, each group in
// match order, and adds the pools they reference to pools.
func (zc *zoneCompiler) explicitRoutes(pools map[string]edgeconfig.Pool) (map[string][]edgeconfig.Route, error) {
	var enabled []*model.Route
	for _, r := range zc.routes {
		if r != nil && !r.Disabled {
			enabled = append(enabled, r)
		}
	}
	slices.SortFunc(enabled, compareRoutes)
	out := make(map[string][]edgeconfig.Route)
	for _, r := range enabled {
		if !model.InZone(r.Host, zc.zone.Name) {
			return nil, zc.errorf("route %s: host %q is outside the zone", r.ID, r.Host)
		}
		for _, id := range r.Pools {
			if _, done := pools[id]; done {
				continue
			}
			p := zc.pools[id]
			if p == nil {
				return nil, zc.errorf("route %s: unknown pool %q", r.ID, id)
			}
			cp, err := compilePool(id, p)
			if err != nil {
				return nil, zc.errorf("route %s: %w", r.ID, err)
			}
			pools[id] = cp
		}
		prefix := r.PathPrefix
		if prefix == "" {
			prefix = "/"
		}
		out[r.Host] = append(out[r.Host], edgeconfig.Route{
			ID:         r.ID,
			PathPrefix: prefix,
			Pools:      slices.Clone(r.Pools),
			HostHeader: r.HostHeader,
		})
	}
	return out, nil
}

// compareRoutes orders routes for matching: priority (high first), longer
// path prefix, older, then ID.
func compareRoutes(a, b *model.Route) int {
	if c := cmp.Compare(b.Priority, a.Priority); c != 0 {
		return c
	}
	if c := cmp.Compare(len(b.PathPrefix), len(a.PathPrefix)); c != 0 {
		return c
	}
	if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
		return c
	}
	return strings.Compare(a.ID, b.ID)
}

// buildHosts merges explicit routes (already in match order) with the
// implicit route of a proxied name, which always comes last.
func buildHosts(explicit map[string][]edgeconfig.Route, implicit map[string]edgeconfig.Route) []edgeconfig.Host {
	names := make(map[string]bool, len(explicit)+len(implicit))
	for n := range explicit {
		names[n] = true
	}
	for n := range implicit {
		names[n] = true
	}
	if len(names) == 0 {
		return nil
	}
	hosts := make([]edgeconfig.Host, 0, len(names))
	for _, n := range slices.Sorted(maps.Keys(names)) {
		routes := slices.Clone(explicit[n])
		if r, ok := implicit[n]; ok {
			routes = append(routes, r)
		}
		hosts = append(hosts, edgeconfig.Host{Name: n, Routes: routes})
	}
	return hosts
}

// live reports whether challenge c has not expired at now.
func live(c *model.Challenge, now time.Time) bool { return now.Before(c.ExpiresAt) }

// errorf returns an error prefixed with the zone's name and ID; format may
// use %w.
func (zc *zoneCompiler) errorf(format string, args ...any) error {
	return fmt.Errorf("compile: zone %s (%s): "+format, append([]any{zc.zone.Name, zc.zone.ID}, args...)...)
}

// compilePlatformZone synthesises the platform zone: SOA, NS for every
// platform nameserver and A/AAAA for the nameserver hosts inside it. It is
// not served over HTTP. Its content only changes when the control plane
// restarts with new parameters and it is never transferred, so its SOA
// serial is a constant 1 (a revision-based serial would change the digest of
// every config).
func compilePlatformZone(p Platform) (edgeconfig.Zone, error) {
	settings := model.DefaultZoneSettings()
	settings.SSLMode = model.SSLOff
	mname := p.Zone
	if len(p.Nameservers) > 0 {
		mname = p.Nameservers[0].Host
	}
	var set lineSet
	wrap := func(err error) error { return fmt.Errorf("compile: platform zone %s: %w", p.Zone, err) }
	if err := set.add("SOA", soaLine(p.Zone, mname, p.Hostmaster, 1)); err != nil {
		return edgeconfig.Zone{}, wrap(err)
	}
	for _, ns := range p.Nameservers {
		obj := "nameserver " + ns.Host
		if err := set.add(obj, rrLine{owner: p.Zone, ttl: apexNSTTL, rtype: "NS", content: ns.Host + "."}); err != nil {
			return edgeconfig.Zone{}, wrap(err)
		}
		if !model.InZone(ns.Host, p.Zone) {
			continue
		}
		for _, a := range ns.Addrs {
			if !a.IsValid() || a.Zone() != "" {
				return edgeconfig.Zone{}, wrap(fmt.Errorf("%s: invalid address %q", obj, a))
			}
			a = a.Unmap()
			rtype := "AAAA"
			if a.Is4() {
				rtype = "A"
			}
			if err := set.add(obj, rrLine{owner: ns.Host, ttl: nsAddrTTL, rtype: rtype, content: a.String()}); err != nil {
				return edgeconfig.Zone{}, wrap(err)
			}
		}
	}
	return edgeconfig.Zone{
		ID:       platformZoneID,
		Name:     p.Zone,
		Settings: compileSettings(settings, false), // never served over HTTP
		Records:  set.sorted(),
	}, nil
}
