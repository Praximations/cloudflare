// Package compile turns desired state (internal/model) into one immutable
// edgeconfig.Config.
//
// The compiler is a pure function: it does no I/O, reads no clock (Input.Now
// is the only notion of time), uses no randomness and never mutates its
// inputs. The same input always produces a byte-identical JSON encoding, so
// unchanged content keeps its digest and edges can skip no-op reloads.
//
// Compile builds the whole configuration for the publisher. CompileZone is
// the per-zone dry run the control plane runs inside write transactions, so
// every committed revision is known to compile.
package compile

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// MaxRecordsPerZone bounds the user records a zone may hold.
const MaxRecordsPerZone = 3500

const (
	defaultProxiedTTL   uint32 = 300
	defaultCDNLoopToken        = "platform"
	// platformZoneID is the ID of the synthesised platform zone.
	platformZoneID = "platform"
)

// Nameserver is one host of the platform's authoritative nameserver pool.
type Nameserver struct {
	// Host is the nameserver's host name, e.g. "ns1.platform.test".
	Host string
	// Addrs are published as A/AAAA records when Host lies inside
	// Platform.Zone.
	Addrs []netip.Addr
}

// Platform holds platform-wide parameters. They are control-plane process
// configuration that the compiler copies into every snapshot so that all
// edges agree on them.
type Platform struct {
	EdgeAddrs    []edgeconfig.EdgeAddr // addresses proxied names resolve to
	Nameservers  []Nameserver          // the platform NS pool (zones are assigned a subset by host name)
	Zone         string                // platform zone serving NS host names (e.g. "platform.test"); "" = none
	Hostmaster   string                // SOA rname mailbox as a name, e.g. "hostmaster.platform.test"
	ProxiedTTL   uint32                // default 300
	CDNLoopToken string                // default "platform"
	// Secret is the platform secret (control/secret.go). Each zone's
	// challenge-clearance key is derived from it (ChallengeKey); the
	// secret itself is never published. Without it zones get no
	// ChallengeKey and edges fall back to edge-local keys.
	Secret []byte
	// AcceptSecrets are platform secrets whose per-zone challenge keys
	// edges accept but do not sign with: a platform secret rotation in
	// progress (control/secret_rotation.go: the next secret in phase
	// accept, the previous one in phase sign). At most
	// edgeconfig.MaxChallengeAcceptKeys; only the keys derived with
	// ChallengeKey are published, in each zone's Policy.Bot.Version
	// (edgeconfig.BotConfig.SetChallengeAccept). Ignored without Secret.
	AcceptSecrets [][]byte
	// ZoneHSTS publishes the zones' hsts settings (platform control
	// publishes them unless started with -zone-hsts=false). Off, no config
	// carries edgeconfig.ZoneSettings.HSTS, which edges built before the
	// field reject (digest mismatch).
	ZoneHSTS bool
}

// WithDefaults returns a copy of p with defaults applied and host names
// canonicalised (lowercase, no trailing dot). The default Hostmaster is
// "hostmaster.<Zone>", or "hostmaster.invalid" without a platform zone.
// p itself, including its slices, is never modified.
func (p Platform) WithDefaults() Platform {
	if p.ProxiedTTL == 0 {
		p.ProxiedTTL = defaultProxiedTTL
	}
	if p.CDNLoopToken == "" {
		p.CDNLoopToken = defaultCDNLoopToken
	}
	p.Zone = canonName(p.Zone)
	p.Hostmaster = canonName(p.Hostmaster)
	if p.Hostmaster == "" {
		if p.Zone != "" {
			p.Hostmaster = "hostmaster." + p.Zone
		} else {
			p.Hostmaster = "hostmaster.invalid"
		}
	}
	if p.Nameservers != nil {
		ns := make([]Nameserver, len(p.Nameservers))
		for i, n := range p.Nameservers {
			ns[i] = Nameserver{Host: canonName(n.Host), Addrs: n.Addrs}
		}
		p.Nameservers = ns
	}
	return p
}

// Input is the complete desired state to compile.
type Input struct {
	Epoch      string    // store identity
	Rev        model.Rev // store revision the input was read at
	Now        time.Time // the only clock the compiler uses (challenge and tunnel secret expiry, Generated)
	Platform   Platform
	Zones      []*model.Zone
	Records    []*model.Record
	Routes     []*model.Route
	Pools      []*model.Pool
	Certs      []*model.Certificate
	Challenges []*model.Challenge

	// Security, cache, access and tunnel features (policy.go, cache.go,
	// access.go, tunnel.go). Objects of unknown zones are ignored.
	Rulesets      []*model.Ruleset
	Lists         []*model.List
	AccessConfigs []*model.AccessConfig
	ServiceTokens []*model.ServiceToken
	Tunnels       []*model.Tunnel
	PurgeStates   []*model.PurgeState
	// PurgeBudget bounds the purges of all zones together
	// (model.PrunePurgeStates); zero means model.DefaultPurgeBudget().
	PurgeBudget model.PurgeBudget
}

// Compile builds the edge configuration for in.
//
// Every zone is compiled regardless of its status. Records, routes,
// certificates, challenges and per-zone feature objects whose zone is not in
// in.Zones are ignored. Only pools referenced by a compiled route, lists
// referenced by a compiled rule and managed rulesets some zone executes are
// included; every tunnel is. Nil entries in the input slices are skipped.
func Compile(in *Input) (*edgeconfig.Config, error) {
	if in == nil {
		return nil, errors.New("compile: nil input")
	}
	p := in.Platform.WithDefaults()
	edgeAddrs, err := compileEdgeAddrs(p.EdgeAddrs)
	if err != nil {
		return nil, err
	}
	zones, err := sortedZones(in.Zones, p.Zone)
	if err != nil {
		return nil, err
	}
	pools, err := indexPools(in.Pools)
	if err != nil {
		return nil, err
	}
	known := make(map[string]bool, len(zones))
	for _, z := range zones {
		known[z.ID] = true
	}
	feats, err := newFeatures(in, known)
	if err != nil {
		return nil, err
	}
	compiledZones, compiledPools, err := compileZones(in, p, zones, pools, known, feats)
	if err != nil {
		return nil, err
	}
	cfg := &edgeconfig.Config{
		Epoch:     in.Epoch,
		Rev:       uint64(in.Rev),
		Generated: in.Now,
		Platform: edgeconfig.Platform{
			EdgeAddrs:    edgeAddrs,
			ProxiedTTL:   p.ProxiedTTL,
			CDNLoopToken: p.CDNLoopToken,
		},
		Zones:          compiledZones,
		Pools:          compiledPools,
		Certs:          compileCerts(in.Certs, known),
		HTTPChallenges: compileHTTPChallenges(in.Challenges, known, in.Now),
	}
	if err := feats.finish(cfg, in.Now); err != nil {
		return nil, err
	}
	cfg.Schema = edgeconfig.RequiredSchema(cfg)
	cfg.Digest = edgeconfig.ComputeDigest(cfg)
	return cfg, nil
}

// compileZones compiles every customer zone and the platform zone (if any)
// and returns them sorted by name, with the pools they need sorted by ID.
// Proxied CNAMEs are followed through the records of all zones.
func compileZones(in *Input, p Platform, zones []*model.Zone, pools map[string]*model.Pool, known map[string]bool, feats *features) ([]edgeconfig.Zone, []edgeconfig.Pool, error) {
	records := groupByZone(in.Records, known, func(r *model.Record) string { return r.ZoneID })
	routes := groupByZone(in.Routes, known, func(r *model.Route) string { return r.ZoneID })
	challenges := groupByZone(in.Challenges, known, func(c *model.Challenge) string { return c.ZoneID })
	var all []*model.Record
	for _, z := range zones {
		all = append(all, records[z.ID]...)
	}
	index := newAddrIndex(all)

	out := make([]edgeconfig.Zone, 0, len(zones)+1)
	compiledPools := make(map[string]edgeconfig.Pool)
	for _, z := range zones {
		zc := &zoneCompiler{
			platform:   p,
			zone:       z,
			records:    records[z.ID],
			routes:     routes[z.ID],
			pools:      pools,
			challenges: challenges[z.ID],
			now:        in.Now,
			index:      index,
			features:   feats.forZone(z.ID),
		}
		cz, zpools, err := zc.compile()
		if err != nil {
			return nil, nil, err
		}
		feats.record(zc)
		out = append(out, cz)
		maps.Copy(compiledPools, zpools)
	}
	if p.Zone != "" {
		pz, err := compilePlatformZone(p)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, pz)
	}
	slices.SortFunc(out, func(a, b edgeconfig.Zone) int { return strings.Compare(a.Name, b.Name) })
	return out, sortedPools(compiledPools), nil
}

// CompileZone is the per-zone dry run used by the control plane inside write
// transactions. pools must contain every pool referenced by the zone's
// routes. It returns the compiled zone and the pools it needs (explicitly
// referenced plus implicit pools of proxied names), sorted by ID.
//
// Only records, routes and challenges whose ZoneID is z.ID are compiled into
// the zone; others are ignored, except that proxied CNAMEs are followed
// through records of any zone in recs. Passing the zone's own records gives a
// cheap check in which targets in other zones stay hostnames; passing every
// zone's records yields exactly the zone and pools Compile would produce,
// including cross-zone CNAME loop detection.
//
// CompileZone compiles the zone without feature objects: the policy holds
// only the rules the zone settings imply, and tunnel references are not
// checked. Use CompileZoneWith to include them.
func CompileZone(p Platform, z *model.Zone, recs []*model.Record, routes []*model.Route, pools map[string]*model.Pool, chs []*model.Challenge, now time.Time) (edgeconfig.Zone, []edgeconfig.Pool, error) {
	return CompileZoneWith(p, z, recs, routes, pools, chs, now, ZoneFeatures{})
}

// CompileZoneWith is CompileZone with the zone's feature objects (rulesets,
// access configuration, service tokens, purge state), the kinds of the
// existing lists and the existing tunnels. Feature objects of other zones
// are ignored. With f it yields exactly the zone Compile would produce from
// the same objects.
func CompileZoneWith(p Platform, z *model.Zone, recs []*model.Record, routes []*model.Route, pools map[string]*model.Pool, chs []*model.Challenge, now time.Time, f ZoneFeatures) (edgeconfig.Zone, []edgeconfig.Pool, error) {
	if z == nil {
		return edgeconfig.Zone{}, nil, errors.New("compile: nil zone")
	}
	own := map[string]bool{z.ID: true}
	zc := &zoneCompiler{
		platform:   p.WithDefaults(),
		zone:       z,
		records:    groupByZone(recs, own, func(r *model.Record) string { return r.ZoneID })[z.ID],
		routes:     groupByZone(routes, own, func(r *model.Route) string { return r.ZoneID })[z.ID],
		pools:      pools,
		challenges: groupByZone(chs, own, func(c *model.Challenge) string { return c.ZoneID })[z.ID],
		now:        now,
		index:      newAddrIndex(recs),
		features:   f,
	}
	cz, zpools, err := zc.compile()
	if err != nil {
		return edgeconfig.Zone{}, nil, err
	}
	return cz, sortedPools(zpools), nil
}

// sortedZones drops nil zones, rejects duplicate names (including a clash
// with the platform zone) and returns the zones sorted by name.
func sortedZones(zones []*model.Zone, platformZone string) ([]*model.Zone, error) {
	out := make([]*model.Zone, 0, len(zones))
	for _, z := range zones {
		if z != nil {
			out = append(out, z)
		}
	}
	slices.SortFunc(out, func(a, b *model.Zone) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	for i, z := range out {
		if platformZone != "" && z.Name == platformZone {
			return nil, fmt.Errorf("compile: zone %s (%s) has the same name as the platform zone", z.Name, z.ID)
		}
		if i > 0 && out[i-1].Name == z.Name {
			return nil, fmt.Errorf("compile: duplicate zone %s (%s and %s)", z.Name, out[i-1].ID, z.ID)
		}
	}
	return out, nil
}

// indexPools maps pool IDs to pools, rejecting duplicate IDs.
func indexPools(pools []*model.Pool) (map[string]*model.Pool, error) {
	out := make(map[string]*model.Pool, len(pools))
	for _, p := range pools {
		if p == nil {
			continue
		}
		if _, dup := out[p.ID]; dup {
			return nil, fmt.Errorf("compile: duplicate pool ID %q", p.ID)
		}
		out[p.ID] = p
	}
	return out, nil
}

// groupByZone groups non-nil items by zone ID, keeping only known zones.
// Items keep their input order; compilation sorts what it emits.
func groupByZone[T any](items []*T, known map[string]bool, zoneID func(*T) string) map[string][]*T {
	out := make(map[string][]*T)
	for _, it := range items {
		if it == nil {
			continue
		}
		if id := zoneID(it); known[id] {
			out[id] = append(out[id], it)
		}
	}
	return out
}

// compileEdgeAddrs validates and canonicalises the edge addresses and sorts
// them by IP (then NodeID, Region, Weight).
func compileEdgeAddrs(addrs []edgeconfig.EdgeAddr) ([]edgeconfig.EdgeAddr, error) {
	type parsed struct {
		ip   netip.Addr
		addr edgeconfig.EdgeAddr
	}
	ps := make([]parsed, 0, len(addrs))
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("compile: platform edge address %q is not an IP address", a.IP)
		}
		ip = ip.Unmap()
		a.IP = ip.String()
		ps = append(ps, parsed{ip: ip, addr: a})
	}
	slices.SortFunc(ps, func(x, y parsed) int {
		if c := x.ip.Compare(y.ip); c != 0 {
			return c
		}
		if c := strings.Compare(x.addr.NodeID, y.addr.NodeID); c != 0 {
			return c
		}
		if c := strings.Compare(x.addr.Region, y.addr.Region); c != 0 {
			return c
		}
		return x.addr.Weight - y.addr.Weight
	})
	out := make([]edgeconfig.EdgeAddr, len(ps))
	for i, p := range ps {
		out[i] = p.addr
	}
	return out, nil
}

// compileCerts returns the servable certificates of known zones: status
// active or expired with both chain and key present, sorted by ID.
func compileCerts(certs []*model.Certificate, known map[string]bool) []edgeconfig.Cert {
	out := make([]edgeconfig.Cert, 0, len(certs))
	for _, c := range certs {
		if c == nil || !known[c.ZoneID] || c.ChainPEM == "" || c.KeyPEM == "" {
			continue
		}
		if c.Status != model.CertActive && c.Status != model.CertExpired {
			continue
		}
		priority := 1
		if c.Source == model.CertUploaded {
			priority = 2
		}
		out = append(out, edgeconfig.Cert{
			ID:        c.ID,
			ZoneID:    c.ZoneID,
			Hostnames: slices.Clone(c.Hostnames),
			ChainPEM:  c.ChainPEM,
			KeyPEM:    c.KeyPEM,
			NotBefore: c.NotBefore,
			NotAfter:  c.NotAfter,
			Priority:  priority,
		})
	}
	slices.SortFunc(out, func(a, b edgeconfig.Cert) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// compileHTTPChallenges returns the unexpired http-01 challenges of known
// zones, sorted by Host, then Token. It returns nil when there are none.
func compileHTTPChallenges(chs []*model.Challenge, known map[string]bool, now time.Time) []edgeconfig.HTTPChallenge {
	var out []edgeconfig.HTTPChallenge
	for _, c := range chs {
		if c == nil || c.Type != challengeHTTP01 || !known[c.ZoneID] || !live(c, now) {
			continue
		}
		out = append(out, edgeconfig.HTTPChallenge{Host: c.Name, Token: c.Token, KeyAuth: c.Value})
	}
	slices.SortFunc(out, func(a, b edgeconfig.HTTPChallenge) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := strings.Compare(a.Token, b.Token); c != 0 {
			return c
		}
		return strings.Compare(a.KeyAuth, b.KeyAuth)
	})
	return slices.Compact(out)
}

// canonName lowercases s and strips surrounding space and one trailing dot.
func canonName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
