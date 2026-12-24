package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Limits enforced at Build (see docs/ARCHITECTURE.md §10). Exceeding one is a
// per-item problem: the excess is dropped with a warning.
const (
	maxPoolOrigins  = 64
	maxRoutePools   = 5
	maxOriginWeight = 1000
	maxCertSANs     = 50
	maxPathPrefix   = 1024
	maxWarnings     = 1000
)

type sslMode int

const (
	sslOff sslMode = iota
	sslFlexible
	sslFull
	sslStrict
)

func parseSSLMode(s string) (sslMode, bool) {
	switch s {
	case "off":
		return sslOff, true
	case "flexible":
		return sslFlexible, true
	case "full":
		return sslFull, true
	case "strict":
		return sslStrict, true
	}
	return sslFull, false
}

type strategy int

const (
	stratRoundRobin strategy = iota
	stratRandom
	stratIPHash
	stratLeastRequests
)

func parseStrategy(s string) (strategy, bool) {
	switch s {
	case "round_robin", "":
		return stratRoundRobin, s != ""
	case "random":
		return stratRandom, true
	case "ip_hash":
		return stratIPHash, true
	case "least_requests":
		return stratLeastRequests, true
	}
	return stratRoundRobin, false
}

// View is the immutable HTTP(S) edge state for one config snapshot. Its only
// mutable parts are per-pool round-robin state (behind a small mutex) and
// runtime counters (atomics).
type View struct {
	rt        *Runtime
	rev       uint64
	loopToken string

	zones      map[string]*zoneView // by canonical name
	hosts      map[string]*hostView // by host entry name (exact or "*.parent")
	wildHosts  map[string]*hostView // "*.parent" entries by parent
	certExact  map[string][]*certEntry
	certWild   map[string][]*certEntry // "*.parent" SANs by parent
	challenges map[string]string       // host + "\x00" + token -> key authorization
	pools      map[string]*poolView
	poolCAs    map[string]originCA // by pool ID (originca.go)

	warnings []string

	fwd     *forwarder
	handler http.Handler

	stats counters // requests that started on this snapshot
}

type zoneView struct {
	id       string
	name     string
	mode     sslMode
	settings edgeconfig.ZoneSettings
	tls      *tls.Config
	// hsts is the zone's Strict-Transport-Security value (hsts.go); ""
	// means no policy: the header of its responses is left alone.
	hsts string
	// tooOld: the zone's HTTP(S) service needs something this build does not
	// implement (edgeconfig.Unmet), so Ingress answers its requests 503
	// edge_too_old.
	tooOld bool

	// mTLS: set when the zone has usable Access.ClientCAs. tls then
	// requests (and verifies, if given) client certificates and carries
	// zone-bound session ticket keys, rotated by GetConfigForClient.
	mtls     bool
	caDigest [32]byte     // sha256 over the CA certificates (DER)
	ticketEp atomic.Int64 // rotation period of the installed ticket keys
}

type hostView struct {
	name   string // exact or "*.parent"
	zone   *zoneView
	routes []*routeView
	byID   map[string]*routeView
}

type routeView struct {
	id         string
	prefix     string // normalised: "/" or without trailing slash
	pools      []string
	hostHeader string
}

type certEntry struct {
	id        string
	cert      *tls.Certificate
	priority  int
	notBefore time.Time
	notAfter  time.Time
}

type poolView struct {
	id         string
	strategy   strategy
	minHealthy int
	outlier    edgeconfig.Outlier
	origins    []*originView
	ca         originCA // origin CA bundle (originca.go); zero = process-wide roots

	rrMu      sync.Mutex
	rrCurrent []int // smooth weighted round robin state, by origin index
}

type originView struct {
	idx      int
	key      string
	address  string
	port     uint16
	weight   int
	tunnelID string
	http     string // host:port for http
	https    string // host:port for https
	inflight *atomic.Int64
}

func (o *originView) hostport(scheme string) string {
	if scheme == "https" {
		return o.https
	}
	return o.http
}

// Build validates and indexes cfg into a View. Structural problems
// (duplicate zones, hosts, pools or origin keys) return an error; per-item
// content problems (a corrupt certificate, a bad route) are skipped and
// reported by Warnings.
func (rt *Runtime) Build(cfg *edgeconfig.Config) (*View, error) {
	if cfg == nil {
		return nil, errors.New("proxy: nil config")
	}
	v := &View{
		rt:         rt,
		rev:        cfg.Rev,
		loopToken:  strings.TrimSpace(cfg.Platform.CDNLoopToken),
		zones:      make(map[string]*zoneView, len(cfg.Zones)),
		hosts:      make(map[string]*hostView),
		wildHosts:  make(map[string]*hostView),
		certExact:  make(map[string][]*certEntry),
		certWild:   make(map[string][]*certEntry),
		challenges: make(map[string]string, len(cfg.HTTPChallenges)),
		pools:      make(map[string]*poolView, len(cfg.Pools)),
	}
	if err := v.buildZones(cfg.Zones); err != nil {
		return nil, err
	}
	v.buildOriginCAs(cfg.Pools) // originca.go
	keep, err := v.buildPools(cfg.Pools)
	if err != nil {
		return nil, err
	}
	if err := v.buildHosts(cfg.Zones); err != nil {
		return nil, err
	}
	v.buildCerts(cfg.Certs)
	v.buildChallenges(cfg.HTTPChallenges)

	v.fwd = newForwarder(v)
	v.handler = v.Ingress(v.Router(v.fwd))
	rt.pruneCounters(keep)
	return v, nil
}

// Warnings returns the per-item problems found by Build.
func (v *View) Warnings() []string { return slices.Clone(v.warnings) }

// Handler returns Ingress(Router(Forwarder())), built once per View.
func (v *View) Handler() http.Handler { return v.handler }

// Forwarder returns the dispatch stage.
func (v *View) Forwarder() http.Handler { return v.fwd }

func (v *View) warnf(format string, args ...any) {
	if len(v.warnings) < maxWarnings {
		v.warnings = append(v.warnings, fmt.Sprintf(format, args...))
	} else if len(v.warnings) == maxWarnings {
		v.warnings = append(v.warnings, "further warnings suppressed")
	}
}

// maxTooOldWarnings bounds the zones named because they need something this
// build does not have. There can be thousands, and other problems need room;
// the rest are counted.
const maxTooOldWarnings = 8

func (v *View) buildZones(zones []edgeconfig.Zone) error {
	tooOld := 0
	for i := range zones {
		z := &zones[i]
		name := canonName(z.Name)
		if !validName(name) {
			return fmt.Errorf("proxy: zone %d (%q): invalid name", i, z.Name)
		}
		if _, dup := v.zones[name]; dup {
			return fmt.Errorf("proxy: duplicate zone %q", name)
		}
		mode, ok := parseSSLMode(z.Settings.SSLMode)
		if !ok {
			v.warnf("zone %s: unknown ssl_mode %q, using full", name, z.Settings.SSLMode)
		}
		minVer := uint16(tls.VersionTLS12)
		switch z.Settings.MinTLSVersion {
		case "1.3":
			minVer = tls.VersionTLS13
		case "1.2", "":
		default:
			v.warnf("zone %s: unknown min_tls_version %q, using 1.2", name, z.Settings.MinTLSVersion)
		}
		zv := &zoneView{id: z.ID, name: name, mode: mode, settings: z.Settings}
		if needs, _ := edgeconfig.Unmet(z); len(needs) > 0 {
			zv.tooOld = true
			if tooOld++; tooOld <= maxTooOldWarnings {
				for i, n := range needs {
					needs[i] = strconv.Quote(n)
				}
				v.warnf("zone %s needs %s, which this edge does not have: its requests are answered 503 %s; upgrade this edge",
					name, strings.Join(needs, ", "), reqctx.ErrEdgeTooOld)
			}
		}
		zv.hsts = v.hstsValue(name, z.Settings.HSTS) // hsts.go
		zv.tls = &tls.Config{
			MinVersion:     minVer,
			NextProtos:     []string{"h2", "http/1.1"},
			GetCertificate: v.getCertificate,
		}
		if z.Access != nil && strings.TrimSpace(z.Access.ClientCAs) != "" {
			v.enableMTLS(zv, z.Access.ClientCAs)
		}
		v.zones[name] = zv
	}
	if n := tooOld - maxTooOldWarnings; n > 0 {
		v.warnf("%d more zone(s) need something this edge does not have: their requests are answered 503 %s; upgrade this edge",
			n, reqctx.ErrEdgeTooOld)
	}
	return nil
}

// zoneFor returns the zone with the longest suffix match for name.
func (v *View) zoneFor(name string) *zoneView {
	for n := name; n != ""; n = parentName(n) {
		if z := v.zones[n]; z != nil {
			return z
		}
	}
	return nil
}

func (v *View) buildPools(pools []edgeconfig.Pool) (map[string]struct{}, error) {
	keep := make(map[string]struct{})
	for i := range pools {
		p := &pools[i]
		if p.ID == "" {
			return nil, fmt.Errorf("proxy: pool %d has an empty ID", i)
		}
		if _, dup := v.pools[p.ID]; dup {
			return nil, fmt.Errorf("proxy: duplicate pool %q", p.ID)
		}
		strat, ok := parseStrategy(p.Strategy)
		if !ok {
			v.warnf("pool %s: unknown strategy %q, using round_robin", p.ID, p.Strategy)
		}
		pv := &poolView{id: p.ID, strategy: strat, minHealthy: max(p.MinHealthy, 1), outlier: p.Outlier}
		pv.ca = v.poolCAs[p.ID]
		origins := p.Origins
		if len(origins) > maxPoolOrigins {
			v.warnf("pool %s: %d origins exceed the limit of %d; extra origins ignored", p.ID, len(origins), maxPoolOrigins)
			origins = origins[:maxPoolOrigins]
		}
		seen := make(map[string]bool, len(origins))
		for _, o := range origins {
			key := o.Key
			if key == "" {
				key = p.ID + "/" + o.Name
			}
			if seen[key] {
				return nil, fmt.Errorf("proxy: pool %s: duplicate origin key %q", p.ID, key)
			}
			seen[key] = true
			ov, err := newOriginView(key, o)
			if err != nil {
				v.warnf("pool %s: origin %s skipped: %v", p.ID, key, err)
				continue
			}
			ov.idx = len(pv.origins)
			ov.inflight = v.rt.counter(key)
			keep[key] = struct{}{}
			pv.origins = append(pv.origins, ov)
		}
		pv.rrCurrent = make([]int, len(pv.origins))
		v.pools[p.ID] = pv
	}
	return keep, nil
}

func newOriginView(key string, o edgeconfig.Origin) (*originView, error) {
	ov := &originView{key: key, address: strings.TrimSpace(o.Address), port: o.Port, weight: o.Weight}
	if ov.weight < 1 {
		ov.weight = 1
	} else if ov.weight > maxOriginWeight {
		ov.weight = maxOriginWeight
	}
	if id, ok := strings.CutPrefix(ov.address, "tunnel:"); ok {
		if id == "" {
			return nil, errors.New("tunnel reference without an ID")
		}
		ov.tunnelID = id
		return ov, nil
	}
	addr := strings.TrimSuffix(strings.Trim(ov.address, "[]"), ".")
	if addr == "" || len(addr) > maxNameLen || strings.ContainsAny(addr, "/ ?#@") {
		return nil, fmt.Errorf("invalid address %q", o.Address)
	}
	if !isIP(addr) && strings.Contains(addr, ":") {
		return nil, fmt.Errorf("invalid address %q", o.Address)
	}
	ov.address = addr
	p80, p443 := "80", "443"
	if o.Port != 0 {
		p80 = strconv.Itoa(int(o.Port))
		p443 = p80
	}
	ov.http = net.JoinHostPort(addr, p80)
	ov.https = net.JoinHostPort(addr, p443)
	return ov, nil
}

func (v *View) buildHosts(zones []edgeconfig.Zone) error {
	for i := range zones {
		z := &zones[i]
		zv := v.zones[canonName(z.Name)]
		for _, h := range z.Hosts {
			name := canonName(h.Name)
			parent, wild := validWildcard(name)
			switch {
			case wild:
				if !inZone(parent, zv.name) {
					v.warnf("host %s skipped: not in zone %s", name, zv.name)
					continue
				}
			case validName(name):
				if !inZone(name, zv.name) {
					v.warnf("host %s skipped: not in zone %s", name, zv.name)
					continue
				}
			default:
				v.warnf("zone %s: host %q skipped: invalid name", zv.name, h.Name)
				continue
			}
			if prev, dup := v.hosts[name]; dup {
				return fmt.Errorf("proxy: duplicate host %q (zones %s and %s)", name, prev.zone.name, zv.name)
			}
			hv := &hostView{name: name, zone: zv, byID: make(map[string]*routeView, len(h.Routes))}
			for _, r := range h.Routes {
				rv, ok := v.buildRoute(name, r)
				if !ok {
					continue
				}
				if _, dup := hv.byID[rv.id]; dup {
					v.warnf("host %s: duplicate route %q skipped", name, rv.id)
					continue
				}
				hv.byID[rv.id] = rv
				hv.routes = append(hv.routes, rv)
			}
			v.hosts[name] = hv
			if wild {
				v.wildHosts[parent] = hv
			}
		}
	}
	return nil
}

func (v *View) buildRoute(host string, r edgeconfig.Route) (*routeView, bool) {
	prefix := r.PathPrefix
	if prefix == "" {
		prefix = "/"
	}
	if prefix[0] != '/' || len(prefix) > maxPathPrefix {
		v.warnf("host %s: route %q skipped: invalid path prefix %q", host, r.ID, r.PathPrefix)
		return nil, false
	}
	if len(prefix) > 1 {
		prefix = strings.TrimRight(prefix, "/")
		if prefix == "" {
			prefix = "/"
		}
	}
	rv := &routeView{id: r.ID, prefix: prefix, hostHeader: strings.TrimSpace(r.HostHeader)}
	for _, pid := range r.Pools {
		if v.pools[pid] == nil {
			v.warnf("host %s: route %q: unknown pool %q ignored", host, r.ID, pid)
			continue
		}
		if slices.Contains(rv.pools, pid) {
			continue
		}
		if len(rv.pools) == maxRoutePools {
			v.warnf("host %s: route %q: more than %d pools; extra pools ignored", host, r.ID, maxRoutePools)
			break
		}
		rv.pools = append(rv.pools, pid)
	}
	rv.pools = slices.Clip(rv.pools)
	return rv, true
}

// lookupHost finds the host entry for a normalised host: exact, then the
// wildcard of its parent.
func (v *View) lookupHost(host string) *hostView {
	if host == "" || strings.IndexByte(host, '*') >= 0 {
		return nil
	}
	if hv := v.hosts[host]; hv != nil {
		return hv
	}
	if p := parentName(host); p != "" {
		return v.wildHosts[p]
	}
	return nil
}

func (v *View) buildCerts(certs []edgeconfig.Cert) {
	for i := range certs {
		c := &certs[i]
		kp, err := tls.X509KeyPair([]byte(c.ChainPEM), []byte(c.KeyPEM))
		if err != nil {
			v.warnf("cert %s skipped: %v", c.ID, err)
			continue
		}
		if kp.Leaf == nil {
			leaf, err := x509.ParseCertificate(kp.Certificate[0])
			if err != nil {
				v.warnf("cert %s skipped: %v", c.ID, err)
				continue
			}
			kp.Leaf = leaf
		}
		sans := kp.Leaf.DNSNames
		if len(sans) == 0 {
			v.warnf("cert %s skipped: no DNS names", c.ID)
			continue
		}
		if len(sans) > maxCertSANs {
			v.warnf("cert %s skipped: %d DNS names exceed the limit of %d", c.ID, len(sans), maxCertSANs)
			continue
		}
		e := &certEntry{
			id:        c.ID,
			cert:      &kp,
			priority:  c.Priority,
			notBefore: kp.Leaf.NotBefore,
			notAfter:  kp.Leaf.NotAfter,
		}
		seen := make(map[string]bool, len(sans))
		for _, san := range sans {
			name := canonName(san)
			if seen[name] {
				continue
			}
			seen[name] = true
			if parent, ok := validWildcard(name); ok {
				v.certWild[parent] = append(v.certWild[parent], e)
			} else if validName(name) {
				v.certExact[name] = append(v.certExact[name], e)
			}
		}
	}
	for _, m := range []map[string][]*certEntry{v.certExact, v.certWild} {
		for _, list := range m {
			slices.SortStableFunc(list, func(a, b *certEntry) int {
				if a.priority != b.priority {
					return b.priority - a.priority
				}
				if c := b.notAfter.Compare(a.notAfter); c != 0 {
					return c
				}
				return strings.Compare(a.id, b.id)
			})
		}
	}
}

func (v *View) buildChallenges(chs []edgeconfig.HTTPChallenge) {
	for _, c := range chs {
		host := canonName(c.Host)
		if host == "" || c.Token == "" || strings.Contains(c.Token, "/") {
			v.warnf("http challenge for %q skipped: empty host or invalid token", c.Host)
			continue
		}
		v.challenges[host+"\x00"+c.Token] = c.KeyAuth
	}
}
