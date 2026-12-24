package edge

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
	"github.com/Praximations/cloudflare/internal/edge/health"
	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Module names, used to prefix warnings and in reports.
const (
	modProxy    = "proxy"
	modSecurity = "security"
	modCache    = "cache"
	modDNS      = "dns"
	modHealth   = "health"
)

const (
	// maxGenWarnings bounds the flattened warnings a generation keeps for
	// /status and /debug/config (each module but health bounds its own list
	// too).
	maxGenWarnings = 200
	// maxCertGroups bounds the distinct per-name certificate groups kept for
	// the expiry alarms (names sharing the same candidates share a group).
	maxCertGroups = 100_000
)

// runtimes are the long-lived module runtimes views are built from.
type runtimes struct {
	proxy *proxy.Runtime
	sec   *security.Runtime
	cache *cache.Runtime
}

// generation is one loaded config: every module view, built once, and the
// composed HTTP handler. Immutable after buildGeneration returns.
type generation struct {
	cfg     *edgeconfig.Config
	ver     configsync.Version
	proxy   *proxy.View
	sec     *security.View
	cache   *cache.View
	dns     *dnsserver.View
	handler http.Handler

	// modWarnings are the per-module Build warnings; warnings is the
	// flattened, bounded list ("module: text"); nWarnings counts them all.
	modWarnings map[string][]string
	warnings    []string
	nWarnings   int

	// unmet and ignored are Status.UnmetRequirements and
	// Status.IgnoredSettings while the generation is live.
	unmet, ignored []string

	// certs are the proxy's certificate candidates per server name
	// (deduplicated): what the expiry alarms judge.
	certs []certGroup
}

// certGroup is the certificate candidates of one or more server names.
type certGroup struct {
	order   []proxy.CertCandidate // handshake order
	byStart []proxy.CertCandidate // the same, by NotBefore ascending
}

// buildGeneration verifies nothing (see Edge.Load): it builds every module
// view of cfg and composes the handler. Any Build error rejects the whole
// config. The pure builds run first so that a rejected config leaves no
// trace in the runtimes' state (security's rate-limit tables are pruned by
// its Build, which therefore runs last). A panic in a Build (a module bug)
// rejects the config too.
func buildGeneration(rts runtimes, cfg *edgeconfig.Config, chaos func(*edgeconfig.Config, http.Handler) http.Handler) (g *generation, err error) {
	if cfg == nil {
		return nil, errors.New("edge: nil config")
	}
	defer func() {
		if p := recover(); p != nil {
			g, err = nil, fmt.Errorf("edge: building the config panicked: %v", p)
		}
	}()
	g = &generation{cfg: cfg, ver: configsync.Of(cfg), modWarnings: map[string][]string{}}
	if g.dns, err = dnsserver.Build(cfg); err != nil {
		return nil, err
	}
	if g.cache, err = rts.cache.Build(cfg); err != nil {
		return nil, err
	}
	if g.proxy, err = rts.proxy.Build(cfg); err != nil {
		return nil, err
	}
	if g.sec, err = rts.sec.Build(cfg); err != nil {
		return nil, err
	}

	// The chain order is fixed (see the package documentation).
	inner := g.sec.Security(g.proxy.Router(g.sec.CachePhase(g.cache.Stage(g.proxy.Forwarder()))))
	if chaos != nil {
		if h := chaos(cfg, inner); h != nil {
			inner = h
		}
	}
	g.handler = g.proxy.Ingress(inner)

	for _, m := range []struct {
		name string
		ws   []string
	}{
		{modProxy, g.proxy.Warnings()},
		{modSecurity, g.sec.Warnings()},
		{modCache, g.cache.Warnings()},
		{modDNS, g.dns.Warnings()},
		{modHealth, health.Warnings(cfg.Pools)},
	} {
		if len(m.ws) == 0 {
			continue
		}
		g.modWarnings[m.name] = m.ws
		g.nWarnings += len(m.ws)
		for _, w := range m.ws {
			if len(g.warnings) < maxGenWarnings {
				g.warnings = append(g.warnings, m.name+": "+w)
			}
		}
	}
	if g.nWarnings > len(g.warnings) {
		g.warnings = append(g.warnings, fmt.Sprintf("%d further warnings not listed", g.nWarnings-len(g.warnings)))
	}
	g.certs = certGroups(g.proxy.CertCandidates())
	g.unmet, _ = boundList(unmetRequirements(cfg), configsync.MaxListedSettings, math.MaxInt)
	g.ignored, _ = boundList(cfg.IgnoredSettings(), configsync.MaxListedSettings, math.MaxInt)
	return g, nil
}

// unmetRequirements returns what the zones of cfg need and this build does
// not implement (edgeconfig.Unmet): sorted, each name once.
func unmetRequirements(cfg *edgeconfig.Config) []string {
	names := map[string]bool{}
	for i := range cfg.Zones {
		http, dns := edgeconfig.Unmet(&cfg.Zones[i])
		for _, n := range slices.Concat(http, dns) {
			names[n] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// certGroups returns the distinct candidate lists of cands (names whose
// candidates are the same certificates in the same order share one),
// bounded by maxCertGroups.
func certGroups(cands map[string][]proxy.CertCandidate) []certGroup {
	names := slices.Sorted(maps.Keys(cands)) // deterministic under the bound
	seen := make(map[string]bool, len(names))
	var out []certGroup
	var key strings.Builder
	for _, n := range names {
		list := cands[n]
		if len(list) == 0 {
			continue
		}
		key.Reset()
		for _, c := range list {
			key.WriteString(c.ID)
			key.WriteByte(0)
		}
		if seen[key.String()] {
			continue
		}
		if len(out) == maxCertGroups {
			break
		}
		seen[key.String()] = true
		byStart := slices.Clone(list)
		slices.SortStableFunc(byStart, func(a, b proxy.CertCandidate) int { return a.NotBefore.Compare(b.NotBefore) })
		out = append(out, certGroup{order: list, byStart: byStart})
	}
	return out
}

// certAlarms judges each name's certificates as handshakes from now on
// would (proxy.View.CertCandidates): a handshake serves the first candidate
// valid at that moment, so the name stays covered from now for as long as
// the validity windows of its candidates overlap without a gap.
// "cert_expiring:<id>" when that coverage ends within the lead (inclusive:
// a lead of 90 minutes alarms at 90 minutes before), naming the
// certificate whose expiry ends it (renewing it, or adding one that takes
// over, clears the alarm). The lead is the larger of warn and frac of that
// certificate's validity period, the latter capped at fracMax (see
// certLead). Without a candidate valid now, the first one is
// served as a last resort, outside its validity window:
// "cert_expired:<id>" (expired, or not valid yet). Certificates no
// handshake would serve (superseded renewals, ones the proxy skipped)
// raise nothing; the skipped ones are load warnings.
func certAlarms(groups []certGroup, now time.Time, warn time.Duration, frac float64, fracMax time.Duration) []string {
	var out []string
	for _, g := range groups {
		served := -1
		for i := range g.order {
			if !now.Before(g.order[i].NotBefore) && !now.After(g.order[i].NotAfter) {
				served = i
				break
			}
		}
		if served < 0 {
			out = append(out, AlarmCertExpiredPrefix+clip(g.order[0].ID, maxAlarmIDLen))
			continue
		}
		if last := coverageEnd(g.byStart, g.order[served]); last.NotAfter.Sub(now) <= certLead(last, warn, frac, fracMax) {
			out = append(out, AlarmCertExpiringPrefix+clip(last.ID, maxAlarmIDLen))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// certLead returns how long before c expires its expiry alarm starts:
// max(warn, min(frac*(c.NotAfter-c.NotBefore), fracMax)), with the share
// bounded by the validity itself (frac in [0, 1]; a validity too long for
// a Duration saturates, and a negative one counts as none) and by fracMax
// (none if fracMax <= 0).
func certLead(c proxy.CertCandidate, warn time.Duration, frac float64, fracMax time.Duration) time.Duration {
	validity := c.NotAfter.Sub(c.NotBefore)
	if frac <= 0 || validity <= 0 {
		return warn
	}
	share := validity
	if frac < 1 {
		share = time.Duration(float64(validity) * frac) // < validity: no overflow
	}
	if fracMax > 0 {
		share = min(share, fracMax)
	}
	return max(warn, share)
}

// coverageEnd returns the candidate whose expiry ends the coverage that
// starts with from (valid now): candidates valid from before the coverage
// ends to after it extend it. byStart is sorted by NotBefore.
func coverageEnd(byStart []proxy.CertCandidate, from proxy.CertCandidate) proxy.CertCandidate {
	last := from
	for _, c := range byStart {
		if c.NotBefore.After(last.NotAfter) {
			break // a gap: later candidates start even later
		}
		if c.NotAfter.After(last.NotAfter) {
			last = c
		}
	}
	return last
}

// checkSchema rejects configs of a schema this build does not support. The
// wire decoder checks it too; Load checks again for configs built in
// process (defence in depth).
func checkSchema(cfg *edgeconfig.Config) error {
	if cfg.Schema < edgeconfig.MinSchema || cfg.Schema > edgeconfig.SchemaVersion {
		return &edgeconfig.SchemaError{Got: cfg.Schema}
	}
	return nil
}

// ---- check-config ----------------------------------------------------------------

// Report is the result of CheckConfig: what a dry load found.
type Report struct {
	Epoch  string `json:"epoch"`
	Rev    uint64 `json:"rev"`
	Digest string `json:"digest"`
	Schema int    `json:"schema"`
	// SignatureKeyIDs lists the key IDs of the config's signatures.
	SignatureKeyIDs []string `json:"signature_key_ids,omitempty"`
	// Verified is true when signatures were checked against trusted keys
	// (false when no keys were given: verification disabled).
	Verified bool `json:"verified"`
	// Sections counts the config's sections (zones, records, pools, …).
	Sections map[string]int `json:"sections"`
	// Warnings are the per-module degradations (module -> warnings); they do
	// not reject a config but raise the "load_warnings" alarm on an edge.
	Warnings map[string][]string `json:"warnings,omitempty"`
	// IgnoredSettings are the settings the config's digest covers and this
	// build does not know (edgeconfig.Config.IgnoredSettings): an edge
	// ignores them, without an alarm.
	IgnoredSettings []string `json:"ignored_settings,omitempty"`
	// UnmetRequirements is what zones of the config need and this build does
	// not implement, once the config is verified. An edge answers those
	// zones' DNS queries REFUSED for a name that starts with "dns:"
	// (edgeconfig.RequiresDNS), and their requests 503 edge_too_old for any
	// other.
	UnmetRequirements []string `json:"unmet_requirements,omitempty"`
}

// CheckConfig dry-loads cfg as an edge would, with fresh module runtimes and
// no listeners: schema and signature verification with keys (empty keys
// disable signature checks), then every module view is built. It returns the
// per-module warnings and section counts, and an error when an edge would
// reject the config (the Report is filled as far as the check got). Used by
// `platform check-config`.
func CheckConfig(cfg *edgeconfig.Config, keys edgeconfig.Keys) (Report, error) {
	if cfg == nil {
		return Report{}, errors.New("edge: nil config")
	}
	rep := Report{
		Epoch: boundVersion(configsync.Of(cfg)).Epoch, Rev: cfg.Rev, Digest: cfg.Digest, Schema: cfg.Schema,
		SignatureKeyIDs: signatureKeyIDs(cfg),
		Sections:        sectionCounts(cfg),
		IgnoredSettings: cfg.IgnoredSettings(),
	}
	if err := checkSchema(cfg); err != nil {
		return rep, err
	}
	if err := checkEpoch(cfg); err != nil {
		return rep, err
	}
	if err := edgeconfig.Verify(cfg, keys); err != nil {
		return rep, err
	}
	rep.Verified = len(keys) > 0
	rep.UnmetRequirements = unmetRequirements(cfg)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rts := runtimes{
		proxy: proxy.NewRuntime(proxy.Options{Logger: log}),
		sec:   security.NewRuntime(security.Options{Logger: log}),
		cache: cache.NewRuntime(cache.Options{Logger: log}),
	}
	g, err := buildGeneration(rts, cfg, nil)
	if err != nil {
		return rep, err
	}
	if len(g.modWarnings) > 0 {
		rep.Warnings = g.modWarnings
	}
	return rep, nil
}

// signatureKeyIDs returns the key IDs of cfg's signatures (bounded, sorted).
func signatureKeyIDs(cfg *edgeconfig.Config) []string {
	var ids []string
	for i, s := range cfg.Signatures {
		if i == edgeconfig.MaxSignatures {
			break
		}
		ids = append(ids, clip(s.KeyID, 64))
	}
	slices.Sort(ids)
	return ids
}

// sectionCounts counts what cfg carries, for check-config and /debug/config.
func sectionCounts(cfg *edgeconfig.Config) map[string]int {
	n := map[string]int{
		"zones":            len(cfg.Zones),
		"pools":            len(cfg.Pools),
		"certs":            len(cfg.Certs),
		"http_challenges":  len(cfg.HTTPChallenges),
		"lists":            len(cfg.Lists),
		"managed_rulesets": len(cfg.ManagedRulesets),
		"tunnels":          len(cfg.Tunnels),
		"edge_addrs":       len(cfg.Platform.EdgeAddrs),
	}
	for i := range cfg.Zones {
		z := &cfg.Zones[i]
		n["records"] += len(z.Records)
		n["proxied_names"] += len(z.Proxied)
		n["hosts"] += len(z.Hosts)
		for _, h := range z.Hosts {
			n["routes"] += len(h.Routes)
		}
		if z.Policy != nil {
			for _, ph := range z.Policy.Phases {
				n["rules"] += len(ph.Rules)
			}
		}
		if z.Cache != nil {
			n["cached_zones"]++
			n["purges"] += len(z.Cache.Purges)
		}
		if z.Access != nil {
			n["jwt_validators"] += len(z.Access.JWT)
			n["service_tokens"] += len(z.Access.ServiceTokens)
		}
	}
	for i := range cfg.Pools {
		n["origins"] += len(cfg.Pools[i].Origins)
		if cfg.Pools[i].HealthCheck != nil {
			n["health_checks"]++
		}
	}
	for i := range cfg.Lists {
		n["list_items"] += len(cfg.Lists[i].Items)
	}
	for i := range cfg.ManagedRulesets {
		n["managed_rules"] += len(cfg.ManagedRulesets[i].Rules)
	}
	return n
}

// clip truncates s to at most n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}
