package edge

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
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
)

const (
	// maxGenWarnings bounds the flattened warnings a generation keeps for
	// /status and /debug/config (each module bounds its own list too).
	maxGenWarnings = 200
	// maxCertsExamined bounds the certificates examined for expiry alarms.
	maxCertsExamined = 100_000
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

	certs []certExpiry // certificates that are the newest for one of their names
}

// certExpiry is what the certificate alarms need of a served certificate.
type certExpiry struct {
	id       string
	notAfter time.Time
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
	g.certs = servedCerts(cfg.Certs)
	return g, nil
}

// servedCerts returns the expiry of every certificate that is the newest
// (latest NotAfter, from the parsed leaf) for at least one of its names.
// Older certificates of a name are superseded (renewal overlap) and raise no
// alarm. Certificates whose leaf does not parse are not served by the proxy
// either and are skipped.
func servedCerts(certs []edgeconfig.Cert) []certExpiry {
	if len(certs) > maxCertsExamined {
		certs = certs[:maxCertsExamined]
	}
	type parsed struct {
		id       string
		names    []string
		notAfter time.Time
	}
	all := make([]parsed, 0, len(certs))
	newest := map[string]time.Time{}
	for i := range certs {
		leaf := parseLeaf(certs[i].ChainPEM)
		if leaf == nil {
			continue
		}
		p := parsed{id: certs[i].ID, notAfter: leaf.NotAfter}
		for _, n := range leaf.DNSNames {
			n = strings.ToLower(strings.TrimSuffix(n, "."))
			p.names = append(p.names, n)
			if cur, ok := newest[n]; !ok || leaf.NotAfter.After(cur) {
				newest[n] = leaf.NotAfter
			}
		}
		all = append(all, p)
	}
	var out []certExpiry
	for _, p := range all {
		for _, n := range p.names {
			if !p.notAfter.Before(newest[n]) {
				out = append(out, certExpiry{id: p.id, notAfter: p.notAfter})
				break
			}
		}
	}
	return out
}

// parseLeaf returns the first certificate of a PEM chain, or nil.
func parseLeaf(chain string) *x509.Certificate {
	rest := []byte(chain)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil
		}
		return c
	}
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
		Epoch: cfg.Epoch, Rev: cfg.Rev, Digest: cfg.Digest, Schema: cfg.Schema,
		SignatureKeyIDs: signatureKeyIDs(cfg),
		Sections:        sectionCounts(cfg),
	}
	if err := checkSchema(cfg); err != nil {
		return rep, err
	}
	if err := edgeconfig.Verify(cfg, keys); err != nil {
		return rep, err
	}
	rep.Verified = len(keys) > 0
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
