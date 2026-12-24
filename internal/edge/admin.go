package edge

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edge/security"
)

// Bounds of the /debug/config summary.
const (
	maxDebugZones = 1000
	maxDebugHosts = 100 // per zone
	maxDebugCerts = 1000
	maxDebugTuns  = 1000
	maxDebugNames = 50 // hostnames per certificate
)

// Watchdog states (edge_watchdog_state, /status).
const (
	watchdogIdle         = 0 // nothing watched: the live config is good (or no config)
	watchdogWatching     = 1 // the live config is in its window
	watchdogNoFallback   = 2 // the live config failed its window; nothing to revert to
	watchdogInconclusive = 3 // the live config's window ended without a verdict (too few requests)
)

// AdminHandler serves the admin endpoints:
//
//	GET /livez         200 while the process runs
//	GET /readyz        200 once a config is live and the listeners are open; else 503 {"ready":false,"reason":…}
//	GET /metrics       Prometheus text: telemetry, module counters, edge gauges
//	GET /status        JSON: Status() without the summary, plus warnings, watchdog and module stats
//	GET /debug/config  JSON: a redacted summary of the live config
//
// With Options.AdminToken, /status and /debug/* need "Authorization: Bearer
// <token>"; /livez, /readyz and /metrics stay open. Bind it to loopback.
//
// Every request forwarded by an edge proxy is refused (403), token or not:
// the HTTP servers of this process proxy to whatever origin a config names,
// a loopback address included, so a route to the admin address would
// otherwise publish it to the internet. Such requests are recognised by the
// headers every edge hop adds (CDN-Loop, X-Edge-Request-ID,
// X-Edge-Client-IP; visitors cannot remove them, and the proxy strips
// visitor-sent X-Edge-* headers).
func (e *Edge) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"live": true})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if ok, why := e.readiness(); !ok {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "reason": why})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ready": true})
	})
	mux.Handle("GET /metrics", e.reg.Handler())
	mux.HandleFunc("GET /status", e.authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, e.adminStatus())
	}))
	mux.HandleFunc("GET /debug/config", e.authorized(func(w http.ResponseWriter, _ *http.Request) {
		g := e.live.Load()
		if g == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no configuration loaded"})
			return
		}
		writeJSON(w, http.StatusOK, redactedConfig(g))
	}))
	mux.HandleFunc("/debug/", e.authorized(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if viaEdgeProxy(r.Header) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "the admin API is not served through the edge proxy"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Headers an edge proxy hop adds to every request it forwards (see
// internal/edge/proxy: forward.go and ingress.go).
var edgeHopHeaders = []string{"CDN-Loop", "X-Edge-Request-ID", "X-Edge-Client-IP"}

// viaEdgeProxy reports whether a request carries the headers of an edge
// proxy hop.
func viaEdgeProxy(h http.Header) bool {
	for _, k := range edgeHopHeaders {
		if len(h.Values(k)) > 0 {
			return true
		}
	}
	return false
}

// authorized wraps h with the admin token check (no-op without a token).
func (e *Edge) authorized(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if e.tokenSum != nil {
			tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
			if !ok || subtle.ConstantTimeCompare(sum[:], e.tokenSum[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="edge-admin"`)
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, "encoding error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(b.Len()))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// ---- /status -------------------------------------------------------------------------

// AdminStatus is the /status document: the status report (without the
// telemetry summary) and what an operator needs besides.
type AdminStatus struct {
	configsync.Status
	Ready       bool               `json:"ready"`
	ReadyReason string             `json:"ready_reason,omitempty"`
	Fetched     configsync.Version `json:"fetched"` // version the edge asks its source from
	// Warnings are the live config's per-module degradations (bounded).
	Warnings []string                `json:"warnings,omitempty"`
	Watchdog WatchdogStatus          `json:"watchdog"`
	Proxy    proxy.Stats             `json:"proxy"`
	Security security.Stats          `json:"security"`
	Cache    cache.Stats             `json:"cache"`
	DNS      dnsserver.Stats         `json:"dns"`
	Steering dnsserver.SteeringStats `json:"steering"`
}

// WatchdogStatus describes the watchdog in /status.
type WatchdogStatus struct {
	State    string              `json:"state"` // idle | watching | no_fallback | inconclusive
	Watching *configsync.Version `json:"watching,omitempty"`
	Since    *time.Time          `json:"since,omitempty"`
	Window   string              `json:"window"`
	// Fallback is the last good config: the revert target.
	Fallback *configsync.Version `json:"fallback,omitempty"`
}

// adminStatus builds the /status document. Everything the edge's own state
// decides (applied revision, gate, alarms, warnings, fetched version,
// watchdog, readiness) is read in one critical section, so a swap or revert
// cannot tear it; the runtime lists and module counters are read after.
func (e *Edge) adminStatus() AdminStatus {
	now := e.now()
	e.mu.Lock()
	st := AdminStatus{Status: e.baseStatusLocked(now)}
	if e.cur != nil {
		st.Warnings = e.cur.gen.warnings
	}
	st.Fetched = e.fetched
	st.Watchdog = e.watchdogStatusLocked()
	st.Ready, st.ReadyReason = e.readiness()
	e.mu.Unlock()
	e.addRuntimeLists(&st.Status)
	st.Proxy = e.rts.proxy.Stats()
	st.Security = e.rts.sec.Stats()
	st.Cache = e.rts.cache.Stats()
	st.DNS = e.dns.Stats()
	st.Steering = e.dns.SteeringStats()
	return st
}

func (e *Edge) watchdogStatusLocked() WatchdogStatus {
	ws := WatchdogStatus{State: "idle", Window: e.o.Watchdog.Window.String()}
	if v, since, ok := e.wd.Watching(); ok {
		ws.State, ws.Watching, ws.Since = "watching", &v, &since
	} else if e.noFallback {
		ws.State = "no_fallback"
	} else if e.inconclusive {
		ws.State = "inconclusive"
	}
	if e.good != nil {
		v := e.good.ver
		ws.Fallback = &v
	}
	return ws
}

func (e *Edge) watchdogState() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, _, ok := e.wd.Watching(); ok {
		return watchdogWatching
	}
	if e.noFallback {
		return watchdogNoFallback
	}
	if e.inconclusive {
		return watchdogInconclusive
	}
	return watchdogIdle
}

// ---- /debug/config ---------------------------------------------------------------------

// configSummary is the redacted /debug/config document. It carries
// identifiers, names and counts only: never private keys, certificate or
// record data, secrets or their hashes, challenge keys, key authorizations,
// JWKS or list items.
type configSummary struct {
	Schema          int             `json:"schema"`
	Epoch           string          `json:"epoch"`
	Rev             uint64          `json:"rev"`
	Digest          string          `json:"digest"`
	Generated       time.Time       `json:"generated"`
	MaxStale        string          `json:"max_stale,omitempty"`
	SignatureKeyIDs []string        `json:"signature_key_ids,omitempty"`
	Sections        map[string]int  `json:"sections"`
	Zones           []zoneSummary   `json:"zones"`
	ZonesOmitted    int             `json:"zones_omitted,omitempty"`
	Certs           []certSummary   `json:"certs,omitempty"`
	CertsOmitted    int             `json:"certs_omitted,omitempty"`
	Tunnels         []tunnelSummary `json:"tunnels,omitempty"`
	TunnelsOmitted  int             `json:"tunnels_omitted,omitempty"`
	Warnings        []string        `json:"warnings,omitempty"`
	ModuleWarnings  map[string]int  `json:"module_warnings,omitempty"` // counts per module
	Platform        platformSummary `json:"platform"`
}

type zoneSummary struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	SSLMode      string   `json:"ssl_mode"`
	Records      int      `json:"records"`
	ProxiedNames int      `json:"proxied_names"`
	Hosts        []string `json:"hosts,omitempty"`
	HostsOmitted int      `json:"hosts_omitted,omitempty"`
	Phases       []string `json:"policy_phases,omitempty"`
	FailMode     string   `json:"fail_mode,omitempty"`
	Cache        bool     `json:"cache"`
	Access       bool     `json:"access"`
}

type certSummary struct {
	ID        string    `json:"id"`
	ZoneID    string    `json:"zone_id"`
	Hostnames []string  `json:"hostnames"`
	NotAfter  time.Time `json:"not_after"`
}

type tunnelSummary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Auth is secret_or_key or key; omitted for a tunnel on its secret,
	// "unreadable" for one whose connectors this edge refuses because it
	// cannot read how they authenticate.
	Auth                    string     `json:"auth,omitempty"`
	Keys                    int        `json:"keys,omitempty"` // registered public keys
	PreviousSecretExpiresAt *time.Time `json:"previous_secret_expires_at,omitempty"`
}

type platformSummary struct {
	EdgeAddrs  int    `json:"edge_addrs"`
	ProxiedTTL uint32 `json:"proxied_ttl"`
}

// redactedConfig summarises g's config for /debug/config.
func redactedConfig(g *generation) configSummary {
	c := g.cfg
	s := configSummary{
		Schema: c.Schema, Epoch: c.Epoch, Rev: c.Rev, Digest: c.Digest, Generated: c.Generated,
		SignatureKeyIDs: signatureKeyIDs(c),
		Sections:        sectionCounts(c),
		Warnings:        g.warnings,
		Platform:        platformSummary{EdgeAddrs: len(c.Platform.EdgeAddrs), ProxiedTTL: c.Platform.ProxiedTTL},
	}
	if c.MaxStale > 0 {
		s.MaxStale = c.MaxStale.D().String()
	}
	if len(g.modWarnings) > 0 {
		s.ModuleWarnings = map[string]int{}
		for m, ws := range g.modWarnings {
			s.ModuleWarnings[m] = len(ws)
		}
	}
	s.Zones = []zoneSummary{}
	for i := range c.Zones {
		if i == maxDebugZones {
			s.ZonesOmitted = len(c.Zones) - i
			break
		}
		z := &c.Zones[i]
		zs := zoneSummary{
			ID: z.ID, Name: z.Name, SSLMode: z.Settings.SSLMode,
			Records: len(z.Records), ProxiedNames: len(z.Proxied),
			Cache: z.Cache != nil, Access: z.Access != nil,
		}
		for j, h := range z.Hosts {
			if j == maxDebugHosts {
				zs.HostsOmitted = len(z.Hosts) - j
				break
			}
			zs.Hosts = append(zs.Hosts, h.Name)
		}
		if p := z.Policy; p != nil {
			zs.FailMode = p.FailMode
			for _, ph := range p.Phases {
				zs.Phases = append(zs.Phases, ph.Name)
			}
		}
		s.Zones = append(s.Zones, zs)
	}
	for i := range c.Certs {
		if i == maxDebugCerts {
			s.CertsOmitted = len(c.Certs) - i
			break
		}
		ct := &c.Certs[i]
		s.Certs = append(s.Certs, certSummary{
			ID: ct.ID, ZoneID: ct.ZoneID, NotAfter: ct.NotAfter,
			Hostnames: slices.Clone(ct.Hostnames[:min(len(ct.Hostnames), maxDebugNames)]),
		})
	}
	for i, t := range c.Tunnels {
		if i == maxDebugTuns {
			s.TunnelsOmitted = len(c.Tunnels) - i
			break
		}
		s.Tunnels = append(s.Tunnels, summarizeTunnel(t)) // tunnel_auth_wiring.go
	}
	return s
}
