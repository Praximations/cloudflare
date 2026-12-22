package api

import (
	"context"
	"net/http"
	"slices"

	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/model"
)

// Authorization of /api/v1 (ARCHITECTURE.md §7).
//
// Every route is mapped in ONE table (routePermissions) from "METHOD
// PATTERN", exactly as registered with server.handle, to the permission it
// needs and the path parameter naming its zone. handle looks the table up
// when it registers a route and wraps the handler with the check, so a
// route cannot be served without one; a route missing from the table needs
// the admin role (fail safe) and is logged at registration.
//
// A token's role grants permissions (Role.Allows). A token limited to zones
// (a viewer with zones, any editor) may only call routes whose zone
// parameter names one of its zones, plus GET /api/v1/zones, which then
// lists its zones only. Every other route answers it 403, global reads
// included (pools, lists, tunnels, analytics, config status): they reveal
// other tenants. A refusal is 403 "forbidden" before the handler runs, so
// it does not reveal whether the object exists; 401 stays for a missing,
// unknown or expired token.
//
// Global lists and pools are shared with zones (their "zones" field, set
// by global writes: PATCH /lists/{id}, PATCH /pools/{id}, or in POST and
// PUT). guard marks the calls of zone-scoped tokens (control.WithZoneScope):
// their rules, routes and rule tests see only the lists and pools shared
// with the zone, and any other one is answered exactly as one that does
// not exist (control/sharing.go).

// routeRule is what one route needs.
type routeRule struct {
	perm Permission
	// zoneParam is the path parameter naming the route's zone ("" for a
	// global route).
	zoneParam string
	// zoneList: zone-scoped tokens may call this global route; its
	// handler shows them their zones only (GET /api/v1/zones).
	zoneList bool
}

// permUnmapped is what a route missing from the table needs: only the
// admin role grants it.
const permUnmapped Permission = "unmapped"

// Shorthands of the permission table.
var (
	zoneRead    = routeRule{perm: PermRead, zoneParam: "zone_id"}
	zoneWrite   = routeRule{perm: PermZoneWrite, zoneParam: "zone_id"}
	globalRead  = routeRule{perm: PermRead}
	globalWrite = routeRule{perm: PermGlobalWrite}
	fleetPerm   = routeRule{perm: PermFleet}
	rolloutPerm = routeRule{perm: PermRollout}
	// adminOnly: the admin role only (permUnmapped), for the
	// platform secret and the ACME account key (secrets.go).
	adminOnly = routeRule{perm: permUnmapped}
)

// routePermissions is the permission table: every route registered by
// server.routes, keyed "METHOD PATTERN" as registered (HEAD follows GET).
// TestRoutePermissionTableComplete keeps it in step with the routes.
var routePermissions = map[string]routeRule{
	// Zones. Creating and deleting a zone are global writes (operator);
	// a zone-scoped token lists its own zones only.
	"GET /api/v1/zones":                             {perm: PermRead, zoneList: true},
	"POST /api/v1/zones":                            globalWrite,
	"GET /api/v1/zones/{zone_id}":                   zoneRead,
	"DELETE /api/v1/zones/{zone_id}":                {perm: PermGlobalWrite, zoneParam: "zone_id"},
	"PATCH /api/v1/zones/{zone_id}/settings":        zoneWrite,
	"POST /api/v1/zones/{zone_id}/activation_check": zoneWrite,
	"POST /api/v1/zones/{zone_id}/activate":         zoneWrite,

	"GET /api/v1/zones/{zone_id}/dns_records":                   zoneRead,
	"POST /api/v1/zones/{zone_id}/dns_records":                  zoneWrite,
	"GET /api/v1/zones/{zone_id}/dns_records/{record_id}":       zoneRead,
	"PUT /api/v1/zones/{zone_id}/dns_records/{record_id}":       zoneWrite,
	"PATCH /api/v1/zones/{zone_id}/dns_records/{record_id}":     zoneWrite,
	"DELETE /api/v1/zones/{zone_id}/dns_records/{record_id}":    zoneWrite,
	"GET /api/v1/zones/{zone_id}/routes":                        zoneRead,
	"POST /api/v1/zones/{zone_id}/routes":                       zoneWrite,
	"GET /api/v1/zones/{zone_id}/routes/{route_id}":             zoneRead,
	"PUT /api/v1/zones/{zone_id}/routes/{route_id}":             zoneWrite,
	"DELETE /api/v1/zones/{zone_id}/routes/{route_id}":          zoneWrite,
	"GET /api/v1/zones/{zone_id}/certificates":                  zoneRead,
	"POST /api/v1/zones/{zone_id}/certificates":                 zoneWrite,
	"GET /api/v1/zones/{zone_id}/certificates/{cert_id}":        zoneRead,
	"DELETE /api/v1/zones/{zone_id}/certificates/{cert_id}":     zoneWrite,
	"POST /api/v1/zones/{zone_id}/certificates/{cert_id}/renew": zoneWrite,
	"GET /api/v1/zones/{zone_id}/rulesets":                      zoneRead,
	"GET /api/v1/zones/{zone_id}/rulesets/{phase}":              zoneRead,
	"PUT /api/v1/zones/{zone_id}/rulesets/{phase}":              zoneWrite,
	"DELETE /api/v1/zones/{zone_id}/rulesets/{phase}":           zoneWrite,
	// POST .../rulesets/{phase} only serves POST .../rulesets/test, which
	// evaluates rules against a sample request and changes nothing.
	"POST /api/v1/zones/{zone_id}/rulesets/{phase}":                 zoneRead,
	"GET /api/v1/zones/{zone_id}/access":                            zoneRead,
	"PUT /api/v1/zones/{zone_id}/access":                            zoneWrite,
	"DELETE /api/v1/zones/{zone_id}/access":                         zoneWrite,
	"GET /api/v1/zones/{zone_id}/service_tokens":                    zoneRead,
	"POST /api/v1/zones/{zone_id}/service_tokens":                   zoneWrite,
	"GET /api/v1/zones/{zone_id}/service_tokens/{token_id}":         zoneRead,
	"DELETE /api/v1/zones/{zone_id}/service_tokens/{token_id}":      zoneWrite,
	"POST /api/v1/zones/{zone_id}/service_tokens/{token_id}/rotate": zoneWrite,
	"POST /api/v1/zones/{zone_id}/purge_cache":                      zoneWrite,
	"GET /api/v1/zones/{zone_id}/analytics":                         zoneRead,

	// Global objects: reads for every unscoped token, writes for operator.
	"GET /api/v1/pools":                              globalRead,
	"POST /api/v1/pools":                             globalWrite,
	"GET /api/v1/pools/{pool_id}":                    globalRead,
	"PUT /api/v1/pools/{pool_id}":                    globalWrite,
	"PATCH /api/v1/pools/{pool_id}":                  globalWrite, // sharing
	"DELETE /api/v1/pools/{pool_id}":                 globalWrite,
	"GET /api/v1/pools/{pool_id}/health":             globalRead,
	"GET /api/v1/lists":                              globalRead,
	"POST /api/v1/lists":                             globalWrite,
	"GET /api/v1/lists/{list_id}":                    globalRead,
	"PUT /api/v1/lists/{list_id}":                    globalWrite,
	"PATCH /api/v1/lists/{list_id}":                  globalWrite, // sharing
	"DELETE /api/v1/lists/{list_id}":                 globalWrite,
	"POST /api/v1/lists/{list_id}/items":             globalWrite,
	"GET /api/v1/tunnels":                            globalRead,
	"POST /api/v1/tunnels":                           globalWrite,
	"GET /api/v1/tunnels/{tunnel_id}":                globalRead,
	"DELETE /api/v1/tunnels/{tunnel_id}":             globalWrite,
	"POST /api/v1/tunnels/{tunnel_id}/rotate_secret": globalWrite,
	"GET /api/v1/managed_rulesets":                   globalRead,
	"GET /api/v1/dev_ca":                             globalRead,
	"GET /api/v1/analytics":                          globalRead,
	"GET /api/v1/config/status":                      globalRead,
	"GET /api/v1/tls":                                globalRead,
	"GET /api/v1/crypto":                             globalRead, // crypto.go: fleet items need PermFleet
	"GET /api/v1/config/rollout":                     globalRead,
	"POST /api/v1/config/preview":                    globalRead, // compiles without publishing; changes nothing
	"POST /api/v1/config/rollout/approve":            rolloutPerm,
	"POST /api/v1/config/rollout/abort":              rolloutPerm,
	"GET /api/v1/join_tokens":                        fleetPerm,
	"POST /api/v1/join_tokens":                       fleetPerm,
	"GET /api/v1/join_tokens/{token_id}":             fleetPerm,
	"DELETE /api/v1/join_tokens/{token_id}":          fleetPerm,
	"GET /api/v1/nodes":                              fleetPerm,
	"GET /api/v1/nodes/{node_id}":                    fleetPerm,
	"PATCH /api/v1/nodes/{node_id}":                  fleetPerm,
	"DELETE /api/v1/nodes/{node_id}":                 fleetPerm,
	"POST /api/v1/nodes/{node_id}/drain":             fleetPerm,
	"POST /api/v1/nodes/{node_id}/undrain":           fleetPerm,
	"POST /api/v1/nodes/{node_id}/rotate_token":      fleetPerm,
	"GET /api/v1/fleet/feed":                         fleetPerm,
	"GET /api/v1/fleet/plan":                         fleetPerm,

	// Platform secret rotation and the ACME account key (secrets.go): the
	// states are reads; the changes need an admin token.
	"GET /api/v1/platform_secret/rotation":        globalRead,
	"POST /api/v1/platform_secret/rotation":       adminOnly,
	"POST /api/v1/platform_secret/rotation/abort": adminOnly,
	"GET /api/v1/acme_account":                    globalRead,
	"POST /api/v1/acme_account/rollover":          adminOnly,

	// Tunnel authentication (tunnels_auth.go): a key grants a connector
	// access to the tunnel, as its secret does.
	"PATCH /api/v1/tunnels/{tunnel_id}":                 globalWrite,
	"POST /api/v1/tunnels/{tunnel_id}/end_secret_grace": globalWrite,
	"GET /api/v1/tunnels/{tunnel_id}/keys":              globalRead,
	"POST /api/v1/tunnels/{tunnel_id}/keys":             globalWrite,
	"GET /api/v1/tunnels/{tunnel_id}/keys/{key_id}":     globalRead,
	"DELETE /api/v1/tunnels/{tunnel_id}/keys/{key_id}":  globalWrite,
}

// zoneScoped reports whether p is limited to its zones: a viewer with
// zones, and every editor (an editor without zones reaches no zone, never
// all of them).
func (p Principal) zoneScoped() bool {
	return len(p.Zones) > 0 || p.Role == RoleEditor
}

// allows reports whether p may call the route of rule with r.
func (p Principal) allows(rule routeRule, r *http.Request) bool {
	switch {
	case !p.Role.Allows(rule.perm):
		return false
	case !p.zoneScoped(), rule.zoneList:
		return true
	case rule.zoneParam == "":
		return false
	}
	return slices.Contains(p.Zones, r.PathValue(rule.zoneParam))
}

// guard returns h behind the authorization check of "method pattern" (the
// permission table), and records the route for the table's test. The
// calls of zone-scoped tokens run with control.WithZoneScope (lists and
// pools shared with the zone only). Calls that change something are
// audited: an intent entry before h runs (none written: 503, h does not
// run) and an outcome entry after. A call changes
// something when its permission is not read and its method is not GET (nor
// HEAD, served by GET): the fleet reads (GET nodes, join_tokens, fleet/feed,
// fleet/plan) need the fleet permission but are reads, so they are not
// audited and keep working when the audit log cannot be written.
func (s *server) guard(method, pattern string, h http.HandlerFunc) http.HandlerFunc {
	key := method + " " + pattern
	s.registered = append(s.registered, key)
	rule, ok := routePermissions[key]
	if !ok {
		rule = routeRule{perm: permUnmapped}
		if s.log != nil {
			s.log.Warn("route missing from the permission table: only admin tokens may call it", "route", key)
		}
	}
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok || !p.allows(rule, r) {
			s.forbid(w, r, p)
			return
		}
		if p.zoneScoped() {
			r = r.WithContext(control.WithZoneScope(r.Context()))
		}
		if rule.perm == PermRead || method == http.MethodGet {
			h(w, r)
			return
		}
		s.audited(w, r, p, h)
	}
}

// forbid answers 403 forbidden and audits the refusal (rate limited like
// authentication failures).
func (s *server) forbid(w http.ResponseWriter, r *http.Request, p Principal) {
	s.auditAuthFailure(w, r, p, http.StatusForbidden, "forbidden")
	writeError(w, http.StatusForbidden, "forbidden", "this token is not allowed to do this", nil)
}

// visibleZones returns the zones the caller may see: all of them, or a
// zone-scoped token's own.
func visibleZones(ctx context.Context, zones []*model.Zone) []*model.Zone {
	p, ok := PrincipalFromContext(ctx)
	if !ok || !p.zoneScoped() {
		return zones
	}
	out := make([]*model.Zone, 0, len(p.Zones))
	for _, z := range zones {
		if slices.Contains(p.Zones, z.ID) {
			out = append(out, z)
		}
	}
	return out
}
