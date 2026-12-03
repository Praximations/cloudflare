package proxy

import (
	"net/http"
	"strings"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// Router selects the first route of the request's host whose path prefix
// matches (segment-aware) and records it in reqctx.Info (RouteID, Pools).
// No match is a 404 "no_route".
func (v *View) Router(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		hv := v.hostFor(r, info)
		if hv == nil {
			writeEdgeError(w, r, info, http.StatusMisdirectedRequest, reqctx.ErrUnknownHost)
			return
		}
		rv := matchRoute(hv.routes, r.URL.Path)
		if rv == nil {
			writeEdgeError(w, r, info, http.StatusNotFound, reqctx.ErrNoRoute)
			return
		}
		info.RouteID = rv.id
		info.Pools = rv.pools // clipped: appending cannot clobber the snapshot
		next.ServeHTTP(w, r)
	})
}

// hostFor returns the host entry recorded by Ingress, resolving it from
// r.Host when a stage runs without Ingress (e.g. in isolation).
func (v *View) hostFor(r *http.Request, info *reqctx.Info) *hostView {
	if info.HostMatch != "" {
		return v.hosts[info.HostMatch]
	}
	host := normalizeHost(r.Host)
	hv := v.lookupHost(host)
	if hv != nil {
		info.Host, info.HostMatch = host, hv.name
		info.ZoneID, info.ZoneName = hv.zone.id, hv.zone.name
	}
	return hv
}

func matchRoute(routes []*routeView, path string) *routeView {
	for _, rv := range routes {
		if pathMatch(rv.prefix, path) {
			return rv
		}
	}
	return nil
}

// pathMatch reports whether path falls under prefix, segment-aware: "/"
// matches everything; "/api" matches "/api", "/api/" and "/api/x" but not
// "/apix". prefix is normalised (no trailing slash unless it is "/").
func pathMatch(prefix, path string) bool {
	if prefix == "/" || prefix == "" {
		return true
	}
	if !strings.HasPrefix(path, prefix) {
		return false
	}
	return len(path) == len(prefix) || path[len(prefix)] == '/'
}
