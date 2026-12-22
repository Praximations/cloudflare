package proxy

import (
	"strconv"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// headerSTS is the HSTS response header (RFC 6797).
const headerSTS = "Strict-Transport-Security"

// hstsValue renders zone's HSTS policy as a Strict-Transport-Security value
// ("max-age=N[; includeSubDomains][; preload]"), or "" for none: then the
// edge leaves the header of the zone's responses alone. A negative max_age
// is a per-item problem: warned, and the zone has no policy. One above
// edgeconfig.MaxHSTSMaxAge (from a future control plane) is clamped to it,
// warned.
func (v *View) hstsValue(zone string, h *edgeconfig.HSTS) string {
	if h == nil {
		return ""
	}
	age := h.MaxAge
	switch {
	case age < 0:
		v.warnf("zone %s: hsts max_age %d is negative; Strict-Transport-Security left unchanged", zone, age)
		return ""
	case age > edgeconfig.MaxHSTSMaxAge:
		v.warnf("zone %s: hsts max_age %d exceeds %d; using %d", zone, age, edgeconfig.MaxHSTSMaxAge, edgeconfig.MaxHSTSMaxAge)
		age = edgeconfig.MaxHSTSMaxAge
	}
	val := "max-age=" + strconv.FormatInt(age, 10)
	if h.IncludeSubdomains {
		val += "; includeSubDomains"
	}
	if h.Preload {
		val += "; preload"
	}
	return val
}

// applySTS sets (stsValue) or removes (an empty stsValue)
// Strict-Transport-Security when the request's zone owns the header
// (stsOwn: it has a policy). It runs before each status line goes out
// (WriteHeader, and an implicit 200 or 101 through Write, Flush or Hijack),
// so a value an origin, the cache or a stage left in the header map is
// replaced and never duplicated, and a response to plain HTTP never
// carries one (RFC 6797 section 7.2).
func (w *responseRecorder) applySTS() {
	if !w.stsOwn {
		return
	}
	h := w.ResponseWriter.Header()
	if w.stsValue == "" {
		h.Del(headerSTS)
		return
	}
	h[headerSTS] = []string{w.stsValue}
}
