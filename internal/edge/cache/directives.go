package cache

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// cacheControl is the parsed subset of Cache-Control directives the cache uses.
type cacheControl struct {
	noStore, noCache, private, public bool
	mustRevalidate, proxyRevalidate   bool
	maxAge, sMaxAge, swr, sie         seconds
}

// seconds is a delta-seconds directive value. The first occurrence wins; an
// invalid value counts as 0 (RFC 9111 §4.2.1: treat invalid freshness as stale).
type seconds struct {
	set bool
	d   time.Duration
}

func (s *seconds) parse(val string) {
	if s.set {
		return
	}
	s.set = true
	s.d = parseDelta(val)
}

// parseDelta parses delta-seconds, saturating at 2^31 (RFC 9111 §1.2.2).
// Invalid values yield 0.
func parseDelta(val string) time.Duration {
	val = strings.Trim(strings.TrimSpace(val), `"`)
	if val == "" {
		return 0
	}
	for i := 0; i < len(val); i++ {
		if val[i] < '0' || val[i] > '9' {
			return 0
		}
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if (err != nil && errors.Is(err, strconv.ErrRange)) || n > maxDeltaSeconds {
		return maxLifetime
	}
	if err != nil {
		return 0
	}
	return time.Duration(n) * time.Second
}

// parseCacheControl parses Cache-Control field values. Quoted values may
// contain commas. At most maxListElements directives are examined.
func parseCacheControl(values []string) cacheControl {
	var cc cacheControl
	n := 0
	for _, v := range values {
		for v != "" && n < maxListElements {
			var d string
			d, v = nextDirective(v)
			n++
			name, val, _ := strings.Cut(d, "=")
			name = strings.TrimSpace(name)
			switch {
			case strings.EqualFold(name, "no-store"):
				cc.noStore = true
			case strings.EqualFold(name, "no-cache"):
				cc.noCache = true
			case strings.EqualFold(name, "private"):
				cc.private = true
			case strings.EqualFold(name, "public"):
				cc.public = true
			case strings.EqualFold(name, "must-revalidate"):
				cc.mustRevalidate = true
			case strings.EqualFold(name, "proxy-revalidate"):
				cc.proxyRevalidate = true
			case strings.EqualFold(name, "max-age"):
				cc.maxAge.parse(val)
			case strings.EqualFold(name, "s-maxage"):
				cc.sMaxAge.parse(val)
			case strings.EqualFold(name, "stale-while-revalidate"):
				cc.swr.parse(val)
			case strings.EqualFold(name, "stale-if-error"):
				cc.sie.parse(val)
			}
		}
	}
	return cc
}

// nextDirective splits off the first comma-separated directive of s,
// honouring quoted strings.
func nextDirective(s string) (string, string) {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			inQuote = !inQuote
		case '\\':
			if inQuote {
				i++
			}
		case ',':
			if !inQuote {
				return s[:i], s[i+1:]
			}
		}
	}
	return s, ""
}

// storableStatus reports whether responses with code may be stored.
func storableStatus(code int) bool {
	switch code {
	case 200, 203, 204, 300, 301, 308, 404, 405, 410, 414, 501:
		return true
	}
	return false
}

// isServerError reports the origin failures that trigger stale-if-error.
func isServerError(code int) bool {
	switch code {
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// freshness returns the origin-declared freshness lifetime (measured from
// generation) and whether one was declared at all. Precedence: no-cache
// (0), s-maxage, max-age, Expires minus Date.
func freshness(cc cacheControl, h http.Header, now time.Time) (time.Duration, bool) {
	switch {
	case cc.noCache:
		return 0, true
	case cc.sMaxAge.set:
		return cc.sMaxAge.d, true
	case cc.maxAge.set:
		return cc.maxAge.d, true
	}
	exp := h.Values("Expires")
	if len(exp) == 0 {
		return 0, false
	}
	t, err := http.ParseTime(strings.TrimSpace(exp[0]))
	if err != nil {
		return 0, true // invalid Expires: already expired
	}
	date := now
	if d, err := http.ParseTime(h.Get("Date")); err == nil {
		date = d
	}
	lt := t.Sub(date)
	return min(max(lt, 0), maxLifetime), true
}

// parseAge returns the Age header value (0 when absent or invalid).
func parseAge(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Age"))
	if v == "" {
		return 0
	}
	return parseDelta(v)
}

// contentLength returns the declared Content-Length, if valid.
func contentLength(h http.Header) (int64, bool) {
	v := h.Get("Content-Length")
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// varyAE inspects Vary: vary reports Accept-Encoding; ok is false when any
// other field (or "*") is listed, which makes the response unstorable.
func varyAE(values []string) (vary, ok bool) {
	n := 0
	for _, v := range values {
		for v != "" {
			if n++; n > maxListElements {
				return false, false
			}
			var el string
			el, v, _ = strings.Cut(v, ",")
			el = strings.TrimSpace(el)
			switch {
			case el == "":
			case strings.EqualFold(el, "Accept-Encoding"):
				vary = true
			default:
				return false, false
			}
		}
	}
	return vary, true
}

// contentEncoded reports a non-identity Content-Encoding.
func contentEncoded(h http.Header) bool {
	for _, v := range h.Values("Content-Encoding") {
		if v = strings.TrimSpace(v); v != "" && !strings.EqualFold(v, "identity") {
			return true
		}
	}
	return false
}

// combineStale merges the zone setting and the response directive: the
// smaller of the two when both are present, otherwise whichever is.
func combineStale(zone time.Duration, resp seconds) time.Duration {
	switch {
	case resp.set && zone > 0:
		return min(zone, resp.d)
	case resp.set:
		return resp.d
	}
	return max(zone, 0)
}

// storePlan is how a storable response is stored.
type storePlan struct {
	lifetime   time.Duration // freshness remaining at storage: Expires = Stored + lifetime
	initialAge time.Duration // Age the response had when received
	swr, sie   time.Duration
	vary       bool // stored per Accept-Encoding bucket
}

// Reasons a response is not stored (traces, tests).
const (
	reasonStatus       = "status"
	reasonNoStore      = "no-store"
	reasonPrivate      = "private"
	reasonSetCookie    = "set-cookie"
	reasonAuthz        = "authorization"
	reasonVary         = "vary"
	reasonTrailer      = "trailer"
	reasonPartial      = "content-range"
	reasonEdgeError    = "edge-error"
	reasonTooLarge     = "too-large"
	reasonNoFreshness  = "no-freshness"
	reasonStale        = "stale-without-validator"
	reasonBudget       = "buffer-budget"
	reasonClientError  = "client-write-error"
	reasonInternal     = "internal-error"
	reasonNotForwarded = "head"
)

// plan decides whether a response (status, header) to rq may be stored and
// how. It returns a non-empty reason when it may not.
func plan(rq *request, status int, h http.Header) (storePlan, string) {
	var p storePlan
	if !storableStatus(status) {
		return p, reasonStatus
	}
	cc := parseCacheControl(h.Values("Cache-Control"))
	switch {
	case cc.noStore:
		return p, reasonNoStore
	case cc.private:
		return p, reasonPrivate
	case len(h.Values("Set-Cookie")) > 0:
		return p, reasonSetCookie
	case rq.auth && !cc.public && !cc.sMaxAge.set:
		return p, reasonAuthz
	case len(h.Values("Trailer")) > 0:
		return p, reasonTrailer
	case h.Get("Content-Range") != "":
		return p, reasonPartial
	case h.Get(headerEdgeError) != "":
		return p, reasonEdgeError
	}
	vary, ok := varyAE(h.Values("Vary"))
	if !ok {
		return p, reasonVary
	}
	p.vary = vary || contentEncoded(h)
	if cl, ok := contentLength(h); ok && cl > rq.z.maxObject {
		return p, reasonTooLarge
	}
	p.initialAge = parseAge(h)
	if ttl := rq.dir.EdgeTTL; ttl > 0 {
		p.lifetime = min(ttl, maxLifetime)
	} else {
		lt, explicit := freshness(cc, h, rq.now)
		if !explicit {
			return p, reasonNoFreshness
		}
		p.lifetime = max(lt-p.initialAge, 0)
	}
	if p.lifetime == 0 && h.Get("ETag") == "" && h.Get("Last-Modified") == "" {
		return p, reasonStale
	}
	if !cc.noCache && !cc.mustRevalidate && !cc.proxyRevalidate {
		p.swr = combineStale(rq.z.swr, cc.swr)
		p.sie = combineStale(rq.z.sie, cc.sie)
	}
	return p, ""
}

// notStoredOutcome classifies a response that is not stored, for the
// requests waiting on its flight. Origin errors are failures; a 304 answers a
// visitor's own validator; reasons tied to this request or to the edge's
// state say nothing about the URL. Everything else is likely to repeat, so
// the key stops collapsing for a while.
func notStoredOutcome(status int, reason string) outcome {
	switch {
	case status >= 500:
		return outcomeFailed
	case status == http.StatusNotModified:
		return outcomeNone
	}
	switch reason {
	case "", reasonEdgeError, reasonBudget, reasonClientError, reasonInternal, reasonAuthz, reasonNotForwarded:
		return outcomeNone
	}
	return outcomeUncacheable
}

// shareable reports whether an entry may answer a request carrying
// Authorization (RFC 9111 §3.5: public or s-maxage).
func shareable(e *Entry) bool {
	cc := parseCacheControl(e.Header.Values("Cache-Control"))
	return cc.public || cc.sMaxAge.set
}

// cleanHeader copies h without the fields that never leave the origin
// exchange or are recomputed per response. keepCookies keeps Set-Cookie
// (for a response served once, never for a stored one).
func cleanHeader(h http.Header, keepCookies bool) http.Header {
	out := make(http.Header, len(h))
	for k, vv := range h {
		switch k {
		case "Set-Cookie":
			if !keepCookies {
				continue
			}
		case headerCacheTag, HeaderCacheStatus, "Content-Length", "Transfer-Encoding",
			"Connection", "Keep-Alive", "Trailer", "Age":
			continue
		}
		if hasEdgePrefix(k) || strings.HasPrefix(k, http.TrailerPrefix) {
			continue
		}
		out[k] = append([]string(nil), vv...)
	}
	return out
}

// storedHeader is the header kept in an entry: cleaned, with the age the
// response had when received.
func storedHeader(h http.Header, initialAge time.Duration) http.Header {
	out := cleanHeader(h, false)
	if s := int64(initialAge / time.Second); s > 0 {
		out.Set("Age", strconv.FormatInt(s, 10))
	}
	return out
}

func hasEdgePrefix(k string) bool {
	const p = "x-edge-"
	return len(k) >= len(p) && strings.EqualFold(k[:len(p)], p)
}

// entryAge is the Age of e at now, in whole seconds.
func entryAge(e *Entry, now time.Time) int64 {
	age := parseAge(e.Header) + max(now.Sub(e.Stored), 0)
	return int64(min(age, maxLifetime) / time.Second)
}

// applyBrowserTTL rewrites Cache-Control for visitors when a cache rule set
// BrowserTTL, except on responses with an uncacheable status or that are
// no-store or private.
func applyBrowserTTL(h http.Header, status int, ttl time.Duration) {
	if ttl <= 0 || !storableStatus(status) {
		return
	}
	cc := parseCacheControl(h.Values("Cache-Control"))
	if cc.noStore || cc.private {
		return
	}
	h.Set("Cache-Control", "max-age="+strconv.FormatInt(int64(min(ttl, maxLifetime)/time.Second), 10))
}

// notModified evaluates the visitor's conditional headers against a stored
// 200 response (RFC 9110 §13.2.2: If-None-Match takes precedence).
func notModified(r *http.Request, e *Entry) bool {
	if e.Status != http.StatusOK {
		return false
	}
	if inm := r.Header.Values("If-None-Match"); len(inm) > 0 {
		return e.ETag != "" && etagMatchWeak(inm, e.ETag)
	}
	ims := r.Header.Get("If-Modified-Since")
	if ims == "" || e.LastModified == "" {
		return false
	}
	t, err := http.ParseTime(ims)
	if err != nil {
		return false
	}
	lm, err := http.ParseTime(e.LastModified)
	return err == nil && !lm.After(t)
}

// etagMatchWeak reports whether any listed entity tag weakly matches etag.
func etagMatchWeak(values []string, etag string) bool {
	tag := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	n := 0
	for _, v := range values {
		for v != "" && n < maxListElements {
			var el string
			el, v, _ = strings.Cut(v, ",")
			n++
			el = strings.TrimSpace(el)
			if el == "*" || (el != "" && strings.TrimPrefix(el, "W/") == tag) {
				return true
			}
		}
	}
	return false
}

// keepOn304 lists the fields a 304 to a visitor carries (RFC 9110 §15.4.5).
var keepOn304 = map[string]bool{
	"Cache-Control": true, "Content-Location": true, "Date": true,
	"Etag": true, "Expires": true, "Vary": true,
}
