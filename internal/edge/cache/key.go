package cache

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// queryMode is how a zone's cache key treats the query string.
type queryMode int

const (
	queryInclude queryMode = iota // the raw query, as sent
	querySort                     // parameters sorted, empty ones dropped
	queryIgnore                   // no query in the key
)

func parseQueryMode(s string) (queryMode, bool) {
	switch s {
	case "include":
		return queryInclude, true
	case "sort":
		return querySort, true
	case "ignore":
		return queryIgnore, true
	case "":
		return queryInclude, true
	}
	return queryInclude, false
}

// normalizeQuery returns the key form of a raw query. Parameters are not
// decoded: two spellings of one value are two keys, which is safe.
func normalizeQuery(raw string, mode queryMode) string {
	switch mode {
	case queryIgnore:
		return ""
	case querySort:
		if raw == "" {
			return ""
		}
		parts := strings.Split(raw, "&")
		parts = slices.DeleteFunc(parts, func(p string) bool { return p == "" })
		slices.Sort(parts)
		return strings.Join(parts, "&")
	default:
		return raw
	}
}

// Accept-Encoding buckets. The key's vary part is "ae=<bucket>".
const (
	aeBrotli   = "br"       // accepts br and gzip
	aeGzip     = "gzip"     // accepts gzip
	aeIdentity = "identity" // anything else
)

var aeBuckets = [...]string{aeBrotli, aeGzip, aeIdentity}

// encodingBucket normalises Accept-Encoding values to a bucket. A coding is
// accepted when listed (or covered by "*") with a non-zero q-value.
func encodingBucket(values []string) string {
	var gzip, br, star, gzipNo, brNo bool
	n := 0
	for _, v := range values {
		for v != "" && n < maxListElements {
			var el string
			el, v, _ = strings.Cut(v, ",")
			n++
			name, params, _ := strings.Cut(el, ";")
			name = strings.TrimSpace(name)
			ok := qNonZero(params)
			switch {
			case strings.EqualFold(name, "gzip"), strings.EqualFold(name, "x-gzip"):
				gzip, gzipNo = gzip || ok, gzipNo || !ok
			case strings.EqualFold(name, "br"):
				br, brNo = br || ok, brNo || !ok
			case name == "*":
				star = star || ok
			}
		}
	}
	acceptGzip := gzip || (star && !gzipNo)
	acceptBr := br || (star && !brNo)
	switch {
	case acceptGzip && acceptBr:
		return aeBrotli
	case acceptGzip:
		return aeGzip
	}
	return aeIdentity
}

// qNonZero reports whether a coding's parameters leave it acceptable
// (absent or unparsable q counts as acceptable).
func qNonZero(params string) bool {
	for params != "" {
		var p string
		p, params, _ = strings.Cut(params, ";")
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
		return err != nil || q > 0
	}
	return true
}

// outboundEncoding is the Accept-Encoding sent to the origin for a bucket,
// so a stored variant is acceptable to every request of that bucket.
func outboundEncoding(bucket string) string {
	switch bucket {
	case aeBrotli:
		return "br, gzip"
	case aeGzip:
		return "gzip"
	}
	return "identity"
}

// request is the cache's view of one GET/HEAD (or unsafe) request.
type request struct {
	z      *zoneCache
	info   *reqctx.Info
	dir    reqctx.CacheDirective // zero value = no cache rule matched
	head   bool
	auth   bool // Authorization present
	now    time.Time
	url    string // "host/path[?query]" (purge matching)
	bucket string // Accept-Encoding bucket
	base   string // zoneID|scheme|host|path|query|
	// plainKey holds a response that does not vary; varKey the variant of
	// this request's Accept-Encoding bucket. Lookups try plainKey first.
	plainKey, varKey string
}

// newRequest computes the keys of r. The key layout is
//
//	zoneID "|" scheme "|" host "|" path "|" query "|" vary
//
// where vary is "" (plain) or "ae=<bucket>". Only the query may contain "|"
// (zone IDs and hosts with "|" are rejected, escaped paths never contain
// it), and vary never does, so the layout is unambiguous. It returns a
// non-empty reason when r cannot use the cache.
func newRequest(z *zoneCache, info *reqctx.Info, r *http.Request, now time.Time) (*request, string) {
	rq := &request{z: z, info: info, now: now, head: r.Method == http.MethodHead}
	if info.Cache != nil {
		rq.dir = *info.Cache
	}
	_, rq.auth = r.Header["Authorization"]
	host := info.Host
	if host == "" {
		host = normalizeHost(r.Host)
	}
	if host == "" || strings.ContainsAny(host, "|/") {
		return nil, "invalid host"
	}
	scheme := "http"
	if info.TLS || r.TLS != nil {
		scheme = "https"
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	var q string
	if !rq.dir.IgnoreQuery && z.query != queryIgnore {
		if len(r.URL.RawQuery) > MaxKeyLen {
			return nil, "key too long"
		}
		q = normalizeQuery(r.URL.RawQuery, z.query)
	}
	if len(z.id)+len(scheme)+len(host)+len(path)+len(q)+16 > MaxKeyLen {
		return nil, "key too long"
	}
	rq.url = host + path
	if q != "" {
		rq.url += "?" + q
	}
	rq.bucket = encodingBucket(r.Header["Accept-Encoding"])
	rq.base = z.id + "|" + scheme + "|" + host + "|" + path + "|" + q + "|"
	rq.plainKey = rq.base
	rq.varKey = rq.base + "ae=" + rq.bucket
	return rq, ""
}

// allKeys returns every key the URL may be stored under (plain and each
// Accept-Encoding variant).
func (rq *request) allKeys() []string {
	keys := make([]string, 0, 1+len(aeBuckets))
	keys = append(keys, rq.plainKey)
	for _, b := range aeBuckets {
		keys = append(keys, rq.base+"ae="+b)
	}
	return keys
}

// normalizeHost lowercases h and strips a port and one trailing dot. It
// returns "" for empty, oversized or malformed input.
func normalizeHost(h string) string {
	if h == "" || len(h) > 1024 {
		return ""
	}
	if h[0] == '[' {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return ""
		}
		h = h[1:end]
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.IndexByte(h, ':') == i {
		h = h[:i]
	}
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	return strings.ToLower(h)
}

// splitPurgeURL parses a purge value "host/path[?query]" (a scheme is
// tolerated) into the components entry URLs are built from. A prefix is a
// scheme only when "://" comes before the first '/' or '?': a path or query
// may itself carry a URL ("host/redirect?to=https://other/x").
func splitPurgeURL(val string) (host, path, query string, hasQuery, ok bool) {
	val = strings.TrimSpace(val)
	if i := strings.Index(val, "://"); i >= 0 {
		if j := strings.IndexAny(val, "/?"); j < 0 || i < j {
			val = val[i+3:]
		}
	}
	if val == "" || len(val) > MaxKeyLen {
		return "", "", "", false, false
	}
	u, err := url.Parse("http://" + val)
	if err != nil {
		return "", "", "", false, false
	}
	host = normalizeHost(u.Host)
	if host == "" || strings.ContainsAny(host, "|/") {
		return "", "", "", false, false
	}
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return host, path, u.RawQuery, u.RawQuery != "" || u.ForceQuery, true
}

// parseTags splits Cache-Tag values (comma-separated) into lowercased,
// deduplicated tags, bounded in number and length.
func parseTags(values []string) []string {
	var tags []string
	for _, v := range values {
		for v != "" {
			var el string
			el, v, _ = strings.Cut(v, ",")
			t := strings.ToLower(strings.TrimSpace(el))
			if t == "" || len(t) > maxTagLen || slices.Contains(tags, t) {
				continue
			}
			if len(tags) == maxTags {
				return tags
			}
			tags = append(tags, t)
		}
	}
	return tags
}
