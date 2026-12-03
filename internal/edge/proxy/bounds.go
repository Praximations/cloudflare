package proxy

import (
	"net/http"
	"strings"
)

// headerLineOverhead is what each header line adds besides its name and
// value: ": " and CRLF.
const headerLineOverhead = 4

// checkBounds returns 414 when r's path and query exceed MaxURIBytes, 431
// when one header field or all header lines exceed their bounds, else 0.
//
// A header field is measured with all its values joined by ", ", the form
// the policy engine evaluates (http.request.headers[k]); otherwise a value
// split across several lines of one field could evade a rule through
// truncation. The total counts every line as name + value + 4 bytes, the
// Host line included, and inbound X-Edge-* headers (they were received,
// even though they are stripped afterwards).
func (v *View) checkBounds(r *http.Request) int {
	o := &v.rt.opts
	if uriLen(r) > o.MaxURIBytes {
		return http.StatusRequestURITooLong
	}
	total := 0
	if r.Host != "" {
		total = len("Host") + len(r.Host) + headerLineOverhead
	}
	for k, vs := range r.Header {
		if len(vs) == 0 {
			continue
		}
		joined := len(", ") * (len(vs) - 1)
		for _, val := range vs {
			joined += len(val)
			total += len(k) + len(val) + headerLineOverhead
		}
		if joined > o.MaxHeaderValueBytes || total > o.MaxTotalHeaderBytes {
			return http.StatusRequestHeaderFieldsTooLarge
		}
	}
	return 0
}

// uriLen is the length of r's path plus "?" and the query (no "?" when the
// query is empty), as the policy engine's http.uri sees it. It takes the
// larger of the form received (RequestURI) and the escaped form derived from
// r.URL, which can be longer (re-encoded raw UTF-8), so that no
// representation a later stage derives from an accepted request exceeds the
// bound.
func uriLen(r *http.Request) int {
	n := 0
	if r.URL != nil {
		n = len(r.URL.EscapedPath())
		if r.URL.RawQuery != "" {
			n += 1 + len(r.URL.RawQuery)
		}
	}
	return max(n, len(rawPathQuery(r.RequestURI)))
}

// rawPathQuery returns the path and query of a request target as received:
// origin-form ("/p?q") as is, absolute-form ("http://h/p?q") without its
// scheme and authority. Other forms ("*", authority-form) are returned as is.
func rawPathQuery(target string) string {
	if target == "" || target[0] == '/' {
		return target
	}
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+len("://"):]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			return rest[j:]
		}
		return ""
	}
	return target
}

// requestPath is r's path as received, without the query (reqctx.Info.Path),
// cut at limit bytes; only a request rejected as too large can exceed it.
// Targets without a path (authority-form, absolute-form without one) fall
// back to the escaped path of r.URL.
func requestPath(r *http.Request, limit int) string {
	p := rawPathQuery(r.RequestURI)
	if p != "*" && (p == "" || p[0] != '/') {
		p = ""
		if r.URL != nil {
			p = r.URL.EscapedPath()
		}
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if len(p) > limit {
		p = p[:limit]
	}
	return p
}
