package security

import (
	"bytes"
	"crypto/tls"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Signal names under which the stage memoises expensive signals in
// reqctx.Info.Signal. Later stages may read them; the values are
// policy.Value, except SignalAuth (*access.Result, nil when the zone has no
// Access section).
const (
	SignalBody       = "http.request.body"
	SignalBotScore   = "bot.score"
	SignalBotCleared = "bot.cleared"
	SignalAuth       = "auth"
)

// env implements policy.Env for one request. Fields are computed on first
// use and memoised; it is used by one goroutine at a time (the request's).
type env struct {
	v    *View
	zone *zoneView
	info *reqctx.Info
	r    *http.Request

	path, rawPath, query *string
	cookies              map[string]string
	args                 url.Values
	ip                   netip.Addr
	ipDone               bool
	cert                 *access.ClientCert
}

func newEnv(v *View, z *zoneView, info *reqctx.Info, r *http.Request) *env {
	return &env{v: v, zone: z, info: info, r: r}
}

// Get implements policy.Env.
func (e *env) Get(ref policy.FieldRef) policy.Value {
	r := e.r
	switch ref.Name {
	case "http.host":
		return policy.StringValue(e.host())
	case "http.method":
		return policy.StringValue(r.Method)
	case "http.scheme":
		if e.isTLS() {
			return policy.StringValue("https")
		}
		return policy.StringValue("http")
	case "http.version":
		return policy.StringValue("HTTP/" + strconv.Itoa(r.ProtoMajor) + "." + strconv.Itoa(r.ProtoMinor))
	case "http.path":
		return policy.StringValue(e.normPath())
	case "http.path.raw":
		return policy.StringValue(e.rawPathValue())
	case "http.query":
		return policy.StringValue(e.rawQuery())
	case "http.uri":
		if q := e.rawQuery(); q != "" {
			return policy.StringValue(e.rawPathValue() + "?" + q)
		}
		return policy.StringValue(e.rawPathValue())
	case "http.user_agent":
		return policy.StringValue(strings.Join(r.Header.Values("User-Agent"), ", "))
	case "http.referer":
		return policy.StringValue(strings.Join(r.Header.Values("Referer"), ", "))
	case "http.cookie":
		return policy.StringValue(strings.Join(r.Header.Values("Cookie"), "; "))
	case "http.request.headers":
		return policy.StringValue(e.header(ref.Key))
	case "http.request.cookies":
		return policy.StringValue(e.cookie(ref.Key))
	case "http.request.args":
		return policy.StringValue(e.arg(ref.Key))
	case "http.request.content_type":
		return policy.StringValue(strings.Join(r.Header.Values("Content-Type"), ", "))
	case "http.request.content_length":
		return policy.IntValue(contentLength(r))
	case "http.request.body":
		return e.body()
	case "ip.src":
		return policy.IPValue(e.clientIP())
	case "ip.src.country":
		return e.country()
	case "ssl":
		return policy.BoolValue(e.isTLS())
	case "tls.version":
		return policy.StringValue(tlsVersion(r.TLS))
	case "tls.client.verified", "tls.client.subject", "tls.client.fingerprint":
		return e.clientCert(ref.Name)
	case "zone.name":
		return policy.StringValue(e.zone.name)
	case "bot.score":
		return e.botScore()
	case "bot.verified":
		// Verified-bot detection is not implemented: no request is a
		// known good bot.
		return policy.BoolValue(false)
	case "bot.cleared":
		return e.cleared()
	case "auth.valid", "auth.method", "auth.subject", "auth.claims":
		return e.auth(ref)
	}
	return policy.UnknownValue(ref.Field.Type)
}

func (e *env) isTLS() bool { return e.info.TLS || e.r.TLS != nil }

func (e *env) host() string {
	if e.info.Host != "" {
		return e.info.Host
	}
	return normalizeHost(e.r.Host)
}

// normalizeHost lowercases a Host value and strips the port and trailing dot.
func normalizeHost(h string) string {
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			h = h[1:end]
		}
	} else if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.IndexByte(h, ':') == i {
		h = h[:i]
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

func (e *env) clientIP() netip.Addr {
	if !e.ipDone {
		e.ipDone = true
		e.ip = clientAddr(e.info, e.r)
	}
	return e.ip
}

// clientAddr is the visitor address: the one ingress recorded, else the
// connection's remote address. Never taken from headers.
func clientAddr(info *reqctx.Info, r *http.Request) netip.Addr {
	if info.ClientIP.IsValid() {
		return info.ClientIP.Unmap()
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(r.RemoteAddr); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

func (e *env) country() policy.Value {
	f := e.v.rt.opts.Country
	ip := e.clientIP()
	if f == nil || !ip.IsValid() {
		return policy.UnknownValue(policy.TString)
	}
	c := f(ip)
	if len(c) != 2 || !isASCIILetter(c[0]) || !isASCIILetter(c[1]) {
		return policy.UnknownValue(policy.TString)
	}
	return policy.StringValue(strings.ToUpper(c))
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func tlsVersion(cs *tls.ConnectionState) string {
	if cs == nil {
		return ""
	}
	switch cs.Version {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	}
	return ""
}

func contentLength(r *http.Request) int64 {
	if _, declared := r.Header["Content-Length"]; declared || r.ContentLength > 0 {
		if r.ContentLength < 0 {
			return -1
		}
		return r.ContentLength
	}
	return -1
}

// ---- path, query, headers, cookies, arguments ---------------------------------

// rawPathValue is the request path exactly as received, without the query.
func (e *env) rawPathValue() string {
	if e.rawPath == nil {
		p := rawRequestPath(e.r)
		e.rawPath = &p
	}
	return *e.rawPath
}

func (e *env) rawQuery() string {
	if e.query == nil {
		q := ""
		if t := rawPathQuery(e.r.RequestURI); strings.HasPrefix(t, "/") {
			if i := strings.IndexByte(t, '?'); i >= 0 {
				q = t[i+1:]
			}
		} else if e.r.URL != nil {
			q = e.r.URL.RawQuery
		}
		e.query = &q
	}
	return *e.query
}

func (e *env) normPath() string {
	if e.path == nil {
		p := normalizePath(e.rawPathValue())
		e.path = &p
	}
	return *e.path
}

// rawRequestPath returns r's path as received (origin-form or the path of
// an absolute-form target), falling back to the escaped URL path.
func rawRequestPath(r *http.Request) string {
	p := rawPathQuery(r.RequestURI)
	if p == "" || p[0] != '/' {
		if p == "*" {
			return p
		}
		p = ""
		if r.URL != nil {
			p = r.URL.EscapedPath()
		}
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return p
}

// rawPathQuery returns the path and query of a request target as received:
// origin-form as is, absolute-form without its scheme and authority.
func rawPathQuery(target string) string {
	if target == "" || target[0] == '/' {
		return target
	}
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+len("://"):]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if rest[j] == '?' {
				return "/" + rest[j:]
			}
			return rest[j:]
		}
		return "/"
	}
	return target
}

// normalizePath is the http.path normalisation: percent-decode (a "%" not
// followed by two hex digits is kept verbatim), then resolve "." and ".."
// segments (RFC 3986 §5.2.4). Duplicate slashes are kept. Decoding comes
// first so that encoded dot-segments ("%2e%2e") and encoded slashes are
// resolved the way decoding origins resolve them.
func normalizePath(raw string) string {
	if raw == "" || raw[0] != '/' {
		return raw
	}
	return removeDotSegments(percentDecode(raw))
}

func percentDecode(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		b = append(b, c)
	}
	return string(b)
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// removeDotSegments resolves "." and ".." segments of an absolute path,
// keeping empty segments (duplicate slashes). ".." at the root stays at
// the root.
func removeDotSegments(p string) string {
	if !strings.Contains(p, "/.") {
		return p
	}
	segs := strings.Split(p[1:], "/")
	out := make([]string, 0, len(segs))
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, s)
		}
	}
	return "/" + strings.Join(out, "/")
}

// header returns a request header (key is lowercase), all values joined
// with ", "; "" when absent. Host is the request's Host.
func (e *env) header(key string) string {
	if key == "host" {
		return e.r.Host
	}
	vals := e.r.Header[textproto.CanonicalMIMEHeaderKey(key)]
	switch len(vals) {
	case 0:
		return ""
	case 1:
		return vals[0]
	}
	return strings.Join(vals, ", ")
}

// cookie returns the value of the first cookie named name; "" when absent.
func (e *env) cookie(name string) string {
	if e.cookies == nil {
		e.cookies = map[string]string{}
		for _, c := range e.r.Cookies() {
			if _, ok := e.cookies[c.Name]; !ok {
				e.cookies[c.Name] = c.Value
			}
		}
	}
	return e.cookies[name]
}

// arg returns a decoded query argument, multiple values joined with ", ";
// "" when absent. Malformed pairs are skipped.
func (e *env) arg(name string) string {
	if e.args == nil {
		e.args, _ = url.ParseQuery(e.rawQuery())
		if e.args == nil {
			e.args = url.Values{}
		}
	}
	return strings.Join(e.args[name], ", ")
}

// ---- body ----------------------------------------------------------------------

// body returns the buffered body prefix (memoised as SignalBody).
func (e *env) body() policy.Value {
	v, _ := e.info.Signal(SignalBody, func() any { return e.readBody() }).(policy.Value)
	return v
}

// readBody buffers at most MaxBodyInspect bytes of the body and restores
// r.Body so that later stages (and the origin) receive the whole body. The
// body is not read, and the field is unknown, when it is declared larger
// than MaxInspectContentLength, is not of a text-like media type, or is
// content-encoded. A read error also makes it unknown; the restored body
// then returns the same error to the next reader.
func (e *env) readBody() policy.Value {
	r := e.r
	unknown := policy.UnknownValue(policy.TString)
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return policy.StringValue("")
	}
	if r.ContentLength > MaxInspectContentLength {
		return unknown
	}
	if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		return unknown
	}
	if !textLike(r.Header.Get("Content-Type")) {
		return unknown
	}
	n := e.v.rt.opts.MaxBodyInspect
	if r.ContentLength > 0 && r.ContentLength < int64(n) {
		n = int(r.ContentLength)
	}
	buf := make([]byte, n)
	read, err := io.ReadFull(r.Body, buf)
	buf = buf[:read]
	r.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(buf), r.Body), body: r.Body}
	switch err {
	case nil, io.EOF, io.ErrUnexpectedEOF:
		return policy.StringValue(string(buf))
	}
	return unknown
}

// replayBody serves the buffered prefix, then the rest of the original
// body; Close closes the original.
type replayBody struct {
	io.Reader
	body io.ReadCloser
}

func (b *replayBody) Close() error { return b.body.Close() }

// textLike reports whether a body of this media type is worth inspecting.
// A missing Content-Type counts as text-like, so omitting it does not hide
// a body from the rules.
func textLike(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	}
	switch {
	case strings.HasPrefix(mt, "text/"),
		strings.HasSuffix(mt, "+json"), strings.HasSuffix(mt, "+xml"):
		return true
	}
	switch mt {
	case "application/json", "application/x-www-form-urlencoded", "application/xml",
		"application/javascript", "application/graphql", "application/x-ndjson",
		"multipart/form-data":
		return true
	}
	return false
}

// ---- module signals --------------------------------------------------------------

func (e *env) botScore() policy.Value {
	v, _ := e.info.Signal(SignalBotScore, func() any {
		if s, ok := e.zone.scorer.Score(e.r); ok {
			return policy.IntValue(int64(s))
		}
		return policy.UnknownValue(policy.TInt)
	}).(policy.Value)
	return v
}

func (e *env) cleared() policy.Value {
	v, _ := e.info.Signal(SignalBotCleared, func() any {
		return policy.BoolValue(e.zone.challenger.ClearedRequest(e.r, e.clientIP(), e.v.rt.now()))
	}).(policy.Value)
	return v
}

func (e *env) authResult() *access.Result {
	res, _ := e.info.Signal(SignalAuth, func() any {
		if e.zone.access == nil {
			return (*access.Result)(nil)
		}
		res := e.zone.access.Verify(e.r)
		if e.info.Tracing() {
			for _, d := range res.Details {
				e.info.Trace("access", d)
			}
		}
		return res
	}).(*access.Result)
	return res
}

func (e *env) auth(ref policy.FieldRef) policy.Value {
	res := e.authResult()
	if res == nil {
		return policy.UnknownValue(ref.Field.Type)
	}
	switch ref.Name {
	case "auth.valid":
		return policy.BoolValue(res.Valid)
	case "auth.method":
		return policy.StringValue(res.Method)
	case "auth.subject":
		return policy.StringValue(res.Subject)
	case "auth.claims":
		if res.Method != access.MethodJWT {
			return policy.UnknownValue(policy.TString)
		}
		return policy.StringValue(res.Claims[ref.Key])
	}
	return policy.UnknownValue(ref.Field.Type)
}

func (e *env) clientCert(name string) policy.Value {
	if e.cert == nil {
		cc := e.zone.access.ClientCert(e.r)
		e.cert = &cc
	}
	cc := e.cert
	if !cc.Requested {
		switch name {
		case "tls.client.verified":
			return policy.UnknownValue(policy.TBool)
		}
		return policy.UnknownValue(policy.TString)
	}
	switch name {
	case "tls.client.verified":
		return policy.BoolValue(cc.Verified)
	case "tls.client.subject":
		return policy.StringValue(cc.Subject)
	}
	return policy.StringValue(cc.Fingerprint)
}
