package security

import (
	"bytes"
	"crypto/tls"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security/access"
	"github.com/Praximations/cloudflare/internal/edge/security/internal/lenient"
	"github.com/Praximations/cloudflare/internal/policy"
)

// Signal names under which the stage memoises expensive signals in
// reqctx.Info.Signal. Later stages may read them; the values are
// policy.Value, except SignalAuth (*access.Result: an invalid, empty result
// when the zone has no Access section; nil when its Access section is
// unusable).
const (
	SignalBody       = "http.request.body"
	SignalBotScore   = "bot.score"
	SignalBotCleared = "bot.cleared"
	SignalAuth       = "auth"
)

// env implements policy.Env for one request. Fields are computed on first
// use and memoised; it is used by one goroutine at a time (the request's).
//
// Every value a reference builds (a concatenation, a join of several
// header values, a canonicalised header name) is memoised: the cost model
// charges a field reference a few units whatever the value's length, so a
// reference must not copy it. A rule may read a field hundreds of times.
// The query arguments and the cookies are parsed into maps once, on the
// first reference to http.request.args or http.request.cookies, in time
// linear in the query or Cookie header (joinPairs): that parse is not
// charged, and is bounded by the proxy's 8 KiB limits on both (about
// 0.25-0.35 ms each at the worst, thousands of pairs; BenchmarkPolicyCPU
// map-fields).
type env struct {
	v    *View
	zone *zoneView
	info *reqctx.Info
	r    *http.Request

	path, rawPath, query *string
	uri, version         *string
	named                [nNamedHeaders]*string // joined values of the header fields
	headers              map[string]string      // http.request.headers, by lowercase name
	cookies              map[string]string
	args                 map[string]string
	ip                   netip.Addr
	ipDone               bool
	countryV             *policy.Value
	cert                 *access.ClientCert
	// io is the time spent outside the zone's rules (reading the body,
	// writing responses, Options.Country), which is not charged to the
	// zone's policy CPU (Options.ZoneCPUShare).
	io time.Duration
	// slot is the zone's account whose evaluation slot the current phase
	// holds (nil: none, or given up meanwhile, see outside), and pool the
	// slot pool it was taken from. slotLost: the phase gave it up and
	// could not get it back within the wait; every field then reads
	// unknown, and the phase fails (see evaluator.eval).
	slot     *zoneCPU
	pool     *slotPool
	slotLost bool
}

// The header fields whose joined values env memoises (env.named).
const (
	hdrUserAgent = iota
	hdrReferer
	hdrCookie
	hdrContentType
	nNamedHeaders
)

// namedHeaders are the canonical names and separators of the header fields.
var namedHeaders = [nNamedHeaders]struct{ name, sep string }{
	hdrUserAgent:   {"User-Agent", ", "},
	hdrReferer:     {"Referer", ", "},
	hdrCookie:      {"Cookie", "; "},
	hdrContentType: {"Content-Type", ", "},
}

func newEnv(v *View, z *zoneView, info *reqctx.Info, r *http.Request) *env {
	return &env{v: v, zone: z, info: info, r: r}
}

// releaseSlot gives the zone's evaluation slot back, if the phase holds it.
func (e *env) releaseSlot() {
	if e.slot != nil {
		e.v.rt.cpu.release(e.pool)
		e.slot, e.pool = nil, nil
	}
}

// outside runs f, which waits for or works for something other than the
// zone's rules (the client sending its body, the composition root's
// Country lookup), without the phase's evaluation slot: a slow client or
// lookup must not hold the zone's slots. Its time, and the wait to get the
// slot back, are not charged to the zone (e.io). A phase that cannot get
// its slot back within the wait reads every field as unknown from then on
// (slotLost) and fails.
func (e *env) outside(f func()) {
	start := e.v.rt.cpu.clock()
	held := e.slot
	e.releaseSlot()
	f()
	if held != nil {
		if pool, _, ok := e.v.rt.cpu.acquire(held); ok {
			e.slot, e.pool = held, pool
		} else {
			e.slotLost = true
		}
	}
	e.io += time.Duration(e.v.rt.cpu.clock() - start)
}

// Get implements policy.Env.
func (e *env) Get(ref policy.FieldRef) policy.Value {
	if e.slotLost {
		return policy.UnknownValue(ref.Field.Type)
	}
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
		if e.version == nil {
			v := "HTTP/" + strconv.Itoa(r.ProtoMajor) + "." + strconv.Itoa(r.ProtoMinor)
			e.version = &v
		}
		return policy.StringValue(*e.version)
	case "http.path":
		return policy.StringValue(e.normPath())
	case "http.path.raw":
		return policy.StringValue(e.rawPathValue())
	case "http.query":
		return policy.StringValue(e.rawQuery())
	case "http.uri":
		if e.uri == nil {
			u := e.rawPathValue()
			if q := e.rawQuery(); q != "" {
				u += "?" + q
			}
			e.uri = &u
		}
		return policy.StringValue(*e.uri)
	case "http.user_agent":
		return policy.StringValue(e.namedHeader(hdrUserAgent))
	case "http.referer":
		return policy.StringValue(e.namedHeader(hdrReferer))
	case "http.cookie":
		return policy.StringValue(e.namedHeader(hdrCookie))
	case "http.request.headers":
		return policy.StringValue(e.header(ref.Key))
	case "http.request.cookies":
		return policy.StringValue(e.cookie(ref.Key))
	case "http.request.args":
		return policy.StringValue(e.arg(ref.Key))
	case "http.request.content_type":
		return policy.StringValue(e.namedHeader(hdrContentType))
	case "http.request.content_length":
		return policy.IntValue(contentLength(r))
	case "http.request.body":
		if v := e.body(); !e.slotLost {
			return v
		}
		return policy.UnknownValue(ref.Field.Type)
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
	if e.countryV == nil {
		v := e.lookupCountry()
		e.countryV = &v
	}
	return *e.countryV
}

func (e *env) lookupCountry() policy.Value {
	f := e.v.rt.opts.Country
	ip := e.clientIP()
	if f == nil || !ip.IsValid() {
		return policy.UnknownValue(policy.TString)
	}
	var c string
	e.outside(func() { c = f(ip) })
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
//
// Behind the proxy's Ingress stage the path never has dot-segments, encoded
// slashes or backslashes, or ';' parameters (such requests are answered 400
// ambiguous_path), so this reduces to percent-decoding there and the WAF,
// the router and the origin agree on the path.
func normalizePath(raw string) string {
	if raw == "" || raw[0] != '/' {
		return raw
	}
	return removeDotSegments(lenient.Unescape(raw, false))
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

// namedHeader returns the values of one of the header fields (namedHeaders)
// joined with its separator, "" when absent.
func (e *env) namedHeader(i int) string {
	if p := e.named[i]; p != nil {
		return *p
	}
	h := namedHeaders[i]
	v := strings.Join(e.r.Header[h.name], h.sep)
	e.named[i] = &v
	return v
}

// header returns a request header (key is lowercase), all values joined
// with ", "; "" when absent. Host is the request's Host.
func (e *env) header(key string) string {
	if key == "host" {
		return e.r.Host
	}
	if v, ok := e.headers[key]; ok {
		return v
	}
	v := ""
	switch vals := e.r.Header[textproto.CanonicalMIMEHeaderKey(key)]; len(vals) {
	case 0:
	case 1:
		v = vals[0]
	default:
		v = strings.Join(vals, ", ")
	}
	if e.headers == nil {
		e.headers = make(map[string]string, 4)
	}
	e.headers[key] = v // keys come from the rules: bounded by the config
	return v
}

// cookie returns the value of the cookies named name, several values
// joined with ", "; "" when absent. The Cookie headers are parsed leniently
// (internal/lenient): values with quotes, backslashes or non-ASCII bytes
// and names that are not tokens are kept, as lenient origins keep them, and
// every cookie of a name is inspected whichever one the origin uses.
func (e *env) cookie(name string) string {
	if e.cookies == nil {
		e.cookies = joinPairs(lenient.Cookies(e.r.Header["Cookie"], 0))
	}
	return e.cookies[name]
}

// arg returns a decoded query argument, multiple values joined with ", ";
// "" when absent. The query is parsed leniently (internal/lenient): pairs
// are split on '&' only, '+' is a space, and an invalid escape is kept
// verbatim rather than dropping the pair.
func (e *env) arg(name string) string {
	if e.args == nil {
		e.args = joinPairs(lenient.Query(e.rawQuery()))
	}
	return e.args[name]
}

// joinPairs maps each name to its values joined with ", ", in order. It
// takes time and memory linear in the pairs, however often a name repeats:
// the joined length of a repeated name is summed first and its values are
// then copied once, into a buffer of that size. (Appending each value to
// the joined value so far copied that value again for every repetition: a
// query of 4,000 "a&" pairs, or a Cookie header of 2,000 "a=;" pairs, made
// the first reference to an argument or a cookie copy megabytes, while the
// cost model charges a reference a few units.)
func joinPairs(pairs []lenient.Pair) map[string]string {
	m := map[string]string{}
	var size map[string]int // joined length of the names seen twice or more
	for _, p := range pairs {
		first, ok := m[p.Name]
		switch {
		case !ok:
			m[p.Name] = p.Value
		case size == nil:
			size = map[string]int{p.Name: len(first) + len(", ") + len(p.Value)}
		default:
			n, ok := size[p.Name]
			if !ok {
				n = len(first)
			}
			size[p.Name] = n + len(", ") + len(p.Value)
		}
	}
	if size == nil {
		return m
	}
	joined := make(map[string]*strings.Builder, len(size))
	for _, p := range pairs {
		n, ok := size[p.Name]
		if !ok {
			continue
		}
		b := joined[p.Name]
		if b == nil {
			b = &strings.Builder{}
			b.Grow(n)
			joined[p.Name] = b
		} else {
			b.WriteString(", ")
		}
		b.WriteString(p.Value)
	}
	for name, b := range joined {
		m[name] = b.String()
	}
	return m
}

// ---- body ----------------------------------------------------------------------

// body returns the buffered body prefix (memoised as SignalBody).
func (e *env) body() policy.Value {
	v, _ := e.info.Signal(SignalBody, func() any { return e.readBody() }).(policy.Value)
	return v
}

// readBody buffers at most MaxBodyInspect bytes of the body (the prefix
// http.request.body exposes, whatever the body's declared length) and
// restores r.Body so that later stages (and the origin) receive the whole
// body. The body is not read, and the field is unknown, when it is
// compressed (a gzip, deflate, br, zstd or compress coding among its
// Content-Encoding values) or is of a single, non-text media type. An
// unrecognised coding is inspected raw (no origin can decode it, so it sees
// the raw bytes or rejects the request), and so is a body whose Content-Type
// is missing or ambiguous (several values). A read error also makes it
// unknown; the restored body then returns the same error to the next
// reader. Rules that must not let an uninspectable body through can test
// `not known(http.request.body)`.
func (e *env) readBody() policy.Value {
	r := e.r
	unknown := policy.UnknownValue(policy.TString)
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return policy.StringValue("")
	}
	if compressed(r.Header.Values("Content-Encoding")) {
		return unknown
	}
	if !inspectable(r.Header.Values("Content-Type")) {
		return unknown
	}
	n := e.v.rt.opts.MaxBodyInspect
	if r.ContentLength > 0 && r.ContentLength < int64(n) {
		n = int(r.ContentLength)
	}
	buf := make([]byte, n)
	var read int
	var err error
	e.outside(func() { read, err = io.ReadFull(r.Body, buf) }) // waits for the client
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

// compressed reports whether any of the Content-Encoding values lists a
// compression coding the edge does not decode.
func compressed(values []string) bool {
	for _, v := range values {
		for _, c := range strings.Split(v, ",") {
			switch strings.ToLower(strings.TrimSpace(c)) {
			case "gzip", "x-gzip", "deflate", "br", "zstd", "compress", "x-compress":
				return true
			}
		}
	}
	return false
}

// inspectable reports whether a body with these Content-Type values is
// inspected: unless there is exactly one value and it names a non-text
// media type. Several values, or one with a comma, are ambiguous (origins
// pick different ones) and are inspected.
func inspectable(values []string) bool {
	if len(values) != 1 || strings.Contains(values[0], ",") {
		return true
	}
	return textLike(values[0])
}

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

// authResult is the request's access verification result (memoised as
// SignalAuth). Without an Access section no credential can verify: the
// result is known and invalid. nil (auth.* unknown) only when the zone's
// Access section is unusable; phases reading auth.* are then broken and
// fail closed.
func (e *env) authResult() *access.Result {
	res, _ := e.info.Signal(SignalAuth, func() any {
		switch {
		case e.zone.authBroken:
			return (*access.Result)(nil)
		case e.zone.access == nil:
			return &access.Result{Details: []string{"the zone has no access configuration"}}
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
		// A request without a verified JWT has no claims: "" like a
		// claim missing from a verified token, so `!=` and `not` rules on
		// claims fail closed.
		return policy.StringValue(res.Claims[ref.Key])
	}
	return policy.UnknownValue(ref.Field.Type)
}

// clientCert returns a tls.client.* signal. When the zone requests no
// client certificate none can be verified: verified is false and the
// subject and fingerprint are "". The signals are unknown only when the
// zone's Access section is unusable (phases reading them are broken).
func (e *env) clientCert(name string) policy.Value {
	if e.zone.authBroken {
		if name == "tls.client.verified" {
			return policy.UnknownValue(policy.TBool)
		}
		return policy.UnknownValue(policy.TString)
	}
	if e.cert == nil {
		cc := e.zone.access.ClientCert(e.r) // nil Verifier: nothing requested
		e.cert = &cc
	}
	cc := e.cert
	switch name {
	case "tls.client.verified":
		return policy.BoolValue(cc.Verified)
	case "tls.client.subject":
		return policy.StringValue(cc.Subject)
	}
	return policy.StringValue(cc.Fingerprint)
}
