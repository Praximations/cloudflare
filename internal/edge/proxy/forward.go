package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"strings"
	"sync/atomic"

	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// forwarder is the dispatch stage: it picks a pool and origin and proxies the
// request with httputil.ReverseProxy, retrying once on a dial failure.
type forwarder struct {
	v     *View
	proxy *httputil.ReverseProxy
}

func newForwarder(v *View) *forwarder {
	f := &forwarder{v: v}
	f.proxy = &httputil.ReverseProxy{
		Rewrite:        f.rewrite,
		Transport:      roundTripFunc(f.roundTrip),
		ModifyResponse: f.modifyResponse,
		ErrorHandler:   f.errorHandler,
		BufferPool:     &v.rt.bufPool,
		ErrorLog:       slog.NewLogLogger(v.rt.log.Handler(), slog.LevelWarn),
	}
	return f
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type attemptKey struct{}

// attempt is the per-request forwarding state, carried in the request
// context into the ReverseProxy callbacks. It is only touched by the
// goroutine serving the request.
type attempt struct {
	info       *reqctx.Info
	sel        selection
	scheme     string
	hostHeader string // Host sent to the origin
	sni        string // TLS server name to the origin ("" for IP hosts)
	verify     bool
	allowRetry bool
	retry      bool  // set by errorHandler: retry on another origin
	err        error // transport error that triggered the retry
	abort      bool  // set by errorHandler: the visitor failed; abort the response

	// hs records the TLS handshake outcome of the attempt's new origin
	// connections (https origins only; nil otherwise), for classifyError.
	hs *handshakeTrace

	// bodyFailed is set when reading the visitor's request body failed
	// (see visitorBody). The body may be read by a transport goroutine.
	bodyFailed atomic.Bool
}

// selection is a chosen origin and where it came from.
type selection struct {
	poolIdx  int // index into the route's pool list
	pool     *poolView
	origin   *originView
	failOpen bool
}

func (f *forwarder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v := f.v
	info := reqctx.From(r.Context())
	hv := v.hostFor(r, info)
	if hv == nil {
		writeEdgeError(w, r, info, http.StatusMisdirectedRequest, reqctx.ErrUnknownHost)
		return
	}
	var route *routeView
	if info.RouteID != "" {
		route = hv.byID[info.RouteID]
	}
	pools := info.Pools
	if pools == nil && route != nil {
		pools = route.pools
	}

	sel, ok := v.selectOrigin(pools, info)
	if !ok {
		writeEdgeError(w, r, info, http.StatusServiceUnavailable, reqctx.ErrNoOrigins)
		return
	}

	st := &attempt{info: info, hostHeader: r.Host}
	if route != nil && route.hostHeader != "" {
		st.hostHeader = route.hostHeader
	}
	if h := normalizeHost(st.hostHeader); h != "" && !isIP(h) {
		st.sni = h
	}
	switch hv.zone.mode {
	case sslFull:
		st.scheme = "https"
	case sslStrict:
		st.scheme, st.verify = "https", true
	default: // off, flexible
		st.scheme = "http"
	}
	noBody := r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0
	ctx := context.WithValue(r.Context(), attemptKey{}, st)
	if st.scheme == "https" {
		// One trace per request, reset per attempt: it tells a TLS
		// handshake failure from an unreachable origin (classifyError),
		// and records the key exchange of each completed one (TLSKex).
		st.hs = newHandshakeTrace()
		st.hs.kex = f.v.rt.opts.TLSKex
		ctx = httptrace.WithClientTrace(ctx, &st.hs.trace)
	}
	r = r.WithContext(ctx)

	for try := 0; ; try++ {
		st.sel = sel
		st.allowRetry = try == 0 && noBody
		st.retry, st.err = false, nil
		st.hs.reset()
		info.PoolID, info.OriginKey = sel.pool.id, sel.origin.key

		f.serveAttempt(w, r, sel.origin)

		if st.abort {
			// The visitor is gone or its request body broke: there is no
			// one (or no complete request) to answer. Abort the response,
			// as ReverseProxy does when copying a response fails (outside
			// a server, e.g. in tests, just return).
			if r.Context().Value(http.ServerContextKey) != nil {
				panic(http.ErrAbortHandler) // archtest:allow-panic — net/http's documented way to abort a response
			}
			return
		}
		if !st.retry {
			return
		}
		failed := sel.origin.key
		next, ok := v.selectRetry(pools, sel, info, failed)
		if !ok {
			f.fail(w, r, st, st.err)
			return
		}
		v.rt.log.Debug("retrying on another origin after a dial failure",
			"request_id", info.ID, "failed", failed, "next", next.origin.key, "error", st.err.Error())
		sel = next
	}
}

// serveAttempt proxies r to o, keeping o's in-flight count. The count is
// released even when ReverseProxy aborts the response with
// http.ErrAbortHandler (the origin or the client failed mid-body), so
// least_requests balancing never sees a leaked request.
func (f *forwarder) serveAttempt(w http.ResponseWriter, r *http.Request, o *originView) {
	o.inflight.Add(1)
	defer o.inflight.Add(-1)
	f.proxy.ServeHTTP(w, r)
}

// selectOrigin applies the failover policy: the first pool (in route order)
// with at least min_healthy healthy, un-ejected origins wins; if none does,
// fail open on the first pool that has origins.
func (v *View) selectOrigin(pools []string, info *reqctx.Info) (selection, bool) {
	var buf [maxPoolOrigins]*originView
	for i, pid := range pools {
		p := v.pools[pid]
		if p == nil || len(p.origins) == 0 {
			continue
		}
		cands := v.candidates(p, buf[:0], false, "")
		if len(cands) > 0 && len(cands) >= p.minHealthy {
			return selection{poolIdx: i, pool: p, origin: v.pick(p, cands, info)}, true
		}
	}
	for i, pid := range pools {
		p := v.pools[pid]
		if p == nil {
			continue
		}
		cands := v.candidates(p, buf[:0], true, "")
		if len(cands) > 0 {
			return selection{poolIdx: i, pool: p, origin: v.pick(p, cands, info), failOpen: true}, true
		}
	}
	return selection{}, false
}

// selectRetry picks the alternate origin for a retry: another candidate of
// the same pool, falling through to the following pools. The fail-open mode
// of the first attempt is kept.
func (v *View) selectRetry(pools []string, prev selection, info *reqctx.Info, exclude string) (selection, bool) {
	var buf [maxPoolOrigins]*originView
	for i := prev.poolIdx; i < len(pools); i++ {
		p := v.pools[pools[i]]
		if p == nil {
			continue
		}
		cands := v.candidates(p, buf[:0], prev.failOpen, exclude)
		if len(cands) > 0 {
			return selection{poolIdx: i, pool: p, origin: v.pick(p, cands, info), failOpen: prev.failOpen}, true
		}
	}
	return selection{}, false
}

// candidates appends the usable origins of p to dst: all of them when
// failOpen, otherwise those that are actively healthy and not ejected.
func (v *View) candidates(p *poolView, dst []*originView, failOpen bool, exclude string) []*originView {
	hv, pv := v.rt.opts.Health, v.rt.opts.Passive
	for _, o := range p.origins {
		if o.key == exclude {
			continue
		}
		if !failOpen {
			if hv != nil && !hv.Healthy(o.key) {
				continue
			}
			if pv != nil && pv.Ejected(o.key) {
				continue
			}
		}
		dst = append(dst, o)
	}
	return dst
}

func (v *View) pick(p *poolView, cands []*originView, info *reqctx.Info) *originView {
	if len(cands) == 1 {
		return cands[0]
	}
	switch p.strategy {
	case stratRandom:
		return pickRandom(cands, rand.IntN)
	case stratIPHash:
		return pickIPHash(cands, info.ClientIP)
	case stratLeastRequests:
		return pickLeastRequests(cands, rand.IntN)
	default:
		return p.pickRoundRobin(cands)
	}
}

// rewrite builds the outbound request.
func (f *forwarder) rewrite(pr *httputil.ProxyRequest) {
	st := pr.In.Context().Value(attemptKey{}).(*attempt)
	out := pr.Out
	o := st.sel.origin
	if o.tunnelID != "" {
		out.URL.Scheme = "http"
		out.URL.Host = normalizeHost(st.hostHeader)
		if out.URL.Host == "" {
			out.URL.Host = o.tunnelID
		}
	} else {
		out.URL.Scheme = st.scheme
		out.URL.Host = o.hostport(st.scheme)
	}
	out.URL.User = nil
	out.Host = st.hostHeader
	if out.Body != nil && out.Body != http.NoBody {
		out.Body = &visitorBody{ReadCloser: out.Body, st: st}
	}

	deleteVisitorEdgeHeaders(out.Header)
	if prior := pr.In.Header["X-Forwarded-For"]; len(prior) > 0 {
		out.Header["X-Forwarded-For"] = append([]string(nil), prior...)
	}
	pr.SetXForwarded()
	if st.info.ClientIP.IsValid() {
		ip := st.info.ClientIP.String()
		out.Header.Set(headerEdgeClientIP, ip)
		// Origins that trust the conventional client-IP headers must see
		// the socket address, never a value the visitor chose: both are
		// always overwritten (there is no passthrough option).
		out.Header.Set(headerRealIP, ip)
		out.Header.Set(headerTrueClientIP, ip)
	} else {
		out.Header.Del(headerRealIP)
		out.Header.Del(headerTrueClientIP)
	}
	if st.info.ID != "" {
		out.Header.Set(headerEdgeRequestID, st.info.ID)
	}
	if tok := f.v.loopToken; tok != "" {
		out.Header.Add("CDN-Loop", tok)
	}
}

// visitorBody wraps the visitor's request body on its way to the origin and
// records a failed read: a visitor that disconnects mid-body or sends a
// malformed chunked body makes the origin round trip fail, and that must
// neither be blamed on the origin (passive health) nor be answered as an
// origin failure. Reads after Close (the transport giving up on the body
// after an origin-side failure) are not visitor failures.
type visitorBody struct {
	io.ReadCloser
	st     *attempt
	closed atomic.Bool
}

func (b *visitorBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && !b.closed.Load() && !errors.Is(err, http.ErrBodyReadAfterClose) {
		b.st.bodyFailed.Store(true)
	}
	return n, err
}

func (b *visitorBody) Close() error {
	b.closed.Store(true)
	return b.ReadCloser.Close()
}

// tunnelError means a tunnel origin had no connected tunnel; nothing was
// sent, so it is retryable like a dial failure.
type tunnelError struct{ id string }

func (e *tunnelError) Error() string { return "proxy: tunnel " + e.id + " is not connected" }

func (f *forwarder) roundTrip(req *http.Request) (*http.Response, error) {
	st, _ := req.Context().Value(attemptKey{}).(*attempt)
	if st == nil {
		return nil, errors.New("proxy: missing forwarding state")
	}
	o := st.sel.origin
	if o.tunnelID != "" {
		tunnels := f.v.rt.opts.Tunnels
		if tunnels == nil {
			return nil, &tunnelError{id: o.tunnelID}
		}
		rt, ok := tunnels(o.tunnelID)
		if !ok || rt == nil {
			return nil, &tunnelError{id: o.tunnelID}
		}
		return rt.RoundTrip(req)
	}
	k := transportKey{scheme: st.scheme, sni: st.sni, verify: st.verify}
	var caRoots *x509.CertPool
	if ca := st.sel.pool.ca; st.verify && ca.key != "" {
		// The pool's own origin CA bundle (originca.go); its key (the
		// bundle's full SHA-256) keeps the transports (and their pooled
		// connections) of different bundles apart.
		k.ca, caRoots = ca.key, ca.roots
	}
	return f.v.rt.transport(k, caRoots).RoundTrip(req)
}

func (f *forwarder) modifyResponse(res *http.Response) error {
	st := res.Request.Context().Value(attemptKey{}).(*attempt)
	switch {
	case st.bodyFailed.Load():
		// The origin answered a request whose body never fully arrived:
		// whatever it said says nothing about its health.
	case res.StatusCode == http.StatusBadGateway, res.StatusCode == http.StatusServiceUnavailable,
		res.StatusCode == http.StatusGatewayTimeout:
		f.record(st, false)
	default:
		f.record(st, true)
	}
	deleteEdgeHeaders(res.Header)
	if st.info.ID != "" {
		res.Header.Set(headerEdgeRequestID, st.info.ID)
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		if z := f.v.zones[st.info.ZoneName]; z != nil && z.hsts != "" {
			// ReverseProxy writes the 101 itself after the hijack and adds
			// the origin's header to the map Ingress's recorder already
			// set (hsts.go): drop the origin's, or the visitor would get
			// two values (or one over plain HTTP). Other responses go
			// through the recorder, which replaces the value.
			res.Header.Del(headerSTS)
		}
	}
	return nil
}

func (f *forwarder) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	st := r.Context().Value(attemptKey{}).(*attempt)
	if r.Context().Err() != nil || st.bodyFailed.Load() {
		// The client went away (or the server is shutting down), or its
		// request body broke (disconnect mid-body, malformed chunked
		// encoding): a visitor-side failure that is never the origin's. The
		// response is aborted rather than left empty, which net/http would
		// send as an implicit 200 to a client that is still reading.
		f.v.rt.log.Debug("visitor failed mid-request; aborting", "request_id", st.info.ID,
			"origin", st.sel.origin.key, "error", errString(err))
		st.info.EdgeError = reqctx.ErrClientClosed
		st.abort = true
		return
	}
	f.record(st, false)
	if st.allowRetry && isDialError(err) {
		st.retry, st.err = true, err
		return
	}
	f.fail(w, r, st, err)
}

// fail answers with the edge error matching err.
func (f *forwarder) fail(w http.ResponseWriter, r *http.Request, st *attempt, err error) {
	tunnel := st.sel.origin.tunnelID != ""
	var hsErr error
	if !tunnel {
		hsErr = st.hs.failed()
	}
	status, code := classifyError(err, tunnel, hsErr)
	f.v.rt.log.Warn("origin request failed",
		"request_id", st.info.ID, "pool", st.sel.pool.id, "origin", st.sel.origin.key,
		"edge_error", code, "error", errString(err))
	writeEdgeError(w, r, st.info, status, code)
}

func (f *forwarder) record(st *attempt, ok bool) {
	if pv := f.v.rt.opts.Passive; pv != nil {
		pv.Record(len(st.sel.pool.origins), st.sel.origin.key, st.sel.pool.outlier, ok)
	}
}

// errString is the text of err for a log line. net/http quotes what an origin
// sent, escaped, so it is cut.
func errString(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	return strings.ToValidUTF8(s[:min(len(s), 512)], "")
}

// ErrOriginForbidden is the edge error code (X-Edge-Error) of a request
// whose origin address the origin dial policy refused (Options.OriginGuard):
// answered 502, like any origin that cannot be reached. It sits with the
// shared codes of internal/edge/reqctx in spirit; it is declared here
// because only the proxy produces it.
const ErrOriginForbidden = "origin_forbidden"

// classifyError maps a transport error to an edge status and code. hsErr
// is the TLS handshake error the attempt's trace recorded (https origins;
// nil if none). The first matching case wins, in this order:
//
//  1. the origin dial policy refused the address: 502 origin_forbidden;
//  2. a tunnel origin and a dial-type error, meaning nothing reached a
//     connector (none connected, or none could take the request): 502
//     tunnel_unavailable (a 502 as for any origin that cannot be reached;
//     the code tells the two apart);
//  3. the origin's certificate failed verification: 502 origin_tls_invalid;
//  4. a timeout: 504 origin_timeout. This comes before the TLS handshake
//     classes on purpose: a handshake that timed out (the origin accepted
//     the connection and never answered) stays a timeout;
//  5. a failed TLS handshake (hsErr), a TLS alert from the origin
//     (*net.OpError with Op "remote error": no common key-exchange group or
//     protocol version, a required client certificate, ...) or a reply that
//     is not TLS (tls.RecordHeaderError: plain HTTP on the HTTPS port): 502
//     origin_tls_invalid;
//  6. anything else, e.g. a failed dial (refused, unreachable, DNS) or a
//     connection reset mid-response: 502 origin_unreachable.
//
// The code never changes the decision to retry (errorHandler retries dial
// errors only, which never reach cases 3-5).
func classifyError(err error, tunnel bool, hsErr error) (int, string) {
	switch {
	case egress.IsForbidden(err):
		return http.StatusBadGateway, ErrOriginForbidden
	case tunnel && isDialError(err):
		return http.StatusBadGateway, reqctx.ErrTunnelUnavailable
	case isTLSVerifyError(err):
		return http.StatusBadGateway, reqctx.ErrOriginTLSInvalid
	case isTimeout(err) || (hsErr != nil && isTimeout(hsErr)):
		return http.StatusGatewayTimeout, reqctx.ErrOriginTimeout
	case hsErr != nil || isTLSHandshakeError(err):
		return http.StatusBadGateway, reqctx.ErrOriginTLSInvalid
	default:
		return http.StatusBadGateway, reqctx.ErrOriginUnreachable
	}
}

// isTLSHandshakeError reports a TLS failure seen without the trace: an
// alert the origin sent (Go reports it as a *net.OpError with Op "remote
// error"; in TLS 1.3 a server rejects a client certificate after the
// client finished its handshake, so the alert arrives on the first read)
// or a reply that is not TLS at all.
func isTLSHandshakeError(err error) bool {
	var (
		rhe tls.RecordHeaderError
		oe  *net.OpError
	)
	if errors.As(err, &rhe) {
		return true
	}
	return errors.As(err, &oe) && oe.Op == "remote error"
}

func isTLSVerifyError(err error) bool {
	var (
		cve *tls.CertificateVerificationError
		uae x509.UnknownAuthorityError
		he  x509.HostnameError
		cie x509.CertificateInvalidError
	)
	return errors.As(err, &cve) || errors.As(err, &uae) || errors.As(err, &he) || errors.As(err, &cie)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// headerRealIP and headerTrueClientIP are the conventional client-IP
// request headers (X-Real-IP, True-Client-IP). The forwarder sets both to
// the socket client IP (the value of X-Edge-Client-IP), whatever the
// visitor sent. They are spelled in Go's canonical form so that setting
// them allocates no canonicalised key per request.
const (
	headerRealIP       = "X-Real-Ip"
	headerTrueClientIP = "True-Client-Ip"
)

// deleteVisitorEdgeHeaders removes from an outbound request every X-Edge-*
// header (deleteEdgeHeaders) and every header whose name, read with "_" as
// "-" and ignoring case, is X-Edge-*, X-Real-IP, True-Client-IP or
// X-Forwarded-For/-Host/-Proto: the headers the edge sets for the origin.
// CGI-style origin servers map both spellings to one variable
// (HTTP_X_REAL_IP), so a visitor's "X_Real_IP" would otherwise reach the
// origin beside the edge's value and, with last-wins or joining semantics,
// replace or pollute it (Go writes headers sorted, and "_" sorts after
// "-"). Other headers with underscores pass. It allocates nothing:
// names without "_" cost one byte scan.
func deleteVisitorEdgeHeaders(h http.Header) {
	for k := range h {
		if hasEdgePrefix(k) || (strings.IndexByte(k, '_') >= 0 && edgeHeaderAlias(k)) {
			delete(h, k)
		}
	}
}

// edgeSetHeaders are the lowercase names, other than X-Edge-*, of the
// headers the edge sets on requests to origins.
var edgeSetHeaders = [...]string{"x-real-ip", "true-client-ip", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}

// edgeHeaderAlias reports whether header name k, read with "_" as "-" and
// ignoring ASCII case, starts with "x-edge-" or is one of edgeSetHeaders.
func edgeHeaderAlias(k string) bool {
	if foldDashPrefix(k, "x-edge-") {
		return true
	}
	for _, name := range edgeSetHeaders {
		if len(k) == len(name) && foldDashPrefix(k, name) {
			return true
		}
	}
	return false
}

// foldDashPrefix reports whether k starts with lower (lowercase ASCII),
// reading "_" in k as "-" and ignoring ASCII case.
func foldDashPrefix(k, lower string) bool {
	if len(k) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		c := k[i]
		switch {
		case c == '_':
			c = '-'
		case 'A' <= c && c <= 'Z':
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// handshakeTrace records the TLS handshake error of new origin connections
// through httptrace's TLSHandshakeDone, which reports every handshake
// failure, including those Go detects locally (no common group, an
// unsupported version) as plain errors. The transport calls it from its
// dial goroutine, which can outlive the request that started the dial,
// hence the atomic. A nil *handshakeTrace records nothing. A handshake
// that completed is recorded in kex (path origin) once per connection:
// net/http reports it after (*tls.Conn).HandshakeContext returned nil, so
// one that fails after the origin's chain was accepted (a bad signature)
// is never counted, and requests on a reused connection record nothing.
type handshakeTrace struct {
	trace httptrace.ClientTrace
	err   atomic.Pointer[error]
	kex   *tlskex.Monitor // nil: not recorded
}

func newHandshakeTrace() *handshakeTrace {
	h := &handshakeTrace{}
	h.trace.TLSHandshakeDone = h.done
	return h
}

func (h *handshakeTrace) done(cs tls.ConnectionState, err error) {
	if err != nil {
		h.err.Store(&err)
		return
	}
	if cs.HandshakeComplete {
		h.kex.Record(tlskex.PathOrigin, tlskex.ResultOf(cs))
	}
}

// reset forgets the error of a previous attempt.
func (h *handshakeTrace) reset() {
	if h != nil {
		h.err.Store(nil)
	}
}

// failed returns the recorded handshake error, or nil.
func (h *handshakeTrace) failed() error {
	if h == nil {
		return nil
	}
	if p := h.err.Load(); p != nil {
		return *p
	}
	return nil
}

// isDialError reports whether err happened before anything was sent: a
// failed TCP connect (refused, unreachable, DNS, dial timeout), a missing
// tunnel, or a tunnel without a connector that can take the request (the
// tunnel transport reports that as a *net.OpError with Op "dial", wrapping
// tunnel.ErrNotConnected).
func isDialError(err error) bool {
	var te *tunnelError
	if errors.As(err, &te) {
		return true
	}
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "dial"
}
