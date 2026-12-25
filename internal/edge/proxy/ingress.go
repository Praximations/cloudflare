package proxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

const (
	headerEdgeError     = "X-Edge-Error"
	headerEdgeRequestID = "X-Edge-Request-ID"
	headerEdgeClientIP  = "X-Edge-Client-IP"
	acmePathPrefix      = "/.well-known/acme-challenge/"
	statusClientClosed  = 499 // access log only; never sent
)

// newRequestID returns 16 random hex characters.
func newRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails (Go >= 1.24 crashes instead)
	return hex.EncodeToString(b[:])
}

func clientIP(remoteAddr string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remoteAddr); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(remoteAddr); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

// Ingress is the first pipeline stage. It assigns the request ID and the
// reqctx.Info, enforces the request bounds (414/431 request_too_large),
// rejects ambiguous paths (400 ambiguous_path, see ambiguousPath),
// strips inbound X-Edge-* headers, answers ACME http-01 challenges, resolves
// the host and zone, and enforces the 421 (unknown host, SNI/zone mismatch),
// 508 (CDN loop), 503 edge_too_old (a zone this build cannot serve as it has
// to be served), HTTPS redirect and websocket rules. It also recovers panics
// from later stages, counts the request in Stats, writes the access log and
// calls Options.OnComplete.
func (v *View) Ingress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqctx.Info{
			Method:    r.Method,
			Path:      requestPath(r, v.rt.opts.MaxURIBytes),
			ID:        newRequestID(),
			Start:     v.rt.now(),
			ConfigRev: v.rev,
			ClientIP:  clientIP(r.RemoteAddr),
		}
		if r.TLS != nil {
			info.TLS = true
			info.SNI = normalizeHost(r.TLS.ServerName)
		}
		r = r.WithContext(reqctx.With(r.Context(), info))
		rec := &responseRecorder{ResponseWriter: w}
		defer v.finish(rec, r, info)

		host := normalizeHost(r.Host)
		info.Host = host
		hv := v.lookupHost(host)
		if hv != nil {
			// Set before any answer so every request of a known host is
			// attributed to its zone (access log, OnComplete).
			info.ZoneID, info.ZoneName, info.HostMatch = hv.zone.id, hv.zone.name, hv.name
			if hv.zone.hsts != "" {
				// The zone has an HSTS policy, so it owns the header of
				// every response to this request (hsts.go): its value over
				// HTTPS on a connection set up for the zone, none otherwise
				// (plain HTTP, or another zone's connection: 421 below).
				rec.stsOwn = true
				if info.TLS && v.zoneFor(info.SNI) == hv.zone {
					rec.stsValue = hv.zone.hsts
				}
			}
		}
		if status := v.checkBounds(r); status != 0 {
			writeEdgeError(rec, r, info, status, reqctx.ErrRequestTooLarge)
			return
		}
		if ambiguousPath(info.Path) || (r.URL != nil && ambiguousPath(r.URL.EscapedPath())) {
			writeEdgeError(rec, r, info, http.StatusBadRequest, reqctx.ErrAmbiguousPath)
			return
		}
		deleteEdgeHeaders(r.Header)

		if token, ok := strings.CutPrefix(r.URL.Path, acmePathPrefix); ok && token != "" && host != "" {
			if keyAuth, ok := v.challenges[host+"\x00"+token]; ok {
				h := rec.Header()
				h.Set("Content-Type", "text/plain")
				h.Set("Content-Length", strconv.Itoa(len(keyAuth)))
				h.Set("Cache-Control", "no-store")
				h.Set(headerEdgeRequestID, info.ID)
				rec.WriteHeader(http.StatusOK)
				if r.Method != http.MethodHead {
					_, _ = io.WriteString(rec, keyAuth)
				}
				return
			}
		}

		if hv == nil {
			writeEdgeError(rec, r, info, http.StatusMisdirectedRequest, reqctx.ErrUnknownHost)
			return
		}
		z := hv.zone

		if info.TLS && v.zoneFor(info.SNI) != z {
			writeEdgeError(rec, r, info, http.StatusMisdirectedRequest, reqctx.ErrMisdirected)
			return
		}
		if v.loopToken != "" && cdnLoopContains(r.Header["Cdn-Loop"], v.loopToken) {
			writeEdgeError(rec, r, info, http.StatusLoopDetected, reqctx.ErrLoopDetected)
			return
		}
		if z.tooOld {
			writeEdgeError(rec, r, info, http.StatusServiceUnavailable, reqctx.ErrEdgeTooOld)
			return
		}
		if !info.TLS && z.settings.AlwaysUseHTTPS {
			code := http.StatusPermanentRedirect
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				code = http.StatusMovedPermanently
			}
			uri := r.URL.RequestURI()
			if !strings.HasPrefix(uri, "/") {
				uri = "/"
			}
			rec.Header().Set("Location", "https://"+host+uri)
			writeEdgeError(rec, r, info, code, reqctx.ErrHTTPSRedirect)
			return
		}
		if !z.settings.WebSockets && hasTokenFold(r.Header["Upgrade"], "websocket") {
			writeEdgeError(rec, r, info, http.StatusForbidden, reqctx.ErrWebSocketDisabled)
			return
		}
		next.ServeHTTP(rec, r)
	})
}

// finish runs once per request, after the handler chain returned: it
// recovers a panic from a later stage (answering 502 internal_error if
// nothing was written yet), counts the request, writes the access log and
// calls Options.OnComplete.
func (v *View) finish(rec *responseRecorder, r *http.Request, info *reqctx.Info) {
	p := recover()
	if p != nil && p != http.ErrAbortHandler {
		v.countPanic()
		v.rt.log.Error("panic serving request", "request_id", info.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		if rec.status == 0 && !rec.hijacked {
			v.writeInternalError(rec, r, info)
		}
	}
	status := completedStatus(rec, info)
	bytes := rec.bytes + rec.relayed.Load()
	dur := v.rt.now().Sub(info.Start)
	v.countRequest(status, info.EdgeError)
	if v.rt.opts.AccessLog {
		v.accessLog(r.Context(), r, info, status, bytes, dur)
	}
	if v.rt.opts.OnComplete != nil {
		v.complete(info, status, bytes, dur)
	}
	if p == http.ErrAbortHandler {
		panic(p) // archtest:allow-panic — re-raise so net/http aborts the connection
	}
}

// writeInternalError answers 502 internal_error after a recovered panic. A
// panic while writing (a broken ResponseWriter) is contained so that the
// request is still counted and reported.
func (v *View) writeInternalError(rec *responseRecorder, r *http.Request, info *reqctx.Info) {
	defer func() {
		if p := recover(); p != nil {
			v.rt.log.Error("panic writing the error response", "request_id", info.ID, "panic", fmt.Sprint(p))
		}
	}()
	writeEdgeError(rec, r, info, http.StatusBadGateway, reqctx.ErrInternal)
}

func (v *View) accessLog(ctx context.Context, r *http.Request, info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	attrs := []slog.Attr{
		slog.String("request_id", info.ID),
		slog.Uint64("rev", info.ConfigRev),
		slog.String("client_ip", ipString(info.ClientIP)),
		slog.String("method", r.Method),
		slog.String("host", info.Host),
		slog.String("path", r.URL.Path),
		slog.String("proto", r.Proto),
		slog.Bool("tls", info.TLS),
		slog.String("tls_kex", kexLabel(r)),
		slog.Int("status", status),
		slog.Int64("bytes", bytes),
		slog.Duration("duration", dur),
	}
	if info.ZoneName != "" {
		attrs = append(attrs, slog.String("zone", info.ZoneName))
	}
	if info.RouteID != "" {
		attrs = append(attrs, slog.String("route", info.RouteID))
	}
	if info.PoolID != "" {
		attrs = append(attrs, slog.String("pool", info.PoolID), slog.String("origin", info.OriginKey))
	}
	if info.EdgeError != "" {
		attrs = append(attrs, slog.String("edge_error", info.EdgeError))
	}
	v.rt.log.LogAttrs(ctx, slog.LevelInfo, "http", attrs...)
}

// kexLabel is the access log's tls_kex: the key exchange group of the
// visitor's connection (tlskex labels: X25519MLKEM768, X25519, tls12, ...),
// "plaintext" for plain HTTP.
func kexLabel(r *http.Request) string {
	res, _ := tlskex.RequestResult(r)
	return res.Label
}

func ipString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// ambiguousPath reports whether a request path (without the query) could
// be read differently by the stages that act on it: the security policy
// (http.path: percent-decoded, dot-segments resolved), the router (prefix
// match on the decoded path, dot-segments not resolved) and the origin (the
// raw path, which servers decode, resolve and split in different ways).
// Rejecting these few forms gives every stage one path:
//
//   - a dot-segment, "." or "..", also percent-encoded ("%2e%2e"): resolved
//     by some origins, not by the router ("/admin/../internal");
//   - an encoded slash or backslash (%2F, %5C) or a raw backslash: a
//     separator for some origins and frameworks, data for others;
//   - a ';' anywhere in the path: Tomcat-style servers strip ";params" from
//     each segment ("/public/..;/admin" is "/admin" there), so a segment's
//     name is not what the policy and the router see. This also rejects
//     legacy ";jsessionid=" URL rewriting.
//
// Duplicate slashes are allowed (common in legitimate traffic); "*" and
// paths that do not start with "/" are not checked.
func ambiguousPath(p string) bool {
	if p == "" || p[0] != '/' {
		return false
	}
	if strings.ContainsAny(p, ";\\") {
		return true
	}
	for i := 0; i+2 < len(p); i++ {
		if p[i] == '%' {
			switch strings.ToLower(p[i+1 : i+3]) {
			case "2f", "5c":
				return true
			}
		}
	}
	for rest := p[1:]; ; {
		seg, more, found := strings.Cut(rest, "/")
		if strings.Contains(seg, ".") || strings.Contains(seg, "%") {
			switch d := strings.ReplaceAll(strings.ReplaceAll(seg, "%2e", "."), "%2E", "."); d {
			case ".", "..":
				return true
			}
		}
		if !found {
			return false
		}
		rest = more
	}
}

// cdnLoopContains reports whether a CDN-Loop header (RFC 8586) lists token:
// elements are comma-separated "cdn-id *( OWS ';' OWS parameter )".
func cdnLoopContains(values []string, token string) bool {
	for _, val := range values {
		for val != "" {
			var el string
			el, val, _ = strings.Cut(val, ",")
			id, _, _ := strings.Cut(el, ";")
			if strings.EqualFold(strings.TrimSpace(id), token) {
				return true
			}
		}
	}
	return false
}

// writeEdgeError writes an edge-generated response: a small text body and
// the X-Edge-Error / X-Edge-Request-ID headers.
func writeEdgeError(w http.ResponseWriter, r *http.Request, info *reqctx.Info, status int, code string) {
	info.EdgeError = code
	body := strconv.Itoa(status) + " " + http.StatusText(status) + "\nrequest id: " + info.ID + "\n"
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set(headerEdgeError, code)
	h.Set(headerEdgeRequestID, info.ID)
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

// responseRecorder captures the status and body size for the access log,
// Stats and OnComplete. It forwards Flush and Hijack (and exposes Unwrap for
// http.ResponseController) so streaming and protocol upgrades keep working.
// It also owns Strict-Transport-Security for zones with an HSTS policy
// (applySTS, hsts.go): set just before each status line goes out.
type responseRecorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
	relayed  atomic.Int64 // bytes written to the hijacked connection

	stsOwn   bool   // the request's zone has an HSTS policy (Ingress)
	stsValue string // its value over HTTPS; "" removes the header
}

func (w *responseRecorder) WriteHeader(code int) {
	if code < 200 {
		// When the visitor resets the stream, net/http's HTTP/2 server may go on
		// reading this map after WriteHeader has returned, while the caller
		// clears it for the final answer: a fatal error for the process. With
		// this key, which a 1xx never carries, the server reads a copy.
		w.Header()["Content-Length"] = nil
	}
	if w.status == 0 {
		w.applySTS() // before every status line, 1xx included
		if code >= 200 {
			w.status = code
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.applySTS() // an implicit 200
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *responseRecorder) Flush() {
	if w.status == 0 {
		w.applySTS() // an implicit 200
		w.status = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.status == 0 {
		// The hijacker writes its own status line (ReverseProxy's 101)
		// from this header map; the origin's Strict-Transport-Security
		// was removed by the forwarder (modifyResponse).
		w.applySTS()
	}
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.hijacked = true
		if w.status == 0 {
			w.status = http.StatusSwitchingProtocols
		}
		c = &countingConn{Conn: c, n: &w.relayed}
	}
	return c, brw, err
}

func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var (
	_ http.Flusher  = (*responseRecorder)(nil)
	_ http.Hijacker = (*responseRecorder)(nil)
)
