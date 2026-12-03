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

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// Edge error codes (X-Edge-Error and reqctx.Info.EdgeError).
const (
	errUnknownHost       = "unknown_host"
	errMisdirected       = "misdirected"
	errLoopDetected      = "loop_detected"
	errHTTPSRedirect     = "https_redirect"
	errWebSocketDisabled = "websocket_disabled"
	errNoRoute           = "no_route"
	errNoOrigins         = "no_origins"
	errOriginTimeout     = "origin_timeout"
	errOriginTLSInvalid  = "origin_tls_invalid"
	errOriginUnreachable = "origin_unreachable"
	errClientClosed      = "client_closed"
	errInternal          = "internal_error"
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
// reqctx.Info, strips inbound X-Edge-* headers, answers ACME http-01
// challenges, resolves the host and zone, and enforces the 421 (unknown host,
// SNI/zone mismatch), 508 (CDN loop), HTTPS redirect and websocket rules. It
// also recovers panics from later stages and writes the access log.
func (v *View) Ingress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqctx.Info{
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

		deleteEdgeHeaders(r.Header)
		host := normalizeHost(r.Host)
		info.Host = host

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

		hv := v.lookupHost(host)
		if hv == nil {
			writeEdgeError(rec, r, info, http.StatusMisdirectedRequest, errUnknownHost)
			return
		}
		z := hv.zone
		info.ZoneID, info.ZoneName, info.HostMatch = z.id, z.name, hv.name

		if info.TLS && v.zoneFor(info.SNI) != z {
			writeEdgeError(rec, r, info, http.StatusMisdirectedRequest, errMisdirected)
			return
		}
		if v.loopToken != "" && cdnLoopContains(r.Header["Cdn-Loop"], v.loopToken) {
			writeEdgeError(rec, r, info, http.StatusLoopDetected, errLoopDetected)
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
			writeEdgeError(rec, r, info, code, errHTTPSRedirect)
			return
		}
		if !z.settings.WebSockets && hasTokenFold(r.Header["Upgrade"], "websocket") {
			writeEdgeError(rec, r, info, http.StatusForbidden, errWebSocketDisabled)
			return
		}
		next.ServeHTTP(rec, r)
	})
}

// finish recovers a panic from a later stage (answering 502 if nothing was
// written yet) and writes the access log line.
func (v *View) finish(rec *responseRecorder, r *http.Request, info *reqctx.Info) {
	p := recover()
	if p != nil && p != http.ErrAbortHandler {
		v.rt.log.Error("panic serving request", "request_id", info.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		if rec.status == 0 && !rec.hijacked {
			writeEdgeError(rec, r, info, http.StatusBadGateway, errInternal)
		}
	}
	if v.rt.opts.AccessLog {
		v.accessLog(r.Context(), rec, r, info)
	}
	if p == http.ErrAbortHandler {
		panic(p) // archtest:allow-panic — re-raise so net/http aborts the connection
	}
}

func (v *View) accessLog(ctx context.Context, rec *responseRecorder, r *http.Request, info *reqctx.Info) {
	status := rec.status
	if status == 0 {
		if info.EdgeError == errClientClosed {
			status = statusClientClosed
		} else {
			status = http.StatusOK
		}
	}
	attrs := []slog.Attr{
		slog.String("request_id", info.ID),
		slog.Uint64("rev", info.ConfigRev),
		slog.String("client_ip", ipString(info.ClientIP)),
		slog.String("method", r.Method),
		slog.String("host", info.Host),
		slog.String("path", r.URL.Path),
		slog.String("proto", r.Proto),
		slog.Bool("tls", info.TLS),
		slog.Int("status", status),
		slog.Int64("bytes", rec.bytes),
		slog.Duration("duration", v.rt.now().Sub(info.Start)),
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

func ipString(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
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

// responseRecorder captures the status and body size for the access log. It
// forwards Flush and Hijack (and exposes Unwrap for http.ResponseController)
// so streaming and protocol upgrades keep working.
type responseRecorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	hijacked bool
}

func (w *responseRecorder) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *responseRecorder) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (w *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err == nil {
		w.hijacked = true
		if w.status == 0 {
			w.status = http.StatusSwitchingProtocols
		}
	}
	return c, brw, err
}

func (w *responseRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var (
	_ http.Flusher  = (*responseRecorder)(nil)
	_ http.Hijacker = (*responseRecorder)(nil)
)
