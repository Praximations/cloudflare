package assemble

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Enrollment status. An edge with a join token and no saved identity
// enrolls inside NewEdge, before the edge exists: while the control plane
// cannot be enrolled with (unreachable, or refusing the hybrid handshake
// under ControlKexRequire), nothing of the edge would serve. So, with an
// admin listener, NewEdge serves it meanwhile with a minimal status
// server (enrollStatus):
//
//	GET /livez    200 {"live":true}: the process runs (a restart would not help)
//	GET /readyz   503 {"ready":false,"reason":"enrolling: ..."} (the class of the last failure, no details)
//	GET /metrics  edge_ready 0, edge_alarms, edge_enrolling 1, edge_enrollment_attempts_total,
//	              edge_enrollment_failures_total{class}, edge_tls_handshakes_total{path,group}
//	GET /status   (admin token) the alarms, the attempts and the last error
//
// with the admin listener's TLS and token, refusing requests forwarded by
// an edge proxy (edge.ViaEdgeProxy). Alarms: control_kex_refused when the
// last attempt's handshake was refused under ControlKexRequire, and
// enrollment_failed:<class> (edge.AlarmEnrollmentFailedPrefix) for the
// last failed attempt. Once enrollment ends the server stops (within
// about a second: in-flight requests finish) and the listener, never
// closed in between (adminHandoff), goes to the edge's own admin server;
// a final failure or ctx ending (SIGTERM) closes it with the others. Each
// failed attempt is logged with its class, at most one line per
// enrollLogEvery unless the class changes (the next line counts the
// attempts not logged). Data-plane listeners are not served before the
// edge runs.

// enrollLogEvery bounds the "enrollment failed" log lines of one class.
const enrollLogEvery = 30 * time.Second

// enrollStopTimeout bounds the drain of the status server's requests at
// the end of enrollment.
const enrollStopTimeout = time.Second

// Classes of enrollment failure (edge_enrollment_failures_total{class},
// alarm enrollment_failed:<class>): a fixed set.
const (
	enrollKexRefused  = "kex_refused" // ControlKexRequire: the handshake was refused (no hybrid in common)
	enrollCertificate = "certificate" // the control plane's certificate did not verify
	enrollTLS         = "tls"         // another TLS handshake failure
	enrollProxy       = "proxy"       // the proxy: unreachable, its TLS handshake, a refused CONNECT, a SOCKS5 failure
	enrollDNS         = "dns"
	enrollConnect     = "connect" // refused, reset, unreachable
	enrollTimeout     = "timeout"
	enrollHTTPStatus  = "http_status" // 429 or 5xx
	enrollOther       = "other"
)

// enrollClasses lists the classes, in exposition order.
var enrollClasses = []string{enrollKexRefused, enrollCertificate, enrollTLS, enrollProxy, enrollDNS, enrollConnect, enrollTimeout, enrollHTTPStatus, enrollOther}

// enrollErrorClass returns the class of a retryable enrollment error;
// require is ControlKexRequire. Class proxy: net/http's "proxyconnect"
// error (the proxy unreachable, or the TLS handshake with an https://
// one), tlskex.ErrProxyHandshake (that handshake under RequireTransport),
// a refused CONNECT (proxyRefusedError, from typeProxyRefusal) and the
// SOCKS5 dialer's errors (Op "socks connect").
func enrollErrorClass(err error, require bool) string {
	var (
		se  *configsync.StatusError
		cve *tls.CertificateVerificationError
		dns *net.DNSError
		oe  *net.OpError
		ne  net.Error
		pr  *proxyRefusedError
	)
	switch {
	case errors.As(err, &se):
		return enrollHTTPStatus
	case errors.Is(err, tlskex.ErrProxyHandshake), errors.As(err, &pr),
		errors.As(err, &oe) && (oe.Op == "proxyconnect" || strings.HasPrefix(oe.Op, "socks ")):
		return enrollProxy
	case errors.As(err, &cve):
		return enrollCertificate
	case require && kexRefusal(err):
		return enrollKexRefused
	case tlskex.HandshakeFailed(err):
		return enrollTLS
	case errors.As(err, &dns):
		return enrollDNS
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return enrollTimeout
	case errors.As(err, &oe) && oe.Op == "dial":
		return enrollConnect
	}
	return enrollOther
}

// enrollStatus is the state of an enrollment in progress and its status
// server (srv nil without an admin listener).
type enrollStatus struct {
	log      *slog.Logger
	mon      *tlskex.Monitor
	require  bool
	tokenSum *[sha256.Size]byte
	now      func() time.Time
	plainNL  bool // the admin listener serves plain HTTP on a non-loopback address, unacknowledged

	mu        sync.Mutex
	attempts  uint64
	failures  map[string]uint64
	lastClass string // "" before the first failure
	lastErr   string
	lastAt    time.Time
	nextAt    time.Time
	logClass  string
	logAt     time.Time
	unlogged  int

	srv  *http.Server
	done chan struct{} // closed when srv.Serve returned
}

// maxEnrollError bounds the last error kept for /status.
const maxEnrollError = 512

// startEnrollStatus returns the state of an enrollment about to start and,
// with an admin listener, serves it there: the listener is handed over
// (cfg.Listeners.Admin and e.listeners.Admin become the edge's view of
// it, adminHandoff), the status server gets the other view.
func (e *Edge) startEnrollStatus(cfg *EdgeConfig, mon *tlskex.Monitor, log *slog.Logger) *enrollStatus {
	s := &enrollStatus{log: log, mon: mon, require: cfg.ControlKexRequire, now: e.now, failures: map[string]uint64{}}
	ln := cfg.Listeners.Admin
	if ln == nil {
		return s
	}
	if cfg.AdminToken != "" { // as edge.New: the same token works before and after the hand-over
		sum := sha256.Sum256([]byte(strings.TrimSpace(cfg.AdminToken)))
		s.tokenSum = &sum
	}
	h := newAdminHandoff(ln)
	statusView, edgeView := h.view(false), h.view(true)
	cfg.Listeners.Admin, e.listeners.Admin = edgeView, edgeView
	s.srv = &http.Server{
		Handler:           s.handler(),
		MaxHeaderBytes:    64 << 10,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	serve := func() error { return s.srv.Serve(statusView) }
	if cfg.AdminTLS != nil {
		tc := cfg.AdminTLS.Clone()
		tc.MinVersion = max(tc.MinVersion, tls.VersionTLS12)
		s.srv.TLSConfig = tc
		serve = func() error { return s.srv.ServeTLS(statusView, "", "") }
	} else if a, err := netip.ParseAddrPort(ln.Addr().String()); err == nil && !a.Addr().Unmap().IsLoopback() && !cfg.AdminInsecurePlaintext {
		s.plainNL = true
	}
	s.done = make(chan struct{})
	go func() {
		defer close(s.done)
		if err := serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("enrollment status server stopped", "err", err)
		}
	}()
	log.Info("serving the enrollment status on the admin listener until enrolled", "admin", ln.Addr().String())
	return s
}

// stop ends the status server: its requests get enrollStopTimeout to
// finish (graceful, after a success), or none (immediate).
func (s *enrollStatus) stop(graceful bool) {
	if s.srv == nil {
		return
	}
	if graceful {
		ctx, cancel := context.WithTimeout(context.Background(), enrollStopTimeout)
		err := s.srv.Shutdown(ctx)
		cancel()
		if err == nil {
			<-s.done
			return
		}
	}
	_ = s.srv.Close()
	<-s.done
}

// attempt counts an enrollment attempt.
func (s *enrollStatus) attempt() {
	s.mu.Lock()
	s.attempts++
	s.mu.Unlock()
}

// failed records a failed attempt of class, the next one due at next. It
// reports whether to log it, and how many failures were not logged since
// the last line.
func (s *enrollStatus) failed(err error, class string, next time.Time) (bool, int) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[class]++
	s.lastClass, s.lastErr, s.lastAt, s.nextAt = class, clipString(err.Error(), maxEnrollError), now, next
	if class == s.logClass && now.Sub(s.logAt) < enrollLogEvery {
		s.unlogged++
		return false, 0
	}
	n := s.unlogged
	s.logClass, s.logAt, s.unlogged = class, now, 0
	return true, n
}

func clipString(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n]
}

// alarmsLocked returns the active alarms, sorted. s.mu held.
func (s *enrollStatus) alarmsLocked() []string {
	var out []string
	if s.lastClass != "" {
		out = append(out, edge.AlarmEnrollmentFailedPrefix+s.lastClass)
	}
	if s.lastClass == enrollKexRefused {
		out = append(out, edge.AlarmControlKexRefused)
	}
	if s.plainNL {
		out = append(out, edge.AlarmAdminPlaintext)
	}
	slices.Sort(out)
	return out
}

// reasonLocked is /readyz's reason: the class of the last failure only
// (the error itself is in /status, behind the admin token). s.mu held.
func (s *enrollStatus) reasonLocked() string {
	if s.lastClass == "" {
		return fmt.Sprintf("enrolling with the control plane (%d attempts)", s.attempts)
	}
	return fmt.Sprintf("enrolling with the control plane: %d attempts failed, the last one: %s", s.failuresLocked(), s.lastClass)
}

func (s *enrollStatus) failuresLocked() uint64 {
	var n uint64
	for _, v := range s.failures {
		n += v
	}
	return n
}

// enrollStatusDoc is the status server's /status document.
type enrollStatusDoc struct {
	Phase       string           `json:"phase"` // "enrolling"
	Ready       bool             `json:"ready"`
	ReadyReason string           `json:"ready_reason"`
	Alarms      []string         `json:"alarms"`
	Enrollment  enrollmentReport `json:"enrollment"`
}

type enrollmentReport struct {
	Attempts    uint64            `json:"attempts"`
	Failures    map[string]uint64 `json:"failures,omitempty"`
	LastClass   string            `json:"last_class,omitempty"`
	LastError   string            `json:"last_error,omitempty"`
	LastAttempt time.Time         `json:"last_attempt,omitzero"`
	NextAttempt time.Time         `json:"next_attempt,omitzero"`
	ControlKex  string            `json:"control_kex"` // prefer | require
}

func (s *enrollStatus) doc() enrollStatusDoc {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := enrollStatusDoc{Phase: "enrolling", ReadyReason: s.reasonLocked(), Alarms: s.alarmsLocked()}
	if d.Alarms == nil {
		d.Alarms = []string{}
	}
	d.Enrollment = enrollmentReport{
		Attempts: s.attempts, LastClass: s.lastClass, LastError: s.lastErr,
		LastAttempt: s.lastAt, NextAttempt: s.nextAt, ControlKex: "prefer",
	}
	if len(s.failures) > 0 {
		d.Enrollment.Failures = make(map[string]uint64, len(s.failures))
		for k, v := range s.failures {
			d.Enrollment.Failures[k] = v
		}
	}
	if s.require {
		d.Enrollment.ControlKex = "require"
	}
	return d
}

func (s *enrollStatus) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) {
		writeAdminJSON(w, http.StatusOK, map[string]bool{"live": true})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		why := s.reasonLocked()
		s.mu.Unlock()
		writeAdminJSON(w, http.StatusServiceUnavailable, map[string]any{"ready": false, "reason": why})
	})
	mux.HandleFunc("GET /metrics", s.metrics)
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		if s.tokenSum != nil {
			tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
			if !ok || subtle.ConstantTimeCompare(sum[:], s.tokenSum[:]) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="edge-admin"`)
				writeAdminJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
				return
			}
		}
		writeAdminJSON(w, http.StatusOK, s.doc())
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if edge.ViaEdgeProxy(r.Header) {
			writeAdminJSON(w, http.StatusForbidden, map[string]string{"error": "the admin API is not served through the edge proxy"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// metrics writes the Prometheus text of what the edge can tell before it
// exists (the label sets are fixed: enrollClasses, tlskex paths and
// labels).
func (s *enrollStatus) metrics(w http.ResponseWriter, _ *http.Request) {
	var b bytes.Buffer
	metric := func(name, kind, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	s.mu.Lock()
	alarms, attempts := len(s.alarmsLocked()), s.attempts
	failures := make(map[string]uint64, len(s.failures))
	for k, v := range s.failures {
		failures[k] = v
	}
	s.mu.Unlock()
	metric("edge_ready", "gauge", "1 when a config is live and the listeners are open.")
	b.WriteString("edge_ready 0\n")
	metric("edge_alarms", "gauge", "Number of active alarms (see /status for their names).")
	fmt.Fprintf(&b, "edge_alarms %d\n", alarms)
	metric("edge_enrolling", "gauge", "1 while the edge enrolls with the control plane (served by the enrollment status server, before the edge starts).")
	b.WriteString("edge_enrolling 1\n")
	metric("edge_enrollment_attempts_total", "counter", "Enrollment attempts since the process started.")
	fmt.Fprintf(&b, "edge_enrollment_attempts_total %d\n", attempts)
	metric("edge_enrollment_failures_total", "counter", "Failed enrollment attempts by class (kex_refused, certificate, tls, proxy, dns, connect, timeout, http_status, other).")
	for _, c := range enrollClasses {
		if n := failures[c]; n > 0 {
			fmt.Fprintf(&b, "edge_enrollment_failures_total{class=%q} %d\n", c, n)
		}
	}
	rep := s.mon.Snapshot()
	metric("edge_tls_handshakes_total", "counter", "TLS handshakes by path and negotiated group (before the edge starts: its requests to the control plane).")
	for _, p := range tlskex.Paths() {
		pr, ok := rep.Paths[p]
		if !ok {
			continue
		}
		for _, l := range tlskex.Labels() {
			if n := pr.Counts[l]; n > 0 {
				fmt.Fprintf(&b, "edge_tls_handshakes_total{path=%q,group=%q} %d\n", p, l, n)
			}
		}
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b.Bytes())
}

// writeAdminJSON writes v as the edge's admin endpoints do.
func writeAdminJSON(w http.ResponseWriter, status int, v any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, "encoding error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Content-Length", strconv.Itoa(b.Len()))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b.Bytes())
}

// adminHandoff lets the enrollment status server and then the edge's admin
// server use one listener in turn without closing it in between (closing
// would free the address, and a port 0 one would change): one goroutine
// accepts and hands each connection to whichever view asks. Closing the
// status server's view leaves the listener open; closing the edge's view
// closes it.
type adminHandoff struct {
	ln     net.Listener
	conns  chan net.Conn
	stop   chan struct{} // closed with the listener
	failed chan struct{} // closed when Accept failed for good (err)
	err    error
	once   sync.Once
}

func newAdminHandoff(ln net.Listener) *adminHandoff {
	h := &adminHandoff{ln: ln, conns: make(chan net.Conn), stop: make(chan struct{}), failed: make(chan struct{})}
	go h.acceptLoop()
	return h
}

func (h *adminHandoff) acceptLoop() {
	var delay time.Duration
	for {
		c, err := h.ln.Accept()
		if err != nil {
			select {
			case <-h.stop:
				return
			default:
			}
			// As http.Server.Serve: retry temporary errors (EMFILE) with
			// backoff, give up on the others.
			if te, ok := err.(interface{ Temporary() bool }); ok && te.Temporary() && !errors.Is(err, net.ErrClosed) {
				delay = min(max(2*delay, 5*time.Millisecond), time.Second)
				select {
				case <-time.After(delay):
					continue
				case <-h.stop:
					return
				}
			}
			h.err = err
			close(h.failed)
			return
		}
		delay = 0
		select {
		case h.conns <- c:
		case <-h.stop:
			_ = c.Close()
			return
		}
	}
}

func (h *adminHandoff) close() error {
	err := net.ErrClosed
	h.once.Do(func() {
		close(h.stop)
		err = h.ln.Close()
	})
	return err
}

// view returns a listener on h; closing it closes h too when final.
func (h *adminHandoff) view(final bool) net.Listener {
	return &handoffView{h: h, final: final, closed: make(chan struct{})}
}

type handoffView struct {
	h      *adminHandoff
	final  bool
	closed chan struct{}
	once   sync.Once
}

func (v *handoffView) Accept() (net.Conn, error) {
	select {
	case <-v.closed:
		return nil, net.ErrClosed
	default:
	}
	select {
	case c := <-v.h.conns:
		return c, nil
	case <-v.closed:
		return nil, net.ErrClosed
	case <-v.h.stop:
		return nil, net.ErrClosed
	case <-v.h.failed:
		return nil, v.h.err
	}
}

func (v *handoffView) Close() error {
	err := net.ErrClosed
	v.once.Do(func() {
		close(v.closed)
		err = nil
		if v.final {
			err = v.h.close()
		}
	})
	return err
}

func (v *handoffView) Addr() net.Addr { return v.h.ln.Addr() }
