package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"runtime"
	"strings"
	"sync"
	"time"
	"weak"
)

// TraceHandshakes returns ctx with an httptrace.ClientTrace that records
// in m, under path p, the key exchange of every TLS handshake an
// http.Transport completes for a request made with the returned context.
// net/http reports a handshake (TLSHandshakeDone) after
// (*tls.Conn).HandshakeContext returned, and only a nil error is
// recorded: a handshake that fails after the server's certificate chain
// was accepted (a CertificateVerify signature that does not verify, as an
// on-path party replaying the server's public chain without its key would
// send; a bad Finished) is never counted. A direct connection (or one
// through an http:// or socks5 proxy) has one handshake, recorded once; a
// request on a reused connection (HTTP/1.1 keep-alive, a stream of an
// HTTP/2 connection) records nothing; resumed handshakes are recorded (in
// TLS 1.3 Go resumes with psk_dhe_ke only, so a resumption also
// negotiates a group). Through an https:// proxy net/http reports two
// handshakes per connection, the proxy's and then the target's inside the
// CONNECT tunnel, and both are recorded: ObservedTransport records the
// target's only. A connection dialled for a request that was cancelled
// meanwhile is still recorded (net/http finishes the dial with the
// request's context values). A trace ctx already carries keeps running
// (httptrace composes them). A nil m returns ctx.
func TraceHandshakes(ctx context.Context, p Path, m *Monitor) context.Context {
	if m == nil {
		return ctx
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
			if err == nil && cs.HandshakeComplete {
				m.Record(p, ResultOf(cs))
			}
		},
	})
}

// ObservedTransport returns a RoundTripper that sends every request
// through t with TraceHandshakes(p, m): the key exchange of each https
// connection t opens is recorded once its handshake completed. t keeps its
// settings, connection pool and protocols (HTTP/2 included) and is not
// modified; CloseIdleConnections is passed on to it. Requests cost one
// more context and one shallow copy of the request. A nil m returns t
// itself. For http:// links use PlaintextTransport.
//
// A request that t.Proxy sends through an https:// proxy is observed
// differently, since its connection has two handshakes (the proxy's, then
// the target's inside the CONNECT tunnel): only the target's is recorded,
// once per connection, when net/http first hands the connection to one of
// the returned transport's requests (httptrace GotConn). So the proxy's
// handshake is never counted, nor one that ended in a refused CONNECT,
// and Last is always a target's. A target connection that net/http closes
// before any request used it (a second HTTP/2 connection dialled by
// concurrent requests) is not recorded through such a proxy. An http://
// request through an https:// proxy records nothing (it has no handshake
// with its target). Once RequireTransport hid t's https:// proxies (its
// dialer runs their handshakes, unseen by net/http), every request is
// traced as a direct one: only the target's handshake is reported.
func ObservedTransport(t *http.Transport, p Path, m *Monitor) http.RoundTripper {
	if m == nil {
		return t
	}
	return &observedTransport{t: t, p: p, m: m, seen: map[weak.Pointer[tls.Conn]]struct{}{}}
}

type observedTransport struct {
	t *http.Transport
	p Path
	m *Monitor

	mu   sync.Mutex
	seen map[weak.Pointer[tls.Conn]]struct{} // target connections through an https:// proxy already recorded
}

func (o *observedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	switch {
	case !o.viaTLSProxy(req):
		ctx = TraceHandshakes(ctx, o.p, o.m)
	case req.URL.Scheme == "https":
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: o.gotTargetConn})
	}
	return o.t.RoundTrip(req.WithContext(ctx))
}

// viaTLSProxy reports whether t sends req through an https:// proxy, as
// net/http decides it (Transport.Proxy; an error fails the request).
func (o *observedTransport) viaTLSProxy(req *http.Request) bool {
	if o.t.Proxy == nil {
		return false
	}
	u, err := o.t.Proxy(req)
	return err == nil && u != nil && u.Scheme == "https"
}

// gotTargetConn records the handshake of a connection to the target
// through an https:// proxy the first time a request gets it: on HTTP/1
// and HTTP/2 the connection net/http reports is the target's *tls.Conn,
// the proxy's being underneath it. Seen connections are forgotten once
// garbage collected.
func (o *observedTransport) gotTargetConn(info httptrace.GotConnInfo) {
	tc, ok := info.Conn.(*tls.Conn)
	if !ok {
		return
	}
	k := weak.Make(tc)
	o.mu.Lock()
	_, dup := o.seen[k]
	if !dup {
		o.seen[k] = struct{}{}
	}
	o.mu.Unlock()
	if dup {
		return
	}
	runtime.AddCleanup(tc, o.forget, k)
	RecordConn(tc, o.p, o.m)
}

func (o *observedTransport) forget(k weak.Pointer[tls.Conn]) {
	o.mu.Lock()
	delete(o.seen, k)
	o.mu.Unlock()
}

// CloseIdleConnections closes the idle connections of the wrapped
// transport (http.Client.CloseIdleConnections).
func (o *observedTransport) CloseIdleConnections() { o.t.CloseIdleConnections() }

// RequireTransport applies Require to the TLS handshakes of t with its
// targets, and only to them: t's TLS client config (created if nil) is
// Require'd, while the handshake with an https:// proxy (t.Proxy) keeps
// t's TLS config as it was (the default policy, prefer), so a classical
// proxy carries a hybrid link with the target inside its CONNECT tunnel.
// net/http has no hook for that hop, so t's dialer runs it
// (require_proxy.go): t.Proxy answers an http:// alias under .invalid for
// each https:// proxy (at most 16 per transport; a request through one
// more fails), t.DialContext dials the proxy and runs the handshake
// (bounded by t.TLSHandshakeTimeout; its failure wraps ErrProxyHandshake),
// and t's GetProxyConnectHeader and OnProxyConnectResponse still see the
// https:// URL. Through http:// and socks5 proxies, and without a proxy,
// the target's handshake is the only one. A transport that would have
// enabled HTTP/2 by itself (no custom TLS config or dialer) gets
// ForceAttemptHTTP2, so it speaks the protocols it spoke before. Call it
// once t is configured (proxy, dialer, TLS config, proxy hooks) and before
// t is used; an ObservedTransport of t, made before or after, records the
// target's handshake once and never the proxy's. A nil t is a no-op.
func RequireTransport(t *http.Transport) {
	if t == nil {
		return
	}
	keepAutoHTTP2(t, func() {
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{}
		}
		before := t.TLSClientConfig.Clone()
		Require(t.TLSClientConfig)
		if t.Proxy != nil {
			hideTLSProxies(t, before)
		}
	})
}

// DialFunc is the signature of http.Transport.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// defaultDial is http.DefaultTransport's dialer.
var defaultDial DialFunc = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext

// PlaintextDial returns d (nil: a net.Dialer with http.DefaultTransport's
// timeouts) recording LabelPlaintext under path p in m for every
// connection it opens. A nil m returns d unchanged.
func PlaintextDial(d DialFunc, p Path, m *Monitor) DialFunc {
	if d == nil {
		d = defaultDial
	}
	if m == nil {
		return d
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := d(ctx, network, addr)
		if err == nil {
			m.RecordPlaintext(p)
		}
		return c, err
	}
}

// PlaintextTransport makes t's dials (DialContext, else Dial, else a
// default dialer) record LabelPlaintext under path p in m: for a transport
// that serves http:// URLs only. A nil t or m is a no-op.
func PlaintextTransport(t *http.Transport, p Path, m *Monitor) {
	if t == nil || m == nil {
		return
	}
	keepAutoHTTP2(t, func() {
		d := DialFunc(t.DialContext)
		if d == nil && t.Dial != nil {
			dial := t.Dial
			d = func(_ context.Context, network, addr string) (net.Conn, error) { return dial(network, addr) }
		}
		t.DialContext = PlaintextDial(d, p, m)
	})
}

// keepAutoHTTP2 runs change on t and keeps t's protocols as they were: a
// transport that would have enabled HTTP/2 by itself (no custom TLS config
// or dialer, no Protocols, no TLSNextProto) gets ForceAttemptHTTP2, since
// change adds a TLS config or a dialer.
func keepAutoHTTP2(t *http.Transport, change func()) {
	auto := t.Protocols == nil && t.TLSNextProto == nil && !t.ForceAttemptHTTP2 && t.TLSClientConfig == nil &&
		t.Dial == nil && t.DialContext == nil && t.DialTLS == nil && t.DialTLSContext == nil
	change()
	if auto {
		t.ForceAttemptHTTP2 = true
	}
}

// RecordConn records the key exchange of c's completed handshake in m
// under path p and reports whether it did: nothing is recorded before the
// handshake completed (on a server: before the client's Finished was
// read and verified; on a client: before the server's signature and
// Finished were verified) or with a nil c or m. A server or client that
// runs the handshake itself (tls.Server or tls.Client, then Handshake)
// calls it once Handshake returned nil.
func RecordConn(c *tls.Conn, p Path, m *Monitor) bool {
	if m == nil {
		return false
	}
	r, ok := ConnGroup(c)
	if ok {
		m.Record(p, r)
	}
	return ok
}

// ObserveServer records in m, under path p, the key exchange of every TLS
// connection of srv whose handshake completed (RecordConn), once per
// connection: when net/http first reports it active or idle (the first
// bytes of an HTTP/1 request; for HTTP/2, the client's connection
// preface), or when it is closed or hijacked if it never got that far (a
// client that completed the handshake and sent nothing). Handshakes that
// did not complete (the client rejected the certificate, sent only a
// ClientHello, or aborted after the server's Finished) are never recorded.
// It chains srv.ConnState (the previous one runs first); call it before
// srv serves. Connections that are not *tls.Conn (plain HTTP) are
// ignored. It keeps one entry per open connection that it recorded,
// removed when the connection is closed or hijacked. A nil srv or m is a
// no-op.
func ObserveServer(srv *http.Server, p Path, m *Monitor) {
	if srv == nil || m == nil {
		return
	}
	var recorded sync.Map // net.Conn -> struct{}: open connections already recorded
	prev := srv.ConnState
	srv.ConnState = func(nc net.Conn, st http.ConnState) {
		if prev != nil {
			prev(nc, st)
		}
		tc, ok := nc.(*tls.Conn)
		if !ok {
			return
		}
		switch st {
		case http.StateActive, http.StateIdle: // reported only after a completed handshake
			if _, seen := recorded.LoadOrStore(nc, struct{}{}); !seen {
				RecordConn(tc, p, m)
			}
		case http.StateClosed, http.StateHijacked:
			if _, seen := recorded.LoadAndDelete(nc); !seen {
				RecordConn(tc, p, m) // completed and closed before any request: recorded now
			}
		}
	}
}

// ConnGroup returns the Result of c's handshake; ok is false before the
// handshake completed.
func ConnGroup(c *tls.Conn) (Result, bool) {
	if c == nil {
		return Result{}, false
	}
	cs := c.ConnectionState()
	if !cs.HandshakeComplete {
		return Result{}, false
	}
	return ResultOf(cs), true
}

// RequestResult returns the key exchange of the connection r arrived on: a
// Result with LabelPlaintext without TLS (r.TLS nil). ok is false for a
// nil r only.
func RequestResult(r *http.Request) (Result, bool) {
	if r == nil {
		return Result{}, false
	}
	if r.TLS == nil {
		return plaintext, true
	}
	return ResultOf(*r.TLS), true
}

// HandshakeFailed reports whether err (a request's error, through
// url.Error and net/http's wrapping) is the failure of a TLS handshake: a
// TLS alert received from the peer (a server without a common group
// answers handshake_failure), a local handshake error of crypto/tls (its
// messages start with "tls: "), a malformed record, a certificate that did
// not verify, or the handshake timeout of net/http. A refused or reset
// connection, a DNS failure or a context end are not.
func HandshakeFailed(err error) bool {
	if err == nil {
		return false
	}
	var (
		alert tls.AlertError
		rhe   tls.RecordHeaderError
		cve   *tls.CertificateVerificationError
		ech   *tls.ECHRejectionError
		oe    *net.OpError
	)
	switch {
	case errors.As(err, &alert), errors.As(err, &rhe), errors.As(err, &cve), errors.As(err, &ech):
		return true
	case errors.As(err, &oe) && oe.Op == "remote error": // an alert from the peer
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "tls: ") || strings.Contains(msg, "TLS handshake timeout")
}
