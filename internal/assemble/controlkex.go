package assemble

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Post-quantum key exchange on the edge's link to a remote control plane
// (EdgeConfig.ControlURL). Every request to it (poll, report, enrollment,
// rotation) goes through one client whose transport records the key
// exchange of each new connection in the edge's tlskex.Monitor, path
// control_client: tlskex.ObservedTransport for https:// (once the
// handshake completed), PlaintextTransport for http://. With
// ControlKexRequire its TLS config is also Require'd (TLS 1.3, hybrid
// groups only), and nothing is sent while the self-test says this process
// cannot do a hybrid key exchange.

// errControlKexGated is wrapped by the error of every request to the
// control plane that ControlKexRequire held back because the post-quantum
// self-test failed. Enrollment does not retry it (retryable).
var errControlKexGated = errors.New("assemble: control plane not contacted: ControlKexRequire (platform edge -control-kex require) and the post-quantum self-test failed")

// kexSetup returns the edge's key-exchange monitor (cfg.TLSKex, else a new
// one) and its self-test, run at most once per edge (by the control link's
// gate or edge.Run, whichever comes first; a panic is a failure).
func kexSetup(cfg *EdgeConfig) (*tlskex.Monitor, func(context.Context) error, error) {
	if cfg.ControlKexRequire && cfg.ControlURL == "" {
		return nil, nil, errors.New("assemble: ControlKexRequire needs ControlURL")
	}
	mon := cfg.TLSKex
	if mon == nil {
		mon = tlskex.NewMonitor(nil)
	}
	run := cfg.KexSelfTest
	if run == nil {
		run = tlskex.SelfTest
	}
	once := sync.OnceValue(func() (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("%w: self-test panicked: %v", tlskex.ErrPQUnavailable, p)
			}
		}()
		return run(context.Background()) // bounded by SelfTest itself
	})
	return mon, func(context.Context) error { return once() }, nil
}

// observeControl replaces cfg.HTTPClient with the client every request to
// cfg.ControlURL uses (see the comment at the top of this file) and
// returns the link's options for the edge's alarms:
//   - no HTTPClient: a private transport (a clone of
//     http.DefaultTransport, MaxIdleConnsPerHost 4);
//   - an HTTPClient with an *http.Transport: that transport, modified in
//     place. It gets the limits of configsync.LimitTransport where it has
//     none of its own. For an https:// ControlURL it is wrapped
//     (tlskex.ObservedTransport) and modified further only under
//     ControlKexRequire, or when it has a Proxy (typeProxyRefusal); for
//     http:// it gets another dialer (tlskex.PlaintextTransport). It must
//     not be shared with another edge;
//   - an HTTPClient with a nil Transport: a clone of http.DefaultTransport
//     (the shared default is never modified);
//   - any other Transport: it keeps its own limits, nothing is recorded,
//     one log line says so, and ControlKexRequire is an error.
//
// The caller's http.Client itself is copied, never modified.
func (e *Edge) observeControl(cfg *EdgeConfig, mon *tlskex.Monitor, selfTest func(context.Context) error) (edge.ControlKexOptions, error) {
	u, err := url.Parse(cfg.ControlURL)
	if err != nil {
		return edge.ControlKexOptions{}, fmt.Errorf("assemble: invalid ControlURL: %w", err)
	}
	secure := strings.EqualFold(u.Scheme, "https")
	if cfg.ControlKexRequire && !secure {
		return edge.ControlKexOptions{}, errors.New("assemble: ControlKexRequire needs an https:// ControlURL")
	}
	var c http.Client
	if cfg.HTTPClient != nil {
		c = *cfg.HTTPClient
	}
	var tr *http.Transport
	switch t := c.Transport.(type) {
	case *http.Transport:
		tr = t
	case nil:
		tr = privateClient().Transport.(*http.Transport)
		if cfg.HTTPClient == nil {
			tr.MaxIdleConnsPerHost = 4 // as configsync's own transport
		}
		c.Transport = tr
	default:
		if cfg.ControlKexRequire {
			return edge.ControlKexOptions{}, fmt.Errorf("assemble: ControlKexRequire needs an HTTPClient whose Transport is an *http.Transport, not %T", t)
		}
		e.log.Warn("control-link key exchange cannot be observed: the control-plane client's transport is not an *http.Transport", "transport", fmt.Sprintf("%T", t))
	}
	if tr != nil {
		configsync.LimitTransport(tr)
		if secure {
			typeProxyRefusal(tr) // before RequireTransport, which chains it
			c.Transport = tlskex.ObservedTransport(tr, tlskex.PathControlClient, mon)
			if cfg.ControlKexRequire {
				tlskex.RequireTransport(tr)
			}
		} else {
			tlskex.PlaintextTransport(tr, tlskex.PathControlClient, mon)
		}
	}
	o := edge.ControlKexOptions{
		Require:   cfg.ControlKexRequire,
		Plaintext: strings.EqualFold(u.Scheme, "http") && !loopbackHost(u.Hostname()),
	}
	if cfg.ControlKexRequire {
		g := &kexGate{next: c.Transport, selfTest: selfTest, log: e.log}
		c.Transport, e.gate = g, g
		o.Refused = g.refused.Load
	}
	cfg.HTTPClient = &c
	return o, nil
}

// loopbackHost reports whether host is "localhost" or a loopback IP (as
// configsync's https check).
func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// kexGate is the control-plane transport with ControlKexRequire: it holds
// every request back while the self-test fails (beyond only the defaults
// being classical: tlskex.RequireWorks) and tracks whether the most recent
// request was refused, for the control_kex_refused alarm.
type kexGate struct {
	next     http.RoundTripper
	selfTest func(context.Context) error
	log      *slog.Logger
	logOnce  sync.Once
	refused  atomic.Bool
}

// check runs the self-test (once per edge: kexSetup) and returns nil when
// it leaves links Require'd post-quantum (tlskex.RequireWorks), else the
// error every request then fails with (errControlKexGated), logged once.
// enroll calls it before anything is served.
func (g *kexGate) check(ctx context.Context) error {
	err := g.selfTest(ctx)
	if tlskex.RequireWorks(err) {
		return nil
	}
	g.refused.Store(true)
	g.logOnce.Do(func() {
		g.log.Error("control plane not contacted: -control-kex require and this process cannot negotiate a post-quantum key exchange; "+
			"the edge keeps serving its last-known-good config (alarm "+edge.AlarmControlKexRefused+")", "err", err)
	})
	return fmt.Errorf("%w: %w", errControlKexGated, err)
}

func (g *kexGate) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := g.check(r.Context()); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	resp, err := g.next.RoundTrip(r)
	switch {
	case err == nil:
		g.refused.Store(false)
	case r.Context().Err() != nil:
		// Cancelled (shutdown, poll deadline): no verdict.
	default:
		g.refused.Store(kexRefusal(err))
	}
	return resp, err
}

// CloseIdleConnections forwards to the wrapped transport (closeSource,
// http.Client.CloseIdleConnections).
func (g *kexGate) CloseIdleConnections() {
	if c, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// kexRefusal reports whether err failed the TLS handshake with the control
// plane for another reason than its certificate (with Require: no hybrid
// group or TLS 1.3 in common, or a peer that aborted the handshake). A
// failed handshake with an https:// proxy (tlskex.ErrProxyHandshake: that
// hop keeps the default policy) is a transport failure, not a refusal.
func kexRefusal(err error) bool {
	var (
		cve *tls.CertificateVerificationError
		pr  *proxyRefusedError
	)
	return tlskex.HandshakeFailed(err) && !errors.As(err, &cve) && !errors.Is(err, tlskex.ErrProxyHandshake) && !errors.As(err, &pr)
}

// proxyRefusedError is the error of a request to the control plane whose
// proxy (http:// or https://) answered its CONNECT with another status
// than 200 (typeProxyRefusal): enrollment counts it in class proxy
// (enrollErrorClass), and it is never a refusal of the key exchange
// (kexRefusal), whatever the proxy's status text says.
type proxyRefusedError struct {
	status string // the proxy's status, "407 Proxy Authentication Required"
}

func (e *proxyRefusedError) Error() string {
	return "assemble: the proxy refused CONNECT: " + e.status
}

// typeProxyRefusal makes a request through t's proxy whose CONNECT is
// refused fail with a *proxyRefusedError: net/http itself fails it with a
// bare error holding the status text only, which nothing tells from
// another failure. It chains t.OnProxyConnectResponse (whose error, if
// any, is returned as is); net/http calls it before its own status check.
// A t without Proxy is left alone.
func typeProxyRefusal(t *http.Transport) {
	if t.Proxy == nil {
		return
	}
	next := t.OnProxyConnectResponse
	t.OnProxyConnectResponse = func(ctx context.Context, proxyURL *url.URL, req *http.Request, resp *http.Response) error {
		if next != nil {
			if err := next(ctx, proxyURL, req, resp); err != nil {
				return err
			}
		}
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		status := resp.Status
		if status == "" {
			status = strconv.Itoa(resp.StatusCode)
		}
		return &proxyRefusedError{status: clipString(status, 128)}
	}
}

// controlKexSetup returns the control plane's key-exchange monitor
// (cfg.TLSKex, else a new one) after running the self-test once and
// recording it there. A failure is logged at error; with cfg.KexRequire a
// failure that leaves Require'd handshakes classical
// (!tlskex.RequireWorks) is a start error.
func controlKexSetup(ctx context.Context, cfg *ControlConfig, log *slog.Logger) (*tlskex.Monitor, error) {
	mon := cfg.TLSKex
	if mon == nil {
		mon = tlskex.NewMonitor(nil)
	}
	run := cfg.KexSelfTest
	if run == nil {
		run = tlskex.SelfTest
	}
	err := run(ctx)
	mon.SetSelfTest(err)
	switch {
	case err == nil:
	case cfg.KexRequire && !tlskex.RequireWorks(err):
		return nil, fmt.Errorf("assemble: KexRequire (platform control -kex require): %w", err)
	default:
		log.Error("post-quantum key exchange self-test failed: TLS links left at the defaults may be classical", "err", err)
	}
	return mon, nil
}

// observeACME returns a copy of a whose HTTPClient records the key
// exchange of its connections (path acme) on a clone of its transport (the
// caller's client and transport are not modified): a nil HTTPClient
// becomes certs.NewACMEHTTPClient(nil), the default it stands for. Plain
// http:// directories (test CAs) record "plaintext". A client whose
// Transport is not an *http.Transport is kept as is (nothing recorded).
func observeACME(a *ACMEConfig, mon *tlskex.Monitor) *ACMEConfig {
	cp := *a
	if cp.HTTPClient == nil {
		cp.HTTPClient = certs.NewACMEHTTPClient(nil)
	}
	orig, ok := cp.HTTPClient.Transport.(*http.Transport)
	if !ok {
		return &cp
	}
	c := *cp.HTTPClient
	tr := orig.Clone()
	c.Transport, cp.HTTPClient = tr, &c
	if u, err := url.Parse(cp.DirectoryURL); err == nil && strings.EqualFold(u.Scheme, "http") {
		tlskex.PlaintextTransport(tr, tlskex.PathACME, mon)
	} else {
		c.Transport = tlskex.ObservedTransport(tr, tlskex.PathACME, mon)
	}
	return &cp
}

// kexServerConfig returns the API listener's TLS config for Run: a clone
// of in, Require'd with ControlConfig.KexRequire (the configs its
// GetConfigForClient returns too, cloned per handshake). nil stays nil
// (plain HTTP). Handshakes are recorded by observeKexServer, not by the
// config: a server's VerifyConnection runs before the client's Finished is
// read.
func (c *Control) kexServerConfig(in *tls.Config) *tls.Config {
	if in == nil {
		return nil
	}
	out := in.Clone()
	if c.kexRequire {
		tlskex.Require(out)
	}
	return out
}

// observeKexServer records the API server's TLS connections under path
// control_server once their handshake completed (tlskex.ObserveServer): a
// client that rejects the certificate or aborts the handshake is never
// counted. serveHTTP calls it on the server it builds.
func (c *Control) observeKexServer(srv *http.Server) {
	tlskex.ObserveServer(srv, tlskex.PathControlServer, c.TLSKex)
}
