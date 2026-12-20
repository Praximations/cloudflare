package tlskex

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// The proxy hop of a Require'd transport (RequireTransport).
//
// net/http runs the handshake with an https:// proxy and the one with the
// target inside its CONNECT tunnel with the same TLSClientConfig, and has
// no hook to tell them apart: Require on it would refuse a classical proxy
// although the link with the target, which carries the requests, is
// hybrid. So RequireTransport hides the https:// proxies from net/http:
// t.Proxy answers an http:// alias for each (a fixed host under .invalid,
// with the proxy's credentials), and t's dialer, asked for an alias, dials
// the proxy and runs the TLS handshake with it itself, with t's TLS config
// as it was before Require. net/http then speaks to the proxy as to an
// http:// one (CONNECT, Proxy-Authorization, ProxyConnectHeader) over that
// TLS connection and runs the Require'd handshake with the target inside.
// http:// and socks5 proxies have no handshake with the proxy and are left
// alone.

// ErrProxyHandshake is wrapped by the error of a request that failed in the
// TLS handshake with an https:// proxy of a Require'd transport
// (RequireTransport): a failure of the proxy hop, never of the key
// exchange with the target (the proxy hop keeps the default policy).
var ErrProxyHandshake = errors.New("tlskex: TLS handshake with the https:// proxy failed")

// maxTLSProxies bounds the https:// proxies one Require'd transport keeps
// an alias for; a request through one more fails.
const maxTLSProxies = 16

// aliasDomain is the parent domain of the aliases (RFC 6761: never
// resolved).
const aliasDomain = ".https-proxy.tlskex.invalid"

// tlsProxies runs the TLS hop to the https:// proxies of one transport.
type tlsProxies struct {
	t    *http.Transport
	conf *tls.Config // t's TLS client config before Require
	dial DialFunc    // t's dialer

	mu      sync.Mutex
	byAddr  map[string]string   // proxy host:port -> alias host:port
	byAlias map[string]*url.URL // alias host:port -> the proxy's URL (https)
}

// hideTLSProxies makes t run the TLS handshake with its https:// proxies
// itself, with conf (see the comment at the top of this file). t.Proxy
// must be set.
func hideTLSProxies(t *http.Transport, conf *tls.Config) {
	p := &tlsProxies{t: t, conf: conf, dial: transportDial(t), byAddr: map[string]string{}, byAlias: map[string]*url.URL{}}
	proxy := t.Proxy
	t.Proxy = func(r *http.Request) (*url.URL, error) {
		u, err := proxy(r)
		if err != nil || u == nil || !strings.EqualFold(u.Scheme, "https") {
			return u, err
		}
		alias, err := p.alias(u)
		if err != nil {
			return nil, err
		}
		v := *u // keeps User: net/http sends it as Proxy-Authorization
		v.Scheme, v.Host = "http", alias
		return &v, nil
	}
	t.DialContext = p.dialContext
	if get := t.GetProxyConnectHeader; get != nil {
		t.GetProxyConnectHeader = func(ctx context.Context, proxyURL *url.URL, target string) (http.Header, error) {
			return get(ctx, p.original(proxyURL), target)
		}
	}
	if on := t.OnProxyConnectResponse; on != nil {
		t.OnProxyConnectResponse = func(ctx context.Context, proxyURL *url.URL, req *http.Request, resp *http.Response) error {
			return on(ctx, p.original(proxyURL), req, resp)
		}
	}
}

// transportDial returns t's dialer: DialContext, else Dial, else the
// default one.
func transportDial(t *http.Transport) DialFunc {
	if t.DialContext != nil {
		return t.DialContext
	}
	if dial := t.Dial; dial != nil {
		return func(_ context.Context, network, addr string) (net.Conn, error) { return dial(network, addr) }
	}
	return defaultDial
}

// proxyAddr returns the host:port of an https:// proxy URL (port 443 by
// default).
func proxyAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// alias returns the alias host:port of the https:// proxy u, creating it.
func (p *tlsProxies) alias(u *url.URL) (string, error) {
	addr := proxyAddr(u)
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.byAddr[addr]; ok {
		return a, nil
	}
	if len(p.byAddr) >= maxTLSProxies {
		return "", fmt.Errorf("tlskex: RequireTransport: more than %d https:// proxies", maxTLSProxies)
	}
	a := fmt.Sprintf("p%d%s:443", len(p.byAddr)+1, aliasDomain)
	orig := *u
	orig.User = nil
	p.byAddr[addr], p.byAlias[a] = a, &orig
	return a, nil
}

// proxyOf returns the https:// proxy an alias host:port stands for, or nil.
func (p *tlsProxies) proxyOf(alias string) *url.URL {
	if !strings.HasSuffix(strings.TrimSuffix(alias, ":443"), aliasDomain) {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.byAlias[alias]
}

// original returns the proxy URL t.Proxy returned for an aliased one (for
// t's GetProxyConnectHeader and OnProxyConnectResponse), else u.
func (p *tlsProxies) original(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	pu := p.proxyOf(u.Host)
	if pu == nil {
		return u
	}
	v := *u
	v.Scheme, v.Host = pu.Scheme, pu.Host
	return &v
}

// dialContext is t's dialer: for an alias, a TLS connection to the proxy it
// stands for (the handshake bounded by t.TLSHandshakeTimeout, as net/http
// bounds its own); anything else is dialled as before.
func (p *tlsProxies) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	pu := p.proxyOf(addr)
	if pu == nil {
		return p.dial(ctx, network, addr)
	}
	dst := proxyAddr(pu)
	raw, err := p.dial(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	cfg := p.conf.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = pu.Hostname()
	}
	cfg.NextProtos = nil // net/http never speaks HTTP/2 to a proxy
	tc := tls.Client(raw, cfg)
	hctx, cancel := ctx, context.CancelFunc(func() {})
	if d := p.t.TLSHandshakeTimeout; d > 0 {
		hctx, cancel = context.WithTimeout(ctx, d)
	}
	defer cancel()
	if err := tc.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		if ctx.Err() == nil && hctx.Err() != nil {
			err = errors.New("TLS handshake timeout")
		}
		return nil, fmt.Errorf("%w (%s): %w", ErrProxyHandshake, dst, err)
	}
	return tc, nil
}
