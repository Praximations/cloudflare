package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

// maxProbeBody bounds how much of a probe response body is read (and
// discarded) before the connection is closed.
const maxProbeBody = 64 << 10

// prober executes one target's probe. It is owned by the target goroutine.
type prober struct {
	key     string
	kind    string // http | https | tcp
	addr    string // host:port to connect to
	alt     string // tcp only: dialed as well; one that accepts is enough ("" = none)
	url     string // http(s) only
	host    string // Host header / TLS server name, http(s) only
	lo, hi  int    // accepted status range, http(s) only
	timeout time.Duration
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	client  *http.Client // http(s) only
	tr      *http.Transport
	initErr error // a permanent configuration problem; every probe fails
}

func newProber(key string, s spec, o Options) *prober {
	d := &net.Dialer{Timeout: o.DialTimeout}
	p := &prober{key: key, kind: s.check.Type, dial: d.DialContext}
	if g := o.OriginGuard; g != nil {
		// Judged after DNS resolution, on every probe; a refusal is
		// reported as such even when another address of the name failed
		// first.
		p.dial = g.DialFunc(d)
	}
	if p.kind == "" {
		p.kind = "http"
	}
	p.timeout = s.check.Timeout.D()
	if p.timeout <= 0 {
		p.timeout = defaultTimeout
	}
	port := s.port
	if port == 0 {
		port = 80
		if p.kind == "https" {
			port = 443
		}
	}
	p.addr = net.JoinHostPort(s.address, strconv.Itoa(int(port)))

	if !knownType(p.kind) {
		p.kind = "tcp" // see Warnings
	}
	if p.kind == "tcp" {
		if s.port == 0 {
			// The proxy uses 443 or 80 by the ssl_mode of the request's
			// zone, which a pool does not know.
			p.alt = net.JoinHostPort(s.address, "443")
		}
		return p
	}

	p.host = s.check.Host
	if p.host == "" {
		p.host = s.address
	}
	path := s.check.Path
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	p.url = p.kind + "://" + p.addr + path
	p.lo, p.hi = s.check.ExpectLo, s.check.ExpectHi
	if p.lo == 0 && p.hi == 0 {
		p.lo, p.hi = 200, 399
	} else if p.hi < p.lo {
		p.hi = p.lo
	}

	p.tr = &http.Transport{
		Proxy:                  nil,
		DialContext:            p.dial,
		DisableKeepAlives:      true, // every probe exercises a fresh connection
		DisableCompression:     true,
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    p.timeout,
		ResponseHeaderTimeout:  p.timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	if p.kind == "https" {
		serverName := p.host
		if h, _, err := net.SplitHostPort(serverName); err == nil {
			serverName = h // a Host header may carry a port; SNI never does
		}
		p.tr.TLSClientConfig = &tls.Config{
			ServerName:         serverName,
			RootCAs:            o.RootCAs,
			InsecureSkipVerify: s.check.SkipVerify, //nolint:gosec // explicit per-check opt-in
			MinVersion:         tls.VersionTLS12,
		}
		if s.caPEM != "" {
			// The pool's own origin CA bundle, and only it (originca.go).
			p.tr.TLSClientConfig.RootCAs, p.initErr = originCARoots(s.caPEM)
		}
	} else {
		p.tr.DialContext = tlskex.PlaintextDial(p.dial, tlskex.PathProbe, o.TLSKex)
	}
	var rt http.RoundTripper = p.tr
	if p.kind == "https" {
		// Records the key exchange once each probe's handshake completed.
		rt = tlskex.ObservedTransport(p.tr, tlskex.PathProbe, o.TLSKex)
	}
	p.client = &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Judge the redirect status itself. Never following one also
			// means a probe cannot be sent elsewhere (a redirect to a
			// forbidden address would be refused at connect time anyway:
			// the transport dials through the guarded dialer).
			return http.ErrUseLastResponse
		},
	}
	return p
}

func (p *prober) close() {
	if p.tr != nil {
		p.tr.CloseIdleConnections()
	}
}

// probe runs one check; nil means success.
func (p *prober) probe(parent context.Context) error {
	if p.initErr != nil {
		return p.initErr
	}
	if p.kind == "tcp" {
		return p.probeTCP(parent)
	}
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return err
	}
	req.Host = p.host
	req.Header.Set("User-Agent", "platform-health-check/1")
	req.Header.Set("Accept", "*/*")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxProbeBody))
	_ = resp.Body.Close()
	if resp.StatusCode < p.lo || resp.StatusCode > p.hi {
		return &statusError{got: resp.StatusCode, lo: p.lo, hi: p.hi}
	}
	return nil
}

// probeTCP passes when addr or alt accepts a connection. Both are dialed at
// once: each has the check's whole timeout (a firewall can drop one port), and
// the probe still ends within it, before the next one is due.
func (p *prober) probeTCP(parent context.Context) error {
	if p.alt == "" {
		return p.connect(parent, p.addr)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	res := make(chan error, 2)
	for _, addr := range [...]string{p.addr, p.alt} {
		go func() { res <- p.connect(ctx, addr) }()
	}
	err := <-res
	if err == nil {
		cancel() // ends the other dial
	}
	if other := <-res; err != nil && other != nil {
		return fmt.Errorf("%w; %w", err, other)
	}
	return nil
}

// connect opens a connection to addr and closes it, within the check's
// timeout.
func (p *prober) connect(parent context.Context, addr string) error {
	ctx, cancel := context.WithTimeout(parent, p.timeout)
	defer cancel()
	conn, err := p.dial(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

type statusError struct{ got, lo, hi int }

func (e *statusError) Error() string {
	return fmt.Sprintf("unexpected status %d (want %d-%d)", e.got, e.lo, e.hi)
}
