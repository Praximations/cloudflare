package testenv

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

// HTTPClientFrom returns a client of edge i whose connections come from the
// source address src, a loopback address such as 127.0.1.5. The edge then
// sees a visitor at src: its client IP, rate-limit keys, challenge prefix
// and IP list matches. Otherwise it behaves like HTTPClient. Each call
// returns a new client.
//
// Linux routes all of 127.0.0.0/8 to the loopback interface, so any such
// address works there. Elsewhere (macOS, the BSDs) only 127.0.0.1 is
// configured by default: if src cannot be bound, the test is skipped with
// the command that adds it as an alias. A src that is not a loopback
// address fails the test. Call it from the test's goroutine.
func (env *Env) HTTPClientFrom(i int, src netip.Addr) *http.Client {
	env.t.Helper()
	return env.edges[i].HTTPClientFrom(src)
}

// HTTPClientFrom is Env.HTTPClientFrom for this edge. It follows the edge
// across RestartEdge.
func (e *Edge) HTTPClientFrom(src netip.Addr) *http.Client {
	e.env.t.Helper()
	requireSourceAddr(e.env.t, src)
	dialer := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
	c := &http.Client{
		Timeout:       WaitTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// No Proxy: requests go to the edge, never to an environment proxy.
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				_, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				a := e.Addrs()
				target := a.HTTP
				if port == "443" {
					target = a.HTTPS
				}
				if target == "" {
					return nil, fmt.Errorf("testenv: edge %d has no listener for %s", e.index, addr)
				}
				return dialer.DialContext(ctx, "tcp", target)
			},
			TLSClientConfig:   &tls.Config{RootCAs: e.env.Control.DevCA.Pool(), MinVersion: tls.VersionTLS12},
			DisableKeepAlives: true,
		},
	}
	e.env.mu.Lock()
	e.env.clients = append(e.env.clients, c)
	e.env.mu.Unlock()
	return c
}

// requireSourceAddr fails t unless src is a loopback address, and skips it
// unless src can be bound on this machine.
func requireSourceAddr(t testing.TB, src netip.Addr) {
	t.Helper()
	if !src.IsLoopback() {
		t.Fatalf("testenv: source address %s is not a loopback address", src)
		return
	}
	ln, err := net.Listen("tcp", netip.AddrPortFrom(src, 0).String())
	if err != nil {
		t.Skipf("testenv: the loopback address %s is not configured on this machine (%v); "+
			"Linux routes all of 127.0.0.0/8 to lo, on macOS add it with: sudo ifconfig lo0 alias %s", src, err, src)
		return
	}
	_ = ln.Close()
}
