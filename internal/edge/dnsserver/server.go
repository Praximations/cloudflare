package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const (
	// maxTCPConns bounds concurrently open DNS-over-TCP connections; further
	// connections wait in the kernel backlog.
	maxTCPConns = 1024
	// udpReadBuffer is the receive buffer for one UDP query.
	udpReadBuffer = dns.DefaultMsgSize
	readTimeout   = 2 * time.Second
	writeTimeout  = 2 * time.Second
	// abortTimeout bounds the cleanup when Start fails half-way.
	abortTimeout = 5 * time.Second
)

// Options configures a Server.
type Options struct {
	Logger *slog.Logger // defaults to slog.Default()
}

// Server serves DNS over UDP and TCP from whatever View the view callback
// returns for each query. Listeners are long-lived; config reloads only
// change what view returns.
type Server struct {
	view func() *View
	log  *slog.Logger

	closing atomic.Bool

	mu      sync.Mutex
	state   int // stateNew -> stateRunning -> stateClosed
	servers []*dns.Server
	wg      sync.WaitGroup // serve goroutines
}

const (
	stateNew = iota
	stateRunning
	stateClosed
)

// NewServer returns a Server that answers from view(). view may return nil
// (no config yet), in which case every query is REFUSED.
func NewServer(view func() *View, o Options) *Server {
	l := o.Logger
	if l == nil {
		l = slog.Default()
	}
	return &Server{view: view, log: l}
}

// ServeDNS implements dns.Handler. It never panics: a panic while resolving
// is logged and answered with SERVFAIL.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("dnsserver: panic while answering query", "panic", p, "stack", string(debug.Stack()))
			s.writeServFail(w, r)
		}
	}()
	tcp := isTCP(w)
	var v *View
	if s.view != nil {
		v = s.view()
	}
	resp := v.Resolve(r, tcp)
	if err := w.WriteMsg(resp); err != nil {
		s.log.Debug("dnsserver: write response", "err", err)
	}
}

func (s *Server) writeServFail(w dns.ResponseWriter, r *dns.Msg) {
	defer func() {
		if p := recover(); p != nil {
			s.log.Error("dnsserver: panic while writing SERVFAIL", "panic", p)
		}
	}()
	m := new(dns.Msg)
	if r != nil {
		m.SetRcode(r, dns.RcodeServerFailure)
	} else {
		m.Response = true
		m.Rcode = dns.RcodeServerFailure
	}
	m.RecursionAvailable = false
	m.Truncate(dns.MinMsgSize)
	_ = w.WriteMsg(m)
}

// isTCP reports whether the query arrived over a stream transport.
func isTCP(w dns.ResponseWriter) bool {
	if a := w.LocalAddr(); a != nil {
		return strings.HasPrefix(a.Network(), "tcp")
	}
	if a := w.RemoteAddr(); a != nil {
		return strings.HasPrefix(a.Network(), "tcp")
	}
	return false
}

// Start serves udp and tcp (either may be nil, not both) in background
// goroutines and returns once both are accepting queries. The Server takes
// ownership of the listeners: they are closed by Shutdown, or before Start
// returns an error. A Server can be started once.
func (s *Server) Start(udp net.PacketConn, tcp net.Listener) error {
	if udp == nil && tcp == nil {
		return errors.New("dnsserver: Start needs a UDP or TCP listener")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != stateNew {
		return errors.New("dnsserver: server already started or shut down")
	}
	s.state = stateRunning

	if udp != nil {
		srv := &dns.Server{
			PacketConn:   udp,
			Handler:      s,
			UDPSize:      udpReadBuffer,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		if err := s.startOne(srv, "udp", udp.LocalAddr()); err != nil {
			s.abortLocked(udp, tcp)
			return err
		}
	}
	if tcp != nil {
		srv := &dns.Server{
			Listener:     newLimitListener(tcp, maxTCPConns),
			Handler:      s,
			ReadTimeout:  readTimeout,
			WriteTimeout: writeTimeout,
		}
		if err := s.startOne(srv, "tcp", tcp.Addr()); err != nil {
			s.abortLocked(udp, tcp)
			return err
		}
	}
	return nil
}

// startOne runs srv in a goroutine and waits until it is serving or failed.
func (s *Server) startOne(srv *dns.Server, network string, addr net.Addr) error {
	started := make(chan struct{})
	var once sync.Once
	srv.NotifyStartedFunc = func() { once.Do(func() { close(started) }) }
	errc := make(chan error, 1)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := srv.ActivateAndServe()
		errc <- err
		if err != nil && !s.closing.Load() {
			s.log.Error("dnsserver: listener stopped", "network", network, "addr", addrString(addr), "err", err)
		}
	}()
	select {
	case <-started:
	case err := <-errc:
		select {
		case <-started:
			// Started and then stopped at once; the goroutine logged why.
		default:
			if err == nil {
				err = errors.New("server exited before serving")
			}
			return fmt.Errorf("dnsserver: start %s %s: %w", network, addrString(addr), err)
		}
	}
	s.servers = append(s.servers, srv)
	s.log.Info("dnsserver: serving", "network", network, "addr", addrString(addr))
	return nil
}

// abortLocked undoes a failed Start: it stops the servers already started
// and closes both listeners (the Server owns them either way). s.mu is held;
// serve goroutines never take it.
func (s *Server) abortLocked(udp net.PacketConn, tcp net.Listener) {
	s.closing.Store(true)
	s.state = stateClosed
	ctx, cancel := context.WithTimeout(context.Background(), abortTimeout)
	defer cancel()
	for _, srv := range s.servers {
		_ = srv.ShutdownContext(ctx)
	}
	s.servers = nil
	if udp != nil {
		_ = udp.Close()
	}
	if tcp != nil {
		_ = tcp.Close()
	}
}

// Shutdown stops the listeners and waits (bounded by ctx) for in-flight
// queries to finish. It is safe to call more than once and before Start.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	servers := s.servers
	s.servers = nil
	s.state = stateClosed
	s.closing.Store(true)
	s.mu.Unlock()

	var first error
	for _, srv := range servers {
		if err := srv.ShutdownContext(ctx); err != nil && first == nil {
			first = err
		}
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if first == nil {
			first = ctx.Err()
		}
	}
	return first
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// limitListener caps the number of concurrently open accepted connections.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
