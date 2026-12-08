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

	"github.com/Praximations/cloudflare/internal/configsync"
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

	// Steering bounds what the health feed (SetFeed) can do to the answers
	// of proxied names, and caps their size. See SteeringOptions.
	Steering SteeringOptions

	// OnQuery, if set, is called once per query, after the response was
	// written (or failed to be): zone is the name of the zone that
	// answered without the trailing dot ("" when none did, e.g. REFUSED),
	// qtype the first question's type (0 without one), rcode the response
	// code sent (SERVFAIL after a recovered panic) and dur the time spent
	// answering. It runs on the query goroutine: it must be fast and must
	// not block. A panic in it is recovered and counted in Stats.HookPanics.
	OnQuery func(zone string, qtype uint16, rcode int, dur time.Duration)
}

// Server serves DNS over UDP and TCP from whatever View the view callback
// returns for each query. Listeners are long-lived; config reloads only
// change what view returns. The health feed (SetFeed) and the steering
// counters live on the Server, so they survive snapshot swaps.
type Server struct {
	view    func() *View
	log     *slog.Logger
	steer   SteeringOptions // defaults applied
	onQuery func(zone string, qtype uint16, rcode int, dur time.Duration)

	base *Steer                    // steering without a (fresh) feed
	feed atomic.Pointer[feedState] // nil: no feed

	queries, panics, hookPanics      atomic.Uint64
	removed, floorHits, staleAnswers atomic.Uint64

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
	st := o.Steering.withDefaults()
	return &Server{view: view, log: l, steer: st, onQuery: o.OnQuery, base: NewSteer(st, nil)}
}

// ServeDNS implements dns.Handler. It never panics: a panic while resolving
// is logged and answered with SERVFAIL. The query and a recovered panic are
// counted on the Server and on the View that answered (View.Stats), if the
// view callback returned one.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	var (
		rep Report
		v   *View
	)
	rcode := dns.RcodeServerFailure
	defer func() {
		if p := recover(); p != nil {
			s.panics.Add(1)
			if v != nil {
				v.panics.Add(1)
			}
			s.log.Error("dnsserver: panic while answering query", "panic", p, "stack", string(debug.Stack()))
			s.writeServFail(w, r)
			rcode = dns.RcodeServerFailure
		}
		s.queries.Add(1)
		if v != nil {
			v.queries.Add(1)
		}
		if s.onQuery != nil {
			s.callOnQuery(rep.Zone, qtypeOf(r), rcode, time.Since(start))
		}
	}()
	tcp := isTCP(w)
	if s.view != nil {
		v = s.view()
	}
	st, stale := s.currentSteer()
	var resp *dns.Msg
	resp, rep = v.ResolveSteered(r, tcp, st)
	s.countSteering(rep, stale)
	rcode = resp.Rcode
	if err := w.WriteMsg(resp); err != nil {
		s.log.Debug("dnsserver: write response", "err", err)
	}
}

func qtypeOf(r *dns.Msg) uint16 {
	if r == nil || len(r.Question) == 0 {
		return 0
	}
	return r.Question[0].Qtype
}

// callOnQuery runs Options.OnQuery, recovering and counting a panic in it.
// Panics are logged at power-of-two counts, so a hook that always panics
// cannot flood the log.
func (s *Server) callOnQuery(zone string, qtype uint16, rcode int, dur time.Duration) {
	defer func() {
		if p := recover(); p != nil {
			if n := s.hookPanics.Add(1); n&(n-1) == 0 {
				s.log.Error("dnsserver: panic in the query hook; recovered", "panic", fmt.Sprint(p), "hook_panics", n)
			}
		}
	}()
	s.onQuery(zone, qtype, rcode, dur)
}

// Stats are the Server's query counters (all Views; see View.Stats for
// one View's).
type Stats struct {
	Queries    uint64 // queries answered, including SERVFAIL after a recovered panic
	Panics     uint64 // panics recovered while answering
	HookPanics uint64 // panics recovered in Options.OnQuery
}

// Stats returns the query counters.
func (s *Server) Stats() Stats {
	return Stats{Queries: s.queries.Load(), Panics: s.panics.Load(), HookPanics: s.hookPanics.Load()}
}

// ---- health feed (contract C4) -------------------------------------------------

// feedState is an installed feed, preprocessed once by SetFeed.
type feedState struct {
	seq       uint64
	generated time.Time
	maxStale  time.Duration
	steer     *Steer
}

// fresh reports whether the feed may be used at now: its age is within
// maxStale. A feed dated more than maxStale in the future (a control plane
// clock far ahead) is not fresh either, or it would never go stale.
func (f *feedState) fresh(now time.Time) bool {
	age := now.Sub(f.generated)
	return age <= f.maxStale && age >= -f.maxStale
}

// SetFeed installs the latest health feed; nil removes it. Addresses of the
// nodes the feed lists in Down leave the answers of proxied names while the
// feed is fresh, within the floors of Options.Steering; a stale feed is
// ignored (fail open to the full set). A feed listing more than
// configsync.MaxEdges nodes is invalid: it is logged and the current feed
// is removed. f is not retained.
func (s *Server) SetFeed(f *configsync.Feed) {
	if f == nil {
		s.feed.Store(nil)
		return
	}
	if len(f.Down) > configsync.MaxEdges {
		s.log.Error("dnsserver: feed lists too many down nodes; ignoring feeds until a valid one arrives",
			"epoch", f.Epoch, "seq", f.Seq, "down", len(f.Down), "limit", configsync.MaxEdges)
		s.feed.Store(nil)
		return
	}
	maxStale := s.steer.MaxStale
	if d := f.MaxStale.D(); d > 0 {
		maxStale = min(d, max(maxFeedMaxStale, s.steer.MaxStale))
	}
	s.feed.Store(&feedState{
		seq:       f.Seq,
		generated: f.Generated,
		maxStale:  maxStale,
		steer:     NewSteer(s.steer, f.Down),
	})
}

// currentSteer returns the Steer for a query now and whether a feed is
// installed but stale (and therefore ignored).
func (s *Server) currentSteer() (*Steer, bool) {
	f := s.feed.Load()
	if f == nil {
		return s.base, false
	}
	if f.fresh(s.steer.Now()) {
		return f.steer, false
	}
	return s.base, true
}

func (s *Server) countSteering(rep Report, stale bool) {
	if !rep.Steered {
		return
	}
	if rep.Removed > 0 {
		s.removed.Add(uint64(rep.Removed))
	}
	if rep.FloorHit {
		s.floorHits.Add(1)
	}
	if stale {
		s.staleAnswers.Add(1)
	}
}

// SteeringStats describe the health feed and what steering did. The
// counters cover answers that carried the edge addresses of a proxied name.
type SteeringStats struct {
	HasFeed bool          // a feed is installed
	FeedAge time.Duration // now - the feed's Generated (0 without a feed)
	Stale   bool          // the installed feed is stale and ignored
	FeedSeq uint64        // the installed feed's Seq

	// Removed counts addresses withheld from answers because a fresh feed
	// marked their node down.
	Removed uint64
	// FloorHits counts answers in which a floor (MaxRemovedPercent,
	// MinAnswers, or every address being down) kept addresses that a fresh
	// feed marked down.
	FloorHits uint64
	// StaleFeeds counts answers that ignored the installed feed because it
	// was stale.
	StaleFeeds uint64
}

// SteeringStats returns the feed state and the steering counters.
func (s *Server) SteeringStats() SteeringStats {
	st := SteeringStats{Removed: s.removed.Load(), FloorHits: s.floorHits.Load(), StaleFeeds: s.staleAnswers.Load()}
	if f := s.feed.Load(); f != nil {
		now := s.steer.Now()
		st.HasFeed, st.FeedSeq = true, f.seq
		st.FeedAge = now.Sub(f.generated)
		st.Stale = !f.fresh(now)
	}
	return st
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
