package dnsserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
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
	// answered without the trailing dot ("" when none did, see Report.Zone),
	// qtype the first question's type (0 without one), rcode the response
	// code sent (SERVFAIL after a recovered panic; RcodeDropped when RRL
	// dropped the response, so nothing was sent) and dur the time spent
	// answering. A query shed by UDPInFlight is not reported. It runs on
	// the query goroutine: it must be fast and must not block. A panic in
	// it is recovered and counted in Stats.HookPanics.
	OnQuery func(zone string, qtype uint16, rcode int, dur time.Duration)

	// RRL rate-limits UDP responses per client prefix and response class
	// (see RRLOptions). The zero value disables it; TCP is never limited.
	RRL RRLOptions
	// Cookies configures DNS cookies (see CookieOptions). The zero value
	// disables them.
	Cookies CookieOptions
	// UDPInFlight bounds the UDP queries being answered at once: a query
	// arriving when all are busy is dropped unanswered and counted in
	// Stats.UDPShed. 0 is unlimited. TCP is not affected (its connections
	// are bounded separately).
	UDPInFlight int
}

// RcodeDropped is the rcode Options.OnQuery receives for a query whose
// response RRL dropped (nothing was sent).
const RcodeDropped = -1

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

	// Defenses: RRL (nil: off), cookies (nil: off), the UDP in-flight
	// bound (nil: unlimited), and their counters.
	rrl                    *rrl
	cookies                *cookieJar
	onCookie               func(CookieResult)
	udpSlots               chan struct{}
	rrlDropped, rrlSlipped atomic.Uint64
	cookieCounts           [CookieMalformed + 1]atomic.Uint64
	udpShed                atomic.Uint64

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
	s := &Server{view: view, log: l, steer: st, onQuery: o.OnQuery, base: NewSteer(st, nil)}
	s.rrl = newRRL(o.RRL, l)
	s.cookies = newCookieJar(o.Cookies, l)
	s.onCookie = o.Cookies.OnResult
	if o.UDPInFlight > 0 {
		s.udpSlots = make(chan struct{}, o.UDPInFlight)
	}
	return s
}

// ServeDNS implements dns.Handler. It never panics: a panic while resolving
// is logged and answered with SERVFAIL. The query and a recovered panic are
// counted on the Server and on the View that answered (View.Stats), if the
// view callback returned one.
//
// Over UDP, a query arriving while Options.UDPInFlight queries are being
// answered is dropped unanswered (Stats.UDPShed), and the response goes
// through RRL (Options.RRL) unless the client is exempt or returned a valid
// server cookie: over the limit it is dropped, or replaced by a minimal
// truncated reply every Slip-th time.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if s.udpSlots != nil && !isTCP(w) {
		select {
		case s.udpSlots <- struct{}{}:
			defer func() { <-s.udpSlots }()
		default:
			s.udpShed.Add(1)
			return
		}
	}
	s.serve(w, r)
}

func (s *Server) serve(w dns.ResponseWriter, r *dns.Msg) {
	start := time.Now()
	var (
		rep     Report
		v       *View
		dropped bool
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
			rcode, dropped = dns.RcodeServerFailure, false
		}
		if dropped {
			rcode = RcodeDropped
		} else {
			s.queries.Add(1)
			if v != nil {
				v.queries.Add(1)
			}
		}
		if s.onQuery != nil {
			s.callOnQuery(rep.Zone, qtypeOf(r), rcode, time.Since(start))
		}
	}()
	tcp := isTCP(w)
	if s.view != nil {
		v = s.view()
	}
	var (
		client netip.Addr
		ck     cookieIn
	)
	if s.rrl != nil || s.cookies != nil {
		client = remoteIP(w)
	}
	var opt *dns.OPT
	if s.cookies != nil && r != nil {
		if o, n := requestOPT(r); n == 1 && o.Version() == 0 {
			opt = o
			ck = s.cookies.inspect(opt, client)
			s.countCookie(ck.result)
		}
	}
	var resp *dns.Msg
	if ck.result == CookieMalformed {
		resp = formErrWithOPT(r)
	} else {
		st, stale := s.currentSteer()
		resp, rep = v.ResolveSteered(r, tcp, st)
		s.countSteering(rep, stale)
		if ck.result != CookieNone {
			attached := s.cookies.attach(resp, &ck, client)
			if attached && len(r.Question) == 0 && r.Opcode == dns.OpcodeQuery && resp.Rcode == dns.RcodeFormatError {
				// RFC 7873 §5.4: a query for a server cookie (no
				// question, see acceptCookieQuery) is answered NOERROR.
				resp.Rcode = dns.RcodeSuccess
			}
			// The cookie grew the OPT record: fit the response again.
			resp.Truncate(responseLimit(opt, tcp))
			resp.Compress = true
		}
	}
	rcode = resp.Rcode
	if !tcp && s.rrl != nil && ck.result != CookieValid {
		switch s.rrl.decide(client, r, resp, &rep) {
		case rrlDrop:
			s.rrlDropped.Add(1)
			dropped = true
			return
		case rrlSlip:
			s.rrlSlipped.Add(1)
			resp = slipReply(resp)
		}
	}
	if err := w.WriteMsg(resp); err != nil {
		s.log.Debug("dnsserver: write response", "err", err)
	}
}

// remoteIP returns the client's address (zero when unknown).
func remoteIP(w dns.ResponseWriter) netip.Addr {
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		return a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		return a.AddrPort().Addr().Unmap()
	case nil:
		return netip.Addr{}
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.Addr{}
		}
		return ap.Addr().Unmap()
	}
}

// responseLimit is the size a response to a query with OPT record opt
// (nil: none) may have: as in ResolveSteered.
func responseLimit(opt *dns.OPT, tcp bool) int {
	switch {
	case tcp:
		return dns.MaxMsgSize
	case opt != nil:
		return clampUDP(opt.UDPSize())
	}
	return dns.MinMsgSize
}

// formErrWithOPT answers r FORMERR with an OPT record (a malformed COOKIE
// option, RFC 7873 §5.2.2).
func formErrWithOPT(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, dns.RcodeFormatError)
	m.RecursionAvailable = false
	ropt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	ropt.SetUDPSize(ednsUDPSize)
	m.Extra = append(m.Extra, ropt)
	return m
}

// slipReply is the minimal reply sent instead of a rate-limited response:
// the same ID, opcode, RD, CD, question and RCODE, TC=1, no records but
// the response's OPT record (EDNS echo and cookie). A resolver retries
// over TCP, which is never limited.
func slipReply(resp *dns.Msg) *dns.Msg {
	m := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Id:               resp.Id,
			Response:         true,
			Opcode:           resp.Opcode,
			RecursionDesired: resp.RecursionDesired,
			CheckingDisabled: resp.CheckingDisabled,
			Truncated:        true,
			Rcode:            resp.Rcode,
		},
		Question: resp.Question,
	}
	if opt := resp.IsEdns0(); opt != nil {
		m.Extra = []dns.RR{opt}
	}
	return m
}

// countCookie counts a query's cookie result and reports it to
// CookieOptions.OnResult.
func (s *Server) countCookie(r CookieResult) {
	if r == CookieNone {
		return
	}
	s.cookieCounts[r].Add(1)
	if s.onCookie == nil {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			if n := s.hookPanics.Add(1); n&(n-1) == 0 {
				s.log.Error("dnsserver: panic in the cookie hook; recovered", "panic", fmt.Sprint(p), "hook_panics", n)
			}
		}
	}()
	s.onCookie(r)
}

// RRLActive reports whether RRL has been limiting responses for at least
// RRLActiveAfter without a pause longer than RRLActiveGap, and has limited
// one within RRLActiveClear (RRLOptions.Now is the clock). It is false
// with RRL disabled.
func (s *Server) RRLActive() bool {
	return s.rrl != nil && s.rrl.active()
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
	Queries    uint64 // queries answered (a slipped TC reply included, an RRL drop not), including SERVFAIL after a recovered panic
	Panics     uint64 // panics recovered while answering
	HookPanics uint64 // panics recovered in Options.OnQuery and CookieOptions.OnResult

	RRLDropped uint64 // UDP responses RRL dropped (nothing sent)
	RRLSlipped uint64 // UDP responses RRL replaced by a minimal TC=1 reply

	// Queries carrying a COOKIE option, by result (see CookieResult).
	CookiesValid     uint64
	CookiesInvalid   uint64
	CookiesNew       uint64
	CookiesMalformed uint64

	UDPShed uint64 // UDP queries dropped unanswered by Options.UDPInFlight
}

// Stats returns the query counters.
func (s *Server) Stats() Stats {
	return Stats{
		Queries:          s.queries.Load(),
		Panics:           s.panics.Load(),
		HookPanics:       s.hookPanics.Load(),
		RRLDropped:       s.rrlDropped.Load(),
		RRLSlipped:       s.rrlSlipped.Load(),
		CookiesValid:     s.cookieCounts[CookieValid].Load(),
		CookiesInvalid:   s.cookieCounts[CookieInvalid].Load(),
		CookiesNew:       s.cookieCounts[CookieNew].Load(),
		CookiesMalformed: s.cookieCounts[CookieMalformed].Load(),
		UDPShed:          s.udpShed.Load(),
	}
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
			PacketConn:    udp,
			Handler:       s,
			UDPSize:       udpReadBuffer,
			ReadTimeout:   readTimeout,
			WriteTimeout:  writeTimeout,
			MsgAcceptFunc: s.acceptFunc(),
		}
		if err := s.startOne(srv, "udp", udp.LocalAddr()); err != nil {
			s.abortLocked(udp, tcp)
			return err
		}
	}
	if tcp != nil {
		srv := &dns.Server{
			Listener:      newLimitListener(tcp, maxTCPConns),
			Handler:       s,
			ReadTimeout:   readTimeout,
			WriteTimeout:  writeTimeout,
			MsgAcceptFunc: s.acceptFunc(),
		}
		if err := s.startOne(srv, "tcp", tcp.Addr()); err != nil {
			s.abortLocked(udp, tcp)
			return err
		}
	}
	return nil
}

// acceptFunc is the dns.MsgAcceptFunc of the listeners: miekg's default
// (nil), or with cookies on acceptCookieQuery, which also lets RFC 7873
// §5.4 queries for a server cookie (no question) reach ServeDNS.
func (s *Server) acceptFunc() dns.MsgAcceptFunc {
	if s.cookies == nil {
		return nil
	}
	return acceptCookieQuery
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
