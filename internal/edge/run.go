package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
)

const (
	readHeaderTimeout   = 10 * time.Second
	idleTimeout         = 120 * time.Second
	adminMaxHeaderBytes = 64 << 10
)

// Run serves until ctx ends: it restores the revisions the watchdog
// reverted and loads the last-known-good config (if any), opens the
// configured listeners, then runs the sync, feed, report and watchdog
// loops. When ctx ends it shuts down gracefully: a status report in
// flight gets up to 2s to finish (report.go inFlightReportGrace), then,
// within about 10s, listeners stop accepting, HTTP servers drain, DNS
// stops, tunnels, health
// probes and telemetry are released, and one final best-effort report (with
// the summary of the last telemetry interval) is handed to the source and,
// for a source that is a configsync.Flusher (configsync.HTTPSource, which
// otherwise sends a status with its next poll), delivered, its delivery
// retried until it succeeds, all within about 3s (report.go finalReport).
// It returns nil after a shutdown caused by ctx, or the error
// that stopped it (a listener that cannot be opened or that failed). Run
// takes ownership of Options.Listeners (it closes them whatever it
// returns) and may be called once.
//
// Once the listeners are open, their addresses (every address of the host
// for a wildcard bind) are refused as origins by the origin dial policy
// (Options.Origins).
func (e *Edge) Run(ctx context.Context) error {
	if !e.ran.CompareAndSwap(false, true) {
		return errors.New("edge: Run called more than once")
	}
	if e.closing.Load() {
		closeListeners(e.o.Listeners)
		return errors.New("edge: Run after Close")
	}
	e.mu.Lock()
	e.started = e.now()
	e.mu.Unlock()
	e.kex.runSelfTest(ctx) // tlskex_wiring.go: alarm pq_unavailable on failure

	if e.o.StateDir != "" {
		if err := os.MkdirAll(e.o.StateDir, 0o700); err != nil {
			e.log.Error("cannot create the state directory; last-known-good persistence will fail", "dir", e.o.StateDir, "err", err)
		}
	}
	e.loadRevertedState()
	have, _ := e.loadLKG()
	e.setFetched(have)

	lns, err := e.openListeners()
	if err != nil {
		e.releaseRuntimes(context.Background())
		return err
	}
	e.guard.SetLocal(e.localAddrs(lns))

	runCtx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	fail := func(what string, err error) {
		e.log.Error("edge listener failed; shutting down", "listener", what, "err", err)
		stop(fmt.Errorf("edge: %s: %w", what, err))
	}

	var serveWG sync.WaitGroup
	serve := func(what string, fn func() error, closed error) {
		serveWG.Add(1)
		go func() {
			defer serveWG.Done()
			if err := fn(); err != nil && !errors.Is(err, closed) {
				fail(what, err)
			}
		}()
	}
	var httpServers []*http.Server
	// The visitor servers get the connection guard (connguard_wiring.go):
	// their listeners count and cap connections, their handlers the
	// write-idle timeout, their HTTP/2 the stream cap and timeouts.
	e.cg.logLimits()
	if lns.HTTP != nil {
		srv := e.newServer(e.Handler(), e.rts.proxy.ServerMaxHeaderBytes())
		e.cg.guardVisitor(srv)
		httpServers = append(httpServers, srv)
		ln := e.cg.listener("http", lns.HTTP)
		serve("http", func() error { return srv.Serve(ln) }, http.ErrServerClosed)
	}
	if lns.HTTPS != nil {
		srv := e.newServer(e.Handler(), e.rts.proxy.ServerMaxHeaderBytes())
		srv.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
			GetConfigForClient: e.getConfigForClient,
		}
		e.kex.observeVisitor(srv) // tlskex_wiring.go: completed handshakes, every zone's config included
		e.cg.guardVisitor(srv)
		httpServers = append(httpServers, srv)
		ln := e.cg.listener("https", lns.HTTPS)
		serve("https", func() error { return srv.ServeTLS(ln, "", "") }, http.ErrServerClosed)
	}
	if lns.Admin != nil {
		srv := e.newServer(e.AdminHandler(), adminMaxHeaderBytes)
		httpServers = append(httpServers, srv)
		// TLS (Options.AdminTLS), or plain HTTP with AlarmAdminPlaintext
		// on a non-loopback address.
		serve("admin", e.cg.serveAdmin(srv, lns.Admin), http.ErrServerClosed)
	}
	if lns.Tunnel != nil {
		serve("tunnel", func() error { return e.tunnels.Serve(lns.Tunnel) }, tunnel.ErrClosed)
	}
	if lns.DNSUDP != nil || lns.DNSTCP != nil {
		if err := e.dns.Start(lns.DNSUDP, lns.DNSTCP); err != nil {
			fail("dns", err)
		}
	}
	e.serving.Store(true)
	e.log.Info("edge serving", "http", addrOf(lns.HTTP), "https", addrOf(lns.HTTPS), "dns_udp", packetAddrOf(lns.DNSUDP),
		"dns_tcp", addrOf(lns.DNSTCP), "tunnel", addrOf(lns.Tunnel), "admin", addrOf(lns.Admin))

	loopCtx, stopLoops := context.WithCancel(runCtx)
	var loopWG sync.WaitGroup
	loop := func(fn func(context.Context)) {
		loopWG.Add(1)
		go func() {
			defer loopWG.Done()
			fn(loopCtx)
		}()
	}
	loop(func(ctx context.Context) { e.syncLoop(ctx, have) })
	if e.o.Feed != nil {
		loop(e.feedLoop)
	}
	loop(e.reportLoop)
	loop(e.watchdogLoop)

	<-runCtx.Done()
	var result error
	if ctx.Err() == nil { // stopped by a failure, not by the caller
		result = context.Cause(runCtx)
	}

	// Shutdown: stop the loops, drain the servers, release the runtimes,
	// report one last time.
	e.serving.Store(false)
	e.closing.Store(true)
	stopLoops()
	loopWG.Wait()

	sctx, cancel := context.WithTimeout(context.Background(), e.shutdownTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range httpServers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := srv.Shutdown(sctx); err != nil {
				e.log.Warn("server did not drain in time; closing connections", "err", err)
				_ = srv.Close()
			}
		}()
	}
	wg.Wait()
	if err := e.dns.Shutdown(sctx); err != nil {
		e.log.Warn("dns server did not stop in time", "err", err)
	}
	e.releaseRuntimes(sctx)
	e.finalReport()
	serveWG.Wait()
	e.log.Info("edge stopped")
	return result
}

// localAddrs returns what the edge's own listeners of l are reachable at,
// for the origin dial policy, as prefixes (egress.Guard.SetLocal): the
// address of each listener bound to a specific one, and for a wildcard
// bind (0.0.0.0, ::) every address of the host's interfaces. A prefix
// assigned to a loopback interface (anycast, AnyIP: ip addr add
// 192.0.2.1/24 dev lo) is returned whole, because the host accepts every
// address it covers as its own, so each one reaches a wildcard listener;
// the addresses of other interfaces are their own only. Local routes not
// tied to an interface address (ip route add local ...) are not seen:
// list them in Options.Origins.DenyCIDRs. At most egress.MaxLocal prefixes
// are returned.
func (e *Edge) localAddrs(l Listeners) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	wildcard := false
	add := func(p netip.Prefix) {
		if !p.IsValid() || len(out) >= egress.MaxLocal {
			return
		}
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			a = a.Unmap()
			if bits -= 96; bits < 0 {
				bits = 32 // not a prefix of IPv4 addresses: the address alone
			}
		}
		p = netip.PrefixFrom(a, bits).Masked()
		switch {
		case a.IsUnspecified():
			wildcard = true
		case !seen[p]:
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, a := range []net.Addr{
		listenerAddr(l.HTTP), listenerAddr(l.HTTPS), listenerAddr(l.DNSTCP),
		listenerAddr(l.Tunnel), listenerAddr(l.Admin), packetAddr(l.DNSUDP),
	} {
		add(single(ipOf(a)))
	}
	if wildcard {
		host, err := e.hostAddrs()
		if err != nil {
			e.log.Warn("cannot list all the host's addresses; a wildcard listener is not refused as an origin at the missing ones", "err", err)
		}
		for _, h := range host {
			if p := prefixOf(h.addr); h.loopback && p.IsValid() {
				add(p)
			} else {
				add(single(ipOf(h.addr)))
			}
		}
	}
	return out
}

// hostAddr is an address of one of the host's interfaces.
type hostAddr struct {
	addr     net.Addr // *net.IPNet, as net.Interface.Addrs lists them
	loopback bool     // the interface is a loopback interface
}

// interfaceAddrs lists the addresses of the host's interfaces. On an error
// it returns what it could list, and the first error.
func interfaceAddrs() ([]hostAddr, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []hostAddr
	var first error
	for _, ifc := range ifs {
		addrs, err := ifc.Addrs()
		if err != nil {
			if first == nil {
				first = fmt.Errorf("interface %s: %w", ifc.Name, err)
			}
			continue
		}
		for _, a := range addrs {
			out = append(out, hostAddr{addr: a, loopback: ifc.Flags&net.FlagLoopback != 0})
		}
	}
	return out, first
}

// single returns the single-address prefix of a (invalid if a is).
func single(a netip.Addr) netip.Prefix {
	if !a.IsValid() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(a.WithZone(""), a.BitLen())
}

// prefixOf returns the prefix of an interface address (invalid if a has
// none).
func prefixOf(a net.Addr) netip.Prefix {
	switch a := a.(type) {
	case *net.IPNet:
		ip, ok := netip.AddrFromSlice(a.IP)
		ones, bits := a.Mask.Size()
		if !ok || bits == 0 {
			return netip.Prefix{}
		}
		if ip.Is4In6() && bits == 32 {
			ip = ip.Unmap() // a 4-byte mask on a 16-byte IPv4 address
		}
		if ip.BitLen() != bits {
			return netip.Prefix{}
		}
		return netip.PrefixFrom(ip, ones)
	case nil:
		return netip.Prefix{}
	default:
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return netip.Prefix{}
		}
		return p
	}
}

// ipOf returns the IP address of a listener or interface address (invalid
// if a has none).
func ipOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch a := a.(type) {
	case *net.TCPAddr:
		ip = a.IP
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPNet:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	case nil:
		return netip.Addr{}
	default:
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return ap.Addr()
		}
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			return p.Addr()
		}
		return netip.Addr{}
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr
}

func listenerAddr(l net.Listener) net.Addr {
	if l == nil {
		return nil
	}
	return l.Addr()
}

func packetAddr(c net.PacketConn) net.Addr {
	if c == nil {
		return nil
	}
	return c.LocalAddr()
}

// newServer returns an http.Server with the edge's limits: request
// headers within readHeaderTimeout, then no more than
// Options.RequestBodyIdleTimeout between two reads of a request body
// (bodyIdle), idle keep-alive connections closed after idleTimeout.
func (e *Edge) newServer(h http.Handler, maxHeaderBytes int) *http.Server {
	if d := e.o.RequestBodyIdleTimeout; d > 0 {
		h = bodyIdle(h, d)
	}
	return &http.Server{
		Handler:           h,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
	}
}

// bodyIdle wraps h so that reading a request body waits at most about d
// for the next bytes (http.Server has only a deadline for the whole
// request, which would cut large uploads). Before each read of the body
// the connection's read deadline is pushed to now+d (through
// http.ResponseController, for HTTP/1 and HTTP/2), unless it was pushed
// less than d/4 ago: a client idle for longer than d fails, one idle for
// less than 3d/4 never does.
//
// When the body ends (EOF), the deadline is cleared, so that the server's
// own reads afterwards (it watches for the client going away while the
// response is written) do not hit it: a response may stream for longer
// than d. After a failed read (the timeout) it stays: every further read
// of that connection fails at once, and the server closes it after the
// response. A body closed before its end (an origin that answered without
// reading all of it) gets one more d for the server to drain what is left,
// then the deadline is cleared.
//
// A body read to its end stays at its end: later reads return EOF without
// asking net/http, which closes an HTTP/1 request body when the response
// starts and then fails its reads. The transport reads a body once more
// after its last byte: a failure there would make it drop the origin's
// connection and cut the response of an origin that answered at once.
//
// Once the handler has returned the body no longer touches deadlines,
// whoever still reads or closes it (a transport may, from its own
// goroutine): the connection may be serving its next request by then, and
// an HTTP/2 stream must not be used after its handler. A deadline still
// set then bounds the server's own drain of the unread body; the server
// sets its own for the next request. The handler gets a shallow copy of
// the request with the wrapped body. A writer that cannot set deadlines
// leaves the body as it is.
func bodyIdle(h http.Handler, d time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			h.ServeHTTP(w, r)
			return
		}
		b := &idleBody{rc: r.Body, ctl: http.NewResponseController(w), idle: d}
		defer b.end(bodyDetached)
		r2 := *r
		r2.Body = b
		h.ServeHTTP(w, &r2)
	})
}

// idleBody is a request body whose reads push the connection's read
// deadline (see bodyIdle). Close may race a Read (a transport closes a
// request body from its own goroutine); mu guards the state.
type idleBody struct {
	rc   io.ReadCloser
	ctl  *http.ResponseController
	idle time.Duration

	eof bool // rc returned EOF; used only by Read

	mu    sync.Mutex
	armed time.Time // when the deadline was last pushed; zero: never
	state bodyState
}

type bodyState int

const (
	bodyActive      bodyState = iota
	bodyDone                  // ended (EOF) or closed: deadline cleared
	bodyFailed                // a read failed: deadline left in place
	bodyUnsupported           // the writer cannot set deadlines
	bodyDetached              // the handler returned: deadline left in place
)

func (b *idleBody) Read(p []byte) (int, error) {
	if b.eof {
		return 0, io.EOF
	}
	b.arm(false)
	n, err := b.rc.Read(p)
	switch {
	case err == io.EOF:
		b.eof = true
		b.end(bodyDone)
	case err != nil:
		b.end(bodyFailed)
	}
	return n, err
}

func (b *idleBody) Close() error {
	b.arm(true) // the server drains what is left within one more timeout
	err := b.rc.Close()
	b.end(bodyDone)
	return err
}

// arm pushes the read deadline to now+idle while the body is active,
// unless it was pushed within the last idle/4 (force: in any case).
func (b *idleBody) arm(force bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != bodyActive {
		return
	}
	now := time.Now()
	if !force && !b.armed.IsZero() && now.Sub(b.armed) < b.idle/4 {
		return
	}
	if err := b.ctl.SetReadDeadline(now.Add(b.idle)); err != nil {
		b.state = bodyUnsupported
		return
	}
	b.armed = now
}

// end leaves the active state for s; bodyDone clears a deadline set.
func (b *idleBody) end(s bodyState) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.state != bodyActive {
		return
	}
	b.state = s
	if s == bodyDone && !b.armed.IsZero() {
		_ = b.ctl.SetReadDeadline(time.Time{})
	}
}

// closeListeners closes every listener of l.
func closeListeners(l Listeners) {
	for _, c := range []io.Closer{l.HTTP, l.HTTPS, l.DNSUDP, l.DNSTCP, l.Tunnel, l.Admin} {
		if c != nil {
			_ = c.Close()
		}
	}
}

// openListeners opens the configured listeners. Pre-opened ones take
// precedence over addresses. On error every listener (opened here or handed
// over) is closed.
func (e *Edge) openListeners() (Listeners, error) {
	l := e.o.Listeners
	fail := func(err error) (Listeners, error) {
		closeListeners(l)
		return Listeners{}, err
	}
	for _, x := range []struct {
		dst  *net.Listener
		addr string
		what string
	}{
		{&l.HTTP, e.o.HTTPAddr, "http"},
		{&l.HTTPS, e.o.HTTPSAddr, "https"},
		{&l.Tunnel, e.o.TunnelAddr, "tunnel"},
		{&l.Admin, e.o.AdminAddr, "admin"},
	} {
		if *x.dst != nil || x.addr == "" {
			continue
		}
		ln, err := net.Listen("tcp", x.addr)
		if err != nil {
			return fail(fmt.Errorf("edge: %s listener: %w", x.what, err))
		}
		*x.dst = ln
	}
	if l.DNSUDP == nil && l.DNSTCP == nil && e.o.DNSAddr != "" {
		udp, tcp, err := listenDNS(e.o.DNSAddr)
		if err != nil {
			return fail(err)
		}
		l.DNSUDP, l.DNSTCP = udp, tcp
	}
	return l, nil
}

// dnsBindAttempts bounds the retries of listenDNS for an ephemeral port
// that is free on UDP but taken on TCP.
const dnsBindAttempts = 16

// listenDNS opens the UDP and TCP DNS listeners of addr on the same port.
// With port 0, TCP binds the port UDP was given (a truncated UDP answer is
// retried over TCP on the same port), retrying with a new port if TCP has
// that one taken.
func listenDNS(addr string) (net.PacketConn, net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, nil, fmt.Errorf("edge: dns listener: %w", err)
	}
	ephemeral := port == "0" || port == ""
	for attempt := 1; ; attempt++ {
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, fmt.Errorf("edge: dns udp listener: %w", err)
		}
		tcpAddr := addr
		if ephemeral {
			_, p, err := net.SplitHostPort(udp.LocalAddr().String())
			if err != nil {
				_ = udp.Close()
				return nil, nil, fmt.Errorf("edge: dns udp listener: %w", err)
			}
			tcpAddr = net.JoinHostPort(host, p)
		}
		tcp, err := net.Listen("tcp", tcpAddr)
		if err == nil {
			return udp, tcp, nil
		}
		_ = udp.Close()
		if !ephemeral || attempt == dnsBindAttempts {
			return nil, nil, fmt.Errorf("edge: dns tcp listener: %w", err)
		}
	}
}

func addrOf(l net.Listener) string {
	if l == nil {
		return ""
	}
	return l.Addr().String()
}

func packetAddrOf(c net.PacketConn) string {
	if c == nil {
		return ""
	}
	return c.LocalAddr().String()
}

// ---- loops ------------------------------------------------------------------------

// syncLoop fetches configs from the source and loads them, starting from
// have (the LKG version, or zero). have is the version last handed to Load,
// so a trusted config that does not load is not fetched again in a hot loop.
// Errors back off with full jitter (configsync.Backoff: retry n after
// [d/10, d], d = 1s*2^(n-1) capped at 30s), so edges cut off together do not
// come back together; the count of failures restarts once the source was in
// contact again (configsync.ContactReporter), so every outage starts from
// the first bound. The loop only ends with ctx.
//
// A config the source refused (*configsync.RejectError: it does not decode,
// or is not trusted) is recorded as rejected and reported at once. have stays
// (unless the edge needs nothing from that version, see refuse), so the same
// revision is taken once the control plane signs it with a trusted key, and
// no answer that nobody signed can make the edge miss a revision. The loop
// waits after every refusal, by a count of its own that only a config handed
// to Load restarts: contact proves nothing about who sends the configs, and
// checking one costs CPU time. For the same reason answers that were checked
// for nothing (*configsync.AnswerError) have such a count, but not this one:
// the wait after the first refusal is short, however many downloads were cut
// off before it.
//
// The loop reports the status itself before its first poll and after every
// load (applied or rejected), and the watchdog cuts a poll in flight, or the
// wait after an error, short after a revert (kickPoll), so that a source that
// piggybacks reports on polls (configsync.HTTPSource) carries a change with
// the very next poll instead of a long poll later.
func (e *Edge) syncLoop(ctx context.Context, have configsync.Version) {
	e.reportState(ctx)
	var fails, refused, wasted failures
	for {
		if e.takeKick() {
			e.reportState(ctx)
		}
		pctx, cancel := context.WithCancel(ctx)
		if !e.armPoll(cancel) {
			cancel()
			continue // a kick came in: report first
		}
		cfg, err := e.o.Source.Next(pctx, have)
		kicked := e.disarmPoll()
		cancel()
		if ctx.Err() != nil {
			return
		}
		var rej *configsync.RejectError
		if errors.As(err, &rej) {
			if ver := boundVersion(rej.Version); e.refuse(ver, rej) {
				have = ver
				e.setFetched(ver)
			}
			e.reportState(ctx)
			e.flushReport(ctx)
			if !e.pause(ctx, e.backoff(refused.next(nil))) {
				return
			}
			continue
		}
		if err != nil && kicked {
			continue // cut short by a kick: report, then poll again at once
		}
		if err == nil && cfg == nil {
			err = errors.New("source returned no config")
		}
		if err != nil {
			n := fails.next(e.contact)
			if _, ok := errors.AsType[*configsync.AnswerError](err); ok {
				n = wasted.next(nil)
			}
			d := e.backoff(n)
			e.log.Warn("config source unavailable; serving the current config", "err", err, "retry_in", d)
			if !e.pause(ctx, d) {
				return
			}
			continue
		}
		// An over-long epoch is never carried around: it is recorded (and
		// sent back as have) under a bounded stand-in, and Load rejects it.
		ver := boundVersion(configsync.Of(cfg))
		if ver == have { // nothing new: do not spin
			e.log.Debug("config source returned the version already fetched", "epoch", have.Epoch, "rev", have.Rev)
			if !sleepCtx(ctx, e.backoffMin) {
				return
			}
			continue
		}
		fails.reset()
		refused.reset()
		wasted.reset()
		have = ver
		e.setFetched(ver)
		_ = e.Load(cfg) // outcome logged and recorded by Load
		e.reportState(ctx)
	}
}

// setFetched records what the sync loop has, for the admin server.
func (e *Edge) setFetched(v configsync.Version) {
	e.mu.Lock()
	e.fetched = v
	e.mu.Unlock()
}

// flushReport has the source deliver the status just reported now rather than
// with its next poll, which the sync loop is about to delay. If that fails,
// the poll carries it.
func (e *Edge) flushReport(ctx context.Context) {
	f, ok := e.o.Source.(configsync.Flusher)
	if !ok {
		return // Report delivered it
	}
	ctx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	if err := f.Flush(ctx); err != nil {
		e.log.Debug("status report failed; the next poll carries it", "err", err)
	}
}

// takeKick reports and clears a pending kick.
func (e *Edge) takeKick() bool {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	k := e.pollKicked
	e.pollKicked = false
	return k
}

// pause waits for d, or until a kick or the end of ctx; it reports whether ctx
// goes on.
func (e *Edge) pause(ctx context.Context, d time.Duration) bool {
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if e.armPoll(cancel) {
		sleepCtx(wctx, d)
		e.disarmPoll()
	}
	return ctx.Err() == nil
}

// armPoll registers cancel as the cancel of the poll, or pause, about to
// start, unless a kick is pending (then the caller reports first).
func (e *Edge) armPoll(cancel context.CancelFunc) bool {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	if e.pollKicked {
		return false
	}
	e.pollCancel = cancel
	return true
}

// disarmPoll unregisters the poll's cancel; it reports whether a kick came
// in during the poll.
func (e *Edge) disarmPoll() bool {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	e.pollCancel = nil
	return e.pollKicked
}

// feedLoop hands each new observed-state feed (C4) to the DNS steering,
// which enforces the floors and max-staleness itself. Errors back off like
// syncLoop's; the count of failures restarts on a delivered feed, or once
// the feed endpoint answered again (configsync.FeedContactReporter). The
// config source's contact does not count: config polls that succeed say
// nothing about a feed endpoint that keeps failing (missing on an older
// control plane, not routed by a proxy, undecodable), whose retries must
// still reach the backoff cap. After a new feed the next request starts at
// least backoffMin after the last one: feeds are not signed, so anyone who
// answers for the control plane can have a new one ready each time. A control
// plane makes one every few seconds at most.
func (e *Edge) feedLoop(ctx context.Context) {
	var have configsync.FeedVersion
	var fails failures
	for {
		start := time.Now()
		f, err := e.o.Feed.NextFeed(ctx, have)
		if ctx.Err() != nil {
			return
		}
		if err == nil && f == nil {
			err = errors.New("feed source returned no feed")
		}
		if err != nil {
			d := e.backoff(fails.next(e.feedContact))
			e.log.Warn("feed source unavailable; keeping the current feed", "err", err, "retry_in", d)
			if !sleepCtx(ctx, d) {
				return
			}
			continue
		}
		if configsync.FeedOf(f) == have { // nothing new: do not spin
			if !sleepCtx(ctx, e.backoffMin) {
				return
			}
			continue
		}
		fails.reset()
		have = configsync.FeedOf(f)
		e.dns.SetFeed(f)
		e.log.Debug("feed applied", "epoch", f.Epoch, "seq", f.Seq, "down", len(f.Down))
		if !sleepCtx(ctx, e.backoffMin-time.Since(start)) {
			return
		}
	}
}

// watchdogLoop checks the watched generation periodically and right after
// a request failed inside the edge.
func (e *Edge) watchdogLoop(ctx context.Context) {
	t := time.NewTicker(e.wdInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.wdCh:
		}
		e.checkWatchdog()
	}
}

// backoff returns the delay before retry number attempt (1-based) of the
// control plane: configsync.Backoff with full jitter over [d/10, d], where
// d is exponential from backoffMin, capped at backoffMax. Every retry is
// jittered, the first included: the first retry after a disconnect shared
// by the fleet (a control-plane restart cuts every long-poll at once) is
// spread over [backoffMin/10, backoffMin] instead of landing at exactly
// backoffMin on every edge (finding F1, replay R7), and no retry comes
// later than its bound d, so a control plane back within the first k
// bounds is reached by every edge within backoffMin*(2^k-1).
func (e *Edge) backoff(attempt int) time.Duration {
	return configsync.Backoff(attempt, e.backoffMin, e.backoffMax, e.jitter)
}

// failures counts consecutive failures of a loop that retries the control
// plane. A failure after the source was in contact again (its
// configsync.ContactReporter's LastContact moved: an empty long-poll
// succeeded in between, which ends no loop iteration) starts a new count,
// so every outage starts from the first backoff bound.
type failures struct {
	n       int
	contact time.Time // the source's LastContact at the last failure
}

// next counts a failure and returns the attempt number for backoff.
func (f *failures) next(cr configsync.ContactReporter) int {
	if cr != nil {
		if c := cr.LastContact(); !c.Equal(f.contact) {
			f.n, f.contact = 0, c
		}
	}
	f.n++
	return f.n
}

// reset clears the count after a success.
func (f *failures) reset() { f.n = 0 }

// feedContact reads a feed source's FeedContactReporter as the
// ContactReporter that failures.next takes.
type feedContact struct {
	r configsync.FeedContactReporter
}

func (f feedContact) LastContact() time.Time { return f.r.LastFeedContact() }

// sleepCtx waits d or until ctx ends; it reports whether d elapsed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
