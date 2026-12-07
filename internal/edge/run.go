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
	"os"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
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
// loops. When ctx ends it shuts down gracefully, within about 10s:
// listeners stop accepting, HTTP servers drain, DNS stops, tunnels, health
// probes and telemetry are released, and one final best-effort report is
// handed to the source (with a source that piggybacks reports on polls,
// such as configsync.HTTPSource, no poll follows to carry it: the control
// plane keeps the last report sent while the edge ran). It returns nil
// after a shutdown caused by ctx, or the error that stopped it (a listener
// that cannot be opened or that failed). Run takes ownership of
// Options.Listeners (it closes them whatever it returns) and may be called
// once.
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

	if e.o.StateDir != "" {
		if err := os.MkdirAll(e.o.StateDir, 0o700); err != nil {
			e.log.Error("cannot create the state directory; last-known-good persistence will fail", "dir", e.o.StateDir, "err", err)
		}
	}
	e.loadRevertedState()
	have, _ := e.loadLKG()
	e.mu.Lock()
	e.fetched = have
	e.mu.Unlock()

	lns, err := e.openListeners()
	if err != nil {
		e.releaseRuntimes(context.Background())
		return err
	}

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
	if lns.HTTP != nil {
		srv := e.newServer(e.Handler(), e.rts.proxy.ServerMaxHeaderBytes())
		httpServers = append(httpServers, srv)
		serve("http", func() error { return srv.Serve(lns.HTTP) }, http.ErrServerClosed)
	}
	if lns.HTTPS != nil {
		srv := e.newServer(e.Handler(), e.rts.proxy.ServerMaxHeaderBytes())
		srv.TLSConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         []string{"h2", "http/1.1"},
			GetConfigForClient: e.getConfigForClient,
		}
		httpServers = append(httpServers, srv)
		serve("https", func() error { return srv.ServeTLS(lns.HTTPS, "", "") }, http.ErrServerClosed)
	}
	if lns.Admin != nil {
		srv := e.newServer(e.AdminHandler(), adminMaxHeaderBytes)
		httpServers = append(httpServers, srv)
		serve("admin", func() error { return srv.Serve(lns.Admin) }, http.ErrServerClosed)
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
	e.reportOnce(context.Background(), e.finalReportTimeout)
	serveWG.Wait()
	e.log.Info("edge stopped")
	return result
}

// newServer returns an http.Server with the edge's limits.
func (e *Edge) newServer(h http.Handler, maxHeaderBytes int) *http.Server {
	return &http.Server{
		Handler:           h,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(e.log.Handler(), slog.LevelDebug),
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
// have (the LKG version, or zero). have is the last FETCHED version, so a
// rejected config is not fetched again in a hot loop. Errors back off with
// jitter (1s..30s); the loop only ends with ctx.
//
// The loop reports the status itself before its first poll and after every
// load (applied or rejected), and the watchdog cuts a poll in flight short
// after a revert (kickPoll), so that a source that piggybacks reports on
// polls (configsync.HTTPSource) carries a change with the very next poll
// instead of a long poll later.
func (e *Edge) syncLoop(ctx context.Context, have configsync.Version) {
	e.reportState(ctx)
	fails := 0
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
		if err != nil && kicked {
			continue // cut short by a kick: report, then poll again at once
		}
		if err == nil && cfg == nil {
			err = errors.New("source returned no config")
		}
		if err != nil {
			fails++
			d := e.backoff(fails)
			e.log.Warn("config source unavailable; serving the current config", "err", err, "retry_in", d)
			if !sleepCtx(ctx, d) {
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
		fails = 0
		have = ver
		e.mu.Lock()
		e.fetched = have
		e.mu.Unlock()
		_ = e.Load(cfg) // outcome logged and recorded by Load
		e.reportState(ctx)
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

// armPoll registers cancel as the cancel of the poll about to start, unless
// a kick is pending (then the caller reports first).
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
// which enforces the floors and max-staleness itself.
func (e *Edge) feedLoop(ctx context.Context) {
	var have configsync.FeedVersion
	fails := 0
	for {
		f, err := e.o.Feed.NextFeed(ctx, have)
		if ctx.Err() != nil {
			return
		}
		if err == nil && f == nil {
			err = errors.New("feed source returned no feed")
		}
		if err != nil {
			fails++
			d := e.backoff(fails)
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
		fails = 0
		have = configsync.FeedOf(f)
		e.dns.SetFeed(f)
		e.log.Debug("feed applied", "epoch", f.Epoch, "seq", f.Seq, "down", len(f.Down))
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

// backoff returns the delay before retry number attempt (1-based):
// exponential from backoffMin, capped at backoffMax, jittered within
// [d/2, d] but never below backoffMin.
func (e *Edge) backoff(attempt int) time.Duration {
	d := e.backoffMin
	for i := 1; i < attempt && d < e.backoffMax; i++ {
		d *= 2
	}
	d = min(d, e.backoffMax)
	half := int64(d / 2)
	if half <= 0 {
		return d
	}
	return max(time.Duration(half+e.jitter(half+1)), e.backoffMin)
}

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
