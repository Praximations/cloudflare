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

// Run serves until ctx ends: it loads the last-known-good config (if any),
// opens the configured listeners, then runs the sync, feed, report and
// watchdog loops. When ctx ends it shuts down gracefully, within about 10s:
// listeners stop accepting, HTTP servers drain, DNS stops, tunnels, health
// probes and telemetry are released, and one final best-effort report is
// sent. It returns nil after a shutdown caused by ctx, or the error that
// stopped it (a listener that cannot be opened or that failed). Run takes
// ownership of Options.Listeners and may be called once.
func (e *Edge) Run(ctx context.Context) error {
	if !e.ran.CompareAndSwap(false, true) {
		return errors.New("edge: Run called more than once")
	}
	if e.closing.Load() {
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
	poke(e.reportCh)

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
	e.reportOnce(context.Background(), finalReportTimeout)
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

// openListeners opens the configured listeners. Pre-opened ones take
// precedence over addresses. On error every listener (opened here or handed
// over) is closed.
func (e *Edge) openListeners() (Listeners, error) {
	l := e.o.Listeners
	fail := func(err error) (Listeners, error) {
		for _, c := range []io.Closer{l.HTTP, l.HTTPS, l.DNSUDP, l.DNSTCP, l.Tunnel, l.Admin} {
			if c != nil {
				_ = c.Close()
			}
		}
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
		udp, err := net.ListenPacket("udp", e.o.DNSAddr)
		if err != nil {
			return fail(fmt.Errorf("edge: dns udp listener: %w", err))
		}
		l.DNSUDP = udp
		tcp, err := net.Listen("tcp", e.o.DNSAddr)
		if err != nil {
			return fail(fmt.Errorf("edge: dns tcp listener: %w", err))
		}
		l.DNSTCP = tcp
	}
	return l, nil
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
func (e *Edge) syncLoop(ctx context.Context, have configsync.Version) {
	fails := 0
	for {
		cfg, err := e.o.Source.Next(ctx, have)
		if ctx.Err() != nil {
			return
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
		if configsync.Of(cfg) == have { // nothing new: do not spin
			e.log.Debug("config source returned the version already fetched", "epoch", have.Epoch, "rev", have.Rev)
			if !sleepCtx(ctx, e.backoffMin) {
				return
			}
			continue
		}
		fails = 0
		have = configsync.Of(cfg)
		e.mu.Lock()
		e.fetched = have
		e.mu.Unlock()
		_ = e.Load(cfg) // outcome logged and recorded by Load
	}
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
