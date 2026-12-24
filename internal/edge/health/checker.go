package health

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// TunnelPrefix marks origins reached through a tunnel; they are not probed.
const tunnelPrefix = "tunnel:"

const (
	defaultInterval = 10 * time.Second
	defaultTimeout  = 3 * time.Second
	// minInterval stops a degenerate interval from turning a probe loop into
	// a busy loop. The control plane enforces a much larger minimum.
	minInterval = 5 * time.Millisecond
	// maxTargets bounds the number of concurrently probed origins. A config
	// that asks for more is truncated (deterministically, by key) and logged.
	maxTargets = 100_000
)

// Options configures a Checker.
type Options struct {
	Logger *slog.Logger
	// DialTimeout bounds connection establishment of a probe (the probe as a
	// whole is bounded by the check's Timeout). Zero means no extra bound.
	DialTimeout time.Duration
	// RootCAs verifies https probes; nil means the system pool.
	RootCAs *x509.CertPool
	// Jitter delays each target's first probe by a random duration in
	// [0, interval) so that a reconcile does not probe every origin at once.
	// Production wiring should set it; the zero value (false) probes
	// immediately, which is what tests want.
	Jitter bool
	// OriginGuard, if set, is the origin dial policy: every probe
	// connection (http, https and tcp checks) is checked against it at
	// connect time, after DNS resolution. A probe to a refused address
	// fails (the origin goes unhealthy) and is logged once per origin, not
	// per probe. nil means no check; the edge composition root always
	// installs one. Probes never follow redirects.
	OriginGuard *egress.Guard
	// TLSKex, if set, records the key exchange of every http(s) probe
	// connection (path probe: the group of https probes once their
	// handshake completed, "plaintext" for http ones; tcp checks are not
	// recorded).
	TLSKex *tlskex.Monitor
}

// Checker runs active health checks. Reads (Healthy, Unhealthy) are
// lock-free; Reconcile and Close are serialised by a mutex.
type Checker struct {
	log  *slog.Logger
	opts Options

	ctx    context.Context
	cancel context.CancelFunc

	// targets is the read-side index, replaced wholesale on Reconcile.
	targets atomic.Pointer[map[string]*target]

	mu      sync.Mutex // guards workers, closed
	workers map[string]*worker
	closed  bool

	running atomic.Int64 // live probe goroutines (observability, tests)
}

// spec is everything that defines a probe. A change restarts the target.
type spec struct {
	address string
	port    uint16
	check   edgeconfig.HealthCheck
	caPEM   string // the pool's origin CA bundle (https checks verify against it); "" = Options.RootCAs
}

// target is the published state of one monitored origin.
type target struct {
	key   string
	spec  spec
	state atomic.Int32
}

func (t *target) load() state { return state(t.state.Load()) }

type worker struct {
	t      *target
	cancel context.CancelFunc
	done   chan struct{}
}

// NewChecker returns an idle Checker; call Reconcile to start probing.
func NewChecker(o Options) *Checker {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Checker{
		log:     o.Logger.With("component", "health"),
		opts:    o,
		ctx:     ctx,
		cancel:  cancel,
		workers: make(map[string]*worker),
	}
	empty := map[string]*target{}
	c.targets.Store(&empty)
	return c
}

// Reconcile makes the set of probed origins match pools: probes for new
// origins start, probes for removed origins stop, and probes whose origin
// address/port or check changed restart with their state reset to unknown.
// Pools without a HealthCheck and tunnel origins are not probed (and so
// count as healthy). A check of a type this build does not know runs as a tcp
// check (Warnings). Reconcile after Close is a no-op.
func (c *Checker) Reconcile(pools []edgeconfig.Pool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}

	desired := make(map[string]spec)
	for i := range pools {
		p := &pools[i]
		if p.HealthCheck == nil {
			continue
		}
		for _, o := range p.Origins {
			if o.Key == "" || o.Address == "" || strings.HasPrefix(o.Address, tunnelPrefix) {
				continue
			}
			if _, dup := desired[o.Key]; dup {
				c.log.Warn("duplicate origin key in health config; keeping the first", "origin", o.Key)
				continue
			}
			desired[o.Key] = spec{address: o.Address, port: o.Port, check: *p.HealthCheck, caPEM: p.OriginCAPEM}
		}
	}
	if len(desired) > maxTargets {
		keys := make([]string, 0, len(desired))
		for k := range desired {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys[maxTargets:] {
			delete(desired, k)
		}
		c.log.Error("too many health-checked origins; extra origins are not probed", "limit", maxTargets, "requested", len(keys))
	}

	next := make(map[string]*target, len(desired))
	var stopped []*worker
	for key, w := range c.workers {
		if s, ok := desired[key]; ok && s == w.t.spec {
			next[key] = w.t
			continue
		}
		w.cancel()
		stopped = append(stopped, w)
		delete(c.workers, key)
	}
	started := 0
	for key, s := range desired {
		if _, kept := next[key]; kept {
			continue
		}
		started++
		t := &target{key: key, spec: s}
		wctx, cancel := context.WithCancel(c.ctx)
		w := &worker{t: t, cancel: cancel, done: make(chan struct{})}
		c.workers[key] = w
		next[key] = t
		c.running.Add(1)
		go c.run(wctx, w)
	}
	c.targets.Store(&next)
	for _, w := range stopped {
		<-w.done
	}
	if len(stopped) > 0 || started > 0 {
		c.log.Debug("health checks reconciled", "targets", len(next), "started", started, "stopped", len(stopped))
	}
}

// knownType reports whether this build can run health checks of type t
// ("" means http).
func knownType(t string) bool {
	switch t {
	case "", "http", "https", "tcp":
		return true
	}
	return false
}

// Warnings returns one text for each pool whose health check has a type this
// build does not know. Such a check runs as a tcp check: an origin that
// accepts no connection cannot serve, so the pool still fails over when its
// origins are down, and origins that work keep their traffic. An origin that
// accepts connections and then fails is not seen.
func Warnings(pools []edgeconfig.Pool) []string {
	var out []string
	for i := range pools {
		if hc := pools[i].HealthCheck; hc != nil && !knownType(hc.Type) {
			out = append(out, fmt.Sprintf("pool %s: unknown health check type %q: it runs as a tcp check, which only sees whether an origin accepts connections; upgrade this edge", pools[i].ID, hc.Type))
		}
	}
	return out
}

// Healthy reports whether key is usable. Unknown (not yet decided) and
// unmonitored origins are healthy.
func (c *Checker) Healthy(key string) bool {
	m := c.targets.Load()
	t := (*m)[key]
	if t == nil {
		return true
	}
	return t.load() != stateUnhealthy
}

// Unhealthy returns the sorted keys of origins currently considered down.
func (c *Checker) Unhealthy() []string {
	m := c.targets.Load()
	var out []string
	for k, t := range *m {
		if t.load() == stateUnhealthy {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// Close stops every probe and waits for the goroutines to exit.
func (c *Checker) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.cancel()
	for key, w := range c.workers {
		<-w.done
		delete(c.workers, key)
	}
	empty := map[string]*target{}
	c.targets.Store(&empty)
}

// run is the probe loop of one target.
func (c *Checker) run(ctx context.Context, w *worker) {
	defer close(w.done) // runs last: Reconcile/Close may return after this
	defer c.running.Add(-1)

	t := w.t
	interval := t.spec.check.Interval.D()
	if interval <= 0 {
		interval = defaultInterval
	} else if interval < minInterval {
		interval = minInterval
	}
	p := newProber(t.key, t.spec, c.opts)
	defer p.close()

	if c.opts.Jitter {
		d := rand.N(interval)
		timer := time.NewTimer(d)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var m machine
	forbiddenLogged := false
	for {
		err := p.probe(ctx)
		if ctx.Err() != nil {
			return // stopped mid-probe: the outcome means nothing
		}
		forbidden := err != nil && egress.IsForbidden(err)
		if forbidden && !forbiddenLogged {
			forbiddenLogged = true
			c.log.Warn("health probe refused by the origin dial policy; the origin will be reported unhealthy",
				"origin", t.key, "type", p.kind, "error", err.Error())
		}
		from := m.state
		if m.observe(err == nil, t.spec.check.Rise, t.spec.check.Fall) {
			t.state.Store(int32(m.state))
			attrs := []any{"origin", t.key, "from", from.String(), "to", m.state.String(), "type", p.kind}
			if err != nil {
				attrs = append(attrs, "error", err.Error())
			}
			if m.state == stateUnhealthy {
				c.log.Warn("origin health changed", attrs...)
			} else {
				c.log.Info("origin health changed", attrs...)
			}
		} else if err != nil && !forbidden {
			c.log.Debug("health probe failed", "origin", t.key, "error", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
