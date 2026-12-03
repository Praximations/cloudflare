// Package proxy is the HTTP(S) edge: TLS certificate selection by SNI,
// ingress checks, routing, load balancing and forwarding to origins with
// failover, retries and passive health reporting.
//
// It follows the edge module pattern: a long-lived Runtime (transports,
// in-flight counters) and an immutable per-snapshot View built from one
// edgeconfig.Config:
//
//	rt := proxy.NewRuntime(opts)
//	view, err := rt.Build(cfg)
//	h := view.Handler() // Ingress(Router(Forwarder()))
//	tlsConf := &tls.Config{GetConfigForClient: view.GetConfigForClient}
//
// Stages communicate only through reqctx.Info.
package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// HealthView answers active health. Unknown keys must be healthy.
type HealthView interface {
	Healthy(key string) bool
}

// Passive is passive health (outlier detection).
type Passive interface {
	Ejected(key string) bool
	Record(poolSize int, key string, cfg edgeconfig.Outlier, ok bool)
}

// Options configures a Runtime.
type Options struct {
	Logger  *slog.Logger
	Health  HealthView // nil = every origin healthy
	Passive Passive    // nil = passive health disabled

	DialTimeout           time.Duration  // default 5s
	ResponseHeaderTimeout time.Duration  // default 100s
	OriginRootCAs         *x509.CertPool // verifies origins in ssl_mode strict; nil = system pool

	// Tunnels returns the round tripper of a connected tunnel. nil (or a
	// false result) makes tunnel origins fail with 502 origin_unreachable.
	Tunnels func(tunnelID string) (http.RoundTripper, bool)

	Now       func() time.Time // default time.Now
	AccessLog bool             // one slog line per request
}

const (
	defaultDialTimeout           = 5 * time.Second
	defaultResponseHeaderTimeout = 100 * time.Second
	maxTransports                = 512 // (scheme, sni, verify) combinations kept
)

// Runtime is the long-lived, snapshot-independent state of the HTTP edge.
type Runtime struct {
	opts Options
	log  *slog.Logger

	transports sync.Map   // transportKey -> *transportEntry (lock-free hits)
	tmu        sync.Mutex // serialises transport creation/eviction
	tcount     int        // guarded by tmu

	inflight sync.Map // origin key -> *atomic.Int64

	bufPool bufferPool
}

// NewRuntime returns a Runtime with defaults applied to o.
func NewRuntime(o Options) *Runtime {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.DialTimeout <= 0 {
		o.DialTimeout = defaultDialTimeout
	}
	if o.ResponseHeaderTimeout <= 0 {
		o.ResponseHeaderTimeout = defaultResponseHeaderTimeout
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Runtime{opts: o, log: o.Logger.With("component", "proxy")}
}

func (rt *Runtime) now() time.Time { return rt.opts.Now() }

// CloseIdleConnections closes idle origin connections of every cached
// transport (e.g. at shutdown).
func (rt *Runtime) CloseIdleConnections() {
	rt.transports.Range(func(_, v any) bool {
		v.(*transportEntry).t.CloseIdleConnections()
		return true
	})
}

// ---- origin transports ------------------------------------------------------

// transportKey identifies an origin transport. Connections are pooled per
// transport and per origin address, so the TLS server name must be part of
// the key.
type transportKey struct {
	scheme string // http | https
	sni    string // TLS server name; "" = derive from the URL host
	verify bool
}

type transportEntry struct {
	t       *http.Transport
	lastUse atomic.Int64 // unix seconds, for eviction
}

func (rt *Runtime) transport(k transportKey) *http.Transport {
	nowSec := time.Now().Unix()
	if v, ok := rt.transports.Load(k); ok {
		e := v.(*transportEntry)
		if e.lastUse.Load() != nowSec {
			e.lastUse.Store(nowSec)
		}
		return e.t
	}
	rt.tmu.Lock()
	defer rt.tmu.Unlock()
	if v, ok := rt.transports.Load(k); ok {
		return v.(*transportEntry).t
	}
	if rt.tcount >= maxTransports {
		rt.evictLocked()
	}
	e := &transportEntry{t: rt.newTransport(k)}
	e.lastUse.Store(nowSec)
	rt.transports.Store(k, e)
	rt.tcount++
	return e.t
}

// evictLocked drops the least recently used quarter of the transports.
// Requests in flight on an evicted transport complete normally; its idle
// connections are closed.
func (rt *Runtime) evictLocked() {
	type kv struct {
		k transportKey
		e *transportEntry
	}
	var all []kv
	rt.transports.Range(func(k, v any) bool {
		all = append(all, kv{k.(transportKey), v.(*transportEntry)})
		return true
	})
	slices.SortFunc(all, func(a, b kv) int {
		return int(a.e.lastUse.Load() - b.e.lastUse.Load())
	})
	n := len(all)/4 + 1
	for i := 0; i < n && i < len(all); i++ {
		rt.transports.Delete(all[i].k)
		all[i].e.t.CloseIdleConnections()
		rt.tcount--
	}
}

func (rt *Runtime) newTransport(k transportKey) *http.Transport {
	d := &net.Dialer{Timeout: rt.opts.DialTimeout, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		ResponseHeaderTimeout: rt.opts.ResponseHeaderTimeout,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     false, // HTTP/1.1 to origins keeps upgrades simple
		DisableCompression:    true,  // pass Accept-Encoding/Content-Encoding through untouched
	}
	if k.scheme == "https" {
		t.TLSClientConfig = &tls.Config{
			ServerName:         k.sni,
			InsecureSkipVerify: !k.verify, //nolint:gosec // ssl_mode full: encrypted, unverified by design
			MinVersion:         tls.VersionTLS12,
		}
		if k.verify {
			t.TLSClientConfig.RootCAs = rt.opts.OriginRootCAs
		}
	}
	return t
}

// ---- in-flight counters -----------------------------------------------------

func (rt *Runtime) counter(key string) *atomic.Int64 {
	if v, ok := rt.inflight.Load(key); ok {
		return v.(*atomic.Int64)
	}
	v, _ := rt.inflight.LoadOrStore(key, new(atomic.Int64))
	return v.(*atomic.Int64)
}

// pruneCounters forgets idle counters of origins that are not in keep. Views
// built earlier keep their own pointers, so this never corrupts a count.
func (rt *Runtime) pruneCounters(keep map[string]struct{}) {
	rt.inflight.Range(func(k, v any) bool {
		if _, ok := keep[k.(string)]; !ok && v.(*atomic.Int64).Load() == 0 {
			rt.inflight.Delete(k)
		}
		return true
	})
}

// ---- buffer pool for ReverseProxy -------------------------------------------

type bufferPool struct{ p sync.Pool }

const proxyBufSize = 32 << 10

func (b *bufferPool) Get() []byte {
	if v, ok := b.p.Get().(*[]byte); ok {
		return *v
	}
	return make([]byte, proxyBufSize)
}

func (b *bufferPool) Put(buf []byte) {
	if cap(buf) != proxyBufSize {
		return
	}
	buf = buf[:proxyBufSize]
	b.p.Put(&buf)
}
