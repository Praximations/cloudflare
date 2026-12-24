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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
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

	// OriginGuard, if set, is the origin dial policy: every origin
	// connection is checked against it at connect time, after DNS
	// resolution, and refused ones are answered 502 with X-Edge-Error
	// origin_forbidden (ErrOriginForbidden). nil means no check (module
	// tests dial origins on loopback); the edge composition root always
	// installs one. Tunnel origins are not dialed and not checked.
	OriginGuard *egress.Guard

	// Tunnels returns the round tripper of a connected tunnel. nil (or a
	// false result) makes tunnel origins fail with 502 tunnel_unavailable,
	// as does a round tripper error of Op "dial" (*net.OpError: no
	// connector could take the request, e.g. tunnel.ErrNotConnected).
	// Like a failed dial, both are retried on another origin for requests
	// without a body, and count as a failure of the origin (passive health).
	Tunnels func(tunnelID string) (http.RoundTripper, bool)

	Now       func() time.Time // default time.Now
	AccessLog bool             // one slog line per request (with tls_kex, the visitor connection's key exchange)

	// TLSKex, if set, records the key exchange of every origin connection
	// (path origin: the group of https origins once their handshake
	// completed, "plaintext" for http ones; tunnel origins are covered by
	// the tunnel path). Visitor handshakes are recorded by the edge's
	// HTTPS server, not here.
	TLSKex *tlskex.Monitor

	// OnComplete, if set, is called exactly once for every request that
	// entered Ingress: answered by an origin or by the edge (edge errors),
	// after a recovered panic, and for hijacked (upgraded) connections, for
	// which status is 101 and bytes counts what was relayed to the client.
	// status is the status sent (499, with EdgeError client_closed, if the
	// client went away or its request body broke before anything was sent;
	// the response is then aborted), bytes the response body bytes written,
	// dur the time since Ingress accepted the request.
	//
	// It runs on the request goroutine after the handler chain has
	// returned (after the relay ended for upgrades), never while the
	// response is being written; it must still be fast and must not block
	// (hand records to a bounded queue). info must not be modified. A panic
	// in OnComplete is recovered and counted in Stats.HookPanics.
	OnComplete func(info *reqctx.Info, status int, bytes int64, dur time.Duration)

	// Request bounds, enforced by Ingress before any later stage sees the
	// request. The policy engine truncates fields at these lengths, so
	// longer inputs are rejected rather than evaluated (no evasion by
	// padding). Violations are answered with X-Edge-Error request_too_large.
	// Zero or negative values select the defaults.
	//
	// The composition root configures the http.Server: set its
	// MaxHeaderBytes to Runtime.ServerMaxHeaderBytes() (MaxTotalHeaderBytes +
	// MaxURIBytes + 1 KiB for the request line), so that oversized requests
	// still reach Ingress and get an attributable 414/431 with X-Edge-Error,
	// while net/http keeps bounding the memory a connection can use (above
	// that size net/http answers a bare 431 itself). Its default (1 MiB) is
	// also safe, just looser.
	MaxURIBytes         int // request path + query; default 8192; longer => 414
	MaxHeaderValueBytes int // one header field, all its values joined with ", "; default 8192; longer => 431
	MaxTotalHeaderBytes int // all header lines (name + value + 4), Host included; default 64 KiB; more => 431
}

const (
	defaultDialTimeout           = 5 * time.Second
	defaultResponseHeaderTimeout = 100 * time.Second
	maxTransports                = 512 // (scheme, sni, verify) combinations kept

	// DefaultMaxURIBytes, DefaultMaxHeaderValueBytes and
	// DefaultMaxTotalHeaderBytes are the request bounds' defaults. They
	// match the policy engine's field bounds (internal/policy).
	DefaultMaxURIBytes         = 8192
	DefaultMaxHeaderValueBytes = 8192
	DefaultMaxTotalHeaderBytes = 64 << 10

	// requestLineSlack covers the method, version and separators of the
	// request line in ServerMaxHeaderBytes.
	requestLineSlack = 1 << 10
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

	stats counters // process-wide; each View has its own as well

	// ticketSecret derives the per-zone session ticket keys of mTLS zones
	// (see mtlsTicketKeys). Random per process.
	ticketSecret [32]byte

	// originCAs holds the origin CA pools of the latest Build by
	// OriginCAID, reused by the next Build (originca.go).
	originCAs atomic.Pointer[map[string]*x509.CertPool]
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
	if o.MaxURIBytes <= 0 {
		o.MaxURIBytes = DefaultMaxURIBytes
	}
	if o.MaxHeaderValueBytes <= 0 {
		o.MaxHeaderValueBytes = DefaultMaxHeaderValueBytes
	}
	if o.MaxTotalHeaderBytes <= 0 {
		o.MaxTotalHeaderBytes = DefaultMaxTotalHeaderBytes
	}
	rt := &Runtime{opts: o, log: o.Logger.With("component", "proxy")}
	_, _ = rand.Read(rt.ticketSecret[:]) // never fails (Go >= 1.24 crashes instead)
	return rt
}

// ServerMaxHeaderBytes is the recommended http.Server.MaxHeaderBytes for
// servers running this Runtime's handlers: large enough for every request
// within the request bounds (so oversize requests get the edge's 414/431),
// small enough to keep per-connection memory bounded.
func (rt *Runtime) ServerMaxHeaderBytes() int {
	return rt.opts.MaxTotalHeaderBytes + rt.opts.MaxURIBytes + requestLineSlack
}

// ---- mTLS session tickets ----------------------------------------------------

// ticketKeyRotation is how often the session ticket key of an mTLS zone
// changes; a ticket stays usable for up to two periods.
const ticketKeyRotation = 24 * time.Hour

// mtlsTicketKeys returns the session ticket keys of an mTLS zone for
// rotation period epoch (see ticketEpoch): the current key first (used to
// issue tickets), then the previous one (still accepted).
//
// Go does not re-verify a resumed session's client certificate against the
// current ClientCAs, and a config returned by GetConfigForClient without
// explicit keys shares the server's ticket keys. Keys bound to the zone and
// to a digest of its CA set therefore keep a client verified by one zone's
// CAs (possibly a CA the client controls) from resuming into another zone,
// and invalidate tickets when a zone's CA set changes.
func (rt *Runtime) mtlsTicketKeys(zone string, caDigest [32]byte, epoch int64) [][32]byte {
	return [][32]byte{
		rt.mtlsTicketKey(zone, caDigest, epoch),
		rt.mtlsTicketKey(zone, caDigest, epoch-1),
	}
}

func (rt *Runtime) mtlsTicketKey(zone string, caDigest [32]byte, epoch int64) [32]byte {
	m := hmac.New(sha256.New, rt.ticketSecret[:])
	m.Write([]byte("proxy mtls session ticket key v1\x00"))
	m.Write([]byte(zone))
	m.Write([]byte{0})
	m.Write(caDigest[:])
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(epoch))
	m.Write(e[:])
	var k [32]byte
	copy(k[:], m.Sum(nil))
	return k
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
	ca     string // with verify: the pool's origin CA key (hex SHA-256 of its bundle, originca.go); "" = Options.OriginRootCAs
}

type transportEntry struct {
	t       *http.Transport
	lastUse atomic.Int64 // unix seconds, for eviction
}

// transport returns the cached transport of k, creating it if needed.
// caRoots are the roots of k.ca (only used to create the transport: the
// same key, a full SHA-256, always means the same bundle).
func (rt *Runtime) transport(k transportKey, caRoots *x509.CertPool) *http.Transport {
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
	e := &transportEntry{t: rt.newTransport(k, caRoots)}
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

func (rt *Runtime) newTransport(k transportKey, caRoots *x509.CertPool) *http.Transport {
	d := &net.Dialer{Timeout: rt.opts.DialTimeout, KeepAlive: 30 * time.Second}
	dial := d.DialContext
	if g := rt.opts.OriginGuard; g != nil {
		// Judged after DNS resolution, on every attempt; a refusal is
		// reported as such even when another address of the name failed
		// first.
		dial = g.DialFunc(d)
	}
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           dial,
		ResponseHeaderTimeout: rt.opts.ResponseHeaderTimeout,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     false, // HTTP/1.1 to origins keeps upgrades simple
		DisableCompression:    true,  // pass Accept-Encoding/Content-Encoding through untouched
		// Instead of net/http's 10 MiB: a tenant chooses what its origin
		// answers, and each of its requests would hold that much memory.
		MaxResponseHeaderBytes: 128 << 10,
	}
	if k.scheme == "https" {
		t.TLSClientConfig = &tls.Config{
			ServerName:         k.sni,
			InsecureSkipVerify: !k.verify, //nolint:gosec // ssl_mode full: encrypted, unverified by design
			MinVersion:         tls.VersionTLS12,
		}
		if k.verify {
			t.TLSClientConfig.RootCAs = rt.opts.OriginRootCAs
			if k.ca != "" {
				t.TLSClientConfig.RootCAs = poolRoots(caRoots) // the pool's bundle alone (originca.go)
			}
		}
		// The key exchange is recorded once the handshake completed, by
		// the request's handshake trace (forward.go, handshakeTrace).
	} else {
		t.DialContext = tlskex.PlaintextDial(dial, tlskex.PathOrigin, rt.opts.TLSKex)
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
