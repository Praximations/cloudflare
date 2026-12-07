// Package cache is the edge HTTP cache stage: an RFC 9111 subset placed
// after the router and the cache policy phase, before dispatch:
//
//	ingress -> [security phases] -> router -> [cache] -> dispatch
//
// It follows the edge module pattern. A long-lived Runtime owns the storage,
// the counters and the in-flight bookkeeping (request collapsing, background
// revalidation); an immutable per-snapshot View holds each zone's cache
// settings and purge index:
//
//	rt := cache.NewRuntime(cache.Options{})
//	view, err := rt.Build(cfg)
//	h := view.Stage(dispatch)
//
// # What is cached
//
// Only zones with edgeconfig.Zone.Cache set, and only GET responses (HEAD is
// answered from a stored GET response). A response is stored when its status
// is one of 200, 203, 204, 300, 301, 308, 404, 405, 410, 414 or 501, it has
// explicit freshness (a cache rule's EdgeTTL, s-maxage, max-age, Expires, or
// no-cache with a validator), it carries no no-store, private or Set-Cookie,
// it varies on nothing but Accept-Encoding, and its body fits the zone's
// MaxObjectSize. There is no heuristic freshness.
//
// # Deliberate choices (documented deviations from a general-purpose cache)
//
//   - Client Cache-Control and Pragma (no-cache, no-store, max-age) are
//     ignored: a visitor cannot force origin fetches. This protects the origin.
//   - A cache rule's EdgeTTL overrides the origin's freshness lifetime only;
//     it never makes a no-store, private or Set-Cookie response storable.
//   - A cache rule's BrowserTTL rewrites Cache-Control to "max-age=N" on
//     responses with a cacheable status, except no-store or private ones.
//   - Vary: only Accept-Encoding is supported. The request's Accept-Encoding
//     is normalised to one of three buckets (br, gzip, identity) and the
//     normalised value is what the origin sees for cacheable GETs, so a
//     variant stored for a bucket is valid for every request in it. A response
//     with a Content-Encoding but no Vary is treated as varying on
//     Accept-Encoding (defence against origins that forget Vary).
//   - Range requests, requests with a body and protocol upgrades are not
//     cached in v1; they pass through.
//   - no-cache, must-revalidate and proxy-revalidate responses are never
//     served stale. s-maxage does not imply proxy-revalidate here, so
//     stale-while-revalidate works with s-maxage.
//   - Unsafe methods (POST, PUT, PATCH, DELETE) invalidate the exact URL
//     (every variant) when the origin answers 2xx or 3xx. Location and
//     Content-Location targets are not invalidated.
//   - A purge of an unknown kind, or purges beyond the per-zone limit, are
//     treated as "purge everything" at their time: over-invalidation is safe,
//     serving purged content is not.
//
// # Failure mode
//
// Bypass to origin. A panic or internal error in the cache's own code
// (storage included) is recovered at the stage boundary, counted in
// Stats.Errors and the request goes to origin uncached (if nothing was sent
// to the visitor yet). Panics raised by later stages are not the cache's and
// propagate unchanged. The cache never calls anything but the next stage.
package cache

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Cache status values, reported in reqctx.Info.CacheStatus and in the
// Edge-Cache-Status response header.
const (
	StatusHit         = "HIT"         // served fresh from cache
	StatusMiss        = "MISS"        // nothing usable stored; fetched from origin
	StatusExpired     = "EXPIRED"     // stored entry expired; full response fetched from origin
	StatusStale       = "STALE"       // stale entry served (stale-while-revalidate or stale-if-error)
	StatusRevalidated = "REVALIDATED" // expired entry confirmed by the origin (304) and served
	StatusBypass      = "BYPASS"      // cache deliberately not used for this request
)

// HeaderCacheStatus is the response header carrying the cache status.
const HeaderCacheStatus = "Edge-Cache-Status"

const (
	headerCacheTag      = "Cache-Tag"
	headerEdgeRequestID = "X-Edge-Request-ID"
	headerEdgeError     = "X-Edge-Error"
	edgeErrClientClosed = "client_closed" // reqctx.Info.EdgeError when the visitor left while waiting
)

// Limits and defaults. Every table, buffer and list the cache keeps is bounded.
const (
	// DefaultStorageBytes is the byte budget of the default memory storage.
	DefaultStorageBytes = 256 << 20
	// DefaultMaxObjectSize applies when a zone sets no MaxObjectSize.
	DefaultMaxObjectSize = 32 << 20
	// MaxObjectSizeLimit caps any zone's MaxObjectSize.
	MaxObjectSizeLimit = 1 << 30
	// MaxKeyLen bounds cache keys; requests with longer keys bypass the cache.
	MaxKeyLen = 4 << 10

	defaultCollapseTimeout   = 10 * time.Second
	defaultBackgroundTimeout = 30 * time.Second
	defaultMaxBufferedBytes  = 256 << 20

	maxTags           = 128   // Cache-Tag values kept per entry
	maxTagLen         = 1024  // longer tags are ignored
	maxPurgeValues    = 10000 // targeted purge values indexed per zone
	maxBackground     = 64    // concurrent background revalidations
	maxNoCollapse     = 4096  // remembered "do not collapse" keys
	noCollapseTTL     = 10 * time.Second
	maxListElements   = 64 // elements examined in list-valued request headers
	maxWarnings       = 1000
	entryOverhead     = 256 // approximate fixed cost of an entry in Size
	maxDeltaSeconds   = 1 << 31
	maxLifetime       = maxDeltaSeconds * time.Second
	minBufferCapacity = 4 << 10
)

// Entry is one stored response. An Entry is immutable once handed to a
// Storage: readers share it without locks and an update stores a new Entry.
type Entry struct {
	Status int
	// Header is the stored response header. It never holds Set-Cookie,
	// Cache-Tag, Content-Length or X-Edge-* fields; "Age" holds the age the
	// response already had when it was stored.
	Header http.Header
	Body   []byte
	// Stored is the request time of the fetch that produced (or last
	// revalidated) the entry; purges compare against it.
	Stored time.Time
	// Expires is the end of freshness.
	Expires time.Time
	// StaleWhileRevalidate and StaleIfError are the windows after Expires in
	// which the entry may still be served (0 = never).
	StaleWhileRevalidate time.Duration
	StaleIfError         time.Duration
	// Tags are the lowercased Cache-Tag values of the response (purge by tag).
	Tags []string
	// ETag and LastModified are the validators used for revalidation.
	ETag, LastModified string
	// URL is "host/path[?query]" as keyed (query normalised), for purges.
	URL string
}

// Size approximates the memory an entry occupies, for byte budgets.
func (e *Entry) Size() int64 {
	if e == nil {
		return 0
	}
	n := int64(entryOverhead + len(e.Body) + len(e.ETag) + len(e.LastModified) + len(e.URL))
	for k, vv := range e.Header {
		n += int64(len(k)) + 16
		for _, v := range vv {
			n += int64(len(v)) + 16
		}
	}
	for _, t := range e.Tags {
		n += int64(len(t)) + 16
	}
	return n
}

// Storage stores entries by key. Implementations must be safe for
// concurrent use and bounded. A second implementation (disk) is planned.
type Storage interface {
	Get(key string) (*Entry, bool)
	Set(key string, e *Entry)
	Delete(key string)
	Bytes() int64
	Len() int
}

// evictionCounter is implemented by storages that count their evictions.
type evictionCounter interface{ Evictions() uint64 }

// Options configures a Runtime.
type Options struct {
	Logger  *slog.Logger
	Storage Storage          // default: NewMemoryStorage(DefaultStorageBytes)
	Now     func() time.Time // default time.Now

	// CollapseTimeout bounds how long requests wait for another request's
	// origin fetch of the same key, measured from the start of that fetch,
	// before going to the origin themselves (default 10s).
	CollapseTimeout time.Duration
	// BackgroundTimeout bounds a stale-while-revalidate refresh (default 30s).
	BackgroundTimeout time.Duration
	// MaxBufferedBytes bounds the response bytes buffered for storage across
	// all in-flight fetches (default 256 MiB). Beyond it, responses are
	// streamed to visitors without being stored.
	MaxBufferedBytes int64
}

// Stats are cumulative counters since the Runtime was created.
type Stats struct {
	Hits        uint64 // served fresh from cache (including 304s to visitors)
	Misses      uint64 // fetched from origin with nothing usable stored
	Expired     uint64 // fetched from origin after the stored entry expired
	Stale       uint64 // stale entries served (stale-while-revalidate or stale-if-error)
	Revalidated uint64 // entries refreshed by a 304 (foreground or background)
	Bypass      uint64 // GET/HEAD requests that bypassed the cache
	Stores      uint64 // entries written to storage
	Evictions   uint64 // entries evicted by the storage's byte budget
	Collapsed   uint64 // requests served from another request's origin fetch
	Errors      uint64 // internal errors and recovered panics
}

type counters struct {
	hits, misses, expired, stale, revalidated atomic.Uint64
	bypass, stores, collapsed, errors         atomic.Uint64
}

// Runtime is the long-lived, snapshot-independent state of the cache.
type Runtime struct {
	opts  Options
	log   *slog.Logger
	store Storage
	stats counters

	buffered atomic.Int64 // bytes reserved by in-flight fetches for buffering
	flights  flightGroup

	bgMu   sync.Mutex
	bgKeys map[string]struct{} // keys with a background revalidation running
	bg     sync.WaitGroup
}

// NewRuntime returns a Runtime with defaults applied to o.
func NewRuntime(o Options) *Runtime {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Storage == nil {
		o.Storage = NewMemoryStorage(DefaultStorageBytes)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.CollapseTimeout <= 0 {
		o.CollapseTimeout = defaultCollapseTimeout
	}
	if o.BackgroundTimeout <= 0 {
		o.BackgroundTimeout = defaultBackgroundTimeout
	}
	if o.MaxBufferedBytes <= 0 {
		o.MaxBufferedBytes = defaultMaxBufferedBytes
	}
	return &Runtime{
		opts:   o,
		log:    o.Logger.With("component", "cache"),
		store:  o.Storage,
		bgKeys: make(map[string]struct{}),
	}
}

func (rt *Runtime) now() time.Time { return rt.opts.Now() }

// Stats returns a snapshot of the counters.
func (rt *Runtime) Stats() Stats {
	s := Stats{
		Hits:        rt.stats.hits.Load(),
		Misses:      rt.stats.misses.Load(),
		Expired:     rt.stats.expired.Load(),
		Stale:       rt.stats.stale.Load(),
		Revalidated: rt.stats.revalidated.Load(),
		Bypass:      rt.stats.bypass.Load(),
		Stores:      rt.stats.stores.Load(),
		Collapsed:   rt.stats.collapsed.Load(),
		Errors:      rt.stats.errors.Load(),
	}
	if ec, ok := rt.store.(evictionCounter); ok {
		rt.safe(nil, "storage evictions", func() { s.Evictions = ec.Evictions() })
	}
	return s
}

// ---- fault containment ------------------------------------------------------

// internalError counts and logs a fault in the cache's own code. v, if not
// nil, is the view whose request (or background revalidation) hit it.
func (rt *Runtime) internalError(v *View, op string, cause any) {
	rt.stats.errors.Add(1)
	if v != nil {
		v.errors.Add(1)
	}
	rt.log.Error("cache internal error; continuing without the cache", "op", op, "error", fmt.Sprint(cause))
}

// safe runs fn, converting a panic into a counted internal error.
func (rt *Runtime) safe(v *View, op string, fn func()) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			rt.internalError(v, op, p)
			ok = false
		}
	}()
	fn()
	return true
}

// get reads from storage; a panicking storage is reported as an error.
func (rt *Runtime) get(key string) (e *Entry, ok bool, err error) {
	defer func() {
		if p := recover(); p != nil {
			e, ok, err = nil, false, fmt.Errorf("storage get panicked: %v", p)
		}
	}()
	e, ok = rt.store.Get(key)
	return e, ok, nil
}

func (rt *Runtime) set(v *View, key string, e *Entry) bool {
	return rt.safe(v, "storage set", func() { rt.store.Set(key, e) })
}

func (rt *Runtime) del(v *View, key string) {
	rt.safe(v, "storage delete", func() { rt.store.Delete(key) })
}

// ---- background revalidation bookkeeping -------------------------------------

// startBackground claims the single background revalidation slot of key.
// It fails when one is already running for key or the global cap is reached.
func (rt *Runtime) startBackground(key string) bool {
	rt.bgMu.Lock()
	defer rt.bgMu.Unlock()
	if _, busy := rt.bgKeys[key]; busy || len(rt.bgKeys) >= maxBackground {
		return false
	}
	rt.bgKeys[key] = struct{}{}
	rt.bg.Add(1)
	return true
}

func (rt *Runtime) endBackground(key string) {
	rt.bgMu.Lock()
	delete(rt.bgKeys, key)
	rt.bgMu.Unlock()
	rt.bg.Done()
}

// Wait blocks until the background revalidations running now have finished
// (each is bounded by Options.BackgroundTimeout), or ctx ends, in which case
// it returns ctx's error and the revalidations keep running. Composition
// roots call it at shutdown, after the servers stopped accepting requests.
func (rt *Runtime) Wait(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		rt.bg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ---- buffering budget ----------------------------------------------------------

// reserve claims n bytes of the global buffering budget.
func (rt *Runtime) reserve(n int64) bool {
	if rt.buffered.Add(n) > rt.opts.MaxBufferedBytes {
		rt.buffered.Add(-n)
		return false
	}
	return true
}

func (rt *Runtime) unreserve(n int64) {
	if n > 0 {
		rt.buffered.Add(-n)
	}
}
