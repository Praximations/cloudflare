package cache

import (
	"context"
	"fmt"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// Stage returns the cache pipeline stage in front of next (dispatch).
// Requests of zones without caching, and protocol upgrades, pass through
// untouched.
func (v *View) Stage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := reqctx.From(r.Context())
		z := v.zones[info.ZoneID]
		if z == nil || r.Header.Get("Upgrade") != "" {
			next.ServeHTTP(w, r)
			return
		}
		v.handle(z, info, w, r, next)
	})
}

// stageState tracks what the stage has done, for fault containment.
type stageState struct {
	inNext     bool // a later stage is running: its panics are not ours
	calledNext bool // the request has been handed to next at least once
}

// handle serves one request of a cache-enabled zone. Its deferred recovery
// is the stage's fault boundary: a panic in the cache's own code becomes a
// bypass to origin when nothing has been sent yet (and a non-idempotent
// request has not already been forwarded).
func (v *View) handle(z *zoneCache, info *reqctx.Info, w http.ResponseWriter, r *http.Request, next http.Handler) {
	rw := &respWriter{ResponseWriter: w}
	st := &stageState{}
	defer func() {
		if st.inNext {
			return // not recovering lets a later stage's panic propagate unchanged
		}
		p := recover()
		if p == nil {
			return
		}
		v.rt.stats.errors.Add(1)
		v.errors.Add(1)
		v.rt.log.Error("cache stage panic; bypassing to origin",
			"request_id", info.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		if rw.wrote || (st.calledNext && r.Method != http.MethodGet && r.Method != http.MethodHead) {
			return
		}
		v.bypass(st, rw, r, next, info, "internal error")
	}()

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		v.passMethod(st, z, info, rw, r, next)
		return
	}
	switch {
	case info.Cache != nil && info.Cache.Bypass:
		v.bypass(st, rw, r, next, info, "rule "+info.Cache.RuleID)
		return
	case r.Header.Get("Range") != "":
		v.bypass(st, rw, r, next, info, "range request")
		return
	case r.ContentLength != 0:
		v.bypass(st, rw, r, next, info, "request body")
		return
	}
	rq, reason := newRequest(z, info, r, v.rt.now())
	if reason != "" {
		v.bypass(st, rw, r, next, info, reason)
		return
	}
	v.serve(st, rw, r, next, rq)
}

func (v *View) callNext(st *stageState, w http.ResponseWriter, r *http.Request, next http.Handler) {
	st.calledNext, st.inNext = true, true
	next.ServeHTTP(w, r)
	st.inNext = false
}

// bypass forwards the request untouched, labelled BYPASS.
func (v *View) bypass(st *stageState, rw *respWriter, r *http.Request, next http.Handler, info *reqctx.Info, why string) {
	info.Trace("cache", "bypass: "+why)
	info.CacheStatus = StatusBypass
	v.rt.stats.bypass.Add(1)
	rw.cacheStatus = StatusBypass
	v.callNext(st, rw, r, next)
}

// passMethod forwards a non-GET/HEAD request. Unsafe methods invalidate the
// URL's entries when the origin answers 2xx or 3xx (RFC 9111 §4.4).
func (v *View) passMethod(st *stageState, z *zoneCache, info *reqctx.Info, rw *respWriter, r *http.Request, next http.Handler) {
	var keys []string
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		if rq, reason := newRequest(z, info, r, v.rt.now()); reason == "" {
			keys = rq.allKeys()
		}
	}
	v.callNext(st, rw, r, next)
	status := rw.status
	if status == 0 {
		status = http.StatusOK // nothing written: net/http answers 200
	}
	if keys != nil && status >= 200 && status < 400 {
		for _, k := range keys {
			v.rt.del(v, k)
		}
		info.Trace("cache", "invalidated by "+r.Method)
	}
}

// serve answers a cacheable GET/HEAD: from cache when fresh (or stale within
// stale-while-revalidate), otherwise through one (possibly collapsed,
// possibly conditional) origin fetch.
func (v *View) serve(st *stageState, rw *respWriter, r *http.Request, next http.Handler, rq *request) {
	rt := v.rt
	e, key, err := v.lookup(rq)
	if err != nil {
		rt.internalError(v, "lookup", err)
		v.bypass(st, rw, r, next, rq.info, "storage error")
		return
	}
	if e != nil && rq.auth && !shareable(e) {
		e = nil // stored for other requests; this one may get a different response
	}
	if e != nil {
		switch {
		case rq.now.Before(e.Expires):
			rt.stats.hits.Add(1)
			v.writeEntry(rw, r, rq, e, StatusHit)
			return
		case e.StaleWhileRevalidate > 0 && rq.now.Before(e.Expires.Add(e.StaleWhileRevalidate)):
			rt.stats.stale.Add(1)
			v.writeEntry(rw, r, rq, e, StatusStale)
			v.revalidateInBackground(rq, r, key, e, next)
			return
		}
	}

	var fl *flight
	if !rq.head && !rq.auth {
		var leader bool
		fl, leader = rt.flights.join(rq.varKey, rq.now, rt.opts.CollapseTimeout)
		if fl != nil && !leader {
			finished := fl.wait(r.Context())
			if r.Context().Err() != nil {
				rq.info.EdgeError = edgeErrClientClosed
				return
			}
			switch {
			case !finished:
			case fl.outcome == outcomeStored:
				e2, _, err := v.lookup(rq)
				if err == nil && e2 != nil && rq.now.Before(e2.Expires) {
					rt.stats.collapsed.Add(1)
					v.writeEntry(rw, r, rq, e2, StatusHit)
					return
				}
				if err == nil && e2 != nil {
					e = e2
				}
			case fl.outcome == outcomeFailed && staleIfErrorOK(e, rq.now):
				// The origin just failed for this key: do not pile on.
				rt.stats.collapsed.Add(1)
				rt.stats.stale.Add(1)
				rq.info.Trace("cache", "collapsed onto a failed fetch; serving stale")
				v.writeEntry(rw, r, rq, e, StatusStale)
				return
			}
			fl = nil // go to the origin ourselves
		}
	}
	v.fetch(st, rw, r, next, rq, e, fl)
}

// lookup returns the usable entry for rq and its key: the plain entry, else
// the Accept-Encoding variant. Purged or malformed entries are deleted.
func (v *View) lookup(rq *request) (*Entry, string, error) {
	for _, k := range [...]string{rq.plainKey, rq.varKey} {
		e, ok, err := v.rt.get(k)
		if err != nil {
			return nil, "", err
		}
		if !ok || e == nil {
			continue
		}
		if rq.z.invalid(e) {
			rq.info.Trace("cache", "purged entry dropped")
			v.rt.del(v, k)
			continue
		}
		return e, k, nil
	}
	return nil, "", nil
}

// store writes e under the key its variance calls for and drops the other
// form, so a URL is stored either plain or per Accept-Encoding, not both.
func (v *View) store(rq *request, e *Entry, vary bool) bool {
	key, others := rq.plainKey, rq.allKeys()[1:]
	if vary {
		key, others = rq.varKey, []string{rq.plainKey}
	}
	if !v.rt.set(v, key, e) {
		return false
	}
	for _, k := range others {
		v.rt.del(v, k)
	}
	v.rt.stats.stores.Add(1)
	return true
}

// writeEntry answers the visitor from e. The header is built completely
// before anything is sent, so a fault while building it can still bypass.
func (v *View) writeEntry(rw *respWriter, r *http.Request, rq *request, e *Entry, status string) {
	h, code, body := entryResponse(r, rq, e, status)
	rq.info.CacheStatus = status
	rq.info.Trace("cache", status)
	dst := rw.Header()
	for k, vv := range h {
		dst[k] = vv
	}
	rw.WriteHeader(code)
	if body {
		_, _ = rw.Write(e.Body)
	}
}

// entryResponse builds the visitor response for e: Age, cache status,
// request ID, BrowserTTL, and a 304 when the visitor's validators match.
func entryResponse(r *http.Request, rq *request, e *Entry, status string) (http.Header, int, bool) {
	code := e.Status
	nm := notModified(r, e)
	h := make(http.Header, len(e.Header)+4)
	for k, vv := range e.Header {
		if nm && !keepOn304[k] {
			continue
		}
		h[k] = append([]string(nil), vv...)
	}
	h.Set("Age", strconv.FormatInt(entryAge(e, rq.now), 10))
	h.Set(HeaderCacheStatus, status)
	if rq.info.ID != "" {
		h.Set(headerEdgeRequestID, rq.info.ID)
	}
	applyBrowserTTL(h, code, rq.dir.BrowserTTL)
	switch {
	case nm:
		return h, http.StatusNotModified, false
	case code == http.StatusNoContent || code == http.StatusNotModified:
		return h, code, false
	}
	h.Set("Content-Length", strconv.Itoa(len(e.Body)))
	return h, code, !rq.head
}

// ---- origin fetch -------------------------------------------------------------

type fetchMode int

const (
	modeNone    fetchMode = iota
	modeStream            // the response goes to the visitor (and maybe into storage)
	modeRefresh           // 304 to our conditional request: serve the refreshed entry
	modeStale             // origin error with a usable stale entry: serve the entry
	modeDiscard           // background fetch failed: keep what is stored
)

// conditionalHeaders are replaced by the entry's validators when revalidating.
var conditionalHeaders = [...]string{"If-None-Match", "If-Modified-Since", "If-Match", "If-Unmodified-Since", "If-Range"}

// fetch is the ResponseWriter handed to next for one origin fetch. It
// decides at WriteHeader time whether the response streams to the visitor
// (buffering it for storage up to the size limit), refreshes the stored
// entry (304), or is replaced by a stale entry (origin error). Its methods
// never panic into next: faults in the cache's decisions are contained.
type fetch struct {
	v     *View
	rq    *request
	w     *respWriter // nil for background revalidation
	prior *Entry      // expired entry, if any
	fl    *flight     // flight this fetch leads, if any

	revalidating bool // sent the prior's validators: a 304 refreshes it
	staleOK      bool // prior may be served if the origin fails
	allowStore   bool

	hdr       http.Header
	status    int
	mode      fetchMode
	storing   bool
	plan      storePlan
	reason    string // why the response is not stored
	buf       []byte
	reserved  int64 // bytes of the global buffering budget held by buf
	clientErr error
	trailers  map[string]bool
}

// fetch forwards the request to next and handles the response.
func (v *View) fetch(st *stageState, rw *respWriter, r *http.Request, next http.Handler, rq *request, prior *Entry, fl *flight) {
	f := &fetch{v: v, rq: rq, w: rw, prior: prior, fl: fl, hdr: make(http.Header)}
	defer f.cleanup()
	out := r
	if !rq.head {
		out = r.Clone(r.Context())
		f.prepare(out.Header)
		f.allowStore = true
	}
	f.staleOK = staleIfErrorOK(prior, rq.now)
	v.callNext(st, f, out, next)
	f.finish(r)
}

// staleIfErrorOK reports whether e may replace an origin failure at now.
func staleIfErrorOK(e *Entry, now time.Time) bool {
	return e != nil && e.StaleIfError > 0 && now.Before(e.Expires.Add(e.StaleIfError))
}

// prepare rewrites the outbound header of a cacheable GET: the normalised
// Accept-Encoding, and the prior entry's validators instead of the visitor's.
func (f *fetch) prepare(h http.Header) {
	h.Set("Accept-Encoding", outboundEncoding(f.rq.bucket))
	p := f.prior
	if p == nil || (p.ETag == "" && p.LastModified == "") {
		return
	}
	for _, k := range conditionalHeaders {
		h.Del(k)
	}
	if p.ETag != "" {
		h.Set("If-None-Match", p.ETag)
	}
	if p.LastModified != "" {
		h.Set("If-Modified-Since", p.LastModified)
	}
	f.revalidating = true
}

func (f *fetch) Header() http.Header { return f.hdr }

func (f *fetch) WriteHeader(code int) {
	if f.status != 0 || code < 200 {
		return // informational responses are dropped; repeats ignored (as net/http)
	}
	f.status = code
	switch {
	case f.revalidating && code == http.StatusNotModified:
		f.mode = modeRefresh
		return
	case isServerError(code) && f.staleOK:
		f.mode = modeStale
		return
	case isServerError(code) && f.w == nil:
		f.mode = modeDiscard
		return
	}
	f.mode = modeStream
	if !f.allowStore {
		f.reason = reasonNotForwarded
	} else if !f.v.rt.safe(f.v, "store decision", f.decide) {
		f.storing, f.reason = false, reasonInternal
	}
	if !f.storing {
		f.release(notStoredOutcome(code, f.reason))
	}
	if f.w == nil {
		return
	}
	status := StatusMiss
	if f.prior != nil {
		status = StatusExpired
	}
	f.rq.info.CacheStatus = status
	dst := f.w.Header()
	for k, vv := range f.hdr.Clone() {
		dst[k] = vv
	}
	dst.Del(headerCacheTag)
	dst.Set(HeaderCacheStatus, status)
	f.v.rt.safe(f.v, "browser ttl", func() { applyBrowserTTL(dst, code, f.rq.dir.BrowserTTL) })
	if t := dst.Values("Trailer"); len(t) > 0 {
		f.trailers = trailerNames(t)
	}
	f.w.WriteHeader(code)
}

// decide runs the storability rules on the response header.
func (f *fetch) decide() {
	f.plan, f.reason = plan(f.rq, f.status, f.hdr)
	if f.reason != "" {
		f.rq.info.Trace("cache", "not stored: "+f.reason)
		return
	}
	f.storing = true
	if cl, ok := contentLength(f.hdr); ok && cl > 0 {
		f.grow(int(cl)) // cl <= maxObject: checked by plan
	}
}

func (f *fetch) Write(b []byte) (int, error) {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK)
	}
	if len(b) == 0 {
		// Nothing to send or store. A visitor writer may refuse an empty
		// write after a status without a body (net/http's HTTP/2 server
		// does after a 204 or 304, on every Go version; httptest's
		// recorder does since Go 1.27; its HTTP/1 server accepts it): that
		// is not a client error, and must not abandon storing.
		return 0, nil
	}
	if f.mode != modeStream {
		return len(b), nil // body of a 304 or of a replaced error
	}
	if f.w != nil {
		n, err := f.w.Write(b)
		if err != nil {
			if f.storing {
				f.abandon(reasonClientError)
			}
			f.clientErr = err
			return n, err
		}
	}
	if f.storing {
		f.buffer(b)
	}
	return len(b), nil
}

// Flush streams buffered bytes to the visitor (ReverseProxy flushes).
func (f *fetch) Flush() {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK)
	}
	if f.mode == modeStream && f.w != nil {
		f.w.Flush()
	}
}

// buffer appends b to the stored body, abandoning storage when the object
// outgrows the zone's limit or the global buffering budget.
func (f *fetch) buffer(b []byte) {
	need := len(f.buf) + len(b)
	if int64(need) > f.rq.z.maxObject {
		f.rq.info.Trace("cache", "not stored: "+reasonTooLarge)
		f.abandon(reasonTooLarge)
		return
	}
	if f.grow(need) {
		f.buf = append(f.buf, b...)
	}
}

// grow ensures capacity for n bytes (n <= maxObject), reserving the growth
// from the global budget.
func (f *fetch) grow(n int) bool {
	if n <= cap(f.buf) {
		return true
	}
	newCap := int(min(int64(max(n, 2*cap(f.buf), minBufferCapacity)), f.rq.z.maxObject))
	extra := int64(newCap - cap(f.buf))
	if !f.v.rt.reserve(extra) {
		f.abandon(reasonBudget)
		return false
	}
	f.reserved += extra
	nb := make([]byte, len(f.buf), newCap)
	copy(nb, f.buf)
	f.buf = nb
	return true
}

// abandon stops buffering: the response keeps streaming but is not stored.
func (f *fetch) abandon(reason string) {
	f.storing, f.reason, f.buf = false, reason, nil
	f.v.rt.unreserve(f.reserved)
	f.reserved = 0
	f.release(notStoredOutcome(f.status, reason))
}

// release finishes the flight this fetch leads, waking its waiters.
func (f *fetch) release(o outcome) {
	if f.fl == nil {
		return
	}
	fl := f.fl
	f.fl = nil
	f.v.rt.flights.finish(f.rq.varKey, fl, o, f.rq.now)
}

func storedOutcome(stored bool) outcome {
	if stored {
		return outcomeStored
	}
	return outcomeNone
}

// cleanup returns the buffering budget and releases the flight on every
// path, panics included.
func (f *fetch) cleanup() {
	f.v.rt.unreserve(f.reserved)
	f.reserved = 0
	f.release(outcomeNone)
}

// complete reports whether the buffered body is the whole response.
func (f *fetch) complete(ctx context.Context) bool {
	if f.clientErr != nil || ctx.Err() != nil {
		return false
	}
	if cl, ok := contentLength(f.hdr); ok && cl != int64(len(f.buf)) {
		return false
	}
	return true
}

// finish completes a foreground fetch after next returned.
func (f *fetch) finish(r *http.Request) {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK) // next wrote nothing: net/http would answer 200
	}
	v, rq := f.v, f.rq
	switch f.mode {
	case modeRefresh:
		e, stored := v.refresh(rq, f.prior, f.hdr)
		f.release(storedOutcome(stored))
		v.rt.stats.revalidated.Add(1)
		v.writeEntry(f.w, r, rq, e, StatusRevalidated)
	case modeStale:
		f.release(outcomeFailed)
		v.rt.stats.stale.Add(1)
		rq.info.Trace("cache", "origin answered "+strconv.Itoa(f.status)+"; serving stale")
		v.writeEntry(f.w, r, rq, f.prior, StatusStale)
	case modeStream:
		if f.prior != nil {
			v.rt.stats.expired.Add(1)
		} else {
			v.rt.stats.misses.Add(1)
		}
		f.copyTrailers()
		stored := false
		if f.storing && f.complete(r.Context()) {
			stored = v.store(rq, f.entry(), f.plan.vary)
		}
		f.release(storedOutcome(stored))
	}
}

// copyTrailers passes trailers set by next after the body to the visitor.
func (f *fetch) copyTrailers() {
	if f.w == nil {
		return
	}
	for k, vv := range f.hdr {
		if strings.HasPrefix(k, http.TrailerPrefix) || f.trailers[k] {
			f.w.Header()[k] = vv
		}
	}
}

func trailerNames(values []string) map[string]bool {
	m := make(map[string]bool)
	for _, v := range values {
		for v != "" && len(m) < maxListElements {
			var el string
			el, v, _ = strings.Cut(v, ",")
			if el = strings.TrimSpace(el); el != "" {
				m[http.CanonicalHeaderKey(el)] = true
			}
		}
	}
	return m
}

// entry builds the Entry from a completely buffered response. The body's
// budget reservation ends here: the storage accounts for it from now on.
func (f *fetch) entry() *Entry {
	body := f.buf
	if cap(body)-len(body) > len(body)/8 {
		body = append([]byte(nil), body...)
	}
	f.buf = nil
	f.v.rt.unreserve(f.reserved)
	f.reserved = 0
	now := f.rq.now
	return &Entry{
		Status:               f.status,
		Header:               storedHeader(f.hdr, f.plan.initialAge),
		Body:                 body,
		Stored:               now,
		Expires:              now.Add(f.plan.lifetime),
		StaleWhileRevalidate: f.plan.swr,
		StaleIfError:         f.plan.sie,
		Tags:                 parseTags(f.hdr.Values(headerCacheTag)),
		ETag:                 f.hdr.Get("ETag"),
		LastModified:         f.hdr.Get("Last-Modified"),
		URL:                  f.rq.url,
	}
}

// refresh merges a 304's header into prior (RFC 9111 §4.3.4) and stores the
// result if it is still storable (otherwise the stored entries are dropped).
// It returns the entry to serve and whether it was stored.
func (v *View) refresh(rq *request, prior *Entry, h304 http.Header) (*Entry, bool) {
	merged := prior.Header.Clone()
	if merged == nil {
		merged = make(http.Header)
	}
	merged.Del("Age")
	for k, vv := range h304 {
		if k != "Content-Length" {
			merged[k] = append([]string(nil), vv...)
		}
	}
	e := &Entry{
		Status:       prior.Status,
		Body:         prior.Body,
		Stored:       rq.now,
		Expires:      rq.now,
		Tags:         prior.Tags,
		ETag:         merged.Get("ETag"),
		LastModified: merged.Get("Last-Modified"),
		URL:          rq.url,
	}
	if tags := h304.Values(headerCacheTag); len(tags) > 0 {
		e.Tags = parseTags(tags)
	}
	p, reason := plan(rq, prior.Status, merged)
	if reason == "" && int64(len(prior.Body)) > rq.z.maxObject {
		reason = reasonTooLarge
	}
	if reason != "" {
		rq.info.Trace("cache", "revalidated response not stored: "+reason)
		for _, k := range rq.allKeys() {
			v.rt.del(v, k)
		}
		e.Header = cleanHeader(merged, true) // served once, cookies included
		if a := int64(parseAge(merged) / time.Second); a > 0 {
			e.Header.Set("Age", strconv.FormatInt(a, 10))
		}
		return e, false
	}
	e.Header = storedHeader(merged, p.initialAge)
	e.Expires = rq.now.Add(p.lifetime)
	e.StaleWhileRevalidate, e.StaleIfError = p.swr, p.sie
	return e, v.store(rq, e, p.vary)
}

// ---- stale-while-revalidate -----------------------------------------------------

// revalidateInBackground refreshes prior (stored under key) off the request
// path. At most one background revalidation runs per key, and at most
// maxBackground overall. It uses its own reqctx.Info, so it never races with
// the visitor's request.
func (v *View) revalidateInBackground(rq *request, r *http.Request, key string, prior *Entry, next http.Handler) {
	rt := v.rt
	if !rt.startBackground(key) {
		return
	}
	info := backgroundInfo(rq.info, rt.now())
	ctx, cancel := context.WithTimeout(reqctx.With(context.WithoutCancel(r.Context()), info), rt.opts.BackgroundTimeout)
	out := r.Clone(ctx)
	out.Method = http.MethodGet
	out.Body, out.ContentLength = http.NoBody, 0
	for _, k := range conditionalHeaders {
		out.Header.Del(k) // a 304 must answer the entry's validators, never the visitor's
	}
	out.Header.Del("Range")
	brq := *rq
	brq.info, brq.head, brq.now = info, false, rt.now()
	f := &fetch{v: v, rq: &brq, prior: prior, allowStore: true, hdr: make(http.Header)}
	f.prepare(out.Header)
	go func() {
		defer rt.endBackground(key)
		defer cancel()
		defer f.cleanup()
		defer func() {
			// Nothing above this goroutine would recover: contain every panic.
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				rt.internalError(v, "background revalidation", p)
			}
		}()
		next.ServeHTTP(f, out)
		f.finishBackground(ctx)
	}()
}

// finishBackground stores the outcome of a background revalidation. Origin
// errors keep the stored entry; a response that is no longer storable
// removes it.
func (f *fetch) finishBackground(ctx context.Context) {
	if f.status == 0 {
		f.WriteHeader(http.StatusOK)
	}
	v, rq := f.v, f.rq
	switch f.mode {
	case modeRefresh:
		v.refresh(rq, f.prior, f.hdr)
		v.rt.stats.revalidated.Add(1)
	case modeStream:
		switch {
		case f.storing && f.complete(ctx):
			v.store(rq, f.entry(), f.plan.vary)
		case notStoredOutcome(f.status, f.reason) == outcomeUncacheable:
			for _, k := range rq.allKeys() {
				v.rt.del(v, k)
			}
		}
	}
}

// backgroundInfo copies the routing-relevant fields of a visitor's Info.
func backgroundInfo(src *reqctx.Info, now time.Time) *reqctx.Info {
	info := &reqctx.Info{
		ID:        src.ID,
		Start:     now,
		ConfigRev: src.ConfigRev,
		ClientIP:  src.ClientIP,
		TLS:       src.TLS,
		SNI:       src.SNI,
		Host:      src.Host,
		ZoneID:    src.ZoneID,
		ZoneName:  src.ZoneName,
		HostMatch: src.HostMatch,
		RouteID:   src.RouteID,
		Pools:     src.Pools,
		Cache:     src.Cache,
	}
	if info.ID != "" {
		info.ID += "-swr"
	}
	return info
}

// ---- visitor writer ---------------------------------------------------------------

// respWriter wraps the visitor's writer: it records whether anything was
// sent, strips Cache-Tag from the final response and, in passthrough modes,
// adds the cache status header.
type respWriter struct {
	http.ResponseWriter
	status      int // final status sent (0 = none yet)
	wrote       bool
	cacheStatus string
}

func (w *respWriter) WriteHeader(code int) {
	if code >= 200 && w.status == 0 {
		w.status = code
		h := w.ResponseWriter.Header()
		h.Del(headerCacheTag)
		if w.cacheStatus != "" {
			h.Set(HeaderCacheStatus, w.cacheStatus)
		}
	}
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *respWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (w *respWriter) Flush() {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap exposes the visitor's writer to http.ResponseController.
func (w *respWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var (
	_ http.Flusher = (*respWriter)(nil)
	_ http.Flusher = (*fetch)(nil)
)
