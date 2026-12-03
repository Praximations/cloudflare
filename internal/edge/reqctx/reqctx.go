// Package reqctx carries per-request state through the edge HTTP pipeline.
//
// The edge builds one http.Handler chain per config snapshot:
//
//	ingress -> [security phases] -> router -> [cache] -> dispatch (forward | tunnel | compute)
//
// Stages are plain middleware (func(next http.Handler) http.Handler) built
// from an immutable view of one snapshot. They communicate only through the
// *Info stored in the request context, never by importing each other. That
// keeps every stage independently replaceable and testable.
package reqctx

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type ctxKey struct{}

// Info is the per-request state shared by pipeline stages. Fields are written
// by the stage that owns them (noted per field) and read by later stages.
type Info struct {
	ID        string     // request ID (ingress)
	Start     time.Time  // (ingress)
	ConfigRev uint64     // snapshot revision serving this request (ingress)
	ClientIP  netip.Addr // visitor address (ingress; from the connection, never from headers)
	TLS       bool       // arrived over TLS (ingress)
	SNI       string     // TLS server name (ingress)
	Host      string     // normalised Host: lowercase, no port, no trailing dot (ingress)
	ZoneID    string     // (ingress)
	ZoneName  string     // (ingress)
	HostMatch string     // matched host entry, exact or wildcard (ingress)

	RouteID string   // matched route (router)
	Pools   []string // route's pools in failover order (router)

	PoolID    string // pool actually used (dispatch)
	OriginKey string // origin actually used (dispatch)

	CacheStatus string // HIT | MISS | EXPIRED | STALE | BYPASS | "" (cache)
	EdgeError   string // machine-readable error class if the edge generated the response

	tracing atomic.Bool // lock-free fast path: stages may check Tracing() on every request
	mu      sync.Mutex
	trace   []TraceEntry
	signals map[string]any
}

// TraceEntry records one decision, for debugging ("why was this blocked?").
type TraceEntry struct {
	Stage  string `json:"stage"`
	Detail string `json:"detail"`
}

// With returns ctx carrying info.
func With(ctx context.Context, info *Info) context.Context {
	return context.WithValue(ctx, ctxKey{}, info)
}

// From returns the Info in ctx, or a fresh empty Info if none (so stages can
// be unit-tested without the ingress stage).
func From(ctx context.Context) *Info {
	if i, ok := ctx.Value(ctxKey{}).(*Info); ok {
		return i
	}
	return &Info{}
}

// EnableTrace turns on decision recording for this request.
func (i *Info) EnableTrace() { i.tracing.Store(true) }

// Tracing reports whether decisions are being recorded.
func (i *Info) Tracing() bool { return i.tracing.Load() }

// Trace records a decision if tracing is enabled.
func (i *Info) Trace(stage, detail string) {
	if !i.tracing.Load() {
		return
	}
	i.mu.Lock()
	i.trace = append(i.trace, TraceEntry{Stage: stage, Detail: detail})
	i.mu.Unlock()
}

// TraceEntries returns a copy of the recorded decisions.
func (i *Info) TraceEntries() []TraceEntry {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]TraceEntry(nil), i.trace...)
}

// Signal returns a memoised per-request signal, computing it with fn on first
// use. Signals are facts contributed by modules (bot score, authenticated
// identity, …) and consumed by policy evaluation; computing them lazily means
// a request only pays for signals that some rule actually references.
func (i *Info) Signal(name string, fn func() any) any {
	i.mu.Lock()
	if v, ok := i.signals[name]; ok {
		i.mu.Unlock()
		return v
	}
	i.mu.Unlock()
	v := fn() // computed outside the lock; fn may itself read other signals
	i.mu.Lock()
	defer i.mu.Unlock()
	if prev, ok := i.signals[name]; ok {
		return prev
	}
	if i.signals == nil {
		i.signals = make(map[string]any)
	}
	i.signals[name] = v
	return v
}
