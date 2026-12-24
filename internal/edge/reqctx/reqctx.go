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
	// Method and Path (URL path without the query) are set by ingress for
	// telemetry and logs. Path is the raw request path as received.
	Method    string
	Path      string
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

	CacheStatus string // HIT | MISS | EXPIRED | STALE | REVALIDATED | BYPASS | "" (cache)
	EdgeError   string // machine-readable error class if the edge generated the response

	// Cache is the outcome of the cache policy phase (policy stage), consumed
	// by the cache stage. nil means "no rule matched": use zone defaults.
	Cache *CacheDirective

	tracing   atomic.Bool // lock-free fast path: stages may check Tracing() on every request
	mu        sync.Mutex
	trace     []TraceEntry
	decisions []Decision
	signals   map[string]any
}

// CacheDirective is what a cache-phase rule decided for this request.
type CacheDirective struct {
	RuleID      string
	Bypass      bool
	EdgeTTL     time.Duration // 0 = follow the origin
	BrowserTTL  time.Duration // 0 = pass the origin's Cache-Control through
	IgnoreQuery bool
}

// Decision records a policy action taken (or simulated) for this request.
// Every terminating action carries the rule ID and config revision, so a
// block or challenge can always be attributed.
type Decision struct {
	Phase     string `json:"phase"`
	RuleID    string `json:"rule_id"`
	Action    string `json:"action"`
	Simulated bool   `json:"simulated,omitempty"`
	ConfigRev uint64 `json:"config_rev"`
}

// AddDecision appends a policy decision.
func (i *Info) AddDecision(d Decision) {
	i.mu.Lock()
	i.decisions = append(i.decisions, d)
	i.mu.Unlock()
}

// Decisions returns a copy of the recorded policy decisions.
func (i *Info) Decisions() []Decision {
	i.mu.Lock()
	defer i.mu.Unlock()
	return append([]Decision(nil), i.decisions...)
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

// Edge error codes, set in Info.EdgeError and sent as X-Edge-Error. Stages
// share these so telemetry, watchdog gates and error pages agree.
const (
	ErrUnknownHost       = "unknown_host"
	ErrMisdirected       = "misdirected"
	ErrLoopDetected      = "loop_detected"
	ErrHTTPSRedirect     = "https_redirect"
	ErrWebSocketDisabled = "websocket_disabled"
	ErrNoRoute           = "no_route"
	ErrNoOrigins         = "no_origins"
	ErrOriginTimeout     = "origin_timeout"
	ErrOriginTLSInvalid  = "origin_tls_invalid"
	ErrOriginUnreachable = "origin_unreachable"
	// ErrOriginForbidden (502): the origin dial policy (internal/edge/egress)
	// refused the origin's address, e.g. loopback on an edge without
	// -origin-allow-loopback. The control plane refuses or warns about such
	// pool origins at save time (internal/edgeconfig/originaddr).
	ErrOriginForbidden   = "origin_forbidden"
	ErrClientClosed      = "client_closed"
	ErrInternal          = "internal_error"
	ErrBlocked           = "blocked"
	ErrChallenged        = "challenged"
	ErrRateLimited       = "rate_limited"
	ErrAccessDenied      = "access_denied"
	ErrPolicyUnavailable = "policy_unavailable"
	ErrTunnelUnavailable = "tunnel_unavailable"
	ErrRequestTooLarge   = "request_too_large"
	// ErrAmbiguousPath (400, ingress): the request path could be read
	// differently by the WAF, the router and the origin: a dot-segment
	// ("." or "..", also percent-encoded), an encoded slash or backslash
	// (%2F, %5C), a raw backslash, or a ';' (path parameters).
	ErrAmbiguousPath = "ambiguous_path"
	// ErrEdgeTooOld (503, ingress): the request's zone needs something this
	// build does not implement (edgeconfig.Zone.Requires).
	ErrEdgeTooOld = "edge_too_old"
)
