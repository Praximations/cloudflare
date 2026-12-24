package proxy

import (
	"fmt"
	"net"
	"net/http"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
)

// Stats are request-path counters. Runtime.Stats covers the whole process;
// View.Stats covers only the requests that started on that snapshot (a
// request is attributed to the View whose Ingress accepted it, even if a
// newer snapshot is installed while it runs), so the edge watchdog can
// compare config revisions (gate metrics, contract C2).
//
// Requests and the per-request counters are incremented together when a
// request completes, so a Stats value never shows an error without its
// request.
type Stats struct {
	// Requests counts completed requests: every request that entered
	// Ingress, including edge errors, recovered panics and upgraded
	// connections.
	Requests uint64
	// Errors5xx counts completed requests answered with status >= 500,
	// whether the origin or the edge produced the response.
	Errors5xx uint64
	// EdgeErrors counts edge-internal failures, matching
	// configsync.GateMetrics.EdgeErrors: requests answered with
	// internal_error (e.g. a recovered panic) or policy_unavailable (a
	// module that could not evaluate and failed closed). See isEdgeFault.
	EdgeErrors uint64
	// EdgeResponses counts requests the edge answered itself with any
	// X-Edge-Error code (redirects, 4xx and 5xx alike); client_closed is not
	// counted because nothing was answered.
	EdgeResponses uint64
	// Panics counts panics recovered at the Ingress boundary and in TLS
	// configuration and certificate selection. http.ErrAbortHandler is a
	// deliberate abort and is not counted.
	Panics uint64
	// HookPanics counts panics recovered in Options.OnComplete. They are
	// telemetry faults and are deliberately not part of Panics.
	HookPanics uint64
	// OriginForbidden counts requests answered 502 origin_forbidden: the
	// origin dial policy (Options.OriginGuard) refused the origin's
	// address. They are part of Requests, Errors5xx and EdgeResponses but
	// never of EdgeErrors: a forbidden origin is the tenant's
	// configuration, not an edge fault.
	OriginForbidden uint64
	// EdgeTooOld counts requests answered 503 edge_too_old. They are part of
	// Requests, Errors5xx and EdgeResponses but never of EdgeErrors: the
	// config asks for this answer.
	EdgeTooOld uint64
}

// counters is the atomic backing store of Stats.
type counters struct {
	requests      atomic.Uint64
	errors5xx     atomic.Uint64
	edgeErrors    atomic.Uint64
	edgeResponses atomic.Uint64
	panics        atomic.Uint64
	hookPanics    atomic.Uint64
	forbidden     atomic.Uint64
	tooOld        atomic.Uint64
}

func (c *counters) load() Stats {
	return Stats{
		Requests:        c.requests.Load(),
		Errors5xx:       c.errors5xx.Load(),
		EdgeErrors:      c.edgeErrors.Load(),
		EdgeResponses:   c.edgeResponses.Load(),
		Panics:          c.panics.Load(),
		HookPanics:      c.hookPanics.Load(),
		OriginForbidden: c.forbidden.Load(),
		EdgeTooOld:      c.tooOld.Load(),
	}
}

// Stats returns the process-wide request counters (all snapshots).
func (rt *Runtime) Stats() Stats { return rt.stats.load() }

// Stats returns the counters of the requests that started on this snapshot.
func (v *View) Stats() Stats { return v.stats.load() }

// isEdgeFault reports whether an edge error code is an edge-internal
// failure (as opposed to a decision such as a redirect, a block or an
// unknown host, or an origin failure).
func isEdgeFault(code string) bool {
	switch code {
	case reqctx.ErrInternal, reqctx.ErrPolicyUnavailable:
		return true
	}
	return false
}

// countRequest records one completed request on the View and the Runtime.
func (v *View) countRequest(status int, code string) {
	for _, c := range [...]*counters{&v.stats, &v.rt.stats} {
		c.requests.Add(1)
		if status >= 500 {
			c.errors5xx.Add(1)
		}
		if code != "" && code != reqctx.ErrClientClosed {
			c.edgeResponses.Add(1)
		}
		if isEdgeFault(code) {
			c.edgeErrors.Add(1)
		}
		if code == ErrOriginForbidden {
			c.forbidden.Add(1)
		}
		if code == reqctx.ErrEdgeTooOld {
			c.tooOld.Add(1)
		}
	}
}

// countPanic records one recovered stage panic on the View and the Runtime.
func (v *View) countPanic() {
	v.stats.panics.Add(1)
	v.rt.stats.panics.Add(1)
}

// complete calls Options.OnComplete, recovering and counting a panic in it.
// Panics are logged at power-of-two counts so a hook that always panics
// cannot flood the log.
func (v *View) complete(info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	defer func() {
		if p := recover(); p != nil {
			v.stats.hookPanics.Add(1)
			if n := v.rt.stats.hookPanics.Add(1); n&(n-1) == 0 {
				v.rt.log.Error("panic in the request completion hook; recovered",
					"request_id", info.ID, "panic", fmt.Sprint(p), "hook_panics", n, "stack", string(debug.Stack()))
			}
		}
	}()
	v.rt.opts.OnComplete(info, status, bytes, dur)
}

// completedStatus is the status reported for a finished request: the status
// written (101 for a hijacked connection), 499 when the client went away
// before anything was written, otherwise 200 (net/http's implicit status).
func completedStatus(rec *responseRecorder, info *reqctx.Info) int {
	switch {
	case rec.status != 0:
		return rec.status
	case rec.hijacked:
		return http.StatusSwitchingProtocols
	case info.EdgeError == reqctx.ErrClientClosed:
		return statusClientClosed
	default:
		return http.StatusOK
	}
}

// countingConn counts the bytes written to a hijacked client connection, so
// upgraded requests report what was relayed to the client. Writes may come
// from a relay goroutine that outlives the handler, hence the atomic.
type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// NetConn returns the wrapped connection (as tls.Conn.NetConn does).
func (c *countingConn) NetConn() net.Conn { return c.Conn }
