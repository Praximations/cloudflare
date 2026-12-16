package edge

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Post-quantum key exchange (package tlskex): every TLS handshake of the
// edge's paths (visitor, origin, probe, tunnel) is recorded in one
// tlskex.Monitor (Options.TLSKex), together with the edge's link to the
// control plane (control_client, recorded by the composition root's
// transport). Run starts with tlskex.SelfTest. Measuring changes no
// handshake; Options.TunnelKexRequire restricts the tunnel listener.

// Key-exchange alarms.
const (
	// AlarmPQUnavailable: the start-up self-test (Options.KexSelfTest,
	// tlskex.SelfTest) failed: this process cannot negotiate a hybrid
	// post-quantum key exchange, or its defaults no longer prefer one
	// (GODEBUG tlsmlkem=0), so links left at the defaults are classical.
	AlarmPQUnavailable = "pq_unavailable"
	// AlarmControlLinkClassical: the most recent handshake with the control
	// plane negotiated a classical group (a TLS-terminating proxy in front
	// of it, a control plane without the hybrid).
	AlarmControlLinkClassical = "control_link_classical"
	// AlarmControlLinkPlaintext: the control plane is reached over plain
	// http:// on a non-loopback host (AllowInsecure).
	AlarmControlLinkPlaintext = "control_link_plaintext"
	// AlarmControlKexRefused: with ControlKexOptions.Require, the most
	// recent request to the control plane failed in the TLS handshake (no
	// hybrid group in common) or was not sent because the self-test
	// failed. The edge keeps serving what it runs (fail static).
	AlarmControlKexRefused = "control_kex_refused"
	// AlarmTunnelKexClassicalPrefix + tunnel ID: the most recent
	// authenticated connection of a connected tunnel negotiated a
	// classical group. At most MaxTunnelKexAlarms.
	AlarmTunnelKexClassicalPrefix = "tunnel_kex_classical:"
	// MaxTunnelKexAlarms bounds the tunnels tracked (and alarmed) as
	// classical; more are counted in edge_tunnel_kex_classical_untracked_total.
	MaxTunnelKexAlarms = 16
)

// ControlKexOptions describe the edge's link to the control plane for the
// key-exchange alarms. The composition root (assemble) sets them; the
// zero value (in-process or file source) raises none.
type ControlKexOptions struct {
	// Require: the link is restricted to the hybrid groups
	// (`platform edge -control-kex require`).
	Require bool
	// Plaintext: the control URL is http:// to a non-loopback host.
	Plaintext bool
	// Refused reports whether the most recent control-plane request
	// failed in the TLS handshake or was skipped because the self-test
	// failed. It must be fast and must not block (it runs with the edge's
	// status lock held).
	Refused func() bool
}

// kexState is the edge's key-exchange monitoring.
type kexState struct {
	e        *Edge
	mon      *tlskex.Monitor
	selfTest func(context.Context) error

	selfTestFailed atomic.Bool

	mu        sync.Mutex
	classical map[string]tlskex.Result // tunnels whose most recent connection was classical

	overflow *telemetry.Counter // set by registerKexMetrics

	// connected, if set, replaces e.tunnels.Connected (tests).
	connected func() []string
}

// connectedTunnels returns the IDs of the connected tunnels, sorted; ok is
// false without a tunnel registry.
func (k *kexState) connectedTunnels() (ids []string, ok bool) {
	if k.connected != nil {
		return k.connected(), true
	}
	if k.e.tunnels == nil {
		return nil, false
	}
	return k.e.tunnels.Connected(), true
}

// newKex creates e's key-exchange state from e.o.
func newKex(e *Edge) *kexState {
	k := &kexState{e: e, mon: e.o.TLSKex, selfTest: e.o.KexSelfTest, classical: map[string]tlskex.Result{}}
	if k.mon == nil {
		k.mon = tlskex.NewMonitor(nil)
	}
	if k.selfTest == nil {
		k.selfTest = tlskex.SelfTest
	}
	return k
}

// TLSKex returns the edge's key-exchange monitor.
func (e *Edge) TLSKex() *tlskex.Monitor { return e.kex.mon }

// registerKexMetrics registers edge_tls_handshakes_total{path,group}: its
// label set is fixed (8 paths x 11 groups).
func (e *Edge) registerKexMetrics() {
	vec := e.reg.Counter("edge_tls_handshakes_total",
		"TLS handshakes by path (visitor, tunnel, origin, probe, control_client) and negotiated group (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024: post-quantum hybrids; X25519, P256, P384, P521, tls12, other: classical; plaintext: connections without TLS; unknown).",
		"path", "group").SetMaxSeries(len(tlskex.Paths()) * len(tlskex.Labels()))
	if !e.kex.mon.Subscribe(func(p tlskex.Path, label string, n uint64) { vec.With(string(p), label).Add(n) }) {
		e.log.Warn("edge_tls_handshakes_total stays empty: Options.TLSKex is shared by too many edges")
	}
	e.kex.overflow = e.reg.Counter("edge_tunnel_kex_classical_untracked_total",
		"Classical tunnel connections not tracked for the tunnel_kex_classical alarm: 16 tunnels already were.").With()
}

// runSelfTest runs the self-test once (Run calls it before opening the
// listeners), records it in the monitor and logs a failure. Never fatal.
func (k *kexState) runSelfTest(ctx context.Context) {
	var err error
	func() {
		defer func() {
			if p := recover(); p != nil {
				err = tlskex.ErrPQUnavailable
			}
		}()
		err = k.selfTest(ctx)
	}()
	k.mon.SetSelfTest(err)
	if err != nil {
		k.selfTestFailed.Store(true)
		k.e.log.Error("post-quantum key exchange self-test failed: TLS links left at the defaults may be classical (alarm "+AlarmPQUnavailable+")", "err", err)
		return
	}
	k.e.log.Debug("post-quantum key exchange self-test passed")
}

// observeVisitor records the visitor HTTPS server's connections (path
// visitor) once their handshake completed, whichever config (the base or
// a zone's) served it: tlskex.ObserveServer, so a client that aborts the
// handshake or rejects the certificate is not counted.
func (k *kexState) observeVisitor(srv *http.Server) {
	tlskex.ObserveServer(srv, tlskex.PathVisitor, k.mon)
}

// tunnelOptions adds the key-exchange fields to the tunnel registry's
// options.
func (k *kexState) tunnelOptions(o tunnel.Options) tunnel.Options {
	o.TLSKex = k.mon
	o.OnHandshake = k.onTunnel
	o.KexRequire = k.e.o.TunnelKexRequire
	return o
}

// onTunnel tracks the tunnels whose most recent authenticated connection
// was classical (at most MaxTunnelKexAlarms; when full, tunnels no longer
// connected make room, then the rest is counted as untracked).
func (k *kexState) onTunnel(id string, r tlskex.Result) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !r.Classical() {
		delete(k.classical, id)
		return
	}
	if _, ok := k.classical[id]; !ok {
		if len(k.classical) >= MaxTunnelKexAlarms {
			if connected, ok := k.connectedTunnels(); ok {
				for t := range k.classical {
					if _, found := slices.BinarySearch(connected, t); !found {
						delete(k.classical, t)
					}
				}
			}
		}
		if len(k.classical) >= MaxTunnelKexAlarms {
			k.overflow.Inc()
			return
		}
		k.e.log.Warn("tunnel connector negotiated a classical key exchange (alarm "+AlarmTunnelKexClassicalPrefix+"<tunnel>)",
			"tunnel", clip(id, maxAlarmIDLen), "group", r.Label)
	}
	k.classical[id] = r
}

// kexAlarms returns the active key-exchange alarms, at most room of them:
// the edge-wide ones first, then AlarmTunnelKexClassicalPrefix for the
// tracked tunnels that are connected (sorted). e.mu held.
func (e *Edge) kexAlarms(room int) []string {
	k := e.kex
	if k == nil || room <= 0 {
		return nil
	}
	var out []string
	if k.selfTestFailed.Load() {
		out = append(out, AlarmPQUnavailable)
	}
	if last, ok := k.mon.Last(tlskex.PathControlClient); ok && last.Classical() {
		out = append(out, AlarmControlLinkClassical)
	}
	ck := e.o.ControlKex
	if ck.Plaintext {
		out = append(out, AlarmControlLinkPlaintext)
	}
	if ck.Require && ck.Refused != nil && ck.Refused() {
		out = append(out, AlarmControlKexRefused)
	}
	if connected, ok := k.connectedTunnels(); ok { // sorted
		k.mu.Lock()
		var ids []string
		for id := range k.classical {
			if _, found := slices.BinarySearch(connected, id); found {
				ids = append(ids, id)
			}
		}
		k.mu.Unlock()
		slices.Sort(ids)
		for _, id := range ids[:min(len(ids), MaxTunnelKexAlarms)] {
			out = append(out, AlarmTunnelKexClassicalPrefix+clip(id, maxAlarmIDLen))
		}
	}
	return out[:min(len(out), room)]
}
