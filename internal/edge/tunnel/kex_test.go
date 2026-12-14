package tunnel

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// lockedBuffer is a bytes.Buffer safe for concurrent log writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// kexRecorder records Options.OnHandshake calls.
type kexRecorder struct {
	mu   sync.Mutex
	last map[string]tlskex.Result
}

func (k *kexRecorder) add(id string, r tlskex.Result) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.last == nil {
		k.last = map[string]tlskex.Result{}
	}
	k.last[id] = r
}

func (k *kexRecorder) get(id string) (tlskex.Result, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	r, ok := k.last[id]
	return r, ok
}

// classicalOnly restricts a connector to X25519 (connector.Options.ConfigureTLS).
func classicalOnly(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519} }

// TestKexRequireRefusesClassicalConnector: with KexRequire the listener
// refuses a connector restricted to X25519 at the TLS handshake (logged at
// info, before any hello) and accepts a default one, whose hybrid key
// exchange is recorded (TLSKex, path tunnel) and reported with its tunnel
// ID (OnHandshake). The caller's TLSConfig is not modified.
func TestKexRequireRefusesClassicalConnector(t *testing.T) {
	var logs lockedBuffer
	mon := tlskex.NewMonitor(nil)
	var rec kexRecorder
	shared := serverTLS()
	e := startEdge(t, Options{
		TLSConfig: shared, TLSKex: mon, OnHandshake: rec.add, KexRequire: true,
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}, tun("t1", "s1"), tun("t2", "s2"))
	if shared.CurvePreferences != nil || shared.MinVersion != 0 {
		t.Fatalf("the caller's TLS config was modified: %v, min %x", shared.CurvePreferences, shared.MinVersion)
	}

	var classicalHandshakes atomic.Int64
	startConnector(t, connector.Options{
		Edges: []string{e.addr}, TunnelID: "t1", Secret: "s1", Service: "http://127.0.0.1:1",
		ConfigureTLS: classicalOnly,
		OnHandshake:  func(*tls.Conn) { classicalHandshakes.Add(1) },
	})
	waitFor(t, "the classical connector's refused handshakes logged at info", func() bool {
		return strings.Count(logs.String(), "tunnel tls handshake failed") >= 2
	})
	if !strings.Contains(logs.String(), "kex_require=true") {
		t.Errorf("refusal log lines lack kex_require=true:\n%s", logs.String())
	}

	var hybridHandshakes atomic.Int64
	startConnector(t, connector.Options{
		Edges: []string{e.addr}, TunnelID: "t2", Secret: "s2", Service: "http://127.0.0.1:1",
		OnHandshake: func(tc *tls.Conn) {
			if r, ok := tlskex.ConnGroup(tc); ok && r.Hybrid() {
				hybridHandshakes.Add(1)
			}
		},
	})
	waitFor(t, "the default connector connected", connected(e, "t2"))
	if n := classicalHandshakes.Load(); n != 0 {
		t.Errorf("the classical connector completed %d handshakes", n)
	}
	if hybridHandshakes.Load() == 0 {
		t.Error("the default connector's OnHandshake saw no hybrid handshake")
	}
	if r, ok := rec.get("t2"); !ok || r.Label != tlskex.LabelX25519MLKEM768 {
		t.Errorf("OnHandshake(t2) = %+v, %v; want X25519MLKEM768", r, ok)
	}
	if _, ok := rec.get("t1"); ok {
		t.Error("OnHandshake was called for the refused tunnel")
	}
	if mon.Count(tlskex.PathTunnel, tlskex.LabelX25519MLKEM768) == 0 || mon.Count(tlskex.PathTunnel, tlskex.LabelX25519) != 0 {
		t.Errorf("tunnel path recorded %+v", mon.Snapshot().Paths[tlskex.PathTunnel])
	}
}

// TestKexPreferRecordsClassicalConnector: without KexRequire a classical
// connector connects; its group is recorded and reported.
func TestKexPreferRecordsClassicalConnector(t *testing.T) {
	mon := tlskex.NewMonitor(nil)
	var rec kexRecorder
	e := startEdge(t, Options{TLSKex: mon, OnHandshake: rec.add}, tun("t1", "s1"))
	startConnector(t, connector.Options{
		Edges: []string{e.addr}, TunnelID: "t1", Secret: "s1", Service: "http://127.0.0.1:1", ConfigureTLS: classicalOnly,
	})
	waitFor(t, "the classical connector connected", connected(e, "t1"))
	if r, ok := rec.get("t1"); !ok || r.Label != tlskex.LabelX25519 || !r.Classical() {
		t.Errorf("OnHandshake(t1) = %+v, %v; want X25519", r, ok)
	}
	if mon.Count(tlskex.PathTunnel, tlskex.LabelX25519) == 0 {
		t.Errorf("tunnel path recorded %+v", mon.Snapshot().Paths[tlskex.PathTunnel])
	}
}
