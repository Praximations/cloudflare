package tunnel

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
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

// TestKexRecordsCompletedHandshakesOnly: the tunnel path counts a
// handshake only once the client's Finished was verified. Clients that
// offer only P-256 and reject the edge's certificate (they abort after
// the edge's Finished) and a client that sends only its ClientHello are
// not counted and not reported; a client that completes the handshake but
// fails authentication is counted (not reported); a connector is both.
func TestKexRecordsCompletedHandshakesOnly(t *testing.T) {
	var logs lockedBuffer
	mon := tlskex.NewMonitor(nil)
	var rec kexRecorder
	e := startEdge(t, Options{
		TLSKex: mon, OnHandshake: rec.add,
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	}, tun("t1", "s1"))

	const rejecting = 5
	for range rejecting {
		_, err := tls.Dial("tcp", e.addr, &tls.Config{
			ServerName: edgeName, RootCAs: x509.NewCertPool(), NextProtos: []string{ALPN},
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		})
		if err == nil {
			t.Fatal("a client without the edge's CA completed the handshake")
		}
	}
	raw, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = tls.Client(closeOnRead{raw}, &tls.Config{ServerName: edgeName, NextProtos: []string{ALPN}}).Handshake()
	_ = raw.Close()
	waitFor(t, "the edge's failed handshakes", func() bool {
		return strings.Count(logs.String(), "tunnel tls handshake failed") >= rejecting+1
	})
	if got := mon.Snapshot().Paths[tlskex.PathTunnel]; got.Total != 0 {
		t.Fatalf("aborted handshakes counted: %+v", got)
	}

	// A completed handshake whose hello fails authentication: counted.
	if reply, _ := rawHello(t, e.addr, helloLine("t1", "wrong")); !strings.Contains(reply, `"ok":false`) {
		t.Fatalf("a wrong secret was not rejected: %q", reply)
	}
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "t1", Secret: "s1", Service: "http://127.0.0.1:1"})
	waitFor(t, "the connector connected", connected(e, "t1"))
	if got := mon.Snapshot().Paths[tlskex.PathTunnel]; got.Total != 2 || got.Hybrid != 2 {
		t.Errorf("tunnel path %+v, want 2 hybrid handshakes (the rejected hello and the connector)", got)
	}
	if r, ok := rec.get("t1"); !ok || !r.Hybrid() {
		t.Errorf("OnHandshake(t1) = %+v, %v", r, ok)
	}
}

// closeOnRead is a client connection that closes itself at its first
// Read: the client sends its ClientHello and goes away.
type closeOnRead struct{ net.Conn }

func (c closeOnRead) Read([]byte) (int, error) {
	_ = c.Conn.Close()
	return 0, io.EOF
}
