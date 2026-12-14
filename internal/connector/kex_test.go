package connector

import (
	"crypto/tls"
	"sync/atomic"
	"testing"
)

// TestTLSHooks: ConfigureTLS adjusts every edge connection's client config
// after the defaults (here it restricts the key exchange to X25519 and
// pins TLS 1.3), and OnHandshake sees each completed handshake, before the
// hello; a panicking OnHandshake does not stop the connector.
func TestTLSHooks(t *testing.T) {
	e := newFakeEdge(t, nil)
	o := testOptions(e.addr)
	var configured, handshakes atomic.Int64
	var group atomic.Uint32
	o.ConfigureTLS = func(c *tls.Config) {
		if c.ServerName != edgeName || len(c.NextProtos) != 1 || c.NextProtos[0] != ALPN {
			t.Errorf("ConfigureTLS got %q %v: the defaults are not set yet", c.ServerName, c.NextProtos)
		}
		c.CurvePreferences = []tls.CurveID{tls.X25519}
		c.MinVersion = tls.VersionTLS13
		configured.Add(1)
	}
	o.OnHandshake = func(tc *tls.Conn) {
		cs := tc.ConnectionState()
		group.Store(uint32(cs.CurveID))
		if handshakes.Add(1) == 1 {
			panic("hook bug")
		}
	}
	start(t, o, nil)
	e.nextHello(t) // the first connection survives the panicking hook
	if configured.Load() == 0 || handshakes.Load() == 0 {
		t.Fatalf("ConfigureTLS called %d times, OnHandshake %d times", configured.Load(), handshakes.Load())
	}
	if g := tls.CurveID(group.Load()); g != tls.X25519 {
		t.Errorf("negotiated %v, want X25519 (ConfigureTLS ignored)", g)
	}
}
