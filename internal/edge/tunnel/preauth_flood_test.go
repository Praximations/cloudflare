package tunnel

import (
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/connector"
)

// This file uses only API that predates the pre-auth bounds, so it also
// runs against the former registry (which held connections in the listen
// backlog behind 64 handshake slots).

// dialFrom opens a TCP connection to addr from the loopback address src,
// closed at the end of the test. It returns nil if the edge reset the
// connection at once (a refusal can beat the end of connect).
func dialFrom(t *testing.T, addr, src string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
	c, err := d.Dial("tcp", addr)
	if isConnReset(err) {
		return nil
	}
	if err != nil {
		t.Fatalf("dial from %s: %v", src, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// TestIdleConnectionFlood: 300 idle TCP connections (which never start
// TLS) do not keep a real connector from attaching within 2s, whether
// they come from one address or from 30.
func TestIdleConnectionFlood(t *testing.T) {
	for _, sources := range []int{1, 30} {
		t.Run(fmt.Sprintf("%d_sources", sources), func(t *testing.T) {
			const id, secret = "tn_flood", "s"
			e := startEdgeWith(t, "127.0.0.1:0", Options{HandshakeTimeout: 5 * time.Second}, nil, tun(id, secret))
			for i := range 300 {
				dialFrom(t, e.addr, fmt.Sprintf("127.0.0.%d", 2+i%sources))
			}
			start := time.Now()
			startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: "http://127.0.0.1:1"})
			for !connected(e, id)() {
				if time.Since(start) > 2*time.Second {
					t.Fatal("the connector did not attach within 2s of a flood of 300 idle connections")
				}
				time.Sleep(5 * time.Millisecond)
			}
			t.Logf("attached after %v", time.Since(start))
		})
	}
}
