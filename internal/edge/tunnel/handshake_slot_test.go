package tunnel

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// slotProbe records, for each connection the edge accepted, how many
// pre-auth slots were taken when the edge wrote to it after its last read
// (a refusal line, close_notify) and when the edge closed it.
type slotProbe struct {
	r  *Registry
	mu sync.Mutex
	at map[string]*slotRecord // by client address
}

type slotRecord struct {
	afterRead []int // slots taken at each write since the last read that returned data
	atClose   int
	closed    bool
}

func (p *slotProbe) taken() int {
	p.r.preMu.Lock()
	defer p.r.preMu.Unlock()
	return len(p.r.hsSem)
}

func (p *slotProbe) record(addr string, fn func(*slotRecord)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	rec := p.at[addr]
	if rec == nil {
		rec = &slotRecord{}
		p.at[addr] = rec
	}
	fn(rec)
}

// closed waits until the edge closed the connection from client address
// addr and returns what was recorded for it.
func (p *slotProbe) closed(t *testing.T, addr string) slotRecord {
	t.Helper()
	var rec slotRecord
	waitFor(t, "the edge to close "+addr, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r := p.at[addr]; r != nil && r.closed {
			rec = *r
			return true
		}
		return false
	})
	return rec
}

type slotProbeListener struct {
	net.Listener
	p *slotProbe
}

func (l slotProbeListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &slotProbeConn{Conn: c, p: l.p, addr: c.RemoteAddr().String()}, nil
}

type slotProbeConn struct {
	net.Conn
	p    *slotProbe
	addr string
	once sync.Once
}

func (c *slotProbeConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.p.record(c.addr, func(r *slotRecord) { r.afterRead = nil })
	}
	return n, err
}

func (c *slotProbeConn) Write(b []byte) (int, error) {
	n := c.p.taken()
	c.p.record(c.addr, func(r *slotRecord) { r.afterRead = append(r.afterRead, n) })
	return c.Conn.Write(b)
}

func (c *slotProbeConn) Close() error {
	c.once.Do(func() {
		n := c.p.taken()
		c.p.record(c.addr, func(r *slotRecord) { r.atClose, r.closed = n, true })
	})
	return c.Conn.Close()
}

// TestPreAuthSlotFreeWhenClientSeesClose: when the edge ends a handshake
// (no TLS, a malformed or rejected hello, the pre-auth timeout) it gives
// the pre-auth slot back before it closes the connection, so a client that
// sees the close and dials again at once is admitted even when there is a
// single slot. (Closing first made TestHandshakeTimeout flaky: its next
// dial was sometimes reset.)
func TestPreAuthSlotFreeWhenClientSeesClose(t *testing.T) {
	const id, secret, timeout = "tn_slot", "s", 200 * time.Millisecond
	r := NewRegistry(Options{Logger: quietLogger(), TLSConfig: serverTLS(), PreAuthTimeout: timeout, PreAuthMax: 1})
	r.drainTimeout = time.Second
	r.Update([]edgeconfig.Tunnel{tun(id, secret)})
	probe := &slotProbe{r: r, at: map[string]*slotRecord{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &testEdge{r: r, addr: ln.Addr().String(), serve: make(chan error, 1)}
	go func() { e.serve <- r.Serve(slotProbeListener{ln, probe}) }()
	t.Cleanup(func() { _ = r.Close() })

	cases := []struct {
		name    string
		refusal bool // the edge answers with a refusal line before closing
		dial    func(t *testing.T) net.Conn
	}{
		{"not TLS", false, func(t *testing.T) net.Conn {
			c, err := net.Dial("tcp", e.addr)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			return c
		}},
		{"malformed hello", true, func(t *testing.T) net.Conn {
			tc := dialTLS(t, e.addr, ALPN)
			_, _ = io.WriteString(tc, "nonsense\n")
			return tc
		}},
		{"bad secret", true, func(t *testing.T) net.Conn {
			tc := dialTLS(t, e.addr, ALPN)
			_, _ = io.WriteString(tc, helloLine(id, "wrong")+"\n")
			return tc
		}},
		{"no hello", false, func(t *testing.T) net.Conn { return dialTLS(t, e.addr, ALPN) }}, // cut off at PreAuthTimeout
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.dial(t)
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.Copy(io.Discard, c); isTimeout(err) {
				t.Fatal("the edge did not close the connection")
			}
			rec := probe.closed(t, c.LocalAddr().String())
			if rec.atClose != 0 {
				t.Fatalf("%d pre-auth slot(s) still taken when the edge closed the connection", rec.atClose)
			}
			if tc.refusal {
				// The refusal line and close_notify: written once the slot
				// was free, so a client may redial as soon as it reads it.
				if len(rec.afterRead) == 0 {
					t.Fatal("the edge wrote no refusal")
				}
				for i, n := range rec.afterRead {
					if n != 0 {
						t.Fatalf("write %d after the hello: %d pre-auth slot(s) still taken", i, n)
					}
				}
			}
			// So a connector dialling at once gets the only slot.
			ac := attachRaw(t, e, id, secret)
			_ = ac.Close()
			waitFor(t, "the connector to go", func() bool { return e.connCount(id) == 0 })
		})
	}
}
