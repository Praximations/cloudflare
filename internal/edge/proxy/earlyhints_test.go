package proxy

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// A visitor who resets an HTTP/2 stream while a 103 is on its way does not end
// the edge: net/http's server still reads the header map then, and ReverseProxy
// clears it. Without the race detector (go test -race) this test sees nothing.
func TestResetDuringEarlyHints(t *testing.T) {
	var slow atomic.Bool
	begun, done := make(chan struct{}), make(chan struct{})
	v := mustBuild(t, newRT(Options{}), simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", edgeconfig.Origin{Name: "o", Address: "192.0.2.1", Port: 80})))
	srv := httptest.NewUnstartedServer(v.Ingress(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		defer close(done)
		slow.Store(true)
		close(begun)
		w.Header()["Link"] = []string{strings.Repeat("x", 16<<10)} // more than the server's write buffer
		w.WriteHeader(http.StatusEarlyHints)
		clear(w.Header()) // as ReverseProxy does
	})))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Listener = slowListener{srv.Listener, &slow}
	srv.Start()
	defer srv.Close()
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, h2Get)
	<-begun
	time.Sleep(50 * time.Millisecond) // the server is writing the 103
	_, _ = io.WriteString(c, h2Reset)
	<-done
}

// slowListener's connections wait before each write, once slow is set.
type slowListener struct {
	net.Listener
	slow *atomic.Bool
}

type slowConn struct {
	net.Conn
	slow *atomic.Bool
}

func (l slowListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	return slowConn{c, l.slow}, err
}

func (c slowConn) Write(b []byte) (int, error) {
	if c.slow.Load() {
		time.Sleep(200 * time.Millisecond)
	}
	return c.Conn.Write(b)
}

// h2Get is what a client sends for GET http://www.example.com/ on a new HTTP/2
// connection, h2Reset how it resets that stream.
const (
	h2Get = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + // the preface
		"\x00\x00\x00\x04\x00\x00\x00\x00\x00" + // SETTINGS
		"\x00\x00\x14\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x0fwww.example.com" // HEADERS
	h2Reset = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08"
)
