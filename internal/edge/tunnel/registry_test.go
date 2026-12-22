package tunnel

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestHelloRejections(t *testing.T) {
	const id, secret = "tn_h", "s"
	e := startEdge(t, Options{}, tun(id, secret))
	cases := []struct {
		name, line, want string
	}{
		{"not json", `hello`, rejMalformed},
		{"json array", `[1]`, rejMalformed},
		{"version 2", `{"v":2,"tunnel_id":"tn_h","secret":"s"}`, rejVersion},
		{"version missing", `{"tunnel_id":"tn_h","secret":"s"}`, rejVersion},
		{"empty tunnel id", `{"v":1,"tunnel_id":"","secret":"s"}`, rejMalformed},
		{"tunnel id with space", `{"v":1,"tunnel_id":"tn h","secret":"s"}`, rejMalformed},
		{"tunnel id too long", `{"v":1,"tunnel_id":"` + strings.Repeat("a", maxIDLen+1) + `","secret":"s"}`, rejMalformed},
		{"empty secret", `{"v":1,"tunnel_id":"tn_h","secret":""}`, rejMalformed},
		{"secret too long", `{"v":1,"tunnel_id":"tn_h","secret":"` + strings.Repeat("s", maxSecretLen+1) + `"}`, rejMalformed},
		{"connector id control char", `{"v":1,"tunnel_id":"tn_h","secret":"s","connector_id":"a\u0001"}`, rejMalformed},
		{"version too long", `{"v":1,"tunnel_id":"tn_h","secret":"s","version":"` + strings.Repeat("v", maxVerLen+1) + `"}`, rejMalformed},
		{"line too long", `{"v":1,"pad":"` + strings.Repeat("x", maxHelloSize) + `"}`, rejMalformed},
		{"ok", helloLine(id, secret), ""},
		{"ok without optional fields", `{"v":1,"tunnel_id":"tn_h","secret":"s"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply, closed := rawHello(t, e.addr, tc.line)
			if tc.want == "" {
				if reply != `{"ok":true}` || closed {
					t.Fatalf("reply %s closed=%v", reply, closed)
				}
				return
			}
			if want := `{"ok":false,"error":"` + tc.want + `"}`; reply != want || !closed {
				t.Fatalf("reply %s closed=%v, want %s", reply, closed, want)
			}
		})
	}
}

func TestHelloSizeBoundary(t *testing.T) {
	const id, secret = "tn_size", "s"
	e := startEdge(t, Options{}, tun(id, secret))
	// Pad with an unknown field (the known ones have their own bounds) so
	// the line plus its newline is exactly 4 KiB.
	prefix, suffix := `{"v":1,"tunnel_id":"tn_size","secret":"s","x":"`, `"}`
	line := prefix + strings.Repeat("p", maxHelloSize-1-len(prefix)-len(suffix)) + suffix
	if len(line)+1 != maxHelloSize {
		t.Fatalf("test line is %d bytes", len(line)+1)
	}
	if reply, _ := rawHello(t, e.addr, line); reply != `{"ok":true}` {
		t.Fatalf("4 KiB hello: %s", reply)
	}
	long := strings.Replace(line, `"x":"`, `"x":"p`, 1)
	if reply, _ := rawHello(t, e.addr, long); reply != `{"ok":false,"error":"malformed hello"}` {
		t.Fatalf("4 KiB + 1 hello: %s", reply)
	}
}

func TestTLSWithoutALPNRejected(t *testing.T) {
	e := startEdge(t, Options{}, tun("tn_a", "s"))
	tc := dialTLS(t, e.addr) // no ALPN offered
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := io.ReadAll(tc)
	if got := strings.TrimSpace(string(b)); got != `{"ok":false,"error":"tls alpn platform-tunnel/1 required"}` {
		t.Fatalf("reply %q", got)
	}

	// A client offering only other protocols fails the TLS handshake.
	_, err := tls.Dial("tcp", e.addr, &tls.Config{ServerName: edgeName, RootCAs: edgeCert().pool, NextProtos: []string{"h2"}})
	if err == nil || !strings.Contains(err.Error(), "no application protocol") {
		t.Fatalf("h2-only client: %v", err)
	}
}

// TestGetConfigForClientGetsALPN shares an SNI-selecting config (as the
// proxy's) with the tunnel listener: the listener still negotiates only
// the tunnel protocol.
func TestGetConfigForClientGetsALPN(t *testing.T) {
	base := &tls.Config{
		NextProtos: []string{"h2", "http/1.1"},
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if hi.ServerName != edgeName {
				return nil, errors.New("unknown name")
			}
			return &tls.Config{Certificates: []tls.Certificate{edgeCert().cert}, NextProtos: []string{"h2", "http/1.1"}}, nil
		},
	}
	e := startEdge(t, Options{TLSConfig: base}, tun("tn_a", "s"))
	if reply, _ := rawHello(t, e.addr, helloLine("tn_a", "s")); reply != `{"ok":true}` {
		t.Fatalf("reply %s", reply)
	}
	if base.NextProtos[0] != "h2" {
		t.Fatal("caller's config modified")
	}
}

func TestUpdateValidatesEntries(t *testing.T) {
	e := startEdge(t, Options{})
	upper := tun("tn_upper", "u")
	upper.SecretSHA256 = strings.ToUpper(upper.SecretSHA256)
	e.r.Update([]edgeconfig.Tunnel{
		tun("tn_ok", "ok"),
		upper,
		{ID: "tn_badhex", SecretSHA256: "zz"},
		{ID: "tn_short", SecretSHA256: "abcd"},
		{ID: "tn_empty"},
		{ID: "", SecretSHA256: hashHex("x")},
		{ID: "tn space", SecretSHA256: hashHex("x")},
	})
	cases := []struct {
		id, secret string
		ok         bool
	}{
		{"tn_ok", "ok", true},
		{"tn_upper", "u", true},
		{"tn_badhex", "x", false},
		{"tn_short", "x", false},
		{"tn_empty", "", false},
		{"tn_empty", "x", false},
	}
	for _, tc := range cases {
		reply, _ := rawHello(t, e.addr, helloLine(tc.id, tc.secret))
		if got := reply == `{"ok":true}`; got != tc.ok {
			t.Errorf("%s/%q: reply %s", tc.id, tc.secret, reply)
		}
	}
}

// TestHandshakeTimeout: clients that never finish TLS or never send a hello
// are cut off at HandshakeTimeout, and while they hold the (bounded)
// handshake slots nobody else is served (a connector is refused, retries).
func TestHandshakeTimeout(t *testing.T) {
	const id, secret, timeout = "tn_hs", "s", 300 * time.Millisecond
	e := startEdgeWith(t, "127.0.0.1:0", Options{HandshakeTimeout: timeout},
		func(r *Registry) { r.hsSem = make(chan struct{}, 1) }, tun(id, secret))

	start := time.Now()
	silent, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	// Refused while the silent client holds the one pre-auth slot; it
	// retries.
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: "http://127.0.0.1:1"})
	time.Sleep(timeout / 3)
	if got := e.r.Connected(); len(got) != 0 && time.Since(start) < timeout {
		t.Fatal("a second handshake ran while the only slot was held")
	}
	assertCutOff(t, silent, start, timeout)
	waitFor(t, "refused connector to attach", connected(e, id))

	// TLS done, hello never sent.
	start = time.Now()
	tc := dialTLS(t, e.addr, ALPN)
	assertCutOff(t, tc, start, timeout)

	// Half a hello, then silence.
	start = time.Now()
	tc = dialTLS(t, e.addr, ALPN)
	_, _ = io.WriteString(tc, `{"v":1,"tunnel_id":`)
	assertCutOff(t, tc, start, timeout)
}

// assertCutOff waits for the edge to close c and checks when it did.
func assertCutOff(t *testing.T, c net.Conn, start time.Time, timeout time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, err := io.ReadAll(c)
	if isTimeout(err) {
		t.Fatal("edge did not close a silent client")
	}
	if d := time.Since(start); d < timeout-50*time.Millisecond || d > timeout+3*time.Second {
		t.Fatalf("closed after %v, want about %v", d, timeout)
	}
}

// answerControl plays a minimal HTTP/2 server on fr: it acknowledges
// SETTINGS and PINGs, and hands HEADERS to onHeaders (nil: ignore them),
// until the connection fails.
func answerControl(fr *http2.Framer, onHeaders func(fr *http2.Framer, streamID uint32)) {
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.HeadersFrame:
			if onHeaders != nil {
				onHeaders(fr, f.StreamID)
			}
		}
	}
}

// TestPingFailureRemovesConnection: a connector that stops answering pings
// is removed, while one that answers stays.
func TestPingFailureRemovesConnection(t *testing.T) {
	const id, secret = "tn_ping", "s"
	e := startEdgeWith(t, "127.0.0.1:0", Options{PingInterval: 30 * time.Millisecond},
		func(r *Registry) { r.pingTimeout = 100 * time.Millisecond }, tun(id, secret))

	alive := attachRaw(t, e, id, secret)
	aliveFr := fakeH2Server(t, alive)
	go answerControl(aliveFr, nil)
	waitFor(t, "first connection", func() bool { return e.connCount(id) == 1 })
	healthy := e.conns(id)[0]

	mute := attachRaw(t, e, id, secret) // never reads: pings go unanswered
	waitFor(t, "second connection", func() bool { return e.connCount(id) == 2 })
	waitFor(t, "the mute connection to be removed", func() bool { return e.connCount(id) == 1 })
	if e.conns(id)[0] != healthy {
		t.Fatal("the answering connection was removed")
	}
	// The edge closed the mute connection.
	_ = mute.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, mute); isTimeout(err) {
		t.Fatal("mute connection still open")
	}
	time.Sleep(200 * time.Millisecond) // several more ping rounds
	if cs := e.conns(id); len(cs) != 1 || cs[0] != healthy {
		t.Fatal("answering connection dropped")
	}
}

// TestRetryOnRefusedStream: a bodyless request refused before processing
// (REFUSED_STREAM, GOAWAY) moves to another connection; a request with a
// body does not, and a refusal with no other connection looks like a dial
// failure.
func TestRetryOnRefusedStream(t *testing.T) {
	const id, secret = "tn_refuse", "s"
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") })
	originSrv := newLocalServer(t, origin)
	e := startEdge(t, Options{}, tun(id, secret))

	refuser := attachRaw(t, e, id, secret)
	go answerControl(fakeH2Server(t, refuser), func(fr *http2.Framer, sid uint32) {
		_ = fr.WriteRSTStream(sid, http2.ErrCodeRefusedStream)
	})
	waitFor(t, "refusing connection", func() bool { return e.connCount(id) == 1 })

	// Only the refusing connection: nothing was processed, so a dial error.
	_, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://r.test/", nil))
	var oe *net.OpError
	var se http2.StreamError
	if !errors.As(err, &oe) || oe.Op != "dial" || !errors.As(err, &se) || se.Code != http2.ErrCodeRefusedStream {
		t.Fatalf("GET err = %v", err)
	}
	// With a body: not retried, not presented as a dial failure.
	_, err = roundTrip(t, e, id, newRequest(t, http.MethodPost, "http://r.test/", strings.NewReader("body")))
	if err == nil || errors.As(err, &oe) {
		t.Fatalf("POST err = %v", err)
	}

	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: originSrv})
	waitFor(t, "real connector", func() bool { return e.connCount(id) == 2 })
	for i := range 6 { // round robin starts on the refusing connection half the time
		if code, body := get(t, e, id, "http://r.test/"); code != 200 || body != "ok" {
			t.Fatalf("request %d: %d %q", i, code, body)
		}
	}
}

func TestRetryOnGoAway(t *testing.T) {
	const id, secret = "tn_goaway", "s"
	e := startEdge(t, Options{}, tun(id, secret))
	c := attachRaw(t, e, id, secret)
	go answerControl(fakeH2Server(t, c), func(fr *http2.Framer, sid uint32) {
		_ = fr.WriteGoAway(0, http2.ErrCodeNo, nil) // nothing processed
	})
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })
	_, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://g.test/", nil))
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "dial" || !unprocessed(errors.Unwrap(err)) {
		t.Fatalf("err = %v", err)
	}
	if _, ok := e.r.RoundTripper(id); ok {
		t.Fatal("RoundTripper offers a connection that received GOAWAY")
	}
}

// TestUnprocessedPinsHTTP2Errors pins the x/net/http2 errors that unprocessed
// matches by message, using real ClientConns.
func TestUnprocessedPinsHTTP2Errors(t *testing.T) {
	tr := &http2.Transport{}
	newCC := func(t *testing.T) *http2.ClientConn {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		go func() { _, _ = io.Copy(io.Discard, b) }()
		cc, err := tr.NewClientConn(a)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return cc
	}
	req := func() *http.Request {
		r, _ := http.NewRequest(http.MethodGet, "http://x.test/", nil)
		return r
	}

	closed := newCC(t)
	_ = closed.Close()
	_, errClosed := closed.RoundTrip(req())

	unusable := newCC(t)
	unusable.SetDoNotReuse()
	_, errUnusable := unusable.RoundTrip(req())

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"closed before first request", errClosed, true},
		{"not usable", errUnusable, true},
		{"refused stream", http2.StreamError{StreamID: 1, Code: http2.ErrCodeRefusedStream}, true},
		{"graceful goaway", errors.New("http2: Transport received Server's graceful shutdown GOAWAY"), true},
		{"protocol error", http2.StreamError{StreamID: 1, Code: http2.ErrCodeProtocol}, false},
		{"canceled", context.Canceled, false},
		{"conn lost", errors.New("http2: client connection lost"), false},
		{"header timeout", errHeaderTimeout, false},
	}
	for _, tc := range cases {
		if tc.err == nil {
			t.Fatalf("%s: no error produced", tc.name)
		}
		if got := unprocessed(tc.err); got != tc.want {
			t.Errorf("%s (%v): unprocessed = %v, want %v", tc.name, tc.err, got, tc.want)
		}
	}
}

// TestRevocationDrainIsBounded revokes a connection whose connector stopped
// reading in the middle of a large upload, so the edge's writer is stuck on
// a full socket: the drain still ends at its bound and Close returns
// promptly (the GOAWAY write must not wait for the write timeout).
func TestRevocationDrainIsBounded(t *testing.T) {
	const id, secret = "tn_drain", "s"
	e := startEdgeWith(t, "127.0.0.1:0", Options{},
		func(r *Registry) { r.drainTimeout = 200 * time.Millisecond }, tun(id, secret))
	c := attachRaw(t, e, id, secret)
	fr := fakeH2Server(t, c, http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1<<31 - 1})
	if err := fr.WriteWindowUpdate(0, 1<<31-1-65535); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })
	conn := e.conns(id)[0]

	body := &endless{}
	done := make(chan error, 1)
	go func() {
		_, err := roundTrip(t, e, id, newRequest(t, http.MethodPost, "http://d.test/", body))
		done <- err
	}()
	// Wait until the edge can write no more: the socket buffers are full.
	waitFor(t, "the upload to stall", func() bool {
		before := body.n.Load()
		time.Sleep(150 * time.Millisecond)
		return before > 0 && body.n.Load() == before
	})

	e.r.Update([]edgeconfig.Tunnel{tun(id, "rotated")})
	select {
	case <-conn.wc.dead:
	case <-time.After(3 * time.Second):
		t.Fatal("revoked connection not closed at the drain bound")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled upload succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stalled upload not failed")
	}
	within(t, 3*time.Second, "Close", func() { _ = e.r.Close() })
}

// endless is an infinite request body that counts what was read.
type endless struct{ n atomic.Int64 }

func (b *endless) Read(p []byte) (int, error) {
	clear(p)
	b.n.Add(int64(len(p)))
	return len(p), nil
}

// stallConn is a connection whose writes can be made to block until it is
// closed, like a peer that stopped reading with full buffers and no write
// deadline to save us.
type stallConn struct {
	net.Conn
	stalled atomic.Bool
	once    sync.Once
	closed  chan struct{}
}

func (s *stallConn) Write(p []byte) (int, error) {
	if s.stalled.Load() {
		<-s.closed
		return 0, net.ErrClosed
	}
	return s.Conn.Write(p)
}

func (s *stallConn) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

// TestWatchedConnCloseIsBounded: closing a tunnel connection must not hang
// on the TLS close_notify write when the peer does not read.
func TestWatchedConnCloseIsBounded(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client := make(chan *tls.Conn, 1)
	go func() {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: edgeName, RootCAs: edgeCert().pool})
		if err != nil {
			client <- nil
			return
		}
		client <- c
	}()
	nc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	raw := &stallConn{Conn: nc, closed: make(chan struct{})}
	tc := tls.Server(raw, serverTLS())
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cc := <-client
	if cc == nil {
		t.Fatal("client handshake failed")
	}
	defer cc.Close()

	w := newWatchedConn(tc, raw)
	raw.stalled.Store(true)
	within(t, 2*time.Second, "watchedConn.Close", func() { _ = w.Close() })
	select {
	case <-w.dead:
	default:
		t.Fatal("not marked dead")
	}
}

func TestServeRequiresTLSConfig(t *testing.T) {
	r := NewRegistry(Options{Logger: quietLogger()})
	defer r.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Serve(ln); err == nil || errors.Is(err, ErrClosed) {
		t.Fatalf("Serve without TLS config = %v", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("listener left open")
	}
}

func TestNewRegistryDefaults(t *testing.T) {
	r := NewRegistry(Options{})
	defer r.Close()
	if r.o.HandshakeTimeout != 5*time.Second || r.o.PingInterval != 15*time.Second ||
		r.o.MaxConnsPerTunnel != 16 || r.o.Now == nil || r.o.Logger == nil {
		t.Fatalf("defaults: %+v", r.o)
	}
	if r.pingTimeout != 15*time.Second {
		t.Fatalf("pingTimeout = %v", r.pingTimeout)
	}
	r2 := NewRegistry(Options{PingInterval: 10 * time.Millisecond})
	defer r2.Close()
	if r2.pingTimeout != time.Second {
		t.Fatalf("pingTimeout floor = %v", r2.pingTimeout)
	}
	if got := r.Connected(); got == nil || len(got) != 0 {
		t.Fatalf("Connected = %#v, want empty", got)
	}
}

// newLocalServer serves h over plain HTTP on 127.0.0.1 and returns its URL.
func newLocalServer(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

// TestReservations: authenticated handshakes count against
// MaxConnsPerTunnel until they register or give up, and registration
// re-checks the config an Update may have changed meanwhile.
func TestReservations(t *testing.T) {
	r := NewRegistry(Options{Logger: quietLogger(), MaxConnsPerTunnel: 1})
	defer r.Close()
	r.Update([]edgeconfig.Tunnel{tun("tn_a", "s")})
	h := hello{V: 1, TunnelID: "tn_a", Secret: "s"}

	authenticate := func() (cred credential, why string) {
		cred, _, reason := r.authenticateSecret(h)
		return cred, refusals[reason].wire
	}
	secret, why := authenticate()
	if why != "" || secret.digest != [32]byte(mustHex(t, hashHex("s"))) {
		t.Fatalf("first: %q", why)
	}
	if _, why := authenticate(); why != rejTooMany {
		t.Fatalf("second while the first is pending: %q", why)
	}
	r.unreserve("tn_a")
	if _, why := authenticate(); why != "" {
		t.Fatalf("after unreserve: %q", why)
	}

	// The secret rotates while the handshake finishes: registration fails
	// and the reservation is still released.
	r.Update([]edgeconfig.Tunnel{tun("tn_a", "rotated")})
	if err := r.register(&conn{tunnelID: "tn_a", cred: secret}); !errors.Is(err, errRevoked) {
		t.Fatalf("register after rotation = %v", err)
	}
	if n := r.pending["tn_a"]; n != 0 {
		t.Fatalf("pending = %d after failed register", n)
	}
	if got := r.Connected(); len(got) != 0 {
		t.Fatalf("Connected = %v", got)
	}
	r.Update(nil)
	if err := r.register(&conn{tunnelID: "tn_a", cred: secret}); !errors.Is(err, errRevoked) {
		t.Fatalf("register after removal = %v", err)
	}
	_ = r.Close()
	if _, why := authenticate(); why != rejShuttingDown {
		t.Fatalf("after Close: %q", why)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
