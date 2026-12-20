package tunnel

// Tests pinning what the move from golang.org/x/net/http2's Transport and
// ClientConn to net/http's must keep: the HTTP/2 settings the edge
// advertises, the refusals the retry logic recognises, stream limits,
// liveness, cleanup and streaming.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// net/http runs the HTTP/2 client and server goroutines now (x/net/http2
// only wrapped it): TestMain's leak check looks for those too.
func init() { leakMarkers = append(leakMarkers, "net/http/internal/http2.") }

// h2Peer plays a connector's HTTP/2 server by hand: it acknowledges
// SETTINGS, answers PINGs (unless mute) and reports or handles the streams
// the edge opens.
type h2Peer struct {
	c        net.Conn
	fr       *http2.Framer
	settings chan map[http2.SettingID]uint32 // the edge's SETTINGS
	acked    chan struct{}                   // the edge acknowledged our SETTINGS
	connWin  chan uint32                     // WINDOW_UPDATE increments on stream 0
	streams  chan uint32                     // streams opened, when onHeaders is nil
	mute     atomic.Bool                     // stop answering PINGs (frames are still read)
	pings    atomic.Int64                    // PINGs received
	done     chan struct{}                   // the read loop ended

	onHeaders func(p *h2Peer, streamID uint32) // runs on the read loop

	wmu  sync.Mutex // guards writes on fr, enc, hbuf
	enc  *hpack.Encoder
	hbuf bytes.Buffer
}

// newH2Peer reads the edge's client preface on c, sends SETTINGS (with
// extra) and serves the connection until it ends. onHeaders may be nil.
func newH2Peer(t *testing.T, c net.Conn, onHeaders func(*h2Peer, uint32), extra ...http2.Setting) *h2Peer {
	t.Helper()
	p := &h2Peer{
		c:         c,
		fr:        fakeH2Server(t, c, extra...),
		settings:  make(chan map[http2.SettingID]uint32, 4),
		acked:     make(chan struct{}),
		connWin:   make(chan uint32, 16),
		streams:   make(chan uint32, 64),
		done:      make(chan struct{}),
		onHeaders: onHeaders,
	}
	p.enc = hpack.NewEncoder(&p.hbuf)
	go p.readLoop()
	t.Cleanup(func() {
		_ = c.Close()
		<-p.done
	})
	return p
}

func (p *h2Peer) readLoop() {
	defer close(p.done)
	var ackOnce sync.Once
	for {
		f, err := p.fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				ackOnce.Do(func() { close(p.acked) })
				continue
			}
			s := map[http2.SettingID]uint32{}
			_ = f.ForeachSetting(func(st http2.Setting) error { s[st.ID] = st.Val; return nil })
			select {
			case p.settings <- s:
			default:
			}
			p.write(func(fr *http2.Framer) error { return fr.WriteSettingsAck() })
		case *http2.PingFrame:
			if f.IsAck() {
				continue
			}
			p.pings.Add(1)
			if !p.mute.Load() {
				data := f.Data
				p.write(func(fr *http2.Framer) error { return fr.WritePing(true, data) })
			}
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				select {
				case p.connWin <- f.Increment:
				default:
				}
			}
		case *http2.HeadersFrame:
			if p.onHeaders != nil {
				p.onHeaders(p, f.StreamID)
				continue
			}
			select {
			case p.streams <- f.StreamID:
			default:
				panic("h2Peer: too many unclaimed streams")
			}
		}
	}
}

func (p *h2Peer) write(fn func(*http2.Framer) error) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = fn(p.fr)
}

// respond answers streamID with status and body (none if empty).
func (p *h2Peer) respond(streamID uint32, status int, body string) {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	p.hbuf.Reset()
	_ = p.enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	_ = p.fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: streamID, BlockFragment: p.hbuf.Bytes(), EndHeaders: true, EndStream: body == "",
	})
	if body != "" {
		_ = p.fr.WriteData(streamID, true, []byte(body))
	}
}

func (p *h2Peer) nextStream(t *testing.T) uint32 {
	t.Helper()
	select {
	case id := <-p.streams:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("no stream opened")
		return 0
	}
}

func (p *h2Peer) waitAcked(t *testing.T) {
	t.Helper()
	select {
	case <-p.acked:
	case <-time.After(10 * time.Second):
		t.Fatal("the edge did not acknowledge our SETTINGS")
	}
}

// TestH2HeaderListSizeAdvertised pins the HTTP/2 SETTINGS and connection
// window the edge's client advertises on a tunnel connection. They are the
// values x/net/http2's Transport sent (Transport.MaxHeaderListSize =
// maxResponseHeaderBytes, defaults otherwise); net/http gets the header
// list size only through MaxResponseHeaderBytes, which it pads.
func TestH2HeaderListSizeAdvertised(t *testing.T) {
	const id, secret = "tn_settings", "s"
	e := startEdge(t, Options{}, tun(id, secret))
	p := newH2Peer(t, attachRaw(t, e, id, secret), nil)

	var got map[http2.SettingID]uint32
	select {
	case got = <-p.settings:
	case <-time.After(10 * time.Second):
		t.Fatal("no SETTINGS from the edge")
	}
	want := map[http2.SettingID]uint32{
		http2.SettingMaxHeaderListSize: maxResponseHeaderBytes,
		http2.SettingEnablePush:        0,
		http2.SettingInitialWindowSize: 4 << 20,
		http2.SettingMaxFrameSize:      1 << 20,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("edge SETTINGS = %v, want %v", got, want)
	}
	select {
	case inc := <-p.connWin:
		if inc != 1<<30 {
			t.Errorf("connection window increment = %d, want %d", inc, 1<<30)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no connection WINDOW_UPDATE from the edge")
	}
}

// loopbackClientConn starts the edge's HTTP/2 client (newClientConn) on one
// end of a loopback TCP connection, with a hand-driven server on the other.
func loopbackClientConn(t *testing.T, onHeaders func(*h2Peer, uint32)) (*clientConn, *h2Peer) {
	t.Helper()
	r := NewRegistry(Options{Logger: quietLogger()})
	t.Cleanup(func() { _ = r.Close() })
	a, b := tcpPair(t)
	cc, err := r.newClientConn(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	p := newH2Peer(t, b, onHeaders)
	return cc, p
}

// tcpPair returns both ends of a loopback TCP connection, closed when the
// test ends.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return a, b
}

func getOn(cc *clientConn) error {
	req, _ := http.NewRequest(http.MethodGet, "http://x.test/", nil)
	res, err := cc.RoundTrip(req)
	if err == nil {
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}
	return err
}

// TestUnprocessedPinsNetHTTPErrors pins the refusals of net/http's HTTP/2
// client that unprocessed and connRefused recognise, produced by a real
// net/http ClientConn: they are matched by message (net/http exports no
// error values), or converted into x/net/http2.StreamError.
func TestUnprocessedPinsNetHTTPErrors(t *testing.T) {
	reply := func(p *h2Peer, sid uint32) { p.respond(sid, http.StatusOK, "") }

	cases := []struct {
		name        string
		produce     func(t *testing.T) error
		unprocessed bool // may be retried elsewhere
		refused     bool // the connection takes no new requests
	}{
		{"closed before first request", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, reply)
			_ = cc.cc.Close()
			return getOn(cc)
		}, true, true},
		{"closed after a request", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, reply)
			if err := getOn(cc); err != nil {
				t.Fatalf("first request: %v", err)
			}
			_ = cc.cc.Close()
			return getOn(cc)
		}, true, true},
		{"retired", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, reply)
			cc.SetDoNotReuse()
			return getOn(cc)
		}, true, true},
		{"graceful GOAWAY", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(p *h2Peer, sid uint32) {
				p.write(func(fr *http2.Framer) error { return fr.WriteGoAway(0, http2.ErrCodeNo, nil) })
			})
			return getOn(cc)
		}, true, true},
		{"refused stream", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(p *h2Peer, sid uint32) {
				p.write(func(fr *http2.Framer) error { return fr.WriteRSTStream(sid, http2.ErrCodeRefusedStream) })
			})
			err := getOn(cc)
			var se http2.StreamError
			if !errors.As(err, &se) || se.Code != http2.ErrCodeRefusedStream {
				t.Errorf("REFUSED_STREAM error %v does not convert to http2.StreamError", err)
			}
			return err
		}, true, false},
		{"stream reset", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(p *h2Peer, sid uint32) {
				p.write(func(fr *http2.Framer) error { return fr.WriteRSTStream(sid, http2.ErrCodeInternal) })
			})
			return getOn(cc)
		}, false, false},
		{"GOAWAY with an error", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(p *h2Peer, sid uint32) {
				p.write(func(fr *http2.Framer) error { return fr.WriteGoAway(0, http2.ErrCodeProtocol, nil) })
			})
			return getOn(cc)
		}, false, false},
		{"connection lost", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(p *h2Peer, sid uint32) { _ = p.c.Close() })
			return getOn(cc)
		}, false, false},
		{"canceled", func(t *testing.T) error {
			cc, _ := loopbackClientConn(t, func(*h2Peer, uint32) {}) // never answers
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://x.test/", nil)
			_, err := cc.RoundTrip(req)
			return err
		}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.produce(t)
			if err == nil {
				t.Fatal("no error produced")
			}
			t.Logf("error: %v", err)
			if got := unprocessed(err); got != tc.unprocessed {
				t.Errorf("unprocessed(%q) = %v, want %v", err, got, tc.unprocessed)
			}
			if got := connRefused(err); got != tc.refused {
				t.Errorf("connRefused(%q) = %v, want %v", err, got, tc.refused)
			}
		})
	}
}

// TestRefusedConnectionIsRetired: once a request learns that the connector
// sent GOAWAY, the connection takes no new request, and the next request
// goes to another connection without being sent on it.
func TestRefusedConnectionIsRetired(t *testing.T) {
	cc, p := loopbackClientConn(t, func(p *h2Peer, sid uint32) {
		p.write(func(fr *http2.Framer) error { return fr.WriteGoAway(0, http2.ErrCodeNo, nil) })
	})
	if !cc.CanTakeNewRequest() {
		t.Fatal("a fresh connection takes no request")
	}
	if err := getOn(cc); !unprocessed(err) {
		t.Fatalf("err = %v", err)
	}
	if cc.CanTakeNewRequest() {
		t.Fatal("a connection that sent GOAWAY still takes requests")
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		t.Fatal("a connection with GOAWAY and no streams was not closed")
	}
}

// TestFullConnectionQueues: a connection at the connector's concurrency
// limit stays usable. Requests queue for a stream slot (the edge never
// opens more streams than the connector allows) instead of failing, and
// the full connection is not retired at the next ping tick.
func TestFullConnectionQueues(t *testing.T) {
	const id, secret = "tn_full", "s"
	const interval = 20 * time.Millisecond
	e := startEdge(t, Options{PingInterval: interval}, tun(id, secret))
	p := newH2Peer(t, attachRaw(t, e, id, secret), nil, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
	p.waitAcked(t) // the edge applied the limit
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })
	only := e.conns(id)[0]

	send := func(path string) <-chan string {
		out := make(chan string, 1)
		go func() {
			rt, ok := e.r.RoundTripper(id)
			if !ok {
				out <- "RoundTripper: tunnel not connected"
				return
			}
			res, err := rt.RoundTrip(newRequest(t, http.MethodGet, "http://q.test"+path, nil))
			if err != nil {
				out <- "error: " + err.Error()
				return
			}
			b, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			out <- fmt.Sprintf("%d %s", res.StatusCode, b)
		}()
		return out
	}
	first := send("/1")
	sid1 := p.nextStream(t)
	if _, ok := e.r.RoundTripper(id); !ok {
		t.Fatal("RoundTripper reports the full connection unusable")
	}
	second := send("/2")
	select {
	case sid := <-p.streams:
		t.Fatalf("stream %d opened beyond SETTINGS_MAX_CONCURRENT_STREAMS=1", sid)
	case res := <-second:
		t.Fatalf("queued request ended early: %s", res)
	case <-time.After(15 * interval): // several ping ticks
	}
	if cs := e.conns(id); len(cs) != 1 || cs[0] != only {
		t.Fatal("the full connection was retired")
	}
	p.respond(sid1, http.StatusOK, "one")
	if got := <-first; got != "200 one" {
		t.Fatalf("first request: %s", got)
	}
	p.respond(p.nextStream(t), http.StatusOK, "two")
	select {
	case got := <-second:
		if got != "200 two" {
			t.Fatalf("queued request: %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("queued request did not complete")
	}
}

// TestRequestsQueueAtConnectorStreamLimit drives a real connector's limit
// (250 concurrent streams): the 251st concurrent request waits for a slot
// and succeeds instead of failing as "not connected".
func TestRequestsQueueAtConnectorStreamLimit(t *testing.T) {
	const id, secret = "tn_limit", "s"
	const limit = 250
	release := make(chan struct{})
	var arrived atomic.Int64
	origin := newLocalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	e := startEdge(t, Options{PingInterval: 20 * time.Millisecond}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin})
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })
	rt, _ := e.r.RoundTripper(id)

	results := make(chan error, limit+1)
	do := func() {
		res, err := rt.RoundTrip(newRequest(t, http.MethodGet, "http://l.test/", nil))
		if err == nil {
			b, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK || string(b) != "ok" {
				err = fmt.Errorf("%d %q", res.StatusCode, b)
			}
		}
		results <- err
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	for range limit {
		go do()
	}
	waitFor(t, "every stream slot in use", func() bool { return arrived.Load() == limit })
	if _, ok := e.r.RoundTripper(id); !ok {
		t.Fatal("RoundTripper reports the full connection unusable")
	}
	go do()
	select {
	case err := <-results:
		t.Fatalf("a request ended while every slot was held: %v", err)
	case <-time.After(200 * time.Millisecond): // ten ping ticks
	}
	if n := arrived.Load(); n != limit {
		t.Fatalf("origin saw %d concurrent requests, limit %d", n, limit)
	}
	if e.connCount(id) != 1 {
		t.Fatal("the full connection was retired")
	}
	close(release)
	for i := range limit + 1 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("only %d of %d requests completed", i, limit+1)
		}
	}
}

// TestDeadConnectorDetectedInTime: a connection whose connector stops
// answering is removed within PingInterval + ping timeout of going silent
// (as with the ping loop x/net/http2 needed), not before the ping timeout,
// and the log says it was a ping.
func TestDeadConnectorDetectedInTime(t *testing.T) {
	const id, secret = "tn_dead", "s"
	const interval, timeout = 100 * time.Millisecond, 300 * time.Millisecond
	var logs lockedBuffer
	e := startEdgeWith(t, "127.0.0.1:0", Options{
		PingInterval: interval,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}, func(r *Registry) { r.pingTimeout = timeout }, tun(id, secret))
	p := newH2Peer(t, attachRaw(t, e, id, secret), nil)
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })

	time.Sleep(4 * interval)
	if e.connCount(id) != 1 {
		t.Fatal("a connection answering pings was removed")
	}
	if p.pings.Load() == 0 {
		t.Fatal("an idle connection was not pinged")
	}

	p.mute.Store(true)
	silent := time.Now()
	var took time.Duration
	waitFor(t, "the silent connection to be removed", func() bool {
		took = time.Since(silent)
		return e.connCount(id) == 0
	})
	if bound := interval + timeout + time.Second; took > bound { // slack for loaded test machines
		t.Errorf("silent connection removed after %v, want at most %v", took, bound)
	}
	if took < timeout-interval {
		t.Errorf("silent connection removed after %v, before the %v ping timeout", took, timeout)
	}
	waitFor(t, "the detach log", func() bool { return strings.Contains(logs.String(), "tunnel connector detached") })
	if !strings.Contains(logs.String(), `reason="ping failed`) {
		t.Errorf("detach reason is not a ping failure:\n%s", logs.String())
	}
}

// TestNoGoroutineLeakAfterReconnects runs 100 connect, request, disconnect
// cycles, alternately ended by the connector (shutdown) and by the edge
// (tunnel revoked), and checks the goroutine count returns to where it was.
func TestNoGoroutineLeakAfterReconnects(t *testing.T) {
	const id, secret = "tn_cycles", "s"
	origin := newLocalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	e := startEdge(t, Options{}, tun(id, secret))
	cycle := func(i int) {
		c := startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin})
		waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })
		if code, body := get(t, e, id, "http://c.test/"); code != http.StatusOK || body != "ok" {
			t.Fatalf("cycle %d: %d %q", i, code, body)
		}
		if i%2 == 1 {
			e.r.Update([]edgeconfig.Tunnel{}) // the edge drops the connection
			waitFor(t, "revoked connection removed", func() bool { return e.connCount(id) == 0 })
			c.stop(t)
			e.r.Update([]edgeconfig.Tunnel{tun(id, secret)})
		} else {
			c.stop(t) // the connector goes away
		}
		waitFor(t, "connection removed", func() bool { return e.connCount(id) == 0 })
	}

	cycle(0) // warm up: lazily started goroutines are part of the baseline
	before := settledGoroutines()
	for i := 1; i <= 100; i++ {
		cycle(i)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		after := runtime.NumGoroutine()
		if after <= before+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines: %d before, %d after 100 cycles\n%s", before, after, http2Stacks())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// settledGoroutines waits until the goroutine count stops changing.
func settledGoroutines() int {
	n := runtime.NumGoroutine()
	for range 50 {
		time.Sleep(20 * time.Millisecond)
		m := runtime.NumGoroutine()
		if m == n {
			return n
		}
		n = m
	}
	return n
}

// http2Stacks returns the stacks of goroutines in HTTP/2, tunnel or
// connector code.
func http2Stacks() string {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var out []string
	for _, s := range strings.Split(string(buf), "\n\n") {
		for _, m := range append([]string{"net/http"}, leakMarkers...) {
			if strings.Contains(s, m) {
				out = append(out, s)
				break
			}
		}
	}
	return strings.Join(out, "\n\n")
}

// payload returns n deterministic bytes for seed.
func payload(seed byte, n int64) io.Reader {
	return io.LimitReader(mathrand.NewChaCha8([32]byte{seed}), n)
}

func sha256Hex(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// TestLargeBodiesStreamBothWays moves 32 MiB each way through a tunnel,
// checking every byte, and checks both directions stream: the origin reads
// the start of an upload before the rest is written, and the edge reads the
// start of a download before the origin writes the rest. Last, a full
// duplex echo: each chunk comes back before the next one is sent.
func TestLargeBodiesStreamBothWays(t *testing.T) {
	const id, secret = "tn_large", "s"
	const size = 32 << 20
	const head = 64 << 10
	uploadHead := make(chan struct{})   // the origin read the upload's head
	downloadHead := make(chan struct{}) // the edge read the download's head
	origin := newLocalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			first := make([]byte, head)
			if _, err := io.ReadFull(r.Body, first); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			close(uploadHead)
			sum, n, err := sha256Hex(io.MultiReader(bytes.NewReader(first), r.Body))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_, _ = fmt.Fprintf(w, "%d %s", n, sum)
		case "/download":
			src := payload(2, size)
			if _, err := io.CopyN(w, src, head); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-downloadHead:
			case <-r.Context().Done():
				return
			}
			_, _ = io.Copy(w, src)
		case "/echo":
			_ = http.NewResponseController(w).EnableFullDuplex()
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			buf := make([]byte, 32<<10)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					if _, werr := w.Write(buf[:n]); werr != nil {
						return
					}
					w.(http.Flusher).Flush()
				}
				if err != nil {
					return
				}
			}
		}
	}))
	e := startEdge(t, Options{}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin})
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })

	t.Run("upload", func(t *testing.T) {
		want, _, _ := sha256Hex(payload(1, size))
		pr, pw := io.Pipe()
		go func() {
			src := payload(1, size)
			if _, err := io.CopyN(pw, src, head); err != nil {
				pw.CloseWithError(err)
				return
			}
			select {
			case <-uploadHead:
			case <-time.After(10 * time.Second):
				pw.CloseWithError(errors.New("the origin did not get the upload's head before its end was written"))
				return
			}
			_, err := io.Copy(pw, src)
			pw.CloseWithError(err)
		}()
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodPost, "http://u.test/upload", pr))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK || string(b) != fmt.Sprintf("%d %s", size, want) {
			t.Fatalf("upload: %d %q, want %d bytes %s", res.StatusCode, b, size, want)
		}
	})

	t.Run("download", func(t *testing.T) {
		want, _, _ := sha256Hex(payload(2, size))
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://d.test/download", nil))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		first := make([]byte, head)
		if _, err := io.ReadFull(res.Body, first); err != nil {
			t.Fatalf("download head: %v", err)
		}
		close(downloadHead)
		sum, n, err := sha256Hex(io.MultiReader(bytes.NewReader(first), res.Body))
		if err != nil || n != size || sum != want {
			t.Fatalf("download: %d bytes %s (%v), want %d bytes %s", n, sum, err, size, want)
		}
	})

	t.Run("full duplex", func(t *testing.T) {
		const chunk, chunks = 16 << 10, 256
		pr, pw := io.Pipe()
		defer pw.Close()
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodPost, "http://x.test/echo", pr))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		src := payload(3, chunk*chunks)
		out, back := make([]byte, chunk), make([]byte, chunk)
		for i := range chunks {
			if _, err := io.ReadFull(src, out); err != nil {
				t.Fatal(err)
			}
			if _, err := pw.Write(out); err != nil {
				t.Fatalf("chunk %d: write: %v", i, err)
			}
			readDone := make(chan error, 1)
			go func() {
				_, err := io.ReadFull(res.Body, back)
				readDone <- err
			}()
			select {
			case err := <-readDone:
				if err != nil {
					t.Fatalf("chunk %d: read echo: %v", i, err)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("chunk %d was not echoed before the next was sent", i)
			}
			if !bytes.Equal(out, back) {
				t.Fatalf("chunk %d: echo differs", i)
			}
		}
		_ = pw.Close()
		if rest, err := io.ReadAll(res.Body); err != nil || len(rest) != 0 {
			t.Fatalf("after the echo: %d bytes, %v", len(rest), err)
		}
	})
}
