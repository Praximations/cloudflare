package connguard

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// TestWriteIdleSlowReadHTTP1: a client that requests 10 MiB and reads
// nothing releases the handler within d+1s: its Write fails, and
// onTimeout is called exactly once however often the handler writes on.
func TestWriteIdleSlowReadHTTP1(t *testing.T) {
	const d = 300 * time.Millisecond
	var timeouts atomic.Int32
	type result struct {
		took time.Duration
		err  error
	}
	done := make(chan result, 1)
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		_, err := w.Write(make([]byte, 10<<20))
		took := time.Since(start)
		// Writing on after the failure does not count again.
		_, _ = w.Write([]byte("more"))
		http.NewResponseController(w).Flush()
		done <- result{took, err}
	}), d, func() { timeouts.Add(1) })
	addr := serveHTTP(t, h)

	c := dialSmall(t, addr)
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("a 10 MiB write to a client reading nothing succeeded")
		}
		if r.took > d+time.Second {
			t.Fatalf("the handler was held %v, want at most %v", r.took, d+time.Second)
		}
	case <-time.After(d + 10*time.Second):
		t.Fatal("the handler is still writing to a client that reads nothing")
	}
	waitFor(t, "onTimeout", func() bool { return timeouts.Load() >= 1 })
	time.Sleep(50 * time.Millisecond) // a second call would come at once
	if n := timeouts.Load(); n != 1 {
		t.Fatalf("onTimeout called %d times, want 1", n)
	}
}

// h2ZeroWindow is a raw HTTP/2 client that announces a stream window of
// zero (SETTINGS_INITIAL_WINDOW_SIZE=0) and never opens it: the server can
// send no response DATA on any of its streams.
type h2ZeroWindow struct {
	conn   *tls.Conn
	framer *http2.Framer
	wmu    sync.Mutex
	resets atomic.Int32 // RST_STREAM frames received
	done   chan struct{}
}

// dialZeroWindow connects to an HTTP/2 server at addr and opens streams
// GET requests for path, after the server's SETTINGS were acknowledged.
func dialZeroWindow(t testing.TB, addr, host, path string, streams int) *h2ZeroWindow {
	t.Helper()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		RootCAs: cert(t).pool, ServerName: "localhost", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := conn.ConnectionState().NegotiatedProtocol; p != "h2" {
		t.Fatalf("negotiated %q, want h2", p)
	}
	z := &h2ZeroWindow{conn: conn, framer: http2.NewFramer(conn, conn), done: make(chan struct{})}
	t.Cleanup(func() { _ = conn.Close(); <-z.done })
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	z.write(t, func(f *http2.Framer) error {
		return f.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0})
	})
	acked := make(chan struct{})
	go z.read(acked)
	select {
	case <-acked:
	case <-time.After(10 * time.Second):
		t.Fatal("no SETTINGS from the server")
	}
	var hb bytes.Buffer
	enc := hpack.NewEncoder(&hb)
	for i := range streams {
		hb.Reset()
		for _, f := range []hpack.HeaderField{
			{Name: ":method", Value: "GET"}, {Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: host}, {Name: ":path", Value: path},
		} {
			_ = enc.WriteField(f)
		}
		z.write(t, func(f *http2.Framer) error {
			return f.WriteHeaders(http2.HeadersFrameParam{
				StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndStream: true, EndHeaders: true,
			})
		})
	}
	return z
}

func (z *h2ZeroWindow) write(t testing.TB, f func(*http2.Framer) error) {
	t.Helper()
	z.wmu.Lock()
	defer z.wmu.Unlock()
	if err := f(z.framer); err != nil {
		t.Fatal(err)
	}
}

// read acknowledges the server's SETTINGS (closing acked) and PINGs and
// discards everything else, until the connection ends.
func (z *h2ZeroWindow) read(acked chan struct{}) {
	defer close(z.done)
	var once sync.Once
	for {
		fr, err := z.framer.ReadFrame()
		if err != nil {
			return
		}
		switch f := fr.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				z.wmu.Lock()
				_ = z.framer.WriteSettingsAck()
				z.wmu.Unlock()
				once.Do(func() { close(acked) })
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				z.wmu.Lock()
				_ = z.framer.WritePing(true, f.Data)
				z.wmu.Unlock()
			}
		case *http2.RSTStreamFrame:
			z.resets.Add(1)
		}
	}
}

// TestWriteIdleZeroWindowHTTP2: 4 connections of 100 streams each that
// never open their flow-control window hold 400 handlers; all are
// released within d+2s of starting, and each stream is reset.
func TestWriteIdleZeroWindowHTTP2(t *testing.T) {
	const (
		d       = 500 * time.Millisecond
		conns   = 4
		streams = DefaultHTTP2MaxStreams
	)
	var inflight, started, timeouts atomic.Int32
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inflight.Add(1)
		started.Add(1)
		defer inflight.Add(-1)
		_, _ = w.Write(make([]byte, 64<<10))
	}), d, func() { timeouts.Add(1) })
	addr := serveH2(t, h, 0, nil)

	zs := make([]*h2ZeroWindow, conns)
	for i := range zs {
		zs[i] = dialZeroWindow(t, addr, "localhost", "/", streams)
	}
	waitFor(t, "all handlers to start", func() bool { return started.Load() == conns*streams })
	start := time.Now()
	waitFor(t, "all handlers to return", func() bool { return inflight.Load() == 0 })
	if took := time.Since(start); took > d+2*time.Second {
		t.Fatalf("the handlers were released after %v, want at most %v", took, d+2*time.Second)
	}
	if n := timeouts.Load(); n != conns*streams {
		t.Fatalf("onTimeout called %d times, want %d", n, conns*streams)
	}
	waitFor(t, "every stream to be reset", func() bool {
		n := int32(0)
		for _, z := range zs {
			n += z.resets.Load()
		}
		return n == conns*streams
	})
}

// TestWriteIdleZeroWindowSmallHTTP2: a response small enough to stay in
// the stream's 4 KiB buffer, never flushed by its handler, is sent by the
// server after the handler returned. A zero-window client must not pin
// that final flush (and with it the stream, a goroutine and the
// connection) for good: every stream is reset within d+2s. With a
// Content-Length the wrapper flushes it itself, so the stall is also
// counted; without one, net/http's final flush (which computes the
// Content-Length) is bounded but not counted.
func TestWriteIdleZeroWindowSmallHTTP2(t *testing.T) {
	const (
		d       = 300 * time.Millisecond
		conns   = 2
		streams = DefaultHTTP2MaxStreams
	)
	for _, tc := range []struct {
		name     string
		path     string
		timeouts int32
	}{
		{"content-length", "/?cl=1", conns * streams},
		{"no content-length", "/", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var started, timeouts atomic.Int32
			h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				started.Add(1)
				body := make([]byte, 1000)
				if r.URL.Query().Get("cl") != "" {
					w.Header().Set("Content-Length", fmt.Sprint(len(body)))
				}
				_, _ = w.Write(body)
			}), d, func() { timeouts.Add(1) })
			addr := serveH2(t, h, 0, nil)

			zs := make([]*h2ZeroWindow, conns)
			for i := range zs {
				zs[i] = dialZeroWindow(t, addr, "localhost", tc.path, streams)
			}
			waitFor(t, "all handlers to start", func() bool { return started.Load() == conns*streams })
			start := time.Now()
			resets := func() int32 {
				n := int32(0)
				for _, z := range zs {
					n += z.resets.Load()
				}
				return n
			}
			for resets() < conns*streams {
				if time.Since(start) > d+2*time.Second {
					t.Fatalf("%d of %d streams reset %v after their handlers started: the final flush of the others is pinned by the zero window", resets(), conns*streams, time.Since(start))
				}
				time.Sleep(5 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond) // late counts would come at once
			if n := timeouts.Load(); n != tc.timeouts {
				t.Fatalf("onTimeout called %d times, want %d", n, tc.timeouts)
			}
		})
	}
}

// TestWriteIdleHTTP2ResponseIntact: what WriteIdle does when an HTTP/2
// handler returns with bytes still buffered leaves the response as it
// was: a small unflushed response keeps the Content-Length net/http gives
// it, and every body arrives whole.
func TestWriteIdleHTTP2ResponseIntact(t *testing.T) {
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n := 1000
		fmt.Sscan(q.Get("n"), &n)
		if q.Get("cl") != "" {
			w.Header().Set("Content-Length", fmt.Sprint(n))
		}
		if q.Get("flush") != "" {
			_, _ = w.Write([]byte("x"))
			http.NewResponseController(w).Flush()
			n--
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), n))
	}), time.Minute, nil)
	client := h2Client(t)
	base := "https://" + serveH2(t, h, 0, nil) + "/"
	for _, tc := range []struct {
		query string
		size  int
		cl    int64 // the Content-Length the client sees; -1: none
	}{
		{"", 1000, 1000},                     // net/http computes it in its final flush
		{"?cl=1", 1000, 1000},                // the handler's own
		{"?n=5000", 5000, -1},                // headers went out before the handler returned
		{"?flush=1", 1000, -1},               // flushed by the handler
		{"?n=5000&cl=1&flush=1", 5000, 5000}, // all of it
	} {
		resp, err := client.Get(base + tc.query)
		if err != nil {
			t.Fatalf("%s: %v", tc.query, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || len(body) != tc.size || resp.ContentLength != tc.cl || resp.ProtoMajor != 2 {
			t.Errorf("%s: %s, %d bytes (err %v), Content-Length %d; want HTTP/2, %d bytes, Content-Length %d",
				tc.query, resp.Proto, len(body), err, resp.ContentLength, tc.size, tc.cl)
		}
	}
}

// gapHandler writes twice with gap between: two SSE events, each
// flushed, or (unflushed) two 8 KiB writes, which go out without a Flush.
func gapHandler(gap time.Duration, flushed bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		for i := range 2 {
			if i > 0 {
				time.Sleep(gap)
			}
			if !flushed {
				if _, err := w.Write(bytes.Repeat([]byte{byte('0' + i)}, 8<<10)); err != nil {
					return
				}
				continue
			}
			if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil {
				return
			}
			if err := rc.Flush(); err != nil {
				return
			}
		}
	})
}

// TestWriteIdleSSEGap: no deadline is left armed after a write or a
// flush, so a response idle for 2d between writes is not cut (HTTP/1: the
// write after the gap would fail; HTTP/2: the stream's timer would reset
// it).
func TestWriteIdleSSEGap(t *testing.T) {
	const d = 200 * time.Millisecond
	for _, proto := range []string{"h1", "h2"} {
		for _, flushed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/flushed=%v", proto, flushed), func(t *testing.T) {
				t.Parallel()
				var timeouts atomic.Int32
				h := WriteIdle(gapHandler(2*d, flushed), d, func() { timeouts.Add(1) })
				var url string
				client := &http.Client{Timeout: 30 * time.Second}
				if proto == "h1" {
					url = "http://" + serveHTTP(t, h) + "/"
				} else {
					url = "https://" + serveH2(t, h, 0, nil) + "/"
					client = h2Client(t)
				}
				resp, err := client.Get(url)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if want := map[string]int{"h1": 1, "h2": 2}[proto]; resp.ProtoMajor != want {
					t.Fatalf("protocol %s, want HTTP/%d", resp.Proto, want)
				}
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("reading the response: %v (got %d bytes)", err, len(body))
				}
				want := "data: 0\n\ndata: 1\n\n"
				if !flushed {
					want = strings.Repeat("0", 8<<10) + strings.Repeat("1", 8<<10)
				}
				if string(body) != want {
					t.Fatalf("body of %d bytes, want both writes (%d bytes)", len(body), len(want))
				}
				if n := timeouts.Load(); n != 0 {
					t.Fatalf("onTimeout called %d times", n)
				}
			})
		}
	}
}

// TestWriteIdleSlowButSteady: a client reading at 64 KiB/s takes about
// 15s for a 1 MiB response written in one Write, far longer than d, yet
// the response completes: the deadline bounds a stall, not the write. (d
// is 4s, not less: on loopback single 16 KiB pieces waited up to 1.2s at
// this rate, see writePiece.)
func TestWriteIdleSlowButSteady(t *testing.T) {
	t.Parallel()
	const (
		d    = 4 * time.Second
		size = 1 << 20
		rate = 64 << 10 // bytes per second
	)
	var timeouts atomic.Int32
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(size))
		_, _ = w.Write(bytes.Repeat([]byte("x"), size))
	}), d, func() { timeouts.Add(1) })
	addr := serveHTTP(t, h)

	c := dialSmall(t, addr)
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
	br := bufio.NewReaderSize(&rateReader{r: c, rate: rate}, 4<<10)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil || n != size {
		t.Fatalf("read %d bytes, err %v; want %d", n, err, size)
	}
	if n := timeouts.Load(); n != 0 {
		t.Fatalf("onTimeout called %d times", n)
	}
}

// rateReader reads from r at about rate bytes per second, in reads of at
// most 4 KiB.
type rateReader struct {
	r     io.Reader
	rate  int
	start time.Time
	n     int
}

func (r *rateReader) Read(p []byte) (int, error) {
	if r.start.IsZero() {
		r.start = time.Now()
	}
	if due := r.start.Add(time.Duration(r.n) * time.Second / time.Duration(r.rate)); time.Until(due) > 0 {
		time.Sleep(time.Until(due))
	}
	m, err := r.r.Read(p[:min(len(p), 4<<10)])
	r.n += m
	return m, err
}

// TestWriteIdleHijackedConnection: a connection hijacked (a WebSocket)
// after a keep-alive request carries no deadline from WriteIdle: neither
// the final one of the earlier response nor one armed after the handler
// returns. Idle for 2d, it still echoes.
func TestWriteIdleHijackedConnection(t *testing.T) {
	const d = 200 * time.Millisecond
	var timeouts atomic.Int32
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.WriteString(w, "hello")
			return
		}
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		go func() {
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "echo "+line)
		}()
	}), d, func() { timeouts.Add(1) })
	addr := serveHTTP(t, h)

	c := dialSmall(t, addr)
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(resp.Body); string(b) != "hello" {
		t.Fatalf("first response %q", b)
	}
	if _, err := io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err = http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d, want 101", resp.StatusCode)
	}
	time.Sleep(2 * d)
	if _, err := io.WriteString(c, "ping\n"); err != nil {
		t.Fatal(err)
	}
	line, err := br.ReadString('\n')
	if err != nil || line != "echo ping\n" {
		t.Fatalf("echo after an idle of 2d: %q, %v", line, err)
	}
	if n := timeouts.Load(); n != 0 {
		t.Fatalf("onTimeout called %d times", n)
	}
}

// deadlineConn records the write deadlines set on a connection.
type deadlineConn struct {
	net.Conn
	mu  sync.Mutex
	set []time.Time
}

func (c *deadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.set = append(c.set, t)
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

// deadlines returns the deadlines set so far, oldest first.
func (c *deadlineConn) deadlines() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.set...)
}

type deadlineListener struct {
	net.Listener
	conns chan *deadlineConn
}

func (l deadlineListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	dc := &deadlineConn{Conn: c}
	select {
	case l.conns <- dc:
	default:
	}
	return dc, nil
}

// TestWriteIdleFinalFlushDeadline: on HTTP/1 the server's own final flush
// after the handler returns is bounded by a deadline of now+d (which
// net/http then clears).
func TestWriteIdleFinalFlushDeadline(t *testing.T) {
	const d = 30 * time.Second
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}), d, nil)
	ln := deadlineListener{Listener: listenTCP(t), conns: make(chan *deadlineConn, 1)}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	c := dialSmall(t, ln.Addr().String())
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	dc := <-ln.conns
	// The Write arms and clears; then the final flush is armed, and
	// net/http clears it after.
	var dls []time.Time
	waitFor(t, "the deadlines of the request", func() bool { dls = dc.deadlines(); return len(dls) >= 4 })
	final := dls[len(dls)-2]
	if left := time.Until(final); left < d-5*time.Second || left > d {
		t.Fatalf("deadlines %v: the final flush has none of about %v", dls, d)
	}
	if !dls[len(dls)-1].IsZero() {
		t.Fatalf("deadlines %v: not cleared after the request", dls)
	}
}

// notSupportedWriter is a ResponseWriter that cannot set deadlines.
type notSupportedWriter struct {
	*httptest.ResponseRecorder
	sets int
}

func (w *notSupportedWriter) SetWriteDeadline(time.Time) error {
	w.sets++
	return fmt.Errorf("deadline: %w", http.ErrNotSupported)
}

// TestWriteIdleNotSupported: a writer that cannot set deadlines is asked
// once and then left alone for the request; the response is intact.
func TestWriteIdleNotSupported(t *testing.T) {
	var timeouts atomic.Int32
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), 3*writePiece+1))
		w.(http.Flusher).Flush()
		_, _ = io.Copy(w, strings.NewReader("tail"))
	}), time.Second, func() { timeouts.Add(1) })
	w := &notSupportedWriter{ResponseRecorder: httptest.NewRecorder()}
	r := httptest.NewRequest("GET", "/", nil)
	h.ServeHTTP(w, r)
	if want := strings.Repeat("a", 3*writePiece+1) + "tail"; w.Body.String() != want {
		t.Fatalf("body of %d bytes, want %d", w.Body.Len(), len(want))
	}
	if w.sets != 1 {
		t.Fatalf("SetWriteDeadline called %d times, want 1", w.sets)
	}
	if timeouts.Load() != 0 {
		t.Fatal("onTimeout called")
	}
}

// TestWriteIdleDisabled: d <= 0 returns the handler itself.
func TestWriteIdleDisabled(t *testing.T) {
	h := http.NotFoundHandler()
	for _, d := range []time.Duration{0, -time.Second} {
		if got := WriteIdle(h, d, nil); fmt.Sprintf("%p", got) != fmt.Sprintf("%p", h) {
			t.Fatalf("WriteIdle(h, %v) wrapped h", d)
		}
	}
}

// TestWriteIdleUnwrap: http.ResponseController reaches the server's
// writer through the wrapper (EnableFullDuplex is not forwarded).
func TestWriteIdleUnwrap(t *testing.T) {
	errc := make(chan error, 1)
	h := WriteIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		errc <- http.NewResponseController(w).EnableFullDuplex()
	}), time.Second, nil)
	addr := serveHTTP(t, h)
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-errc; errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("EnableFullDuplex through the wrapper: %v", err)
	}
}
