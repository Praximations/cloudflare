package tunnel

// Tests pinning the edge's own PING on every tunnel connection: net/http's
// HTTP/2 health check pings only after read silence, which a connector that
// keeps sending never shows.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// TestClientConnPing pins clientConn.Ping (net/http's ":ping" request): the
// PING reaches the connector and Ping returns once it is acknowledged, also
// while the connection is at its concurrency limit (no stream slot needed),
// and an unanswered PING ends at the context deadline.
func TestClientConnPing(t *testing.T) {
	r := NewRegistry(Options{Logger: quietLogger()})
	t.Cleanup(func() { _ = r.Close() })
	a, b := tcpPair(t)
	cc, err := r.newClientConn(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	p := newH2Peer(t, b, nil, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 1})
	p.waitAcked(t)

	ping := func(d time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		defer cancel()
		return cc.Ping(ctx)
	}
	if err := ping(5 * time.Second); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if n := p.pings.Load(); n != 1 {
		t.Fatalf("connector received %d PINGs, want 1", n)
	}

	// Fill the connection's only stream slot.
	done := make(chan error, 1)
	go func() { done <- getOn(cc) }()
	sid := p.nextStream(t)
	if n := cc.cc.Available(); n != 0 {
		t.Fatalf("Available = %d on a full connection", n)
	}
	if err := ping(5 * time.Second); err != nil {
		t.Fatalf("ping on a full connection: %v", err)
	}
	if n := p.pings.Load(); n != 2 {
		t.Fatalf("connector received %d PINGs, want 2", n)
	}

	p.mute.Store(true)
	start := time.Now()
	if err := ping(200 * time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unanswered ping: err = %v, want context.DeadlineExceeded", err)
	}
	if d := time.Since(start); d < 150*time.Millisecond {
		t.Fatalf("unanswered ping returned after %v, before its deadline", d)
	}

	p.respond(sid, http.StatusOK, "")
	if err := <-done; err != nil {
		t.Fatalf("request: %v", err)
	}
}

// TestDeafConnectorDetectedWhileStreaming: a connector that keeps sending (a
// streaming response) but no longer answers anything the edge sends, PINGs
// or new requests (e.g. a relay that lost the edge-to-connector direction),
// is removed within PingInterval + ping timeout, as with the x/net/http2
// code. A ping sent only after read silence would never fire on it.
func TestDeafConnectorDetectedWhileStreaming(t *testing.T) {
	const id, secret = "tn_deaf", "s"
	const interval, timeout = 100 * time.Millisecond, 300 * time.Millisecond
	var logs lockedBuffer
	e := startEdgeWith(t, "127.0.0.1:0", Options{
		PingInterval: interval,
		Logger:       slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	}, func(r *Registry) { r.pingTimeout = timeout }, tun(id, secret))

	stop := make(chan struct{})
	var streaming sync.WaitGroup
	p := newH2Peer(t, attachRaw(t, e, id, secret), func(p *h2Peer, sid uint32) {
		if p.mute.Load() {
			return // deaf: a new request is never answered
		}
		p.wmu.Lock()
		p.hbuf.Reset()
		_ = p.enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = p.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: sid, BlockFragment: p.hbuf.Bytes(), EndHeaders: true})
		p.wmu.Unlock()
		streaming.Add(1)
		go func() { // server-sent events: a DATA frame every 20ms, forever
			defer streaming.Done()
			tk := time.NewTicker(20 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-stop:
					return
				case <-p.done:
					return
				case <-tk.C:
				}
				var err error
				p.write(func(fr *http2.Framer) error {
					err = fr.WriteData(sid, false, []byte("data: tick\n\n"))
					return err
				})
				if err != nil {
					return
				}
			}
		}()
	})
	t.Cleanup(func() { close(stop); streaming.Wait() })
	waitFor(t, "connection", func() bool { return e.connCount(id) == 1 })

	res, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://s.test/events", nil))
	if err != nil {
		t.Fatal(err)
	}
	bodyDone := make(chan struct{})
	go func() {
		defer close(bodyDone)
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}()
	time.Sleep(4 * interval)
	if e.connCount(id) != 1 {
		t.Fatal("a connection answering pings was removed")
	}

	before := p.pings.Load()
	p.mute.Store(true)
	deaf := time.Now()
	bound := interval + timeout + time.Second // slack for loaded test machines
	for e.connCount(id) != 0 && time.Since(deaf) < bound+time.Second {
		time.Sleep(5 * time.Millisecond)
	}
	took := time.Since(deaf)
	if e.connCount(id) != 0 || took > bound {
		t.Fatalf("deaf but streaming connection still attached %v after it stopped answering, want removal within %v (PINGs sent meanwhile: %d)",
			took.Round(time.Millisecond), bound, p.pings.Load()-before)
	}
	if p.pings.Load() == before {
		t.Error("connection removed without a PING")
	}
	waitFor(t, "the detach log", func() bool { return strings.Contains(logs.String(), "tunnel connector detached") })
	if !strings.Contains(logs.String(), `reason="ping failed`) {
		t.Errorf("detach reason is not a ping failure:\n%s", logs.String())
	}
	select {
	case <-bodyDone: // the streaming response ended with the connection
	case <-time.After(5 * time.Second):
		t.Fatal("the response body of the removed connection did not end")
	}
}
