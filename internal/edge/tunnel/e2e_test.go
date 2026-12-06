package tunnel

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func connected(e *testEdge, ids ...string) func() bool {
	return func() bool { return slices.Equal(e.r.Connected(), ids) }
}

// TestEndToEnd runs a real connector against a TLS tunnel listener and an
// httptest origin, and checks requests arrive intact in both directions.
func TestEndToEnd(t *testing.T) {
	const id, secret = "tn_e2e", "s3cret"
	streamNext := make(chan struct{})
	uploadFirst := make(chan struct{})
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/app/echo":
			h := w.Header()
			h.Set("X-Seen-Host", r.Host)
			h.Set("X-Seen-Query", r.URL.RawQuery)
			h.Set("X-Seen-Method", r.Method)
			for _, k := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Custom", "Accept-Encoding"} {
				h.Set("X-Seen-"+k, strings.Join(r.Header.Values(k), "|"))
			}
			h.Set("Trailer", "X-Trailer")
			h.Add("Set-Cookie", "a=1")
			h.Add("Set-Cookie", "b=2")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "hello from origin")
			h.Set("X-Trailer", "done")
		case "/app/sum":
			sum := sha256.New()
			n, err := io.Copy(sum, r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			fmt.Fprintf(w, "%d %x", n, sum.Sum(nil))
		case "/app/stream":
			_, _ = io.WriteString(w, "first;")
			w.(http.Flusher).Flush()
			select {
			case <-streamNext:
			case <-time.After(10 * time.Second):
				return
			}
			_, _ = io.WriteString(w, "second")
		case "/app/upload":
			first := make([]byte, len("chunk1"))
			if _, err := io.ReadFull(r.Body, first); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			close(uploadFirst)
			rest, _ := io.ReadAll(r.Body)
			fmt.Fprintf(w, "%s+%s", first, rest)
		case "/app/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()

	e := startEdge(t, Options{PingInterval: 20 * time.Millisecond}, tun(id, secret))
	startConnector(t, connector.Options{
		Edges: []string{e.addr}, TunnelID: id, Secret: secret, ConnectorID: "c1",
		Service: origin.URL + "/app",
	})
	waitFor(t, "connector to attach", connected(e, id))
	first := e.conns(id)[0]
	if first.connectorID != "c1" || first.version == "" {
		t.Errorf("conn identity = %q/%q", first.connectorID, first.version)
	}

	t.Run("headers and host", func(t *testing.T) {
		req := newRequest(t, http.MethodGet, "http://app.example.test/echo?q=1&r=two", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.7")
		req.Header.Set("X-Forwarded-Host", "app.example.test")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Forwarded", "for=203.0.113.7;proto=https")
		req.Header.Add("X-Custom", "a")
		req.Header.Add("X-Custom", "b")
		req.Header.Set("Accept-Encoding", "gzip")
		res, err := roundTrip(t, e, id, req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusCreated || string(body) != "hello from origin" {
			t.Fatalf("got %d %q", res.StatusCode, body)
		}
		want := map[string]string{
			"X-Seen-Host":              "app.example.test",
			"X-Seen-Query":             "q=1&r=two",
			"X-Seen-Method":            "GET",
			"X-Seen-X-Forwarded-For":   "198.51.100.1, 203.0.113.7",
			"X-Seen-X-Forwarded-Host":  "app.example.test",
			"X-Seen-X-Forwarded-Proto": "https",
			"X-Seen-Forwarded":         "for=203.0.113.7;proto=https",
			"X-Seen-X-Custom":          "a|b",
			"X-Seen-Accept-Encoding":   "gzip",
		}
		for k, v := range want {
			if got := res.Header.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if got := res.Header.Values("Set-Cookie"); !slices.Equal(got, []string{"a=1", "b=2"}) {
			t.Errorf("Set-Cookie = %q", got)
		}
		if got := res.Trailer.Get("X-Trailer"); got != "done" {
			t.Errorf("trailer = %q", got)
		}
	})

	t.Run("large body intact", func(t *testing.T) {
		payload := make([]byte, 3<<20+7)
		_, _ = rand.Read(payload)
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodPost, "http://app.example.test/sum", bytes.NewReader(payload)))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if want := fmt.Sprintf("%d %x", len(payload), sha256.Sum256(payload)); string(body) != want {
			t.Fatalf("got %q, want %q", body, want)
		}
	})

	t.Run("response streams", func(t *testing.T) {
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://app.example.test/stream", nil))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		buf := make([]byte, len("first;"))
		// The origin writes "second" only after we have read "first;": a
		// buffering hop would deadlock here.
		within(t, 5*time.Second, "first chunk", func() {
			if _, err := io.ReadFull(res.Body, buf); err != nil {
				t.Error(err)
			}
		})
		close(streamNext)
		rest, err := io.ReadAll(res.Body)
		if string(buf)+string(rest) != "first;second" || err != nil {
			t.Fatalf("body = %q%q, %v", buf, rest, err)
		}
	})

	t.Run("request streams", func(t *testing.T) {
		pr, pw := io.Pipe()
		type result struct {
			body string
			err  error
		}
		done := make(chan result, 1)
		go func() {
			res, err := roundTrip(t, e, id, newRequest(t, http.MethodPut, "http://app.example.test/upload", pr))
			if err != nil {
				done <- result{err: err}
				return
			}
			b, err := io.ReadAll(res.Body)
			res.Body.Close()
			done <- result{string(b), err}
		}()
		if _, err := io.WriteString(pw, "chunk1"); err != nil {
			t.Fatal(err)
		}
		// The origin sees the first chunk while the body is still open.
		select {
		case <-uploadFirst:
		case <-time.After(5 * time.Second):
			t.Fatal("first chunk did not reach the origin before the body ended")
		}
		_, _ = io.WriteString(pw, "chunk2")
		_ = pw.Close()
		select {
		case r := <-done:
			if r.err != nil || r.body != "chunk1+chunk2" {
				t.Fatalf("got %q, %v", r.body, r.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("upload did not complete")
		}
	})

	t.Run("no body", func(t *testing.T) {
		for _, m := range []string{http.MethodGet, http.MethodHead, http.MethodDelete} {
			res, err := roundTrip(t, e, id, newRequest(t, m, "http://app.example.test/empty", nil))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusNoContent || len(b) != 0 {
				t.Fatalf("%s: %d %q", m, res.StatusCode, b)
			}
		}
	})

	t.Run("upgrade answered 501 at the edge", func(t *testing.T) {
		before := hits.Load()
		req := newRequest(t, http.MethodGet, "http://app.example.test/echo", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		res, err := roundTrip(t, e, id, req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusNotImplemented || !strings.Contains(string(b), "not supported") {
			t.Fatalf("got %d %q", res.StatusCode, b)
		}
		if hits.Load() != before {
			t.Fatal("upgrade request reached the origin")
		}
	})

	// Pings every 20ms kept the one connection alive throughout.
	if cs := e.conns(id); len(cs) != 1 || cs[0] != first {
		t.Fatalf("connection replaced during the test: %v", cs)
	}
}

// TestConcurrentRequestsMultiplex holds many requests open at the origin at
// once: they can only all be in flight together as streams of the single
// tunnel connection.
func TestConcurrentRequestsMultiplex(t *testing.T) {
	const id, secret, n = "tn_mux", "s", 24
	var arrived atomic.Int32
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == n {
			close(release)
		}
		select {
		case <-release:
		case <-time.After(10 * time.Second):
			http.Error(w, "not all requests arrived together", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, r.URL.Query().Get("i"))
	}))
	defer origin.Close()
	e := startEdge(t, Options{}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "connector to attach", connected(e, id))
	only := e.conns(id)
	if len(only) != 1 {
		t.Fatalf("%d connections, want 1", len(only))
	}
	rt, _ := e.r.RoundTripper(id)

	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := rt.RoundTrip(newRequest(t, http.MethodGet, fmt.Sprintf("http://mux.test/?i=%d", i), nil))
			if err != nil {
				errs <- err
				return
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusOK || string(b) != fmt.Sprint(i) {
				errs <- fmt.Errorf("request %d: %d %q", i, res.StatusCode, b)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if cs := e.conns(id); len(cs) != 1 || cs[0] != only[0] {
		t.Fatalf("connections changed: %v", cs)
	}
}

func TestRejectsBadSecretAndUnknownTunnel(t *testing.T) {
	const id, secret = "tn_auth", "right"
	e := startEdge(t, Options{}, tun(id, secret))

	cases := []struct{ name, tunnel, secret string }{
		{"bad secret", id, "wrong"},
		{"secret prefix", id, "righ"},
		{"unknown tunnel", "tn_nope", secret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reply, closed := rawHello(t, e.addr, helloLine(tc.tunnel, tc.secret))
			// Unknown tunnels and wrong secrets are indistinguishable.
			if reply != `{"ok":false,"error":"authentication failed"}` || !closed {
				t.Fatalf("reply %s closed=%v", reply, closed)
			}
		})
	}

	// A real connector with a wrong secret keeps retrying and never attaches.
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: "wrong", Service: "http://127.0.0.1:1"})
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_nope", Secret: secret, Service: "http://127.0.0.1:1"})
	time.Sleep(300 * time.Millisecond) // many backoff rounds at 10-50ms
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("connected: %v", got)
	}

	// The right secret is accepted.
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: "http://127.0.0.1:1"})
	waitFor(t, "connector to attach", connected(e, id))
}

func TestRejectsBeforeFirstUpdate(t *testing.T) {
	e := startEdge(t, Options{}) // no Update yet: fail closed
	reply, closed := rawHello(t, e.addr, helloLine("tn_a", "s"))
	if reply != `{"ok":false,"error":"authentication failed"}` || !closed {
		t.Fatalf("reply %s closed=%v", reply, closed)
	}
	e.r.Update([]edgeconfig.Tunnel{tun("tn_a", "s")})
	reply, _ = rawHello(t, e.addr, helloLine("tn_a", "s"))
	if reply != `{"ok":true}` {
		t.Fatalf("after Update: %s", reply)
	}
}

func TestMaxConnsPerTunnel(t *testing.T) {
	const id, secret = "tn_max", "s"
	e := startEdge(t, Options{MaxConnsPerTunnel: 2}, tun(id, secret))
	attachRaw(t, e, id, secret)
	attachRaw(t, e, id, secret)
	waitFor(t, "two connections", func() bool { return e.connCount(id) == 2 })
	reply, closed := rawHello(t, e.addr, helloLine(id, secret))
	if reply != `{"ok":false,"error":"too many connections for this tunnel"}` || !closed {
		t.Fatalf("reply %s closed=%v", reply, closed)
	}
	// Other tunnels are not affected by this tunnel's limit.
	e.r.Update([]edgeconfig.Tunnel{tun(id, secret), tun("tn_other", "x")})
	if reply, _ := rawHello(t, e.addr, helloLine("tn_other", "x")); reply != `{"ok":true}` {
		t.Fatalf("other tunnel: %s", reply)
	}
}

// TestSecretRotation rotates a tunnel's secret: connections authenticated
// with the old secret leave the request path at once, finish their
// in-flight requests, and close; the old secret is refused afterwards.
func TestSecretRotation(t *testing.T) {
	const id = "tn_rot"
	inHandler := make(chan struct{}, 1)
	hold := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			inHandler <- struct{}{}
			<-hold
			_, _ = io.WriteString(w, "slow done")
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	defer close(hold)

	e := startEdge(t, Options{}, tun(id, "old"))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: "old", Service: origin.URL})
	waitFor(t, "old connector", connected(e, id))
	oldConn := e.conns(id)[0]

	type result struct {
		body string
		err  error
	}
	inflight := make(chan result, 1)
	rt, _ := e.r.RoundTripper(id)
	go func() {
		res, err := rt.RoundTrip(newRequest(t, http.MethodGet, "http://rot.test/slow", nil))
		if err != nil {
			inflight <- result{err: err}
			return
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		inflight <- result{string(b), err}
	}()
	<-inHandler

	e.r.Update([]edgeconfig.Tunnel{tun(id, "new")})
	// Detached synchronously by Update.
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("still connected after rotation: %v", got)
	}
	if _, ok := e.r.RoundTripper(id); ok {
		t.Fatal("RoundTripper still offered after rotation")
	}
	// The in-flight request drains.
	hold <- struct{}{} // not close: the deferred close must not double-close
	select {
	case r := <-inflight:
		if r.err != nil || r.body != "slow done" {
			t.Fatalf("in-flight request: %q, %v", r.body, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request did not finish")
	}
	select {
	case <-oldConn.wc.dead:
	case <-time.After(5 * time.Second):
		t.Fatal("old connection not closed")
	}

	// The old connector keeps retrying with the old secret and is refused.
	time.Sleep(200 * time.Millisecond)
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("old secret reattached: %v", got)
	}
	if reply, _ := rawHello(t, e.addr, helloLine(id, "old")); reply != `{"ok":false,"error":"authentication failed"}` {
		t.Fatalf("old secret: %s", reply)
	}
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: "new", Service: origin.URL})
	waitFor(t, "new connector", connected(e, id))
	if code, body := get(t, e, id, "http://rot.test/"); code != 200 || body != "ok" {
		t.Fatalf("after rotation: %d %q", code, body)
	}
}

func TestUpdateRemovesTunnelAndKeepsOthers(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	e := startEdge(t, Options{}, tun("tn_a", "a"), tun("tn_b", "b"))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_a", Secret: "a", Service: origin.URL})
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: "tn_b", Secret: "b", Service: origin.URL})
	waitFor(t, "both connectors", connected(e, "tn_a", "tn_b"))
	a, b := e.conns("tn_a")[0], e.conns("tn_b")[0]

	// Re-applying the same tunnels (another snapshot) changes nothing.
	e.r.Update([]edgeconfig.Tunnel{tun("tn_b", "b"), tun("tn_a", "a"), tun("tn_c", "c")})
	time.Sleep(50 * time.Millisecond)
	if e.conns("tn_a")[0] != a || e.conns("tn_b")[0] != b {
		t.Fatal("unchanged tunnels lost their connections")
	}

	e.r.Update([]edgeconfig.Tunnel{tun("tn_b", "b")})
	if got := e.r.Connected(); !slices.Equal(got, []string{"tn_b"}) {
		t.Fatalf("Connected = %v", got)
	}
	select {
	case <-a.wc.dead:
	case <-time.After(5 * time.Second):
		t.Fatal("removed tunnel's connection not closed")
	}
	if e.conns("tn_b")[0] != b {
		t.Fatal("other tunnel's connection replaced")
	}
	if code, _ := get(t, e, "tn_b", "http://b.test/"); code != 200 {
		t.Fatalf("tn_b: %d", code)
	}
}

func TestConnectorReconnectsAfterEdgeRestart(t *testing.T) {
	const id, secret = "tn_restart", "s"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	e1 := startEdge(t, Options{}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e1.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "first attach", connected(e1, id))

	if err := e1.r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-e1.serve; !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve = %v, want ErrClosed", err)
	}
	time.Sleep(100 * time.Millisecond) // the connector sees refused dials meanwhile

	e2 := startEdgeWith(t, e1.addr, Options{}, nil, tun(id, secret))
	waitFor(t, "reattach to the restarted edge", connected(e2, id))
	if code, body := get(t, e2, id, "http://restart.test/"); code != 200 || body != "ok" {
		t.Fatalf("%d %q", code, body)
	}
}

func TestConnectorAttachesToAllEdges(t *testing.T) {
	const id, secret = "tn_two", "s"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok "+r.Host)
	}))
	defer origin.Close()
	e1 := startEdge(t, Options{}, tun(id, secret))
	e2 := startEdge(t, Options{}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e1.addr, e2.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "edge 1", connected(e1, id))
	waitFor(t, "edge 2", connected(e2, id))
	for i, e := range []*testEdge{e1, e2} {
		host := fmt.Sprintf("e%d.test", i+1)
		if code, body := get(t, e, id, "http://"+host+"/"); code != 200 || body != "ok "+host {
			t.Fatalf("edge %d: %d %q", i+1, code, body)
		}
	}
	// Losing one edge leaves the other serving.
	_ = e1.r.Close()
	if code, _ := get(t, e2, id, "http://e2.test/"); code != 200 {
		t.Fatalf("edge 2 after edge 1 closed: %d", code)
	}
}

// TestRetiresUnusableConnection makes the only connection refuse new
// streams (as after stream-ID exhaustion): the edge retires it and the
// connector reconnects, instead of the tunnel staying dead.
func TestRetiresUnusableConnection(t *testing.T) {
	const id, secret = "tn_retire", "s"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	e := startEdge(t, Options{PingInterval: 20 * time.Millisecond}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "attach", connected(e, id))
	old := e.conns(id)[0]
	old.cc.SetDoNotReuse()
	if _, ok := e.r.RoundTripper(id); ok {
		t.Fatal("RoundTripper offered an unusable connection")
	}
	waitFor(t, "a replacement connection", func() bool {
		cs := e.conns(id)
		return len(cs) == 1 && cs[0] != old
	})
	select {
	case <-old.wc.dead:
	case <-time.After(5 * time.Second):
		t.Fatal("unusable connection not closed")
	}
	if code, _ := get(t, e, id, "http://retire.test/"); code != 200 {
		t.Fatalf("after retire: %d", code)
	}
}

func TestRoundTripperNotConnected(t *testing.T) {
	const id, secret = "tn_nc", "s"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	e := startEdge(t, Options{}, tun(id, secret))
	if rt, ok := e.r.RoundTripper(id); ok || rt != nil {
		t.Fatal("RoundTripper for a tunnel without connections")
	}
	if _, ok := e.r.RoundTripper("tn_unknown"); ok {
		t.Fatal("RoundTripper for an unknown tunnel")
	}
	c := startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "attach", connected(e, id))
	rt, _ := e.r.RoundTripper(id) // kept across requests, like the proxy may
	c.stop(t)
	waitFor(t, "detach", connected(e))

	body := &closeRecorder{Reader: strings.NewReader("x")}
	req := newRequest(t, http.MethodPost, "http://nc.test/", body)
	_, err := rt.RoundTrip(req)
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "dial" || !errors.Is(err, ErrNotConnected) {
		t.Fatalf("err = %#v, want a dial OpError wrapping ErrNotConnected", err)
	}
	if !body.closed.Load() {
		t.Fatal("request body not closed")
	}
}

type closeRecorder struct {
	io.Reader
	closed atomic.Bool
}

func (c *closeRecorder) Close() error { c.closed.Store(true); return nil }

func TestResponseHeaderTimeout(t *testing.T) {
	const id, secret = "tn_slow", "s"
	block := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			select {
			case <-block:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	defer close(block) // before origin.Close, which waits for handlers
	e := startEdgeWith(t, "127.0.0.1:0", Options{}, func(r *Registry) { r.headerTimeout = 150 * time.Millisecond }, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "attach", connected(e, id))

	start := time.Now()
	_, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://slow.test/hang", nil))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want a timeout", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("timeout took %v", d)
	}
	// The connection is fine for the next request.
	if code, body := get(t, e, id, "http://slow.test/"); code != 200 || body != "ok" {
		t.Fatalf("%d %q", code, body)
	}
}

// TestCloseLeaksNothing closes a registry with a live connector, an
// in-progress handshake and a pending request; everything ends promptly
// and no goroutine survives.
func TestCloseLeaksNothing(t *testing.T) {
	const id, secret = "tn_close", "s"
	block := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer origin.Close()
	defer close(block) // before origin.Close, which waits for handlers
	e := startEdge(t, Options{HandshakeTimeout: time.Minute}, tun(id, secret))
	c := startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "attach", connected(e, id))

	silent, err := net.Dial("tcp", e.addr) // a handshake that never progresses
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	pending := make(chan error, 1)
	go func() {
		res, err := roundTrip(t, e, id, newRequest(t, http.MethodGet, "http://close.test/", nil))
		if err == nil {
			_, err = io.ReadAll(res.Body)
			res.Body.Close()
		}
		pending <- err
	}()
	time.Sleep(100 * time.Millisecond)

	within(t, 3*time.Second, "Close", func() { _ = e.r.Close() })
	if err := <-e.serve; !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve = %v", err)
	}
	select {
	case err := <-pending:
		if err == nil {
			t.Fatal("pending request succeeded after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending request not failed by Close")
	}
	if got := e.r.Connected(); len(got) != 0 {
		t.Fatalf("Connected after Close: %v", got)
	}
	if _, ok := e.r.RoundTripper(id); ok {
		t.Fatal("RoundTripper after Close")
	}
	// The silent handshake was aborted.
	_ = silent.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("silent client not disconnected: %v", err)
	}

	// Close is idempotent; Update and Serve after Close are harmless.
	_ = e.r.Close()
	e.r.Update([]edgeconfig.Tunnel{tun(id, secret)})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.r.Serve(ln); !errors.Is(err, ErrClosed) {
		t.Fatalf("Serve after Close = %v", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Fatal("Serve after Close left the listener open")
	}

	c.stop(t)
	if leaks := waitForLeaks(3 * time.Second); leaks != "" {
		t.Fatalf("goroutines left after Close:\n%s", leaks)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// TestConnectionCloseRequestKeepsTunnel: a request asking to close "its"
// connection must not retire the shared tunnel connection (x/net/http2
// would mark the whole ClientConn not reusable).
func TestConnectionCloseRequestKeepsTunnel(t *testing.T) {
	const id, secret = "tn_cclose", "s"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok"+r.Header.Get("X-Hop")+r.Header.Get("Connection"))
	}))
	defer origin.Close()
	e := startEdge(t, Options{}, tun(id, secret))
	startConnector(t, connector.Options{Edges: []string{e.addr}, TunnelID: id, Secret: secret, Service: origin.URL})
	waitFor(t, "attach", connected(e, id))
	only := e.conns(id)[0]

	for _, mk := range []func() *http.Request{
		func() *http.Request {
			r := newRequest(t, http.MethodGet, "http://cc.test/", nil)
			r.Close = true
			return r
		},
		func() *http.Request {
			r := newRequest(t, http.MethodGet, "http://cc.test/", nil)
			r.Header.Set("Connection", "close")
			return r
		},
		func() *http.Request {
			r := newRequest(t, http.MethodGet, "http://cc.test/", nil)
			r.Header.Add("Connection", "keep-alive, X-Hop")
			r.Header.Add("Connection", "close")
			r.Header.Set("X-Hop", "hop-by-hop")
			return r
		},
	} {
		req := mk()
		before := req.Header.Clone()
		res, err := roundTrip(t, e, id, req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if string(b) != "ok" {
			t.Fatalf("origin saw hop-by-hop headers: %q", b)
		}
		if len(req.Header) != len(before) || req.Header.Get("Connection") != before.Get("Connection") {
			t.Fatal("caller's request modified")
		}
		if !only.cc.CanTakeNewRequest() {
			t.Fatal("tunnel connection marked not reusable by one request")
		}
	}
	time.Sleep(50 * time.Millisecond)
	if cs := e.conns(id); len(cs) != 1 || cs[0] != only {
		t.Fatal("tunnel connection replaced")
	}
}
