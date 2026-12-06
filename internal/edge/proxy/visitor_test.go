package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// readingOrigin reads the whole request body before answering, so a broken
// visitor body makes the round trip fail.
func readingOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "got %d bytes", len(b))
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Start()
	t.Cleanup(s.Close)
	return s
}

// sendRaw writes raw to the edge, optionally half-closes the connection, and
// returns the response or the error reading one.
func sendRaw(t *testing.T, addr, raw string, halfClose bool) (*http.Response, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatal(err)
	}
	if halfClose {
		_ = conn.(*net.TCPConn).CloseWrite()
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

// A visitor that breaks its own request body (disconnects mid-body, sends
// malformed chunked encoding) must not make the origin look unhealthy, nor
// be answered as an origin failure: the request is aborted and reported as
// client_closed.
func TestVisitorBodyFailureIsNotTheOrigins(t *testing.T) {
	origin := readingOrigin(t)
	// The tunnel round tripper reads the body like x/net/http2 does and
	// fails with the body's error.
	tunnelRT := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Body != nil {
			if _, err := io.ReadAll(r.Body); err != nil {
				return nil, fmt.Errorf("http2: stream aborted: %w", err)
			}
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	})
	tunnels := func(string) (http.RoundTripper, bool) { return tunnelRT, true }

	bodies := []struct {
		name      string
		raw       string
		halfClose bool
	}{
		{"truncated", "POST /up HTTP/1.1\r\nHost: %s\r\nContent-Length: 100\r\n\r\n0123456789", true},
		{"malformed chunks", "POST /up HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nnot a chunk\r\n", false},
	}
	for _, kind := range []string{"origin", "tunnel"} {
		for _, b := range bodies {
			t.Run(kind+"/"+b.name, func(t *testing.T) {
				o := originAt(t, "a", origin.URL)
				if kind == "tunnel" {
					o = edgeconfig.Origin{Name: "a", Address: "tunnel:t1"}
				}
				cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", o))
				pv := newFakePassive()
				var c completions
				rt := newRT(Options{Passive: pv, Tunnels: tunnels, OnComplete: c.hook})
				v := mustBuild(t, rt, cfg)
				edge := newEdge(t, v)

				resp, err := sendRaw(t, edge.Listener.Addr().String(), fmt.Sprintf(b.raw, "www.example.com"), b.halfClose)
				if err == nil {
					t.Fatalf("got a response to a broken request: %d %q", resp.StatusCode, resp.Header.Get("X-Edge-Error"))
				}
				got := c.waitFor(t, 1)[0]
				if got.status != statusClientClosed || got.info.EdgeError != reqctx.ErrClientClosed || got.info.OriginKey != "p1/a" {
					t.Fatalf("completion %d %q %q", got.status, got.info.EdgeError, got.info.OriginKey)
				}
				if recs := pv.records(); len(recs) != 0 {
					t.Fatalf("visitor failure recorded against the origin: %v", recs)
				}
				if s := v.Stats(); s.Requests != 1 || s.Errors5xx != 0 || s.EdgeResponses != 0 || s.Panics != 0 {
					t.Fatalf("stats %+v", s)
				}
				if n := rt.counter("p1/a").Load(); n != 0 {
					t.Fatalf("in-flight %d after the request", n)
				}

				// A complete body still goes through and counts as a success.
				r := do(t, plainClient, http.MethodPost, edge.URL+"/up", "www.example.com", nil, strings.NewReader("0123456789"))
				if r.status != 200 {
					t.Fatalf("complete body: %d %q", r.status, r.header.Get("X-Edge-Error"))
				}
				if kind == "origin" && r.body != "got 10 bytes" {
					t.Fatalf("origin saw %q", r.body)
				}
				if recs := pv.records(); len(recs) != 1 || !recs[0].ok {
					t.Fatalf("passive records %v", recs)
				}
			})
		}
	}
}

// An origin failure while the visitor's body is being sent is still the
// origin's: the transport closing the body is not a visitor failure.
func TestOriginFailureDuringUploadIsTheOrigins(t *testing.T) {
	failing := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		buf := make([]byte, 4)
		_, _ = io.ReadFull(r.Body, buf)
		_ = r.Body.Close()
		if _, err := r.Body.Read(buf); err == nil {
			return nil, errors.New("read after close succeeded")
		}
		return nil, errors.New("connection reset by origin")
	})
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", edgeconfig.Origin{Name: "a", Address: "tunnel:t1"}))
	pv := newFakePassive()
	edge := newEdge(t, mustBuild(t, newRT(Options{Passive: pv, Tunnels: func(string) (http.RoundTripper, bool) { return failing, true }}), cfg))
	r := do(t, plainClient, http.MethodPost, edge.URL+"/", "www.example.com", nil, strings.NewReader(strings.Repeat("x", 1000)))
	if r.status != 502 || r.header.Get("X-Edge-Error") != "origin_unreachable" {
		t.Fatalf("status %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	if recs := pv.records(); len(recs) != 1 || recs[0].ok {
		t.Fatalf("passive records %v", recs)
	}
}

func TestVisitorBodyRead(t *testing.T) {
	st := &attempt{}
	b := &visitorBody{ReadCloser: io.NopCloser(strings.NewReader("ab")), st: st}
	if got, err := io.ReadAll(b); err != nil || string(got) != "ab" || st.bodyFailed.Load() {
		t.Fatalf("read %q %v failed=%v", got, err, st.bodyFailed.Load())
	}
	b = &visitorBody{ReadCloser: io.NopCloser(errReader{http.ErrBodyReadAfterClose}), st: st}
	_, _ = b.Read(make([]byte, 1))
	b = &visitorBody{ReadCloser: io.NopCloser(errReader{io.ErrUnexpectedEOF}), st: st}
	_ = b.Close()
	_, _ = b.Read(make([]byte, 1))
	if st.bodyFailed.Load() {
		t.Fatal("reads after Close count as visitor failures")
	}
	b = &visitorBody{ReadCloser: io.NopCloser(errReader{io.ErrUnexpectedEOF}), st: st}
	_, _ = b.Read(make([]byte, 1))
	if !st.bodyFailed.Load() {
		t.Fatal("a failed read is not recorded")
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

// When ReverseProxy aborts a response (the origin died mid-body), the
// origin's in-flight count is still released.
func TestInflightReleasedOnAbortedResponse(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = brw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
		_ = brw.Flush()
	}))
	t.Cleanup(origin.Close)
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "least_requests", originAt(t, "a", origin.URL)))
	var c completions
	rt := newRT(Options{OnComplete: c.hook})
	edge := newEdge(t, mustBuild(t, rt, cfg))

	req, _ := http.NewRequest(http.MethodGet, edge.URL+"/", nil)
	req.Host = "www.example.com"
	resp, err := plainClient.Do(req)
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("a truncated response was relayed as complete")
	}
	got := c.waitFor(t, 1)[0]
	if got.status != 200 || got.bytes != int64(len("short")) {
		t.Fatalf("completion %d, %d bytes", got.status, got.bytes)
	}
	if n := rt.counter("p1/a").Load(); n != 0 {
		t.Fatalf("in-flight %d after an aborted response", n)
	}
}
