package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// ErrNotConnected means a tunnel has no usable connector connection. It is
// returned wrapped in a *net.OpError with Op "dial", because nothing was sent:
// the proxy treats it like a failed dial (502, retryable on another origin).
var ErrNotConnected = errors.New("tunnel: no connector connection available")

// maxAttempts bounds how many connections one request may try when a
// connection refuses it before processing (GOAWAY race, closed meanwhile).
const maxAttempts = 3

// RoundTripper returns the round tripper of a connected tunnel, for
// proxy.Options.Tunnels. It reports false when the tunnel has no connection
// that can take a new request. Each RoundTrip picks a connection afresh
// (round robin over usable connections, preferring ones with a free stream
// slot), so the result may be kept across requests.
func (r *Registry) RoundTripper(tunnelID string) (http.RoundTripper, bool) {
	p := r.pool(tunnelID)
	if p == nil {
		return nil, false
	}
	for _, c := range p.conns {
		if c.cc.CanTakeNewRequest() {
			return &tunnelTransport{r: r, id: tunnelID}, true
		}
	}
	return nil, false
}

type tunnelTransport struct {
	r  *Registry
	id string
}

func (t *tunnelTransport) RoundTrip(req *http.Request) (res *http.Response, err error) {
	defer func() {
		if p := recover(); p != nil {
			t.r.log.Error("tunnel round trip panicked", "tunnel", t.id, "panic", fmt.Sprint(p))
			res, err = nil, errors.New("tunnel: internal error")
		}
	}()
	if req.Header.Get("Upgrade") != "" {
		closeBody(req)
		return upgradeNotSupported(req), nil
	}
	req = withoutConnClose(req)
	bodyless := req.Body == nil || req.Body == http.NoBody
	var tried []*conn
	for attempt := 0; attempt < maxAttempts; attempt++ {
		c := t.r.pick(t.id, tried)
		if c == nil {
			break
		}
		tried = append(tried, c)
		res, err = t.r.roundTrip(c, req)
		if err == nil || !bodyless || !unprocessed(err) || req.Context().Err() != nil {
			return res, err
		}
		t.r.log.Debug("tunnel stream refused; trying another connection", "tunnel", t.id, "conn", c.id, "error", err.Error())
	}
	if len(tried) == 0 {
		closeBody(req)
		err = ErrNotConnected
	}
	// Nothing reached the connector: report it like a failed dial.
	return nil, &net.OpError{Op: "dial", Net: "tunnel", Err: err}
}

// withoutConnClose drops a request's wish to close its connection
// (req.Close, "Connection: close"). Over a tunnel the connection is shared
// by every request of the tunnel, and net/http's HTTP/2 client would mark
// it not reusable, retiring it for everyone. HTTP/2 carries no Connection
// header anyway; like any hop-by-hop proxy, the headers it names are
// dropped with it (RFC 9110 §7.6.1). The caller's request is not modified.
func withoutConnClose(req *http.Request) *http.Request {
	if !req.Close && len(req.Header["Connection"]) == 0 {
		return req
	}
	r := *req
	r.Close = false
	r.Header = req.Header.Clone()
	for _, v := range r.Header["Connection"] {
		for _, tok := range strings.Split(v, ",") {
			if tok = textproto.TrimString(tok); tok != "" {
				r.Header.Del(tok)
			}
		}
	}
	r.Header.Del("Connection")
	return &r
}

// pick chooses a connection of the tunnel by round robin, skipping exclude
// and connections that cannot take new requests (closed, GOAWAY). It prefers
// connections with a free stream slot and otherwise queues on the first
// usable one.
func (r *Registry) pick(tunnelID string, exclude []*conn) *conn {
	p := r.pool(tunnelID)
	if p == nil || len(p.conns) == 0 {
		return nil
	}
	n := uint64(len(p.conns))
	start := p.next.Add(1) - 1
	var fallback *conn
	for i := uint64(0); i < n; i++ {
		c := p.conns[(start+i)%n]
		if slices.Contains(exclude, c) || !c.cc.CanTakeNewRequest() {
			continue
		}
		if c.hasCapacity() {
			return c
		}
		if fallback == nil {
			fallback = c
		}
	}
	return fallback
}

// roundTrip sends req on c, bounding the wait for response headers. The
// response body is not bounded (streaming).
func (r *Registry) roundTrip(c *conn, req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	timer := time.AfterFunc(r.headerTimeout, cancel)
	res, err := c.cc.RoundTrip(req.WithContext(ctx))
	if !timer.Stop() { // the header timeout fired
		cancel()
		if err == nil {
			_ = res.Body.Close()
		}
		return nil, errHeaderTimeout
	}
	if err != nil {
		cancel()
		return nil, err
	}
	if res.Body == nil || res.Body == http.NoBody {
		cancel()
		return res, nil
	}
	res.Body = &cancelOnClose{ReadCloser: res.Body, cancel: cancel}
	return res, nil
}

// cancelOnClose releases the request context when the body is closed.
type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnClose) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// timeoutError satisfies net.Error so the proxy classifies it as a timeout
// (504).
type timeoutError struct{}

func (timeoutError) Error() string   { return "tunnel: timeout awaiting response headers" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

var errHeaderTimeout net.Error = timeoutError{}

// unprocessed reports whether err guarantees the connector never processed
// the request, so it may be retried on another connection (RFC 9113 §8.7).
// It mirrors the HTTP/2 client's canRetryError. net/http exports none of
// those errors: the connection-level ones are matched by message (a test
// pins them, TestUnprocessedPinsNetHTTPErrors), and a stream error such as
// REFUSED_STREAM is net/http's internal StreamError, whose As method
// converts it into golang.org/x/net/http2.StreamError (not deprecated; the
// only exported type carrying the code).
func unprocessed(err error) bool {
	var se http2.StreamError
	if errors.As(err, &se) {
		return se.Code == http2.ErrCodeRefusedStream
	}
	switch err.Error() {
	case "http2: client conn not usable",
		"http2: client conn could not be established",
		"http2: Transport received Server's graceful shutdown GOAWAY":
		return true
	}
	return false
}

const upgradeBody = "protocol upgrades (websocket) are not supported through tunnels\n"

// upgradeNotSupported answers an upgrade request with 501. It is a response,
// not an error, so a visitor cannot make the tunnel origin look unhealthy.
func upgradeNotSupported(req *http.Request) *http.Response {
	return &http.Response{
		Status:     "501 Not Implemented",
		StatusCode: http.StatusNotImplemented,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type":   {"text/plain; charset=utf-8"},
			"Content-Length": {strconv.Itoa(len(upgradeBody))},
		},
		ContentLength: int64(len(upgradeBody)),
		Body:          io.NopCloser(strings.NewReader(upgradeBody)),
		Request:       req,
	}
}

func closeBody(req *http.Request) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
}
