package configsync

import "net/http"

// Whoever answers a request on the control link, a control plane or
// someone in its place, chooses the status line, the headers and the body
// of the answer. The limits here bound what an answer can make an edge
// hold beside a body, and what it can make the edge write to its log. Lines
// that net/http writes itself have no such limit, so cmd/platform logs them
// at debug level only.

// LimitTransport sets limits on t, the transport of requests to a control
// plane, where its owner left net/http's defaults: 64 KiB of response
// headers instead of 10 MiB, and HTTP/2 frames of 16 KiB instead of 1 MiB
// (an error quotes a whole GOAWAY frame, escaped). A control plane sends
// less than 1 KiB of headers; the rest is room for what proxies add. Call
// it before t is used.
func LimitTransport(t *http.Transport) {
	if t.MaxResponseHeaderBytes == 0 {
		t.MaxResponseHeaderBytes = 64 << 10
	}
	if t.HTTP2 == nil {
		t.HTTP2 = &http.HTTP2Config{}
	}
	if t.HTTP2.MaxReadFrameSize == 0 {
		t.HTTP2.MaxReadFrameSize = 16 << 10
	}
}

// maxErrorText bounds what the text of an error made by net/http,
// crypto/tls or encoding/json adds to a message, in bytes.
const maxErrorText = 2 << 10

// clipError returns err with its text cut to maxErrorText bytes: errors
// about an answer can quote as much of it as was received, escaped.
// errors.Is and errors.As see err and what it wraps.
func clipError(err error) error {
	s := err.Error()
	if len(s) <= maxErrorText {
		return err
	}
	return &clippedError{text: clipText(s, maxErrorText), err: err}
}

type clippedError struct {
	text string
	err  error
}

func (e *clippedError) Error() string { return e.text }

func (e *clippedError) Unwrap() error { return e.err }
