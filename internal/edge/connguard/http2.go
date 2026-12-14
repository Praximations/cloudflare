package connguard

import (
	"net/http"
	"strings"
	"time"
)

// HTTP/2 settings of the visitor servers (HTTP2Config).
const (
	// DefaultHTTP2MaxStreams is the default cap on a connection's
	// concurrent streams, so on its concurrent handlers (Go's own default
	// is 250).
	DefaultHTTP2MaxStreams = 100
	// MaxHTTP2MaxStreams is the largest cap accepted.
	MaxHTTP2MaxStreams = 1000
	// HTTP2SendPingTimeout: a connection that sent no frame for this long
	// is pinged.
	HTTP2SendPingTimeout = 60 * time.Second
	// HTTP2PingTimeout: a ping unanswered for this long closes the
	// connection.
	HTTP2PingTimeout = 15 * time.Second
	// HTTP2WriteByteTimeout: a connection to which no byte could be
	// written for this long, with data waiting, is closed.
	HTTP2WriteByteTimeout = 30 * time.Second
)

// HTTP2Config returns the HTTP/2 settings of a visitor server: at most
// maxStreams concurrent streams per connection (DefaultHTTP2MaxStreams if
// maxStreams <= 0, at most MaxHTTP2MaxStreams), a ping after
// HTTP2SendPingTimeout of silence that must be answered within
// HTTP2PingTimeout, a connection closed when it accepts no byte for
// HTTP2WriteByteTimeout, and onError (if set) told the type of each
// HTTP/2 protocol error, mapped to HTTP2ErrorType.
func HTTP2Config(maxStreams int, onError func(errType string)) *http.HTTP2Config {
	if maxStreams <= 0 {
		maxStreams = DefaultHTTP2MaxStreams
	}
	c := &http.HTTP2Config{
		MaxConcurrentStreams: min(maxStreams, MaxHTTP2MaxStreams),
		SendPingTimeout:      HTTP2SendPingTimeout,
		PingTimeout:          HTTP2PingTimeout,
		WriteByteTimeout:     HTTP2WriteByteTimeout,
	}
	if onError != nil {
		c.CountError = func(t string) { safe(func() { onError(HTTP2ErrorType(t)) }) }
	}
	return c
}

// HTTP/2 error types HTTP2ErrorType keeps (net/http's names, Go 1.27:
// the literal countError names of net/http/internal/http2 and the
// InvalidReason values of net/http/internal/httpcommon, "bad_path" and
// "userinfo_in_authority"). Every malformed frame (frame_*) is "frame";
// anything else is "other". TestHTTP2ErrorTypesMatchNetHTTP checks them
// against the toolchain's source.
var http2ErrorTypes = map[string]bool{
	"ack_mystery": true, "bad_connect": true, "bad_flow": true, "bad_path": true,
	"bad_path_method": true, "closed": true, "data_flow": true, "data_on_idle": true,
	"dup_trailers": true, "first_settings": true, "flow_on_data_length": true, "headers_even": true,
	"headers_half_closed": true, "over_max_streams": true, "over_max_streams_race": true, "ping_on_stream": true,
	"priority": true, "push_promise": true, "reset_idle_stream": true, "send_too_much": true,
	"setting_win_size": true, "settings_big_or_dups": true, "stream_idle": true, "stream_went_down": true,
	"too_many_early_resets": true, "trailers_bogus": true, "trailers_not_ended": true, "trailers_pseudo": true,
	// Counted since Go 1.26 (userinfo in :authority) and Go 1.27 (the
	// rest): request smuggling shapes (a Content-Length on a stream
	// without a body, two different ones), a trailer flood and a bad
	// PRIORITY_UPDATE.
	"bodyless_content_length": true, "duplicate_content_length": true, "trailers_too_large": true,
	"unparsable_priority_update": true, "userinfo_in_authority": true,
}

// Labels of HTTP2ErrorType besides the names of http2ErrorTypes.
const (
	http2ErrorFrame = "frame"
	http2ErrorOther = "other"
)

// MaxHTTP2ErrorTypes bounds the values HTTP2ErrorType returns (a metric
// label set): the 33 names of http2ErrorTypes, "frame" and "other", and
// room for a few names a later toolchain adds.
const MaxHTTP2ErrorTypes = 40

// HTTP2ErrorType maps an http.HTTP2Config.CountError type
// ("conn_PROTOCOL_ERROR_frame_ping_length",
// "stream_ENHANCE_YOUR_CALM_too_many_early_resets") to a bounded label:
// its name if known (too_many_early_resets: a reset flood), "frame" for a
// malformed frame, else "other". At most MaxHTTP2ErrorTypes values.
func HTTP2ErrorType(t string) string {
	if http2ErrorTypes[t] {
		return t
	}
	name := t
	if rest, ok := strings.CutPrefix(t, "conn_"); ok {
		name = rest
	} else if rest, ok := strings.CutPrefix(t, "stream_"); ok {
		name = rest
	}
	// Skip the error code: upper-case words or a number ("PROTOCOL_ERROR",
	// "HTTP_1_1_REQUIRED", "13"); the name is lower case.
	for name != "" && !isLower(name[0]) {
		i := strings.IndexByte(name, '_')
		if i < 0 {
			return http2ErrorOther
		}
		name = name[i+1:]
	}
	switch {
	case http2ErrorTypes[name]:
		return name
	case strings.HasPrefix(name, "frame_"):
		return http2ErrorFrame
	}
	return http2ErrorOther
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
