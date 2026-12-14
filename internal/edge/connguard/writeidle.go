package connguard

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// writePiece is the most WriteIdle writes under one deadline: a longer
// Write is cut into pieces of this size, each with its own deadline, so
// that the deadline bounds a stall, not the time a large write takes (the
// cache answers with its whole stored body in one Write). A client must
// therefore accept each writePiece bytes within d. TCP opens a slow
// reader's window in bursts, so one piece can wait much longer than its
// size over the read rate: on loopback, with 16 KiB socket buffers, a
// client reading a steady 64 KiB/s left single 16 KiB writes waiting up
// to about 1.2s (0.25s on average), and up to about 2s with the default
// buffers. With the default d of a minute that is far from a timeout.
const writePiece = 16 << 10

// WriteIdle wraps h so that a response write that stalls for d fails: a
// client that stops reading (slow read) or never opens its HTTP/2 flow
// control window (zero-window stall) no longer pins the handler, the
// origin request and the response buffer.
//
// Before each Write (each piece of at most 16 KiB of a longer one), each
// Flush and each 1xx WriteHeader, the connection's (HTTP/1) or stream's
// (HTTP/2) write deadline is set to now+d through http.ResponseController;
// once the call returns it is cleared. So no deadline is armed while the
// handler waits between writes: an SSE or long-poll stream idle between
// events is never cut, and an HTTP/2 stream is never reset by a timer left
// running (HTTP/2 resets a stream when its write timer fires, even with no
// write pending). A write that fails after its deadline passed calls
// onTimeout (once per request) and returns the error, so the handler
// returns and the request context ends (net/http cancels it on a failed
// connection write; HTTP/2 resets the stream).
//
// When the handler returns normally (not after a Hijack, not after a
// timeout), one last deadline of now+d, set before the wrapper returns,
// bounds the server's own final flush of what is still buffered:
//   - HTTP/1: always; net/http clears it when that flush is done, so a
//     later keep-alive request (or a WebSocket hijacked by it) never
//     inherits it.
//   - HTTP/2: when response bytes were written since the last successful
//     flush (not for HEAD, not on a stream already closed). What the
//     handler left in the stream's 4 KiB buffer is otherwise sent only by
//     the server's final flush, which waits on flow control with no other
//     bound: a zero-window client would pin the stream, its handler
//     goroutine and its connection (so a MaxConns slot) for good. If that
//     changes nothing in the response (the handler set a Content-Length,
//     or the headers already went out), the wrapper flushes it itself
//     under the deadline, like any other flush. Otherwise (a small
//     response that net/http still gives its Content-Length) it only arms
//     the stream's timer before returning, and a stall of the final flush
//     resets the stream after d; the server stops that timer when the
//     stream closes. (The server may run that final flush before it takes
//     the timer: then the timer, set on the closed stream, sends one
//     redundant RST_STREAM d later, which clients ignore. A test measured
//     about 4% of such responses on loopback.) The stream is never touched
//     after the handler returns.
//
// A stall of the server's own final flush (HTTP/1, and the second HTTP/2
// case) is not reported to onTimeout: the wrapper has returned by then.
//
// A writer that cannot set deadlines (http.ErrNotSupported) is left alone
// for the rest of the request. WriteIdle replaces http.Server.WriteTimeout,
// which must stay 0: the deadlines it sets are overwritten. d <= 0 returns
// h unchanged. The wrapped writer exposes Unwrap, Flush (and FlushError),
// Hijack and ReadFrom.
func WriteIdle(h http.Handler, d time.Duration, onTimeout func()) http.Handler {
	if d <= 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iw := &idleWriter{ResponseWriter: w, rc: http.NewResponseController(w), d: d, onTimeout: onTimeout}
		h.ServeHTTP(iw, r)
		if iw.hijacked || iw.unsupported || iw.timedOut {
			return
		}
		switch {
		case r.ProtoMajor == 1:
			// Bounds the server's final flush; net/http clears the
			// deadline once that is done (since Go 1.20), before the
			// connection's next request.
			iw.set(time.Now().Add(d))
		case iw.pending && r.Method != http.MethodHead && r.Context().Err() == nil:
			// HTTP/2 with bytes left in the stream's buffer (a closed
			// stream has a cancelled context: nothing to bound).
			if iw.flushed || iw.written > h2HandlerBuffer || w.Header().Get("Content-Length") != "" {
				// Flushing now sends the same response: bounded and
				// counted like any flush.
				_ = iw.FlushError()
			} else {
				// net/http computes the Content-Length in its final
				// flush: only bound it. Set while the handler still owns
				// the stream; the server stops the timer when the stream
				// closes.
				iw.set(time.Now().Add(d))
			}
		}
	})
}

// h2HandlerBuffer is the size of net/http's HTTP/2 response buffer
// (http2handlerChunkWriteSize): a response that wrote more has sent its
// headers.
const h2HandlerBuffer = 4 << 10

// idleWriter arms the write deadline around each write (see WriteIdle).
// Like any ResponseWriter it is used by one goroutine at a time.
type idleWriter struct {
	http.ResponseWriter
	rc        *http.ResponseController
	d         time.Duration
	onTimeout func()

	unsupported bool // the writer cannot set deadlines
	hijacked    bool
	timedOut    bool  // a write failed after its deadline: onTimeout called
	pending     bool  // bytes written since the last successful flush
	flushed     bool  // a flush succeeded
	written     int64 // response bytes written
}

// set sets the write deadline; false if it could not.
func (w *idleWriter) set(t time.Time) bool {
	if w.unsupported {
		return false
	}
	if err := w.rc.SetWriteDeadline(t); err != nil {
		if errors.Is(err, http.ErrNotSupported) {
			w.unsupported = true
		}
		return false
	}
	return true
}

// arm sets the deadline to now+d and returns it (zero if none was set).
func (w *idleWriter) arm() time.Time {
	if w.unsupported || w.timedOut {
		return time.Time{}
	}
	dl := time.Now().Add(w.d)
	if !w.set(dl) {
		return time.Time{}
	}
	return dl
}

// disarm clears the deadline dl that arm set (if it set one) and reports
// a timeout: an error once dl had passed.
func (w *idleWriter) disarm(dl time.Time, err error) {
	if dl.IsZero() {
		return
	}
	w.set(time.Time{})
	w.check(dl, err)
}

// check calls onTimeout (once per request) for an error that came after
// the deadline dl.
func (w *idleWriter) check(dl time.Time, err error) {
	if err != nil && !dl.IsZero() && !time.Now().Before(dl) && !w.timedOut {
		w.timedOut = true
		if w.onTimeout != nil {
			safe(w.onTimeout)
		}
	}
}

// Write writes p in pieces of at most writePiece bytes, each under its
// own deadline.
func (w *idleWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return w.ResponseWriter.Write(p)
	}
	armed := false // a deadline is set: clear it before returning
	n := 0
	for n < len(p) {
		end := min(n+writePiece, len(p))
		dl := w.arm()
		if dl.IsZero() {
			// No deadline to keep (unsupported, or already timed out):
			// write the rest at once.
			end = len(p)
		} else {
			armed = true
		}
		m, err := w.ResponseWriter.Write(p[n:end])
		n += m
		if m > 0 {
			w.pending = true
			w.written += int64(m)
		}
		if err != nil {
			if armed {
				w.set(time.Time{})
			}
			w.check(dl, err)
			return n, err
		}
	}
	if armed {
		w.set(time.Time{})
	}
	return n, nil
}

// WriteHeader arms the deadline for informational (1xx) responses, which
// HTTP/1 writes and flushes at once; a final status is only buffered.
func (w *idleWriter) WriteHeader(code int) {
	if code < 100 || code >= 200 {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	dl := w.arm()
	w.ResponseWriter.WriteHeader(code)
	w.disarm(dl, nil)
}

// FlushError flushes under the deadline; http.ResponseController.Flush
// returns its error.
func (w *idleWriter) FlushError() error {
	dl := w.arm()
	err := w.rc.Flush()
	w.disarm(dl, err)
	if err == nil {
		w.pending, w.flushed = false, true
	}
	return err
}

// Flush implements http.Flusher.
func (w *idleWriter) Flush() { _ = w.FlushError() }

// Hijack hands the connection over (HTTP/1). Its deadlines are the
// hijacker's from here on: WriteIdle never touches them again.
func (w *idleWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, brw, err := w.rc.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return c, brw, err
}

// ReadFrom copies src through Write, so every piece has its deadline (the
// HTTP/1 writer's own ReadFrom would write without one).
func (w *idleWriter) ReadFrom(src io.Reader) (int64, error) {
	return io.Copy(writerOnly{w}, src)
}

// Unwrap exposes the wrapped writer to http.ResponseController.
func (w *idleWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

var (
	_ http.Flusher  = (*idleWriter)(nil)
	_ http.Hijacker = (*idleWriter)(nil)
	_ io.ReaderFrom = (*idleWriter)(nil)
)
