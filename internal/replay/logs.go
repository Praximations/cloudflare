package replay

import (
	"bytes"
	"sync"
)

// logBufferSize bounds the platform logs a Fleet keeps for a failure
// report.
const logBufferSize = 1 << 20

// droppedMarker replaces the logs a logBuffer dropped.
const droppedMarker = "[... older logs dropped ...]\n"

// logBuffer keeps the most recent log output, about limit bytes (at most
// limit plus twice droppedMarker). It is safe for concurrent use, also
// after the test ended (unlike t.Log).
type logBuffer struct {
	mu    sync.Mutex
	limit int
	buf   bytes.Buffer
}

func newLogBuffer(limit int) *logBuffer { return &logBuffer{limit: limit} }

// Write appends p (its last limit/2 bytes), dropping the oldest half of
// the buffer, up to a line end, when it would exceed limit. It always
// reports len(p) written.
func (b *logBuffer) Write(p []byte) (int, error) {
	n := len(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	if half := b.limit / 2; len(p) > half {
		p = p[len(p)-half:]
	}
	if b.buf.Len()+len(p) > b.limit {
		old := b.buf.Bytes()
		keep := old[len(old)/2:]
		if i := bytes.IndexByte(keep, '\n'); i >= 0 {
			keep = keep[i+1:]
		}
		rest := append([]byte(droppedMarker), keep...)
		b.buf.Reset()
		b.buf.Write(rest)
	}
	b.buf.Write(p)
	return n, nil
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
