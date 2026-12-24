package configsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestLimitTransport: the limits are set where the transport has none,
// also after its HTTP/2 was set up (http.Transport.Clone sets up that of
// the transport it clones), and those it has are kept.
func TestLimitTransport(t *testing.T) {
	used := &http.Transport{}
	used.Clone()
	for name, tr := range map[string]*http.Transport{
		"new":        {},
		"clone":      http.DefaultTransport.(*http.Transport).Clone(),
		"set up":     used,
		"a source's": newTransport(),
	} {
		LimitTransport(tr)
		if tr.MaxResponseHeaderBytes != 64<<10 || tr.HTTP2.MaxReadFrameSize != 16<<10 {
			t.Errorf("%s: %d bytes of headers, frames of %d", name, tr.MaxResponseHeaderBytes, tr.HTTP2.MaxReadFrameSize)
		}
	}
	own := &http.Transport{MaxResponseHeaderBytes: 1 << 20, HTTP2: &http.HTTP2Config{MaxReadFrameSize: 1 << 20, MaxReceiveBufferPerStream: 1 << 20}}
	LimitTransport(own)
	if own.MaxResponseHeaderBytes != 1<<20 || own.HTTP2.MaxReadFrameSize != 1<<20 || own.HTTP2.MaxReceiveBufferPerStream != 1<<20 {
		t.Errorf("the owner's limits were changed: %d, %+v", own.MaxResponseHeaderBytes, own.HTTP2)
	}
}

// TestDefaultClientHeaderLimit: a source without a Client refuses an answer
// with more than 64 KiB of headers.
func TestDefaultClientHeaderLimit(t *testing.T) {
	srv := fakeCP(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Pad", strings.Repeat("a", 100<<10))
		w.WriteHeader(http.StatusNoContent)
	})
	s, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "e"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // Next polls again after a 204
	defer cancel()
	if _, err := s.Next(ctx, Version{}); err == nil || !strings.Contains(err.Error(), "response headers exceeded 65536 bytes") {
		t.Fatalf("an answer with 100 KiB of headers: %v", err)
	}
}

// TestClipError: a long error keeps its start and what it wraps, a short
// one is returned as it is.
func TestClipError(t *testing.T) {
	if err := clipError(io.ErrUnexpectedEOF); err != io.ErrUnexpectedEOF {
		t.Errorf("a short error became %v", err)
	}
	long := fmt.Errorf("what happened: %s: %w", strings.Repeat("é", 1<<20), io.ErrUnexpectedEOF)
	err := clipError(long)
	if s := err.Error(); len(s) > maxErrorText || len(s) < maxErrorText-4 || !strings.HasPrefix(s, "what happened: éé") {
		t.Errorf("clipped to %d bytes: %.100s", len(s), s)
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Error("the clipped error does not wrap what the long one wrapped")
	}
}
