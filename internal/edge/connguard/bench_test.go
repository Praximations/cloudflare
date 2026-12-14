package connguard

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// deadlineWriter is an in-memory ResponseWriter that accepts deadlines.
type deadlineWriter struct {
	h http.Header
	n int
}

func (w *deadlineWriter) Header() http.Header              { return w.h }
func (w *deadlineWriter) WriteHeader(int)                  {}
func (w *deadlineWriter) Write(p []byte) (int, error)      { w.n += len(p); return len(p), nil }
func (w *deadlineWriter) SetWriteDeadline(time.Time) error { return nil }
func (w *deadlineWriter) Flush()                           {}

// BenchmarkWriteIdle measures what WriteIdle adds to a response of 32 KiB
// written in 4 KiB writes: in memory (the wrapper alone), and per request
// over loopback HTTP/1 and HTTP/2 (deadlines set on a real connection or
// stream).
func BenchmarkWriteIdle(b *testing.B) {
	chunk := make([]byte, 4<<10)
	body := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 8 {
			_, _ = w.Write(chunk)
		}
	})
	wrapped := WriteIdle(body, time.Minute, nil)
	for _, v := range []struct {
		name string
		h    http.Handler
	}{{"plain", body}, {"wrapped", wrapped}} {
		b.Run("memory/"+v.name, func(b *testing.B) {
			r, _ := http.NewRequest("GET", "/", nil)
			w := &deadlineWriter{h: http.Header{}}
			b.ReportAllocs()
			b.SetBytes(32 << 10)
			for b.Loop() {
				v.h.ServeHTTP(w, r)
			}
		})
	}
	for _, v := range []struct {
		name string
		h    http.Handler
	}{{"plain", body}, {"wrapped", wrapped}} {
		b.Run("h1/"+v.name, func(b *testing.B) {
			addr := serveHTTP(b, v.h)
			tr := &http.Transport{MaxIdleConnsPerHost: 64}
			b.Cleanup(tr.CloseIdleConnections)
			benchGet(b, &http.Client{Transport: tr}, "http://"+addr+"/")
		})
		b.Run("h2/"+v.name, func(b *testing.B) {
			addr := serveH2(b, v.h, 0, nil)
			benchGet(b, h2Client(b), "https://"+addr+"/")
		})
	}
}

func benchGet(b *testing.B, c *http.Client, url string) {
	b.Helper()
	b.ReportAllocs()
	b.SetBytes(32 << 10)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			resp, err := c.Get(url)
			if err != nil {
				b.Error(err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	})
}

// loopListener hands out a new connection from one of 1024 addresses on
// every Accept.
type loopListener struct {
	addrs []*net.TCPAddr
	i     atomic.Uint64
}

func newLoopListener() *loopListener {
	l := &loopListener{}
	for i := range 1024 {
		l.addrs = append(l.addrs, &net.TCPAddr{IP: net.IPv4(10, 0, byte(i>>8), byte(i)), Port: 1000 + i})
	}
	return l
}

func (l *loopListener) Accept() (net.Conn, error) {
	return &fakeConn{remote: l.addrs[l.i.Add(1)%uint64(len(l.addrs))]}, nil
}
func (l *loopListener) Close() error   { return nil }
func (l *loopListener) Addr() net.Addr { return l.addrs[0] }

// BenchmarkListenerAccept measures an Accept and the Close of the
// connection, without and with the limiter (default caps), from one
// goroutine and from GOMAXPROCS goroutines (separate listeners sharing a
// limiter, as the edge's HTTP and HTTPS listeners do).
func BenchmarkListenerAccept(b *testing.B) {
	for _, limited := range []bool{false, true} {
		name := map[bool]string{false: "plain", true: "limiter"}[limited]
		listener := func(l *Limiter) net.Listener {
			if !limited {
				return newLoopListener()
			}
			return l.Listener("bench", newLoopListener())
		}
		b.Run(name, func(b *testing.B) {
			ln := listener(NewLimiter(Options{}))
			b.ReportAllocs()
			for b.Loop() {
				c, err := ln.Accept()
				if err != nil {
					b.Fatal(err)
				}
				_ = c.Close()
			}
		})
		b.Run(name+"/parallel", func(b *testing.B) {
			l := NewLimiter(Options{})
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				ln := listener(l)
				for pb.Next() {
					c, err := ln.Accept()
					if err != nil {
						b.Error(err)
						return
					}
					_ = c.Close()
				}
			})
			if limited {
				if s := l.Stats(); s.Open != 0 {
					b.Fatal(fmt.Sprintf("%d connections still counted", s.Open))
				}
			}
		})
	}
}
