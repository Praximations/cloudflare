package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Benchmarks of requests through a tunnel: edge registry, real connector,
// local origin, all in-process (allocations count every side).
//
//	go test -run '^$' -bench Tunnel -benchmem ./internal/edge/tunnel/

// benchTunnel runs an edge with one tunnel, a connector attached to it and
// origin behind it, and returns the tunnel's round tripper.
func benchTunnel(b *testing.B, origin http.Handler) http.RoundTripper {
	b.Helper()
	const id, secret = "tn_bench", "s"
	srv := httptest.NewServer(origin)
	b.Cleanup(srv.Close)
	r := NewRegistry(Options{Logger: quietLogger(), TLSConfig: serverTLS()})
	r.Update([]edgeconfig.Tunnel{tun(id, secret)})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	go func() { _ = r.Serve(ln) }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- connector.Run(ctx, connector.Options{
			Edges: []string{ln.Addr().String()}, ServerName: edgeName, RootCAs: edgeCert().pool,
			TunnelID: id, Secret: secret, Service: srv.URL, Logger: quietLogger(),
			MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		})
	}()
	b.Cleanup(func() {
		cancel()
		<-done
		_ = r.Close()
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		if rt, ok := r.RoundTripper(id); ok {
			return rt
		}
		if time.Now().After(deadline) {
			b.Fatal("connector did not attach")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func benchDo(b *testing.B, rt http.RoundTripper, method, url string, body []byte) int64 {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		b.Fatal(err)
	}
	res, err := rt.RoundTrip(req)
	if err != nil {
		b.Fatal(err)
	}
	n, err := io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK {
		b.Fatalf("%d, %v", res.StatusCode, err)
	}
	return n
}

// BenchmarkTunnelRoundTrip: small GETs one at a time (latency bound).
func BenchmarkTunnelRoundTrip(b *testing.B) {
	rt := benchTunnel(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		benchDo(b, rt, http.MethodGet, "http://bench.test/", nil)
	}
}

// BenchmarkTunnelRoundTripParallel: small GETs from GOMAXPROCS goroutines,
// multiplexed over the one tunnel connection (throughput bound).
func BenchmarkTunnelRoundTripParallel(b *testing.B) {
	rt := benchTunnel(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			benchDo(b, rt, http.MethodGet, "http://bench.test/", nil)
		}
	})
}

const benchLarge = 4 << 20

// BenchmarkTunnelDownload4MiB streams a 4 MiB response body to the edge.
func BenchmarkTunnelDownload4MiB(b *testing.B) {
	payload := []byte(strings.Repeat("d", benchLarge))
	rt := benchTunnel(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	b.SetBytes(benchLarge)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if n := benchDo(b, rt, http.MethodGet, "http://bench.test/", nil); n != benchLarge {
			b.Fatalf("got %d bytes", n)
		}
	}
}

// BenchmarkTunnelUpload4MiB streams a 4 MiB request body to the origin.
func BenchmarkTunnelUpload4MiB(b *testing.B) {
	payload := []byte(strings.Repeat("u", benchLarge))
	rt := benchTunnel(b, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		if n != benchLarge {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	b.SetBytes(benchLarge)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		benchDo(b, rt, http.MethodPost, "http://bench.test/", payload)
	}
}
