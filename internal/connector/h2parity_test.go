package connector

// Tests pinning what the move from golang.org/x/net/http2's Server to
// net/http's must keep: the settings the connector advertises, its stream
// limit, the client preface timeout, and the TLS requirements of HTTP/2.

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// lockedBuffer is a bytes.Buffer safe for concurrent log writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// rawClient starts HTTP/2 by hand on an accepted tunnel connection: client
// preface and empty SETTINGS. It returns the framer.
func rawClient(tc *tls.Conn) *http2.Framer {
	_, _ = io.WriteString(tc, http2.ClientPreface)
	fr := http2.NewFramer(tc, tc)
	_ = fr.WriteSettings()
	return fr
}

// TestH2ServerSettings pins the HTTP/2 SETTINGS and connection window the
// connector advertises: the values x/net/http2's Server sent
// (MaxConcurrentStreams 250, defaults otherwise).
func TestH2ServerSettings(t *testing.T) {
	type advertised struct {
		settings map[http2.SettingID]uint32
		window   uint32
		err      error
	}
	got := make(chan advertised, 1)
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.after = func(tc *tls.Conn) {
			defer tc.Close()
			fr := rawClient(tc)
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
			var a advertised
			for a.settings == nil || a.window == 0 {
				f, err := fr.ReadFrame()
				if err != nil {
					a.err = err
					break
				}
				switch f := f.(type) {
				case *http2.SettingsFrame:
					if !f.IsAck() {
						a.settings = map[http2.SettingID]uint32{}
						_ = f.ForeachSetting(func(s http2.Setting) error { a.settings[s.ID] = s.Val; return nil })
					}
				case *http2.WindowUpdateFrame:
					if f.StreamID == 0 {
						a.window = f.Increment
					}
				}
			}
			got <- a
		}
	})
	start(t, testOptions(e.addr), nil)
	var a advertised
	select {
	case a = <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no tunnel connection")
	}
	if a.err != nil {
		t.Fatal(a.err)
	}
	want := map[http2.SettingID]uint32{
		http2.SettingMaxConcurrentStreams: maxConcurrentStreams,
		http2.SettingMaxFrameSize:         1 << 20,
		http2.SettingMaxHeaderListSize:    1<<20 + 320, // http.DefaultMaxHeaderBytes, padded as net/http does
		http2.SettingHeaderTableSize:      4096,
		http2.SettingInitialWindowSize:    1 << 20,
		http2.SettingNoRFC7540Priorities:  1,
	}
	if fmt.Sprint(a.settings) != fmt.Sprint(want) {
		t.Errorf("connector SETTINGS = %v, want %v", a.settings, want)
	}
	if want := uint32(1<<20 - 65535); a.window != want {
		t.Errorf("connection window increment = %d, want %d", a.window, want)
	}
}

// TestMaxConcurrentStreamsEnforced: an edge that opens more streams than
// the connector advertised gets the excess one reset, while the others are
// served.
func TestMaxConcurrentStreamsEnforced(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var mu sync.Mutex
	inOrigin := 0
	origin := newBlockingOrigin(t, func() {
		mu.Lock()
		inOrigin++
		mu.Unlock()
	}, release)

	type reset struct {
		stream uint32
		code   http2.ErrCode
	}
	resets := make(chan reset, maxConcurrentStreams+1)
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.after = func(tc *tls.Conn) {
			defer tc.Close()
			fr := rawClient(tc)
			var hb bytes.Buffer
			enc := hpack.NewEncoder(&hb)
			for i := range maxConcurrentStreams + 1 {
				hb.Reset()
				for _, f := range [][2]string{{":method", "GET"}, {":scheme", "http"}, {":authority", "s.test"}, {":path", "/"}} {
					_ = enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]})
				}
				if err := fr.WriteHeaders(http2.HeadersFrameParam{
					StreamID: uint32(2*i + 1), BlockFragment: hb.Bytes(), EndHeaders: true, EndStream: true,
				}); err != nil {
					return
				}
			}
			_ = tc.SetReadDeadline(time.Now().Add(10 * time.Second))
			for {
				f, err := fr.ReadFrame()
				if err != nil {
					return
				}
				switch f := f.(type) {
				case *http2.SettingsFrame:
					if !f.IsAck() {
						_ = fr.WriteSettingsAck()
					}
				case *http2.RSTStreamFrame:
					resets <- reset{f.StreamID, f.ErrCode}
				}
			}
		}
	})
	o := testOptions(e.addr)
	o.Service = origin
	start(t, o, nil)

	select {
	case r := <-resets:
		if r.stream != 2*maxConcurrentStreams+1 || (r.code != http2.ErrCodeProtocol && r.code != http2.ErrCodeRefusedStream) {
			t.Fatalf("reset stream %d (%v), want stream %d refused", r.stream, r.code, 2*maxConcurrentStreams+1)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the stream beyond the limit was not reset")
	}
	waitFor(t, "every allowed stream at the origin", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return inOrigin == maxConcurrentStreams
	})
	select {
	case r := <-resets:
		t.Fatalf("stream %d within the limit was reset (%v)", r.stream, r.code)
	case <-time.After(50 * time.Millisecond):
	}
}

// newBlockingOrigin serves HTTP on 127.0.0.1: each request calls arrived
// and then waits for release.
func newBlockingOrigin(t *testing.T, arrived func(), release <-chan struct{}) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + ln.Addr().String()
}

// TestPrefaceTimeout: an edge that accepts the hello but never starts
// HTTP/2 is dropped after the preface timeout, and the connector
// reconnects.
func TestPrefaceTimeout(t *testing.T) {
	closed := make(chan time.Duration, 4)
	e := newFakeEdge(t, func(e *fakeEdge) {
		e.after = func(tc *tls.Conn) {
			defer tc.Close()
			start := time.Now()
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, err := io.Copy(io.Discard, tc)
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				closed <- -1
				return
			}
			closed <- time.Since(start)
		}
	})
	start(t, testOptions(e.addr), func(r *runner) { r.h2.PrefaceTimeout = 200 * time.Millisecond })
	select {
	case d := <-closed:
		if d < 0 {
			t.Fatal("the connector kept a connection without a client preface")
		}
		if d < 150*time.Millisecond {
			t.Fatalf("connection dropped after %v, before the preface timeout", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no tunnel connection")
	}
	e.nextHello(t)
	e.nextHello(t) // reconnected
}

func TestH2TLSError(t *testing.T) {
	if err := h2TLSError(tls.ConnectionState{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}); err != nil {
		t.Errorf("TLS 1.3: %v", err)
	}
	if err := h2TLSError(tls.ConnectionState{Version: tls.VersionTLS11, CipherSuite: tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}); err == nil ||
		err.Error() != "edge negotiated TLS 1.1; HTTP/2 requires TLS 1.2 or later" {
		t.Errorf("TLS 1.1: %v", err)
	}
	// Every TLS 1.2 suite crypto/tls has: allowed exactly when it has an
	// ephemeral key exchange and an AEAD cipher (RFC 9113 Appendix A).
	suites := append(tls.CipherSuites(), tls.InsecureCipherSuites()...)
	allowed := 0
	for _, s := range suites {
		if !supports(s, tls.VersionTLS12) {
			continue
		}
		want := strings.HasPrefix(s.Name, "TLS_ECDHE_") && (strings.Contains(s.Name, "_GCM_") || strings.Contains(s.Name, "_CHACHA20_POLY1305"))
		err := h2TLSError(tls.ConnectionState{Version: tls.VersionTLS12, CipherSuite: s.ID})
		if (err == nil) != want {
			t.Errorf("%s: allowed = %v, want %v", s.Name, err == nil, want)
		}
		if err != nil && err.Error() != "edge negotiated cipher suite "+s.Name+", which HTTP/2 prohibits" {
			t.Errorf("%s: error %q", s.Name, err)
		}
		if want {
			allowed++
		}
	}
	if allowed != len(h2CipherSuites) {
		t.Errorf("%d allowed TLS 1.2 suites, h2CipherSuites has %d", allowed, len(h2CipherSuites))
	}
}

func slogText(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func supports(s *tls.CipherSuite, v uint16) bool {
	for _, sv := range s.SupportedVersions {
		if sv == v {
			return true
		}
	}
	return false
}

// TestHelloNotSentOnTLSThatHTTP2Prohibits: on a TLS 1.2 connection with a
// cipher suite HTTP/2 prohibits, the connector sends no hello (so no
// secret) and retries; with an allowed suite it authenticates.
func TestHelloNotSentOnTLSThatHTTP2Prohibits(t *testing.T) {
	for _, tc := range []struct {
		name  string
		suite uint16
		hello bool
	}{
		{"CBC", tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, false},
		{"GCM", tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			type seen struct {
				suite uint16
				got   string // what the connector sent after the handshake
			}
			conns := make(chan seen, 16)
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					nc, err := ln.Accept()
					if err != nil {
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer nc.Close()
						srv := tls.Server(nc, &tls.Config{
							Certificates: []tls.Certificate{edgeCert().cert},
							NextProtos:   []string{ALPN},
							MaxVersion:   tls.VersionTLS12,
							CipherSuites: []uint16{tc.suite},
						})
						_ = srv.SetDeadline(time.Now().Add(5 * time.Second))
						if err := srv.Handshake(); err != nil {
							return
						}
						b := make([]byte, 16)
						n, _ := io.ReadAtLeast(srv, b, len(`{"v":1`))
						select {
						case conns <- seen{srv.ConnectionState().CipherSuite, string(b[:n])}:
						default:
						}
					}()
				}
			}()
			defer func() {
				_ = ln.Close()
				wg.Wait()
			}()
			var logs lockedBuffer
			o := testOptions(ln.Addr().String())
			o.Logger = slogText(&logs)
			rn := start(t, o, nil)
			for i := range 2 { // first attempt and a retry
				select {
				case s := <-conns:
					if s.suite != tc.suite {
						t.Fatalf("negotiated %s", tls.CipherSuiteName(s.suite))
					}
					if sent := strings.HasPrefix(s.got, `{"v":1`); sent != tc.hello {
						t.Fatalf("attempt %d: hello sent = %v (%q), want %v", i, sent, s.got, tc.hello)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("attempt %d: no connection", i)
				}
			}
			_ = rn.stop(t)
			wantLog := "edge negotiated cipher suite " + tls.CipherSuiteName(tc.suite) + ", which HTTP/2 prohibits"
			if got := strings.Contains(logs.String(), wantLog); got == tc.hello {
				t.Errorf("log has %q = %v:\n%s", wantLog, got, logs.String())
			}
		})
	}
}
