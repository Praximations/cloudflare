package proxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// headerTotal mirrors checkBounds' accounting: name + value + 4 per line,
// the Host line included.
func headerTotal(r *http.Request) int {
	n := len("Host") + len(r.Host) + headerLineOverhead
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v) + headerLineOverhead
		}
	}
	return n
}

// padHeaders adds X-Pad-NN headers (values of at most maxValue bytes, which
// must be at least one line's overhead) until headerTotal(r) == target.
func padHeaders(t *testing.T, r *http.Request, target, maxValue int) {
	t.Helper()
	const overhead = len("X-Pad-00") + headerLineOverhead
	if maxValue < overhead {
		t.Fatalf("maxValue %d below the line overhead %d", maxValue, overhead)
	}
	i := 0
	line := func(n int) {
		r.Header.Set(fmt.Sprintf("X-Pad-%02d", i), strings.Repeat("v", n))
		i++
	}
	need := target - headerTotal(r)
	if need < overhead {
		t.Fatalf("cannot pad %d bytes", need)
	}
	for need >= 2*overhead+maxValue { // a full line still leaves room for a last one
		line(maxValue)
		need -= overhead + maxValue
	}
	if need <= overhead+maxValue {
		line(need - overhead)
	} else { // two lines, each within maxValue
		rest := need - 2*overhead
		line(rest / 2)
		line(rest - rest/2)
	}
	if got := headerTotal(r); got != target {
		t.Fatalf("padded to %d, want %d", got, target)
	}
}

func TestRequestBounds(t *testing.T) {
	const host = "http://www.example.com"
	tests := []struct {
		name   string
		build  func(t *testing.T) *http.Request
		status int // 0 = passes
	}{
		{"path at the limit", func(*testing.T) *http.Request {
			return httptest.NewRequest(http.MethodGet, host+"/"+strings.Repeat("a", DefaultMaxURIBytes-1), nil)
		}, 0},
		{"path one over", func(*testing.T) *http.Request {
			return httptest.NewRequest(http.MethodGet, host+"/"+strings.Repeat("a", DefaultMaxURIBytes), nil)
		}, 414},
		{"path and query at the limit", func(*testing.T) *http.Request {
			return httptest.NewRequest(http.MethodGet, host+"/p?"+strings.Repeat("q", DefaultMaxURIBytes-3), nil)
		}, 0},
		{"path and query one over", func(*testing.T) *http.Request {
			return httptest.NewRequest(http.MethodGet, host+"/p?"+strings.Repeat("q", DefaultMaxURIBytes-2), nil)
		}, 414},
		{"origin-form target one over", func(*testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/"+strings.Repeat("a", DefaultMaxURIBytes), nil)
			r.Host = "www.example.com"
			return r
		}, 414},
		{"raw UTF-8 path whose escaped form is over", func(*testing.T) *http.Request {
			// 3000 two-byte runes: 6001 bytes as received, 18001 escaped.
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			r.URL.Path = "/" + strings.Repeat("é", 3000)
			r.URL.RawPath = ""
			r.RequestURI = r.URL.Path
			return r
		}, 414},
		{"header value at the limit", func(*testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			r.Header.Set("X-Big", strings.Repeat("h", DefaultMaxHeaderValueBytes))
			return r
		}, 0},
		{"header value one over", func(*testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			r.Header.Set("X-Big", strings.Repeat("h", DefaultMaxHeaderValueBytes+1))
			return r
		}, 431},
		{"header lines joined at the limit", func(*testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			half := (DefaultMaxHeaderValueBytes - 2) / 2
			r.Header["X-Split"] = []string{strings.Repeat("a", half), strings.Repeat("b", half)}
			return r
		}, 0},
		{"header lines joined one over", func(*testing.T) *http.Request {
			// Each line is within the bound, but the policy engine sees them
			// joined with ", ": a payload past the bound would be truncated.
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			half := (DefaultMaxHeaderValueBytes - 2) / 2
			r.Header["X-Split"] = []string{strings.Repeat("a", half), strings.Repeat("b", half+1)}
			return r
		}, 431},
		{"total headers at the limit", func(t *testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			padHeaders(t, r, DefaultMaxTotalHeaderBytes, DefaultMaxHeaderValueBytes)
			return r
		}, 0},
		{"total headers one over", func(t *testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			padHeaders(t, r, DefaultMaxTotalHeaderBytes+1, DefaultMaxHeaderValueBytes)
			return r
		}, 431},
		{"stripped X-Edge headers still count", func(t *testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/", nil)
			r.Header.Set("X-Edge-Junk", strings.Repeat("j", DefaultMaxHeaderValueBytes+1))
			return r
		}, 431},
		{"uri checked before headers", func(*testing.T) *http.Request {
			r := httptest.NewRequest(http.MethodGet, host+"/"+strings.Repeat("a", DefaultMaxURIBytes), nil)
			r.Header.Set("X-Big", strings.Repeat("h", DefaultMaxHeaderValueBytes+1))
			return r
		}, 414},
	}
	v := mustBuild(t, newRT(Options{}), ingressConfig())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := tt.build(t)
			w, next := serveIngress(v, r)
			if tt.status == 0 {
				if !next.called || w.Code != 200 {
					t.Fatalf("rejected: %d %q", w.Code, w.Header().Get("X-Edge-Error"))
				}
				return
			}
			if next.called {
				t.Fatal("oversized request reached the next stage")
			}
			assertEdgeError(t, w, tt.status, "request_too_large")
		})
	}
}

func TestRequestBoundsOptions(t *testing.T) {
	rt := newRT(Options{MaxURIBytes: 16, MaxHeaderValueBytes: 20, MaxTotalHeaderBytes: 200})
	v := mustBuild(t, rt, ingressConfig())
	if got := rt.ServerMaxHeaderBytes(); got != 200+16+requestLineSlack {
		t.Fatalf("ServerMaxHeaderBytes = %d", got)
	}
	if got := newRT(Options{}).ServerMaxHeaderBytes(); got != DefaultMaxTotalHeaderBytes+DefaultMaxURIBytes+requestLineSlack {
		t.Fatalf("default ServerMaxHeaderBytes = %d", got)
	}

	check := func(r *http.Request, status int) {
		t.Helper()
		w, next := serveIngress(v, r)
		if status == 0 {
			if !next.called {
				t.Fatalf("rejected %d", w.Code)
			}
			return
		}
		assertEdgeError(t, w, status, "request_too_large")
	}
	check(httptest.NewRequest(http.MethodGet, "http://www.example.com/"+strings.Repeat("a", 15), nil), 0)
	check(httptest.NewRequest(http.MethodGet, "http://www.example.com/"+strings.Repeat("a", 16), nil), 414)
	r := httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	r.Header.Set("X-A", strings.Repeat("a", 20))
	check(r, 0)
	r.Header.Set("X-A", strings.Repeat("a", 21))
	check(r, 431)
	r = httptest.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	padHeaders(t, r, 200, 20)
	check(r, 0)
	r.Header.Set("X-Z", "")
	check(r, 431)
}

func TestRequestBoundsOverTheWire(t *testing.T) {
	origin := newEchoOrigin(t, "o")
	cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", origin.URL)))
	rt := newRT(Options{})
	edge := httptest.NewUnstartedServer(mustBuild(t, rt, cfg).Handler())
	edge.Config.MaxHeaderBytes = rt.ServerMaxHeaderBytes()
	edge.Start()
	t.Cleanup(edge.Close)

	r := get(t, edge.URL, "www.example.com", "/"+strings.Repeat("a", DefaultMaxURIBytes-1))
	if r.status != 200 || decodeEcho(t, r).Origin != "o" {
		t.Fatalf("at the limit: %d %q", r.status, r.header.Get("X-Edge-Error"))
	}
	r = get(t, edge.URL, "www.example.com", "/"+strings.Repeat("a", DefaultMaxURIBytes))
	if r.status != 414 || r.header.Get("X-Edge-Error") != "request_too_large" || !requestIDRE.MatchString(r.header.Get("X-Edge-Request-ID")) {
		t.Fatalf("over the limit: %d %v", r.status, r.header)
	}
	hdr := http.Header{"X-Big": {strings.Repeat("h", DefaultMaxHeaderValueBytes+1)}}
	r = do(t, plainClient, http.MethodGet, edge.URL+"/", "www.example.com", hdr, nil)
	if r.status != 431 || r.header.Get("X-Edge-Error") != "request_too_large" {
		t.Fatalf("big header: %d %v", r.status, r.header)
	}
	if origin.hits.Load() != 1 {
		t.Fatalf("origin saw %d requests, want only the one within bounds", origin.hits.Load())
	}
	if s := rt.Stats(); s.Requests != 3 || s.EdgeResponses != 2 || s.Errors5xx != 0 || s.EdgeErrors != 0 {
		t.Fatalf("stats %+v", s)
	}
}

func TestIngressSetsMethodAndPath(t *testing.T) {
	var c completions
	v := mustBuild(t, newRT(Options{MaxURIBytes: 64, OnComplete: c.hook}), ingressConfig())
	h := v.Ingress(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tests := []struct {
		method, target, uri string // uri overrides RequestURI when set
		want                string
	}{
		{http.MethodPost, "http://www.example.com/a/b?x=1", "", "/a/b"},
		{http.MethodGet, "http://www.example.com/a%2Fb/c?x", "/a%2Fb/c?x", "/a%2Fb/c"},
		{http.MethodGet, "http://www.example.com/x", "http://www.example.com/abs?q", "/abs"},
		{http.MethodGet, "http://www.example.com/x", "", "/x"},
		{http.MethodOptions, "http://www.example.com/", "*", "*"},
		{http.MethodGet, "http://www.example.com/x", "www.example.com:443", "/x"},
		// Only a request rejected as too large has a longer path; it is cut.
		{http.MethodGet, "http://www.example.com/" + strings.Repeat("a", 100), "", "/" + strings.Repeat("a", 63)},
	}
	for i, tt := range tests {
		r := httptest.NewRequest(tt.method, tt.target, nil)
		if tt.uri != "" {
			r.RequestURI = tt.uri
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		calls := c.all()
		if len(calls) != i+1 {
			t.Fatalf("%d completions after %d requests", len(calls), i+1)
		}
		info := calls[i].info
		if info.Path != tt.want || info.Method != tt.method {
			t.Errorf("%s %s (%q): Path %q Method %q, want %q", tt.method, tt.target, tt.uri, info.Path, info.Method, tt.want)
		}
	}
}

// An origin cannot make the edge hold, or write to its log, more than a
// little of what it answers in place of response headers.
func TestResponseHeaderBounds(t *testing.T) {
	const kib = 1 << 10
	for _, tc := range []struct {
		name   string
		answer string // after the status line
		status int
	}{
		{"100 KiB", "X-Pad: " + strings.Repeat("a", 100*kib) + "\r\nContent-Length: 0\r\n\r\n", 200},
		{"200 KiB", "X-Pad: " + strings.Repeat("a", 200*kib) + "\r\nContent-Length: 0\r\n\r\n", 502},
		{"a line without a colon", strings.Repeat("\x01", 100*kib) + "\r\n\r\n", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
							_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n"+tc.answer)
							_, _ = io.Copy(io.Discard, c)
						}
					}()
				}
			}()
			logs := &logBuffer{}
			rt := newRT(Options{Logger: newJSONLogger(logs)})
			cfg := simpleConfig("flexible", routeCfg("r1", "/", "p1"), poolCfg("p1", "", originAt(t, "a", "http://"+ln.Addr().String())))
			r := get(t, newEdge(t, mustBuild(t, rt, cfg)).URL, "www.example.com", "/")
			if r.status != tc.status {
				t.Fatalf("status %d, want %d", r.status, tc.status)
			}
			if tc.status == 502 && !strings.Contains(logs.String(), "origin request failed") {
				t.Fatalf("no log line in %.500s", logs)
			}
			if n := len(logs.String()); n > 4*kib {
				t.Fatalf("%d bytes of log: %.500s", n, logs)
			}
		})
	}
}
