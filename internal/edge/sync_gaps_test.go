package edge

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// F5/F6: a config the source received but could not decode is recorded as
// rejected (Status.Rejected/Error), reported at once, and retried with
// backoff without changing have; the current config keeps serving.
func TestSyncLoopRecordsSourceRejections(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src})
	cfg1 := testConfig(t, 1, origin.URL)
	mustLoad(t, e, cfg1)
	long := strings.Repeat("x", maxEpochLen+10)
	calls := 0
	src.mu.Lock()
	src.next = func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		src.mu.Lock()
		calls++
		n := calls
		src.mu.Unlock()
		switch n {
		case 1:
			return nil, &configsync.RejectError{Version: configsync.Version{Epoch: testEpoch, Rev: 2},
				Err: &edgeconfig.SchemaError{Got: edgeconfig.SchemaVersion + 1}}
		case 2:
			return nil, fmt.Errorf("wrapped: %w", &configsync.RejectError{Version: configsync.Version{Epoch: long, Rev: 3}, Err: errors.New("digest mismatch")})
		default:
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	src.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.syncLoop(ctx, configsync.Of(cfg1)); close(done) }()
	waitFor(t, 5*time.Second, "both rejections", func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return calls >= 3
	})
	cancel()
	<-done

	src.mu.Lock()
	haves := slices.Clone(src.haves)
	var reported []configsync.Status
	for _, st := range src.reports {
		if st.Rejected != nil {
			reported = append(reported, st)
		}
	}
	src.mu.Unlock()
	for _, h := range haves {
		if h != configsync.Of(cfg1) {
			t.Fatalf("Next asked with have %+v after a rejection, want %+v unchanged", h, configsync.Of(cfg1))
		}
	}
	if len(reported) < 2 || reported[0].Rejected.Rev != 2 || !strings.Contains(reported[0].Error, "unsupported schema") {
		t.Fatalf("rejections reported: %+v", reported)
	}
	st := e.Status()
	if st.Applied.Rev != 1 || st.Rejected == nil || st.Rejected.Rev != 3 || len(st.Rejected.Epoch) > maxEpochLen ||
		!strings.Contains(st.Error, "digest mismatch") {
		t.Fatalf("status: applied %+v rejected %+v error %q", st.Applied, st.Rejected, st.Error)
	}
	if n := e.rejects.Value(); n != 2 {
		t.Fatalf("%d rejects counted, want 2", n)
	}
	e.mu.Lock()
	fetched := e.fetched
	e.mu.Unlock()
	if fetched.Rev > 1 {
		t.Fatalf("fetched %+v: a rejection moved have", fetched)
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
		t.Fatalf("the current config stopped serving: %d", rec.Code)
	}
}

// The failure count of a loop restarts once the source was in contact
// again, so a second outage starts from the first backoff bound.
func TestFailuresRestartAfterContact(t *testing.T) {
	var f failures
	if n := f.next(nil); n != 1 {
		t.Fatalf("first failure: attempt %d", n)
	}
	if n := f.next(nil); n != 2 {
		t.Fatalf("second failure: attempt %d", n)
	}
	src := &contactSource{}
	var g failures
	for want := 1; want <= 3; want++ { // never in contact: counts up
		if n := g.next(src); n != want {
			t.Fatalf("attempt %d, want %d", n, want)
		}
	}
	src.setContact(t0)
	if n := g.next(src); n != 1 {
		t.Fatalf("after contact: attempt %d, want 1", n)
	}
	if n := g.next(src); n != 2 {
		t.Fatalf("still out of contact: attempt %d, want 2", n)
	}
	g.reset()
	if n := g.next(src); n != 1 {
		t.Fatalf("after reset: attempt %d, want 1", n)
	}
}

// F7: the expiry lead is max(CertExpiryWarning, fraction * validity),
// inclusive, bounded, and the fraction defaults to 0.25. Review sync-3: the
// share is capped (CertExpiryWarningFractionMax, default 30 days), so a
// long-lived certificate the platform never renews is not reported as
// expiring for a quarter of its life.
func TestCertLead(t *testing.T) {
	day := 24 * time.Hour
	c := func(validity time.Duration) proxy.CertCandidate {
		return proxy.CertCandidate{ID: "c", NotBefore: t0, NotAfter: t0.Add(validity)}
	}
	for _, tc := range []struct {
		name string
		cert proxy.CertCandidate
		warn time.Duration
		frac float64
		max  time.Duration // cap of the share (0: none)
		want time.Duration
	}{
		{"90-day cert, default share", c(90 * day), 7 * day, DefaultCertExpiryWarningFraction, 0, 90 * day / 4},
		{"90-day cert, default share and cap: not capped", c(90 * day), 7 * day, DefaultCertExpiryWarningFraction, DefaultCertExpiryWarningFractionMax, 90 * day / 4},
		{"398-day cert, default cap", c(398 * day), 7 * day, DefaultCertExpiryWarningFraction, DefaultCertExpiryWarningFractionMax, 30 * day},
		{"10-year cert, default cap", c(3650 * day), 7 * day, DefaultCertExpiryWarningFraction, DefaultCertExpiryWarningFractionMax, 30 * day},
		{"398-day cert, no cap", c(398 * day), 7 * day, DefaultCertExpiryWarningFraction, 0, 398 * day / 4},
		{"cap below the fixed lead: the fixed lead wins", c(398 * day), 7 * day, 0.25, 3 * day, 7 * day},
		{"6-day cert: the fixed lead wins", c(6 * day), 7 * day, 0.25, 0, 7 * day},
		{"share disabled", c(90 * day), 7 * day, 0, DefaultCertExpiryWarningFractionMax, 7 * day},
		{"half", c(3 * time.Hour), time.Hour, 0.5, DefaultCertExpiryWarningFractionMax, 90 * time.Minute},
		{"whole validity", c(10 * day), day, 1, 0, 10 * day},
		{"inverted validity", proxy.CertCandidate{NotBefore: t0, NotAfter: t0.Add(-day)}, day, 0.5, 0, day},
		{"saturating validity", proxy.CertCandidate{NotBefore: time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)},
			day, 1, 0, time.Duration(math.MaxInt64)},
		{"saturating validity, default cap", proxy.CertCandidate{NotBefore: time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)},
			day, 1, DefaultCertExpiryWarningFractionMax, 30 * day},
	} {
		if got := certLead(tc.cert, tc.warn, tc.frac, tc.max); got != tc.want {
			t.Errorf("%s: lead %s, want %s", tc.name, got, tc.want)
		}
		if got := certLead(tc.cert, tc.warn, tc.frac, tc.max); got < 0 {
			t.Errorf("%s: negative lead", tc.name)
		}
	}
}

func TestCertExpiryFractionAlarms(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "edge-ca")
	day := 24 * time.Hour
	for _, tc := range []struct {
		name     string
		frac     float64
		max      time.Duration // CertExpiryWarningFractionMax
		validity time.Duration // 0: 90 days
		lead     time.Duration // when cert_expiring starts, before expiry
		after    time.Duration // validity left at the first check (no alarm)
	}{
		{"default: a quarter of 90 days", 0, 0, 0, 90 * day / 4, 31 * day},
		{"half of the validity, no cap", 0.5, -1, 0, 45 * day, 46 * day},
		{"half of the validity, capped at 30 days by default", 0.5, 0, 0, 30 * day, 31 * day},
		{"disabled: the fixed 7 days", -1, 0, 0, 7 * day, 8 * day},
		// Review sync-3: an uploaded 398-day certificate (never renewed by
		// the platform) is warned 30 days ahead by default, not 99.5.
		{"default on a 398-day certificate: capped at 30 days", 0, 0, 398 * day, 30 * day, 31 * day},
		{"no cap: a quarter of 398 days", 0, -1, 398 * day, 398 * day / 4, 100 * day},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			start := clock.Now()
			notAfter := start.Add(tc.after)
			validity := tc.validity
			if validity == 0 {
				validity = 90 * day
			}
			cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
				c.Certs = []edgeconfig.Cert{ca.edgeCert(t, "c-90", []string{testHost}, notAfter.Add(-validity), notAfter)}
			})
			e := newTestEdge(t, Options{Now: clock.Now, CertExpiryWarningFraction: tc.frac, CertExpiryWarningFractionMax: tc.max})
			mustLoad(t, e, cfg)
			expiring := func() bool { return slices.Contains(e.Status().Alarms, AlarmCertExpiringPrefix+"c-90") }
			if expiring() {
				t.Fatalf("alarm with %s left", tc.after)
			}
			clock.Advance(tc.after - tc.lead - time.Second)
			if expiring() {
				t.Fatalf("alarm a second before the lead (%s)", tc.lead)
			}
			clock.Advance(time.Second) // exactly the lead left: inclusive
			if !expiring() {
				t.Fatalf("no alarm with exactly %s left", tc.lead)
			}
		})
	}
}

func TestNewDefaultsOfTheNewLimits(t *testing.T) {
	e := newTestEdge(t, Options{})
	if e.o.CertExpiryWarningFraction != DefaultCertExpiryWarningFraction || e.o.RequestBodyIdleTimeout != DefaultRequestBodyIdleTimeout ||
		e.o.CertExpiryWarningFractionMax != DefaultCertExpiryWarningFractionMax {
		t.Fatalf("defaults: fraction %v (max %s), body idle %s", e.o.CertExpiryWarningFraction, e.o.CertExpiryWarningFractionMax, e.o.RequestBodyIdleTimeout)
	}
	off := newTestEdge(t, Options{CertExpiryWarningFraction: -1, RequestBodyIdleTimeout: -1, CertExpiryWarningFractionMax: -1})
	if off.o.CertExpiryWarningFraction != 0 || off.o.RequestBodyIdleTimeout != 0 || off.o.CertExpiryWarningFractionMax != 0 {
		t.Fatalf("disabled: fraction %v (max %s), body idle %s", off.o.CertExpiryWarningFraction, off.o.CertExpiryWarningFractionMax, off.o.RequestBodyIdleTimeout)
	}
	if _, err := New(Options{EdgeID: "e", Source: &fakeSource{}, CertExpiryWarningFraction: math.NaN()}); err == nil {
		t.Fatal("NaN fraction accepted")
	}
}

// ---- request body idle timeout --------------------------------------------------------

// bodyEdge runs an edge with an HTTP listener and a body idle timeout of
// idle, proxying to an origin served by h; it returns the edge's address.
func bodyEdge(t *testing.T, idle time.Duration, h http.HandlerFunc) string {
	t.Helper()
	origin := httptest.NewUnstartedServer(h)
	origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	origin.Start()
	t.Cleanup(origin.Close)
	ln := listen(t)
	e := newTestEdge(t, Options{Now: time.Now, Listeners: Listeners{HTTP: ln}, RequestBodyIdleTimeout: idle})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	runEdge(t, e)
	t.Cleanup(origin.CloseClientConnections)
	return ln.Addr().String()
}

// echoLen answers the length of the request body it read.
func echoLen(w http.ResponseWriter, r *http.Request) {
	n, err := io.Copy(io.Discard, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_, _ = fmt.Fprintf(w, "len=%d", n)
}

// post writes a request head for a body of size bytes on conn.
func post(t *testing.T, conn net.Conn, size int) {
	t.Helper()
	head := "POST /upload HTTP/1.1\r\nHost: " + testHost + "\r\nContent-Length: " + strconv.Itoa(size) + "\r\n\r\n"
	if _, err := io.WriteString(conn, head); err != nil {
		t.Fatal(err)
	}
}

// A client that stops sending mid-body loses its request and connection
// after about the idle timeout instead of holding them forever.
func TestRequestBodyIdleTimeoutCutsAStalledBody(t *testing.T) {
	const idle = 300 * time.Millisecond
	addr := bodyEdge(t, idle, echoLen)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	post(t, conn, 100)
	if _, err := io.WriteString(conn, "0123456789"); err != nil {
		t.Fatal(err)
	}
	// Then nothing: the edge must give up on its own.
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.Copy(io.Discard, conn) // a 5xx answer and/or the close
	elapsed := time.Since(start)
	if elapsed >= 10*time.Second {
		t.Fatal("the stalled body held the connection")
	}
	if elapsed < idle*3/4 {
		t.Fatalf("cut after %s, before 3/4 of the idle timeout %s", elapsed, idle)
	}
}

// A slow upload that keeps sending is never cut, however long it takes,
// and a response may stream for longer than the timeout once the body is
// read (the deadline is cleared at the end of the body).
func TestRequestBodyIdleTimeoutKeepsSlowUploadsAndLongResponses(t *testing.T) {
	const idle = 300 * time.Millisecond
	addr := bodyEdge(t, idle, func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fl := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "len=%d\n", n)
		fl.Flush()
		if r.URL.Query().Get("stream") != "" {
			for i := range 8 { // 8 x 100ms: well past the idle timeout
				time.Sleep(100 * time.Millisecond)
				_, _ = fmt.Fprintf(w, "chunk %d\n", i)
				fl.Flush()
			}
		}
	})

	t.Run("slow upload", func(t *testing.T) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		post(t, conn, 200)
		for range 20 { // 20 x 50ms = 1s of upload, gaps well under the timeout
			if _, err := io.WriteString(conn, "0123456789"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(50 * time.Millisecond)
		}
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "len=200") {
			t.Fatalf("slow upload: %d %q", resp.StatusCode, body)
		}
	})

	t.Run("long response after a small body", func(t *testing.T) {
		client := &http.Client{Transport: &http.Transport{}, Timeout: 10 * time.Second}
		defer client.CloseIdleConnections()
		req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/upload?stream=1", strings.NewReader("hello"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = testHost
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), "len=5\n") || !strings.HasSuffix(string(body), "chunk 7\n") {
			t.Fatalf("streamed response cut: %d %q %v", resp.StatusCode, body, err)
		}
	})
}

// A body read to its end keeps saying so after the response has started
// (net/http closes the request body then): the transport reads once more
// after the last byte, and an error there would cut the response.
func TestBodyIdleEndOutlivesTheResponseStart(t *testing.T) {
	again := make(chan error, 1)
	srv := httptest.NewServer(bodyIdle(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, err := io.ReadAll(r.Body); err != nil || string(got) != "hello" {
			t.Errorf("body %q %v", got, err)
		}
		w.(http.Flusher).Flush()
		_, err := r.Body.Read(make([]byte, 1))
		again <- err
	}), time.Minute))
	defer srv.Close()
	resp, err := http.Post(srv.URL, "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if err := <-again; err != io.EOF {
		t.Fatalf("read after the end: %v, want EOF", err)
	}
}

// deadlineWriter records the read deadlines set through an
// http.ResponseController; after done it fails the test instead.
type deadlineWriter struct {
	http.ResponseWriter
	t     *testing.T
	set   []time.Time
	done  bool
	unsup bool
}

func (w *deadlineWriter) SetReadDeadline(d time.Time) error {
	if w.done {
		w.t.Errorf("read deadline %v set after the handler returned", d)
	}
	if w.unsup {
		return http.ErrNotSupported
	}
	w.set = append(w.set, d)
	return nil
}

// stepBody returns its chunks one per Read, then err.
type stepBody struct {
	chunks []string
	err    error
	closed bool
}

func (b *stepBody) Read(p []byte) (int, error) {
	if len(b.chunks) == 0 {
		return 0, b.err
	}
	n := copy(p, b.chunks[0])
	b.chunks = b.chunks[1:]
	return n, nil
}

func (b *stepBody) Close() error { b.closed = true; return nil }

// The body's deadline handling, step by step: pushed on reads (at most
// every idle/4), cleared at EOF or Close, left after a failed read, and
// never touched once the handler has returned, whoever reads or closes the
// body afterwards.
func TestBodyIdleDeadlines(t *testing.T) {
	const idle = time.Hour // reads within idle/4 of each other push once
	type want struct {
		pushes int  // non-zero deadlines set while the handler ran
		clear  bool // last deadline set is zero
	}
	for _, tc := range []struct {
		name  string
		body  *stepBody
		unsup bool
		// handler reads up to reads times (-1: to the end), then closes
		// the body if close; late runs after the handler returned.
		reads int
		close bool
		late  func(io.ReadCloser)
		want  want
	}{
		{"read to EOF", &stepBody{chunks: []string{"a", "b"}, err: io.EOF}, false, -1, false, nil, want{1, true}},
		{"failed read keeps the deadline", &stepBody{chunks: []string{"a"}, err: errors.New("i/o timeout")}, false, -1, false, nil, want{1, false}},
		{"closed early: one more push, then cleared", &stepBody{chunks: []string{"a", "b"}, err: io.EOF}, false, 1, true, nil, want{2, true}},
		{"left unread: deadline bounds the drain", &stepBody{chunks: []string{"a", "b"}, err: io.EOF}, false, 1, false, nil, want{1, false}},
		{"read and closed after the handler", &stepBody{chunks: []string{"a", "b"}, err: io.EOF}, false, 1, false,
			func(b io.ReadCloser) { _, _ = io.ReadAll(b); _ = b.Close() }, want{1, false}},
		{"writer without deadlines", &stepBody{chunks: []string{"a"}, err: io.EOF}, true, -1, true, nil, want{0, false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &deadlineWriter{ResponseWriter: httptest.NewRecorder(), t: t, unsup: tc.unsup}
			var got io.ReadCloser
			h := bodyIdle(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				got = r.Body
				buf := make([]byte, 8)
				for i := 0; tc.reads < 0 || i < tc.reads; i++ {
					if _, err := r.Body.Read(buf); err != nil {
						break
					}
				}
				if tc.close {
					_ = r.Body.Close()
				}
			}), idle)
			req := httptest.NewRequest(http.MethodPost, "/", nil)
			req.Body = tc.body
			h.ServeHTTP(w, req)
			if req.Body != tc.body {
				t.Fatal("the caller's request was changed")
			}
			w.done = true
			if tc.late != nil {
				tc.late(got)
			}
			pushes := 0
			for _, d := range w.set {
				if !d.IsZero() {
					pushes++
				}
			}
			if pushes != tc.want.pushes {
				t.Errorf("deadline pushed %d times, want %d (%v)", pushes, tc.want.pushes, w.set)
			}
			cleared := len(w.set) > 0 && w.set[len(w.set)-1].IsZero()
			if cleared != tc.want.clear {
				t.Errorf("deadline cleared at the end: %v, want %v (%v)", cleared, tc.want.clear, w.set)
			}
			if tc.close && !tc.body.closed {
				t.Error("Close did not reach the body")
			}
		})
	}
}
