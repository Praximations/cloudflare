package configsync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Backoff: full jitter over [d/10, d], d exponential from lo capped at hi;
// deterministic under the injected jitter; the first retry is spread too.
func TestBackoff(t *testing.T) {
	const lo, hi = time.Second, 30 * time.Second
	for _, tc := range []struct {
		name    string
		attempt int
		jitter  func(int64) int64
		want    time.Duration
	}{
		{"first, shortest", 1, func(int64) int64 { return 0 }, 100 * time.Millisecond},
		{"first, longest", 1, func(n int64) int64 { return n - 1 }, time.Second},
		{"first, middle", 1, func(n int64) int64 { return n / 2 }, 550 * time.Millisecond},
		{"third, longest", 3, func(n int64) int64 { return n - 1 }, 4 * time.Second},
		{"capped", 50, func(n int64) int64 { return n - 1 }, hi},
		{"capped, shortest", 50, func(int64) int64 { return 0 }, hi / 10},
		{"attempt 0 is the first", 0, func(n int64) int64 { return n - 1 }, time.Second},
		{"jitter out of range is clamped", 2, func(n int64) int64 { return n + 5 }, 2 * time.Second},
		{"negative jitter is clamped", 2, func(int64) int64 { return -5 }, 200 * time.Millisecond},
		{"no jitter: the bound", 2, nil, 2 * time.Second},
	} {
		if got := Backoff(tc.attempt, lo, hi, tc.jitter); got != tc.want {
			t.Errorf("%s: Backoff = %s, want %s", tc.name, got, tc.want)
		}
	}
	if got := Backoff(3, 0, hi, nil); got != 0 {
		t.Errorf("lo 0: %s", got)
	}
	// Huge bounds do not overflow.
	if got := Backoff(200, time.Hour, time.Duration(1<<62), func(n int64) int64 { return n - 1 }); got != time.Duration(1<<62) {
		t.Errorf("huge cap: %s", got)
	}

	// A fleet cut off at once: 20 edges' first retries (replay R7's fleet)
	// never put more than half of them in one 100ms bucket, over many
	// seeded runs; and every retry stays within its bound.
	worst := 0
	for seed := range uint64(500) {
		rng := mrand.New(mrand.NewPCG(seed, 99))
		var buckets [11]int
		for range 20 {
			d := Backoff(1, lo, hi, rng.Int64N)
			if d < lo/BackoffFloorDiv || d > lo {
				t.Fatalf("seed %d: first retry %s out of [100ms, 1s]", seed, d)
			}
			buckets[d/(100*time.Millisecond)]++
		}
		for _, n := range buckets {
			worst = max(worst, n)
		}
	}
	if worst > 10 {
		t.Fatalf("a 100ms bucket held %d of 20 first retries", worst)
	}
}

// A config received in full that does not decode is a *RejectError naming
// the version (envelope first, then the X-Config headers), with a bounded
// error; a body cut short, another content type or an HTTP error is a
// plain error (F5). All of it holds with trusted keys as well, when the
// answer is refused before it is decoded.
func TestHTTPSourceRejections(t *testing.T) {
	future := testConfig("e1", 8, "a")
	future.Schema = edgeconfig.SchemaVersion + 1
	futureGz, err := edgeconfig.EncodeGzip(future)
	if err != nil {
		t.Fatal(err)
	}
	good := testConfig("e1", 9, "a")
	var goodJSON bytes.Buffer
	if err := edgeconfig.Encode(&goodJSON, good); err != nil {
		t.Fatal(err)
	}
	tampered := *good
	tampered.Zones = nil
	var tamperedJSON bytes.Buffer
	if err := edgeconfig.Encode(&tamperedJSON, &tampered); err != nil {
		t.Fatal(err)
	}
	longEpoch := strings.Repeat("x", edgeconfig.MaxEpochLen+1)

	type served struct {
		ctype, cenc   string
		epoch, rev    string // X-Config headers; "" = none
		body          []byte
		contentLength int // > len(body): the connection is cut short
	}
	respond := func(s served) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Type", s.ctype)
			if s.cenc != "" {
				h.Set("Content-Encoding", s.cenc)
			}
			if s.rev != "" {
				h.Set(HeaderConfigEpoch, s.epoch)
				h.Set(HeaderConfigRev, s.rev)
			}
			if s.contentLength > 0 {
				h.Set("Content-Length", strconv.Itoa(s.contentLength))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(s.body)
		}
	}
	ct := edgeconfig.ContentType
	tests := []struct {
		name    string
		s       served
		reject  bool
		version Version
		errHas  string
	}{
		{"future schema (envelope)", served{ctype: ct, cenc: "gzip", body: futureGz}, true, Version{"e1", 8}, "unsupported schema"},
		{"future schema, headers agree", served{ctype: ct, cenc: "gzip", epoch: "e1", rev: "8", body: futureGz}, true, Version{"e1", 8}, "unsupported schema"},
		{"digest mismatch", served{ctype: ct, body: tamperedJSON.Bytes()}, true, Version{"e1", 9}, "digest"},
		{"garbage, version from headers", served{ctype: ct, epoch: "e1", rev: "12", body: []byte("{not json")}, true, Version{"e1", 12}, "decode"},
		{"garbage, no version", served{ctype: ct, body: []byte("]")}, true, Version{}, "decode"},
		{"truncated", served{ctype: ct, body: goodJSON.Bytes()[:goodJSON.Len()-10]}, true, Version{"e1", 9}, "decode"},
		{"truncated gzip", served{ctype: ct, cenc: "gzip", epoch: "e1", rev: "8", body: futureGz[:20]}, true, Version{"e1", 8}, "decode"},
		{"corrupt gzip", served{ctype: ct, cenc: "gzip", epoch: "e1", rev: "13", body: []byte("not gzip")}, true, Version{"e1", 13}, "gunzip"},
		{"unsupported encoding", served{ctype: ct, cenc: "br", epoch: "e1", rev: "14", body: goodJSON.Bytes()}, true, Version{"e1", 14}, "content encoding"},
		{"over-long epoch in the headers is bounded", served{ctype: ct, epoch: longEpoch, rev: "15", body: []byte("x")}, true,
			Version{boundEpoch(longEpoch), 15}, "decode"},
		{"cut short: not a rejection", served{ctype: ct, epoch: "e1", rev: "9", body: goodJSON.Bytes()[:50], contentLength: goodJSON.Len()}, false, Version{}, "poll"},
		{"another content type: not a rejection", served{ctype: "text/html", epoch: "e1", rev: "9", body: []byte("<html>")}, false, Version{}, "content type"},
	}
	policy, _ := trustKey(t)
	check := func(t *testing.T, trust edgeconfig.TrustPolicy) {
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				srv := fakeCP(t, respond(tt.s))
				src := newTestSource(t, srv, "", time.Second)
				src.SetTrust(trust)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				got, err := src.Next(ctx, Version{Epoch: "e1", Rev: 7})
				if got != nil || err == nil || !strings.Contains(err.Error(), tt.errHas) {
					t.Fatalf("Next = %v, %v; want an error containing %q", got, err, tt.errHas)
				}
				var rej *RejectError
				if errors.As(err, &rej) != tt.reject {
					t.Fatalf("Next = %v (%T): RejectError %t, want %t", err, err, !tt.reject, tt.reject)
				}
				if tt.reject && (rej.Version != tt.version || rej.Digest != "") {
					t.Fatalf("rejected version %+v (digest %q), want %+v", rej.Version, rej.Digest, tt.version)
				}
				if !src.LastContact().IsZero() {
					t.Fatal("a rejected config counted as contact: 'stale' would never fire")
				}
			})
		}
	}
	t.Run("no trusted keys", func(t *testing.T) { check(t, edgeconfig.TrustPolicy{}) })
	t.Run("trusted keys", func(t *testing.T) { check(t, policy) })
}

func TestRejectErrorIsBounded(t *testing.T) {
	long := &RejectError{Err: errors.New(strings.Repeat("é", MaxRejectError))}
	if msg := long.Error(); len(msg) > MaxRejectError || !utf8.ValidString(msg) {
		t.Fatalf("message of %d bytes (valid UTF-8 %t)", len(msg), utf8.ValidString(msg))
	}
	invalid := &RejectError{Err: errors.New("bad \xff byte")}
	if !utf8.ValidString(invalid.Error()) {
		t.Fatal("invalid UTF-8 kept")
	}
	if (&RejectError{}).Error() == "" {
		t.Fatal("empty message without Err")
	}
	inner := errors.New("inner")
	if !errors.Is(&RejectError{Err: inner}, inner) {
		t.Fatal("Unwrap")
	}
}

func TestSniffVersion(t *testing.T) {
	long := strings.Repeat("e", edgeconfig.MaxEpochLen+1)
	for _, tc := range []struct {
		in   string
		want Version
		ok   bool
	}{
		{`{"schema":2,"epoch":"e1","rev":8,"zones":[`, Version{"e1", 8}, true},
		{`{"Rev":3,"Epoch":"a"}`, Version{"a", 3}, true},
		{`{"zones":[{"x":1}],"rev":4}`, Version{"", 4}, true},
		{`{"epoch":"e1","re`, Version{}, false},
		{`{"epoch":"e1"}`, Version{}, false},
		{`{"rev":-1}`, Version{}, false},
		{`{"rev":"7"}`, Version{}, false},
		{`[1,2]`, Version{}, false},
		{``, Version{}, false},
		{`{"epoch":"` + long + `","rev":5}`, Version{boundEpoch(long), 5}, true},
		{"{\"epoch\":\"bad\xff\",\"rev\":6}", Version{boundEpoch("bad�"), 6}, true},
	} {
		got, ok := sniffVersion([]byte(tc.in))
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("sniffVersion(%.40q) = %+v, %t; want %+v, %t", tc.in, got, ok, tc.want, tc.ok)
		}
		if edgeconfig.CheckEpoch(got.Epoch) != nil {
			t.Errorf("sniffVersion(%.40q): unbounded epoch", tc.in)
		}
	}
	if a, b := boundEpoch(long), boundEpoch(long+"x"); a == b || len(a) > edgeconfig.MaxEpochLen || !strings.HasPrefix(a, "oversized:") {
		t.Fatalf("stand-ins %q, %q", a, b)
	}
	if got := boundEpoch("\xff"); !strings.HasPrefix(got, "invalid:") {
		t.Fatalf("stand-in of an invalid epoch: %q", got)
	}
}

// The file source reports a newer file it cannot read once, after making
// sure it is not being written; it is a ContactReporter whose contact
// stops while the file is bad and resumes with the next good write (F6).
func TestFileSourceRejectsAndReportsContact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "edge.json")
	clock := newFakeClock()
	var logs bytes.Buffer
	src := NewFileSourceWith(FileSourceOptions{Path: path, Poll: time.Hour, Logger: newTextLogger(&logs), Now: clock.Now})
	var _ ContactReporter = src

	c1 := testConfig("e1", 1, "a")
	mustWrite(t, path, c1)
	if c, rej := src.check(Version{}); c == nil || c.Rev != 1 || rej != nil {
		t.Fatalf("check = %v, %v", c, rej)
	}
	first := src.LastContact()
	if !first.Equal(clock.Now()) {
		t.Fatalf("LastContact = %v, want %v", first, clock.Now())
	}
	clock.Advance(time.Minute)
	if c, rej := src.check(Of(c1)); c != nil || rej != nil {
		t.Fatalf("unchanged file: %v, %v", c, rej)
	}
	if !src.LastContact().Equal(clock.Now()) {
		t.Fatal("an unchanged good file does not refresh contact")
	}

	// A newer file of a future schema: skipped and logged, then reported
	// once at the next check that finds it unchanged.
	future := testConfig("e1", 2, "b")
	future.Schema = edgeconfig.SchemaVersion + 1
	future.Digest = edgeconfig.ComputeDigest(future)
	var raw bytes.Buffer
	if err := edgeconfig.Encode(&raw, future); err != nil {
		t.Fatal(err)
	}
	writeAtomic(t, path, raw.Bytes())
	clock.Advance(time.Minute)
	contact := src.LastContact()
	if c, rej := src.check(Of(c1)); c != nil || rej != nil {
		t.Fatalf("first look at the bad file: %v, %v (want it re-checked first)", c, rej)
	}
	if !strings.Contains(logs.String(), "config file skipped") {
		t.Fatalf("not logged to the source's logger: %q", logs.String())
	}
	clock.Advance(time.Minute)
	_, rej := src.check(Of(c1))
	if rej == nil || rej.Version != (Version{"e1", 2}) || !strings.Contains(rej.Error(), "unsupported schema") {
		t.Fatalf("rejection = %v", rej)
	}
	if _, again := src.check(Of(c1)); again != nil {
		t.Fatal("the same bad file reported twice")
	}
	if !src.LastContact().Equal(contact) {
		t.Fatal("a bad file refreshed contact: 'stale' would never fire")
	}

	// A file being written: it changes between two checks, so it is never
	// reported, and the good write that completes it clears everything.
	partial := raw.Bytes()[:20]
	if err := os.WriteFile(path, partial, 0o600); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	if c, rej := src.check(Of(c1)); c != nil || rej != nil {
		t.Fatalf("partial file: %v, %v", c, rej)
	}
	c3 := testConfig("e1", 3, "c")
	mustWrite(t, path, c3)
	clock.Advance(time.Minute)
	if c, rej := src.check(Of(c1)); c == nil || c.Rev != 3 || rej != nil {
		t.Fatalf("good write after a partial one: %v, %v", c, rej)
	}
	if !src.LastContact().Equal(clock.Now()) {
		t.Fatal("the good write did not restore contact")
	}

	// Through Next: a bad file is returned once as a *RejectError.
	src.poll = 5 * time.Millisecond
	writeAtomic(t, path, []byte("{garbage"))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := src.Next(ctx, Of(c3))
	var re *RejectError
	if !errors.As(err, &re) || re.Version != (Version{}) {
		t.Fatalf("Next = %v, want a *RejectError of an unknown version", err)
	}
	// A missing file is not a rejection, but contact stops.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	before := src.LastContact()
	clock.Advance(time.Minute)
	if c, rej := src.check(Of(c3)); c != nil || rej != nil || !src.LastContact().Equal(before) {
		t.Fatalf("missing file: %v, %v, contact moved %t", c, rej, !src.LastContact().Equal(before))
	}
}

// RoundTrip reports a config that cannot be encoded or decoded with its
// version, like the wire does.
func TestRoundTripRejects(t *testing.T) {
	future := testConfig("e1", 4, "a")
	future.Schema = edgeconfig.SchemaVersion + 1
	src := RoundTrip(&stubSource{cfg: future})
	_, err := src.Next(context.Background(), Version{})
	var rej *RejectError
	if !errors.As(err, &rej) || rej.Version != (Version{"e1", 4}) {
		t.Fatalf("Next = %v", err)
	}
	unencodable := testConfig("e1", 5, "a")
	unencodable.Generated = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := RoundTrip(&stubSource{cfg: unencodable}).Next(context.Background(), Version{}); !errors.As(err, &rej) || rej.Version.Rev != 5 {
		t.Fatalf("Next = %v", err)
	}
}

// The default client has a private transport, whose idle connections
// Close closes; a caller's client is left alone.
func TestHTTPSourceOwnTransport(t *testing.T) {
	opened := make(chan struct{}, 16)
	closed := make(chan struct{}, 16)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			opened <- struct{}{}
		case http.StateClosed:
			closed <- struct{}{}
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	src, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Wait: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if src.own == nil || src.client.Transport != src.own || src.own == http.DefaultTransport {
		t.Fatalf("default client transport %T shared", src.client.Transport)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, _ = src.Next(ctx, Version{})
	select {
	case <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection opened")
	}
	if err := src.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close left the idle connection open")
	}

	custom, err := NewHTTPSource(HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-1", Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if custom.own != nil {
		t.Fatal("a caller's client got a private transport")
	}
	_ = custom.Close()
}

func TestStatusSummaryDroppedIsAdditive(t *testing.T) {
	b, err := json.Marshal(Status{EdgeID: "e"})
	if err != nil || strings.Contains(string(b), "summary_dropped") {
		t.Fatalf("zero SummaryDropped encoded: %s, %v", b, err)
	}
	var st Status
	if err := json.Unmarshal([]byte(`{"edge_id":"e","summary_dropped":3}`), &st); err != nil || st.SummaryDropped != 3 {
		t.Fatalf("decoded %+v, %v", st, err)
	}
	if err := checkStatus(&st); err != nil {
		t.Fatal(err)
	}
}

func newTextLogger(w io.Writer) *slog.Logger { return slog.New(slog.NewTextHandler(w, nil)) }

// writeAtomic replaces path with b through a rename.
func writeAtomic(t *testing.T, path string, b []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}
