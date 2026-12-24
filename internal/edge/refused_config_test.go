package edge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// These tests run an edge with a trusted key against a host that answers in
// place of its control plane, over HTTP.

// answer is the body of a 200 poll response. cut leaves its last bytes out
// and closes the connection.
type answer struct {
	body     []byte
	encoding string
	cut      bool
}

// config is the answer a control plane gives for c.
func config(t *testing.T, c *edgeconfig.Config) *answer {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	return &answer{body: b.Bytes()}
}

func (a *answer) gzip(t *testing.T) *answer {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(a.body)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return &answer{body: b.Bytes(), encoding: "gzip"}
}

// pollSeen is a poll as the host received it.
type pollSeen struct {
	Have   configsync.Version `json:"have"`
	Status configsync.Status  `json:"status"`
}

// host answers the nth poll (from 0) with next(n): a config, or 204 after
// 20ms if that is nil. report, if set, answers the report requests.
type host struct {
	url    string
	mu     sync.Mutex
	polls  []pollSeen
	report func(http.ResponseWriter, configsync.Status)
}

func newHost(t *testing.T, next func(n int) *answer) *host {
	t.Helper()
	h := &host{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p pollSeen
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("%s: %v", r.URL.Path, err)
		}
		h.mu.Lock()
		report := h.report
		if r.URL.Path != configsync.PollPath {
			h.mu.Unlock()
			if report != nil {
				report(w, p.Status)
			} else {
				w.WriteHeader(http.StatusNoContent)
			}
			return
		}
		n := len(h.polls)
		h.polls = append(h.polls, p)
		h.mu.Unlock()
		a := next(n)
		if a == nil {
			select {
			case <-time.After(20 * time.Millisecond):
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", edgeconfig.ContentType)
		if a.encoding != "" {
			w.Header().Set("Content-Encoding", a.encoding)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
		if a.cut {
			_, _ = w.Write(a.body[:len(a.body)-10])
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}
		_, _ = w.Write(a.body)
	}))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

// inTurn answers the first polls with as, the others with 204.
func inTurn(as ...*answer) func(int) *answer {
	return func(n int) *answer {
		if n < len(as) {
			return as[n]
		}
		return nil
	}
}

func (h *host) seen() []pollSeen {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.polls)
}

func (h *host) waitPolls(t *testing.T, n int) []pollSeen {
	t.Helper()
	waitFor(t, 20*time.Second, fmt.Sprintf("%d polls", n), func() bool { return len(h.seen()) >= n })
	return h.seen()
}

// polling returns an edge that trusts pub and polls url.
func polling(t *testing.T, url string, pub ed25519.PublicKey, o Options) *Edge {
	t.Helper()
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: url, EdgeID: "edge-1", Wait: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = src.Close() })
	o.Source, o.TrustedKeys = src, edgeconfig.NewKeys(pub)
	return newTestEdge(t, o)
}

// recordPauses makes every pause of the sync loop the longest it can be and
// returns the pauses so far.
func recordPauses(e *Edge) func() []time.Duration {
	var mu sync.Mutex
	var ds []time.Duration
	e.jitter = func(n int64) int64 { // n-1 is 9/10 of the pause
		mu.Lock()
		defer mu.Unlock()
		ds = append(ds, time.Duration(n-1)*10/9)
		return n - 1
	}
	return func() []time.Duration {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(ds)
	}
}

// signer makes configs of revisions, each with content of its own, signed
// by key (nil: unsigned).
func signer(t *testing.T, originURL string) func(rev uint64, key ed25519.PrivateKey) *edgeconfig.Config {
	return func(rev uint64, key ed25519.PrivateKey) *edgeconfig.Config {
		t.Helper()
		c := testConfig(t, rev, originURL, func(c *edgeconfig.Config) {
			c.Zones[0].Records = append(c.Zones[0].Records, fmt.Sprintf("rev.%s. 60 IN TXT \"%d\"", testZoneName, rev))
		})
		if key != nil {
			if err := edgeconfig.Sign(c, key); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

const errUnsigned = "edgeconfig: no signature from a trusted key (ed25519)"

// Every config the edge refuses is reported and logged with its version and
// the reason and counted once per refusal. The edge serves what it has and
// asks for the config again.
func TestRefusedConfigIsReported(t *testing.T) {
	pub, key := newKey(t)
	_, other := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	good := mk(2, key)
	edit := func(c *edgeconfig.Config, f func(*edgeconfig.Config)) *edgeconfig.Config {
		out := *c
		f(&out)
		return &out
	}
	edited := edit(good, func(c *edgeconfig.Config) { c.Zones = nil })
	const decode = "configsync: poll: edgeconfig: decode: "
	for _, tc := range []struct {
		name string
		a    *answer
		want string // the error, or its start if it ends in a space
	}{
		{"unsigned", config(t, mk(2, nil)), errUnsigned},
		{"unsigned, gzip", config(t, mk(2, nil)).gzip(t), errUnsigned},
		{"another key", config(t, mk(2, other)), errUnsigned},
		{"a signature that does not verify", config(t, edit(good, func(c *edgeconfig.Config) {
			c.Signatures = slices.Clone(c.Signatures)
			c.Signatures[0].Sig = mk(3, key).Signatures[0].Sig
		})), "edgeconfig: invalid signature by trusted key " + edgeconfig.KeyID(pub)},
		{"nine signatures", config(t, edit(good, func(c *edgeconfig.Config) {
			c.Signatures = slices.Repeat(c.Signatures, 9)
		})), "edgeconfig: 9 signatures exceeds limit 8"},
		{"edited", config(t, edited),
			fmt.Sprintf("configsync: poll: edgeconfig: digest mismatch (have %s, computed %s)", good.Digest, edgeconfig.ComputeDigest(edited))},
		{"a later schema", config(t, edit(good, func(c *edgeconfig.Config) { c.Schema = edgeconfig.SchemaVersion + 1 })),
			fmt.Sprintf("configsync: poll: edgeconfig: unsupported schema %d (this build supports %d..%d)", edgeconfig.SchemaVersion+1, edgeconfig.MinSchema, edgeconfig.SchemaVersion)},
		{"truncated", &answer{body: config(t, good).body[:1000]}, decode},
		{"truncated gzip", &answer{body: config(t, good).gzip(t).body[:700], encoding: "gzip"}, decode + "unexpected EOF"},
		{"garbage", &answer{body: []byte(`{"epoch":"` + testEpoch + `","rev":2,"zones":x}`)}, decode},
		{"not gzip", &answer{body: config(t, good).body, encoding: "gzip"}, "configsync: poll: gunzip: gzip: invalid header"},
		{"an over-long epoch", config(t, edit(good, func(c *edgeconfig.Config) { c.Epoch = strings.Repeat("e", 200) })),
			"configsync: poll: edgeconfig: epoch of 200 bytes exceeds the limit of 128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, inTurn(config(t, mk(1, key)), tc.a))
			logs := &trustLogBuf{}
			e := polling(t, h.url, pub, Options{Logger: slog.New(slog.NewTextHandler(logs, nil))})
			runSyncLoop(t, e, configsync.Version{})
			polls := h.waitPolls(t, 3)

			ver := configsync.Of(good)
			switch tc.name {
			case "not gzip": // no version anywhere
				ver = configsync.Version{}
			case "an over-long epoch":
				ver = boundVersion(configsync.Version{Epoch: strings.Repeat("e", 200), Rev: 2})
			}
			st := polls[2].Status
			ok := st.Error == tc.want || strings.HasSuffix(tc.want, " ") && strings.HasPrefix(st.Error, tc.want)
			if !ok || st.Rejected == nil || *st.Rejected != ver {
				t.Fatalf("reported: rejected %+v, error %q; want %+v, %q", st.Rejected, st.Error, ver, tc.want)
			}
			if n := e.rejects.Value(); n != 1 {
				t.Fatalf("%d rejects counted, want 1", n)
			}
			if got := logLines(logs.String(), "level=ERROR", "config rejected; keeping the current config", fmt.Sprintf("rev=%d", ver.Rev), strconv.Quote(st.Error)); len(got) != 1 {
				t.Fatalf("%d log lines of the refusal in:\n%s", len(got), logs)
			}
			if st.Applied.Rev != 1 || do(e.Handler(), "GET", "http://"+testHost+"/").Code != http.StatusOK {
				t.Fatalf("revision %d applied, want 1 still served", st.Applied.Rev)
			}
			if have := polls[2].Have; have.Rev != 1 {
				t.Fatalf("the edge asks from revision %d, want 1: it would not get the config again", have.Rev)
			}
		})
	}
}

// 12 KB that nobody signed can take 3 GB when they are decoded. The edge
// refuses them in a small constant amount of memory. The test serves a tenth
// of that.
func TestRefusedConfigMemory(t *testing.T) {
	pub, _ := newKey(t)
	body := fmt.Appendf(nil, `{"schema":1,"epoch":"%s","rev":2,"digest":"%064d","generated":"2026-03-01T12:00:00Z","platform":{},"zones":[{}`, testEpoch, 0)
	body = append(body, bytes.Repeat([]byte(",{}"), 400_000)...)
	a := (&answer{body: append(body, "]}"...)}).gzip(t)
	if len(a.body) > 3<<10 {
		t.Fatalf("an answer of %d bytes", len(a.body))
	}
	h := newHost(t, inTurn(a))
	e := polling(t, h.url, pub, Options{})
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	runSyncLoop(t, e, configsync.Version{})
	waitFor(t, 20*time.Second, "the refusal", func() bool { return e.rejects.Value() == 1 })
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > 8<<20 {
		t.Fatalf("refusing %d bytes took %d KB of memory", len(a.body), got>>10)
	} else {
		t.Logf("refusing %d bytes took %d KB of memory", len(a.body), got>>10)
	}
	if st := e.Status(); !strings.Contains(st.Error, "digest mismatch") || st.Rejected.Rev != 2 {
		t.Fatalf("error %q", st.Error)
	}
}

// What nobody signed does not decide what the edge asks for: it gets the
// genuine config of a revision that an answer in its place named first, and
// one that was signed with a wrong key and then again with a trusted one.
func TestRefusedRevisionIsTakenOnceTrusted(t *testing.T) {
	pub, key := newKey(t)
	_, other := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	hub := func(target bool, c *edgeconfig.Config) http.Handler {
		o := configsync.HubOptions{Logger: quietLogger()}
		if target {
			o.Target = func(string, string) (uint64, bool) { return c.Rev, true }
		}
		h := configsync.NewHub(o)
		h.Publish(c)
		return h.Handler()
	}
	for _, tc := range []struct {
		name  string
		first http.Handler
	}{
		{"unsigned", nil},
		{"signed with a wrong key", hub(false, mk(2, other))},
	} {
		for _, target := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, target %v", tc.name, target), func(t *testing.T) {
				unsigned := config(t, mk(2, nil))
				var control atomic.Pointer[http.Handler]
				if tc.first == nil {
					var hijacked http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
						w.Header().Set("Content-Type", edgeconfig.ContentType)
						_, _ = w.Write(unsigned.body)
					})
					control.Store(&hijacked)
				} else {
					control.Store(&tc.first)
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*control.Load()).ServeHTTP(w, r) }))
				t.Cleanup(srv.Close)
				e := polling(t, srv.URL, pub, Options{})
				mustLoad(t, e, mk(1, key))
				runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 1})
				waitFor(t, 10*time.Second, "a refusal", func() bool { return e.rejects.Value() > 0 })
				genuine := hub(target, mk(2, key))
				control.Store(&genuine)
				waitFor(t, 10*time.Second, "the genuine revision 2", func() bool { return e.Status().Applied.Rev == 2 })
				if st := e.Status(); st.Rejected != nil || st.Error != "" {
					t.Errorf("the edge runs revision 2 and still reports that it rejected %v: %q", *st.Rejected, st.Error)
				}
			})
		}
	}
}

// The edge waits after every config it refuses, or checked for nothing, longer
// each time, whatever it is sent: the count starts again only with a config it
// takes, not with an answer without a config, which anyone can give.
func TestRefusalsBackOff(t *testing.T) {
	pub, key := newKey(t)
	_, other := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	first, same := config(t, mk(1, key)), config(t, mk(7, other))
	var different []*answer
	for i := range 10 {
		different = append(different, config(t, mk(uint64(i+2), nil)))
	}
	later := *mk(7, key)
	later.Schema = edgeconfig.SchemaVersion + 1
	other204 := func(a *answer) func(int) *answer {
		return func(n int) *answer {
			if n%2 == 0 {
				return nil
			}
			return a
		}
	}
	for _, tc := range []struct {
		name    string
		next    func(n int) *answer // after revision 1
		polls   int                 // for 6 such configs and the poll after them, answered 204
		rejects uint64
	}{
		{"the same config each time", func(int) *answer { return same }, 7, 6},
		{"another revision each time", func(n int) *answer { return different[n%len(different)] }, 7, 6},
		{"every other answer is empty", other204(same), 13, 6},
		{"a later schema, every other answer is empty", other204(config(t, &later)), 13, 6},
		{"the version it has, every other answer is empty", other204(config(t, mk(1, nil))), 13, 0},
		{"cut short, every other answer is empty", other204(&answer{body: same.body, cut: true}), 13, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, func(n int) *answer {
				switch n {
				case 0:
					return first
				case tc.polls:
					return nil
				}
				return tc.next(n - 1)
			})
			e := polling(t, h.url, pub, Options{})
			e.backoffMin, e.backoffMax = 9*time.Millisecond, 90*time.Millisecond
			pauses := recordPauses(e)
			start := time.Now()
			ctx, stop := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { e.syncLoop(ctx, configsync.Version{}); close(done) }()
			h.waitPolls(t, 1+tc.polls)
			took := time.Since(start)
			stop()
			<-done
			want := []time.Duration{9, 18, 36, 72, 90, 90}
			var total time.Duration
			for i := range want {
				want[i] *= time.Millisecond
				total += want[i]
			}
			if got := pauses(); !slices.Equal(got, want) || took < total {
				t.Fatalf("pauses %v in %v, want %v", got, took, want)
			}
			if n := e.rejects.Value(); n != tc.rejects {
				t.Fatalf("%d rejects counted, want %d", n, tc.rejects)
			}
		})
	}

	// A config it takes starts the count again.
	for name, a := range map[string]*answer{"refused": same, "cut short": {body: same.body, cut: true}} {
		t.Run("restart, "+name, func(t *testing.T) {
			h := newHost(t, inTurn(a, a, a, first, a))
			e := polling(t, h.url, pub, Options{})
			pauses := recordPauses(e)
			runSyncLoop(t, e, configsync.Version{})
			h.waitPolls(t, 6)
			const ms = time.Millisecond
			if got, want := pauses(), []time.Duration{5 * ms, 10 * ms, 20 * ms, 5 * ms}; !slices.Equal(got, want) {
				t.Fatalf("pauses %v, want %v", got, want)
			}
		})
	}
}

// The edge needs nothing from a config of the version it runs, one its
// watchdog reverted, or its last good one, so it does not matter that the
// control plane signs them with a key it does not trust, or that they do not
// decode: they are no rejection, it goes back to the last good one (an aborted
// rollout), and does not ask for them again.
func TestUntrustedConfigOfKnownVersion(t *testing.T) {
	pub, key := newKey(t)
	_, other := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	var logs *trustLogBuf
	// start runs revision 1, last known good, then 2, which panics.
	start := func(t *testing.T) (*Edge, *host, func(*answer)) {
		logs = &trustLogBuf{}
		var next atomic.Pointer[answer]
		h := newHost(t, func(int) *answer { return next.Swap(nil) })
		clock := newClock()
		e := polling(t, h.url, pub, Options{Now: clock.Now, Chaos: panicOn(2), Logger: slog.New(slog.NewTextHandler(logs, nil))})
		mustLoad(t, e, mk(1, key))
		markGood(t, e, clock)
		runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 1})
		serve := func(a *answer) {
			t.Helper()
			next.Store(a)
			waitFor(t, 10*time.Second, "the answer to be fetched", func() bool { return next.Load() == nil })
			n := len(h.seen())
			h.waitPolls(t, n+2)
		}
		serve(config(t, mk(2, key)))
		if st := e.Status(); st.Applied.Rev != 2 {
			t.Fatalf("setup: revision %d", st.Applied.Rev)
		}
		return e, h, serve
	}
	check := func(t *testing.T, e *Edge, h *host, applied, have uint64, rejects uint64, errText string) {
		t.Helper()
		st, polls := e.Status(), h.seen()
		if st.Applied.Rev != applied || e.rejects.Value() != rejects || !strings.HasPrefix(st.Error, errText) || (errText == "") != (st.Rejected == nil) {
			t.Fatalf("applied %d, %d rejects, rejected %v, error %q; want revision %d, %d rejects, %q", st.Applied.Rev, e.rejects.Value(), st.Rejected, st.Error, applied, rejects, errText)
		}
		if p := polls[len(polls)-1]; p.Have.Rev != have {
			t.Fatalf("the edge asks from revision %d, want %d", p.Have.Rev, have)
		}
	}
	revert := func(t *testing.T, e *Edge) {
		t.Helper()
		do(e.Handler(), "GET", "http://"+testHost+"/")
		e.checkWatchdog()
		if st := e.Status(); st.Applied.Rev != 1 {
			t.Fatalf("setup: revision %d after the fault", st.Applied.Rev)
		}
	}

	t.Run("last good", func(t *testing.T) {
		e, h, serve := start(t)
		serve(config(t, mk(1, other)))
		check(t, e, h, 1, 1, 0, "")
	})
	t.Run("last good, other content", func(t *testing.T) {
		e, h, serve := start(t)
		c := mk(3, other)
		c.Rev = 1
		if err := edgeconfig.Sign(c, other); err != nil {
			t.Fatal(err)
		}
		serve(config(t, c))
		check(t, e, h, 2, 2, 1, errUnsigned)
		serve(config(t, mk(1, other))) // the last good one itself
		check(t, e, h, 1, 1, 1, "")
	})
	t.Run("live", func(t *testing.T) {
		e, h, serve := start(t)
		edited := *mk(2, key)
		edited.Zones = nil
		// What it asked from.
		for _, a := range []*answer{config(t, mk(2, nil)), config(t, &edited), {body: config(t, mk(2, key)).body[:1000]}} {
			serve(a)
			check(t, e, h, 2, 2, 0, "")
		}
		if got := logLines(logs.String(), "level=WARN", "config refused; the edge needs none for this revision", "rev=2", "decode: cut short"); len(got) != 1 {
			t.Fatalf("%d log lines of the answer that was cut short in:\n%s", len(got), logs)
		}
		revert(t, e)
		serve(config(t, mk(1, other))) // what it runs, not what it asked from
		check(t, e, h, 1, 1, 0, "watchdog: ")
	})
	t.Run("reverted", func(t *testing.T) {
		e, h, serve := start(t)
		revert(t, e)
		serve(config(t, mk(3, key)))
		check(t, e, h, 3, 3, 0, "watchdog: ")
		serve(config(t, mk(2, other)))
		check(t, e, h, 3, 2, 0, "watchdog: ")
		serve(config(t, mk(4, key)))
		serve(&answer{body: config(t, mk(2, key)).body[:1000]})
		check(t, e, h, 4, 2, 0, "watchdog: ")
	})
}

// A refusal reaches the control plane at once, however long the edge waits
// before its next poll, also while a 404 suspends the other report requests.
func TestRefusalIsReportedAtOnce(t *testing.T) {
	pub, key := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	for _, suspended := range []bool{false, true} {
		t.Run(fmt.Sprintf("report requests suspended %v", suspended), func(t *testing.T) {
			h := newHost(t, inTurn(config(t, mk(1, key)), config(t, mk(2, nil))))
			reports := make(chan configsync.Status, 10)
			var down atomic.Bool
			down.Store(suspended)
			h.report = func(w http.ResponseWriter, st configsync.Status) {
				if down.Swap(false) {
					http.NotFound(w, nil)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				reports <- st
			}
			e := polling(t, h.url, pub, Options{})
			if suspended {
				e.reportOnce(t.Context(), time.Second)
				if down.Load() {
					t.Fatal("setup: no report request")
				}
			}
			e.backoffMin, e.backoffMax = time.Hour, time.Hour
			runSyncLoop(t, e, configsync.Version{})
			select {
			case st := <-reports:
				if st.Rejected == nil || st.Rejected.Rev != 2 || st.Error != errUnsigned || st.Applied.Rev != 1 {
					t.Fatalf("reported %+v", st)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the refusal was not reported")
			}
			if n := len(h.seen()); n != 2 {
				t.Fatalf("%d polls, want 2: the edge did not wait", n)
			}
		})
	}
}

// A control plane without report requests hears of a refusal with the next
// poll, after the first and shortest pause: failures to reach the control
// plane before it, a restart with another key for example, do not count.
func TestRefusalWithoutReportEndpoint(t *testing.T) {
	pub, _ := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	unsigned := config(t, mk(2, nil))
	h := newHost(t, func(n int) *answer {
		switch {
		case n < 5:
			return &answer{body: unsigned.body, cut: true}
		case n == 5:
			return unsigned
		}
		return nil
	})
	h.report = func(w http.ResponseWriter, _ configsync.Status) { http.NotFound(w, nil) }
	e := polling(t, h.url, pub, Options{})
	pauses := recordPauses(e)
	runSyncLoop(t, e, configsync.Version{})
	polls := h.waitPolls(t, 7)
	if st := polls[6].Status; st.Rejected == nil || st.Error != errUnsigned {
		t.Fatalf("the poll after the refusal carries %+v", st)
	}
	const ms = time.Millisecond
	if got, want := pauses(), []time.Duration{5 * ms, 10 * ms, 20 * ms, 20 * ms, 20 * ms, 5 * ms}; !slices.Equal(got, want) {
		t.Fatalf("pauses %v, want %v", got, want)
	}
}

// A connection that is cut off says nothing about the config: nothing is
// rejected, and the config is taken from the next answer.
func TestCutConnectionIsNoRejection(t *testing.T) {
	pub, key := newKey(t)
	good := config(t, signer(t, newOrigin(t, "a").URL)(1, key))
	h := newHost(t, inTurn(&answer{body: good.body, cut: true}, &answer{body: good.gzip(t).body, encoding: "gzip", cut: true}, good))
	logs := &trustLogBuf{}
	e := polling(t, h.url, pub, Options{Logger: slog.New(slog.NewTextHandler(logs, nil))})
	runSyncLoop(t, e, configsync.Version{})
	waitFor(t, 10*time.Second, "revision 1", func() bool { return e.Status().Applied.Rev == 1 })
	if st := e.Status(); st.Rejected != nil || st.Error != "" || e.rejects.Value() != 0 {
		t.Fatalf("rejected %v, error %q, %d rejects", st.Rejected, st.Error, e.rejects.Value())
	}
	if got := logLines(logs.String(), "config source unavailable", "configsync: poll: unexpected EOF"); len(got) != 2 {
		t.Fatalf("%d log lines in:\n%s", len(got), logs)
	}
}

// A config of a later build passes the check whole: the edge runs it and
// names the settings it ignores. Without a signature, or with one of those
// settings changed, it is refused.
func TestLaterBuildConfigOverHTTP(t *testing.T) {
	pub, key := newKey(t)
	c := newerConfig(t, testConfig(t, 1, newOrigin(t, "a").URL), laterSettings)
	unsigned := config(t, c)
	if err := edgeconfig.Sign(c, key); err != nil {
		t.Fatal(err)
	}
	signed := config(t, c)
	changed := &answer{body: bytes.Replace(signed.body, []byte(`"x_test_setting":true`), []byte(`"x_test_setting":null`), 1)}
	h := newHost(t, inTurn(unsigned, changed.gzip(t), signed.gzip(t)))
	e := polling(t, h.url, pub, Options{})
	runSyncLoop(t, e, configsync.Version{})
	polls := h.waitPolls(t, 4)
	if a, b := polls[1].Status.Error, polls[2].Status.Error; a != errUnsigned || !strings.Contains(b, "digest mismatch") {
		t.Fatalf("errors %q, %q", a, b)
	}
	if st := polls[3].Status; st.Applied.Rev != 1 || st.AppliedDigest != c.Digest || !slices.Equal(st.IgnoredSettings, laterPaths) || e.rejects.Value() != 2 {
		t.Fatalf("status %+v, %d rejects", st, e.rejects.Value())
	}
}

// flushFunc is a source with the given Flush.
type flushFunc struct {
	*fakeSource
	flush func(context.Context) error
}

func (f *flushFunc) Flush(ctx context.Context) error { return f.flush(ctx) }

// A refusal is recorded also when the watchdog ends the poll in the same
// moment, and the report of the revert does not wait for the pause either.
func TestRefusalDuringAKick(t *testing.T) {
	mk := signer(t, newOrigin(t, "a").URL)
	flushed := make(chan struct{}, 1)
	src := &flushFunc{&fakeSource{}, func(context.Context) error { flushed <- struct{}{}; return nil }}
	src.next = func(ctx context.Context, _ configsync.Version) (*edgeconfig.Config, error) {
		<-ctx.Done()
		return nil, &configsync.RejectError{Version: configsync.Version{Epoch: testEpoch, Rev: 3}, Err: edgeconfig.ErrUnsigned}
	}
	clock := newClock()
	e := newTestEdge(t, Options{Source: src, Now: clock.Now, Chaos: panicOn(2)})
	e.backoffMin, e.backoffMax = time.Hour, time.Hour
	mustLoad(t, e, mk(1, nil))
	markGood(t, e, clock)
	mustLoad(t, e, mk(2, nil))
	runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 2})
	waitFor(t, 10*time.Second, "a poll", func() bool { _, ok := src.firstHave(); return ok })
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	select {
	case <-flushed:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was flushed")
	}
	st, _ := src.lastReport()
	if st.Rejected == nil || st.Rejected.Rev != 3 || e.rejects.Value() != 1 || st.Reverted == nil || st.Applied.Rev != 1 {
		t.Fatalf("reported %+v, %d rejects", st, e.rejects.Value())
	}
}

// refusing returns a source that refuses a config on every poll and hands
// every report to flush.
func refusing(flush func(context.Context) error) *flushFunc {
	src := &flushFunc{&fakeSource{}, flush}
	src.next = func(context.Context, configsync.Version) (*edgeconfig.Config, error) {
		return nil, &configsync.RejectError{Version: configsync.Version{Epoch: testEpoch, Rev: 3}, Err: edgeconfig.ErrUnsigned}
	}
	return src
}

// A control plane that takes a report request and never answers it does not
// keep the edge from asking for its config: the report of a refusal has the
// time limit of every report.
func TestReportOfARefusalIsBounded(t *testing.T) {
	limits := make(chan time.Duration, 1)
	src := refusing(func(ctx context.Context) error {
		until, ok := ctx.Deadline()
		if !ok {
			until = time.Now().Add(1000 * time.Hour)
		}
		select {
		case limits <- time.Until(until):
		default:
		}
		return ctx.Err()
	})
	runSyncLoop(t, newTestEdge(t, Options{Source: src}), configsync.Version{})
	select {
	case d := <-limits:
		if d > reportTimeout {
			t.Fatalf("the report of a refusal may take %v, want at most %v", d, reportTimeout)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("nothing was flushed")
	}
}

// A report of a refusal that cannot be delivered (a control plane without
// report requests answers 404) is no fault: the edge says nothing about it
// and carries on.
func TestReportOfARefusalFails(t *testing.T) {
	src := refusing(func(context.Context) error { return errors.New("no report endpoint") })
	logs := &trustLogBuf{}
	e := newTestEdge(t, Options{Source: src, Logger: slog.New(slog.NewTextHandler(logs, nil))})
	runSyncLoop(t, e, configsync.Version{})
	waitFor(t, 10*time.Second, "3 refusals", func() bool { return e.rejects.Value() >= 3 })
	for _, l := range logLines(logs.String(), "") {
		if !strings.Contains(l, "config rejected; keeping the current config") {
			t.Errorf("logged beside the refusals: %s", l)
		}
	}
	if n := e.reportErrors.Value(); n != 0 {
		t.Errorf("%d report errors counted", n)
	}
}

// Configs that the edge needs nothing from cost time to check like any other:
// it waits after each, longer every time, however they alternate. The admin
// server shows the version it asks from.
func TestKnownVersionsBackOff(t *testing.T) {
	pub, key := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	live, reverted := config(t, mk(1, nil)), config(t, mk(2, nil))
	h := newHost(t, inTurn(reverted, live, reverted, live, reverted))
	clock := newClock()
	e := polling(t, h.url, pub, Options{Now: clock.Now, Chaos: panicOn(2)})
	mustLoad(t, e, mk(1, key))
	markGood(t, e, clock)
	mustLoad(t, e, mk(2, key))
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("setup: %+v", st)
	}
	e.disarmPoll()
	e.takeKick()
	pauses := recordPauses(e)
	runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 1})
	polls := h.waitPolls(t, 6)
	var have []uint64
	for _, p := range polls[:6] {
		have = append(have, p.Have.Rev)
	}
	if want := []uint64{1, 2, 1, 2, 1, 2}; !slices.Equal(have, want) {
		t.Fatalf("the edge asked from %v, want %v", have, want)
	}
	const ms = time.Millisecond
	if got, want := pauses(), []time.Duration{5 * ms, 10 * ms, 20 * ms, 20 * ms, 20 * ms}; !slices.Equal(got, want) {
		t.Fatalf("pauses %v, want %v", got, want)
	}
	if n := e.rejects.Value(); n != 0 {
		t.Fatalf("%d rejects counted", n)
	}
	e.mu.Lock()
	fetched := e.fetched
	e.mu.Unlock()
	if fetched.Rev != 2 {
		t.Fatalf("the admin server shows revision %d as fetched, the edge asks from 2", fetched.Rev)
	}
}

// Going back to the last good config on a refused answer swaps the live
// config, so it waits for a swap in progress like Load: the runtimes are
// reconciled in the order of the swaps.
func TestRefusalSwapsInOrder(t *testing.T) {
	pub, key := newKey(t)
	_, other := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	h := newHost(t, inTurn(config(t, mk(1, other))))
	clock := newClock()
	e := polling(t, h.url, pub, Options{Now: clock.Now})
	mustLoad(t, e, mk(1, key))
	markGood(t, e, clock)
	mustLoad(t, e, mk(2, key))
	e.loadMu.Lock() // a swap in progress
	runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 2})
	h.waitPolls(t, 1)
	time.Sleep(100 * time.Millisecond) // for an edge that does not wait
	rev := e.Status().Applied.Rev
	e.loadMu.Unlock()
	if rev != 2 {
		t.Fatalf("revision %d went live during another swap", rev)
	}
	waitFor(t, 10*time.Second, "the last good config", func() bool { return e.Status().Applied.Rev == 1 })
}

// Load checks the signatures itself, also of a config whose source did not:
// one that is no TrustSetter, or that changed the config after the check.
func TestLoadChecksSignatures(t *testing.T) {
	pub, key := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	src := &fakeSource{}
	served := []*edgeconfig.Config{mk(1, key), mk(2, nil)}
	src.next = func(ctx context.Context, _ configsync.Version) (*edgeconfig.Config, error) {
		if len(served) == 0 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		c := served[0]
		served = served[1:]
		return c, nil
	}
	e := newTestEdge(t, Options{Source: src, TrustedKeys: edgeconfig.NewKeys(pub)})
	runSyncLoop(t, e, configsync.Version{})
	waitFor(t, 10*time.Second, "a refusal", func() bool { return e.rejects.Value() == 1 })
	if st := e.Status(); st.Applied.Rev != 1 || st.Rejected == nil || st.Rejected.Rev != 2 || st.Error != errUnsigned {
		t.Fatalf("status %+v", st)
	}
}

// What a refused config claims to be is no longer reported once the edge has
// taken an earlier revision: nobody vouched for that number. The control plane
// would take it for a refusal of its own config with that number, halt that
// rollout before any edge saw it, and until then tell everyone who waits for
// an earlier revision that the edge refused it. A config that was signed and
// does not load stays reported.
func TestRefusedClaimIsForgotten(t *testing.T) {
	pub, key := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	broken := mk(9, nil)
	broken.Pools = append(broken.Pools, broken.Pools[0]) // two of one name
	if err := edgeconfig.Sign(broken, key); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		c    *edgeconfig.Config
		kept bool
	}{{"unsigned", mk(9, nil), false}, {"signed, does not load", broken, true}} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHost(t, inTurn(config(t, mk(1, key)), config(t, tc.c), config(t, mk(2, key))))
			e := polling(t, h.url, pub, Options{})
			runSyncLoop(t, e, configsync.Version{})
			polls := h.waitPolls(t, 4)
			if st := polls[2].Status; st.Rejected == nil || st.Rejected.Rev != 9 || st.Error == "" {
				t.Fatalf("setup: the refusal is not reported: %+v", st)
			}
			if st := polls[3].Status; st.Applied.Rev != 2 || (st.Rejected != nil) != tc.kept || (st.Error != "") != tc.kept {
				t.Fatalf("revision %d applied, rejected %+v, error %q; want the refusal reported: %v", st.Applied.Rev, st.Rejected, st.Error, tc.kept)
			}
		})
	}
}

// The control plane hears at once that the watchdog reverted a config, also
// while the edge waits after an answer it could not use.
func TestRevertDuringAPauseIsReported(t *testing.T) {
	pub, key := newKey(t)
	mk := signer(t, newOrigin(t, "a").URL)
	unsigned := config(t, mk(9, nil))
	for name, a := range map[string]*answer{"refused": unsigned, "cut short": {body: unsigned.body, cut: true}} {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, inTurn(a))
			clock := newClock()
			e := polling(t, h.url, pub, Options{Now: clock.Now, Chaos: panicOn(2)})
			e.backoffMin, e.backoffMax = time.Hour, time.Hour
			pauses := recordPauses(e)
			mustLoad(t, e, mk(1, key))
			markGood(t, e, clock)
			mustLoad(t, e, mk(2, key))
			runSyncLoop(t, e, configsync.Version{Epoch: testEpoch, Rev: 2})
			waitFor(t, 10*time.Second, "the pause", func() bool { return len(pauses()) == 1 })
			do(e.Handler(), "GET", "http://"+testHost+"/")
			e.checkWatchdog()
			if st := h.waitPolls(t, 2)[1].Status; st.Reverted == nil || st.Applied.Rev != 1 {
				t.Fatalf("reported %+v", st)
			}
		})
	}
}
