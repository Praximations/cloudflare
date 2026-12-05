package security

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

const (
	testZoneID   = "z1"
	testZoneName = "example.com"
	testRev      = 7
)

var t0 = time.Unix(1_700_000_000, 0)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: t0} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// seqReader is a deterministic Rand.
type seqReader struct {
	mu sync.Mutex
	n  byte
}

func (s *seqReader) Read(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range b {
		s.n++
		b[i] = s.n
	}
	return len(b), nil
}

// env is a test environment: a runtime with a fake clock, a deterministic
// Rand and a discarded log, and an origin that records what it received.
type testEnv struct {
	t      *testing.T
	clock  *fakeClock
	rt     *Runtime
	view   *View
	origin *origin
}

type origin struct {
	mu      sync.Mutex
	calls   int
	bodies  []string
	caches  []*reqctx.CacheDirective
	headers []http.Header
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		b = []byte("read error: " + err.Error())
	}
	info := reqctx.From(r.Context())
	o.mu.Lock()
	o.calls++
	o.bodies = append(o.bodies, string(b))
	o.caches = append(o.caches, info.Cache)
	o.headers = append(o.headers, r.Header.Clone())
	o.mu.Unlock()
	w.Header().Set("X-Origin", "1")
	_, _ = io.WriteString(w, "origin")
}

func (o *origin) count() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.calls
}

func (o *origin) lastBody() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.bodies) == 0 {
		return ""
	}
	return o.bodies[len(o.bodies)-1]
}

func (o *origin) lastHeader() http.Header {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.headers) == 0 {
		return nil
	}
	return o.headers[len(o.headers)-1]
}

func (o *origin) lastCache() *reqctx.CacheDirective {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.caches) == 0 {
		return nil
	}
	return o.caches[len(o.caches)-1]
}

func newTestEnv(t *testing.T, o Options, cfg *edgeconfig.Config) *testEnv {
	t.Helper()
	e := &testEnv{t: t, clock: newClock(), origin: &origin{}}
	if o.Now == nil {
		o.Now = e.clock.Now
	}
	if o.Rand == nil {
		o.Rand = &seqReader{}
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if o.ChallengeDifficulty == 0 {
		o.ChallengeDifficulty = 8
	}
	e.rt = NewRuntime(o)
	e.build(cfg)
	return e
}

func (e *testEnv) build(cfg *edgeconfig.Config) {
	e.t.Helper()
	v, err := e.rt.Build(cfg)
	if err != nil {
		e.t.Fatalf("Build: %v", err)
	}
	e.view = v
}

// handler is Security -> CachePhase -> origin.
func (e *testEnv) handler() http.Handler {
	return e.view.Security(e.view.CachePhase(e.origin))
}

// do serves r through the pipeline with a fresh reqctx.Info.
func (e *testEnv) do(r *http.Request) (*httptest.ResponseRecorder, *reqctx.Info) {
	e.t.Helper()
	info := testInfo(r)
	rec := httptest.NewRecorder()
	e.handler().ServeHTTP(rec, r.WithContext(reqctx.With(r.Context(), info)))
	return rec, info
}

func httptestRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func testInfo(r *http.Request) *reqctx.Info {
	info := &reqctx.Info{
		ID: "req-1", ConfigRev: testRev, ZoneID: testZoneID, ZoneName: testZoneName,
		Host: normalizeHost(r.Host), TLS: r.TLS != nil,
	}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		info.ClientIP = ap.Addr()
	}
	return info
}

func req(method, target string, body string) *http.Request {
	var b io.Reader
	if body != "" {
		b = bytes.NewBufferString(body)
	}
	r := httptest.NewRequest(method, target, b)
	r.Host = testZoneName
	r.RemoteAddr = "198.51.100.7:1234"
	return r
}

// ---- config builders ----------------------------------------------------------

func config(p *edgeconfig.Policy) *edgeconfig.Config {
	return &edgeconfig.Config{Rev: testRev, Zones: []edgeconfig.Zone{{ID: testZoneID, Name: testZoneName, Policy: p}}}
}

func pol(phases ...edgeconfig.Phase) *edgeconfig.Policy {
	return &edgeconfig.Policy{Phases: phases, ChallengeKey: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="}
}

func phase(name string, rules ...edgeconfig.Rule) edgeconfig.Phase {
	return edgeconfig.Phase{Name: name, Rules: rules}
}

func rule(id, expr, action string) edgeconfig.Rule {
	return edgeconfig.Rule{ID: id, Expression: expr, Action: action}
}

func withParams(r edgeconfig.Rule, p edgeconfig.ActionParams) edgeconfig.Rule {
	r.Params = &p
	return r
}

func simulated(r edgeconfig.Rule) edgeconfig.Rule {
	r.Simulate = true
	return r
}

func decisions(info *reqctx.Info) []reqctx.Decision { return info.Decisions() }

var (
	reExp   = regexp.MustCompile(`name="exp" value="(\d+)"`)
	reSalt  = regexp.MustCompile(`name="salt" value="([0-9a-f]+)"`)
	reValue = regexp.MustCompile(`var C="([0-9a-f]+)",D=(\d+)`)
	reURL   = regexp.MustCompile(`name="url" value="([^"]*)"`)
)
