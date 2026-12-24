package edge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

func TestNewValidatesOptions(t *testing.T) {
	src := &fakeSource{}
	tests := []struct {
		name string
		o    Options
		want string
	}{
		{"no source", Options{EdgeID: "e"}, "Source is required"},
		{"no edge ID", Options{Source: src}, "EdgeID is required"},
		{"edge ID too long", Options{Source: src, EdgeID: strings.Repeat("x", configsync.MaxEdgeIDLen+1)}, "longer than"},
		{"edge ID with a line break", Options{Source: src, EdgeID: "e\nf"}, "Options.EdgeID: configsync: edge ID holds a control character"},
		{"tunnel listener without TLS", Options{Source: src, EdgeID: "e", TunnelAddr: "127.0.0.1:0"}, "TunnelTLS is required"},
		{"blank admin token", Options{Source: src, EdgeID: "e", AdminToken: " \n"}, "AdminToken is blank"},
		{"expiry fraction above 1", Options{Source: src, EdgeID: "e", CertExpiryWarningFraction: 1.5}, "CertExpiryWarningFraction"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, err := New(tc.o)
			if err == nil {
				_ = e.Close()
				t.Fatal("New succeeded")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestNotReadyBeforeFirstLoad(t *testing.T) {
	e := newTestEdge(t, Options{})
	rec := do(e.Handler(), "GET", "http://"+testHost+"/")
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("X-Edge-Error") != "not_ready" {
		t.Fatalf("status %d, X-Edge-Error %q", rec.Code, rec.Header().Get("X-Edge-Error"))
	}
	if e.Ready() {
		t.Fatal("Ready before any config")
	}
	if v := e.dnsView(); v != nil {
		t.Fatal("dns view before any config")
	}
	if st := e.Status(); st.Applied != (configsync.Version{}) || st.EdgeID != "edge-1" {
		t.Fatalf("status before load: %+v", st)
	}
}

func TestLoadServesHTTPAndDNS(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{Cohort: "canary", Labels: map[string]string{"region": "eu"}})
	cfg := testConfig(t, 1, origin.URL)
	mustLoad(t, e, cfg)

	rec := do(e.Handler(), "GET", "http://"+testHost+"/path?q=1")
	if rec.Code != http.StatusOK || rec.Body.String() != "origin:a" {
		t.Fatalf("proxied request: %d %q (X-Edge-Error %q)", rec.Code, rec.Body.String(), rec.Header().Get("X-Edge-Error"))
	}
	if origin.hits.Load() != 1 {
		t.Fatalf("origin hits = %d", origin.hits.Load())
	}
	if rec := do(e.Handler(), "GET", "http://unknown.test/"); rec.Header().Get("X-Edge-Error") != "unknown_host" {
		t.Fatalf("unknown host: %d %q", rec.Code, rec.Header().Get("X-Edge-Error"))
	}

	// DNS through the live generation's view: the proxied name answers
	// with the edge addresses, the plain record with its own.
	for _, tc := range []struct {
		name string
		want []string
	}{
		{testHost, []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}},
		{"api." + testZoneName, []string{"192.0.2.10"}},
	} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(tc.name), dns.TypeA)
		resp := e.dnsView().Resolve(q, false)
		if resp.Rcode != dns.RcodeSuccess || !resp.Authoritative {
			t.Fatalf("%s: rcode %s aa=%v", tc.name, dns.RcodeToString[resp.Rcode], resp.Authoritative)
		}
		if got := answerIPs(resp); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Fatalf("%s: answers %v, want %v", tc.name, got, tc.want)
		}
	}

	st := e.Status()
	if st.Applied != configsync.Of(cfg) || st.Rejected != nil || st.Error != "" {
		t.Fatalf("status after load: applied %+v rejected %+v error %q", st.Applied, st.Rejected, st.Error)
	}
	if st.Cohort != "canary" || st.Labels["region"] != "eu" {
		t.Fatalf("identity: %+v", st)
	}
	if len(st.Alarms) != 0 {
		t.Fatalf("alarms: %v", st.Alarms)
	}
}

func answerIPs(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			out = append(out, a.A.String())
		case *dns.AAAA:
			out = append(out, a.AAAA.String())
		}
	}
	return out
}

func TestChallengeVerifyEndpointIsServedBySecurity(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	mustLoad(t, e, testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		// A host without a "/" route: only Security can answer the
		// verify endpoint.
		c.Zones[0].Hosts[0].Routes[0].PathPrefix = "/app"
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{{Name: "firewall", Rules: []edgeconfig.Rule{
			{ID: "log", Expression: `http.request.uri.path eq "/never"`, Action: "log"},
		}}}}
	}))
	rec := do(e.Handler(), "POST", "http://"+testHost+"/.well-known/edge-challenge/verify")
	if got := rec.Header().Get("X-Edge-Error"); got == "no_route" || rec.Code == http.StatusNotFound {
		t.Fatalf("verify endpoint routed like a request: %d %q", rec.Code, got)
	}
	if origin.hits.Load() != 0 {
		t.Fatal("the verify endpoint reached the origin")
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/other"); rec.Header().Get("X-Edge-Error") != "no_route" {
		t.Fatalf("control request: %d %q", rec.Code, rec.Header().Get("X-Edge-Error"))
	}
}

func TestRejectedConfigsKeepTheCurrentGeneration(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	keys := edgeconfig.NewKeys(pub)
	sign := func(c *edgeconfig.Config, k ed25519.PrivateKey) *edgeconfig.Config {
		if err := edgeconfig.Sign(c, k); err != nil {
			t.Fatal(err)
		}
		return c
	}

	tests := []struct {
		name string
		keys edgeconfig.Keys
		bad  func() *edgeconfig.Config
		want string
	}{
		{
			name: "module build error (duplicate pool)",
			bad: func() *edgeconfig.Config {
				return testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
			},
			want: "duplicate pool",
		},
		{
			name: "dns build error (no SOA)",
			bad: func() *edgeconfig.Config {
				return testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.Zones[0].Records = c.Zones[0].Records[1:] })
			},
			want: "no SOA",
		},
		{
			name: "unsupported schema",
			bad: func() *edgeconfig.Config {
				return testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.Schema = edgeconfig.SchemaVersion + 1 })
			},
			want: "unsupported schema",
		},
		{
			name: "unsigned with trusted keys",
			keys: keys,
			bad:  func() *edgeconfig.Config { return testConfig(t, 2, origin.URL) },
			want: "no signature from a trusted key",
		},
		{
			name: "signed by an untrusted key",
			keys: keys,
			bad:  func() *edgeconfig.Config { return sign(testConfig(t, 2, origin.URL), otherPriv) },
			want: "no signature from a trusted key",
		},
		{
			name: "bad signature by a trusted key",
			keys: keys,
			bad: func() *edgeconfig.Config {
				c := sign(testConfig(t, 2, origin.URL), priv)
				c.Rev = 3 // relabelled: the signature no longer covers it
				return c
			},
			want: "invalid signature",
		},
		{
			name: "content changed after signing",
			keys: keys,
			bad: func() *edgeconfig.Config {
				c := sign(testConfig(t, 2, origin.URL), priv)
				c.Zones[0].Hosts[0].Routes[0].PathPrefix = "/evil"
				return c
			},
			want: "digest mismatch",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEdge(t, Options{TrustedKeys: tc.keys})
			good := testConfig(t, 1, origin.URL)
			if tc.keys != nil {
				sign(good, priv)
			}
			mustLoad(t, e, good)

			bad := tc.bad()
			err := e.Load(bad)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load = %v, want an error containing %q", err, tc.want)
			}
			st := e.Status()
			if st.Applied != configsync.Of(good) {
				t.Fatalf("applied %+v, want the good config", st.Applied)
			}
			if st.Rejected == nil || *st.Rejected != configsync.Of(bad) || !strings.Contains(st.Error, tc.want) {
				t.Fatalf("rejected %+v error %q", st.Rejected, st.Error)
			}
			if got := e.rejects.Value(); got != 1 {
				t.Fatalf("rejects counter = %d", got)
			}
			if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
				t.Fatalf("the good config stopped serving: %d", rec.Code)
			}
		})
	}
}

func TestRejectedFirstConfigLeavesEdgeUnconfigured(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	bad := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
	if err := e.Load(bad); err == nil {
		t.Fatal("bad config loaded")
	}
	if e.live.Load() != nil {
		t.Fatal("a rejected config became live")
	}
	if st := e.Status(); st.Rejected == nil || st.Error == "" {
		t.Fatalf("rejection not reported: %+v", st)
	}
	if err := e.Load(nil); err == nil {
		t.Fatal("nil config loaded")
	}
}

func TestSameRevisionIsANoOp(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	cfg := testConfig(t, 1, origin.URL)
	mustLoad(t, e, cfg)
	g := e.live.Load()

	// Same (epoch, rev), even with other content: no rebuild, no swap.
	other := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
	if err := e.Load(other); err != nil {
		t.Fatalf("Load same rev: %v", err)
	}
	if e.live.Load() != g {
		t.Fatal("the generation was swapped")
	}
	if st := e.Status(); st.Rejected != nil {
		t.Fatalf("same revision reported as rejected: %+v", st.Rejected)
	}
}

func TestOlderRevisionOfSameEpochIsApplied(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	e := newTestEdge(t, Options{})
	mustLoad(t, e, testConfig(t, 5, a.URL))
	mustLoad(t, e, testConfig(t, 6, b.URL))
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:b" {
		t.Fatalf("rev 6 serves %q", rec.Body.String())
	}

	// Aborted rollout: the source hands out rev 5 again.
	older := testConfig(t, 5, a.URL)
	mustLoad(t, e, older)
	if st := e.Status(); st.Applied != configsync.Of(older) {
		t.Fatalf("applied %+v, want rev 5", st.Applied)
	}
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Body.String() != "origin:a" {
		t.Fatalf("rev 5 serves %q", rec.Body.String())
	}

	// A new epoch (store reset) with a lower revision is applied too.
	reset := testConfig(t, 1, b.URL, func(c *edgeconfig.Config) { c.Epoch = "epoch-2" })
	mustLoad(t, e, reset)
	if st := e.Status(); st.Applied != configsync.Of(reset) {
		t.Fatalf("applied %+v, want the new epoch", st.Applied)
	}
}

func TestAbortedRolloutReinstatesTheGoodGenerationWithoutRebuild(t *testing.T) {
	a, b := newOrigin(t, "a"), newOrigin(t, "b")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	good := testConfig(t, 5, a.URL)
	mustLoad(t, e, good)
	markGood(t, e, clock)
	g := e.live.Load()

	mustLoad(t, e, testConfig(t, 6, b.URL))
	mustLoad(t, e, testConfig(t, 5, a.URL)) // same content, fresh decode
	if e.live.Load() != g {
		t.Fatal("the good generation was rebuilt instead of reinstated")
	}
	if _, _, watching := e.wd.Watching(); watching {
		t.Fatal("a reinstated good generation must not be watched again")
	}
}

func TestSyncLoopFetchesWithLastFetchedVersion(t *testing.T) {
	origin := newOrigin(t, "a")
	good := testConfig(t, 1, origin.URL)
	bad := testConfig(t, 2, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
	// The source fails once, then hands out rev 1, then the bad rev 2,
	// then has nothing newer.
	script := []func() (*edgeconfig.Config, error){
		func() (*edgeconfig.Config, error) { return nil, errors.New("control plane unreachable") },
		func() (*edgeconfig.Config, error) { return good, nil },
		func() (*edgeconfig.Config, error) { return bad, nil },
	}
	calls := make(chan configsync.Version, 10)
	src := &fakeSource{}
	n := 0 // only the sync loop's goroutine calls Next
	src.next = func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		calls <- have
		if n < len(script) {
			n++
			return script[n-1]()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e := newTestEdge(t, Options{Source: src})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.syncLoop(ctx, configsync.Version{}); close(done) }()
	// have is the last FETCHED version: after the rejected rev 2 the loop
	// asks for something newer than rev 2, not rev 2 again.
	want := []configsync.Version{{}, {}, {Epoch: testEpoch, Rev: 1}, {Epoch: testEpoch, Rev: 2}}
	for i, w := range want {
		select {
		case got := <-calls:
			if got != w {
				t.Fatalf("call %d: have = %+v, want %+v", i, got, w)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("call %d did not happen", i)
		}
	}
	cancel()
	<-done
	st := e.Status()
	if st.Applied.Rev != 1 || st.Rejected == nil || st.Rejected.Rev != 2 {
		t.Fatalf("applied %+v rejected %+v", st.Applied, st.Rejected)
	}
	e.mu.Lock()
	fetched := e.fetched
	e.mu.Unlock()
	if fetched.Rev != 2 {
		t.Fatalf("fetched = %+v, want rev 2", fetched)
	}
}

// Retry n waits within [d/10, d], d = 1s*2^(n-1) capped at 30s (full
// jitter, configsync.Backoff): never later than its bound, never at once,
// and the first retry is jittered too (F1).
func TestBackoffIsBoundedAndJittered(t *testing.T) {
	e := newTestEdge(t, Options{})
	e.backoffMin, e.backoffMax = time.Second, 30*time.Second
	for _, tc := range []struct {
		name   string
		jitter func(int64) int64
	}{
		{"shortest", func(int64) int64 { return 0 }},
		{"longest", func(n int64) int64 { return n - 1 }},
		{"out of range", func(n int64) int64 { return n * 3 }},
	} {
		e.jitter = tc.jitter
		prev := time.Duration(0)
		for attempt := 1; attempt <= 20; attempt++ {
			bound := min(time.Second<<min(attempt-1, 10), 30*time.Second)
			d := e.backoff(attempt)
			if d < bound/10 || d > bound {
				t.Fatalf("%s: attempt %d: backoff %s out of [%s, %s]", tc.name, attempt, d, bound/10, bound)
			}
			if d < prev {
				t.Fatalf("%s: attempt %d: backoff %s shrank from %s", tc.name, attempt, d, prev)
			}
			prev = d
		}
		if prev < 3*time.Second {
			t.Fatalf("%s: backoff never approached the cap: %s", tc.name, prev)
		}
	}
	e.jitter = func(int64) int64 { return 0 }
	if d := e.backoff(1); d != 100*time.Millisecond {
		t.Fatalf("shortest first retry = %s, want 100ms (the floor)", d)
	}
}

// F1 (replay R7): edges cut off at the same moment must not retry at the
// same moment. With a seeded jitter source, the first retries of 1000
// edges spread evenly over [100ms, 1s]: no 100ms bucket holds more than a
// sixth of them (even: a ninth), every retry is within the bound, and the
// first two retries of every edge end within 3s (1s + 2s).
func TestFirstRetriesSpreadWithinTheBound(t *testing.T) {
	e := newTestEdge(t, Options{})
	e.backoffMin, e.backoffMax = time.Second, 30*time.Second
	for _, seed := range []uint64{1, 2, 42} {
		rng := mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
		e.jitter = rng.Int64N
		const edges = 1000
		var buckets [10]int
		for range edges {
			first := e.backoff(1)
			if first < 100*time.Millisecond || first > time.Second {
				t.Fatalf("seed %d: first retry %s out of [100ms, 1s]", seed, first)
			}
			buckets[min(int(first/(100*time.Millisecond)), 9)]++
			if both := first + e.backoff(2); both > 3*time.Second {
				t.Fatalf("seed %d: two retries take %s, beyond 1s + 2s", seed, both)
			}
		}
		if buckets[0] != 0 {
			t.Fatalf("seed %d: %d retries before the 100ms floor", seed, buckets[0])
		}
		for i, n := range buckets[1:] {
			if n > edges/6 || n < edges/18 {
				t.Fatalf("seed %d: bucket %d holds %d of %d first retries: %v", seed, i+1, n, edges, buckets)
			}
		}
	}
	// Deterministic under an injected source: the same seed, the same delays.
	delays := func() []time.Duration {
		rng := mrand.New(mrand.NewPCG(7, 7))
		e.jitter = rng.Int64N
		var out []time.Duration
		for attempt := 1; attempt <= 8; attempt++ {
			out = append(out, e.backoff(attempt))
		}
		return out
	}
	if a, b := delays(), delays(); !slices.Equal(a, b) {
		t.Fatalf("same seed, different delays: %v vs %v", a, b)
	}
}

func TestCheckConfig(t *testing.T) {
	origin := newOrigin(t, "a")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cfg := testConfig(t, 3, origin.URL, func(c *edgeconfig.Config) {
		c.Zones[0].Records = append(c.Zones[0].Records, "broken record line")
	})
	if err := edgeconfig.Sign(cfg, priv); err != nil {
		t.Fatal(err)
	}
	rep, err := CheckConfig(cfg, edgeconfig.NewKeys(pub))
	if err != nil {
		t.Fatalf("CheckConfig: %v", err)
	}
	if !rep.Verified || rep.Rev != 3 || rep.Epoch != testEpoch || len(rep.SignatureKeyIDs) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Sections["zones"] != 1 || rep.Sections["pools"] != 1 || rep.Sections["records"] != 5 || rep.Sections["routes"] != 1 || rep.Sections["origins"] != 1 {
		t.Fatalf("sections: %v", rep.Sections)
	}
	if len(rep.Warnings["dns"]) != 1 {
		t.Fatalf("warnings: %v", rep.Warnings)
	}

	if _, err := CheckConfig(cfg, edgeconfig.NewKeys(mustPub(t))); err == nil {
		t.Fatal("CheckConfig accepted a config signed by an untrusted key")
	}
	bad := testConfig(t, 4, origin.URL, func(c *edgeconfig.Config) { c.Pools = append(c.Pools, c.Pools[0]) })
	if rep, err := CheckConfig(bad, nil); err == nil || rep.Rev != 4 || rep.Verified {
		t.Fatalf("CheckConfig(bad) = %+v, %v", rep, err)
	}
	if _, err := CheckConfig(nil, nil); err == nil {
		t.Fatal("CheckConfig(nil) succeeded")
	}
}

func mustPub(t testing.TB) ed25519.PublicKey {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
