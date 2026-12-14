package security

import (
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// TestLimitedCacheRuleBypassesTheCache: in the cache phase the first
// matching rule decides, so a cache rule stopped by the budget is not
// skipped (a later rule would decide in its place): the request bypasses
// the cache, as for any cache phase failure. (The PhaseBudget below the
// rule's cost at the URI's full length stands for a rule stored before
// the tenant limits; the API admits this one, which the default budget
// pays for whole.)
func TestLimitedCacheRuleBypassesTheCache(t *testing.T) {
	bypass := edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{Bypass: true}}
	cache := edgeconfig.ActionParams{Cache: &edgeconfig.CacheAction{EdgeTTL: edgeconfig.Duration(time.Hour)}}
	cfg := config(pol(phase("cache",
		withParams(rule("private", `http.uri matches "(?i)(session|token|auth|sid|jwt|apikey)=[a-z0-9]{16}"`, "cache"), bypass),
		withParams(rule("all", `true`, "cache"), cache))))
	te := newTestEnv(t, Options{PhaseBudget: 100_000}, cfg)
	long := "/page?token=0123456789abcdef" + strings.Repeat("&x=1", 2000) // past what the budget pays for
	te.do(req("GET", long, ""))
	if c := te.origin.lastCache(); c == nil || !c.Bypass || c.RuleID != "private" || te.rt.Stats().BudgetExceeded != 1 {
		t.Errorf("cache directive %+v, stats %+v; want a bypass for the stopped rule", c, te.rt.Stats())
	}
	te.do(req("GET", "/page", ""))
	if c := te.origin.lastCache(); c == nil || c.Bypass || c.RuleID != "all" {
		t.Errorf("short URI: cache directive %+v, want rule all", c)
	}
}

// TestZoneOverShareDoesNotSwitchOffTheWAF is the regression test of review
// finding cost-zoneshare-waf-off: anyone can push a zone over its policy
// CPU share by sending it expensive requests (the managed WAF's CPU counts
// toward the share). A zone over its share used to have every phase failed
// through its FailMode (open by default), the managed WAF included, so an
// attack sent next reached the origin uninspected. Now a phase that can
// mitigate fails closed (503 policy_limited) while the zone is over its
// share; one that cannot (the WAF in log mode) is still skipped.
func TestZoneOverShareDoesNotSwitchOffTheWAF(t *testing.T) {
	const sqli = "/item?id=1%20UNION%20ALL%20SELECT%20password%20FROM%20users"
	for _, mode := range []string{"block", "log"} { // execute mode of the WAF
		cfg := cpuConfig(t, 1, "")
		cfg.Zones[0].Policy.Phases[0].Rules[0].Params.Execute.Mode = mode
		// Every clock reading advances 1 ms, so each phase "takes" 1 ms; a
		// share of a quarter of one CPU is exceeded by back-to-back
		// requests.
		clk := &stepClock{t: t0, step: time.Millisecond}
		share := 0.25 / float64(runtime.GOMAXPROCS(0))
		te := newTestEnv(t, Options{Now: clk.Now, ZoneCPUShare: share, ZoneCPUBurst: 20 * time.Millisecond}, cfg)
		// The attacker's load: benign requests until the zone is held back.
		for i := 0; te.rt.Stats().ZoneThrottled == 0; i++ {
			if i == 1000 {
				t.Fatalf("%s: the zone was never held back", mode)
			}
			te.do(req("GET", "/index.html?page=2", ""))
		}
		// Attacks, each after one more request of load: the zone keeps
		// going over its share and back under it.
		statuses := map[int]int{}
		throttled := 0
		for range 20 {
			te.do(req("GET", "/index.html?page=2", ""))
			calls, before := te.origin.count(), te.rt.Stats().ZoneThrottled
			rec, info := te.do(req("GET", sqli, ""))
			statuses[rec.Code]++
			if te.rt.Stats().ZoneThrottled > before {
				throttled++
				if mode == "block" && (rec.Code != http.StatusServiceUnavailable || info.EdgeError != ErrPolicyLimited) {
					t.Errorf("%s: attack while the zone is over its share: status %d, edge error %q; want 503 policy_limited", mode, rec.Code, info.EdgeError)
				}
			}
			if reached := te.origin.count() > calls; reached != (mode == "log") {
				t.Errorf("%s: attack reached the origin: %v (status %d)", mode, reached, rec.Code)
			}
		}
		if throttled == 0 {
			t.Errorf("%s: no attack arrived while the zone was over its share (statuses %v)", mode, statuses)
		}
		if st := te.rt.Stats(); st.PhaseFailures != 0 || st.FailClosed != 0 {
			t.Errorf("%s: a limit counted as a fault: %+v", mode, st)
		}
		t.Logf("%s: attacks %v, %d of them while the zone was over its share", mode, statuses, throttled)
	}
}

// TestZoneEvaluationSlots is the regression test of review finding
// cost-zoneshare-no-isolation (b): the share was checked before a phase
// and charged after it, so any number of one zone's phases could evaluate
// at once and occupy every CPU, whatever the share. Now a zone has
// ceil(share * GOMAXPROCS) evaluation slots (here one): while they are
// taken another phase of the zone waits, without evaluating, and fails
// (closed: it blocks) if it waits longer than ZoneCPUBurst.
func TestZoneEvaluationSlots(t *testing.T) {
	cfg := config(pol(phase("firewall", rule("geo", `ip.src.country == "ZZ"`, "block"))))
	share := 0.5 / float64(runtime.GOMAXPROCS(0)) // one slot
	var lookups atomic.Int32                      // the phases that started evaluating
	country := func(netip.Addr) string { lookups.Add(1); return "XX" }
	for _, burst := range []time.Duration{time.Minute, 20 * time.Millisecond} {
		te := newTestEnv(t, Options{Country: country, ZoneCPUShare: share, ZoneCPUBurst: burst}, cfg)
		lookups.Store(0)
		acct := te.view.zones[testZoneID].cpu
		// Another phase of the zone holds its only slot.
		pool, _, ok := te.rt.cpu.acquire(acct)
		if !ok {
			t.Fatal("no slot")
		}
		if a, _ := te.rt.ZoneCPU(testZoneID); a.Evaluating != 1 {
			t.Errorf("evaluating %d, want 1", a.Evaluating)
		}
		const n = 4
		done := make(chan string, n)
		for range n {
			go func() {
				rec, info := te.do(req("GET", "/", ""))
				done <- fmt.Sprintf("%d %s", rec.Code, info.EdgeError)
			}()
		}
		if burst == time.Minute {
			// The phases wait; give them time to (wrongly) evaluate.
			left := n
			select {
			case got := <-done:
				left--
				t.Errorf("a phase was answered (%s) while its zone's only slot was taken", got)
			case <-time.After(200 * time.Millisecond):
			}
			if l := lookups.Load(); l != 0 {
				t.Errorf("%d phases evaluated while the zone's only slot was taken", l)
			}
			te.rt.cpu.release(pool)
			for range left {
				if got := <-done; got != "200 " {
					t.Errorf("after the slot was given back: %q, want 200 (evaluated)", got)
				}
			}
			if l := lookups.Load(); l != n {
				t.Errorf("%d of %d phases evaluated", l, n)
			}
			continue
		}
		// A phase that waits longer than the burst is not evaluated: it
		// blocks, so it fails closed.
		for range n {
			select {
			case got := <-done:
				if want := "503 " + ErrPolicyLimited; got != want {
					t.Errorf("phase waiting past the burst: %q, want %q", got, want)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("phase waiting past the burst: not answered after 10 s (it did not wait for a slot)")
			}
		}
		if l, st := lookups.Load(), te.rt.Stats(); l != 0 || st.ZoneThrottled != n || st.LimitFailClosed != n {
			t.Errorf("%d phases evaluated, stats %+v", l, st)
		}
		te.rt.cpu.release(pool)
		if a, _ := te.rt.ZoneCPU(testZoneID); a.Evaluating != 0 || a.Throttled != n {
			t.Errorf("account %+v", a)
		}
	}
}

// blockingBody is a request body whose Read blocks until release is
// closed, like a slow client.
type blockingBody struct {
	reading chan struct{}
	release chan struct{}
	once    sync.Once
	done    bool
}

func (b *blockingBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.reading) })
	<-b.release
	if b.done {
		return 0, io.EOF
	}
	b.done = true
	return copy(p, "a=1"), io.EOF
}

func (b *blockingBody) Close() error { return nil }

// TestSlowBodyDoesNotHoldTheSlot: a phase gives its evaluation slot up
// while it reads the request body or calls Options.Country, so one slow
// client (or lookup) cannot stall the other requests of its zone (with one
// slot, it would stall them all).
func TestSlowBodyDoesNotHoldTheSlot(t *testing.T) {
	share := 0.5 / float64(runtime.GOMAXPROCS(0)) // one slot
	t.Run("body", func(t *testing.T) {
		cfg := config(pol(phase("firewall", rule("b", `http.request.body contains "evil"`, "block"))))
		te := newTestEnv(t, Options{ZoneCPUShare: share, ZoneCPUBurst: time.Minute}, cfg)
		body := &blockingBody{reading: make(chan struct{}), release: make(chan struct{})}
		slowDone := make(chan int, 1)
		go func() {
			r := req("POST", "/", "")
			r.Body, r.ContentLength = body, 3
			rec, _ := te.do(r)
			slowDone <- rec.Code
		}()
		<-body.reading
		expectAnswered(t, te, req("POST", "/", "evil"), http.StatusForbidden)
		close(body.release)
		if code := <-slowDone; code != http.StatusOK {
			t.Errorf("slow request: status %d, want 200", code)
		}
	})
	t.Run("country", func(t *testing.T) {
		const slowAddr = "203.0.113.9"
		entered, release := make(chan struct{}, 1), make(chan struct{})
		country := func(ip netip.Addr) string {
			if ip.String() == slowAddr {
				entered <- struct{}{}
				<-release
			}
			return "ZZ"
		}
		cfg := config(pol(phase("firewall", rule("geo", `ip.src.country == "ZZ"`, "block"))))
		te := newTestEnv(t, Options{Country: country, ZoneCPUShare: share, ZoneCPUBurst: time.Minute}, cfg)
		slowDone := make(chan int, 1)
		go func() {
			r := req("GET", "/", "")
			r.RemoteAddr = slowAddr + ":4000"
			rec, _ := te.do(r)
			slowDone <- rec.Code
		}()
		<-entered
		expectAnswered(t, te, req("GET", "/", ""), http.StatusForbidden)
		close(release)
		if code := <-slowDone; code != http.StatusForbidden {
			t.Errorf("slow request: status %d, want 403", code)
		}
	})
}

// expectAnswered serves r and fails unless it is answered want within 10
// seconds.
func expectAnswered(t *testing.T, te *testEnv, r *http.Request, want int) {
	t.Helper()
	done := make(chan int, 1)
	go func() {
		rec, _ := te.do(r)
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != want {
			t.Errorf("other request: status %d, want %d", code, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a phase waiting outside the zone's rules holds the zone's evaluation slot")
	}
}

// TestFieldReferencesDoNotCopy is the regression test of review finding
// cost-alloc-fields: the cost model charges a field reference a few units
// whatever the value's length, but http.uri (with a query), joined header
// values and http.version were rebuilt at every reference: a rule reading
// an 8 KiB URI 85 times copied it 85 times (an admitted phase of 200 such
// rules took about 47 ms and 132 MiB per request). Every derived value is
// now built once per request.
func TestFieldReferencesDoNotCopy(t *testing.T) {
	target := "/" + strings.Repeat("p", 4095) + "?" + strings.Repeat("q", 4095)
	refs := []string{
		`known(http.uri)`,
		`known(http.version)`,
		`known(http.user_agent)`,
		`known(http.request.headers["x-a"])`,
		`known(http.request.content_type)`,
	}
	const copies = 16 // of each reference
	once := strings.Join(refs, " and ")
	var many []string
	for range copies {
		many = append(many, refs...)
	}
	measure := func(expr string) (allocs float64, bytes uint64) {
		te := newTestEnv(t, Options{ZoneCPUShare: -1}, config(pol(phase("firewall", rule("r", expr, "log")))))
		do := func() {
			r := req("GET", target, "")
			r.Header["User-Agent"] = []string{strings.Repeat("u", 2000), strings.Repeat("v", 2000)}
			r.Header["X-A"] = []string{strings.Repeat("a", 2000), strings.Repeat("b", 2000)}
			r.Header["Content-Type"] = []string{"text/plain", "text/html"}
			te.do(r)
		}
		allocs = testing.AllocsPerRun(20, do)
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		for range 20 {
			do()
		}
		runtime.ReadMemStats(&m1)
		return allocs, (m1.TotalAlloc - m0.TotalAlloc) / 20
	}
	a1, b1 := measure(once)
	aN, bN := measure(strings.Join(many, " and "))
	t.Logf("one reference each: %.0f allocs, %d bytes; %d references each: %.0f allocs, %d bytes", a1, b1, copies, aN, bN)
	// The longer expression costs a few more evaluation-state allocations
	// at most; it must not copy any value again (a copy is 4-8 KiB).
	if aN-a1 > 8 || bN > b1+4096 {
		t.Errorf("%d references per field: %.0f more allocations, %d more bytes per request than one", copies, aN-a1, int64(bN)-int64(b1))
	}
}

// TestRepeatedPairsAreJoinedOnce is the regression test of review finding
// costfix-1: the values of a repeated query argument or cookie name were
// joined by appending each to the joined value so far, which copied it
// again for every repetition. The first reference to http.request.args or
// http.request.cookies, charged a few units, then took milliseconds and
// megabytes on an 8 KiB query of "a&a&..." or a Cookie header of "a=; "
// pairs, even for a name no rule reads. Building the maps is now linear.
func TestRepeatedPairsAreJoinedOnce(t *testing.T) {
	query := strings.TrimSuffix(strings.Repeat("a&", 4095), "&") // 8,189 bytes, 4,095 pairs
	cookie := strings.Repeat("a=; ", 2047)                       // 8,188 bytes, 2,047 pairs
	perRequest := func(t *testing.T, expr, target, cookie string) uint64 {
		te := newTestEnv(t, Options{ZoneCPUShare: -1}, config(pol(phase("firewall", rule("r", expr, "block")))))
		do := func() {
			r := req("GET", target, "")
			if cookie != "" {
				r.Header.Set("Cookie", cookie)
			}
			if rec, _ := te.do(r); rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", rec.Code)
			}
		}
		do()
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		const n = 10
		for range n {
			do()
		}
		runtime.ReadMemStats(&m1)
		return (m1.TotalAlloc - m0.TotalAlloc) / n
	}
	for _, tc := range []struct {
		name, expr, target, cookie string
	}{
		{"args, the name read", `http.request.args["a"] == "x"`, "/?" + query, ""},
		{"args, another name", `http.request.args["b"] == "x"`, "/?" + query, ""},
		{"cookies", `http.request.cookies["a"] == "x"`, "/", cookie},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The same request, its rule reading a header instead.
			base := perRequest(t, `http.request.headers["x-a"] == "x"`, tc.target, tc.cookie)
			got := perRequest(t, tc.expr, tc.target, tc.cookie)
			t.Logf("%d bytes allocated per request, %d reading a header", got, base)
			// Linear: the pairs (tens of bytes each, a few hundred KiB
			// in all) and one joined value of at most the input's
			// length. Quadratic joining copied 4.2 MiB (cookies) to
			// 16.8 MiB (args) more.
			if got > base+2<<20 {
				t.Errorf("%d bytes allocated per request, %d more than reading a header, want under 2 MiB more: repeated names are joined in quadratic time", got, got-base)
			}
		})
	}
	// The joined values are unchanged: every value, in order.
	e := newEnv(nil, nil, nil, req("GET", "/?a=1&b=2&a=3&a=&c&a=5", ""))
	if got, want := e.arg("a"), "1, 3, , 5"; got != want {
		t.Errorf(`arg("a") = %q, want %q`, got, want)
	}
	if got, want := e.arg("b"), "2"; got != want {
		t.Errorf(`arg("b") = %q, want %q`, got, want)
	}
	if got, want := e.arg("c"), ""; got != want {
		t.Errorf(`arg("c") = %q, want %q`, got, want)
	}
}

// TestZoneCPUSlotsDefault: the slots follow the share (ceil(share *
// GOMAXPROCS), at least one) and are off when the share is.
func TestZoneCPUSlotsDefault(t *testing.T) {
	procs := runtime.GOMAXPROCS(0)
	for _, tc := range []struct {
		share float64
		want  int
	}{
		{0, max(1, (procs+3)/4)}, // DefaultZoneCPUShare, a quarter
		{1, procs},
		{0.01 / float64(procs), 1},
		{-1, 0},
	} {
		rt := NewRuntime(Options{ZoneCPUShare: tc.share})
		if got := rt.cpu.params.Load().slots; got != tc.want {
			t.Errorf("share %v: %d slots, want %d", tc.share, got, tc.want)
		}
		v, err := rt.Build(config(pol(phase("firewall", rule("r", "true", "log")))))
		if err != nil {
			t.Fatal(err)
		}
		if got := poolCap(v.zones[testZoneID].cpu); got != tc.want {
			t.Errorf("share %v: account with %d slots, want %d", tc.share, got, tc.want)
		}
	}
}
