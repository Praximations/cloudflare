package edge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- certificate alarms (spec-1) ----------------------------------------------------

func certAlarmsOf(e *Edge) []string {
	var out []string
	for _, a := range e.Status().Alarms {
		if strings.HasPrefix(a, "cert_") {
			out = append(out, a)
		}
	}
	return out
}

// The alarms judge what handshakes serve: a renewal the proxy skipped does
// not hide the expiry of the certificate still served; a gap before a
// staged certificate is an expiry; a certificate that takes over (lower
// priority, or the parent's wildcard) covers the expiry of the one served;
// a chain of takeovers ending within the warning window is an expiry of its
// last certificate.
func TestCertAlarmsFollowWhatHandshakesServe(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "edge-ca")
	clock := newClock()
	now := clock.Now()
	day := 24 * time.Hour
	_, otherKey := ca.issue(t, []string{"other.example.com"}, now.Add(-day), now.Add(day), false)
	renewal := ca.edgeCert(t, "c-new", []string{"renew.example.com"}, now.Add(-day), now.Add(90*day))
	renewal.KeyPEM = otherKey // does not match its certificate: the proxy skips it
	uploaded := ca.edgeCert(t, "c-up", []string{"prio.example.com"}, now.Add(-day), now.Add(2*day))
	uploaded.Priority = 2
	first := ca.edgeCert(t, "c-a", []string{"chain.example.com"}, now.Add(-day), now.Add(day))
	first.Priority = 2
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Certs = []edgeconfig.Cert{
			ca.edgeCert(t, "c-old", []string{"renew.example.com"}, now.Add(-60*day), now.Add(2*day)),
			renewal,
			ca.edgeCert(t, "c-cur", []string{"gap.example.com"}, now.Add(-60*day), now.Add(2*day)),
			ca.edgeCert(t, "c-staged", []string{"gap.example.com"}, now.Add(3*day), now.Add(90*day)),
			uploaded,
			ca.edgeCert(t, "c-managed", []string{"prio.example.com"}, now.Add(-day), now.Add(60*day)),
			first,
			ca.edgeCert(t, "c-b", []string{"chain.example.com"}, now, now.Add(5*day)),
			ca.edgeCert(t, "c-exact", []string{"a.w.example.com"}, now.Add(-60*day), now.Add(2*day)),
			ca.edgeCert(t, "c-wild", []string{"*.w.example.com"}, now.Add(-day), now.Add(60*day)),
		}
	})
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, cfg)
	if st := e.Status(); !slices.Contains(st.Alarms, AlarmLoadWarnings) {
		t.Fatalf("the skipped renewal raised no load warning: %v", st.Alarms)
	}
	for _, step := range []struct {
		advance time.Duration
		want    []string
	}{
		{0, []string{"cert_expiring:c-b", "cert_expiring:c-cur", "cert_expiring:c-old"}},
		// c-old and c-cur expired; gap.example.com has no valid
		// certificate until c-staged starts (served as a last resort).
		{2*day + 12*time.Hour, []string{"cert_expired:c-old", "cert_expired:c-staged", "cert_expiring:c-b"}},
		{day, []string{"cert_expired:c-old", "cert_expiring:c-b"}},
	} {
		clock.Advance(step.advance)
		if got := certAlarmsOf(e); !slices.Equal(got, step.want) {
			t.Fatalf("at %s: cert alarms = %v, want %v", clock.Now().Sub(now), got, step.want)
		}
	}
}

// ---- admin API (security-1) ---------------------------------------------------------

// A tenant whose origin points at the admin listener (on loopback) must not
// read it through the edge proxy.
func TestAdminRefusesRequestsThroughTheProxy(t *testing.T) {
	e := newTestEdge(t, Options{})
	adminSrv := httptest.NewServer(e.AdminHandler())
	t.Cleanup(adminSrv.Close)
	mustLoad(t, e, testConfig(t, 1, adminSrv.URL))
	for _, path := range []string{"/status", "/metrics", "/debug/config", "/livez", "/readyz"} {
		rec := do(e.Handler(), "GET", "http://"+testHost+path)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "edge-1") || strings.Contains(rec.Body.String(), "edge_") {
			t.Fatalf("%s through the proxy: %d %.200q", path, rec.Code, rec.Body.String())
		}
		resp, err := http.Get(adminSrv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden { // /readyz is 503: not serving
			t.Fatalf("%s directly: %d", path, resp.StatusCode)
		}
	}
}

// ---- /status (lifecycle-5) ----------------------------------------------------------

// /status is one snapshot: the watched revision, warnings and readiness
// belong to the applied revision even while revisions are swapped.
func TestAdminStatusIsOneSnapshot(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{Now: time.Now})
	failOpen := func(c *edgeconfig.Config) {
		failClosedPolicy(c)
		c.Zones[0].Policy.FailMode = "" // open: loads with a warning
	}
	cfgs := make([]*edgeconfig.Config, 0, 200)
	for rev := uint64(1); rev <= 200; rev++ {
		if rev%2 == 0 {
			cfgs = append(cfgs, testConfig(t, rev, origin.URL, failOpen))
		} else {
			cfgs = append(cfgs, testConfig(t, rev, origin.URL))
		}
	}
	mustLoad(t, e, cfgs[0])
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, c := range cfgs[1:] {
			_ = e.Load(c)
		}
	}()
	checks := 0
	for {
		select {
		case <-done:
			if checks == 0 {
				t.Fatal("no check ran")
			}
			return
		default:
		}
		st := e.adminStatus()
		checks++
		if w := st.Watchdog.Watching; w == nil || *w != st.Applied {
			t.Fatalf("watching %+v, applied %+v", w, st.Applied)
		}
		if hasWarnings := len(st.Warnings) > 0; hasWarnings != (st.Applied.Rev%2 == 0) {
			t.Fatalf("applied rev %d with warnings %v", st.Applied.Rev, st.Warnings)
		}
		if hasAlarm := slices.Contains(st.Alarms, AlarmLoadWarnings); hasAlarm != (st.Applied.Rev%2 == 0) {
			t.Fatalf("applied rev %d with alarms %v", st.Applied.Rev, st.Alarms)
		}
	}
}

// ---- listeners (lifecycle-3, lifecycle-4) -------------------------------------------

func TestRunAfterCloseClosesHandedOverListeners(t *testing.T) {
	ln := listen(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Listeners: Listeners{HTTP: ln, DNSUDP: pc}})
	_ = e.Close()
	if err := e.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "after Close") {
		t.Fatalf("Run after Close = %v", err)
	}
	if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond)); !errors.Is(err, net.ErrClosed) {
		_, err = ln.Accept()
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the handed-over TCP listener is open: %v", err)
		}
	}
	if err := pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); !errors.Is(err, net.ErrClosed) {
		_, _, err = pc.ReadFrom(make([]byte, 1))
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("the handed-over UDP listener is open: %v", err)
		}
	}
}

// With an ephemeral DNSAddr port, UDP and TCP listen on the same port (a
// truncated UDP answer is retried over TCP on the port it came from).
func TestDNSListenersShareAnEphemeralPort(t *testing.T) {
	for range 20 {
		e := newTestEdge(t, Options{DNSAddr: "127.0.0.1:0"})
		lns, err := e.openListeners()
		if err != nil {
			t.Fatal(err)
		}
		u, tc := lns.DNSUDP.LocalAddr().(*net.UDPAddr), lns.DNSTCP.Addr().(*net.TCPAddr)
		closeListeners(lns)
		if u.Port != tc.Port || u.Port == 0 {
			t.Fatalf("udp port %d, tcp port %d", u.Port, tc.Port)
		}
	}
	// A fixed port is used as given for both.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	_ = pc.Close()
	udp, tcp, err := listenDNS(addr)
	if err != nil {
		t.Skipf("port %s taken meanwhile: %v", addr, err)
	}
	defer udp.Close()
	defer tcp.Close()
	if udp.LocalAddr().String() != addr || tcp.Addr().String() != addr {
		t.Fatalf("listening on %s and %s, want %s", udp.LocalAddr(), tcp.Addr(), addr)
	}
}

// ---- revert reconciles the runtimes (spec-4) ----------------------------------------

func TestRevertReconcilesHealthChecks(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	dead := listen(t)
	deadHost, deadPort := hostPort(t, "http://"+dead.Addr().String())
	_ = dead.Close()
	withCheck := func(c *edgeconfig.Config) {
		p := testPool("p2", deadHost, deadPort)
		p.HealthCheck = &edgeconfig.HealthCheck{Type: "tcp", Interval: edgeconfig.Duration(10 * time.Millisecond),
			Timeout: edgeconfig.Duration(200 * time.Millisecond), Rise: 1, Fall: 1}
		c.Pools = append(c.Pools, p)
	}
	e := newTestEdge(t, Options{Now: clock.Now, Chaos: panicOn(2)})
	mustLoad(t, e, testConfig(t, 1, origin.URL, withCheck))
	markGood(t, e, clock)
	unhealthy := func() bool { return slices.Contains(e.Status().Unhealthy, "p2/a") }
	waitFor(t, 5*time.Second, "p2/a unhealthy under rev 1", unhealthy)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	waitFor(t, 5*time.Second, "no health state under rev 2", func() bool { return len(e.Status().Unhealthy) == 0 })
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	waitFor(t, 5*time.Second, "p2/a checked again after the revert", unhealthy)
}

func TestRevertReconcilesTunnels(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "tunnel-ca")
	clock := newClock()
	const secret = "tunnel-secret-0123456789"
	withTunnel := func(c *edgeconfig.Config) {
		c.Tunnels = []edgeconfig.Tunnel{{ID: "t1", Name: "office", SecretSHA256: hashHex(secret)}}
	}
	ln := listen(t)
	e := newTestEdge(t, Options{
		Now: clock.Now, Chaos: panicOn(2), Listeners: Listeners{Tunnel: ln},
		TunnelTLS: &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"edge.test"}, false)}},
	})
	mustLoad(t, e, testConfig(t, 1, origin.URL, withTunnel))
	markGood(t, e, clock)
	runEdge(t, e)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- connector.Run(ctx, connector.Options{
			Edges: []string{ln.Addr().String()}, ServerName: "edge.test", RootCAs: ca.pool,
			TunnelID: "t1", Secret: secret, Service: origin.URL, Logger: quietLogger(),
			MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("connector did not stop")
		}
	})
	connected := func() bool { return slices.Equal(e.Status().Tunnels, []string{"t1"}) }
	waitFor(t, 5*time.Second, "the tunnel under rev 1", connected)
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	waitFor(t, 5*time.Second, "the tunnel dropped under rev 2", func() bool { return len(e.Status().Tunnels) == 0 })
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 1 || st.Reverted == nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	waitFor(t, 10*time.Second, "the tunnel back after the revert", connected)
}

// ---- reports (spec-5, lifecycle-1) ---------------------------------------------------

func TestFinalReportCarriesTheLastInterval(t *testing.T) {
	origin := newOrigin(t, "a")
	cfg := testConfig(t, 1, origin.URL)
	src := &fakeSource{next: oneConfig(cfg)}
	e := newTestEdge(t, Options{Source: src, ReportInterval: time.Hour, Listeners: Listeners{HTTP: listen(t)}})
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
	for range 3 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	st, ok := src.lastReport()
	var sum telemetry.Summary
	if !ok || json.Unmarshal(st.Summary, &sum) != nil || sum.Requests != 3 || st.Applied.Rev != 1 {
		t.Fatalf("final report %+v (summary %s)", st, st.Summary)
	}
}

// blockingSource's Report blocks until its context ends or the test ends.
type blockingSource struct {
	fakeSource
	release chan struct{}
	calls   atomic.Int64
}

func (s *blockingSource) Report(ctx context.Context, _ configsync.Status) error {
	s.calls.Add(1)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.release:
		return nil
	}
}

// stopWithin cancels Run and fails unless it returns within d.
func stopWithin(t *testing.T, cancel context.CancelFunc, done <-chan error, d time.Duration) {
	t.Helper()
	start := time.Now()
	cancel()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("Run did not return within %s of cancel", d)
	}
	t.Logf("Run returned %s after cancel", time.Since(start).Round(time.Millisecond))
}

func TestFinalReportIsBounded(t *testing.T) {
	src := &blockingSource{release: make(chan struct{})}
	t.Cleanup(func() { close(src.release) })
	e := newTestEdge(t, Options{Source: src, Listeners: Listeners{HTTP: listen(t)}})
	e.finalReportTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	waitFor(t, 5*time.Second, "a report", func() bool { return src.calls.Load() >= 1 })
	stopWithin(t, cancel, done, 2*time.Second)
}

func TestShutdownDrainIsBounded(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	ln := listen(t)
	e := newTestEdge(t, Options{Listeners: Listeners{HTTP: ln}})
	e.shutdownTimeout = 200 * time.Millisecond
	mustLoad(t, e, testConfig(t, 1, slow.URL))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	waitFor(t, 5*time.Second, "serving", e.Ready)
	go func() {
		req, _ := http.NewRequest("GET", "http://"+ln.Addr().String()+"/", nil)
		req.Host = testHost
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the request did not reach the origin")
	}
	stopWithin(t, cancel, done, 3*time.Second)
}

// The no-fallback verdict is reported at once, like a revert.
func TestNoFallbackVerdictPokesTheReporter(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{Chaos: panicOn(1)})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	select {
	case <-e.reportCh: // the load's poke
	default:
	}
	do(e.Handler(), "GET", "http://"+testHost+"/")
	e.checkWatchdog()
	select {
	case <-e.reportCh:
	default:
		t.Fatal("the verdict was not poked to the reporter")
	}
}

func TestReportLoopReportsPeriodically(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src, ReportInterval: 20 * time.Millisecond})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	<-e.reportCh // the load's poke: only the ticker reports below
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.reportLoop(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	do(e.Handler(), "GET", "http://"+testHost+"/")
	waitFor(t, 5*time.Second, "3 periodic reports", func() bool { return src.nReports() >= 3 })
	// Each periodic report ends an interval: the request is in exactly one.
	src.mu.Lock()
	defer src.mu.Unlock()
	total := 0
	for _, st := range src.reports {
		var sum telemetry.Summary
		if err := json.Unmarshal(st.Summary, &sum); err != nil {
			t.Fatalf("summary %s: %v", st.Summary, err)
		}
		total += int(sum.Requests)
	}
	if total != 1 {
		t.Fatalf("the request was summarized %d times", total)
	}
}

// A state report (after a swap, revert or rejection) carries the last ended
// interval again instead of ending one: a source that keeps only the latest
// report until its next poll (HTTPSource) loses no summary to it.
func TestStateReportsDoNotEndTheInterval(t *testing.T) {
	origin := newOrigin(t, "a")
	src := &fakeSource{}
	e := newTestEdge(t, Options{Source: src})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	for range 3 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	e.reportOnce(context.Background(), time.Second)
	for range 2 {
		do(e.Handler(), "GET", "http://"+testHost+"/")
	}
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	e.reportState(context.Background())
	requests := func() uint64 {
		st, _ := src.lastReport()
		var sum telemetry.Summary
		if err := json.Unmarshal(st.Summary, &sum); err != nil {
			t.Fatalf("summary %s: %v", st.Summary, err)
		}
		return sum.Requests
	}
	if st, _ := src.lastReport(); st.Applied.Rev != 2 || requests() != 3 {
		t.Fatalf("state report: applied %+v, summary of %d requests, want the last interval (3)", st.Applied, requests())
	}
	e.reportOnce(context.Background(), time.Second)
	if n := requests(); n != 2 {
		t.Fatalf("next interval summarizes %d requests, want 2", n)
	}
}

// ---- servers and DNS telemetry (spec-6) ---------------------------------------------

func TestServerLimits(t *testing.T) {
	e := newTestEdge(t, Options{})
	srv := e.newServer(http.NotFoundHandler(), 12345)
	if srv.MaxHeaderBytes != 12345 || srv.ReadHeaderTimeout != 10*time.Second || srv.IdleTimeout != 120*time.Second || srv.ErrorLog == nil {
		t.Fatalf("server = max header %d, read header timeout %s, idle %s", srv.MaxHeaderBytes, srv.ReadHeaderTimeout, srv.IdleTimeout)
	}
	// The admin listener refuses oversized headers.
	adminLn := listen(t)
	e2 := newTestEdge(t, Options{Listeners: Listeners{Admin: adminLn}})
	runEdge(t, e2)
	waitFor(t, 5*time.Second, "admin serving", func() bool {
		resp, err := http.Get("http://" + adminLn.Addr().String() + "/livez")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	req, _ := http.NewRequest("GET", "http://"+adminLn.Addr().String()+"/livez", nil)
	req.Header.Set("X-Big", strings.Repeat("x", 2*adminMaxHeaderBytes))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized admin request: %d", resp.StatusCode)
	}
}

func TestDNSQueriesAreObserved(t *testing.T) {
	origin := newOrigin(t, "a")
	e := newTestEdge(t, Options{})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(testHost), dns.TypeA)
	w := &fakeDNSWriter{}
	e.dns.ServeDNS(w, m)
	if len(w.msgs) != 1 || w.msgs[0].Rcode != dns.RcodeSuccess {
		t.Fatalf("answers %v", w.msgs)
	}
	if s := e.collector.Summary(); s.DNS.Queries != 1 {
		t.Fatalf("dns summary = %+v", s.DNS)
	}
	rec := admin(e.AdminHandler(), "/metrics", "")
	if !strings.Contains(rec.Body.String(), `edge_dns_queries_total{rcode="NOERROR"} 1`) {
		t.Fatalf("metrics lack the DNS query:\n%s", rec.Body.String())
	}
}

// ---- bounds of what the status carries (security-2) -----------------------------------

func TestIdentityIsBounded(t *testing.T) {
	labels := func(n int, kl, vl int) map[string]string {
		m := make(map[string]string, n)
		for i := range n {
			k := fmt.Sprintf("%0*d", kl, i)
			m[k] = strings.Repeat("v", vl)
		}
		return m
	}
	for _, tc := range []struct {
		name string
		o    Options
		ok   bool
	}{
		{"at the limits", Options{Cohort: strings.Repeat("c", maxCohortLen), Labels: labels(maxLabels, maxLabelKeyLen, maxLabelValueLen)}, true},
		{"long cohort", Options{Cohort: strings.Repeat("c", maxCohortLen+1)}, false},
		{"too many labels", Options{Labels: labels(maxLabels+1, 3, 1)}, false},
		{"long label key", Options{Labels: labels(1, maxLabelKeyLen+1, 1)}, false},
		{"long label value", Options{Labels: labels(1, 3, maxLabelValueLen+1)}, false},
		{"empty label key", Options{Labels: map[string]string{"": "v"}}, false},
		// The hub measures strings as JSON decodes them: each invalid byte
		// becomes a 3-byte U+FFFD, so invalid UTF-8 is refused outright.
		{"multi-byte cohort at the limit", Options{Cohort: strings.Repeat("\u00e9", maxCohortLen/2)}, true},
		{"invalid UTF-8 cohort", Options{Cohort: strings.Repeat("\xff", maxCohortLen/3)}, false},
		{"invalid UTF-8 label key", Options{Labels: map[string]string{"k\xff": "v"}}, false},
		{"invalid UTF-8 label value", Options{Labels: map[string]string{"k": strings.Repeat("v", 200) + strings.Repeat("\xe9", 30)}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.EdgeID, tc.o.Source, tc.o.Logger = "edge-1", &fakeSource{}, quietLogger()
			e, err := New(tc.o)
			if (err == nil) != tc.ok {
				t.Fatalf("New = %v", err)
			}
			if e != nil {
				_ = e.Close()
			}
		})
	}
}

func TestStatusListsAreBoundedInEncodedBytes(t *testing.T) {
	for _, entry := range []string{
		strings.Repeat("a", 2*maxStatusEntryLen),
		strings.Repeat("<", maxStatusEntryLen),    // escaped as \u003c
		strings.Repeat("\x01", maxStatusEntryLen), // escaped as \u0001
		strings.Repeat("\xff", maxStatusEntryLen), // invalid UTF-8: \ufffd each
		strings.Repeat("\u2028", maxStatusEntryLen/3),
	} {
		l := make([]string, 10000)
		for i := range l {
			l[i] = entry
		}
		const budget = 64 << 10
		out, truncated := boundList(l, 4096, budget)
		b, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if !truncated || len(b) > budget || len(out) == 0 {
			t.Fatalf("entry %.10q: %d entries, %d bytes encoded (budget %d), truncated %v", entry, len(out), len(b), budget, truncated)
		}
		for _, x := range out {
			if len(x) > maxStatusEntryLen {
				t.Fatalf("entry of %d bytes", len(x))
			}
		}
	}
	if out, truncated := boundList([]string{"p1/a", "p2/b"}, 4096, 1<<10); !slices.Equal(out, []string{"p1/a", "p2/b"}) || truncated {
		t.Fatalf("small list = %v %v", out, truncated)
	}
	if out, _ := boundList(nil, 4096, 1<<10); out != nil {
		t.Fatalf("empty list = %v", out)
	}
	// The JSON length estimate is exact for what encoding/json produces,
	// or above it.
	for _, s := range []string{"", "plain", `q"b\`, "\n\r\t", "<>&", "\x00\x1f", "\u00e9\u6f22", "\xff\xfe", "\u2028\u2029"} {
		b, _ := json.Marshal(s)
		if n := jsonStringLen(s); n < len(b) {
			t.Fatalf("jsonStringLen(%q) = %d < %d", s, n, len(b))
		}
	}
}

// Worst-case status: every bounded field at its bound (and escaped at
// worst) still fits the hub's request limit, with room for the rest of a
// poll.
func TestWorstCaseStatusFitsAPoll(t *testing.T) {
	long := strings.Repeat("<", maxStatusEntryLen)
	list := make([]string, 10000)
	for i := range list {
		list[i] = long
	}
	labels := make(map[string]string, maxLabels)
	for i := range maxLabels {
		labels[fmt.Sprintf("%0*d", maxLabelKeyLen, i)] = strings.Repeat("<", maxLabelValueLen)
	}
	alarms := make([]string, maxAlarms)
	for i := range alarms {
		alarms[i] = AlarmCertExpiringPrefix + strings.Repeat("<", maxAlarmIDLen)
	}
	v := configsync.Version{Epoch: strings.Repeat("<", maxEpochLen), Rev: 1 << 63}
	st := configsync.Status{
		EdgeID: strings.Repeat("<", configsync.MaxEdgeIDLen), Cohort: strings.Repeat("<", maxCohortLen), Labels: labels,
		Applied: v, Rejected: &v, Error: strings.Repeat("<", maxStatusError), Alarms: alarms,
		Reverted: &configsync.Revert{From: v, To: v, Reason: strings.Repeat("<", maxStatusError)},
		Summary:  json.RawMessage(`"` + strings.Repeat("x", maxSummaryBytes) + `"`),
	}
	st.Unhealthy, _ = boundList(list, maxUnhealthy, maxUnhealthyBytes)
	st.Tunnels, _ = boundList(list, maxTunnels, maxTunnelsBytes)
	st.TunnelAuth, _ = boundTunnelAuth(worstTunnelAuth(), maxTunnels, maxTunnelAuthBytes)
	b, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > configsync.MaxRequestBody-128<<10 {
		t.Fatalf("worst-case status of %d bytes (hub limit %d)", len(b), configsync.MaxRequestBody)
	}
}
