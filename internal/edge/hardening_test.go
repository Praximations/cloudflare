package edge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- origin dial policy -------------------------------------------------------------

// originAt points the test config's origin at addr (same port).
func originAt(addr string) func(*edgeconfig.Config) {
	return func(c *edgeconfig.Config) { c.Pools[0].Origins[0].Address = addr }
}

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, x := range s {
		out[i] = netip.MustParsePrefix(x)
	}
	return out
}

// The default policy refuses loopback, metadata and private origins, as
// literals and by name: 502 origin_forbidden, counted by the proxy and
// telemetry, never an edge error, so the watchdog keeps the config.
func TestOriginDialPolicy(t *testing.T) {
	origin := newOrigin(t, "a")
	for _, tc := range []struct {
		name      string
		policy    egress.Policy
		addr      string
		forbidden bool
	}{
		{"loopback literal", egress.Policy{}, "127.0.0.1", true},
		{"localhost", egress.Policy{}, "localhost", true},
		{"metadata service", egress.Policy{}, "169.254.169.254", true},
		{"private", egress.Policy{}, "10.0.0.1", true},
		{"private with loopback allowed", egress.Policy{AllowLoopback: true}, "10.0.0.1", true},
		{"deny beats allow", egress.Policy{AllowCIDRs: prefixes("127.0.0.0/8"), DenyCIDRs: prefixes("127.0.0.1/32")}, "127.0.0.1", true},
		{"deny beats allow loopback", egress.Policy{AllowLoopback: true, DenyCIDRs: prefixes("127.0.0.0/8")}, "localhost", true},
		// "::" is dialed as [::, 0.0.0.0]: the permitted IPv6 address fails
		// first (the origin listens on 127.0.0.1 only, or there is no
		// IPv6), then 0.0.0.0 is refused; the refusal is still attributed.
		{"refusal behind another address's failure", egress.Policy{AllowCIDRs: prefixes("::/128")}, "::", true},
		{"allow CIDR", egress.Policy{AllowCIDRs: prefixes("127.0.0.1/32")}, "127.0.0.1", false},
		{"allow loopback by name", egress.Policy{AllowLoopback: true}, "localhost", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newClock()
			e := newStrictTestEdge(t, Options{Now: clock.Now, Origins: tc.policy})
			mustLoad(t, e, testConfig(t, 1, origin.URL, originAt(tc.addr)))
			before := origin.hits.Load()
			const n = 60 // above the watchdog's MinRequests
			for i := range n {
				rec := do(e.Handler(), "GET", "http://"+testHost+"/")
				code, edgeErr := rec.Code, rec.Header().Get("X-Edge-Error")
				if tc.forbidden && (code != http.StatusBadGateway || edgeErr != "origin_forbidden") {
					t.Fatalf("request %d: %d %q, want 502 origin_forbidden", i, code, edgeErr)
				}
				if !tc.forbidden && code != http.StatusOK {
					t.Fatalf("request %d: %d %q, want 200", i, code, edgeErr)
				}
			}
			if !tc.forbidden {
				if origin.hits.Load()-before != n {
					t.Fatalf("origin hits %d, want %d", origin.hits.Load()-before, n)
				}
				return
			}
			if origin.hits.Load() != before {
				t.Fatal("a forbidden origin was contacted")
			}
			if g := e.Status().Gate; g.Requests != n || g.Errors5xx != n || g.EdgeErrors != 0 || g.Panics != 0 {
				t.Fatalf("gate = %+v", g)
			}
			if s := e.rts.proxy.Stats(); s.OriginForbidden != n || s.EdgeErrors != 0 {
				t.Fatalf("proxy stats = %+v", s)
			}
			if s := e.collector.Summary(); s.Errors["origin_forbidden"] != n {
				t.Fatalf("telemetry errors = %v", s.Errors)
			}
			if body := admin(e.AdminHandler(), "/metrics", "").Body.String(); !strings.Contains(body, "edge_proxy_origin_forbidden_total "+strconv.Itoa(n)+"\n") {
				t.Fatalf("metrics lack the forbidden counter:\n%s", body)
			}
			// A tenant's forbidden origin is not an edge fault: the window
			// ends clean and the config stays.
			clock.Advance(e.o.Watchdog.Window)
			e.checkWatchdog()
			st := e.Status()
			if st.Applied.Rev != 1 || st.Reverted != nil || st.Rejected != nil {
				t.Fatalf("applied %+v reverted %+v rejected %+v", st.Applied, st.Reverted, st.Rejected)
			}
			e.mu.Lock()
			good := e.good == e.cur.gen
			e.mu.Unlock()
			if !good {
				t.Fatal("the config did not pass the watchdog window")
			}
		})
	}
}

// recordLogger returns a logger and a function counting the messages
// containing sub.
func recordLogger() (*slog.Logger, func(sub string) int) {
	h := &msgHandler{}
	return slog.New(h), func(sub string) int {
		h.mu.Lock()
		defer h.mu.Unlock()
		n := 0
		for _, m := range h.msgs {
			if strings.Contains(m, sub) {
				n++
			}
		}
		return n
	}
}

type msgHandler struct {
	mu   sync.Mutex
	msgs []string
}

func (h *msgHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *msgHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	h.msgs = append(h.msgs, r.Message)
	h.mu.Unlock()
	return nil
}
func (h *msgHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *msgHandler) WithGroup(string) slog.Handler      { return h }

// Active health checks dial through the same policy: a forbidden origin is
// reported unhealthy without being contacted, and the refusal is logged
// once, not per probe.
func TestOriginDialPolicyHealthChecks(t *testing.T) {
	origin := newOrigin(t, "a")
	withCheck := func(c *edgeconfig.Config) {
		c.Pools[0].HealthCheck = &edgeconfig.HealthCheck{Type: "http", Path: "/healthz", ExpectLo: 200, ExpectHi: 299,
			Interval: edgeconfig.Duration(5 * time.Millisecond), Timeout: edgeconfig.Duration(time.Second), Rise: 1, Fall: 1}
	}
	unhealthy := func(e *Edge) bool { return slices.Contains(e.Status().Unhealthy, "p1/a") }

	log, count := recordLogger()
	e := newStrictTestEdge(t, Options{Logger: log})
	before := origin.hits.Load()
	mustLoad(t, e, testConfig(t, 1, origin.URL, withCheck))
	waitFor(t, 5*time.Second, "p1/a unhealthy", func() bool { return unhealthy(e) })
	time.Sleep(50 * time.Millisecond) // several more probes
	_ = e.Close()
	if origin.hits.Load() != before {
		t.Fatal("a forbidden origin was probed")
	}
	if n := count("refused by the origin dial policy"); n != 1 {
		t.Fatalf("refusal logged %d times, want once", n)
	}

	allowed := newTestEdge(t, Options{}) // AllowLoopback
	mustLoad(t, allowed, testConfig(t, 1, origin.URL, withCheck))
	waitFor(t, 5*time.Second, "p1/a probed", func() bool { return origin.hits.Load() > before+2 })
	if unhealthy(allowed) {
		t.Fatal("an allowed, healthy origin is reported unhealthy")
	}
}

// addrListener reports addr as its address.
type addrListener struct {
	net.Listener
	addr net.Addr
}

func (l addrListener) Addr() net.Addr { return l.addr }

// addrPacketConn reports addr as its local address.
type addrPacketConn struct {
	net.PacketConn
	addr net.Addr
}

func (c addrPacketConn) LocalAddr() net.Addr { return c.addr }

// strAddr is a net.Addr of an unknown type.
type strAddr string

func (a strAddr) Network() string { return "test" }
func (a strAddr) String() string  { return string(a) }

// ifaceAddrs returns host addresses of a non-loopback interface.
func ifaceAddrs(as ...net.Addr) []hostAddr {
	out := make([]hostAddr, len(as))
	for i, a := range as {
		out[i] = hostAddr{addr: a}
	}
	return out
}

// loopbackAddr is an address of a loopback interface, as net.Interface
// lists it (the address with its prefix length).
func loopbackAddr(cidr string) hostAddr {
	p := netip.MustParsePrefix(cidr)
	return hostAddr{addr: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}, loopback: true}
}

func TestLocalAddrs(t *testing.T) {
	e := newStrictTestEdge(t, Options{})
	ln := listen(t)
	t.Cleanup(func() { _ = ln.Close() })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ifaces := append(ifaceAddrs(
		&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("192.0.2.10")}, // a duplicate
		&net.IPNet{IP: net.IPv4(198, 51, 100, 9), Mask: net.CIDRMask(24, 32)},
		strAddr("203.0.113.7/24"),
		strAddr("not an address"),
	),
		// A loopback interface: its prefixes are local as a whole (anycast,
		// AnyIP), the IPv4 one in its 16-byte form.
		loopbackAddr("127.0.0.1/8"),
		loopbackAddr("::1/128"),
		hostAddr{addr: &net.IPNet{IP: net.IPv4(198, 18, 7, 1), Mask: net.CIDRMask(24, 32)}, loopback: true},
		loopbackAddr("2001:db8:aa::1/64"),
		hostAddr{addr: strAddr("::ffff:192.0.2.1/64"), loopback: true}, // no IPv4 prefix: the address alone
		hostAddr{addr: &net.IPAddr{IP: net.ParseIP("198.51.100.200")}, loopback: true},
	)
	wildcard := Listeners{
		HTTP:   ln,
		HTTPS:  addrListener{ln, &net.TCPAddr{IP: net.IPv6unspecified, Port: 443}},
		Admin:  addrListener{ln, strAddr("[2001:db8::99]:9000")},
		DNSUDP: addrPacketConn{pc, &net.UDPAddr{IP: net.ParseIP("::ffff:203.0.113.5"), Port: 53}},
	}
	pfx := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, x := range s {
			if p, err := netip.ParsePrefix(x); err == nil {
				out[i] = p
				continue
			}
			a := netip.MustParseAddr(x)
			out[i] = netip.PrefixFrom(a, a.BitLen())
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		l      Listeners
		ifaces func() ([]hostAddr, error)
		want   []netip.Prefix
	}{
		{"specific binds only", Listeners{HTTP: ln, DNSUDP: pc}, nil, pfx("127.0.0.1")},
		{"none", Listeners{}, nil, nil},
		{"wildcard bind adds the host's addresses", wildcard, func() ([]hostAddr, error) { return ifaces, nil },
			pfx("127.0.0.1", "2001:db8::99", "203.0.113.5", "192.0.2.10", "2001:db8::10", "198.51.100.9", "203.0.113.7",
				"127.0.0.0/8", "::1", "198.18.7.0/24", "2001:db8:aa::/64", "192.0.2.1", "198.51.100.200")},
		{"host addresses unavailable", wildcard, func() ([]hostAddr, error) { return nil, errors.New("no interfaces") },
			pfx("127.0.0.1", "2001:db8::99", "203.0.113.5")},
		{"some host addresses unavailable", wildcard, func() ([]hostAddr, error) { return ifaces[:1], errors.New("interface eth1") },
			pfx("127.0.0.1", "2001:db8::99", "203.0.113.5", "192.0.2.10")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.hostAddrs = tc.ifaces
			if tc.ifaces == nil {
				e.hostAddrs = func() ([]hostAddr, error) {
					t.Error("host addresses listed without a wildcard bind")
					return nil, nil
				}
			}
			if got := e.localAddrs(tc.l); !slices.Equal(got, tc.want) {
				t.Fatalf("localAddrs = %v, want %v", got, tc.want)
			}
		})
	}
	// Bounded.
	many := make([]hostAddr, egress.MaxLocal+10)
	for i := range many {
		many[i] = hostAddr{addr: &net.IPAddr{IP: net.IP(netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}).AsSlice())}}
	}
	e.hostAddrs = func() ([]hostAddr, error) { return many, nil }
	if got := e.localAddrs(wildcard); len(got) != egress.MaxLocal {
		t.Fatalf("%d addresses, want %d", len(got), egress.MaxLocal)
	}
}

// The real host listing works and marks the loopback interface.
func TestInterfaceAddrs(t *testing.T) {
	addrs, err := interfaceAddrs()
	if err != nil {
		t.Skipf("cannot list the host's interfaces: %v", err)
	}
	for _, h := range addrs {
		if p := prefixOf(h.addr); p.IsValid() && p.Addr().IsLoopback() && !h.loopback {
			t.Fatalf("loopback address %v not marked as on a loopback interface", h.addr)
		}
	}
}

// Once Run has opened the listeners, their addresses (the host's, for a
// wildcard bind) are refused as origins: a tenant cannot point the edge at
// itself.
func TestOwnAddressesAreRefusedAsOrigins(t *testing.T) {
	origin := newOrigin(t, "a")
	ln := listen(t)
	self := netip.MustParseAddr("192.0.2.10") // a public (documentation) address of the host
	e := newStrictTestEdge(t, Options{Listeners: Listeners{HTTP: addrListener{ln, &net.TCPAddr{IP: net.IPv4zero, Port: 80}}}})
	e.hostAddrs = func() ([]hostAddr, error) {
		return []hostAddr{
			{addr: &net.IPNet{IP: self.AsSlice(), Mask: net.CIDRMask(24, 32)}},
			// An anycast prefix on the loopback interface (AnyIP): the
			// host answers at every address of it.
			loopbackAddr("198.51.100.1/24"),
		}, nil
	}
	anycast := netip.MustParseAddr("198.51.100.77")
	for _, a := range []netip.Addr{self, anycast} {
		if err := e.guard.Check(a); err != nil {
			t.Fatalf("before Run: %v", err)
		}
	}
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	for _, a := range []netip.Addr{self, anycast} {
		if err := e.guard.Check(a); !egress.IsForbidden(err) {
			t.Fatalf("own address %s after Run: %v", a, err)
		}
	}
	// A neighbour of the interface address is someone else.
	if err := e.guard.Check(netip.MustParseAddr("192.0.2.11")); err != nil {
		t.Fatalf("neighbour of a non-loopback address: %v", err)
	}
	// Refused at connect time: nothing leaves the host.
	for i, a := range []netip.Addr{self, anycast} {
		mustLoad(t, e, testConfig(t, uint64(2+i), origin.URL, originAt(a.String())))
		rec := do(e.Handler(), "GET", "http://"+testHost+"/")
		if rec.Code != http.StatusBadGateway || rec.Header().Get("X-Edge-Error") != "origin_forbidden" {
			t.Fatalf("origin at the edge's own address %s: %d %q", a, rec.Code, rec.Header().Get("X-Edge-Error"))
		}
	}
}

func TestNewRejectsAnInvalidOriginPolicy(t *testing.T) {
	_, err := New(Options{EdgeID: "e", Source: &fakeSource{}, Logger: quietLogger(),
		Origins: egress.Policy{DenyCIDRs: []netip.Prefix{{}}}})
	if err == nil || !strings.Contains(err.Error(), "Origins") {
		t.Fatalf("New = %v", err)
	}
}

// ---- DNS gate per view --------------------------------------------------------------

// blockingDNSWriter blocks its first WriteMsg until release, then panics (a
// fault while answering); later writes (the SERVFAIL) are recorded.
type blockingDNSWriter struct {
	fakeDNSWriter
	entered, release chan struct{}
	done             bool
}

func (w *blockingDNSWriter) WriteMsg(m *dns.Msg) error {
	if !w.done {
		w.done = true
		close(w.entered)
		<-w.release
		panic("dns: injected fault")
	}
	return w.fakeDNSWriter.WriteMsg(m)
}

// A DNS fault is charged to the generation whose view answered the query,
// not to the one live when it surfaced: a query in flight across a swap
// cannot revert the new config.
func TestDNSFaultsAreChargedToTheViewThatAnswered(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	e := newTestEdge(t, Options{Now: clock.Now})
	mustLoad(t, e, testConfig(t, 1, origin.URL))
	markGood(t, e, clock)
	rev1 := e.live.Load()

	w := &blockingDNSWriter{entered: make(chan struct{}), release: make(chan struct{})}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(testHost), dns.TypeA)
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.dns.ServeDNS(w, m)
	}()
	<-w.entered // answering with rev 1's view
	mustLoad(t, e, testConfig(t, 2, origin.URL))
	close(w.release)
	<-done
	if len(w.msgs) != 1 || w.msgs[0].Rcode != dns.RcodeServerFailure {
		t.Fatalf("answers %v", w.msgs)
	}
	if got := rev1.dns.Stats(); got.Panics != 1 || got.Queries != 1 {
		t.Fatalf("rev 1 view stats = %+v", got)
	}
	if g := e.Status().Gate; g.Panics != 0 {
		t.Fatalf("rev 2 gate = %+v", g)
	}
	e.checkWatchdog()
	if st := e.Status(); st.Applied.Rev != 2 || st.Reverted != nil {
		t.Fatalf("applied %+v reverted %+v", st.Applied, st.Reverted)
	}
	if s := e.dns.Stats(); s.Panics != 1 {
		t.Fatalf("server stats = %+v", s)
	}
}

// ---- status bounds ------------------------------------------------------------------

// The edge's status bounds are the hub's: a status at every bound is
// accepted, so an edge is never refused for what it reports.
func TestStatusBoundsAreTheHubs(t *testing.T) {
	if maxSummaryBytes > configsync.MaxSummaryBytes {
		t.Fatalf("telemetry summary bound %d exceeds the hub's %d", maxSummaryBytes, configsync.MaxSummaryBytes)
	}
	long := strings.Repeat("<", maxStatusEntryLen)
	list := make([]string, maxTunnels+10)
	for i := range list {
		list[i] = long
	}
	labels := make(map[string]string, maxLabels)
	for i := range maxLabels {
		labels[strings.Repeat("k", maxLabelKeyLen-4)+strconv.Itoa(1000+i)] = strings.Repeat("<", maxLabelValueLen)
	}
	alarms := make([]string, maxAlarms)
	for i := range alarms {
		alarms[i] = AlarmCertExpiringPrefix + strings.Repeat("<", maxAlarmIDLen)
	}
	v := configsync.Version{Epoch: strings.Repeat("<", maxEpochLen), Rev: 1 << 63}
	st := configsync.Status{
		EdgeID: "edge-1", Cohort: strings.Repeat("<", maxCohortLen), Labels: labels,
		Applied: v, Rejected: &v, Error: strings.Repeat("<", maxStatusError), Alarms: alarms,
		Reverted: &configsync.Revert{From: v, To: v, Reason: strings.Repeat("<", maxStatusError)},
		Summary:  json.RawMessage(`"` + strings.Repeat("x", maxSummaryBytes-2) + `"`),
	}
	st.Unhealthy, _ = boundList(list, maxUnhealthy, maxUnhealthyBytes)
	st.Tunnels, _ = boundList(list, maxTunnels, maxTunnelsBytes)
	st.TunnelAuth, _ = boundTunnelAuth(worstTunnelAuth(), maxTunnels, maxTunnelAuthBytes)
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	if err := hub.Report(context.Background(), st); err != nil {
		t.Fatalf("the hub refused a status at the edge's bounds: %v", err)
	}
	if got, ok := lastHubStatus(hub); !ok || len(got.Labels) != maxLabels || len(got.Alarms) != maxAlarms {
		t.Fatalf("recorded %+v", got.Applied)
	}
}

// The bounds hold over the wire too, where the hub measures what JSON
// decodes: an edge whose identity is at every bound (in multi-byte and
// escaped characters) syncs through an HTTPSource and a real hub handler,
// and is recorded as it reported itself; list entries that are not valid
// UTF-8 are sent in their valid form, which the hub accepts as sent.
func TestStatusBoundsOverTheWire(t *testing.T) {
	origin := newOrigin(t, "a")
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), MaxWait: 5 * time.Second})
	hub.Publish(testConfig(t, 1, origin.URL))
	url, _ := hubServer(t, hub)
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: url, EdgeID: "edge-1", Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	labels := make(map[string]string, maxLabels)
	for i := range maxLabels {
		labels[strings.Repeat("\u00e9", maxLabelKeyLen/2-2)+strconv.Itoa(1000+i)] = strings.Repeat("<\u00e9", maxLabelValueLen/3)
	}
	cohort := strings.Repeat("\u00e9", maxCohortLen/2)
	e := newTestEdge(t, Options{Source: src, Now: time.Now, ReportInterval: time.Hour, Cohort: cohort, Labels: labels})
	stop := runEdge(t, e)
	defer func() { _ = stop() }()
	waitFor(t, 10*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
	waitFor(t, 10*time.Second, "rev 1 reported", func() bool {
		st, ok := lastHubStatus(hub)
		return ok && st.Applied.Rev == 1
	})
	got, _ := lastHubStatus(hub)
	if got.Cohort != cohort || !maps.Equal(got.Labels, labels) {
		t.Fatalf("the hub recorded cohort %q and %d labels, not the edge's identity", got.Cohort, len(got.Labels))
	}

	// List entries at the entry bound that are not valid UTF-8.
	st := e.Status()
	st.Unhealthy, _ = boundList([]string{
		strings.Repeat("\xff", maxStatusEntryLen),
		strings.Repeat("p/\xe9", maxStatusEntryLen/3),
		strings.Repeat("\u00e9", maxStatusEntryLen/2),
	}, maxUnhealthy, maxUnhealthyBytes)
	st.Summary = json.RawMessage(`{"over_the_wire":1}`) // a new summary: sent at once
	if err := src.Report(context.Background(), st); err != nil {
		t.Fatalf("the hub refused list entries the edge bounded: %v", err)
	}
	got, _ = lastHubStatus(hub)
	if !slices.Equal(got.Unhealthy, st.Unhealthy) {
		t.Fatalf("the hub recorded %q, the edge sent %q", got.Unhealthy, st.Unhealthy)
	}
}

// ---- prompt reports -----------------------------------------------------------------

// hubServer serves hub over HTTP and returns its URL and the set of
// distinct telemetry summaries carried by any request (polls and
// report-only requests alike).
func hubServer(t *testing.T, hub *configsync.Hub) (string, func() map[string]bool) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]bool{}
	h := hub.Handler()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, configsync.MaxRequestBody+1))
		var req struct {
			Status *configsync.Status `json:"status"`
		}
		if json.Unmarshal(body, &req) == nil && req.Status != nil && len(req.Status.Summary) > 0 {
			mu.Lock()
			seen[string(req.Status.Summary)] = true
			mu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() map[string]bool {
		mu.Lock()
		defer mu.Unlock()
		return maps.Clone(seen)
	}
}

// recordingSource records every distinct summary the edge reports.
type recordingSource struct {
	*configsync.HTTPSource
	mu        sync.Mutex
	summaries []string
	flushes   atomic.Int64
}

func (s *recordingSource) Report(ctx context.Context, st configsync.Status) error {
	if len(st.Summary) > 0 {
		s.mu.Lock()
		if !slices.Contains(s.summaries, string(st.Summary)) {
			s.summaries = append(s.summaries, string(st.Summary))
		}
		s.mu.Unlock()
	}
	return s.HTTPSource.Report(ctx, st)
}

func (s *recordingSource) Flush(ctx context.Context) error {
	s.flushes.Add(1)
	return s.HTTPSource.Flush(ctx)
}

func (s *recordingSource) reported() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.summaries)
}

func requestsOf(t *testing.T, raw json.RawMessage) uint64 {
	t.Helper()
	var s telemetry.Summary
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("summary %q: %v", raw, err)
	}
	return s.Requests
}

// The final report, which no poll follows, reaches the hub before Run
// returns.
func TestFinalReportReachesTheHub(t *testing.T) {
	origin := newOrigin(t, "a")
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), MaxWait: 5 * time.Second})
	hub.Publish(testConfig(t, 1, origin.URL))
	url, _ := hubServer(t, hub)
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: url, EdgeID: "edge-1", Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Source: src, Now: time.Now, ReportInterval: time.Hour})
	stop := runEdge(t, e)
	waitFor(t, 10*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
	waitFor(t, 10*time.Second, "rev 1 reported", func() bool {
		st, ok := lastHubStatus(hub)
		return ok && st.Applied.Rev == 1
	})
	const n = 3
	for range n {
		if rec := do(e.Handler(), "GET", "http://"+testHost+"/"); rec.Code != http.StatusOK {
			t.Fatalf("request: %d", rec.Code)
		}
	}
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	st, ok := lastHubStatus(hub)
	if !ok || len(st.Summary) == 0 {
		t.Fatalf("no final summary at the hub: %+v", st)
	}
	if got := requestsOf(t, st.Summary); got != n {
		t.Fatalf("final summary counts %d requests, want %d", got, n)
	}
}

// With a report interval shorter than the long poll, every interval's
// summary still reaches the hub (each in a report-only request), not just
// the one the next poll would carry.
func TestEveryIntervalSummaryReachesTheHub(t *testing.T) {
	origin := newOrigin(t, "a")
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), MaxWait: 5 * time.Second})
	hub.Publish(testConfig(t, 1, origin.URL))
	url, seen := hubServer(t, hub)
	hs, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: url, EdgeID: "edge-1", Wait: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	src := &recordingSource{HTTPSource: hs}
	e := newTestEdge(t, Options{Source: src, Now: time.Now, ReportInterval: 20 * time.Millisecond})
	stop := runEdge(t, e)
	waitFor(t, 10*time.Second, "rev 1 applied", func() bool { return e.Status().Applied.Rev == 1 })
	var sent uint64
	waitFor(t, 10*time.Second, "ten intervals", func() bool {
		if do(e.Handler(), "GET", "http://"+testHost+"/").Code == http.StatusOK {
			sent++
		}
		time.Sleep(5 * time.Millisecond)
		return len(src.reported()) >= 10
	})
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	reported, got := src.reported(), seen()
	if len(got) != len(reported) {
		t.Fatalf("the hub saw %d distinct summaries, the edge reported %d", len(got), len(reported))
	}
	var total uint64
	for _, s := range reported {
		if !got[s] {
			t.Fatalf("summary never reached the hub: %.200s", s)
		}
		total += requestsOf(t, json.RawMessage(s))
	}
	if total != sent {
		t.Fatalf("summaries count %d requests, %d were served", total, sent)
	}
	if st, ok := lastHubStatus(hub); !ok || string(st.Summary) != reported[len(reported)-1] {
		t.Fatal("the hub's last status does not carry the final summary")
	}
	if src.flushes.Load() != 1 {
		t.Fatalf("%d flushes at shutdown", src.flushes.Load())
	}
}

// flushSource is a fakeSource whose Flush blocks until ctx ends.
type flushSource struct {
	fakeSource
	flushed atomic.Int64
}

func (s *flushSource) Flush(ctx context.Context) error {
	<-ctx.Done()
	s.flushed.Add(1)
	return ctx.Err()
}

// The final report and its delivery are bounded by finalReportTimeout.
func TestFinalFlushIsBounded(t *testing.T) {
	src := &flushSource{}
	e := newTestEdge(t, Options{Source: src})
	e.finalReportTimeout = 50 * time.Millisecond
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "serving", e.serving.Load)
	start := time.Now()
	if err := stop(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if src.flushed.Load() != 1 {
		t.Fatalf("flushed %d times", src.flushed.Load())
	}
	if _, ok := src.lastReport(); !ok {
		t.Fatal("no final report")
	}
}
