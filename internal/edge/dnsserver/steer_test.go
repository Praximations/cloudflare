package dnsserver

import (
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// addrs builds edge addresses 10.0.0.1, 10.0.0.2, … with the given node IDs
// ("" for a static address).
func addrs(nodeIDs ...string) []edgeAddr {
	out := make([]edgeAddr, len(nodeIDs))
	for i, id := range nodeIDs {
		out[i] = edgeAddr{addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), nodeID: id}
	}
	return out
}

// picked returns the last octets of the addresses pick selects.
func picked(as []edgeAddr, idx []int) []int {
	if idx == nil {
		idx = make([]int, len(as))
		for i := range idx {
			idx[i] = i
		}
	}
	out := make([]int, len(idx))
	for j, i := range idx {
		out[j] = int(as[i].addr.As4()[3])
	}
	return out
}

func TestSteerFloors(t *testing.T) {
	tests := []struct {
		name     string
		opts     SteeringOptions
		nodes    []string
		down     []string
		want     []int // last octets answered
		removed  int
		floorHit bool
	}{
		{name: "no feed", nodes: []string{"n1", "n2", "n3"}, want: []int{1, 2, 3}},
		{name: "nothing down", nodes: []string{"n1", "n2", "n3"}, down: []string{"other"}, want: []int{1, 2, 3}},
		{name: "one of four down", nodes: []string{"n1", "n2", "n3", "n4"}, down: []string{"n3"},
			want: []int{1, 2, 4}, removed: 1},
		{name: "k floor keeps two", nodes: []string{"n1", "n2"}, down: []string{"n1"},
			want: []int{1, 2}, floorHit: true},
		{name: "k floor with a higher MinAnswers", opts: SteeringOptions{MinAnswers: 3, MaxRemovedPercent: 100},
			nodes: []string{"n1", "n2", "n3", "n4"}, down: []string{"n1", "n2"},
			want: []int{2, 3, 4}, removed: 1, floorHit: true},
		{name: "a single address is never removed", nodes: []string{"n1", "n2"}, down: []string{"n2"},
			opts: SteeringOptions{MinAnswers: 1, MaxRemovedPercent: 100}, want: []int{1}, removed: 1},
		{name: "percent cap", nodes: []string{"n1", "n2", "n3", "n4", "n5", "n6"}, down: []string{"n1", "n2", "n3", "n4"},
			want: []int{4, 5, 6}, removed: 3, floorHit: true},
		{name: "percent cap rounds down", nodes: []string{"n1", "n2", "n3"}, down: []string{"n1", "n2"},
			want: []int{2, 3}, removed: 1, floorHit: true},
		{name: "cap removes in sorted node ID order", opts: SteeringOptions{MaxRemovedPercent: 34},
			nodes: []string{"n3", "n1", "n2", "n4", "n5", "n6"}, down: []string{"n3", "n2", "n1"},
			want: []int{1, 4, 5, 6}, removed: 2, floorHit: true},
		{name: "same node: IP order", opts: SteeringOptions{MaxRemovedPercent: 25},
			nodes: []string{"n2", "n1", "n1", "n3"}, down: []string{"n1"},
			want: []int{1, 3, 4}, removed: 1, floorHit: true},
		{name: "all down => all", nodes: []string{"n1", "n2", "n3", "n4"}, down: []string{"n1", "n2", "n3", "n4"},
			want: []int{1, 2, 3, 4}, floorHit: true},
		{name: "all down with 100% => all", opts: SteeringOptions{MinAnswers: 1, MaxRemovedPercent: 100},
			nodes: []string{"n1", "n2"}, down: []string{"n2", "n1"}, want: []int{1, 2}, floorHit: true},
		{name: "percent above 100 means 100", opts: SteeringOptions{MinAnswers: 1, MaxRemovedPercent: 250},
			nodes: []string{"n1", "n2", "n3"}, down: []string{"n1", "n3"}, want: []int{2}, removed: 2},
		{name: "addresses without a node ID are never removed", opts: SteeringOptions{MinAnswers: 1, MaxRemovedPercent: 100},
			nodes: []string{"", "n1", ""}, down: []string{"n1", ""}, want: []int{1, 3}, removed: 1},
		{name: "only static addresses", opts: SteeringOptions{MinAnswers: 1, MaxRemovedPercent: 100},
			nodes: []string{"", ""}, down: []string{""}, want: []int{1, 2}},
		{name: "node addresses down beside static ones", nodes: []string{"", "n1", "n2", ""}, down: []string{"n1", "n2"},
			want: []int{1, 4}, removed: 2},
		{name: "empty", nodes: nil, down: []string{"n1"}, want: []int{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			as := addrs(tt.nodes...)
			var rep Report
			got := picked(as, NewSteer(tt.opts, tt.down).pick(as, "www.example.com.", &rep))
			if !slices.Equal(got, tt.want) {
				t.Fatalf("answered %v, want %v", got, tt.want)
			}
			if rep.Removed != tt.removed || rep.FloorHit != tt.floorHit {
				t.Fatalf("report %+v, want removed %d floorHit %v", rep, tt.removed, tt.floorHit)
			}
			if len(as) > 0 && len(got) == 0 {
				t.Fatal("empty answer")
			}
		})
	}
}

func TestSteerMaxAnswers(t *testing.T) {
	nodes := make([]string, 20)
	for i := range nodes {
		nodes[i] = fmt.Sprintf("n%02d", i)
	}
	as := addrs(nodes...)
	st := NewSteer(SteeringOptions{}, nil)
	subset := func(st *Steer, name string) []int {
		var rep Report
		idx := st.pick(as, name, &rep)
		if idx == nil {
			idx = make([]int, len(as))
			for i := range idx {
				idx[i] = i
			}
		}
		return idx
	}

	a := subset(st, "a.example.com.")
	if len(a) != DefaultMaxAnswers || !slices.IsSorted(a) {
		t.Fatalf("subset %v: want %d indices in config order", a, DefaultMaxAnswers)
	}
	for i := 0; i < 5; i++ {
		if got := subset(st, "a.example.com."); !slices.Equal(got, a) {
			t.Fatalf("unstable subset: %v then %v", a, got)
		}
	}
	if b := subset(st, "b.example.com."); slices.Equal(a, b) {
		t.Fatalf("two names share subset %v (possible, but not for these names)", a)
	}

	// Load spreads over every address.
	counts := make([]int, len(as))
	const names = 2000
	for i := 0; i < names; i++ {
		for _, j := range subset(st, fmt.Sprintf("h%d.example.com.", i)) {
			counts[j]++
		}
	}
	want := names * DefaultMaxAnswers / len(as)
	for j, c := range counts {
		if c < want/2 || c > want*3/2 {
			t.Fatalf("address %d is in %d subsets, want about %d: %v", j, c, want, counts)
		}
	}

	// Rendezvous: withholding an address outside a name's subset leaves the
	// subset alone; withholding one inside replaces only that one.
	outside := -1
	for i := range as {
		if !slices.Contains(a, i) {
			outside = i
			break
		}
	}
	if got := subset(NewSteer(SteeringOptions{}, []string{as[outside].nodeID}), "a.example.com."); !slices.Equal(got, a) {
		t.Fatalf("removing an unselected address changed the subset: %v -> %v", a, got)
	}
	inside := a[3]
	got := subset(NewSteer(SteeringOptions{}, []string{as[inside].nodeID}), "a.example.com.")
	if len(got) != DefaultMaxAnswers || slices.Contains(got, inside) {
		t.Fatalf("subset after removing %d: %v", inside, got)
	}
	common := 0
	for _, i := range got {
		if slices.Contains(a, i) {
			common++
		}
	}
	if common != DefaultMaxAnswers-1 {
		t.Fatalf("subset %v -> %v: %d kept, want %d", a, got, common, DefaultMaxAnswers-1)
	}

	// MaxAnswers is configurable and applies after the floors.
	st3 := NewSteer(SteeringOptions{MaxAnswers: 3}, []string{"n00", "n01"})
	var rep Report
	if idx := st3.pick(as, "a.example.com.", &rep); len(idx) != 3 || slices.Contains(idx, 0) || slices.Contains(idx, 1) || rep.Removed != 2 {
		t.Fatalf("MaxAnswers 3: %v %+v", idx, rep)
	}
}

// steerConfig: example.com with proxied www, a proxied wildcard, a CNAME to
// www and a non-proxied name; edge addresses of six nodes (v4) and two nodes
// (v6), plus one static address per family.
func steerConfig() *edgeconfig.Config {
	cfg := cfgWith(zoneCfg("example.com", soaLine("example.com"),
		"alias.example.com. 300 IN CNAME www.example.com.",
		"host.example.com. 300 IN A 192.0.2.10",
		"www.example.com. 300 IN TXT \"proxied\"",
	))
	cfg.Zones[0].Proxied = []edgeconfig.ProxiedName{{Name: "www.example.com"}, {Name: "*.p.example.com"}}
	cfg.Platform.EdgeAddrs = []edgeconfig.EdgeAddr{
		{IP: "198.51.100.1", NodeID: "n1"},
		{IP: "198.51.100.2", NodeID: "n2"},
		{IP: "198.51.100.3", NodeID: "n3"},
		{IP: "198.51.100.4", NodeID: "n4"},
		{IP: "198.51.100.5", NodeID: "n5"},
		{IP: "198.51.100.6", NodeID: "n6"},
		{IP: "198.51.100.9"}, // static
		{IP: "2001:db8:e::1", NodeID: "n1"},
		{IP: "2001:db8:e::2", NodeID: "n2"},
		{IP: "2001:db8:e::9"},
	}
	return cfg
}

// answerIPs returns the addresses in resp's answer section (A and AAAA).
func answerIPs(resp *dns.Msg) []string {
	var out []string
	for _, rr := range resp.Answer {
		switch rr := rr.(type) {
		case *dns.A:
			out = append(out, rr.A.String())
		case *dns.AAAA:
			out = append(out, rr.AAAA.String())
		}
	}
	return out
}

func TestResolveSteered(t *testing.T) {
	v := mustBuild(t, steerConfig())
	down := NewSteer(SteeringOptions{}, []string{"n2", "n4"})
	all4 := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.9"}
	tests := []struct {
		name    string
		qname   string
		qtype   uint16
		st      *Steer
		want    []string
		steered bool
		removed int
		owner   string
	}{
		{name: "no steering", qname: "www.example.com.", qtype: dns.TypeA, want: all4},
		{name: "no feed", qname: "www.example.com.", qtype: dns.TypeA, st: NewSteer(SteeringOptions{}, nil), want: all4, steered: true},
		{name: "down removed", qname: "WWW.example.com.", qtype: dns.TypeA, st: down, steered: true, removed: 2,
			want: []string{"198.51.100.1", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.9"}},
		{name: "AAAA floor", qname: "www.example.com.", qtype: dns.TypeAAAA, st: down, steered: true, removed: 1,
			want: []string{"2001:db8:e::1", "2001:db8:e::9"}},
		{name: "wildcard", qname: "x.p.example.com.", qtype: dns.TypeA, st: down, steered: true, removed: 2, owner: "x.p.example.com.",
			want: []string{"198.51.100.1", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.9"}},
		{name: "through a CNAME", qname: "alias.example.com.", qtype: dns.TypeA, st: down, steered: true, removed: 2,
			want: []string{"198.51.100.1", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.9"}},
		{name: "ANY", qname: "www.example.com.", qtype: dns.TypeANY, st: down, steered: true, removed: 2,
			want: []string{"198.51.100.1", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.9"}},
		{name: "other types untouched", qname: "www.example.com.", qtype: dns.TypeTXT, st: down},
		{name: "non-proxied untouched", qname: "host.example.com.", qtype: dns.TypeA, st: down, want: []string{"192.0.2.10"}},
		{name: "MaxAnswers", qname: "www.example.com.", qtype: dns.TypeA, st: NewSteer(SteeringOptions{MaxAnswers: 2}, nil), steered: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := query(tt.qname, tt.qtype)
			resp, rep := v.ResolveSteered(req, false, tt.st)
			got := answerIPs(resp)
			if tt.want != nil && !slices.Equal(got, tt.want) {
				t.Fatalf("answered %v, want %v", got, tt.want)
			}
			if tt.name == "MaxAnswers" && len(got) != 2 {
				t.Fatalf("answered %v, want 2 addresses", got)
			}
			if rep.Zone != "example.com" || rep.Steered != tt.steered || rep.Removed != tt.removed {
				t.Fatalf("report %+v", rep)
			}
			if resp.Rcode != dns.RcodeSuccess || !resp.Authoritative {
				t.Fatalf("rcode %d aa %v", resp.Rcode, resp.Authoritative)
			}
			for _, rr := range resp.Answer {
				if tt.owner != "" && rr.Header().Name != tt.owner {
					t.Fatalf("owner %q, want %q", rr.Header().Name, tt.owner)
				}
			}
		})
	}

	// The stored wildcard RRs keep their owner (steered answers copy).
	resp, _ := v.ResolveSteered(query("*.p.example.com.", dns.TypeA), false, down)
	for _, rr := range resp.Answer {
		if rr.Header().Name != "*.p.example.com." {
			t.Fatalf("stored RR renamed: %v", rr)
		}
	}
	// Plain Resolve is unchanged: every address, whatever the count.
	if got := answerIPs(v.Resolve(query("www.example.com.", dns.TypeA), false)); !slices.Equal(got, all4) {
		t.Fatalf("Resolve answered %v", got)
	}
	// Reports for queries no zone answers.
	if _, rep := v.ResolveSteered(query("www.example.net.", dns.TypeA), false, down); rep != (Report{}) {
		t.Fatalf("REFUSED report %+v", rep)
	}
	if _, rep := v.ResolveSteered(nil, false, down); rep != (Report{}) {
		t.Fatalf("nil request report %+v", rep)
	}
	var nilView *View
	if resp, rep := nilView.ResolveSteered(query("www.example.com.", dns.TypeA), false, down); resp.Rcode != dns.RcodeRefused || rep != (Report{}) {
		t.Fatalf("nil view: %d %+v", resp.Rcode, rep)
	}
}

// fakeClock is a settable clock.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock(t time.Time) *fakeClock {
	c := &fakeClock{}
	c.ns.Store(t.UnixNano())
	return c
}

func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

// ask serves one query through s and returns the response.
func ask(t *testing.T, s *Server, name string, qtype uint16) *dns.Msg {
	t.Helper()
	w := &fakeWriter{local: udpAddr, remote: udpAddr}
	s.ServeDNS(w, query(name, qtype))
	if w.writes != 1 {
		t.Fatalf("%d writes", w.writes)
	}
	return w.msg
}

func TestServerFeed(t *testing.T) {
	var cur atomic.Pointer[View]
	cur.Store(mustBuild(t, steerConfig()))
	clock := newFakeClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	s := NewServer(cur.Load, Options{Logger: quietLogger(), Steering: SteeringOptions{Now: clock.Now}})
	all := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.9"}
	without24 := []string{"198.51.100.1", "198.51.100.3", "198.51.100.5", "198.51.100.6", "198.51.100.9"}
	check := func(want []string) {
		t.Helper()
		if got := answerIPs(ask(t, s, "www.example.com.", dns.TypeA)); !slices.Equal(got, want) {
			t.Fatalf("answered %v, want %v", got, want)
		}
	}

	check(all)
	if st := s.SteeringStats(); st != (SteeringStats{}) {
		t.Fatalf("stats without a feed %+v", st)
	}

	s.SetFeed(&configsync.Feed{Epoch: "e", Seq: 7, Generated: clock.Now(), Down: []string{"n2", "n4"}})
	check(without24)
	clock.Advance(4 * time.Minute)
	check(without24)
	st := s.SteeringStats()
	if !st.HasFeed || st.Stale || st.FeedAge != 4*time.Minute || st.FeedSeq != 7 || st.Removed != 4 || st.FloorHits != 0 || st.StaleFeeds != 0 {
		t.Fatalf("fresh feed stats %+v", st)
	}

	// The feed lives on the Server: a new snapshot keeps it applied.
	cur.Store(mustBuild(t, steerConfig()))
	check(without24)

	// Stale after the default 5m: ignored (fail open) and counted.
	clock.Advance(time.Minute + time.Second)
	check(all)
	check(all)
	st = s.SteeringStats()
	if !st.HasFeed || !st.Stale || st.StaleFeeds != 2 || st.Removed != 6 {
		t.Fatalf("stale feed stats %+v", st)
	}
	// Non-proxied answers do not count.
	ask(t, s, "host.example.com.", dns.TypeA)
	if st := s.SteeringStats(); st.StaleFeeds != 2 {
		t.Fatalf("stale count %d after a non-proxied answer", st.StaleFeeds)
	}

	// A feed's own MaxStale wins, up to the 1h ceiling.
	s.SetFeed(&configsync.Feed{Seq: 8, Generated: clock.Now(), MaxStale: edgeconfig.Duration(time.Minute), Down: []string{"n2", "n4"}})
	check(without24)
	clock.Advance(61 * time.Second)
	check(all)
	s.SetFeed(&configsync.Feed{Seq: 9, Generated: clock.Now(), MaxStale: edgeconfig.Duration(48 * time.Hour), Down: []string{"n2", "n4"}})
	clock.Advance(59 * time.Minute)
	check(without24)
	clock.Advance(2 * time.Minute)
	check(all)

	// A feed from far in the future never counts as fresh.
	s.SetFeed(&configsync.Feed{Seq: 10, Generated: clock.Now().Add(time.Hour), Down: []string{"n2"}})
	check(all)
	if !s.SteeringStats().Stale {
		t.Fatal("future feed not stale")
	}
	// Modest clock skew is fine.
	s.SetFeed(&configsync.Feed{Seq: 11, Generated: clock.Now().Add(time.Minute), Down: []string{"n2", "n4"}})
	check(without24)

	// Floors are counted.
	before := s.SteeringStats()
	s.SetFeed(&configsync.Feed{Seq: 12, Generated: clock.Now(), Down: []string{"n1", "n2", "n3", "n4", "n5", "n6"}})
	check([]string{"198.51.100.4", "198.51.100.5", "198.51.100.6", "198.51.100.9"})
	after := s.SteeringStats()
	if after.FloorHits != before.FloorHits+1 || after.Removed != before.Removed+3 {
		t.Fatalf("floor stats %+v -> %+v", before, after)
	}

	// nil removes the feed.
	s.SetFeed(nil)
	check(all)
	if st := s.SteeringStats(); st.HasFeed || st.Stale || st.FeedAge != 0 {
		t.Fatalf("stats after clearing %+v", st)
	}

	// An oversized feed is invalid: the current feed goes too (fail open).
	s.SetFeed(&configsync.Feed{Seq: 13, Generated: clock.Now(), Down: []string{"n2", "n4"}})
	check(without24)
	huge := make([]string, configsync.MaxEdges+1)
	for i := range huge {
		huge[i] = fmt.Sprintf("x%d", i)
	}
	s.SetFeed(&configsync.Feed{Seq: 14, Generated: clock.Now(), Down: huge})
	check(all)
	if s.SteeringStats().HasFeed {
		t.Fatal("oversized feed installed")
	}
}

func TestServerMaxAnswers(t *testing.T) {
	cfg := steerConfig()
	cfg.Platform.EdgeAddrs = nil
	for i := 1; i <= 30; i++ {
		cfg.Platform.EdgeAddrs = append(cfg.Platform.EdgeAddrs, edgeconfig.EdgeAddr{IP: fmt.Sprintf("198.51.100.%d", i), NodeID: fmt.Sprintf("n%d", i)})
	}
	v := mustBuild(t, cfg)
	s := NewServer(func() *View { return v }, Options{Logger: quietLogger()})
	first := answerIPs(ask(t, s, "www.example.com.", dns.TypeA))
	if len(first) != DefaultMaxAnswers {
		t.Fatalf("answered %d addresses, want %d", len(first), DefaultMaxAnswers)
	}
	if again := answerIPs(ask(t, s, "WWW.Example.COM.", dns.TypeA)); !slices.Equal(again, first) {
		t.Fatalf("subset changed with the query's case: %v vs %v", first, again)
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		for _, ip := range answerIPs(ask(t, s, fmt.Sprintf("h%d.p.example.com.", i), dns.TypeA)) {
			seen[ip] = true
		}
	}
	if len(seen) != 30 {
		t.Fatalf("200 names spread over %d of 30 addresses", len(seen))
	}
	// Plain Resolve still answers with all of them.
	if n := len(v.Resolve(query("www.example.com.", dns.TypeA), true).Answer); n != 30 {
		t.Fatalf("Resolve answered %d", n)
	}
}

// queryCall is one OnQuery call.
type queryCall struct {
	zone  string
	qtype uint16
	rcode int
	dur   time.Duration
}

type queryCalls struct {
	mu    sync.Mutex
	calls []queryCall
}

func (c *queryCalls) hook(zone string, qtype uint16, rcode int, dur time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, queryCall{zone, qtype, rcode, dur})
}

func (c *queryCalls) all() []queryCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.calls)
}

func TestOnQuery(t *testing.T) {
	v := mustBuild(t, testConfig())
	bad := query("host.example.com.", dns.TypeA)
	bad.Question = append(bad.Question, bad.Question[0])
	tests := []struct {
		name   string
		view   func() *View
		req    *dns.Msg
		want   queryCall
		panics uint64
	}{
		{name: "answer", view: func() *View { return v }, req: query("Host.Example.com.", dns.TypeA),
			want: queryCall{zone: "example.com", qtype: dns.TypeA, rcode: dns.RcodeSuccess}},
		{name: "nxdomain", view: func() *View { return v }, req: query("nope.example.com.", dns.TypeAAAA),
			want: queryCall{zone: "example.com", qtype: dns.TypeAAAA, rcode: dns.RcodeNameError}},
		{name: "nested zone", view: func() *View { return v }, req: query("www.inner.example.com.", dns.TypeA),
			want: queryCall{zone: "inner.example.com", qtype: dns.TypeA, rcode: dns.RcodeSuccess}},
		{name: "DS from the parent side", view: func() *View { return v }, req: query("inner.example.com.", dns.TypeDS),
			want: queryCall{zone: "example.com", qtype: dns.TypeDS, rcode: dns.RcodeSuccess}},
		{name: "referral", view: func() *View { return v }, req: query("a.sub.example.com.", dns.TypeA),
			want: queryCall{zone: "example.com", qtype: dns.TypeA, rcode: dns.RcodeSuccess}},
		{name: "refused", view: func() *View { return v }, req: query("www.example.net.", dns.TypeMX),
			want: queryCall{qtype: dns.TypeMX, rcode: dns.RcodeRefused}},
		{name: "formerr", view: func() *View { return v }, req: bad,
			want: queryCall{qtype: dns.TypeA, rcode: dns.RcodeFormatError}},
		{name: "no view", view: func() *View { return nil }, req: query("host.example.com.", dns.TypeA),
			want: queryCall{qtype: dns.TypeA, rcode: dns.RcodeRefused}},
		{name: "panic", view: func() *View { panic("boom") }, req: query("host.example.com.", dns.TypeTXT),
			want: queryCall{qtype: dns.TypeTXT, rcode: dns.RcodeServerFailure}, panics: 1},
		{name: "panic with nil request", view: func() *View { panic("boom") }, req: nil,
			want: queryCall{rcode: dns.RcodeServerFailure}, panics: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c queryCalls
			s := NewServer(tt.view, Options{Logger: quietLogger(), OnQuery: c.hook})
			w := &fakeWriter{local: udpAddr, remote: udpAddr}
			s.ServeDNS(w, tt.req)
			calls := c.all()
			if len(calls) != 1 {
				t.Fatalf("%d OnQuery calls, want 1", len(calls))
			}
			got := calls[0]
			if got.zone != tt.want.zone || got.qtype != tt.want.qtype || got.rcode != tt.want.rcode || got.dur < 0 {
				t.Fatalf("OnQuery(%q, %d, %d, %v), want (%q, %d, %d)", got.zone, got.qtype, got.rcode, got.dur,
					tt.want.zone, tt.want.qtype, tt.want.rcode)
			}
			if w.writes != 1 || w.msg.Rcode != got.rcode {
				t.Fatalf("wrote %d messages (rcode %d), hook saw %d", w.writes, w.msg.Rcode, got.rcode)
			}
			if st := s.Stats(); st != (Stats{Queries: 1, Panics: tt.panics}) {
				t.Fatalf("stats %+v", st)
			}
		})
	}
}

func TestOnQueryPanicIsContained(t *testing.T) {
	v := mustBuild(t, testConfig())
	var calls atomic.Int64
	s := NewServer(func() *View { return v }, Options{Logger: quietLogger(), OnQuery: func(string, uint16, int, time.Duration) {
		calls.Add(1)
		panic("telemetry bug")
	}})
	for i := 0; i < 3; i++ {
		m := ask(t, s, "host.example.com.", dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Fatalf("answer %v", m)
		}
	}
	if st := s.Stats(); st != (Stats{Queries: 3, HookPanics: 3}) || calls.Load() != 3 {
		t.Fatalf("stats %+v, %d calls", st, calls.Load())
	}
}

func TestOnQueryOverTheWire(t *testing.T) {
	v := mustBuild(t, testConfig())
	var c queryCalls
	s := NewServer(func() *View { return v }, Options{Logger: quietLogger(), OnQuery: c.hook})
	pc, ln := listen(t)
	if err := s.Start(pc, ln); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer shutdown(t, s)
	for _, net := range []string{"udp", "tcp"} {
		addr := pc.LocalAddr().String()
		if net == "tcp" {
			addr = ln.Addr().String()
		}
		cl := &dns.Client{Net: net, Timeout: 5 * time.Second}
		r, _, err := cl.Exchange(query("host.example.com.", dns.TypeA), addr)
		if err != nil || r.Rcode != dns.RcodeSuccess {
			t.Fatalf("%s: %v %v", net, r, err)
		}
	}
	// The hook runs after the write; the client may see the answer first.
	deadline := time.Now().Add(5 * time.Second)
	for len(c.all()) < 2 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	calls := c.all()
	if len(calls) != 2 {
		t.Fatalf("%d OnQuery calls for 2 queries", len(calls))
	}
	for _, call := range calls {
		if call.zone != "example.com" || call.qtype != dns.TypeA || call.rcode != dns.RcodeSuccess {
			t.Fatalf("call %+v", call)
		}
	}
	if s.Stats().Queries != 2 {
		t.Fatalf("stats %+v", s.Stats())
	}
}

func TestSteeringOptionsDefaults(t *testing.T) {
	o := SteeringOptions{}.withDefaults()
	if o.MinAnswers != 2 || o.MaxRemovedPercent != 50 || o.MaxAnswers != 8 || o.MaxStale != 5*time.Minute || o.Now == nil {
		t.Fatalf("defaults %+v", o)
	}
	o = SteeringOptions{MinAnswers: -1, MaxRemovedPercent: 101, MaxAnswers: -3, MaxStale: -time.Second}.withDefaults()
	if o.MinAnswers != 2 || o.MaxRemovedPercent != 100 || o.MaxAnswers != 8 || o.MaxStale != 5*time.Minute {
		t.Fatalf("clamped %+v", o)
	}
	if s := NewSteer(SteeringOptions{}, []string{"", " ", "n1"}); len(s.down) != 1 || !s.isDown("n1") || s.isDown("") {
		t.Fatalf("down set %v", s.down)
	}
}
