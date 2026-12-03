package control

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// fakeDelegation is a DelegationChecker with a settable answer.
type fakeDelegation struct {
	mu    sync.Mutex
	ns    []string
	err   error
	calls int
}

func (f *fakeDelegation) set(ns []string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ns, f.err = ns, err
}

func (f *fakeDelegation) check(_ context.Context, _ string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return slices.Clone(f.ns), f.err
}

func (f *fakeDelegation) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestNextCheck(t *testing.T) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return created.Add(d) }
	activated := at(2 * time.Hour)
	tests := []struct {
		name   string
		status model.ZoneStatus
		last   time.Time
		want   time.Time
	}{
		{"pending, never checked", model.ZonePending, time.Time{}, at(time.Minute)},
		{"pending, checked at 1m", model.ZonePending, at(time.Minute), at(5 * time.Minute)},
		{"pending, checked at 3m", model.ZonePending, at(3 * time.Minute), at(5 * time.Minute)},
		{"pending, checked at 5m", model.ZonePending, at(5 * time.Minute), at(15 * time.Minute)},
		{"pending, checked at 15m", model.ZonePending, at(15 * time.Minute), at(75 * time.Minute)},
		{"pending, checked at 3h", model.ZonePending, at(3 * time.Hour), at(4 * time.Hour)},
		{"pending, checked before creation", model.ZonePending, at(-time.Minute), at(time.Minute)},
		{"active, never checked here", model.ZoneActive, time.Time{}, activated.Add(24 * time.Hour)},
		{"active, checked", model.ZoneActive, at(10 * time.Hour), at(34 * time.Hour)},
		{"moved, checked", model.ZoneMoved, at(10 * time.Hour), at(34 * time.Hour)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			z := &model.Zone{Meta: model.Meta{CreatedAt: created}, Status: tc.status}
			if tc.status != model.ZonePending {
				z.ActivatedAt = &activated
			}
			if got := nextCheck(z, tc.last); !got.Equal(tc.want) {
				t.Errorf("nextCheck = %v, want %v", got.Sub(created), tc.want.Sub(created))
			}
		})
	}
}

func TestCheckActivationTransitions(t *testing.T) {
	ctx := context.Background()
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) { o.CheckDelegation = fd.check })
	z := e.zone(t, "example.com")
	assigned := z.Nameservers
	upper := []string{strings.ToUpper(assigned[1]) + ".", assigned[0]}

	steps := []struct {
		name       string
		ns         []string
		err        error
		wantStatus model.ZoneStatus
		wantText   string
	}{
		{"no delegation yet", nil, nil, model.ZonePending, "no delegation"},
		{"lookup error keeps pending", nil, errors.New("timeout"), model.ZonePending, "lookup failed: timeout"},
		{"partial delegation", assigned[:1], nil, model.ZonePending, "expected"},
		{"delegated (order and case ignored)", upper, nil, model.ZoneActive, "delegates to the assigned"},
		{"lookup error keeps active", nil, errors.New("timeout"), model.ZoneActive, "lookup failed"},
		{"delegation gone", []string{"ns1.elsewhere.net"}, nil, model.ZoneMoved, "ns1.elsewhere.net"},
		{"delegated again", assigned, nil, model.ZoneActive, "delegates to the assigned"},
	}
	for _, st := range steps {
		fd.set(st.ns, st.err)
		got, err := e.svc.CheckActivation(ctx, z.ID)
		if err != nil {
			t.Fatalf("%s: CheckActivation: %v", st.name, err)
		}
		if got.Status != st.wantStatus || !strings.Contains(got.LastCheck, st.wantText) || got.LastCheckAt == nil {
			t.Fatalf("%s: status=%s last_check=%q", st.name, got.Status, got.LastCheck)
		}
		if st.wantStatus == model.ZoneActive && got.ActivatedAt == nil {
			t.Fatalf("%s: activated_at not set", st.name)
		}
	}

	// An identical result does not write the zone again.
	before, _ := e.svc.GetZone(ctx, z.ID)
	if _, err := e.svc.CheckActivation(ctx, z.ID); err != nil {
		t.Fatal(err)
	}
	if after, _ := e.svc.GetZone(ctx, z.ID); after.Version != before.Version {
		t.Errorf("version %d -> %d on an unchanged result", before.Version, after.Version)
	}
	if _, err := e.svc.CheckActivation(ctx, "zn_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing zone: %v", err)
	}
}

func TestActivationCreatesACMECert(t *testing.T) {
	ctx := context.Background()
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) {
		o.CheckDelegation = fd.check
		o.DefaultIssuer = "acme"
	})
	z, _, err := e.svc.CreateZone(ctx, "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	if list, _ := e.svc.ListCerts(ctx, z.ID); len(list) != 0 {
		t.Fatalf("pending ACME zone has %d certs, want 0", len(list))
	}
	fd.set(z.Nameservers, nil)
	for range 2 { // the second activation check must not add another cert
		if _, err := e.svc.CheckActivation(ctx, z.ID); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := e.svc.ListCerts(ctx, z.ID)
	if len(list) != 1 || list[0].Issuer != "acme" || !slices.Equal(list[0].Hostnames, []string{"example.com", "*.example.com"}) {
		t.Fatalf("certs after activation = %+v", list)
	}
	if cr := e.zoneContentRev(t, z.ID); cr != list[0].ModRev {
		t.Errorf("content_rev = %d, want %d", cr, list[0].ModRev)
	}
}

func TestActivationDisabledAndForce(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	if _, err := e.svc.CheckActivation(ctx, z.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("CheckActivation without checker: %v, want ErrForbidden", err)
	}
	if _, _, err := e.svc.ForceActivate(ctx, z.ID); !errors.Is(err, ErrForbidden) {
		t.Errorf("ForceActivate outside dev mode: %v, want ErrForbidden", err)
	}

	dev := newEnv(t, func(o *Options) { o.DevMode = true })
	dz := dev.zone(t, "example.com")
	got, rev, err := dev.svc.ForceActivate(ctx, dz.ID)
	if err != nil {
		t.Fatalf("ForceActivate: %v", err)
	}
	if got.Status != model.ZoneActive || got.ActivatedAt == nil || got.ModRev != rev {
		t.Errorf("zone = %+v", got)
	}
	again, rev2, err := dev.svc.ForceActivate(ctx, dz.ID)
	if err != nil || again.Version != got.Version || rev2 != rev {
		t.Errorf("second ForceActivate wrote again: version %d->%d rev %d->%d (%v)", got.Version, again.Version, rev, rev2, err)
	}
	if _, _, err := dev.svc.ForceActivate(ctx, "zn_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing zone: %v", err)
	}
}

func TestActivationRoundSchedule(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	start := clock.Now()
	fd := &fakeDelegation{}
	e := newEnv(t, func(o *Options) {
		o.CheckDelegation = fd.check
		o.Now = clock.Now
	})
	z := e.zone(t, "example.com")
	// CreatedAt comes from the real clock, at most a second after start.
	steps := []struct {
		at    time.Duration // since start
		calls int           // total checker calls after the round
	}{
		{0, 0},
		{30 * time.Second, 0},
		{62 * time.Second, 1},
		{2 * time.Minute, 1},
		{5*time.Minute + 2*time.Second, 2},
		{15*time.Minute + 2*time.Second, 3},
		{16 * time.Minute, 3},
		{75*time.Minute + 3*time.Second, 4},
	}
	for _, st := range steps {
		clock.Advance(start.Add(st.at).Sub(clock.Now()))
		e.svc.activationRound(ctx)
		if got := fd.count(); got != st.calls {
			t.Fatalf("at +%v: %d checks, want %d", st.at, got, st.calls)
		}
	}
	// Once active, the zone is checked daily.
	fd.set(z.Nameservers, nil)
	if _, err := e.svc.CheckActivation(ctx, z.ID); err != nil {
		t.Fatal(err)
	}
	calls := fd.count()
	clock.Advance(23 * time.Hour)
	e.svc.activationRound(ctx)
	clock.Advance(time.Hour + time.Second)
	e.svc.activationRound(ctx)
	if got := fd.count(); got != calls+1 {
		t.Errorf("active zone: %d checks in 24h, want 1", got-calls)
	}
	// Deleted zones are forgotten.
	if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
		t.Fatal(err)
	}
	e.svc.activationRound(ctx)
	e.svc.mu.Lock()
	n := len(e.svc.lastChecked)
	e.svc.mu.Unlock()
	if n != 0 {
		t.Errorf("%d check times kept for deleted zones", n)
	}
}

func TestActivationLoopRuns(t *testing.T) {
	fd := &fakeDelegation{}
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) {
		o.CheckDelegation = fd.check
		o.Now = clock.Now
	})
	e.svc.activationTick = 5 * time.Millisecond
	z := e.zone(t, "example.com")
	fd.set(z.Nameservers, nil)
	clock.Advance(2 * time.Minute)
	e.run(t)
	waitFor(t, 5*time.Second, "activation by the loop", func() bool {
		got, err := e.svc.GetZone(context.Background(), z.ID)
		return err == nil && got.Status == model.ZoneActive
	})
}

// ---- DNS delegation checker ---------------------------------------------------

// startDNS serves handler on a UDP port of 127.0.0.1 and returns the address.
func startDNS(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// fakeDNS plays both the recursive resolver (RD=1) and the parent
// nameservers (RD=0) of a tiny namespace.
func fakeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	q := req.Question[0]
	name := strings.ToLower(q.Name)
	ns := func(owner string, targets ...string) []dns.RR {
		var out []dns.RR
		for _, t := range targets {
			out = append(out, &dns.NS{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: t})
		}
		return out
	}
	if req.RecursionDesired {
		switch {
		case q.Qtype == dns.TypeNS && (name == "com." || name == "org."):
			m.Answer = ns(name, "a.tld.test.", "b.tld.test.")
		case q.Qtype == dns.TypeA && (name == "a.tld.test." || name == "b.tld.test."):
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		case q.Qtype == dns.TypeNS && name == "example.org.":
			m.Answer = ns(name, "ns.example.org.") // a zone that is the parent of deep.example.org
		case q.Qtype == dns.TypeA && name == "ns.example.org.":
			m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
		return
	}
	switch name {
	case "example.com.":
		m.Ns = ns(name, "NS1.Platform.Test.", "ns2.platform.test.")
	case "x.deep.example.org.":
		m.Authoritative = true
		m.Answer = ns(name, "ns3.platform.test.")
	case "refused.com.":
		m.Rcode = dns.RcodeRefused
	case "lame.com.":
		m.Ns = ns("com.", "a.tld.test.") // an upward referral: not an answer
	case "empty.com.":
		m.Authoritative = true // NODATA from the parent: no delegation
	default:
		m.Rcode = dns.RcodeNameError
		m.Authoritative = true
	}
	_ = w.WriteMsg(m)
}

func TestDNSDelegationChecker(t *testing.T) {
	addr := startDNS(t, fakeDNS)
	_, port, _ := net.SplitHostPort(addr)
	check := newDNSChecker(addr, time.Second, port).check
	tests := []struct {
		zone    string
		want    []string
		wantErr string
	}{
		{"example.com", []string{"ns1.platform.test", "ns2.platform.test"}, ""},
		{"x.deep.example.org", []string{"ns3.platform.test"}, ""},
		{"missing.com", []string{}, ""},
		{"empty.com", []string{}, ""},
		{"refused.com", nil, "REFUSED"},
		{"lame.com", nil, "not authoritative"},
		{"a.invalid", nil, "no parent zone"},
	}
	for _, tc := range tests {
		t.Run(tc.zone, func(t *testing.T) {
			got, err := check(context.Background(), tc.zone)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestDNSDelegationCheckerHonoursContext(t *testing.T) {
	// A server that never answers: the context bounds the lookup.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = NewDNSDelegationChecker(pc.LocalAddr().String(), 10*time.Second)(ctx, "example.com")
	if err == nil {
		t.Fatal("lookup against a silent server succeeded")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("lookup took %v despite a 100ms context", d)
	}
}
