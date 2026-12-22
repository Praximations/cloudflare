package health

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// recordHandler is a slog.Handler that keeps the messages it sees.
type recordHandler struct {
	mu   *sync.Mutex
	msgs *[]string
}

func newRecordLogger() (*slog.Logger, func() []string) {
	h := recordHandler{mu: new(sync.Mutex), msgs: new([]string)}
	return slog.New(h), func() []string {
		h.mu.Lock()
		defer h.mu.Unlock()
		return append([]string(nil), *h.msgs...)
	}
}

func (h recordHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h recordHandler) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	*h.msgs = append(*h.msgs, r.Message)
	h.mu.Unlock()
	return nil
}
func (h recordHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h recordHandler) WithGroup(string) slog.Handler      { return h }

func guardOf(t *testing.T, p egress.Policy) *egress.Guard {
	t.Helper()
	g, err := egress.NewGuard(p)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func countContaining(msgs []string, sub string) int {
	n := 0
	for _, m := range msgs {
		if strings.Contains(m, sub) {
			n++
		}
	}
	return n
}

// Every probe type dials through the guard: a refused target goes
// unhealthy without being contacted, and the refusal is logged once per
// origin, not per probe.
func TestProbeOriginGuard(t *testing.T) {
	// Each subtest has a target of its own, contacted by nobody else: a
	// server counts a probe a little after the prober is done with it, so a
	// shared count could still rise from the subtest before.
	type target struct {
		url  string
		hits func() int64
	}
	httpTarget := func(t *testing.T, tls bool) target {
		srv := newStatusServer(t, tls)
		return target{srv.URL, srv.hits.Load}
	}
	targets := []struct {
		typ string
		new func(t *testing.T) target
	}{
		{"http", func(t *testing.T) target { return httpTarget(t, false) }},
		{"https", func(t *testing.T) target { return httpTarget(t, true) }},
		{"tcp", func(t *testing.T) target {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			var hits atomic.Int64
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					hits.Add(1)
					_ = c.Close()
				}
			}()
			return target{"tcp://" + ln.Addr().String(), hits.Load}
		}},
	}
	for _, tt := range targets {
		for _, name := range []string{"literal", "hostname"} {
			t.Run(tt.typ+"/"+name, func(t *testing.T) {
				tg := tt.new(t)
				addr, port := hostPort(t, tg.url)
				if name == "hostname" {
					addr = "localhost"
				}
				hc := fastCheck(tt.typ)
				hc.SkipVerify = true
				hc.Fall = 1

				// The default policy refuses loopback.
				log, msgs := newRecordLogger()
				c := newTestChecker(t, Options{Logger: log, OriginGuard: guardOf(t, egress.Policy{}), DialTimeout: time.Second})
				c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
				waitState(t, c, "p/a", stateUnhealthy)
				time.Sleep(60 * time.Millisecond) // a dozen more probes at 5ms
				c.Close()
				if tg.hits() != 0 {
					t.Fatal("a refused target was contacted")
				}
				if n := countContaining(msgs(), "refused by the origin dial policy"); n != 1 {
					t.Fatalf("refusal logged %d times, want once: %q", n, msgs())
				}

				// Explicitly allowed: healthy.
				c2 := newTestChecker(t, Options{OriginGuard: guardOf(t, egress.Policy{AllowLoopback: true}), DialTimeout: time.Second})
				c2.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
				waitState(t, c2, "p/a", stateHealthy)
			})
		}
	}
}

// DenyCIDRs beat an allow, and the metadata service is refused by default.
func TestProbeOriginGuardPolicies(t *testing.T) {
	srv := newStatusServer(t, false)
	addr, port := hostPort(t, srv.URL)
	hc := fastCheck("http")
	hc.Fall = 1
	for _, tt := range []struct {
		name   string
		policy egress.Policy
		addr   string
	}{
		{"deny beats allow", egress.Policy{AllowLoopback: true, DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, addr},
		{"metadata", egress.Policy{}, "169.254.169.254"},
		{"private", egress.Policy{}, "10.0.0.1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestChecker(t, Options{OriginGuard: guardOf(t, tt.policy), DialTimeout: time.Second})
			c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: tt.addr, Port: port})})
			waitState(t, c, "p/a", stateUnhealthy)
		})
	}
}

// A refusal is attributed (and logged once) even when another address of
// the target failed first for another reason: "::" is dialed as
// [::, 0.0.0.0], the permitted IPv6 address fails (nothing listens there,
// or no IPv6 at all) and 0.0.0.0 is refused.
func TestProbeRefusalBehindAnotherAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port := hostPort(t, "tcp://"+ln.Addr().String())
	_ = ln.Close()
	for _, typ := range []string{"tcp", "http"} {
		t.Run(typ, func(t *testing.T) {
			hc := fastCheck(typ)
			hc.Fall = 1
			log, msgs := newRecordLogger()
			c := newTestChecker(t, Options{Logger: log, DialTimeout: time.Second,
				OriginGuard: guardOf(t, egress.Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("::/128")}})})
			c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: "::", Port: port})})
			waitState(t, c, "p/a", stateUnhealthy)
			time.Sleep(60 * time.Millisecond) // more probes
			c.Close()
			if n := countContaining(msgs(), "refused by the origin dial policy"); n != 1 {
				t.Fatalf("refusal logged %d times, want once: %q", n, msgs())
			}
		})
	}
}

// A probe never follows a redirect, so a redirect cannot send it to
// another (forbidden or not) target: it is judged by the redirect status.
func TestProbeDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	t.Cleanup(target.Close)
	for _, loc := range []string{target.URL + "/", "http://169.254.169.254/latest/meta-data/"} {
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, loc, http.StatusFound)
		}))
		t.Cleanup(redirector.Close)
		addr, port := hostPort(t, redirector.URL)
		hc := fastCheck("http")
		hc.ExpectLo, hc.ExpectHi = 200, 399 // the redirect itself counts as healthy
		c := newTestChecker(t, Options{OriginGuard: guardOf(t, egress.Policy{AllowLoopback: true})})
		c.Reconcile([]edgeconfig.Pool{poolWith("p", hc, edgeconfig.Origin{Name: "a", Address: addr, Port: port})})
		waitState(t, c, "p/a", stateHealthy)
	}
	if elsewhere.Load() != 0 {
		t.Fatal("a probe followed a redirect")
	}
}
