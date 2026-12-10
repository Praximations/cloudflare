package control

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
)

func originPool(addrs ...string) *model.Pool {
	p := &model.Pool{Name: "p"}
	for i, a := range addrs {
		p.Origins = append(p.Origins, model.Origin{Name: "o" + string(rune('a'+i)), Address: a})
	}
	return p
}

// fieldErrors returns the fields of a *model.ValidationError, or fails.
func fieldErrors(t *testing.T, err error) map[string]string {
	t.Helper()
	var ve *model.ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("err = %v (%T), want *model.ValidationError", err, err)
	}
	out := make(map[string]string)
	for _, fe := range ve.Errors {
		out[fe.Field] = fe.Message
	}
	return out
}

// TestPoolOriginsRefusedAtSave: an origin IP literal that no edge dials
// whatever its options is refused at save time, naming the field, on
// create and on update.
func TestPoolOriginsRefusedAtSave(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	for _, tc := range []struct{ addr, reason string }{
		{"169.254.169.254", "link-local"},
		{"fd00:ec2::254", "metadata"},
		{"::ffff:169.254.169.254", "link-local"},
		{"fe80::1%eth0", "link-local"},
		{"0.0.0.0", "unspecified"},
		{"::", "unspecified"},
		{"224.0.0.251", "multicast"},
		{"ff02::1", "multicast"},
		{"255.255.255.255", "broadcast"},
		{"168.63.129.16", "metadata"},
	} {
		_, _, err := e.svc.CreatePool(ctx, originPool("192.0.2.1", tc.addr))
		fields := fieldErrors(t, err)
		msg, ok := fields["origins[1].address"]
		if !ok || len(fields) != 1 || !strings.Contains(msg, tc.reason) || !strings.Contains(msg, EdgeOptionAllowCIDR) {
			t.Errorf("%s: field errors %v, want only origins[1].address naming %q and %s", tc.addr, fields, tc.reason, EdgeOptionAllowCIDR)
		}
	}
	if pools, _ := e.svc.ListPools(ctx); len(pools) != 0 {
		t.Fatalf("%d pools stored after refusals", len(pools))
	}

	ok, _, err := e.svc.CreatePool(ctx, originPool("192.0.2.1"))
	if err != nil {
		t.Fatal(err)
	}
	up := clonePool(ok)
	up.Origins = append(up.Origins, model.Origin{Name: "meta", Address: "169.254.169.254"})
	if fields := fieldErrors(t, func() error { _, _, err := e.svc.UpdatePool(ctx, up); return err }()); fields["origins[1].address"] == "" {
		t.Fatalf("update with a metadata origin: %v", fields)
	}
	if got, _ := e.svc.GetPool(ctx, ok.ID); len(got.Origins) != 1 {
		t.Fatalf("refused update was stored: %+v", got.Origins)
	}
}

// TestPoolOriginWarnings: origins the edges refuse only by default
// (loopback, private) are saved with a warning naming the edge option that
// allows them; hostnames, tunnels and public addresses never warn (nor
// are they refused: hostnames are not resolved at save time).
func TestPoolOriginWarnings(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	p, _, err := e.svc.CreatePool(ctx, originPool("127.0.0.1", "10.1.2.3", "192.0.2.7", "origin.example.com", "::1", "100.64.0.9"))
	if err != nil {
		t.Fatalf("loopback and private origins refused: %v", err)
	}
	ws := e.svc.PoolWarnings(p)
	type w struct{ kind, field, option string }
	var got []w
	for _, x := range ws {
		got = append(got, w{x.Kind, x.Field, x.EdgeOption})
		if !strings.Contains(x.Message, x.Address) || !strings.Contains(x.Message, x.EdgeOption) {
			t.Errorf("warning message %q does not name the address and the edge option", x.Message)
		}
	}
	want := []w{
		{WarnOriginLoopback, "origins[0].address", "-origin-allow-loopback"},
		{WarnOriginPrivate, "origins[1].address", "-origin-allow-private"},
		{WarnOriginLoopback, "origins[4].address", "-origin-allow-loopback"},
		{WarnOriginPrivate, "origins[5].address", "-origin-allow-private"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("warnings %v, want %v", got, want)
	}
	if ws := e.svc.PoolWarnings(originPool("192.0.2.1", "www.example.org", "tunnel:tn_1")); ws != nil {
		t.Errorf("public, hostname and tunnel origins warned: %v", ws)
	}
	if e.svc.PoolWarnings(nil) != nil {
		t.Error("nil pool warned")
	}

	// Edges that allow loopback and private origins: no warnings (platform dev).
	dev := newEnv(t, func(o *Options) { o.EdgeOrigins = EdgeOriginPolicy{AllowLoopback: true, AllowPrivate: true} })
	p2, _, err := dev.svc.CreatePool(ctx, originPool("127.0.0.1", "10.1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	if ws := dev.svc.PoolWarnings(p2); ws != nil {
		t.Errorf("warnings with loopback and private allowed: %v", ws)
	}
	// Allowing loopback does not open the always-refused addresses.
	if _, _, err := dev.svc.CreatePool(ctx, originPool("169.254.169.254")); err == nil {
		t.Error("a metadata origin was saved with loopback and private allowed")
	}
}

// TestPoolOriginCIDRs: the edges' allow and deny CIDRs, mirrored, decide
// first, as on the edge: allow opens even the always-refused addresses,
// deny wins over everything.
func TestPoolOriginCIDRs(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, func(o *Options) {
		o.EdgeOrigins = EdgeOriginPolicy{
			AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("169.254.10.0/24"), netip.MustParsePrefix("::ffff:127.0.0.0/104"), netip.MustParsePrefix("192.0.2.0/24")},
			DenyCIDRs:  []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25")},
		}
	})
	p, _, err := e.svc.CreatePool(ctx, originPool("169.254.10.5", "127.0.0.1"))
	if err != nil {
		t.Fatalf("origins covered by allow CIDRs refused: %v", err)
	}
	if ws := e.svc.PoolWarnings(p); ws != nil {
		t.Errorf("origins covered by allow CIDRs warned: %v", ws)
	}
	_, _, err = e.svc.CreatePool(ctx, originPool("192.0.2.200"))
	if msg := fieldErrors(t, err)["origins[0].address"]; !strings.Contains(msg, "denied by the operator") || strings.Contains(msg, EdgeOptionAllowCIDR) {
		t.Errorf("denied origin: %q", msg)
	}
	if _, _, err := e.svc.CreatePool(ctx, originPool("169.254.11.5")); err == nil {
		t.Error("link-local origin outside the allow CIDR saved")
	}

	for _, bad := range []EdgeOriginPolicy{
		{AllowCIDRs: []netip.Prefix{{}}},
		{DenyCIDRs: []netip.Prefix{netip.MustParsePrefix("::ffff:0:0/90")}},
		{AllowCIDRs: make([]netip.Prefix, maxEdgeOriginCIDRs+1)},
	} {
		o := Options{Store: e.store, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger(), EdgeOrigins: bad}
		if _, err := New(o); err == nil || !strings.Contains(err.Error(), "EdgeOrigins") {
			t.Errorf("New with EdgeOrigins %v: err = %v", bad, err)
		}
	}
}
