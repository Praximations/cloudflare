package main

import (
	"flag"
	"io"
	"net/netip"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/control"
)

// TestControlOriginFlags: the control command's mirrors of the edge's
// origin policy flags reach control.Options.EdgeOrigins, and the edge
// options its pool warnings name are flags of `platform edge` (with the
// same names on `platform control`).
func TestControlOriginFlags(t *testing.T) {
	fs := flag.NewFlagSet("control", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := &controlFlags{}
	f.define(fs)
	if err := fs.Parse([]string{"-origin-allow-loopback", "-origin-allow-private",
		"-origin-allow-cidr", "169.254.10.0/24", "-origin-deny-cidr", "192.0.2.128/25", "-origin-deny-cidr", "2001:db8::/32"}); err != nil {
		t.Fatal(err)
	}
	o, err := f.build()
	if err != nil {
		t.Fatal(err)
	}
	eo := o.EdgeOrigins
	if !eo.AllowLoopback || !eo.AllowPrivate || len(eo.AllowCIDRs) != 1 || eo.AllowCIDRs[0] != netip.MustParsePrefix("169.254.10.0/24") ||
		len(eo.DenyCIDRs) != 2 {
		t.Fatalf("EdgeOrigins = %+v", eo)
	}
	if o, _ := (&controlFlags{}).build(); o.EdgeOrigins.AllowLoopback || o.EdgeOrigins.AllowPrivate || o.EdgeOrigins.AllowCIDRs != nil {
		t.Fatalf("default EdgeOrigins = %+v, want the edges' production default", o.EdgeOrigins)
	}

	edgeFS := flag.NewFlagSet("edge", flag.ContinueOnError)
	(&edgeFlags{}).define(edgeFS)
	for _, opt := range []string{control.EdgeOptionAllowLoopback, control.EdgeOptionAllowPrivate, control.EdgeOptionAllowCIDR} {
		name := strings.TrimPrefix(opt, "-")
		if edgeFS.Lookup(name) == nil {
			t.Errorf("pool warnings name %s, which is not a flag of platform edge", opt)
		}
		if fs.Lookup(name) == nil {
			t.Errorf("platform control has no mirror of the edge flag %s", opt)
		}
	}
}
