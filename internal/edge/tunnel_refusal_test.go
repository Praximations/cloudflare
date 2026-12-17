package edge

import (
	"bytes"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edge/tunnel"
)

// TestTunnelRefusalReasonsDocumented: the HELP text of
// edge_conn_refused_total names every reason the tunnel registry reports
// (tunnel.RefusalReasons), so a new one cannot ship undocumented.
func TestTunnelRefusalReasonsDocumented(t *testing.T) {
	e := newTestEdge(t, Options{})
	var b bytes.Buffer
	if err := e.reg.WritePrometheus(&b); err != nil {
		t.Fatal(err)
	}
	var help string
	for _, line := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(line, "# HELP edge_conn_refused_total ") {
			help = line
		}
	}
	if help == "" {
		t.Fatal("no HELP line for edge_conn_refused_total")
	}
	reasons := tunnel.RefusalReasons()
	if !slices.Contains(reasons, tunnel.RefusedPreAuthEvicted) {
		t.Fatalf("tunnel.RefusalReasons() %v lacks %s", reasons, tunnel.RefusedPreAuthEvicted)
	}
	for _, r := range reasons {
		if !strings.Contains(help, r) {
			t.Errorf("edge_conn_refused_total HELP does not name %q: %s", r, help)
		}
	}
}

// TestTunnelPreAuthEvictionCounted: a pre-auth eviction is counted under
// edge_conn_refused_total{listener="tunnel",reason="preauth_evicted"},
// raises conn_limited:tunnel like any other tunnel refusal, and is logged
// at WARN once a minute per evicted group with the pre-auth bound in
// effect (TunnelPreAuthMax, else tunnel.DefaultPreAuthMax).
func TestTunnelPreAuthEvictionCounted(t *testing.T) {
	for _, c := range []struct {
		max, want int
	}{{0, tunnel.DefaultPreAuthMax}, {64, 64}} {
		clock := newClock()
		var logs syncBuffer
		e := newTestEdge(t, Options{Now: clock.Now, TunnelPreAuthMax: c.max, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
		e.serving.Store(true)
		opts := e.cg.tunnelOptions(tunnel.Options{})
		group := netip.MustParsePrefix("2001:db8:1::/48")
		for s := 0; s <= 60; s++ {
			opts.OnRefuse(tunnel.RefusedPreAuthEvicted, group)
			if s < 60 {
				clock.Advance(time.Second)
			}
		}
		if got := metric(t, e, `edge_conn_refused_total{listener="tunnel",reason="preauth_evicted"}`); got != "61" {
			t.Errorf("max %d: preauth_evicted = %q, want 61", c.max, got)
		}
		if alarms := e.Status().Alarms; !slices.Contains(alarms, AlarmConnLimitedPrefix+"tunnel") {
			t.Errorf("max %d: alarms %v, want %s", c.max, alarms, AlarmConnLimitedPrefix+"tunnel")
		}
		lines := logs.lines("reason=preauth_evicted")
		if len(lines) != 2 { // one per minute for the group (the 61 refusals span two minutes)
			t.Fatalf("max %d: %d eviction lines, want 2: %q", c.max, len(lines), lines)
		}
		if want := "client=2001:db8:1::/48 limit=" + strconv.Itoa(c.want); !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], want) {
			t.Errorf("max %d: eviction line %q, want %q", c.max, lines[0], want)
		}
		e.serving.Store(false)
	}
}
