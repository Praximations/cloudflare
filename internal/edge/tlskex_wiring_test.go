package edge

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/tlskex"
)

var (
	hybridResult    = tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519MLKEM768, Label: tlskex.LabelX25519MLKEM768}
	classicalResult = tlskex.Result{Version: tls.VersionTLS13, Group: tls.X25519, Label: tlskex.LabelX25519}
)

func kexAlarmsOf(e *Edge) []string {
	return slices.DeleteFunc(slices.Clone(e.Status().Alarms), func(a string) bool {
		return !slices.Contains([]string{AlarmPQUnavailable, AlarmControlLinkClassical, AlarmControlLinkPlaintext, AlarmControlKexRefused}, a) &&
			!strings.HasPrefix(a, AlarmTunnelKexClassicalPrefix)
	})
}

// TestKexSelfTestAlarm: Run starts with the self-test (Options.KexSelfTest);
// a failure raises pq_unavailable and is recorded in the monitor, never
// fatal. A passing self-test raises nothing.
func TestKexSelfTestAlarm(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("fail=", fail), func(t *testing.T) {
			var ran atomic.Int32
			e := newTestEdge(t, Options{KexSelfTest: func(context.Context) error {
				ran.Add(1)
				if fail {
					return fmt.Errorf("%w: test", tlskex.ErrPQUnavailable)
				}
				return nil
			}})
			if got := kexAlarmsOf(e); len(got) != 0 {
				t.Fatalf("alarms before Run: %v", got)
			}
			runEdge(t, e)
			waitFor(t, 5*time.Second, "the self-test ran", func() bool { return e.TLSKex().SelfTest().Ran })
			if ran.Load() != 1 {
				t.Fatalf("self-test ran %d times", ran.Load())
			}
			want := []string(nil)
			if fail {
				want = []string{AlarmPQUnavailable}
			}
			if got := kexAlarmsOf(e); !slices.Equal(got, want) {
				t.Fatalf("alarms %v, want %v", got, want)
			}
			if st := e.TLSKex().SelfTest(); st.OK == fail {
				t.Fatalf("self-test report %+v", st)
			}
		})
	}
}

// TestKexControlAlarms: control_link_classical follows the most recent
// control_client handshake (plaintext is not classical);
// control_link_plaintext follows ControlKexOptions.Plaintext;
// control_kex_refused needs Require and Refused.
func TestKexControlAlarms(t *testing.T) {
	var refused atomic.Bool
	mon := tlskex.NewMonitor(nil)
	e := newTestEdge(t, Options{TLSKex: mon, ControlKex: ControlKexOptions{Require: true, Refused: refused.Load}})
	if e.TLSKex() != mon {
		t.Fatal("TLSKex is not the monitor given")
	}
	check := func(want ...string) {
		t.Helper()
		if got := kexAlarmsOf(e); !slices.Equal(got, want) {
			t.Fatalf("alarms %v, want %v", got, want)
		}
	}
	check()
	mon.Record(tlskex.PathControlClient, classicalResult)
	check(AlarmControlLinkClassical)
	refused.Store(true)
	check(AlarmControlKexRefused, AlarmControlLinkClassical) // Status sorts them
	mon.Record(tlskex.PathControlClient, hybridResult)
	refused.Store(false)
	check()
	mon.RecordPlaintext(tlskex.PathControlClient)
	check()
	mon.Record(tlskex.PathVisitor, classicalResult) // visitors stay prefer: no alarm
	check()

	plain := newTestEdge(t, Options{ControlKex: ControlKexOptions{Plaintext: true, Refused: func() bool { return true }}})
	if got := kexAlarmsOf(plain); !slices.Equal(got, []string{AlarmControlLinkPlaintext}) {
		t.Fatalf("plaintext link (no Require) alarms %v", got)
	}
	if got := plain.kexAlarms(0); len(got) != 0 {
		t.Fatalf("kexAlarms(0) = %v", got)
	}
}

// TestKexMetric: edge_tls_handshakes_total{path,group} counts every
// recorded handshake, those recorded before New included (enrollment),
// with a bounded label set.
func TestKexMetric(t *testing.T) {
	mon := tlskex.NewMonitor(nil)
	mon.Record(tlskex.PathControlClient, hybridResult) // before New
	e := newTestEdge(t, Options{TLSKex: mon})
	mon.Record(tlskex.PathVisitor, hybridResult)
	mon.Record(tlskex.PathVisitor, hybridResult)
	mon.Record(tlskex.PathOrigin, classicalResult)
	mon.RecordPlaintext(tlskex.PathProbe)
	for series, want := range map[string]string{
		`edge_tls_handshakes_total{path="control_client",group="X25519MLKEM768"}`: "1",
		`edge_tls_handshakes_total{path="visitor",group="X25519MLKEM768"}`:        "2",
		`edge_tls_handshakes_total{path="origin",group="X25519"}`:                 "1",
		`edge_tls_handshakes_total{path="probe",group="plaintext"}`:               "1",
	} {
		if got := metric(t, e, series); got != want {
			t.Errorf("%s = %q, want %s", series, got, want)
		}
	}
}

// TestKexTunnelTracking: the classical-tunnel set is bounded; hybrid
// connections leave it; when it is full, tunnels no longer connected make
// room.
func TestKexTunnelTracking(t *testing.T) {
	e := newTestEdge(t, Options{})
	k := e.kex
	for i := range MaxTunnelKexAlarms {
		k.onTunnel(fmt.Sprintf("t%02d", i), classicalResult)
	}
	k.onTunnel("t00", hybridResult)
	if len(k.classical) != MaxTunnelKexAlarms-1 {
		t.Fatalf("%d tracked after a hybrid reconnect, want %d", len(k.classical), MaxTunnelKexAlarms-1)
	}
	k.onTunnel("t00", classicalResult)
	k.onTunnel("t99", classicalResult) // full: none is connected, so they make room
	if _, ok := k.classical["t99"]; !ok || len(k.classical) != 1 {
		t.Fatalf("tracked %v", k.classical)
	}
	if got := kexAlarmsOf(e); len(got) != 0 { // not connected: no alarm
		t.Fatalf("alarms %v", got)
	}
}
