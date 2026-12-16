package edge

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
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

// TestKexVisitorCompletedHandshakesOnly: the HTTPS listener records a
// visitor connection (path visitor, edge_tls_handshakes_total) once its
// handshake completed, with a zone's certificate (GetConfigForClient), and
// once per connection however many requests it carries. Clients that
// reject the certificate (aborting after the edge's Finished) or that send
// only a ClientHello are not recorded.
func TestKexVisitorCompletedHandshakesOnly(t *testing.T) {
	origin := newOrigin(t, "a")
	edgeCA := newCA(t, "edge-ca")
	now := time.Now()
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Certs = []edgeconfig.Cert{edgeCA.edgeCert(t, "c-www", []string{testHost}, now.Add(-time.Hour), now.Add(30*24*time.Hour))}
	})
	var logs syncBuffer
	ln := listen(t)
	e := newTestEdge(t, Options{Source: &fakeSource{next: oneConfig(cfg)}, Now: time.Now, Listeners: Listeners{HTTPS: ln},
		Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "ready", func() bool { return e.Ready() && e.Status().Applied.Rev == 1 })
	addr := ln.Addr().String()
	mon := e.TLSKex()

	const rejecting = 3
	for range rejecting {
		_, err := tls.Dial("tcp", addr, &tls.Config{ServerName: testHost, RootCAs: x509.NewCertPool(), CurvePreferences: []tls.CurveID{tls.CurveP256}})
		if err == nil {
			t.Fatal("a client without the edge's CA completed the handshake")
		}
	}
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = tls.Client(closeOnRead{raw}, &tls.Config{ServerName: testHost}).Handshake()
	_ = raw.Close()
	waitFor(t, 5*time.Second, "the edge's handshake errors", func() bool {
		return len(logs.lines("TLS handshake error")) >= rejecting+1
	})
	if got := mon.Snapshot().Paths[tlskex.PathVisitor]; got.Total != 0 {
		t.Fatalf("aborted handshakes recorded: %+v", got)
	}

	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{ServerName: testHost, RootCAs: edgeCA.pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}}
	defer tr.CloseIdleConnections()
	for range 3 {
		resp, err := (&http.Client{Transport: tr}).Get("https://" + testHost + "/")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatalf("visitor: %d %s", resp.StatusCode, resp.Proto)
		}
	}
	if got := mon.Snapshot().Paths[tlskex.PathVisitor]; got.Total != 1 || got.Hybrid != 1 {
		t.Errorf("visitor %+v, want one hybrid connection", got)
	}
	if got := metric(t, e, `edge_tls_handshakes_total{path="visitor",group="X25519MLKEM768"}`); got != "1" {
		t.Errorf("edge_tls_handshakes_total visitor = %q, want 1", got)
	}
	if got := metric(t, e, `edge_tls_handshakes_total{path="visitor",group="P256"}`); got != "" {
		t.Errorf("edge_tls_handshakes_total visitor P256 = %q, want no series", got)
	}
}

// closeOnRead is a client connection that closes itself at its first
// Read: the client sends its ClientHello and goes away.
type closeOnRead struct{ net.Conn }

func (c closeOnRead) Read([]byte) (int, error) {
	_ = c.Conn.Close()
	return 0, io.EOF
}

// TestKexTunnelOverflow: with MaxTunnelKexAlarms connected classical
// tunnels tracked, the next one is not tracked nor alarmed but counted in
// edge_tunnel_kex_classical_untracked_total; a tracked tunnel that
// reconnects with a hybrid makes room.
func TestKexTunnelOverflow(t *testing.T) {
	e := newTestEdge(t, Options{})
	k := e.kex
	var ids []string
	for i := range MaxTunnelKexAlarms + 1 {
		ids = append(ids, fmt.Sprintf("t%02d", i))
	}
	k.connected = func() []string { return ids } // all connected (sorted)
	for _, id := range ids {
		k.onTunnel(id, classicalResult)
	}
	last := ids[MaxTunnelKexAlarms]
	alarms := kexAlarmsOf(e)
	if len(alarms) != MaxTunnelKexAlarms || slices.Contains(alarms, AlarmTunnelKexClassicalPrefix+last) {
		t.Fatalf("alarms %v: want the first %d tunnels, not %s", alarms, MaxTunnelKexAlarms, last)
	}
	if got := metric(t, e, "edge_tunnel_kex_classical_untracked_total"); got != "1" {
		t.Fatalf("edge_tunnel_kex_classical_untracked_total = %q, want 1", got)
	}
	k.onTunnel(ids[0], hybridResult)
	k.onTunnel(last, classicalResult)
	if alarms := kexAlarmsOf(e); len(alarms) != MaxTunnelKexAlarms || !slices.Contains(alarms, AlarmTunnelKexClassicalPrefix+last) ||
		slices.Contains(alarms, AlarmTunnelKexClassicalPrefix+ids[0]) {
		t.Fatalf("after a hybrid reconnect of %s: alarms %v", ids[0], alarms)
	}
	if got := metric(t, e, "edge_tunnel_kex_classical_untracked_total"); got != "1" {
		t.Errorf("edge_tunnel_kex_classical_untracked_total = %q, want still 1", got)
	}
}

// TestKexMetricSharedMonitor: a monitor that already has its maximum of
// subscribers (Options.TLSKex shared by too many edges) leaves the edge's
// edge_tls_handshakes_total empty, and the edge says so in its log.
func TestKexMetricSharedMonitor(t *testing.T) {
	mon := tlskex.NewMonitor(nil)
	for i := 0; mon.Subscribe(func(tlskex.Path, string, uint64) {}); i++ {
		if i > 100 {
			t.Fatal("Subscribe has no bound")
		}
	}
	var logs syncBuffer
	e := newTestEdge(t, Options{TLSKex: mon, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
	mon.Record(tlskex.PathVisitor, hybridResult)
	if got := metric(t, e, `edge_tls_handshakes_total{path="visitor",group="X25519MLKEM768"}`); got != "" {
		t.Errorf("edge_tls_handshakes_total = %q, want no series", got)
	}
	if got := logs.lines("edge_tls_handshakes_total stays empty"); len(got) != 1 || !strings.Contains(got[0], "level=WARN") {
		t.Errorf("warning lines %q, want one at WARN", got)
	}
}
