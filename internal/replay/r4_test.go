package replay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	stdlog "log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/testenv"
)

var scR4 = Scenario{
	ID:         "R4",
	Name:       "newer input unparseable",
	FaultClass: "control plane of a newer build emits a config of an unknown schema (version skew)",
	Incident:   "2023-10-04 (1.1.1.1: a new ZONEMD record could not be parsed; old signed data kept aging)",
	Protection: "the edge rejects the unknown schema, keeps serving its config, raises 'stale' after MaxStale",
	Hypotheses: "H7 (fail static); O3's approach (max_stale alarm). It sets up H3's replay class; H3's own clauses are measured in R4b",
}

var scR4b = Scenario{
	ID:         "R4b",
	Name:       "old signed data ages out",
	FaultClass: "a served certificate approaches and passes its expiry while no newer config arrives",
	Incident:   "2023-10-04 (1.1.1.1: DNSSEC signatures expired after the update path broke)",
	Protection: "cert_expiring alarm ahead of expiry; cert_expired alarm whenever an expired certificate is served",
	Hypotheses: "H3 (alarm lead >= half the window; 0 silent expired serving)",
}

// cloneConfig deep-copies c through its wire encoding.
func cloneConfig(t *testing.T, c *edgeconfig.Config) *edgeconfig.Config {
	t.Helper()
	var b bytes.Buffer
	if err := edgeconfig.Encode(&b, c); err != nil {
		t.Fatal(err)
	}
	out, err := edgeconfig.Decode(&b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// compiledSite returns the config the platform compiles for one site
// (zone name, proxied www routed to an origin answering "origin"), and the
// zone ID.
func compiledSite(t *testing.T, name string) (*edgeconfig.Config, string) {
	t.Helper()
	env := testenv.Start(t, testenv.Options{})
	origin := env.Origin(okHandler("origin")).PoolOrigin("o")
	zone, rev := Site(env, name, origin, nil)
	env.WaitApplied(rev)
	return cloneConfig(t, env.Control.Hub.Current()), zone
}

// runEdge builds and runs a data plane with o (listeners opened at addrs,
// loopback origins allowed, a state directory, a short watchdog window)
// until the end of the test.
func runEdge(t *testing.T, o edge.Options, addrs assemble.ListenAddrs) (*edge.Edge, assemble.ListenAddrs) {
	t.Helper()
	lns, err := assemble.Listen(addrs)
	if err != nil {
		t.Fatal(err)
	}
	o.Listeners = lns
	if o.StateDir == "" {
		o.StateDir = t.TempDir()
	}
	o.Origins = egress.Policy{AllowLoopback: true, AllowPrivate: true}
	if o.Watchdog.Window == 0 {
		o.Watchdog.Window = testenv.WatchdogWindow
	}
	e, err := edge.New(o)
	if err != nil {
		assemble.CloseListeners(lns)
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("edge %s: %v", o.EdgeID, err)
			}
		case <-time.After(20 * time.Second):
			t.Errorf("edge %s did not stop", o.EdgeID)
		}
	})
	return e, assemble.Addrs(lns)
}

// waitEdgeApplied waits until e runs rev or later.
func waitEdgeApplied(t *testing.T, e *edge.Edge, rev uint64) {
	t.Helper()
	Eventually(t, 10*time.Second, "the edge applies its config", func() error {
		if st := e.Status(); st.Applied.Rev < rev {
			return fmt.Errorf("applied %d, error %q", st.Applied.Rev, st.Error)
		}
		return nil
	})
}

// testR4: an edge long-polls a control plane (a configsync Hub over HTTP)
// and runs revision N; the control plane then serves revision N+1 encoded
// with schema SchemaVersion+1. The edge must keep serving N (100% of
// requests), raise "stale" once MaxStale passed without a usable answer,
// and the control plane must learn of it. The same is replayed with a
// config file (air-gapped edge).
func testR4(t *testing.T, res *Result) {
	const maxStale = time.Second
	cfg1, _ := compiledSite(t, "skew.test")
	logs := newLogBuffer(logBufferSize)
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("edge logs:\n%s", logs.String())
		}
	})

	hub := configsync.NewHub(configsync.HubOptions{Logger: log})
	hub.Publish(cfg1)
	srv := httptest.NewServer(hub.Handler())
	t.Cleanup(srv.Close)
	ctr := &http.Transport{}
	t.Cleanup(ctr.CloseIdleConnections)
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "edge-skew", Wait: 300 * time.Millisecond, Client: &http.Client{Transport: ctr}})
	if err != nil {
		t.Fatal(err)
	}
	e, addrs := runEdge(t, edge.Options{EdgeID: "edge-skew", Source: src, MaxStale: maxStale, ReportInterval: 100 * time.Millisecond, Logger: log},
		assemble.ListenAddrs{HTTP: "127.0.0.1:0"})
	waitEdgeApplied(t, e, cfg1.Rev)
	client := DialClient(func() string { return addrs.HTTP }, 10*time.Second)
	t.Cleanup(client.CloseIdleConnections)
	warm := time.Now()
	tr := StartTraffic([]Target{{Name: "skew", Client: client, URL: "http://www.skew.test/", Interval: 20 * time.Millisecond}})
	t.Cleanup(tr.Stop)
	waitTraffic(t, tr, 1, warm, 5)

	cfg2 := cloneConfig(t, cfg1)
	cfg2.Schema = edgeconfig.SchemaVersion + 1
	cfg2.Rev = cfg1.Rev + 1
	cfg2.Signatures = nil
	cfg2.Digest = edgeconfig.ComputeDigest(cfg2)
	pub := time.Now()
	hub.Publish(cfg2)
	stale, staleAt := WaitUntil(10*time.Second, func() bool { return slices.Contains(e.Status().Alarms, edge.AlarmStale) })
	cpStale, cpAt := WaitUntil(10*time.Second, func() bool {
		for _, st := range hub.Edges() {
			if st.EdgeID == "edge-skew" && slices.Contains(st.Alarms, edge.AlarmStale) {
				return true
			}
		}
		return false
	})
	end := time.Now()
	tr.Stop()
	sum := Summarize(tr.Samples(pub, end))
	st := e.Status()
	var cpRejected *configsync.Version
	var cpError string
	for _, s := range hub.Edges() {
		if s.EdgeID == "edge-skew" {
			cpRejected, cpError = s.Rejected, s.Error
		}
	}
	res.KeyMetric("requests answered during the skew", "%d of %d (%.2f%%)", sum.OK, sum.Total, sum.OKPercent())
	res.KeyMetric("unknown schema -> 'stale' alarm on the edge / at the control plane", "%s / %s", msIf(stale, staleAt.Sub(pub)), msIf(cpStale, cpAt.Sub(pub)))
	res.Metric("edge applied revision", "%d (schema-%d revision %d refused)", st.Applied.Rev, cfg2.Schema, cfg2.Rev)
	res.Metric("edge Status.Rejected / Status.Error", "%v / %q", st.Rejected, st.Error)
	res.Metric("control plane's record of a rejection", "%v", cpRejected)
	res.Check("edge keeps serving its config", "100% of requests answered", sum.Total > 0 && sum.OK == sum.Total, "%d of %d", sum.OK, sum.Total)
	res.Check("unknown schema not applied", "applied revision unchanged", st.Applied.Rev == cfg1.Rev, "%d", st.Applied.Rev)
	res.Check("'stale' alarm on the edge", "<= MaxStale + 2 s ("+ms(maxStale+2*time.Second)+")", stale && staleAt.Sub(pub) <= maxStale+2*time.Second, "%s", msIf(stale, staleAt.Sub(pub)))
	res.Check("'stale' alarm reaches the control plane", "<= MaxStale + 5 s", cpStale && cpAt.Sub(pub) <= maxStale+5*time.Second, "%s", msIf(cpStale, cpAt.Sub(pub)))
	res.Check("the control plane learns why (Status.Rejected with the schema error)", "rejection reported",
		cpRejected != nil && cpRejected.Rev == cfg2.Rev && strings.Contains(cpError, "schema"), "rejected %v: %q", cpRejected, cpError)

	// The same with a config file (standalone or air-gapped edge).
	file := filepath.Join(t.TempDir(), "config.json")
	if err := configsync.WriteFile(file, cfg1); err != nil {
		t.Fatal(err)
	}
	fsrc := configsync.NewFileSourceWith(configsync.FileSourceOptions{Path: file, Poll: 50 * time.Millisecond, Logger: log})
	fe, faddrs := runEdge(t, edge.Options{EdgeID: "edge-file", Source: fsrc, MaxStale: maxStale, Logger: log},
		assemble.ListenAddrs{HTTP: "127.0.0.1:0"})
	waitEdgeApplied(t, fe, cfg1.Rev)
	var raw bytes.Buffer
	if err := edgeconfig.Encode(&raw, cfg2); err != nil {
		t.Fatal(err)
	}
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, raw.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, file); err != nil {
		t.Fatal(err)
	}
	skipped, _ := WaitUntil(10*time.Second, func() bool { return strings.Contains(logs.String(), "config file skipped") })
	// Observe for longer than MaxStale: does anything raise an alarm?
	time.Sleep(maxStale + 500*time.Millisecond)
	fst := fe.Status()
	fc := DialClient(func() string { return faddrs.HTTP }, 10*time.Second)
	t.Cleanup(fc.CloseIdleConnections)
	resp, err := fc.Get("http://www.skew.test/")
	fileOK := err == nil && resp.StatusCode == http.StatusOK
	if err == nil {
		_ = resp.Body.Close()
	}
	res.Metric("file source: edge logged the skipped file / alarms / Rejected", "%t / %v / %v", skipped, fst.Alarms, fst.Rejected)
	res.Check("file source: edge keeps serving its config", "200, applied revision unchanged", fileOK && fst.Applied.Rev == cfg1.Rev, "ok=%t applied %d", fileOK, fst.Applied.Rev)
	res.Check("file source: an unreadable newer config raises an alarm", "'stale' after MaxStale and Status.Rejected with the schema error",
		slices.Contains(fst.Alarms, edge.AlarmStale) && fst.Rejected != nil && fst.Rejected.Rev == cfg2.Rev && strings.Contains(fst.Error, "schema"),
		"alarms %v, rejected %v: %q", fst.Alarms, fst.Rejected, fst.Error)
}

// testR4b: an edge serves a certificate valid [T0-1h, T0+2h] with
// CertExpiryWarning 1h and CertExpiryWarningFraction 0.5 (H3's "half the
// validity window"; the default share is 0.25); a fake clock steps through
// the expiry one minute at a time while no newer config arrives. The
// cert_expiring alarm must lead the expiry by at least half the warning
// and by half the certificate's validity, an expired certificate must
// never be served without cert_expired, and the alarms must reach the
// control plane.
func testR4b(t *testing.T, res *Result) {
	const (
		warn = time.Hour
		frac = 0.5
	)
	cfg, zone := compiledSite(t, "aging.test")
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	notBefore, notAfter := t0.Add(-time.Hour), t0.Add(2*time.Hour)
	chain, key := selfSigned(t, "www.aging.test", notBefore, notAfter)
	cfg.Certs = append(cfg.Certs, edgeconfig.Cert{ID: "c-aging", ZoneID: zone, Hostnames: []string{"www.aging.test"},
		ChainPEM: chain, KeyPEM: key, NotBefore: notBefore, NotAfter: notAfter, Priority: 2})
	cfg.Signatures = nil
	cfg.Digest = edgeconfig.ComputeDigest(cfg)
	logs := newLogBuffer(logBufferSize)
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	hub := configsync.NewHub(configsync.HubOptions{Logger: log})
	hub.Publish(cfg)
	clock := &fakeClock{now: t0}
	e, addrs := runEdge(t, edge.Options{EdgeID: "edge-aging", Source: hub, Now: clock.Now, CertExpiryWarning: warn, CertExpiryWarningFraction: frac,
		ReportInterval: 50 * time.Millisecond, Logger: log}, assemble.ListenAddrs{HTTP: "127.0.0.1:0", HTTPS: "127.0.0.1:0"})
	waitEdgeApplied(t, e, cfg.Rev)

	var firstWarn time.Time
	var expiredServed, silent, failedHandshakes, steps int
	for m := 0; m <= 150; m++ {
		now := t0.Add(time.Duration(m) * time.Minute)
		clock.Set(now)
		alarms := e.Status().Alarms
		expiring := slices.Contains(alarms, edge.AlarmCertExpiringPrefix+"c-aging")
		expired := slices.Contains(alarms, edge.AlarmCertExpiredPrefix+"c-aging")
		if expiring && firstWarn.IsZero() {
			firstWarn = now
		}
		leaf, err := handshake(addrs.HTTPS, "www.aging.test")
		steps++
		switch {
		case err != nil:
			failedHandshakes++
		case now.After(leaf.NotAfter):
			expiredServed++
			if !expired {
				silent++
			}
		}
	}
	cpExpired, _ := WaitUntil(5*time.Second, func() bool {
		for _, st := range hub.Edges() {
			if st.EdgeID == "edge-aging" && slices.Contains(st.Alarms, edge.AlarmCertExpiredPrefix+"c-aging") {
				return true
			}
		}
		return false
	})
	lead := time.Duration(0)
	if !firstWarn.IsZero() {
		lead = notAfter.Sub(firstWarn)
	}
	window := notAfter.Sub(notBefore)
	res.KeyMetric("cert_expiring lead time", "%s (warning %s, share of validity %.2f, validity %s)", lead, warn, frac, window)
	res.KeyMetric("expired certificate served without cert_expired", "%d of %d handshakes past expiry", silent, expiredServed)
	res.Metric("handshakes", "%d steps of 1 min, %d failed, %d served the expired certificate (served as a last resort)", steps, failedHandshakes, expiredServed)
	res.Check("cert_expiring lead time", ">= 50% of CertExpiryWarning ("+(warn/2).String()+")", lead >= warn/2, "%s", lead)
	res.Check("expired certificate served silently", "0", silent == 0, "%d", silent)
	res.Check("cert_expired reaches the control plane", "reported", cpExpired, "%t", cpExpired)
	res.Check("H3 as written: alarm >= half the certificate's validity window before expiry", ">= "+(window/2).String(), lead >= window/2, "%s", lead)
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// selfSigned returns a PEM certificate for name valid [notBefore,
// notAfter] and its PKCS#8 key.
func selfSigned(t *testing.T, name string, notBefore, notAfter time.Time) (chainPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))
}

// handshake connects to addr with SNI name and returns the leaf the edge
// serves. It does not verify the chain: the test judges validity against
// the edge's (fake) clock.
func handshake(addr, name string) (*x509.Certificate, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) //nolint:gosec // inspected against the fake clock
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificate")
	}
	return certs[0], nil
}

// msIf formats d, or "never" when !ok.
func msIf(ok bool, d time.Duration) string {
	if !ok {
		return "never"
	}
	return ms(d)
}

// withDefaultLogger runs build with l as slog's default logger and then
// restores the previous default and the standard log package's output and
// flags: slog.SetDefault with a non-default handler also redirects the log
// package (log.SetOutput, log.SetFlags(0)), and restoring the previous
// default does not undo that.
func withDefaultLogger[T any](l *slog.Logger, build func() T) T {
	prev, w, flags := slog.Default(), stdlog.Writer(), stdlog.Flags()
	defer func() {
		slog.SetDefault(prev)
		stdlog.SetOutput(w)
		stdlog.SetFlags(flags)
	}()
	slog.SetDefault(l)
	return build()
}
