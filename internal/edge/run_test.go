package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// get sends one request for host through the listener at addr.
func get(t *testing.T, tr *http.Transport, scheme, addr, host, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", scheme+"://"+host+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr = tr.Clone()
	defer tr.CloseIdleConnections()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("GET %s://%s%s: %v", scheme, host, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func queryA(t *testing.T, network, addr, name string) []string {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	c := &dns.Client{Net: network, Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(q, addr)
	if err != nil {
		t.Fatalf("dns %s query %s: %v", network, name, err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("dns %s query %s: %s", network, name, dns.RcodeToString[resp.Rcode])
	}
	return answerIPs(resp)
}

func TestRunEndToEnd(t *testing.T) {
	origin := newOrigin(t, "a")
	before := runtime.NumGoroutine()

	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	hub.Publish(testConfig(t, 1, origin.URL))
	src := configsync.RoundTrip(hub)

	httpLn, adminLn, dnsTCP := listen(t), listen(t), listen(t)
	dnsUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	clock := newClock()
	e := newTestEdge(t, Options{
		Source: src, Now: clock.Now, StateDir: t.TempDir(),
		Listeners: Listeners{HTTP: httpLn, Admin: adminLn, DNSUDP: dnsUDP, DNSTCP: dnsTCP},
	})
	stop := runEdge(t, e)
	waitFor(t, 5*time.Second, "ready", e.Ready)

	tr := &http.Transport{}
	resp, body := get(t, tr, "http", httpLn.Addr().String(), testHost, "/hello")
	if resp.StatusCode != http.StatusOK || body != "origin:a" {
		t.Fatalf("HTTP: %d %q", resp.StatusCode, body)
	}
	for _, network := range []string{"udp", "tcp"} {
		addr := dnsUDP.LocalAddr().String()
		if network == "tcp" {
			addr = dnsTCP.Addr().String()
		}
		if got := queryA(t, network, addr, testHost); len(got) != 4 {
			t.Fatalf("dns %s answers %v", network, got)
		}
	}
	resp, body = get(t, tr, "http", adminLn.Addr().String(), "127.0.0.1", "/readyz")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/readyz: %d %s", resp.StatusCode, body)
	}

	// The sync loop picks up a new revision; the reporter tells the hub.
	hub.Publish(testConfig(t, 2, origin.URL))
	waitFor(t, 5*time.Second, "rev 2 applied", func() bool { return e.Status().Applied.Rev == 2 })
	waitFor(t, 5*time.Second, "rev 2 reported", func() bool {
		edges := hub.Edges()
		return len(edges) == 1 && edges[0].EdgeID == "edge-1" && edges[0].Applied.Rev == 2
	})
	// The watchdog loop runs on its own: a clean window persists the LKG.
	clock.Advance(time.Minute)
	waitFor(t, 5*time.Second, "rev 2 good", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return e.good != nil && e.good.ver.Rev == 2
	})

	if err := stop(); err != nil {
		t.Fatalf("Run returned %v", err)
	}
	if e.Ready() {
		t.Fatal("ready after Run returned")
	}
	if _, err := net.Dial("tcp", httpLn.Addr().String()); err == nil {
		t.Fatal("the HTTP listener still accepts")
	}
	if st, ok := lastHubStatus(hub); !ok || st.Applied.Rev != 2 {
		t.Fatalf("final report: %+v", st)
	}
	tr.CloseIdleConnections()
	origin.CloseClientConnections()

	// No goroutine leaks (with a little tolerance for runtime helpers).
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > before+2 {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines: %d before, %d after:\n%s", before, runtime.NumGoroutine(), buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func lastHubStatus(h *configsync.Hub) (configsync.Status, bool) {
	edges := h.Edges()
	if len(edges) != 1 {
		return configsync.Status{}, false
	}
	return edges[0].Status, true
}

func TestRunTwiceAndAfterClose(t *testing.T) {
	e := newTestEdge(t, Options{})
	_ = e.Close()
	if err := e.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "after Close") {
		t.Fatalf("Run after Close = %v", err)
	}
	if err := e.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("second Run = %v", err)
	}
}

func TestRunFailsOnBadListenAddress(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	pre := listen(t)
	e := newTestEdge(t, Options{HTTPAddr: ln.Addr().String(), Listeners: Listeners{Admin: pre}}) // port in use
	err := e.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "http listener") {
		t.Fatalf("Run = %v", err)
	}
	// The handed-over listener was closed.
	if _, err := pre.Accept(); err == nil {
		t.Fatal("pre-opened listener left open")
	}
}

func TestFeedReachesDNSSteering(t *testing.T) {
	origin := newOrigin(t, "a")
	clock := newClock()
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	hub.Publish(testConfig(t, 1, origin.URL))
	src := configsync.RoundTrip(hub)
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := newTestEdge(t, Options{Source: src, Feed: src.(configsync.FeedSource), Now: clock.Now, Listeners: Listeners{DNSUDP: udp}})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "ready", e.Ready)
	addr := udp.LocalAddr().String()
	if got := queryA(t, "udp", addr, testHost); len(got) != 4 {
		t.Fatalf("answers without a feed: %v", got)
	}

	hub.PublishFeed(&configsync.Feed{Epoch: "feed-1", Seq: 1, Generated: clock.Now(), Down: []string{"n1"}})
	waitFor(t, 5*time.Second, "the feed", func() bool { return e.dns.SteeringStats().FeedSeq == 1 })
	got := queryA(t, "udp", addr, testHost)
	if len(got) != 3 || slices.Contains(got, "198.51.100.1") {
		t.Fatalf("answers with n1 down: %v", got)
	}
	if st := e.dns.SteeringStats(); !st.HasFeed || st.Stale || st.Removed != 1 {
		t.Fatalf("steering stats: %+v", st)
	}

	// The floors are the module's: marking every node down removes at most
	// half of them.
	hub.PublishFeed(&configsync.Feed{Epoch: "feed-1", Seq: 2, Generated: clock.Now(), Down: []string{"n1", "n2", "n3", "n4"}})
	waitFor(t, 5*time.Second, "feed 2", func() bool { return e.dns.SteeringStats().FeedSeq == 2 })
	if got := queryA(t, "udp", addr, testHost); len(got) != 4 {
		t.Fatalf("answers with every node down (fail open): %v", got)
	}

	// A stale feed is ignored (fail open), and /metrics shows it.
	hub.PublishFeed(&configsync.Feed{Epoch: "feed-1", Seq: 3, Generated: clock.Now(), Down: []string{"n2"}})
	waitFor(t, 5*time.Second, "feed 3", func() bool { return e.dns.SteeringStats().FeedSeq == 3 })
	clock.Advance(time.Hour)
	if got := queryA(t, "udp", addr, testHost); len(got) != 4 {
		t.Fatalf("answers with a stale feed: %v", got)
	}
	if body := admin(e.AdminHandler(), "/metrics", "").Body.String(); !strings.Contains(body, "\nedge_dns_steering_feed_stale 1\n") {
		t.Fatal("/metrics does not show the stale feed")
	}
}

func TestHTTPSWithMutualTLS(t *testing.T) {
	origin := newOrigin(t, "a")
	edgeCA, clientCA, otherCA := newCA(t, "edge-ca"), newCA(t, "client-ca"), newCA(t, "other-ca")
	now := time.Now()
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Certs = []edgeconfig.Cert{edgeCA.edgeCert(t, "c-www", []string{testHost}, now.Add(-time.Hour), now.Add(30*24*time.Hour))}
		c.Zones[0].Access = &edgeconfig.Access{ClientCAs: clientCA.pem}
		c.Zones[0].Policy = &edgeconfig.Policy{ChallengeKey: challengeKey, Phases: []edgeconfig.Phase{{Name: "access", Rules: []edgeconfig.Rule{
			{ID: "mtls", Expression: `not tls.client.verified`, Action: "block"},
		}}}}
	})
	src := &fakeSource{next: oneConfig(cfg)}
	ln := listen(t)
	e := newTestEdge(t, Options{Source: src, Now: time.Now, Listeners: Listeners{HTTPS: ln}})
	runEdge(t, e)
	waitFor(t, 5*time.Second, "ready", func() bool { return e.Ready() && e.Status().Applied.Rev == 1 })

	tlsCfg := func(certs ...tls.Certificate) *http.Transport {
		return &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
			ServerName: testHost, RootCAs: edgeCA.pool, Certificates: certs, MinVersion: tls.VersionTLS12,
		}}
	}
	// Without a client certificate: the access rule blocks.
	resp, body := get(t, tlsCfg(), "https", ln.Addr().String(), testHost, "/")
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-Edge-Error") != "blocked" {
		t.Fatalf("without a client cert: %d %q %q", resp.StatusCode, resp.Header.Get("X-Edge-Error"), body)
	}
	// With a certificate from the zone's client CA: through, over HTTP/2.
	resp, body = get(t, tlsCfg(clientCA.tlsCert(t, []string{"client"}, true)), "https", ln.Addr().String(), testHost, "/")
	if resp.StatusCode != http.StatusOK || body != "origin:a" || resp.ProtoMajor != 2 {
		t.Fatalf("with a client cert: %d %q proto %s", resp.StatusCode, body, resp.Proto)
	}
	// A certificate from another CA does not verify: the handshake fails
	// (VerifyClientCertIfGiven), or the request is blocked.
	tr := tlsCfg(otherCA.tlsCert(t, []string{"client"}, true))
	req, _ := http.NewRequest("GET", "https://"+testHost+"/", nil)
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	if resp, err := tr.RoundTrip(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("untrusted client cert: %d", resp.StatusCode)
		}
	}
	tr.CloseIdleConnections()
}

// oneConfig is a fakeSource.next that hands out cfg once, then nothing.
func oneConfig(cfg *edgeconfig.Config) func(context.Context, configsync.Version) (*edgeconfig.Config, error) {
	return func(ctx context.Context, have configsync.Version) (*edgeconfig.Config, error) {
		if have != configsync.Of(cfg) {
			return cfg, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
}

func TestTunnelsReportedAndRouted(t *testing.T) {
	origin := newOrigin(t, "a")
	ca := newCA(t, "tunnel-ca")
	const secret = "tunnel-secret-0123456789"
	cfg := testConfig(t, 1, origin.URL, func(c *edgeconfig.Config) {
		c.Tunnels = []edgeconfig.Tunnel{{ID: "t1", Name: "office", SecretSHA256: hashHex(secret)}}
		c.Pools[0].Origins[0].Address = "tunnel:t1"
		c.Pools[0].Origins[0].Port = 0
	})
	src := &fakeSource{next: oneConfig(cfg)}
	ln := listen(t)
	e := newTestEdge(t, Options{
		Source: src, Listeners: Listeners{Tunnel: ln},
		TunnelTLS: &tls.Config{Certificates: []tls.Certificate{ca.tlsCert(t, []string{"edge.test"}, false)}},
	})
	stopEdge := runEdge(t, e)
	waitFor(t, 5*time.Second, "config", func() bool { return e.Status().Applied.Rev == 1 })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- connector.Run(ctx, connector.Options{
			Edges: []string{ln.Addr().String()}, ServerName: "edge.test", RootCAs: ca.pool,
			TunnelID: "t1", Secret: secret, Service: origin.URL, Logger: quietLogger(),
			MinBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond,
		})
	}()
	stopConnector := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("connector: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("connector did not stop")
		}
	}
	defer func() {
		if ctx.Err() == nil {
			stopConnector()
		}
	}()

	waitFor(t, 5*time.Second, "the tunnel", func() bool { return slices.Equal(e.Status().Tunnels, []string{"t1"}) })
	if rec := do(e.Handler(), "GET", "http://"+testHost+"/via-tunnel"); rec.Code != http.StatusOK || rec.Body.String() != "origin:a" {
		t.Fatalf("through the tunnel: %d %q (%s)", rec.Code, rec.Body.String(), rec.Header().Get("X-Edge-Error"))
	}
	e.reportOnce(context.Background(), time.Second)
	if st, _ := src.lastReport(); !slices.Equal(st.Tunnels, []string{"t1"}) {
		t.Fatalf("reported tunnels %v", st.Tunnels)
	}
	if body := admin(e.AdminHandler(), "/metrics", "").Body.String(); !strings.Contains(body, "\nedge_tunnels_connected 1\n") {
		t.Fatal("/metrics does not count the tunnel")
	}

	stopConnector()
	if err := stopEdge(); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run: %v", err)
	}
}
