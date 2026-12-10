package assemble

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

const adminToken = "test-admin-token"

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testPlatform() compile.Platform {
	return compile.Platform{
		EdgeAddrs: []edgeconfig.EdgeAddr{{IP: "192.0.2.80"}},
		Nameservers: []compile.Nameserver{
			{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
			{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
		},
		Zone: "platform.test",
	}
}

// stack is a running control plane (and its API URL) for a test.
type stack struct {
	ctl *Control
	url string
}

// startControl builds and runs a control stack serving on 127.0.0.1:0;
// cleanup stops it and checks that Run returns promptly.
func startControl(t *testing.T, cfg ControlConfig) *stack {
	t.Helper()
	if cfg.AdminTokens == nil {
		cfg.AdminTokens = []string{adminToken}
	}
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	if cfg.Options.Platform.Nameservers == nil {
		cfg.Options.Platform = testPlatform()
	}
	if cfg.Options.RolloutTick == 0 {
		cfg.Options.RolloutTick = 50 * time.Millisecond // changes reach edges without waiting 2s
	}
	ctx, cancel := context.WithCancel(context.Background())
	ctl, err := NewControl(ctx, cfg)
	if err != nil {
		cancel()
		t.Fatalf("NewControl: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ctl.Run(ctx, ln, nil) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Control.Run: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("Control.Run did not return after cancel")
		}
		if err := ctl.Close(); err != nil {
			t.Errorf("Control.Close: %v", err)
		}
	})
	return &stack{ctl: ctl, url: "http://" + ln.Addr().String()}
}

// runEdge runs e until the test ends; cleanup checks a clean shutdown.
func runEdge(t *testing.T, e *Edge) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Edge.Run: %v", err)
			}
		case <-time.After(20 * time.Second):
			t.Error("Edge.Run did not return after cancel")
		}
	})
}

// api sends a request to the control plane's REST API with the admin
// token and decodes the JSON answer into out (if not nil). It returns the
// status and the X-Config-Revision header (0 if absent).
func (s *stack) api(t *testing.T, method, path string, body, out any) (int, uint64) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, s.url+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+adminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: decode %s: %v", method, path, raw, err)
		}
	}
	rev, _ := strconv.ParseUint(resp.Header.Get("X-Config-Revision"), 10, 64)
	return resp.StatusCode, rev
}

// waitApplied waits until every live edge has applied rev.
func (s *stack) waitApplied(t *testing.T, rev uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := s.ctl.Service.WaitApplied(ctx, rev); err != nil {
		t.Fatalf("WaitApplied(%d): %v", rev, err)
	}
}

// waitEdgeApplied waits until e runs at least revision rev.
func waitEdgeApplied(t *testing.T, e *Edge, rev uint64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for e.Edge.Status().Applied.Rev < rev {
		if time.Now().After(deadline) {
			t.Fatalf("edge %s runs revision %d, want %d", e.ID, e.Edge.Status().Applied.Rev, rev)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// createZone creates zone name and returns its ID and the revision.
func (s *stack) createZone(t *testing.T, name string) (string, uint64) {
	t.Helper()
	var z struct {
		ID string `json:"id"`
	}
	_, rev := s.api(t, "POST", "/api/v1/zones", map[string]any{"name": name}, &z)
	return z.ID, rev
}

func TestInProcessStack(t *testing.T) {
	s := startControl(t, ControlConfig{DevCA: true, Options: control.Options{DevMode: true}})
	if s.ctl.DevCA == nil {
		t.Fatal("DevCA not set")
	}
	lns, err := Listen(ListenAddrs{HTTP: "127.0.0.1:0", HTTPS: "127.0.0.1:0", DNS: "127.0.0.1:0", Tunnel: "127.0.0.1:0", Admin: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	addrs := Addrs(lns)
	tunnelTLS, err := DevTLSConfig(context.Background(), s.ctl.DevCA, "localhost")
	if err != nil {
		CloseListeners(lns)
		t.Fatal(err)
	}
	const edgeAdminToken = "edge-admin-token"
	e, err := NewEdge(context.Background(), EdgeConfig{
		EdgeID: "dev-1", Hub: s.ctl.Hub, Listeners: lns, TunnelTLS: tunnelTLS,
		Origins: egress.Policy{AllowLoopback: true}, Logger: quiet(), StateDir: t.TempDir(),
		AdminToken: edgeAdminToken,
	})
	if err != nil {
		t.Fatal(err)
	}
	if e.ID != "dev-1" || e.HTTPSource != nil {
		t.Fatalf("ID %q, HTTPSource %v", e.ID, e.HTTPSource)
	}
	runEdge(t, e)

	// A second edge on the same Hub with the default (production) origin
	// policy: it must refuse the loopback origin.
	strict, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "dev-2", Hub: s.ctl.Hub, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, strict)

	// Zones default to ssl_mode full: HTTPS to the origin, unverified.
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello from origin")
	}))
	t.Cleanup(origin.Close)
	oport, _ := strconv.Atoi(origin.URL[strings.LastIndexByte(origin.URL, ':')+1:])

	zoneID, _ := s.createZone(t, "example.test")
	s.api(t, "POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "mail", "type": "A", "content": "192.0.2.25"}, nil)
	s.api(t, "POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "www", "type": "A", "content": "192.0.2.10", "proxied": true}, nil)
	var pool struct {
		ID string `json:"id"`
	}
	s.api(t, "POST", "/api/v1/pools", map[string]any{
		"name": "web", "origins": []map[string]any{{"name": "o1", "address": "127.0.0.1", "port": oport}},
	}, &pool)
	_, rev := s.api(t, "POST", "/api/v1/zones/"+zoneID+"/routes", map[string]any{"host": "www.example.test", "pools": []string{pool.ID}}, nil)
	if rev == 0 {
		t.Fatal("no X-Config-Revision on a write")
	}
	var status map[string]any
	s.api(t, "GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=10s", rev), nil, &status)
	waitEdgeApplied(t, strict, rev)

	// Staging is enforced: the Hub's Target hook is wired.
	rs, err := s.ctl.Service.RolloutStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rs.Enforced || rs.DefaultLane != rollout.LaneImmediate {
		t.Fatalf("rollout enforced %v, lane %q; want enforced, immediate", rs.Enforced, rs.DefaultLane)
	}

	// DNS from the edge's own listener.
	for _, tc := range []struct{ name, want string }{
		{"mail.example.test.", "192.0.2.25"},
		{"www.example.test.", "192.0.2.80"}, // proxied: the edge address
	} {
		m := new(dns.Msg)
		m.SetQuestion(tc.name, dns.TypeA)
		in, _, err := new(dns.Client).Exchange(m, addrs.DNS)
		if err != nil {
			t.Fatalf("DNS %s: %v", tc.name, err)
		}
		if len(in.Answer) != 1 || in.Answer[0].(*dns.A).A.String() != tc.want {
			t.Fatalf("DNS %s: answer %v, want %s", tc.name, in.Answer, tc.want)
		}
	}
	// TCP on the same port.
	m := new(dns.Msg)
	m.SetQuestion("mail.example.test.", dns.TypeA)
	if in, _, err := (&dns.Client{Net: "tcp"}).Exchange(m, addrs.DNS); err != nil || len(in.Answer) != 1 {
		t.Fatalf("DNS over TCP: %v %v", in, err)
	}

	// HTTP through the edge's listener to the origin.
	req, _ := http.NewRequest("GET", "http://"+addrs.HTTP+"/", nil)
	req.Host = "www.example.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello from origin" {
		t.Fatalf("proxied GET: %d %q %q", resp.StatusCode, body, resp.Header.Get("X-Edge-Error"))
	}

	// The strict edge refuses the loopback origin.
	rec := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://www.example.test/", nil)
	strict.Edge.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusBadGateway || rec.Header().Get("X-Edge-Error") != reqctx.ErrOriginForbidden {
		t.Fatalf("strict edge: %d %q, want 502 origin_forbidden", rec.Code, rec.Header().Get("X-Edge-Error"))
	}

	// The admin listener: /readyz is open, /status and /debug/* need the
	// admin token.
	for _, tc := range []struct {
		path, token string
		want        int
	}{
		{"/readyz", "", http.StatusOK},
		{"/status", "", http.StatusUnauthorized},
		{"/status", "wrong", http.StatusUnauthorized},
		{"/status", edgeAdminToken, http.StatusOK},
		{"/debug/config", "", http.StatusUnauthorized},
		{"/debug/config", edgeAdminToken, http.StatusOK},
	} {
		req, _ := http.NewRequest("GET", "http://"+addrs.Admin+tc.path, nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("admin %s with token %q: %d, want %d", tc.path, tc.token, resp.StatusCode, tc.want)
		}
	}

	// The in-process source goes through the wire format: the edge never
	// holds the Hub's own config (configsync.RoundTrip).
	for i := 0; ; i++ {
		got, err := e.Source.Next(context.Background(), configsync.Version{})
		if err != nil {
			t.Fatal(err)
		}
		cur := s.ctl.Hub.Current()
		if got.Rev != cur.Rev && i < 10 { // a revision landed in between (a certificate)
			continue
		}
		if got == cur {
			t.Fatal("the in-process edge gets the Hub's config itself, not a decoded copy")
		}
		break
	}
}

func TestEnrollRotateAndReuseIdentity(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{DevMode: true, NodeTokenTTL: 4 * time.Second}})
	ctx := context.Background()
	join, _, _, err := s.ctl.Service.CreateJoinToken(ctx, "test", time.Hour, 1, model.NodeDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := EdgeConfig{
		EdgeID: "edge-a", ControlURL: s.url, JoinToken: join, StateDir: dir,
		Labels: map[string]string{"region": "eu-west", "rack": "r1"}, Version: "test",
		Logger: quiet(), PollWait: time.Second,
	}
	e, err := NewEdge(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.HTTPSource == nil || e.Identity() == nil || !strings.HasPrefix(e.ID, model.PrefixNode) {
		t.Fatalf("ID %q identity %v source %v: want an enrolled node", e.ID, e.Identity(), e.HTTPSource)
	}
	idPath := filepath.Join(dir, IdentityFileName)
	fi, err := os.Stat(idPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file: %v, mode %v", err, fi.Mode())
	}
	first := e.Identity().Token
	node, err := s.ctl.Service.GetNode(ctx, e.ID)
	if err != nil || node.Name != "edge-a" || node.Region != "eu-west" || node.Labels["rack"] != "r1" {
		t.Fatalf("node %+v, %v", node, err)
	}
	runEdge(t, e)

	_, rev := s.createZone(t, "enrolled.test")
	s.waitApplied(t, rev)
	waitEdgeApplied(t, e, rev)

	// The token is rotated at half-life (2s), saved and used.
	deadline := time.Now().Add(8 * time.Second)
	for e.Identity().Token == first {
		if time.Now().After(deadline) {
			t.Fatal("the node token was not rotated")
		}
		time.Sleep(50 * time.Millisecond)
	}
	saved, err := configsync.LoadIdentity(idPath)
	if err != nil {
		t.Fatal(err)
	}
	if saved.NodeID != e.ID || saved.Token == first {
		t.Fatalf("saved identity %s not rotated", saved.NodeID)
	}
	_, rev = s.createZone(t, "rotated.test")
	waitEdgeApplied(t, e, rev)

	// A restart reuses the saved identity: no join token needed.
	cfg.JoinToken = ""
	again, err := NewEdge(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if again.ID != e.ID {
		t.Fatalf("restarted edge ID %q, want %q", again.ID, e.ID)
	}
}

func TestSharedTokenAuthorization(t *testing.T) {
	const shared = "shared-edge-token"
	s := startControl(t, ControlConfig{EdgeToken: shared, Options: control.Options{DevMode: true}})
	ctx := context.Background()
	join, _, _, err := s.ctl.Service.CreateJoinToken(ctx, "test", time.Hour, 1, model.NodeDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.ctl.Service.Enroll(ctx, configsync.EnrollRequest{JoinToken: join, Name: "node-a"}, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(shared))
	for _, tc := range []struct {
		name          string
		svc           *control.Service
		token, edgeID string
		want          bool
	}{
		{"shared token, plain edge", s.ctl.Service, shared, "edge-x", true},
		{"wrong token", s.ctl.Service, "nope", "edge-x", false},
		{"empty token", s.ctl.Service, "", "edge-x", false},
		{"node token", s.ctl.Service, id.Token, id.NodeID, true},
		{"node token, other ID", s.ctl.Service, id.Token, "edge-x", false},
		{"shared token impersonating a node", s.ctl.Service, shared, id.NodeID, false},
		{"nil service", nil, shared, "edge-x", false},
	} {
		if got := authorizeEdge(tc.svc, &sum, tc.token, tc.edgeID); got != tc.want {
			t.Errorf("%s: authorized %v, want %v", tc.name, got, tc.want)
		}
	}
	if authorizeEdge(s.ctl.Service, nil, shared, "edge-x") {
		t.Error("shared token accepted without shared-token mode")
	}

	// End to end: an edge in shared-token mode gets configs over HTTP.
	e, err := NewEdge(ctx, EdgeConfig{EdgeID: "edge-shared", ControlURL: s.url, Token: shared, Logger: quiet(), PollWait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, e)
	_, rev := s.createZone(t, "shared.test")
	waitEdgeApplied(t, e, rev)
}

func TestSeedHoldApproval(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{
		RolloutLane: rollout.LaneNormal, RolloutSeedWait: 100 * time.Millisecond, RolloutTick: 50 * time.Millisecond,
	}})
	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "fresh-1", Hub: s.ctl.Hub, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, e)
	_, rev := s.createZone(t, "seed.test")

	// A fresh edge runs no revision of this store: the rollout holds every
	// edge until the latest revision is approved.
	ctx := context.Background()
	var approved uint64
	deadline := time.Now().Add(8 * time.Second)
	for approved == 0 {
		if time.Now().After(deadline) {
			st, _ := s.ctl.Service.RolloutStatus(ctx)
			t.Fatalf("no seed hold to approve: %+v", st.RolloutState)
		}
		approved, err = s.ctl.ApproveSeedHold(ctx)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if approved < rev {
		t.Fatalf("approved revision %d, want at least %d", approved, rev)
	}
	waitEdgeApplied(t, e, approved)
	if got, err := s.ctl.ApproveSeedHold(ctx); err != nil || got != 0 {
		t.Fatalf("second ApproveSeedHold: %d, %v; want 0, nil", got, err)
	}
}

func TestFileSourceEdge(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{DevMode: true}})
	_, rev := s.createZone(t, "file.test")
	deadline := time.Now().Add(5 * time.Second)
	for s.ctl.Hub.Current() == nil || s.ctl.Hub.Current().Rev < rev {
		if time.Now().After(deadline) {
			t.Fatal("revision not published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configsync.WriteFile(path, s.ctl.Hub.Current()); err != nil {
		t.Fatal(err)
	}
	e, err := NewEdge(context.Background(), EdgeConfig{EdgeID: "standalone", ConfigFile: path, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	runEdge(t, e)
	waitEdgeApplied(t, e, rev)
}

func TestNewControlValidation(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		cfg  ControlConfig
		want string
	}{
		{"no admin token", ControlConfig{AdminTokens: []string{""}}, "admin token"},
		{"store set", ControlConfig{AdminTokens: []string{"t"}, Options: control.Options{Store: nil, Hub: configsync.NewHub(configsync.HubOptions{})}}, "must be unset"},
		{"hook set", ControlConfig{AdminTokens: []string{"t"}, Hub: configsync.HubOptions{EdgeToken: "x"}}, "must be unset"},
		{"oversized token", ControlConfig{AdminTokens: []string{strings.Repeat("x", maxTokenLen+1)}}, "exceeds"},
		{"bad lane", ControlConfig{AdminTokens: []string{"t"}, Options: control.Options{RolloutLane: "fast"}}, "RolloutLane"},
		{"missing store dir", ControlConfig{AdminTokens: []string{"t"}, StoreFile: filepath.Join(t.TempDir(), "no", "store.json")}, "store"},
	} {
		tc.cfg.Logger = quiet()
		c, err := NewControl(ctx, tc.cfg)
		if err == nil {
			c.Close()
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
	}
}

func TestControlFileStoreAndStateFile(t *testing.T) {
	dir := t.TempDir()
	storeFile := filepath.Join(dir, "store.json")
	c, err := NewControl(context.Background(), ControlConfig{AdminTokens: []string{"t"}, StoreFile: storeFile, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.stateFile != storeFile+RolloutStateSuffix {
		t.Fatalf("rollout state file %q", c.stateFile)
	}
	if c.DevCA != nil {
		t.Fatal("DevCA without ControlConfig.DevCA")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Run(ctx, nil, nil); err != nil {
		t.Fatalf("Run with an ended context: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Run(ctx, ln, nil); err == nil {
		t.Fatal("second Run: no error")
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Run did not close its listener: %v", err)
	}
	if _, err := os.Stat(storeFile); err != nil {
		t.Fatalf("store file: %v", err)
	}
}

func TestNewEdgeValidation(t *testing.T) {
	hub := configsync.NewHub(configsync.HubOptions{Logger: quiet()})
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		cfg  EdgeConfig
		want string
	}{
		{"no source", EdgeConfig{EdgeID: "e"}, "exactly one source"},
		{"two sources", EdgeConfig{EdgeID: "e", Hub: hub, ConfigFile: "x"}, "exactly one source"},
		{"token without URL", EdgeConfig{EdgeID: "e", Hub: hub, Token: "t"}, "need ControlURL"},
		{"token and join token", EdgeConfig{EdgeID: "e", ControlURL: "http://127.0.0.1:1", Token: "t", JoinToken: "j"}, "exclude"},
		{"enroll without state", EdgeConfig{EdgeID: "e", ControlURL: "http://127.0.0.1:1", JoinToken: "j"}, "IdentityFile"},
		{"no identity", EdgeConfig{EdgeID: "e", ControlURL: "http://127.0.0.1:1", StateDir: t.TempDir()}, "no node identity"},
		{"no edge ID", EdgeConfig{Hub: hub}, "EdgeID"},
		{"insecure remote", EdgeConfig{EdgeID: "e", ControlURL: "http://192.0.2.1:8000", Token: "t"}, "plain http"},
		{"tunnel without TLS", EdgeConfig{EdgeID: "e", Hub: hub}, "TunnelTLS"},
	} {
		if tc.name == "tunnel without TLS" {
			lns, err := Listen(ListenAddrs{Tunnel: "127.0.0.1:0"})
			if err != nil {
				t.Fatal(err)
			}
			tc.cfg.Listeners = lns
		}
		tc.cfg.Logger = quiet()
		e, err := NewEdge(ctx, tc.cfg)
		if err == nil {
			e.Close()
			t.Errorf("%s: no error", tc.name)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.want)
		}
		if l := tc.cfg.Listeners.Tunnel; l != nil {
			if _, err := l.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("%s: listener not closed on error: %v", tc.name, err)
			}
		}
	}
}

func TestEnrollmentRefusedIsFinal(t *testing.T) {
	s := startControl(t, ControlConfig{Options: control.Options{DevMode: true}})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := NewEdge(ctx, EdgeConfig{EdgeID: "e", ControlURL: s.url, JoinToken: "jt_bogus.secret", StateDir: t.TempDir(), Logger: quiet()})
	var se *configsync.StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
		t.Fatalf("enrollment with a bad join token: %v; want a final 401", err)
	}
}

func TestListen(t *testing.T) {
	lns, err := Listen(ListenAddrs{HTTP: "127.0.0.1:0", DNS: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer CloseListeners(lns)
	a := Addrs(lns)
	if a.HTTP == "" || a.DNS == "" || a.HTTPS != "" || a.Admin != "" || a.Tunnel != "" {
		t.Fatalf("addrs %+v", a)
	}
	if lns.DNSTCP.Addr().String() != a.DNS {
		t.Fatalf("DNS TCP %s and UDP %s differ", lns.DNSTCP.Addr(), a.DNS)
	}

	// A port in use fails, and closes what was opened.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if _, err := Listen(ListenAddrs{HTTP: "127.0.0.1:0", Admin: busy.Addr().String()}); err == nil || !strings.Contains(err.Error(), "admin") {
		t.Fatalf("Listen on a busy port: %v", err)
	}
	if _, err := Listen(ListenAddrs{DNS: "nonsense"}); err == nil {
		t.Fatal("Listen with a bad DNS address: no error")
	}
}

func TestDefaultEdgeIDAndBackoff(t *testing.T) {
	for in, want := range map[string]string{"Web-1.Example.NET": "web-1", "host": "host", " a.b ": "a"} {
		if got := DefaultEdgeID(in); got != want {
			t.Errorf("DefaultEdgeID(%q) = %q, want %q", in, got, want)
		}
	}
	// Enrollment retries back off with full jitter (configsync.Backoff):
	// even the first retry is spread, over [100ms, 1s].
	e := &Edge{jitter: func(n int64) int64 { return n / 2 }}
	for attempt := range 10 {
		d := configsync.Backoff(attempt+1, enrollBackoffMin, enrollBackoffMax, e.jitter)
		lo := min(enrollBackoffMin<<attempt, enrollBackoffMax) / configsync.BackoffFloorDiv
		if d < lo || d > enrollBackoffMax {
			t.Errorf("backoff(%d) = %s", attempt, d)
		}
	}
	for _, tc := range []struct {
		err             error
		retry, rotation bool // retryable at enrollment; retried at rotation
	}{
		{&url.Error{Op: "Post", URL: "http://127.0.0.1:1/edge/v1/enroll", Err: errors.New("connection refused")}, true, true},
		{fmt.Errorf("configsync: enroll: %w", &url.Error{Op: "Post", URL: "x", Err: context.DeadlineExceeded}), true, true},
		{fmt.Errorf("configsync: enroll: read response: %w", io.ErrUnexpectedEOF), true, true},
		{&configsync.StatusError{StatusCode: 503}, true, true},
		{&configsync.StatusError{StatusCode: 429}, true, true},
		{&configsync.StatusError{StatusCode: 401}, false, false},
		{&configsync.StatusError{StatusCode: 404}, false, true},
		{&configsync.StatusError{StatusCode: 403}, false, true},
		{errors.New(`configsync: refusing plain http to non-loopback host "10.0.0.1"`), false, true},
		{errors.New("configsync: enroll: join token must be 1-512 bytes"), false, true},
	} {
		if got := retryable(tc.err); got != tc.retry {
			t.Errorf("retryable(%v) = %v, want %v", tc.err, got, tc.retry)
		}
		if got := !rotationRefused(tc.err); got != tc.rotation {
			t.Errorf("rotation of %v retried %v, want %v", tc.err, got, tc.rotation)
		}
	}
	tok, err := RandomToken()
	if err != nil || len(tok) < 40 {
		t.Fatalf("RandomToken %q %v", tok, err)
	}
	_ = edge.Listeners{}
}

// TestEnrollmentConfigErrorsAreFinal checks that errors no retry can fix
// end NewEdge at once instead of being retried until ctx ends: a bad
// ControlURL and an oversized join token.
func TestEnrollmentConfigErrorsAreFinal(t *testing.T) {
	for _, tc := range []struct {
		name, url, token, want string
	}{
		{"plain http to a remote host", "http://10.11.12.13:8000", "jt_x.secret", "refusing plain http"},
		{"no host", "cp.example.net:8443", "jt_x.secret", "has no host"},
		{"unsupported scheme", "ftp://127.0.0.1:1", "jt_x.secret", "unsupported base URL scheme"},
		{"oversized join token", "http://127.0.0.1:1", strings.Repeat("x", configsync.MaxTokenLen+1), "join token must be"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := NewEdge(ctx, EdgeConfig{EdgeID: "e", ControlURL: tc.url, JoinToken: tc.token, StateDir: t.TempDir(), Logger: quiet()})
			if err == nil || ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewEdge: %v (ctx %v); want a final error mentioning %q", err, ctx.Err(), tc.want)
			}
		})
	}
}

// TestRotateLoopRetries checks the rotation loop: an answer other than 401
// (an intermediary's 404, a 503) is retried with backoff until the token
// is rotated; 401 ends the loop.
func TestRotateLoopRetries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		statuses []int // answers in order; the last one repeats
		rotated  bool
	}{
		{"404 then success", []int{http.StatusNotFound, http.StatusOK}, true},
		{"503 then success", []int{http.StatusServiceUnavailable, http.StatusOK}, true},
		{"refused", []int{http.StatusUnauthorized, http.StatusOK}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := int(calls.Add(1)) - 1
				status := tc.statuses[min(n, len(tc.statuses)-1)]
				if r.URL.Path != configsync.RotatePath || r.Header.Get("Authorization") != "Bearer old-token" {
					status = http.StatusBadRequest
				}
				if status != http.StatusOK {
					http.Error(w, "no", status)
					return
				}
				now := time.Now()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(configsync.Identity{NodeID: "nd_rotate", Token: "new-token", IssuedAt: now, ExpiresAt: now.Add(time.Hour)})
			}))
			defer srv.Close()
			src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: srv.URL, EdgeID: "nd_rotate", Token: "old-token"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			e := &Edge{
				log: quiet(), now: time.Now, rotateMin: 10 * time.Millisecond, rotateMax: 20 * time.Millisecond,
				idFile: filepath.Join(t.TempDir(), IdentityFileName), baseURL: srv.URL, HTTPSource: src,
				// Past its half-life: rotate at once.
				identity: &configsync.Identity{NodeID: "nd_rotate", Token: "old-token", IssuedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour)},
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.rotateLoop(ctx)
			}()
			defer func() { cancel(); <-done }()

			rotated := func() bool {
				saved, err := configsync.LoadIdentity(e.idFile)
				return err == nil && saved.Token == "new-token" && e.Identity().Token == "new-token"
			}
			deadline := time.Now().Add(5 * time.Second)
			for {
				if tc.rotated && rotated() {
					return
				}
				select {
				case <-done:
					if tc.rotated {
						t.Fatalf("the rotation loop ended after %d calls without rotating the token", calls.Load())
					}
					if n := calls.Load(); n != 1 {
						t.Fatalf("refused rotation: %d calls, want 1", n)
					}
					return
				default:
				}
				if time.Now().After(deadline) {
					t.Fatalf("no rotation after %d calls (want rotated %v)", calls.Load(), tc.rotated)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// TestCohortAndLabels checks what the control plane learns about each
// edge's placement: an enrolled node's cohort comes from the registry (its
// join token's defaults), whatever the edge claims; an edge in
// shared-token mode keeps the cohort and labels it reports.
func TestCohortAndLabels(t *testing.T) {
	const shared = "shared-edge-token"
	s := startControl(t, ControlConfig{EdgeToken: shared, Options: control.Options{DevMode: true}})
	ctx := context.Background()
	canaryJoin, _, _, err := s.ctl.Service.CreateJoinToken(ctx, "canary", time.Hour, 1, model.NodeDefaults{Cohort: "canary"})
	if err != nil {
		t.Fatal(err)
	}
	plainJoin, _, _, err := s.ctl.Service.CreateJoinToken(ctx, "plain", time.Hour, 1, model.NodeDefaults{})
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		cohort string
		labels map[string]string
	}
	wants := map[string]want{}
	for _, c := range []struct {
		cfg  EdgeConfig
		want want
	}{
		// Enrolled nodes: the registry decides the cohort.
		{EdgeConfig{EdgeID: "node-canary", JoinToken: canaryJoin, StateDir: t.TempDir()}, want{cohort: "canary"}},
		{EdgeConfig{EdgeID: "node-plain", JoinToken: plainJoin, StateDir: t.TempDir(), Cohort: "canary"}, want{cohort: ""}},
		// Shared token: the edge's own report stands.
		{EdgeConfig{EdgeID: "edge-shared", Token: shared, Cohort: "canary", Labels: map[string]string{"region": "eu-west", "rack": "r1"}},
			want{cohort: "canary", labels: map[string]string{"region": "eu-west", "rack": "r1"}}},
	} {
		c.cfg.ControlURL, c.cfg.Logger, c.cfg.PollWait = s.url, quiet(), time.Second
		e, err := NewEdge(ctx, c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		runEdge(t, e)
		wants[e.ID] = c.want
	}
	_, rev := s.createZone(t, "cohort.test")
	s.waitApplied(t, rev)

	deadline := time.Now().Add(8 * time.Second)
	for {
		var bad []string
		seen := 0
		for _, st := range s.ctl.Hub.Edges() {
			w, ok := wants[st.EdgeID]
			if !ok {
				continue
			}
			seen++
			if st.Cohort != w.cohort || fmt.Sprint(st.Labels) != fmt.Sprint(w.labels) {
				bad = append(bad, fmt.Sprintf("%s: cohort %q labels %v, want %q %v", st.EdgeID, st.Cohort, st.Labels, w.cohort, w.labels))
			}
		}
		if seen == len(wants) && bad == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of %d edges known; %v", seen, len(wants), bad)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestControlRunEndsLongPolls checks that stopping the control plane cuts
// an edge's open long-poll after a short grace instead of waiting for it
// to end (up to ShutdownTimeout).
func TestControlRunEndsLongPolls(t *testing.T) {
	const shared = "shared-edge-token"
	ctl, err := NewControl(context.Background(), ControlConfig{
		AdminTokens: []string{adminToken}, EdgeToken: shared, Logger: quiet(), ShutdownTimeout: 10 * time.Second,
		Options: control.Options{DevMode: true, Platform: testPlatform()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ctl.Run(ctx, ln, nil) }()

	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{BaseURL: "http://" + ln.Addr().String(), EdgeID: "poller", Token: shared, Wait: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	pctx, pcancel := context.WithCancel(context.Background())
	defer pcancel()
	var cfg *edgeconfig.Config
	deadline := time.Now().Add(8 * time.Second)
	for cfg == nil { // the node index loads at start; the shared token is refused until then
		if cfg, err = src.Next(pctx, configsync.Version{}); err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("first poll: %v", err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	polled := make(chan struct{})
	go func() {
		defer close(polled)
		_, _ = src.Next(pctx, configsync.Of(cfg)) // waits: nothing newer
	}()
	time.Sleep(300 * time.Millisecond) // the long-poll is open

	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("Run took %s to stop with a long-poll open, want about %s (the long-poll must be cut, not drained)", took, shutdownGrace)
	}
	pcancel()
	<-polled
}

// TestServeHTTPBounds checks the API server's bounds: a request body must
// arrive within the read timeout, a long-poll that read its body (or has
// none) is not cut by it, and connections beyond the cap wait.
func TestServeHTTPBounds(t *testing.T) {
	const readTimeout = 200 * time.Millisecond
	serveTLS := func(t *testing.T, h http.Handler, maxConns int, tlsConfig *tls.Config) string {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- serveHTTP(ctx, ln, h, tlsConfig, serverLimits{shutdown: time.Second, readTimeout: readTimeout, maxConns: maxConns}, quiet())
		}()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serveHTTP: %v", err)
			}
		})
		return ln.Addr().String()
	}
	serve := func(t *testing.T, h http.Handler, maxConns int) string {
		t.Helper()
		return serveTLS(t, h, maxConns, nil)
	}

	t.Run("slow body", func(t *testing.T) {
		readErr := make(chan error, 1)
		addr := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
			readErr <- err
			if err != nil {
				http.Error(w, "slow", http.StatusRequestTimeout)
			}
		}), 0)
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// Promise 100 bytes, send 2, then nothing.
		if _, err := io.WriteString(c, "POST /edge/v1/enroll HTTP/1.1\r\nHost: cp\r\nContent-Length: 100\r\n\r\nab"); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-readErr:
			if err == nil {
				t.Fatal("the handler read a body that never arrived")
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("the handler still waits for the body after 3s (read timeout %s)", readTimeout)
		}
	})

	t.Run("long-poll", func(t *testing.T) {
		const wait = 4 * readTimeout
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, err := io.ReadAll(r.Body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			select {
			case <-r.Context().Done():
				http.Error(w, "cut", http.StatusServiceUnavailable) // never seen if the connection is gone
			case <-time.After(wait):
				_, _ = io.WriteString(w, "waited")
			}
		})
		// Over TLS the server speaks HTTP/2, which applies ReadTimeout per
		// stream: borrow httptest's certificate and the client trusting it.
		ts := httptest.NewUnstartedServer(http.NotFoundHandler())
		ts.EnableHTTP2 = true
		ts.StartTLS()
		h2Client, h2Config := ts.Client(), &tls.Config{Certificates: ts.TLS.Certificates}
		ts.Close()
		h2Client.Timeout = 5 * time.Second
		for _, c := range []struct {
			name   string
			url    string
			client *http.Client
			proto  int
		}{
			{"HTTP/1.1", "http://" + serve(t, h, 0), &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}, 1},
			{"HTTP/2", "https://" + serveTLS(t, h, 0, h2Config), h2Client, 2},
		} {
			for _, method := range []string{"POST", "GET"} {
				var body io.Reader
				if method == "POST" {
					body = strings.NewReader(`{"edge_id":"e","wait_ms":60000}`)
				}
				req, _ := http.NewRequest(method, c.url+"/edge/v1/poll", body)
				resp, err := c.client.Do(req)
				if err != nil {
					t.Fatalf("%s %s long-poll: %v", c.name, method, err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.ProtoMajor != c.proto {
					t.Fatalf("%s %s long-poll answered over %s", c.name, method, resp.Proto)
				}
				if resp.StatusCode != http.StatusOK || string(b) != "waited" {
					t.Fatalf("%s %s long-poll: %d %q; it must outlive the read timeout", c.name, method, resp.StatusCode, b)
				}
			}
			c.client.CloseIdleConnections()
		}
	})

	t.Run("connection cap", func(t *testing.T) {
		addr := serve(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}), 1)
		hog, err := net.Dial("tcp", addr) // holds the only connection
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond) // accepted
		got := make(chan error, 1)
		go func() {
			client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			resp, err := client.Get("http://" + addr + "/")
			if err == nil {
				resp.Body.Close()
			}
			got <- err
		}()
		select {
		case err := <-got:
			hog.Close()
			t.Fatalf("a second connection was served while the cap was reached: %v", err)
		case <-time.After(300 * time.Millisecond):
		}
		hog.Close() // frees the slot
		select {
		case err := <-got:
			if err != nil {
				t.Fatalf("after the first connection closed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the waiting connection was not served after the first one closed")
		}
	})
}
