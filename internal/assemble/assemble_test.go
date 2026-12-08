package assemble

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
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
	e, err := NewEdge(context.Background(), EdgeConfig{
		EdgeID: "dev-1", Hub: s.ctl.Hub, Listeners: lns, TunnelTLS: tunnelTLS,
		Origins: egress.Policy{AllowLoopback: true}, Logger: quiet(), StateDir: t.TempDir(),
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
	if rec.Code != http.StatusBadGateway || rec.Header().Get("X-Edge-Error") != "origin_forbidden" {
		t.Fatalf("strict edge: %d %q, want 502 origin_forbidden", rec.Code, rec.Header().Get("X-Edge-Error"))
	}

	// The admin listener answers.
	resp, err = http.Get("http://" + addrs.Admin + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("readyz: %d", resp.StatusCode)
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
	for attempt := range 10 {
		d := backoff(attempt, time.Second, 30*time.Second)
		if d < 500*time.Millisecond || d > 30*time.Second {
			t.Errorf("backoff(%d) = %s", attempt, d)
		}
	}
	if !retryable(errors.New("connection refused")) || retryable(&configsync.StatusError{StatusCode: 401}) ||
		!retryable(&configsync.StatusError{StatusCode: 503}) || !retryable(&configsync.StatusError{StatusCode: 429}) {
		t.Error("retryable misclassifies")
	}
	tok, err := RandomToken()
	if err != nil || len(tok) < 40 {
		t.Fatalf("RandomToken %q %v", tok, err)
	}
	_ = edge.Listeners{}
}
