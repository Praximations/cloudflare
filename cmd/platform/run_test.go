package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
)

// devArgs are the arguments of a `platform dev` on ephemeral loopback
// ports with its state in dir.
func devArgs(dir string) []string {
	return []string{"dev", "-state-dir", dir, "-api", "127.0.0.1:0", "-http", "127.0.0.1:0", "-https", "127.0.0.1:0",
		"-dns", "127.0.0.1:0", "-tunnel", "127.0.0.1:0", "-admin", "127.0.0.1:0", "-log-level", "warn"}
}

var (
	reAPI   = regexp.MustCompile(`API +(http://\S+) +admin token in (\S+)`)
	reHTTP  = regexp.MustCompile(`edge HTTP +(\S+)`)
	reReady = regexp.MustCompile(`Press Ctrl-C to stop`)
)

// devGet sends GET / for host through the edge's HTTP listener.
func devGet(t *testing.T, edgeHTTP, host string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", "http://"+edgeHTTP+"/", nil)
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestDev(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello from origin")
	}))
	defer origin.Close()
	_, oport, _ := net.SplitHostPort(origin.Listener.Addr().String())
	port, _ := strconv.Atoi(oport)

	p := start(t, devArgs(dir)...)
	p.waitFor(p.out, reReady)
	m := reAPI.FindStringSubmatch(p.out.String())
	edgeHTTP := reHTTP.FindStringSubmatch(p.out.String())[1]
	tokenPath := m[2]
	if strings.Contains(p.out.String()+p.err.String(), mustRead(t, tokenPath)) {
		t.Fatal("the admin token was printed")
	}
	for name, mode := range map[string]os.FileMode{
		devAdminTokenFile: 0o600, devSigningKeyFile: 0o600, devSigningKeyFile + ".pub": 0o644, devCAFile: 0o644, devStoreFile: 0o600,
	} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, mode %v, want %v", name, err, fi.Mode().Perm(), mode)
		}
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("state dir: %v %v", err, fi.Mode().Perm())
	}

	api := apiClient{t: t, base: m[1], token: mustRead(t, tokenPath)}
	zoneID, _ := api.id("POST", "/api/v1/zones", map[string]any{"name": "example.test", "settings": map[string]any{"ssl_mode": "flexible"}})
	api.do("POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "www", "type": "A", "content": "192.0.2.10", "proxied": true}, nil)
	poolID, _ := api.id("POST", "/api/v1/pools", map[string]any{"name": "local", "origins": []map[string]any{{"name": "o1", "address": "127.0.0.1", "port": port}}})
	_, rev := api.id("POST", "/api/v1/zones/"+zoneID+"/routes", map[string]any{"host": "www.example.test", "pools": []string{poolID}})
	api.do("GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=10s", rev), nil, nil)

	if code, body := devGet(t, edgeHTTP, "www.example.test"); code != 200 || body != "hello from origin" {
		t.Fatalf("GET through the edge: %d %q", code, body)
	}
	if code := p.stop(); code != exitOK {
		t.Fatalf("dev exited %d\n%s", code, p.err.String())
	}

	// A restart keeps the token, the key and the desired state.
	token := mustRead(t, tokenPath)
	p = start(t, devArgs(dir)...)
	p.waitFor(p.out, reReady)
	if mustRead(t, tokenPath) != token {
		t.Fatal("the admin token changed across a restart")
	}
	m = reAPI.FindStringSubmatch(p.out.String())
	edgeHTTP = reHTTP.FindStringSubmatch(p.out.String())[1]
	api.base = m[1]
	var zones struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	api.do("GET", "/api/v1/zones", nil, &zones)
	if len(zones.Items) != 1 || zones.Items[0].Name != "example.test" {
		t.Fatalf("zones after a restart: %+v", zones.Items)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, body := devGet(t, edgeHTTP, "www.example.test")
		if code == 200 && body == "hello from origin" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET after a restart: %d %q", code, body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if code := p.stop(); code != exitOK {
		t.Fatalf("dev exited %d\n%s", code, p.err.String())
	}
}

func TestDevPortInUse(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	args := devArgs(filepath.Join(t.TempDir(), "state"))
	args = append(args, "-http", busy.Addr().String())
	code, _, stderr := runCmd(args...)
	if code != exitFail || !strings.Contains(stderr, "http listener") {
		t.Fatalf("exit %d: %s", code, stderr)
	}
}

// TestControlAndEdge runs `platform control` (normal lane, signed configs)
// and an enrolling `platform edge`, releases the seed hold of the first
// deployment and checks that the edge answers DNS from the signed config.
func TestControlAndEdge(t *testing.T) {
	dir := t.TempDir()
	adminToken := writeFile(t, filepath.Join(dir, "admin-token"), "admin-secret-token\n", 0o600)
	keyFile := filepath.Join(dir, "signing.key")
	if code, _, stderr := runCmd("keygen", "-out", keyFile); code != exitOK {
		t.Fatalf("keygen: %s", stderr)
	}

	cp := start(t, "control", "-listen", "127.0.0.1:0", "-store-file", filepath.Join(dir, "store.json"),
		"-admin-token-file", adminToken, "-signing-key-file", keyFile,
		"-rollout-lane", "normal", "-rollout-seed-wait", "200ms", "-rollout-tick", "50ms",
		"-edge-addr", "192.0.2.80", "-nameserver", "ns1.platform.test=192.0.2.53", "-nameserver", "ns2.platform.test",
		"-platform-zone", "platform.test", "-live-window", "10s")
	url := cp.waitFor(cp.err, regexp.MustCompile(`msg="control plane serving" url=(\S+)`))[1]
	if !strings.Contains(cp.err.String(), "no saved rollout state") {
		t.Errorf("control did not explain the seed hold at start:\n%s", cp.err.String())
	}
	api := apiClient{t: t, base: url, token: "admin-secret-token"}
	zoneID, _ := api.id("POST", "/api/v1/zones", map[string]any{"name": "cmd.test"})
	api.do("POST", "/api/v1/zones/"+zoneID+"/dns_records", map[string]any{"name": "www", "type": "A", "content": "192.0.2.10"}, nil)
	var jt struct {
		Token string `json:"token"`
	}
	api.do("POST", "/api/v1/join_tokens", map[string]any{"description": "test"}, &jt)
	joinFile := writeFile(t, filepath.Join(dir, "join-token"), jt.Token, 0o600)

	stateDir := filepath.Join(dir, "edge-state")
	ed := start(t, "edge", "-control", url, "-join-token-file", joinFile, "-state-dir", stateDir, "-edge-id", "edge-a",
		"-trusted-key-file", keyFile+".pub", "-region", "eu-west", "-label", "rack=r1",
		"-http", "127.0.0.1:0", "-https", "", "-dns", "127.0.0.1:0", "-tunnel", "", "-admin", "")
	dnsAddr := ed.waitFor(ed.err, regexp.MustCompile(`msg="edge starting" edge_id=nd\S+ .* dns=(\S+)`))[1]
	id, err := configsync.LoadIdentity(filepath.Join(stateDir, assemble.IdentityFileName))
	if err != nil {
		t.Fatal(err)
	}

	// First deployment: the rollout holds until the latest revision is
	// approved once.
	var rs struct {
		SeedHold string `json:"seed_hold"`
		Latest   uint64 `json:"latest"`
	}
	deadline := time.Now().Add(8 * time.Second)
	for rs.SeedHold == "" {
		if time.Now().After(deadline) {
			t.Fatalf("no seed hold reported\n%s", cp.err.String())
		}
		time.Sleep(50 * time.Millisecond)
		api.do("GET", "/api/v1/config/rollout", nil, &rs)
	}
	api.do("POST", "/api/v1/config/rollout/approve", map[string]any{"rev": rs.Latest}, nil)

	m := new(dns.Msg)
	m.SetQuestion("www.cmd.test.", dns.TypeA)
	deadline = time.Now().Add(8 * time.Second)
	for {
		in, _, err := new(dns.Client).Exchange(m, dnsAddr)
		if err == nil && len(in.Answer) == 1 && in.Answer[0].(*dns.A).A.String() == "192.0.2.10" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("edge DNS: %v %v\n%s", in, err, ed.err.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	var node struct {
		Name   string            `json:"name"`
		Region string            `json:"region"`
		Labels map[string]string `json:"labels"`
	}
	api.do("GET", "/api/v1/nodes/"+id.NodeID, nil, &node)
	if node.Name != "edge-a" || node.Region != "eu-west" || node.Labels["rack"] != "r1" {
		t.Fatalf("node %+v", node)
	}
	if code := ed.stop(); code != exitOK {
		t.Fatalf("edge exited %d\n%s", code, ed.err.String())
	}
	if code := cp.stop(); code != exitOK {
		t.Fatalf("control exited %d\n%s", code, cp.err.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "store.json"+assemble.RolloutStateSuffix)); err != nil {
		t.Errorf("rollout state file: %v", err)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}
