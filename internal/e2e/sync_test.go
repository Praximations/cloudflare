package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// site creates zone name (ssl_mode flexible) with a proxied www record
// routed to origin, and returns the zone and the last revision.
func site(env *testenv.Env, name string, origin *testenv.Origin) (*model.Zone, uint64) {
	zone, _ := env.CreateZone(name, map[string]any{"ssl_mode": "flexible"})
	env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	env.CreateRecord(zone.ID, model.Record{Name: "mail", Type: "A", Content: "192.0.2.25"})
	pool, _ := env.CreatePool(model.Pool{Name: "web-" + strings.ReplaceAll(name, ".", "-"), Origins: []model.Origin{origin.PoolOrigin("o")}})
	_, rev := env.CreateRoute(zone.ID, model.Route{Host: "www." + name, Pools: []string{pool.ID}})
	return zone, rev
}

// serves checks that edge i answers DNS and proxies HTTP for site name.
func serves(t *testing.T, env *testenv.Env, i int, name, body string) {
	t.Helper()
	if got := answers(env.DNS(i).Query("mail."+name, dns.TypeA)); !slices.Equal(got, []string{"192.0.2.25"}) {
		t.Fatalf("edge %d: mail.%s A: %q", i, name, got)
	}
	if r := get(t, env.HTTPClient(i), "http://www."+name+"/"); r.status != http.StatusOK || r.body != body {
		t.Fatalf("edge %d: GET www.%s: %d %q %s", i, name, r.status, r.body, r.header.Get("X-Edge-Error"))
	}
}

// ready returns the status of edge i's admin /readyz.
func ready(t *testing.T, env *testenv.Env, i int) int {
	t.Helper()
	resp, err := http.Get("http://" + env.Edge(i).Addrs().Admin + "/readyz")
	if err != nil {
		t.Fatalf("edge %d /readyz: %v", i, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// TestConfigChangePropagation changes a record and waits for the revision
// through the API (GET /config/status?wait_rev): once the wait returns,
// every edge answers with the new data.
func TestConfigChangePropagation(t *testing.T) {
	env := testenv.Start(t, testenv.Options{Edges: 3})
	zone, _ := env.CreateZone("change.test", nil)
	rec, rev := env.CreateRecord(zone.ID, model.Record{Name: "api", Type: "A", Content: "192.0.2.1"})
	waitRev := func(rev uint64) {
		t.Helper()
		var st struct {
			Edges []struct {
				EdgeID  string `json:"edge_id"`
				Applied struct {
					Rev uint64 `json:"rev"`
				} `json:"applied"`
				Live bool `json:"live"`
			} `json:"edges"`
		}
		env.Call("GET", fmt.Sprintf("/api/v1/config/status?wait_rev=%d&timeout=10s", rev), nil, &st)
		if len(st.Edges) != 3 {
			t.Fatalf("config status lists %d edges, want 3", len(st.Edges))
		}
		for _, e := range st.Edges {
			if !e.Live || e.Applied.Rev < rev {
				t.Fatalf("after wait_rev=%d: edge %s live %v applied %d", rev, e.EdgeID, e.Live, e.Applied.Rev)
			}
		}
	}
	waitRev(rev)

	for _, content := range []string{"192.0.2.2", "192.0.2.3"} {
		rev = env.Call("PATCH", "/api/v1/zones/"+zone.ID+"/dns_records/"+rec.ID, map[string]any{"content": content}, nil)
		if rev == 0 {
			t.Fatal("a write without X-Config-Revision")
		}
		waitRev(rev)
		for i := range env.Edges() {
			if got := answers(env.DNS(i).Query("api.change.test", dns.TypeA)); !slices.Equal(got, []string{content}) {
				t.Fatalf("edge %d after revision %d: %q, want %s", i, rev, got, content)
			}
			if st := env.Edge(i).Status(); st.Applied.Rev < rev {
				t.Fatalf("edge %d reports revision %d, want %d", i, st.Applied.Rev, rev)
			}
		}
	}
}

// TestFailStatic stops the control plane under an edge that syncs over
// HTTP: the edge loses contact and keeps serving DNS and HTTP from the
// config it runs.
func TestFailStatic(t *testing.T) {
	env := testenv.Start(t, testenv.Options{HTTPSync: true})
	origin := env.Origin(text("still here"))
	zone, rev := site(env, "static.test", origin)
	env.WaitApplied(rev)
	// The zone's certificate is stored as a later revision in the
	// background: let it land before the stop, so that what the edge runs
	// cannot change underneath the checks below.
	env.WaitCertificate(zone.ID, "www.static.test")
	serves(t, env, 0, "static.test", "still here")

	env.StopControl()
	before := env.Edge(0).Status().Applied
	if before.Rev < rev {
		t.Fatalf("the edge runs revision %d at the stop, want at least %d", before.Rev, rev)
	}
	if resp, err := http.Get(env.URL + "/healthz"); err == nil {
		resp.Body.Close()
		t.Fatal("the control plane still answers")
	}
	src := env.Edge(0).Assembled().HTTPSource
	contact := src.LastContact()
	// Several poll attempts fail meanwhile (the edge retries from 1s on).
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		serves(t, env, 0, "static.test", "still here")
		time.Sleep(100 * time.Millisecond)
	}
	if got := src.LastContact(); !got.Equal(contact) {
		t.Fatalf("the edge reached the stopped control plane (last contact %v, was %v)", got, contact)
	}
	if got := env.Edge(0).Status().Applied; got != before {
		t.Fatalf("the edge runs %+v with the control plane down, want %+v (what it ran at the stop)", got, before)
	}
	if code := ready(t, env, 0); code != http.StatusOK {
		t.Fatalf("/readyz %d while the control plane is down", code)
	}
}

// TestLKGRestartWithControlDown restarts edges while the control plane is
// down: an edge with a last-known-good config serves it at once; an edge
// whose last-known-good file is gone has nothing to serve.
func TestLKGRestartWithControlDown(t *testing.T) {
	env := testenv.Start(t, testenv.Options{HTTPSync: true, Edges: 2})
	origin := env.Origin(text("from lkg"))
	_, rev := site(env, "lkg.test", origin)
	env.WaitApplied(rev)
	for i := range env.Edges() {
		env.Edge(i).WaitLKG(rev) // written after a clean watchdog window
	}

	env.StopControl()
	env.RestartEdge(0)
	env.Edge(0).WaitApplied(rev)
	serves(t, env, 0, "lkg.test", "from lkg")
	if code := ready(t, env, 0); code != http.StatusOK {
		t.Fatalf("edge 0 /readyz %d after a restart from last-known-good", code)
	}

	// The same restart without the file: no config, nothing served.
	env.StopEdge(1)
	if err := os.Remove(filepath.Join(env.Edge(1).StateDir(), "lkg.json")); err != nil {
		t.Fatal(err)
	}
	env.StartEdge(1)
	if m := env.DNS(1).Query("mail.lkg.test", dns.TypeA); m.Rcode != dns.RcodeRefused {
		t.Fatalf("edge 1 without last-known-good: DNS %s, want REFUSED", dns.RcodeToString[m.Rcode])
	}
	if r := get(t, env.HTTPClient(1), "http://www.lkg.test/"); r.status != http.StatusServiceUnavailable {
		t.Fatalf("edge 1 without last-known-good: HTTP %d, want 503", r.status)
	}
	if code := ready(t, env, 1); code != http.StatusServiceUnavailable {
		t.Fatalf("edge 1 without last-known-good: /readyz %d, want 503", code)
	}
}

// TestHTTPSyncEnrollment runs edges the way `platform edge` does: each
// enrolls with a join token created through the API, saves its node
// identity, long-polls the API over HTTP with its own node token and
// serves the configs it gets. The control plane registers the nodes with
// their placement.
func TestHTTPSyncEnrollment(t *testing.T) {
	env := testenv.Start(t, testenv.Options{
		HTTPSync: true,
		Edges:    2,
		Edge: func(i int, c *assemble.EdgeConfig) {
			c.Labels = map[string]string{"region": fmt.Sprintf("region-%d", i), "rack": "r1"}
			c.Addrs = []string{fmt.Sprintf("192.0.2.%d", 101+i)}
		},
	})
	var nodes struct {
		Items []model.Node `json:"items"`
	}
	env.Call("GET", "/api/v1/nodes", nil, &nodes)
	if len(nodes.Items) != 2 {
		t.Fatalf("%d nodes registered, want 2", len(nodes.Items))
	}
	for i, e := range env.Edges() {
		id := e.ID()
		if !strings.HasPrefix(id, model.PrefixNode+"_") {
			t.Fatalf("edge %d runs as %q, want a node ID", i, id)
		}
		var n model.Node
		env.Call("GET", "/api/v1/nodes/"+id, nil, &n)
		if n.Name != fmt.Sprintf("edge-%d", i) || n.Region != fmt.Sprintf("region-%d", i) || n.Labels["rack"] != "r1" ||
			n.AgentVersion != "testenv" || n.TokenSHA256 != "" || !slices.Equal(n.Addrs, []string{fmt.Sprintf("192.0.2.%d", 101+i)}) {
			t.Fatalf("node %s: %+v", id, n)
		}
		ident := e.Assembled().Identity()
		if ident == nil || ident.NodeID != id {
			t.Fatalf("edge %d identity %+v", i, ident)
		}
		fi, err := os.Stat(filepath.Join(e.StateDir(), assemble.IdentityFileName))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("edge %d identity file: %v %v", i, err, fi)
		}
	}
	var tokens struct {
		Items []model.JoinToken `json:"items"`
	}
	env.Call("GET", "/api/v1/join_tokens", nil, &tokens)
	if len(tokens.Items) != 1 || tokens.Items[0].Uses != 2 {
		t.Fatalf("join tokens %+v, want one used twice", tokens.Items)
	}

	origin := env.Origin(text("over http"))
	_, rev := site(env, "enrolled.test", origin)
	env.WaitApplied(rev)
	for i := range env.Edges() {
		serves(t, env, i, "enrolled.test", "over http")
	}

	// The edge endpoints need a node token: no token, or a node's token
	// for another node, is refused.
	ident := env.Edge(0).Assembled().Identity()
	for _, tc := range []struct{ token, edgeID string }{
		{"", ident.NodeID},
		{ident.Token, env.Edge(1).ID()},
		{"not-a-token", ident.NodeID},
	} {
		req, _ := http.NewRequest("POST", env.URL+"/edge/v1/poll", strings.NewReader(fmt.Sprintf(`{"edge_id":%q,"wait_ms":0}`, tc.edgeID)))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("poll as %s with token %q: %d, want 401", tc.edgeID, tc.token, resp.StatusCode)
		}
	}

	// A restarted edge reuses its saved identity (the join token is used
	// up) and keeps its node ID.
	before := env.Edge(1).ID()
	env.RestartEdge(1)
	if id := env.Edge(1).ID(); id != before {
		t.Fatalf("restarted edge runs as %q, was %q", id, before)
	}
	zone2, _ := env.CreateZone("after-restart.test", nil)
	_, rev = env.CreateRecord(zone2.ID, model.Record{Name: "mail", Type: "A", Content: "192.0.2.26"})
	env.WaitApplied(rev)
	if got := answers(env.DNS(1).Query("mail.after-restart.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.26"}) {
		t.Fatalf("restarted edge: %q", got)
	}
}

// TestHealthFeedMasksStoppedEdge checks the health feed (contract C4) end
// to end: two enrolled edges publish their addresses, and proxied names
// answer with both; once one edge stops and drops out of the control
// plane's live set, the other edge stops handing out its address, without
// a config change.
func TestHealthFeedMasksStoppedEdge(t *testing.T) {
	addrs := []string{"192.0.2.101", "192.0.2.102"}
	env := testenv.Start(t, testenv.Options{
		HTTPSync:   true,
		Edges:      2,
		LiveWindow: 2 * time.Second,
		Control:    func(o *control.Options) { o.FeedInterval = 100 * time.Millisecond },
		Edge: func(i int, c *assemble.EdgeConfig) {
			c.Addrs = []string{addrs[i]}
			c.PollWait = 500 * time.Millisecond // polls (which keep an edge live) well within the live window
		},
	})
	zone, _ := env.CreateZone("feed.test", nil)
	_, rev := env.CreateRecord(zone.ID, model.Record{Name: "www", Type: "A", Content: "192.0.2.10", Proxied: true})
	env.WaitApplied(rev)
	for i := range env.Edges() {
		if got := answers(env.DNS(i).Query("www.feed.test", dns.TypeA)); !slices.Contains(got, addrs[0]) || !slices.Contains(got, addrs[1]) {
			t.Fatalf("edge %d: www.feed.test A %q, want both edges' addresses", i, got)
		}
	}
	revBefore := env.Edge(0).Status().Applied

	env.StopEdge(1)
	env.Eventually("edge 0 stops answering with the stopped edge's address", func() error {
		got := answers(env.DNS(0).Query("www.feed.test", dns.TypeA))
		if slices.Contains(got, addrs[1]) || !slices.Contains(got, addrs[0]) {
			return fmt.Errorf("www.feed.test A %q", got)
		}
		return nil
	})
	if feed := env.Control.Service.FleetFeed(); feed == nil || !slices.Contains(feed.Down, env.Edge(1).ID()) {
		t.Fatalf("health feed %+v, want edge 1 (%s) down", feed, env.Edge(1).ID())
	}
	if got := env.Edge(0).Status().Applied; got != revBefore {
		t.Fatalf("edge 0 runs %+v, was %+v: the feed, not a config change, must mask the address", got, revBefore)
	}
}

// TestSignedConfigs checks config signatures end to end: an edge that
// trusts a key rejects the unsigned configs of a control plane without
// signing keys, and serves nothing; with the control plane signing with
// that key, it accepts and serves them.
func TestSignedConfigs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trusted := edgeconfig.NewKeys(pub)

	t.Run("unsigned config rejected", func(t *testing.T) {
		env := testenv.Start(t, testenv.Options{TrustedKeys: trusted})
		zone, _ := env.CreateZone("signed.test", nil)
		env.CreateRecord(zone.ID, model.Record{Name: "mail", Type: "A", Content: "192.0.2.25"})
		ed := env.Edge(0)
		env.Eventually("the edge rejects the unsigned configs", func() error {
			if st := ed.Status(); st.Rejected == nil {
				return errors.New("nothing rejected yet")
			}
			return nil
		})
		st := ed.Status()
		if st.Applied.Rev != 0 || !strings.Contains(st.Error, "no signature from a trusted key") {
			t.Fatalf("applied %d, error %q; want nothing applied, a signature error", st.Applied.Rev, st.Error)
		}
		if m := env.DNS(0).Query("mail.signed.test", dns.TypeA); m.Rcode != dns.RcodeRefused {
			t.Fatalf("DNS from the rejecting edge: %s, want REFUSED", dns.RcodeToString[m.Rcode])
		}
		if r := get(t, env.HTTPClient(0), "http://mail.signed.test/"); r.status != http.StatusServiceUnavailable {
			t.Fatalf("HTTP from the rejecting edge: %d, want 503", r.status)
		}
		if code := ready(t, env, 0); code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz %d, want 503", code)
		}
		// The control plane learns of the rejection from the edge's report
		// and stops the rollout: nothing newer is sent until an operator
		// acts.
		env.Eventually("the rollout stops on the rejection", func() error {
			r := env.Do("GET", "/api/v1/config/rollout", nil)
			if !strings.Contains(string(r.Body), "rejected by "+ed.ID()) {
				return fmt.Errorf("rollout state %s", r.Body)
			}
			return nil
		})
	})

	t.Run("signed config accepted", func(t *testing.T) {
		env := testenv.Start(t, testenv.Options{SigningKeys: []ed25519.PrivateKey{priv}, TrustedKeys: trusted})
		zone, _ := env.CreateZone("signed.test", nil)
		_, rev := env.CreateRecord(zone.ID, model.Record{Name: "mail", Type: "A", Content: "192.0.2.25"})
		env.WaitApplied(rev)
		if st := env.Edge(0).Status(); st.Rejected != nil {
			t.Fatalf("rejected %+v: %s", st.Rejected, st.Error)
		}
		if got := answers(env.DNS(0).Query("mail.signed.test", dns.TypeA)); !slices.Equal(got, []string{"192.0.2.25"}) {
			t.Fatalf("DNS: %q", got)
		}
		var ro struct {
			SigningKeys []string `json:"signing_keys"`
		}
		env.Call("GET", "/api/v1/config/rollout", nil, &ro)
		if !slices.Equal(ro.SigningKeys, []string{edgeconfig.KeyID(pub)}) {
			t.Fatalf("signing keys %v, want %s", ro.SigningKeys, edgeconfig.KeyID(pub))
		}
	})
}
