package e2e

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/testenv"
)

// TestFeatureNodes runs the fleet lifecycle through the API: an edge that
// enrolls over HTTP with a join token (testenv's HTTPSync) and a node
// enrolled with a join token this test creates both appear in GET
// /api/v1/nodes, and their addresses join the answers for proxied names
// next to the static platform address; a used-up join token is refused;
// draining a node takes its address out of the answers (the drained edge
// keeps serving), and undraining puts it back.
func TestFeatureNodes(t *testing.T) {
	const edgeAddr, popAddr, static = "203.0.113.10", "203.0.113.20", testenv.EdgeIPv4
	env := testenv.Start(t, testenv.Options{
		HTTPSync: true,
		Edge: func(_ int, c *assemble.EdgeConfig) {
			c.Addrs = []string{edgeAddr}
			c.Labels = map[string]string{"region": "eu-west", "rack": "r1"}
		},
	})
	origin := env.Origin(text("ok"))
	webSite(t, env, "nodes.test", nil, origin)
	ns := env.DNS(0)
	resolve := func() []string {
		m := ns.Query("www.nodes.test", dns.TypeA)
		if m.Rcode != dns.RcodeSuccess {
			t.Fatalf("www.nodes.test A: rcode %s", dns.RcodeToString[m.Rcode])
		}
		a := answers(m)
		slices.Sort(a)
		return a
	}
	waitAnswers := func(what string, want ...string) {
		t.Helper()
		slices.Sort(want)
		env.Eventually(what, func() error {
			if got := resolve(); !slices.Equal(got, want) {
				return fmt.Errorf("answers %v, want %v", got, want)
			}
			return nil
		})
	}
	type node struct {
		ID     string            `json:"id"`
		Name   string            `json:"name"`
		Region string            `json:"region"`
		Labels map[string]string `json:"labels"`
		Addrs  []string          `json:"addrs"`
		State  model.NodeState   `json:"state"`
	}
	nodes := func() map[string]node {
		var list struct {
			Items []node `json:"items"`
		}
		r := env.Do("GET", "/api/v1/nodes", nil)
		if r.Status != http.StatusOK || strings.Contains(string(r.Body), "token_sha256") {
			t.Fatalf("GET nodes: %d %s", r.Status, clipBody(string(r.Body)))
		}
		r.Decode(t, &list)
		out := map[string]node{}
		for _, n := range list.Items {
			out[n.Name] = n
		}
		return out
	}

	// The HTTPSync edge enrolled with its address and labels.
	e0, ok := nodes()["edge-0"]
	if !ok || e0.State != model.NodeActive || !slices.Equal(e0.Addrs, []string{edgeAddr}) || e0.Region != "eu-west" || e0.Labels["rack"] != "r1" {
		t.Fatalf("enrolled edge: %+v (found %v)", e0, ok)
	}
	waitAnswers("the enrolled edge's address in the answers", static, edgeAddr)
	expectOrigin(t, "the enrolled edge serves", send(t, env.HTTPClient(0), visit{url: "http://www.nodes.test/"}), "ok")

	// A join token created through the API enrolls one more node.
	var jt struct {
		Token     string          `json:"token"`
		JoinToken model.JoinToken `json:"join_token"`
	}
	env.Call("POST", "/api/v1/join_tokens", map[string]any{"description": "pop b", "ttl": "10m", "max_uses": 1,
		"defaults": map[string]any{"labels": map[string]string{"tier": "edge"}}}, &jt)
	if !strings.HasPrefix(jt.Token, "jt_") || jt.JoinToken.ID == "" {
		t.Fatalf("join token: %q / %+v", clipBody(jt.Token), jt.JoinToken)
	}
	if r := env.Do("GET", "/api/v1/join_tokens", nil); r.Status != http.StatusOK || strings.Contains(string(r.Body), jt.Token) {
		t.Errorf("GET join tokens: %d; the plaintext token is listed: %v", r.Status, strings.Contains(string(r.Body), jt.Token))
	}
	ctx := context.Background()
	req := configsync.EnrollRequest{JoinToken: jt.Token, Name: "pop-b", Region: "us-east", Addrs: []string{popAddr}, Version: "feature-test"}
	ident, err := configsync.Enroll(ctx, nil, env.URL, req)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if ident.NodeID == "" || ident.Token == "" {
		t.Fatalf("enroll: node %q, a token: %v", ident.NodeID, ident.Token != "")
	}
	// The token's one use is spent: another node, with an address of its
	// own, is refused (401), not turned away for a conflict.
	req.Name, req.Addrs = "pop-c", []string{"203.0.113.30"}
	var se *configsync.StatusError
	if _, err := configsync.Enroll(ctx, nil, env.URL, req); !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
		t.Errorf("enroll with a used-up join token: %v; want a 401 refusal", err)
	}
	pb, ok := nodes()["pop-b"]
	if !ok || pb.ID != ident.NodeID || pb.State != model.NodeActive || !slices.Equal(pb.Addrs, []string{popAddr}) || pb.Labels["tier"] != "edge" {
		t.Fatalf("enrolled node: %+v (found %v)", pb, ok)
	}
	if _, ok := nodes()["pop-c"]; ok {
		t.Error("pop-c is listed")
	}
	waitAnswers("the new node's address in the answers", static, edgeAddr, popAddr)

	// Draining takes a node's address out of the answers; the drained
	// edge still serves what reaches it.
	drain := func(id, op string, want model.NodeState) {
		t.Helper()
		var n node
		rev := env.Call("POST", "/api/v1/nodes/"+id+"/"+op, nil, &n)
		if rev == 0 || n.State != want {
			t.Fatalf("%s %s: rev %d state %s", op, id, rev, n.State)
		}
		env.WaitApplied(rev)
	}
	drain(e0.ID, "drain", model.NodeDraining)
	if got := resolve(); !slices.Equal(got, []string{static, popAddr}) {
		t.Errorf("after draining edge-0: answers %v", got)
	}
	expectOrigin(t, "the draining edge serves", send(t, env.HTTPClient(0), visit{url: "http://www.nodes.test/"}), "ok")
	if n := nodes()["edge-0"]; n.State != model.NodeDraining {
		t.Errorf("edge-0 state %s, want draining", n.State)
	}
	drain(pb.ID, "drain", model.NodeDraining)
	if got := resolve(); !slices.Equal(got, []string{static}) {
		t.Errorf("after draining both nodes: answers %v, want the static address", got)
	}
	drain(e0.ID, "undrain", model.NodeActive)
	if got := resolve(); !slices.Equal(got, []string{static, edgeAddr}) {
		t.Errorf("after undraining edge-0: answers %v", got)
	}
}
