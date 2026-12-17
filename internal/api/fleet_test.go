package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/fleet"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// testClock is a manually advanced clock shared by the Service and the Hub.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fleetEnv struct {
	*apiEnv
	clk *testClock
}

// newFleetAPI starts a control plane in per-node authentication mode (the
// Hub's Authorize hook calls the Service, wired as documented in
// control/fleet.go) behind the API on 127.0.0.1. The Service and Hub share
// a manual clock; the fleet loop ticks every 10ms of real time. Platform
// edge addresses are empty, so steering inputs come from nodes only.
func newFleetAPI(t *testing.T, mod ...func(*control.Options)) *fleetEnv {
	t.Helper()
	clk := &testClock{t: time.Now().UTC().Truncate(time.Second)}
	st := store.NewMemory()
	var svc *control.Service
	hub := configsync.NewHub(configsync.HubOptions{
		Logger:    quietLogger(),
		Now:       clk.Now,
		Authorize: func(token, edgeID string) bool { return svc.Authorize(token, edgeID) },
		Cohort:    func(edgeID string) (string, bool) { return svc.NodeCohort(edgeID) },
	})
	o := control.Options{
		Store: st,
		Hub:   hub,
		Platform: compile.Platform{
			Nameservers: []compile.Nameserver{
				{Host: "ns1.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.53")}},
				{Host: "ns2.platform.test", Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.54")}},
			},
			Zone: "platform.test",
		},
		FeedInterval: 10 * time.Millisecond,
		Logger:       quietLogger(),
		Now:          clk.Now,
	}
	for _, m := range mod {
		m(&o)
	}
	var err error
	svc, err = control.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = svc.Run(ctx)
	}()
	srv := httptest.NewServer(New(Options{Service: svc, Hub: hub, Tokens: []string{testToken}, Logger: quietLogger()}))
	t.Cleanup(func() {
		srv.Close()
		cancel()
		<-done
		st.Close()
	})
	return &fleetEnv{apiEnv: &apiEnv{srv: srv, svc: svc, hub: hub, store: st}, clk: clk}
}

// waitFirstFeed advances the clock until the fleet loop's start grace
// period (LiveWindow) is over and it has published a feed.
func (e *fleetEnv) waitFirstFeed(t *testing.T) *configsync.Feed {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if f := e.hub.CurrentFeed(); f != nil {
			return f
		}
		if time.Now().After(deadline) {
			t.Fatal("no feed was published")
		}
		e.clk.Advance(10 * time.Second)
		time.Sleep(5 * time.Millisecond)
	}
}

// joinToken creates a join token through the API and returns its plaintext.
func (e *fleetEnv) joinToken(t *testing.T, body any) (string, *model.JoinToken) {
	t.Helper()
	r := e.do(t, "POST", "/api/v1/join_tokens", body).write(t, http.StatusCreated)
	var out struct {
		Token     string           `json:"token"`
		JoinToken *model.JoinToken `json:"join_token"`
	}
	r.decode(t, &out)
	if out.Token == "" || out.JoinToken == nil {
		t.Fatalf("create join token: %s", r.body)
	}
	return out.Token, out.JoinToken
}

// enroll enrolls a node through POST /edge/v1/enroll with the client.
func (e *fleetEnv) enroll(t *testing.T, name string, addrs ...string) *configsync.Identity {
	t.Helper()
	plain, _ := e.joinToken(t, map[string]any{})
	id, err := configsync.Enroll(context.Background(), e.srv.Client(), e.srv.URL,
		configsync.EnrollRequest{JoinToken: plain, Name: name, Addrs: addrs})
	if err != nil {
		t.Fatalf("Enroll(%s): %v", name, err)
	}
	return id
}

// source returns an HTTPSource that polls as the node of id.
func (e *fleetEnv) source(t *testing.T, id *configsync.Identity) *configsync.HTTPSource {
	t.Helper()
	src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{
		BaseURL: e.srv.URL, EdgeID: id.NodeID, Token: id.Token, Client: e.srv.Client(), Wait: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// poll sends one raw config poll as edgeID with the bearer token (none if
// empty) and returns the status code.
func (e *fleetEnv) poll(t *testing.T, edgeID, token string) int {
	t.Helper()
	auth := ""
	if token != "" {
		auth = "Bearer " + token
	}
	body := fmt.Sprintf(`{"edge_id":%q,"have":{"epoch":"","rev":0},"wait_ms":0}`, edgeID)
	return e.doAuth(t, auth, "POST", configsync.PollPath, body).status
}

// waitConfig waits until the Hub serves revision rev or later.
func (e *fleetEnv) waitConfig(t *testing.T, rev uint64) *edgeconfig.Config {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if cfg := e.hub.Current(); cfg != nil && cfg.Rev >= rev {
			return cfg
		}
		if time.Now().After(deadline) {
			t.Fatalf("revision %d was not published", rev)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func edgeIPs(cfg *edgeconfig.Config) []string {
	out := []string{}
	for _, a := range cfg.Platform.EdgeAddrs {
		out = append(out, a.IP)
	}
	return out
}

// statusCode returns the HTTP status of an Enroll or Rotate client error.
func statusCode(err error) int {
	var se *configsync.StatusError
	if errors.As(err, &se) {
		return se.StatusCode
	}
	return 0
}

func TestFleetEnrollmentEndToEnd(t *testing.T) {
	ctx := context.Background()
	e := newFleetAPI(t)

	plain, jt := e.joinToken(t, map[string]any{
		"description": "rack 7", "ttl": "30m", "max_uses": 2,
		"defaults": map[string]any{"region": "eu-west", "cohort": "canary", "labels": map[string]string{"rack": "r7"}},
	})
	if !strings.HasPrefix(plain, jt.ID+".") || jt.MaxUses != 2 || jt.Defaults.Cohort != "canary" ||
		!jt.ExpiresAt.Equal(e.clk.Now().Add(30*time.Minute)) {
		t.Fatalf("join token %q = %+v", plain, jt)
	}

	// The edge enrolls with the client library and persists its identity.
	id, err := configsync.Enroll(ctx, e.srv.Client(), e.srv.URL, configsync.EnrollRequest{
		JoinToken: plain, Name: "edge-1", Provider: "hetzner", Addrs: []string{"192.0.2.1", "2001:db8::1"}, Version: "v1.0.0",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !strings.HasPrefix(id.NodeID, "nd_") || id.Token == "" || !id.ExpiresAt.Equal(e.clk.Now().Add(30*24*time.Hour)) {
		t.Fatalf("identity = %+v", id)
	}
	path := filepath.Join(t.TempDir(), "identity.json")
	if err := configsync.SaveIdentity(path, id); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity file mode = %v, %v", fi.Mode(), err)
	}
	loaded, err := configsync.LoadIdentity(path)
	if err != nil || loaded.NodeID != id.NodeID || loaded.Token != id.Token || !loaded.ExpiresAt.Equal(id.ExpiresAt) {
		t.Fatalf("LoadIdentity = %+v, %v", loaded, err)
	}

	// The node is registered with the token's defaults, without secrets.
	r := e.do(t, "GET", "/api/v1/nodes/"+id.NodeID, nil).want(t, http.StatusOK)
	if strings.Contains(string(r.body), "token_sha256") || strings.Contains(string(r.body), id.Token) {
		t.Fatalf("node view leaks the token: %s", r.body)
	}
	var v control.NodeView
	r.decode(t, &v)
	if v.Name != "edge-1" || v.Region != "eu-west" || v.Provider != "hetzner" || v.Cohort != "canary" ||
		v.Labels["rack"] != "r7" || v.State != model.NodeActive || v.AgentVersion != "v1.0.0" || v.Observed != nil {
		t.Fatalf("node = %+v", v)
	}
	if r.header.Get("ETag") != etag(v.Version) {
		t.Fatalf("ETag = %q, want %s", r.header.Get("ETag"), etag(v.Version))
	}
	var tokens []*model.JoinToken
	tokens = decodeList[*model.JoinToken](t, e.do(t, "GET", "/api/v1/join_tokens", nil).want(t, http.StatusOK))
	if len(tokens) != 1 || tokens[0].Uses != 1 || tokens[0].SecretSHA256 != "" {
		t.Fatalf("join tokens = %+v", tokens)
	}

	// With the loaded identity the edge polls (per-node auth) and gets a
	// config that steers to its own addresses.
	src := e.source(t, loaded)
	var cfg *edgeconfig.Config
	pollCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for have := (configsync.Version{}); ; {
		cfg, err = src.Next(pollCtx, have)
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if reflect.DeepEqual(edgeIPs(cfg), []string{"192.0.2.1", "2001:db8::1"}) {
			break
		}
		have = configsync.Of(cfg)
	}
	if a := cfg.Platform.EdgeAddrs[0]; a.NodeID != id.NodeID || a.Region != "eu-west" || a.Weight != 1 {
		t.Fatalf("edge addr = %+v", a)
	}
	// Its reports, piggybacked on the next poll, reach the node view.
	if err := src.Report(ctx, configsync.Status{Applied: configsync.Of(cfg), Alarms: []string{"stale"}}); err != nil {
		t.Fatal(err)
	}
	shortCtx, cancelShort := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelShort()
	if _, err := src.Next(shortCtx, configsync.Of(cfg)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Next without a newer config = %v, want the deadline", err) // only 204s until then
	}
	e.do(t, "GET", "/api/v1/nodes/"+id.NodeID, nil).want(t, http.StatusOK).decode(t, &v)
	if v.Observed == nil || !v.Observed.Live || v.Observed.Applied.Rev != cfg.Rev || !reflect.DeepEqual(v.Observed.Alarms, []string{"stale"}) {
		t.Fatalf("observed = %+v", v.Observed)
	}

	// Rotation: the new token works; the old one works until the new one
	// is first used (the answer might have been lost), then never again.
	next, err := configsync.Rotate(ctx, e.srv.Client(), e.srv.URL, *loaded)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if next.NodeID != id.NodeID || next.Token == id.Token {
		t.Fatalf("rotated identity = %+v", next)
	}
	if got := e.poll(t, id.NodeID, id.Token); got != http.StatusOK {
		t.Fatalf("poll with the old token before the new one was used = %d, want 200", got)
	}
	if got := e.poll(t, id.NodeID, next.Token); got != http.StatusOK {
		t.Fatalf("poll with the new token = %d, want 200", got)
	}
	if got := e.poll(t, id.NodeID, id.Token); got != http.StatusUnauthorized {
		t.Fatalf("poll with the old token after the new one was used = %d, want 401", got)
	}
	if _, err := configsync.Rotate(ctx, e.srv.Client(), e.srv.URL, *loaded); statusCode(err) != http.StatusUnauthorized {
		t.Fatalf("rotating with the old token = %v, want 401", err)
	}
	src.SetToken(next.Token)
	if _, err := src.Next(pollCtx, configsync.Version{}); err != nil {
		t.Fatalf("Next after SetToken: %v", err)
	}
}

func TestFleetEnrollRefusals(t *testing.T) {
	ctx := context.Background()
	e := newFleetAPI(t)
	// Every attempt below comes from 127.0.0.1; spacing them 6s apart on
	// the manual clock keeps them under the per-address rate limit.
	enroll := func(token, name string, addrs ...string) (*configsync.Identity, error) {
		e.clk.Advance(6 * time.Second)
		return configsync.Enroll(ctx, e.srv.Client(), e.srv.URL, configsync.EnrollRequest{JoinToken: token, Name: name, Addrs: addrs})
	}

	once, _ := e.joinToken(t, map[string]any{"max_uses": 1})
	if _, err := enroll(once, "first", "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	short, _ := e.joinToken(t, map[string]any{"ttl": "1m"})
	twice, twiceJT := e.joinToken(t, map[string]any{"max_uses": 2})

	// Name taken, invalid input: reported to holders of a valid token
	// (409, 422), without consuming a use.
	if _, err := enroll(twice, "first"); statusCode(err) != http.StatusConflict {
		t.Fatalf("taken name = %v, want 409", err)
	}
	if _, err := enroll(twice, "Bad Name!"); statusCode(err) != http.StatusUnprocessableEntity {
		t.Fatalf("invalid name = %v, want 422", err)
	}
	if _, err := enroll(twice, "dup-addr", "192.0.2.1"); statusCode(err) != http.StatusUnprocessableEntity {
		t.Fatalf("address of another node = %v, want 422", err)
	}
	var got model.JoinToken
	e.do(t, "GET", "/api/v1/join_tokens/"+twiceJT.ID, nil).want(t, http.StatusOK).decode(t, &got)
	if got.Uses != 0 {
		t.Fatalf("refused enrollments consumed %d uses", got.Uses)
	}
	if _, err := enroll(twice, "second"); err != nil {
		t.Fatal(err)
	}
	if _, err := enroll(twice, "third"); err != nil {
		t.Fatal(err)
	}

	// Every refusal of the token itself is the same 401.
	e.clk.Advance(time.Minute) // "short" (1m TTL) has now expired
	var msg string
	for _, tc := range []struct{ name, token string }{
		{"reused", once},
		{"used up", twice},
		{"expired", short}, // 1m TTL; the clock has advanced well past it
		{"unknown", "jt_aaaaaaaaaaaaaaaaaaaa.c2VjcmV0"},
		{"malformed", "not-a-token"},
		{"wrong secret", strings.SplitN(once, ".", 2)[0] + ".wrong"},
	} {
		_, err := enroll(tc.token, "n-"+strings.ReplaceAll(tc.name, " ", "-"))
		var se *configsync.StatusError
		if !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: err = %v, want 401", tc.name, err)
		}
		if msg == "" {
			msg = se.Message
		} else if se.Message != msg {
			t.Fatalf("%s: message %q differs from %q: the endpoint would be an oracle", tc.name, se.Message, msg)
		}
	}

	// Malformed requests.
	e.doAuth(t, "", "POST", configsync.EnrollPath, `{"join_token":`).want(t, http.StatusBadRequest)
	e.doAuth(t, "", "POST", configsync.EnrollPath, `{} {}`).want(t, http.StatusBadRequest)
	e.doAuth(t, "", "POST", configsync.EnrollPath, strings.Repeat(" ", configsync.MaxEnrollBody+1)).want(t, http.StatusRequestEntityTooLarge)
	r := e.doAuth(t, "", "GET", configsync.EnrollPath, nil).want(t, http.StatusMethodNotAllowed)
	if r.header.Get("Allow") != "POST" || r.errCode(t) != "method_not_allowed" {
		t.Fatalf("405 response: %v %s", r.header, r.body)
	}
	// Unknown fields are ignored, for newer edges.
	e.clk.Advance(6 * time.Second)
	fresh, _ := e.joinToken(t, map[string]any{})
	e.doAuth(t, "", "POST", configsync.EnrollPath, fmt.Sprintf(`{"join_token":%q,"name":"newer","future_field":1}`, fresh)).
		want(t, http.StatusCreated)
}

func TestFleetEnrollRateLimit(t *testing.T) {
	e := newFleetAPI(t)
	body := `{"join_token":"jt_x.bad","name":"n"}`
	for i := range 10 {
		if r := e.doAuth(t, "", "POST", configsync.EnrollPath, body); r.status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status %d, want 401", i, r.status)
		}
	}
	r := e.doAuth(t, "", "POST", configsync.EnrollPath, body).want(t, http.StatusTooManyRequests)
	if r.header.Get("Retry-After") == "" || r.errCode(t) != "rate_limited" {
		t.Fatalf("429 response: %v %s", r.header, r.body)
	}
	// Even a valid token waits: the limit is checked first.
	plain, _ := e.joinToken(t, map[string]any{})
	if _, err := configsync.Enroll(context.Background(), e.srv.Client(), e.srv.URL,
		configsync.EnrollRequest{JoinToken: plain, Name: "n"}); statusCode(err) != http.StatusTooManyRequests {
		t.Fatalf("valid token while limited = %v, want 429", err)
	}
	e.clk.Advance(time.Minute)
	if _, err := configsync.Enroll(context.Background(), e.srv.Client(), e.srv.URL,
		configsync.EnrollRequest{JoinToken: plain, Name: "n"}); err != nil {
		t.Fatalf("after the window: %v", err)
	}
}

func TestFleetPerNodeAuth(t *testing.T) {
	e := newFleetAPI(t, func(o *control.Options) { o.NodeTokenTTL = time.Hour })
	a := e.enroll(t, "edge-a", "192.0.2.1")
	b := e.enroll(t, "edge-b", "192.0.2.2")
	e.waitConfig(t, 1)

	tests := []struct {
		name   string
		edgeID string
		token  string
		want   int
	}{
		{"right token", a.NodeID, a.Token, http.StatusOK},
		{"no token", a.NodeID, "", http.StatusUnauthorized},
		{"wrong token", a.NodeID, "wrong", http.StatusUnauthorized},
		{"another node's token", a.NodeID, b.Token, http.StatusUnauthorized},
		{"wrong edge_id", b.NodeID, a.Token, http.StatusUnauthorized},
		{"unknown edge_id", "nd_unknown", a.Token, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.poll(t, tt.edgeID, tt.token); got != tt.want {
				t.Fatalf("poll = %d, want %d", got, tt.want)
			}
		})
	}
	// The feed endpoint authenticates the same way.
	feedBody := func(id string) string { return fmt.Sprintf(`{"edge_id":%q,"have":{},"wait_ms":0}`, id) }
	e.waitFirstFeed(t)
	e.doAuth(t, "Bearer "+a.Token, "POST", configsync.FeedPath, feedBody(a.NodeID)).want(t, http.StatusOK)
	e.doAuth(t, "Bearer "+a.Token, "POST", configsync.FeedPath, feedBody(b.NodeID)).want(t, http.StatusUnauthorized)
	// The admin token is not an edge credential.
	e.doAuth(t, "Bearer "+testToken, "POST", configsync.PollPath, feedBody(a.NodeID)).want(t, http.StatusUnauthorized)

	// Disabled: refused at once, and re-enabling does not revive the token.
	e.do(t, "PATCH", "/api/v1/nodes/"+b.NodeID, `{"state":"disabled"}`).write(t, http.StatusOK)
	if got := e.poll(t, b.NodeID, b.Token); got != http.StatusUnauthorized {
		t.Fatalf("disabled node poll = %d", got)
	}
	e.do(t, "PATCH", "/api/v1/nodes/"+b.NodeID, `{"state":"active"}`).write(t, http.StatusOK)
	if got := e.poll(t, b.NodeID, b.Token); got != http.StatusUnauthorized {
		t.Fatalf("re-enabled node with its revoked token = %d", got)
	}
	var fresh configsync.Identity
	e.do(t, "POST", "/api/v1/nodes/"+b.NodeID+"/rotate_token", nil).write(t, http.StatusOK).decode(t, &fresh)
	if fresh.NodeID != b.NodeID || fresh.Token == "" || fresh.ExpiresAt.IsZero() {
		t.Fatalf("rotate_token = %+v", fresh)
	}
	if got := e.poll(t, b.NodeID, fresh.Token); got != http.StatusOK {
		t.Fatalf("re-provisioned node poll = %d", got)
	}

	// Expired: refused; rotation needs an unexpired token.
	e.clk.Advance(time.Hour)
	if got := e.poll(t, a.NodeID, a.Token); got != http.StatusUnauthorized {
		t.Fatalf("expired token poll = %d", got)
	}
	if _, err := configsync.Rotate(context.Background(), e.srv.Client(), e.srv.URL, *a); statusCode(err) != http.StatusUnauthorized {
		t.Fatalf("rotate with an expired token = %v", err)
	}

	// Deleted: refused.
	e.do(t, "DELETE", "/api/v1/nodes/"+b.NodeID, nil).write(t, http.StatusNoContent)
	if got := e.poll(t, b.NodeID, fresh.Token); got != http.StatusUnauthorized {
		t.Fatalf("deleted node poll = %d", got)
	}
}

func TestFleetRotateEndpoint(t *testing.T) {
	e := newFleetAPI(t)
	id := e.enroll(t, "edge-1")
	body := fmt.Sprintf(`{"edge_id":%q}`, id.NodeID)

	r := e.doAuth(t, "", "POST", configsync.RotatePath, body).want(t, http.StatusUnauthorized)
	if r.header.Get("WWW-Authenticate") == "" || r.errCode(t) != "unauthorized" {
		t.Fatalf("401 response: %v %s", r.header, r.body)
	}
	e.doAuth(t, "Basic "+id.Token, "POST", configsync.RotatePath, body).want(t, http.StatusUnauthorized)
	e.doAuth(t, "Bearer wrong", "POST", configsync.RotatePath, body).want(t, http.StatusUnauthorized)
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, `{"edge_id":"nd_other"}`).want(t, http.StatusUnauthorized)
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, `{"edge_id":`).want(t, http.StatusBadRequest)
	e.doAuth(t, "Bearer "+id.Token, "GET", configsync.RotatePath, nil).want(t, http.StatusMethodNotAllowed)

	var next configsync.Identity
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, body).want(t, http.StatusOK).decode(t, &next)
	if next.NodeID != id.NodeID || next.Token == id.Token {
		t.Fatalf("identity = %+v", next)
	}
	// The answer may have been lost: until the new token is used, the
	// previous one retries the rotation and gets the same identity.
	var again configsync.Identity
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, body).want(t, http.StatusOK).decode(t, &again)
	if again.Token != next.Token || !again.IssuedAt.Equal(next.IssuedAt) || !again.ExpiresAt.Equal(next.ExpiresAt) {
		t.Fatalf("retried rotation = %+v, want %+v", again, next)
	}
	e.waitConfig(t, 1) // a poll answers 204 until there is a config to serve
	if got := e.poll(t, id.NodeID, next.Token); got != http.StatusOK {
		t.Fatalf("poll with the new token = %d", got)
	}
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, body).want(t, http.StatusUnauthorized)
	if got := e.poll(t, id.NodeID, id.Token); got != http.StatusUnauthorized {
		t.Fatalf("poll with the previous token after the new one was used = %d", got)
	}
}

// TestFleetRotateRequestID: a rotation sent with a request_id is retried
// with the previous token only with the same request_id; without it, or
// with another, the retry is 401 and the node's own retry still works.
// An oversized request_id is 422.
func TestFleetRotateRequestID(t *testing.T) {
	e := newFleetAPI(t)
	id := e.enroll(t, "edge-1")
	withID := fmt.Sprintf(`{"edge_id":%q,"request_id":"rid-of-the-node"}`, id.NodeID)
	var next configsync.Identity
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, withID).want(t, http.StatusOK).decode(t, &next)
	for _, body := range []string{
		fmt.Sprintf(`{"edge_id":%q}`, id.NodeID),
		fmt.Sprintf(`{"edge_id":%q,"request_id":"another"}`, id.NodeID),
	} {
		r := e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, body).want(t, http.StatusUnauthorized)
		if strings.Contains(string(r.body), next.Token) {
			t.Fatalf("a refused retry leaks the new token: %s", r.body)
		}
	}
	var again configsync.Identity
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.RotatePath, withID).want(t, http.StatusOK).decode(t, &again)
	if again.Token != next.Token || !again.ExpiresAt.Equal(next.ExpiresAt) {
		t.Fatalf("retry with the request_id = %+v, want %+v", again, next)
	}
	long := fmt.Sprintf(`{"edge_id":%q,"request_id":%q}`, id.NodeID, strings.Repeat("r", configsync.MaxRequestIDLen+1))
	e.doAuth(t, "Bearer "+next.Token, "POST", configsync.RotatePath, long).want(t, http.StatusUnprocessableEntity)
}

func TestFleetJoinTokensAPI(t *testing.T) {
	e := newFleetAPI(t)
	r := e.do(t, "POST", "/api/v1/join_tokens", map[string]any{"description": "a"}).write(t, http.StatusCreated)
	var out struct {
		Token     string          `json:"token"`
		JoinToken model.JoinToken `json:"join_token"`
	}
	r.decode(t, &out)
	jt := out.JoinToken
	if r.header.Get("Location") != "/api/v1/join_tokens/"+jt.ID || r.header.Get("ETag") != etag(jt.Version) ||
		r.header.Get("Cache-Control") != "no-store" || strings.Contains(string(r.body), "secret_sha256") {
		t.Fatalf("create response: %v %s", r.header, r.body)
	}
	if jt.MaxUses != 1 || !jt.ExpiresAt.Equal(e.clk.Now().Add(time.Hour)) {
		t.Fatalf("defaults not applied: %+v", jt)
	}

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"ttl too long", `{"ttl":"169h"}`, http.StatusUnprocessableEntity},
		{"bad ttl", `{"ttl":"soon"}`, http.StatusBadRequest},
		{"too many uses", `{"max_uses":1001}`, http.StatusUnprocessableEntity},
		{"bad defaults", `{"defaults":{"cohort":"beta"}}`, http.StatusUnprocessableEntity},
		{"unknown field", `{"uses":3}`, http.StatusBadRequest},
		{"empty body", ``, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.do(t, "POST", "/api/v1/join_tokens", tc.body).want(t, tc.want)
		})
	}

	r = e.do(t, "GET", "/api/v1/join_tokens", nil).want(t, http.StatusOK)
	if strings.Contains(string(r.body), "secret_sha256") || strings.Contains(string(r.body), strings.SplitN(out.Token, ".", 2)[1]) {
		t.Fatalf("list leaks the secret: %s", r.body)
	}
	if items := decodeList[model.JoinToken](t, r); len(items) != 1 || items[0].ID != jt.ID {
		t.Fatalf("items = %+v", items)
	}
	e.do(t, "DELETE", "/api/v1/join_tokens/"+jt.ID, nil, "If-Match", etag(jt.Version+1)).want(t, http.StatusPreconditionFailed)
	e.do(t, "DELETE", "/api/v1/join_tokens/"+jt.ID, nil, "If-Match", etag(jt.Version)).write(t, http.StatusNoContent)
	e.do(t, "GET", "/api/v1/join_tokens/"+jt.ID, nil).want(t, http.StatusNotFound)
	e.do(t, "DELETE", "/api/v1/join_tokens/"+jt.ID, nil).want(t, http.StatusNotFound)
	// A revoked token cannot enroll.
	if _, err := configsync.Enroll(context.Background(), e.srv.Client(), e.srv.URL,
		configsync.EnrollRequest{JoinToken: out.Token, Name: "n"}); statusCode(err) != http.StatusUnauthorized {
		t.Fatalf("enroll with a deleted token = %v", err)
	}
	// Admin endpoints need the admin token.
	e.doAuth(t, "", "GET", "/api/v1/join_tokens", nil).want(t, http.StatusUnauthorized)
	e.doAuth(t, "", "GET", "/api/v1/nodes", nil).want(t, http.StatusUnauthorized)
}

func TestFleetNodesAndDrain(t *testing.T) {
	e := newFleetAPI(t)
	a := e.enroll(t, "edge-a", "192.0.2.1", "2001:db8::1")
	b := e.enroll(t, "edge-b", "192.0.2.2", "2001:db8::2")

	nodes := decodeList[control.NodeView](t, e.do(t, "GET", "/api/v1/nodes", nil).want(t, http.StatusOK))
	if len(nodes) != 2 {
		t.Fatalf("nodes = %+v", nodes)
	}
	var v control.NodeView
	e.do(t, "GET", "/api/v1/nodes/"+a.NodeID, nil).want(t, http.StatusOK).decode(t, &v)

	// PATCH: If-Match, partial update, strict body, validation.
	e.do(t, "PATCH", "/api/v1/nodes/"+a.NodeID, `{"weight":5}`, "If-Match", etag(v.Version+1)).want(t, http.StatusPreconditionFailed)
	r := e.do(t, "PATCH", "/api/v1/nodes/"+a.NodeID, `{"weight":5,"labels":{"rack":"r1"},"region":"EU"}`, "If-Match", etag(v.Version)).
		write(t, http.StatusOK)
	var up control.NodeView
	r.decode(t, &up)
	if up.Weight != 5 || up.Labels["rack"] != "r1" || up.Region != "eu" || up.Name != "edge-a" ||
		up.Version != v.Version+1 || r.header.Get("ETag") != etag(up.Version) {
		t.Fatalf("patched node = %+v", up)
	}
	e.do(t, "PATCH", "/api/v1/nodes/"+a.NodeID, `{"name":"x"}`).want(t, http.StatusBadRequest)
	if code := e.do(t, "PATCH", "/api/v1/nodes/"+a.NodeID, `{"state":"bogus"}`).want(t, http.StatusUnprocessableEntity).errCode(t); code != "validation_failed" {
		t.Fatalf("code = %s", code)
	}
	e.do(t, "PATCH", "/api/v1/nodes/"+a.NodeID, `{"addrs":["192.0.2.2"]}`).want(t, http.StatusUnprocessableEntity)
	e.do(t, "PATCH", "/api/v1/nodes/nd_missing", `{}`).want(t, http.StatusNotFound)
	e.do(t, "GET", "/api/v1/nodes/"+a.NodeID+"/drain", nil).want(t, http.StatusMethodNotAllowed)

	cfg := e.waitConfig(t, r.rev(t))
	if got := edgeIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}) {
		t.Fatalf("edge addrs = %v", got)
	}
	if cfg.Platform.EdgeAddrs[0].Weight != 5 || cfg.Platform.EdgeAddrs[0].Region != "eu" {
		t.Fatalf("steering input = %+v", cfg.Platform.EdgeAddrs[0])
	}

	// Drain b: its addresses leave the next config.
	r = e.do(t, "POST", "/api/v1/nodes/"+b.NodeID+"/drain", nil).write(t, http.StatusOK)
	r.decode(t, &v)
	if v.State != model.NodeDraining {
		t.Fatalf("state = %s", v.State)
	}
	cfg = e.waitConfig(t, r.rev(t))
	if got := edgeIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("after drain: edge addrs = %v", got)
	}

	// Drain a too: the set is never emptied; a warning says why.
	r = e.do(t, "POST", "/api/v1/nodes/"+a.NodeID+"/drain", nil).write(t, http.StatusOK)
	cfg = e.waitConfig(t, r.rev(t))
	if got := edgeIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}) {
		t.Fatalf("all draining: edge addrs = %v", got)
	}
	// Without signing keys the unsigned_config warning shows at all times
	// (signing.go); the drain warning is the other one.
	configStatus := func() (st control.ConfigStatus) {
		e.do(t, "GET", "/api/v1/config/status", nil).want(t, http.StatusOK).decode(t, &st)
		all := slices.Clone(st.Warnings)
		st.Warnings = slices.DeleteFunc(st.Warnings, func(w string) bool { return strings.HasSuffix(w, "(unsigned_config)") })
		if len(st.Warnings) != len(all)-1 {
			t.Fatalf("warnings %q, want exactly one unsigned_config warning among them", all)
		}
		return st
	}
	if st := configStatus(); len(st.Warnings) != 1 || !strings.Contains(st.Warnings[0], "draining") {
		t.Fatalf("warnings = %v", st.Warnings)
	}

	// Undrain a: back to a only, warning cleared.
	e.do(t, "POST", "/api/v1/nodes/"+a.NodeID+"/undrain", nil, "If-Match", etag(999)).want(t, http.StatusPreconditionFailed)
	r = e.do(t, "POST", "/api/v1/nodes/"+a.NodeID+"/undrain", nil).write(t, http.StatusOK)
	cfg = e.waitConfig(t, r.rev(t))
	if got := edgeIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("after undrain: edge addrs = %v", got)
	}
	if st := configStatus(); len(st.Warnings) != 0 {
		t.Fatalf("warnings = %v", st.Warnings)
	}

	// Disabled b: always excluded, even when nothing else is left; drain
	// and undrain refuse it.
	r = e.do(t, "PATCH", "/api/v1/nodes/"+b.NodeID, `{"state":"disabled"}`).write(t, http.StatusOK)
	e.do(t, "POST", "/api/v1/nodes/"+b.NodeID+"/drain", nil).want(t, http.StatusUnprocessableEntity)
	e.do(t, "POST", "/api/v1/nodes/"+b.NodeID+"/undrain", nil).want(t, http.StatusUnprocessableEntity)
	r = e.do(t, "POST", "/api/v1/nodes/"+a.NodeID+"/drain", nil).write(t, http.StatusOK)
	cfg = e.waitConfig(t, r.rev(t))
	if got := edgeIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("disabled b, draining a: edge addrs = %v", got)
	}

	// Delete with If-Match.
	e.do(t, "GET", "/api/v1/nodes/"+b.NodeID, nil).want(t, http.StatusOK).decode(t, &v)
	e.do(t, "DELETE", "/api/v1/nodes/"+b.NodeID, nil, "If-Match", etag(v.Version+1)).want(t, http.StatusPreconditionFailed)
	e.do(t, "DELETE", "/api/v1/nodes/"+b.NodeID, nil, "If-Match", etag(v.Version)).write(t, http.StatusNoContent)
	e.do(t, "GET", "/api/v1/nodes/"+b.NodeID, nil).want(t, http.StatusNotFound)
	e.do(t, "POST", "/api/v1/nodes/"+b.NodeID+"/rotate_token", nil).want(t, http.StatusNotFound)
}

func TestFleetFeedAPI(t *testing.T) {
	ctx := context.Background()
	e := newFleetAPI(t)

	// Nothing is published during the start grace period; then the fleet
	// loop publishes a feed and the admin endpoint shows it.
	e.do(t, "GET", "/api/v1/fleet/feed", nil).want(t, http.StatusNotFound)
	e.waitFirstFeed(t)
	id := e.enroll(t, "edge-1", "192.0.2.1")
	var f configsync.Feed
	e.do(t, "GET", "/api/v1/fleet/feed", nil).want(t, http.StatusOK).decode(t, &f)
	if f.Epoch != e.store.Epoch() || f.Seq == 0 || len(f.Down) != 0 || f.MaxStale != edgeconfig.Duration(5*time.Minute) {
		t.Fatalf("feed = %+v", f)
	}

	// The edge receives it over HTTP with its node identity.
	src := e.source(t, id)
	fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	got, err := src.NextFeed(fctx, configsync.FeedVersion{})
	if err != nil {
		t.Fatalf("NextFeed: %v", err)
	}
	// Heartbeat: a minute later the same down list comes with a higher Seq.
	e.clk.Advance(61 * time.Second)
	hb, err := src.NextFeed(fctx, configsync.FeedOf(got))
	if err != nil {
		t.Fatalf("NextFeed (heartbeat): %v", err)
	}
	if hb.Seq <= got.Seq || len(hb.Down) != 0 || !hb.Generated.After(got.Generated) {
		t.Fatalf("heartbeat %+v after %+v", hb, got)
	}

	// The node never polls for config (feed polls do not count as
	// liveness): past the grace periods it is listed as down.
	e.clk.Advance(60 * time.Second)
	down := hb
	for len(down.Down) == 0 {
		if down, err = src.NextFeed(fctx, configsync.FeedOf(down)); err != nil {
			t.Fatalf("NextFeed (down): %v", err)
		}
	}
	if !reflect.DeepEqual(down.Down, []string{id.NodeID}) {
		t.Fatalf("down = %v", down.Down)
	}
	var v control.NodeView
	e.do(t, "GET", "/api/v1/nodes/"+id.NodeID, nil).want(t, http.StatusOK).decode(t, &v)
	if !v.Down {
		t.Fatalf("node view not marked down: %+v", v)
	}
	// A config poll carrying its status (as edges send them) brings it
	// back at once.
	body := fmt.Sprintf(`{"edge_id":%q,"have":{},"status":{"edge_id":%q},"wait_ms":0}`, id.NodeID, id.NodeID)
	e.doAuth(t, "Bearer "+id.Token, "POST", configsync.PollPath, body).want(t, http.StatusOK)
	for len(down.Down) != 0 {
		if down, err = src.NextFeed(fctx, configsync.FeedOf(down)); err != nil {
			t.Fatalf("NextFeed (recovered): %v", err)
		}
	}
}

// Disabling a node is itself a store write whose publish wakes the node's
// held poll; the revoked edge must get 401, not that config.
func TestFleetRevokedDuringHeldPoll(t *testing.T) {
	e := newFleetAPI(t)
	id := e.enroll(t, "edge-1", "192.0.2.1")
	// Wait for the revision that includes the enrollment itself; an older one
	// would make the poll below return at once instead of being held.
	cfg := e.waitConfig(t, uint64(e.store.Rev()))
	type result struct {
		status int
		err    error
	}
	done := make(chan result, 1)
	go func() {
		body := fmt.Sprintf(`{"edge_id":%q,"have":{"epoch":%q,"rev":%d},"wait_ms":10000}`, id.NodeID, cfg.Epoch, cfg.Rev)
		req, err := http.NewRequest("POST", e.srv.URL+configsync.PollPath, strings.NewReader(body))
		if err != nil {
			done <- result{err: err}
			return
		}
		req.Header.Set("Authorization", "Bearer "+id.Token)
		resp, err := e.srv.Client().Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		resp.Body.Close()
		done <- result{status: resp.StatusCode}
	}()
	time.Sleep(50 * time.Millisecond) // the poll is held: nothing newer yet
	select {
	case r := <-done:
		t.Fatalf("poll returned early: %+v", r)
	default:
	}
	e.do(t, "PATCH", "/api/v1/nodes/"+id.NodeID, `{"state":"disabled"}`).write(t, http.StatusOK)
	select {
	case r := <-done:
		if r.err != nil || r.status != http.StatusUnauthorized {
			t.Fatalf("held poll of the disabled node = %+v, want 401", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the held poll was not answered after the node was disabled")
	}
}

func TestFleetPlanAPI(t *testing.T) {
	e := newFleetAPI(t)
	if code := e.do(t, "GET", "/api/v1/fleet/plan", nil).want(t, http.StatusNotFound).errCode(t); code != "not_configured" {
		t.Fatalf("code = %s", code)
	}

	p := &fleet.StaticProvider{ProviderName: "manual", Instances: []fleet.Instance{
		{ID: "i1", Region: "eu", State: fleet.StateRunning, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}},
	}}
	e = newFleetAPI(t, func(o *control.Options) {
		o.Planner = &fleet.PlannerConfig{
			Providers: []fleet.Provider{p},
			Targets:   []fleet.Target{{Provider: "manual", Region: "eu", Count: 2, Size: "small"}},
		}
	})
	var plan control.FleetPlan
	e.do(t, "GET", "/api/v1/fleet/plan", nil).want(t, http.StatusOK).decode(t, &plan)
	if len(plan.Actions) != 1 || plan.Actions[0].Kind != fleet.ActionCreate || plan.Actions[0].Size != "small" || plan.Held == nil {
		t.Fatalf("plan = %+v", plan)
	}
	e.do(t, "POST", "/api/v1/fleet/plan", nil).want(t, http.StatusMethodNotAllowed)
}
