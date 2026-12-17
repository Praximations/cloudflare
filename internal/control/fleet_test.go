package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/fleet"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// newFleetEnv returns a service whose Service and Hub share clk.
func newFleetEnv(t *testing.T, clk *fakeClock, mod ...func(*Options)) *testEnv {
	t.Helper()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: clk.Now})
	o := Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now}
	for _, m := range mod {
		m(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return &testEnv{svc: svc, store: st, hub: hub}
}

// joinToken creates a join token and returns its plaintext.
func (e *testEnv) joinToken(t *testing.T, uses int, d model.NodeDefaults) (string, *model.JoinToken) {
	t.Helper()
	plain, jt, _, err := e.svc.CreateJoinToken(context.Background(), "test", 0, uses, d)
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	return plain, jt
}

// enroll enrolls a node called name with addrs using a fresh join token.
func (e *testEnv) enroll(t *testing.T, name string, addrs ...string) *configsync.Identity {
	t.Helper()
	plain, _ := e.joinToken(t, 1, model.NodeDefaults{})
	id, err := e.svc.Enroll(context.Background(), configsync.EnrollRequest{JoinToken: plain, Name: name, Addrs: addrs}, "192.0.2.200")
	if err != nil {
		t.Fatalf("Enroll(%s): %v", name, err)
	}
	return id
}

func TestCreateJoinToken(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)

	plain, jt, rev, err := e.svc.CreateJoinToken(ctx, "  rack 7 ", 0, 0, model.NodeDefaults{Region: " EU ", Cohort: "canary"})
	if err != nil {
		t.Fatal(err)
	}
	id, secret, ok := strings.Cut(plain, ".")
	if !ok || id != jt.ID || !strings.HasPrefix(id, "jt_") || len(secret) != 43 {
		t.Fatalf("plaintext %q does not look like <id>.<32-byte base64url secret>", plain)
	}
	if rev == 0 || jt.SecretSHA256 != "" || jt.MaxUses != 1 || jt.Uses != 0 || jt.Description != "rack 7" ||
		!jt.ExpiresAt.Equal(clk.Now().Add(time.Hour)) || jt.Defaults.Region != "eu" {
		t.Fatalf("token = %+v", jt)
	}

	// Only the digest is stored.
	var raw []byte
	_ = e.store.View(ctx, func(tx store.Tx) error {
		d, err := tx.Get(model.KindJoinToken, jt.ID)
		raw = d.Data
		return err
	})
	if strings.Contains(string(raw), secret) || !strings.Contains(string(raw), sha256Hex(secret)) {
		t.Fatalf("stored token = %s", raw)
	}

	tests := []struct {
		name  string
		ttl   time.Duration
		uses  int
		d     model.NodeDefaults
		field string
	}{
		{"ttl too long", 8 * 24 * time.Hour, 1, model.NodeDefaults{}, "ttl"},
		{"negative ttl", -time.Second, 1, model.NodeDefaults{}, "ttl"},
		{"too many uses", time.Hour, 1001, model.NodeDefaults{}, "max_uses"},
		{"negative uses", time.Hour, -1, model.NodeDefaults{}, "max_uses"},
		{"bad defaults", time.Hour, 1, model.NodeDefaults{Cohort: "beta"}, "defaults.cohort"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := e.svc.CreateJoinToken(ctx, "", tt.ttl, tt.uses, tt.d)
			wantValidation(t, err, tt.field)
		})
	}

	list, err := e.svc.ListJoinTokens(ctx)
	if err != nil || len(list) != 1 || list[0].SecretSHA256 != "" {
		t.Fatalf("ListJoinTokens = %+v, %v", list, err)
	}
	if got, err := e.svc.GetJoinToken(ctx, jt.ID); err != nil || got.SecretSHA256 != "" {
		t.Fatalf("GetJoinToken = %+v, %v", got, err)
	}
	if _, err := e.svc.DeleteJoinToken(ctx, jt.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteJoinToken(ctx, jt.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain, Name: "n"}, "192.0.2.1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Enroll with a deleted token = %v", err)
	}
}

func TestEnroll(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenTTL = 48 * time.Hour })
	plain, jt := e.joinToken(t, 2, model.NodeDefaults{
		Region: "eu-west", Provider: "hetzner", Cohort: model.CohortCanary,
		Labels: map[string]string{"rack": "r1", "tier": "default"},
	})

	id, err := e.svc.Enroll(ctx, configsync.EnrollRequest{
		JoinToken: plain, Name: " Edge-1 ", Provider: "aws",
		Addrs:  []string{"2001:db8::1", "192.0.2.1"},
		Labels: map[string]string{"tier": "edge"}, Version: "v1.2.3",
	}, "198.51.100.7")
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if !strings.HasPrefix(id.NodeID, "nd_") || len(id.Token) != 43 || !id.IssuedAt.Equal(clk.Now()) || !id.ExpiresAt.Equal(clk.Now().Add(48*time.Hour)) {
		t.Fatalf("identity = %+v", id)
	}
	n, err := e.svc.GetNode(ctx, id.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"rack": "r1", "tier": "edge"}
	if n.Name != "edge-1" || n.Region != "eu-west" || n.Provider != "aws" || n.Cohort != "canary" || n.State != model.NodeActive ||
		n.Weight != 1 || !reflect.DeepEqual(n.Labels, want) || !reflect.DeepEqual(n.Addrs, []string{"192.0.2.1", "2001:db8::1"}) ||
		n.AgentVersion != "v1.2.3" || !n.EnrolledAt.Equal(clk.Now()) || n.TokenSHA256 != "" {
		t.Fatalf("node = %+v", n)
	}
	if got, _ := e.svc.GetJoinToken(ctx, jt.ID); got.Uses != 1 {
		t.Fatalf("uses = %d, want 1", got.Uses)
	}
	if !e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("the new identity is not authorized")
	}
	if e.svc.Authorize(id.Token, "nd_other") || e.svc.Authorize("wrong", id.NodeID) || e.svc.Authorize("", id.NodeID) {
		t.Fatal("Authorize accepted a wrong token or edge ID")
	}
	clk.Advance(48 * time.Hour)
	if e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("an expired token is still authorized")
	}
}

func TestEnrollRefusals(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	taken := e.enroll(t, "taken", "192.0.2.50")
	_ = taken

	plain, jt := e.joinToken(t, 1, model.NodeDefaults{})
	expiring, _ := e.joinToken(t, 1, model.NodeDefaults{})
	usedUp, _ := e.joinToken(t, 1, model.NodeDefaults{})
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: usedUp, Name: "first"}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(30 * time.Minute)
	// "expiring" expires; give the other two fresh lifetimes by creating them later.
	id, secret, _ := strings.Cut(plain, ".")
	_ = jt
	plain2, jt2 := e.joinToken(t, 1, model.NodeDefaults{})
	clk.Advance(31 * time.Minute) // expiring is now 61 minutes old

	denied := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"no separator", "jt_abc"},
		{"wrong prefix", "nd_abc.secret"},
		{"empty secret", jt2.ID + "."},
		{"unknown id", "jt_aaaaaaaaaaaaaaaaaaaa.secret"},
		{"wrong secret", jt2.ID + ".wrong"},
		{"secret of another token", jt2.ID + "." + secret},
		{"expired", expiring},
		{"used up", usedUp},
		{"oversized", "jt_" + strings.Repeat("a", configsync.MaxTokenLen)},
		{"old id with its secret but expired", id + "." + secret},
	}
	var msg string
	for i, tt := range denied {
		t.Run(tt.name, func(t *testing.T) {
			_, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: tt.token, Name: fmt.Sprintf("n%d", i)}, fmt.Sprintf("192.0.2.%d", 100+i))
			if !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("err = %v, want ErrUnauthorized", err)
			}
			if msg == "" {
				msg = err.Error()
			} else if err.Error() != msg {
				t.Fatalf("message %q differs from %q: the endpoint would be an oracle", err, msg)
			}
		})
	}

	// Requests refused after the token checked out do not consume a use.
	rejected := []struct {
		name  string
		req   configsync.EnrollRequest
		check func(error) bool
	}{
		{"name taken", configsync.EnrollRequest{Name: "taken"}, func(err error) bool { return errors.Is(err, store.ErrExists) }},
		{"invalid name", configsync.EnrollRequest{Name: "bad name"}, isValidation},
		{"invalid addr", configsync.EnrollRequest{Name: "x", Addrs: []string{"nope"}}, isValidation},
		{"addr of another node", configsync.EnrollRequest{Name: "x", Addrs: []string{"192.0.2.50"}}, isValidation},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.JoinToken = plain2
			_, err := e.svc.Enroll(ctx, tt.req, "203.0.113.1")
			if err == nil || !tt.check(err) {
				t.Fatalf("err = %v", err)
			}
			if got, _ := e.svc.GetJoinToken(ctx, jt2.ID); got.Uses != 0 {
				t.Fatalf("a refused enrollment consumed a use (%d)", got.Uses)
			}
		})
	}
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain2, Name: "ok"}, "203.0.113.2"); err != nil {
		t.Fatalf("Enroll after refusals: %v", err)
	}
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain2, Name: "again"}, "203.0.113.3"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("token reuse = %v, want ErrUnauthorized", err)
	}
}

func isValidation(err error) bool {
	var ve *model.ValidationError
	return errors.As(err, &ve)
}

func TestEnrollRateLimit(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	try := func(ip string) error {
		_, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: "jt_x.bad", Name: "n"}, ip)
		return err
	}
	for i := range attemptsPerMinute {
		if err := try("192.0.2.1"); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("attempt %d = %v, want ErrUnauthorized", i, err)
		}
	}
	if err := try("192.0.2.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("attempt over the limit = %v, want ErrRateLimited", err)
	}
	if err := try("192.0.2.2"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("another address = %v, want ErrUnauthorized", err)
	}
	// A valid token is refused too while limited: the limit comes first.
	plain, _ := e.joinToken(t, 1, model.NodeDefaults{})
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain, Name: "n"}, "192.0.2.1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("valid token while limited = %v", err)
	}
	clk.Advance(6 * time.Second) // one attempt refills
	if err := try("192.0.2.1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("after refill = %v", err)
	}

	// IPv6 addresses share a limit per /64.
	for i := range attemptsPerMinute {
		_ = try(fmt.Sprintf("2001:db8:1:2::%x", i+1))
	}
	if err := try("2001:db8:1:2:ffff::1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("same /64 = %v, want ErrRateLimited", err)
	}
	if err := try("2001:db8:1:3::1"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("other /64 = %v, want ErrUnauthorized", err)
	}
}

func TestRateLimiterBoundedTable(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l := newRateLimiter(2, 3)
	for _, k := range []string{"a", "b", "c"} {
		if !l.allow(k, now) {
			t.Fatalf("first attempt of %s refused", k)
		}
	}
	if l.allow("d", now) {
		t.Fatal("a fourth key was admitted into a full table with no refilled bucket")
	}
	if !l.allow("a", now) || l.allow("a", now) {
		t.Fatal("burst of 2 per key not enforced")
	}
	now = now.Add(time.Minute) // every bucket refilled: they can be forgotten
	if !l.allow("d", now) || len(l.buckets) > 3 {
		t.Fatalf("table not pruned: %d keys", len(l.buckets))
	}
}

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1":            "192.0.2.1",
		"::ffff:192.0.2.1":     "192.0.2.1",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"fe80::1%eth0":         "fe80::/64",
		"garbage":              "unparsed",
	} {
		if got := sourceKey(in); got != want {
			t.Errorf("sourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRotateNodeToken(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk, func(o *Options) { o.NodeTokenTTL = time.Hour })
	id := e.enroll(t, "edge-1", "192.0.2.1")

	clk.Advance(30 * time.Minute)
	next, err := e.svc.RotateNodeToken(ctx, id.NodeID, id.Token)
	if err != nil {
		t.Fatalf("RotateNodeToken: %v", err)
	}
	if next.NodeID != id.NodeID || next.Token == id.Token || !next.ExpiresAt.Equal(clk.Now().Add(time.Hour)) {
		t.Fatalf("rotated identity = %+v", next)
	}
	// The old token works until the new one is first used (the answer
	// might have been lost: TestRotateNodeTokenLostAnswer), then never again.
	if !e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("the old token stopped working before the new one was used")
	}
	if !e.svc.Authorize(next.Token, id.NodeID) {
		t.Fatal("the new token does not work")
	}
	if e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("the old token still works after the new one was used")
	}
	if _, err := e.svc.RotateNodeToken(ctx, id.NodeID, id.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("rotating with the old token = %v", err)
	}

	denied := map[string][2]string{
		"unknown node":  {"nd_unknown", next.Token},
		"wrong token":   {id.NodeID, "nope"},
		"empty token":   {id.NodeID, ""},
		"other node id": {"nd_aaaaaaaaaaaaaaaaaaaa", next.Token},
	}
	for name, c := range denied {
		if _, err := e.svc.RotateNodeToken(ctx, c[0], c[1]); !errors.Is(err, ErrUnauthorized) {
			t.Errorf("%s: err = %v, want ErrUnauthorized", name, err)
		}
	}

	clk.Advance(time.Hour) // expired
	if _, err := e.svc.RotateNodeToken(ctx, id.NodeID, next.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("rotating an expired token = %v", err)
	}
	admin, _, err := e.svc.RotateNodeTokenAdmin(ctx, id.NodeID)
	if err != nil || !e.svc.Authorize(admin.Token, id.NodeID) || e.svc.Authorize(next.Token, id.NodeID) {
		t.Fatalf("RotateNodeTokenAdmin = %+v, %v", admin, err)
	}

	// Successful rotations are rate limited per node.
	cur := admin.Token
	var limited bool
	for range attemptsPerMinute + 1 {
		got, err := e.svc.RotateNodeToken(ctx, id.NodeID, cur)
		if errors.Is(err, ErrRateLimited) {
			limited = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		cur = got.Token
	}
	if !limited {
		t.Fatal("rotations were not rate limited")
	}
	if !e.svc.Authorize(cur, id.NodeID) {
		t.Fatal("a rate-limited rotation must leave the current token valid")
	}
}

func TestNodeLifecycle(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	id := e.enroll(t, "edge-1", "192.0.2.1")
	other := e.enroll(t, "edge-2", "192.0.2.2")

	n, err := e.svc.GetNode(ctx, id.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{}, n.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale If-Match = %v, want ErrConflict", err)
	}
	weight, cohort, region := 7, "canary", "EU"
	labels := map[string]string{"k": "v"}
	addrs := []string{"192.0.2.9", "192.0.2.1"}
	up, rev, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{Weight: &weight, Cohort: &cohort, Region: &region, Labels: &labels, Addrs: &addrs}, n.Version)
	if err != nil {
		t.Fatalf("UpdateNode: %v", err)
	}
	if rev == 0 || up.Weight != 7 || up.Cohort != "canary" || up.Region != "eu" || up.Labels["k"] != "v" ||
		!reflect.DeepEqual(up.Addrs, []string{"192.0.2.1", "192.0.2.9"}) || up.TokenSHA256 != "" || up.Version != n.Version+1 {
		t.Fatalf("updated node = %+v", up)
	}
	labels["k"] = "mutated"
	if got, _ := e.svc.GetNode(ctx, id.NodeID); got.Labels["k"] != "v" {
		t.Fatal("UpdateNode kept a reference to the caller's map")
	}

	bad := 0
	if _, _, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{Weight: &bad}, 0); err != nil {
		t.Fatalf("weight 0 should normalise to 1: %v", err)
	}
	big := model.MaxNodeWeight + 1
	if _, _, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{Weight: &big}, 0); !isValidation(err) {
		t.Fatalf("weight too big = %v", err)
	}
	clash := []string{"192.0.2.2"}
	if _, _, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{Addrs: &clash}, 0); !isValidation(err) {
		t.Fatalf("address of another node = %v", err)
	}
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, "bogus"); !isValidation(err) {
		t.Fatalf("bogus state = %v", err)
	}
	empty := model.NodeState("")
	if _, _, err := e.svc.UpdateNode(ctx, id.NodeID, NodePatch{State: &empty}, 0); !isValidation(err) {
		t.Fatalf("explicit empty state = %v, want a validation error", err)
	}
	if _, _, err := e.svc.UpdateNode(ctx, "nd_missing", NodePatch{}, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing node = %v", err)
	}

	// Draining keeps the node authorized: it must keep fetching config.
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, model.NodeDraining); err != nil {
		t.Fatal(err)
	}
	if !e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("a draining node lost its authorization")
	}
	// Disabling revokes the token for good.
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, model.NodeDisabled); err != nil {
		t.Fatal(err)
	}
	if e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("a disabled node is still authorized")
	}
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, model.NodeActive); err != nil {
		t.Fatal(err)
	}
	if e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("re-enabling a node must not revive its revoked token")
	}
	fresh, _, err := e.svc.RotateNodeTokenAdmin(ctx, id.NodeID)
	if err != nil || !e.svc.Authorize(fresh.Token, id.NodeID) {
		t.Fatalf("re-provisioning failed: %v", err)
	}

	// Deleting a node revokes its token.
	if _, err := e.svc.DeleteNode(ctx, other.NodeID, 99); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("delete with a stale version = %v", err)
	}
	if _, err := e.svc.DeleteNode(ctx, other.NodeID, 0); err != nil {
		t.Fatal(err)
	}
	if e.svc.Authorize(other.Token, other.NodeID) {
		t.Fatal("a deleted node is still authorized")
	}
	if _, err := e.svc.DeleteNode(ctx, other.NodeID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete = %v", err)
	}
	nodes, err := e.svc.ListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].TokenSHA256 != "" {
		t.Fatalf("ListNodes = %+v, %v", nodes, err)
	}
}

func TestAuthorizeIndexLoadsFromStore(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	id := e.enroll(t, "edge-1", "192.0.2.1")

	// A new Service over the same store (a control-plane restart) knows the
	// node without Run having started.
	svc2, err := New(Options{Store: e.store, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if !svc2.Authorize(id.Token, id.NodeID) {
		t.Fatal("the auth index was not loaded from the store")
	}
	// Writes through the first service reach the second at its next
	// refresh (the publisher refreshes it on every commit).
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, model.NodeDisabled); err != nil {
		t.Fatal(err)
	}
	if err := svc2.refreshAuth(ctx); err != nil {
		t.Fatal(err)
	}
	if svc2.Authorize(id.Token, id.NodeID) {
		t.Fatal("refresh did not pick up the disabled node")
	}

	var nilSvc *Service
	if nilSvc.Authorize(id.Token, id.NodeID) {
		t.Fatal("a nil Service authorized an edge")
	}
}

// pausingStore pauses the first View after it is armed, once the
// snapshot has been read, until resume is closed; it counts Views.
type pausingStore struct {
	store.Store
	views   atomic.Int32
	updates atomic.Int32 // committed Updates
	armed   atomic.Bool
	paused  chan struct{}
	resume  chan struct{}
}

func newPausingStore(st store.Store) *pausingStore {
	return &pausingStore{Store: st, paused: make(chan struct{}), resume: make(chan struct{})}
}

func (p *pausingStore) View(ctx context.Context, fn func(store.Tx) error) error {
	err := p.Store.View(ctx, fn)
	p.views.Add(1)
	if p.armed.CompareAndSwap(true, false) {
		close(p.paused)
		<-p.resume
	}
	return err
}

func (p *pausingStore) Update(ctx context.Context, fn func(store.Tx) error) (model.Rev, error) {
	rev, err := p.Store.Update(ctx, fn)
	if err == nil {
		p.updates.Add(1)
	}
	return rev, err
}

// A node write that commits while the lazy first load of the auth index
// is reading the store must not be lost when the load installs its older
// snapshot: a disabled node's token would stay valid.
func TestAuthLazyLoadSerializedWithWrites(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	id := e.enroll(t, "edge-1", "192.0.2.1")

	ps := newPausingStore(e.store)
	svc2, err := New(Options{Store: ps, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	ps.armed.Store(true)
	type answer struct{ ok, afterDisable bool }
	loaded := make(chan answer, 1)
	go func() { // lazy load; pauses after reading
		ok := svc2.Authorize(id.Token, id.NodeID)
		loaded <- answer{ok, ps.updates.Load() > 0}
	}()
	<-ps.paused
	disabled := make(chan error, 1)
	go func() {
		_, _, err := svc2.SetNodeState(ctx, id.NodeID, model.NodeDisabled)
		disabled <- err
	}()
	select { // unfixed, the write commits (and skips the unloaded index) now
	case err := <-disabled:
		disabled <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(ps.resume)
	// The disable is concurrent with this first Authorize: once the load
	// releases the write lock the queued disable may commit before
	// Authorize reads the index, so either answer is correct; a refusal is
	// wrong only if nothing had been disabled yet.
	if a := <-loaded; !a.ok && !a.afterDisable {
		t.Fatal("the node was refused before it was disabled")
	}
	if err := <-disabled; err != nil {
		t.Fatal(err)
	}
	if !svc2.fleet.authReady() {
		t.Fatal("the auth index was not loaded")
	}
	if svc2.Authorize(id.Token, id.NodeID) {
		t.Fatal("a disabled node's token is still accepted: the lazy load lost the write")
	}
}

// Edges reconnecting to a restarted control plane share one load of the
// auth index instead of each listing the whole registry.
func TestAuthLazyLoadSingleflight(t *testing.T) {
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	id := e.enroll(t, "edge-1", "192.0.2.1")

	ps := newPausingStore(e.store)
	svc2, err := New(Options{Store: ps, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	ps.views.Store(0)
	ps.armed.Store(true)
	const n = 20
	results := make(chan bool, n)
	for range n {
		go func() { results <- svc2.Authorize(id.Token, id.NodeID) }()
	}
	<-ps.paused
	time.Sleep(50 * time.Millisecond) // let the others pile up
	close(ps.resume)
	for range n {
		if !<-results {
			t.Fatal("a concurrent Authorize refused a valid token")
		}
	}
	if v := ps.views.Load(); v != 1 {
		t.Fatalf("%d concurrent Authorize calls read the registry %d times, want once", n, v)
	}
}

// Wired as documented (HubOptions.Cohort = svc.NodeCohort), the registry,
// not the edge, decides a node's rollout cohort: a node cannot put itself
// in the canary cohort, and PATCH cohort takes effect at once.
func TestNodeCohort(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	var svc *Service
	hub := configsync.NewHub(configsync.HubOptions{
		Logger: quietLogger(), Now: clk.Now,
		Cohort: func(id string) (string, bool) { return svc.NodeCohort(id) },
	})
	var err error
	svc, err = New(Options{Store: st, Hub: hub, Platform: testPlatform(), Logger: quietLogger(), Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e := &testEnv{svc: svc, store: st, hub: hub}

	if c, ok := svc.NodeCohort("nd_any"); c != "" || !ok {
		t.Fatalf("before the index is loaded: NodeCohort = %q, %v; want the default cohort", c, ok)
	}
	plain, _ := e.joinToken(t, 1, model.NodeDefaults{Cohort: model.CohortCanary})
	canary, err := svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain, Name: "canary", Addrs: []string{"192.0.2.1"}}, "192.0.2.200")
	if err != nil {
		t.Fatal(err)
	}
	other := e.enroll(t, "other", "192.0.2.2")
	if err := svc.refreshAuth(ctx); err != nil {
		t.Fatal(err)
	}
	for _, st := range []configsync.Status{
		{EdgeID: canary.NodeID},
		{EdgeID: other.NodeID, Cohort: model.CohortCanary},  // claims canary
		{EdgeID: "edge-static", Cohort: model.CohortCanary}, // not a node: its report stands
	} {
		if err := hub.Report(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	cohorts := func() map[string]string {
		out := map[string]string{}
		for _, e := range hub.Edges() {
			out[e.EdgeID] = e.Cohort
		}
		return out
	}
	want := map[string]string{canary.NodeID: "canary", other.NodeID: "", "edge-static": "canary"}
	if got := cohorts(); !reflect.DeepEqual(got, want) {
		t.Fatalf("cohorts = %v, want %v", got, want)
	}
	co := model.CohortCanary
	if _, _, err := svc.UpdateNode(ctx, other.NodeID, NodePatch{Cohort: &co}, 0); err != nil {
		t.Fatal(err)
	}
	if got := cohorts()[other.NodeID]; got != "canary" {
		t.Fatalf("after PATCH cohort: %q", got)
	}
	var nilSvc *Service
	if c, ok := nilSvc.NodeCohort(other.NodeID); c != "" || !ok {
		t.Fatalf("nil Service: NodeCohort = %q, %v", c, ok)
	}
}

func TestAuthIndexOrdering(t *testing.T) {
	f, err := newFleetState(Options{})
	if err != nil {
		t.Fatal(err)
	}
	n := func(id, sum string) *model.Node {
		return &model.Node{Meta: model.Meta{ID: id}, State: model.NodeActive, TokenSHA256: sum, TokenExpiresAt: time.Now().Add(time.Hour)}
	}
	sumA := sha256Hex("a")
	f.patchAuth(5, "nd_a", n("nd_a", sumA)) // before the first load: skipped
	if f.authLoaded || len(f.auth) != 0 {
		t.Fatal("a patch before the first load must be ignored")
	}
	f.installAuth(10, []*model.Node{n("nd_a", sumA)}, nil, false) // the publisher's snapshot: never the first load
	if f.authLoaded {
		t.Fatal("an unserialized snapshot loaded the index")
	}
	f.installAuth(10, []*model.Node{n("nd_a", sumA)}, nil, true)
	f.patchAuth(9, "nd_a", nil) // covered by the load at 10
	if _, ok := f.auth["nd_a"]; !ok {
		t.Fatal("an older patch undid a newer load")
	}
	f.patchAuth(11, "nd_b", n("nd_b", sumA))
	f.installAuth(10, nil, nil, false) // older than the index: ignored
	if _, ok := f.auth["nd_b"]; !ok || f.authRev != 11 {
		t.Fatal("an older full load replaced a newer index")
	}
	f.patchAuth(12, "nd_a", nil)
	if _, ok := f.auth["nd_a"]; ok {
		t.Fatal("delete patch not applied")
	}
}

func TestSteeringAddrs(t *testing.T) {
	node := func(id string, st model.NodeState, weight int, region string, addrs ...string) *model.Node {
		return &model.Node{Meta: model.Meta{ID: id}, State: st, Weight: weight, Region: region, Addrs: addrs}
	}
	static := []edgeconfig.EdgeAddr{{IP: "192.0.2.10"}}
	tests := []struct {
		name    string
		static  []edgeconfig.EdgeAddr
		nodes   []*model.Node
		want    []edgeconfig.EdgeAddr
		warning bool
	}{
		{"static only", static, nil, static, false},
		{
			"active nodes added, sorted by IP",
			static,
			[]*model.Node{node("nd_b", model.NodeActive, 3, "eu", "2001:db8::1", "192.0.2.20"), node("nd_a", model.NodeActive, 1, "us", "192.0.2.5")},
			[]edgeconfig.EdgeAddr{
				{IP: "192.0.2.5", NodeID: "nd_a", Region: "us", Weight: 1},
				{IP: "192.0.2.10"},
				{IP: "192.0.2.20", NodeID: "nd_b", Region: "eu", Weight: 3},
				{IP: "2001:db8::1", NodeID: "nd_b", Region: "eu", Weight: 3},
			},
			false,
		},
		{
			"draining and disabled excluded",
			nil,
			[]*model.Node{node("nd_a", model.NodeActive, 1, "", "192.0.2.1"), node("nd_b", model.NodeDraining, 1, "", "192.0.2.2"), node("nd_c", model.NodeDisabled, 1, "", "192.0.2.3")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.1", NodeID: "nd_a", Weight: 1}},
			false,
		},
		{
			"all draining: kept so the set is never empty",
			nil,
			[]*model.Node{node("nd_b", model.NodeDraining, 1, "", "192.0.2.2"), node("nd_c", model.NodeDisabled, 1, "", "192.0.2.3")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.2", NodeID: "nd_b", Weight: 1}},
			true,
		},
		{
			"no active IPv4: draining IPv4 kept, draining IPv6 dropped",
			nil,
			[]*model.Node{node("nd_a", model.NodeActive, 1, "", "2001:db8::1"), node("nd_b", model.NodeDraining, 1, "", "192.0.2.2", "2001:db8::2")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.2", NodeID: "nd_b", Weight: 1}, {IP: "2001:db8::1", NodeID: "nd_a", Weight: 1}},
			true,
		},
		{
			"static IPv4 and active IPv6 cover both families",
			static,
			[]*model.Node{node("nd_a", model.NodeActive, 1, "", "2001:db8::1"), node("nd_b", model.NodeDraining, 1, "", "192.0.2.2", "2001:db8::2")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.10"}, {IP: "2001:db8::1", NodeID: "nd_a", Weight: 1}},
			false,
		},
		{
			"draining family absent from active nodes, but no draining node has it either",
			nil,
			[]*model.Node{node("nd_a", model.NodeActive, 1, "", "192.0.2.1"), node("nd_b", model.NodeDraining, 1, "", "192.0.2.2")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.1", NodeID: "nd_a", Weight: 1}},
			false,
		},
		{
			"static addresses keep the set non-empty without draining nodes",
			static,
			[]*model.Node{node("nd_b", model.NodeDraining, 1, "", "192.0.2.2")},
			static,
			false,
		},
		{
			"only disabled: empty",
			nil,
			[]*model.Node{node("nd_c", model.NodeDisabled, 1, "", "192.0.2.3")},
			[]edgeconfig.EdgeAddr{},
			false,
		},
		{
			"duplicates: static wins, then lowest active ID; bad addresses skipped",
			static,
			[]*model.Node{node("nd_b", model.NodeActive, 1, "", "192.0.2.10", "192.0.2.7"), node("nd_a", model.NodeActive, 0, "", "192.0.2.7", "bogus")},
			[]edgeconfig.EdgeAddr{{IP: "192.0.2.7", NodeID: "nd_a", Weight: 1}, {IP: "192.0.2.10"}},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, warning := steeringAddrs(tt.static, tt.nodes)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("addrs = %+v, want %+v", got, tt.want)
			}
			if (warning != "") != tt.warning {
				t.Fatalf("warning = %q, want present=%v", warning, tt.warning)
			}
		})
	}
}

// edgeAddrIPs returns the IPs of cfg's platform edge addresses.
func edgeAddrIPs(cfg *edgeconfig.Config) []string {
	out := []string{}
	for _, a := range cfg.Platform.EdgeAddrs {
		out = append(out, a.IP)
	}
	return out
}

func TestPublisherSteeringInputs(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	noStatic := func(o *Options) { o.Platform = testPlatform(); o.Platform.EdgeAddrs = nil }
	e := newFleetEnv(t, clk, noStatic)
	e.run(t)
	a := e.enroll(t, "edge-a", "192.0.2.1", "2001:db8::1")
	b := e.enroll(t, "edge-b", "192.0.2.2", "2001:db8::2")
	c := e.enroll(t, "edge-c", "192.0.2.3")

	_, rev, err := e.svc.SetNodeState(ctx, c.NodeID, model.NodeDisabled)
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	if got := edgeAddrIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}) {
		t.Fatalf("edge addrs = %v (disabled node must be excluded)", got)
	}
	if cfg.Platform.EdgeAddrs[0].NodeID != a.NodeID || cfg.Platform.EdgeAddrs[0].Weight != 1 {
		t.Fatalf("edge addr = %+v", cfg.Platform.EdgeAddrs[0])
	}

	// Draining a node removes its addresses from the next config.
	_, rev, err = e.svc.SetNodeState(ctx, b.NodeID, model.NodeDraining)
	if err != nil {
		t.Fatal(err)
	}
	cfg = e.waitPublished(t, rev)
	if got := edgeAddrIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("after drain: edge addrs = %v", got)
	}
	// Without signing keys the unsigned_config warning shows at all times
	// (signing.go): withoutUnsigned checks it and drops it.
	if st, _ := e.svc.ConfigStatus(ctx); len(withoutUnsigned(t, st.Warnings)) != 0 {
		t.Fatalf("unexpected warnings %v", st.Warnings)
	}

	// Draining the last active node never empties the set.
	_, rev, err = e.svc.SetNodeState(ctx, a.NodeID, model.NodeDraining)
	if err != nil {
		t.Fatal(err)
	}
	cfg = e.waitPublished(t, rev)
	if got := edgeAddrIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"}) {
		t.Fatalf("all draining: edge addrs = %v, want the draining nodes kept", got)
	}
	st, err := e.svc.ConfigStatus(ctx)
	if ws := withoutUnsigned(t, st.Warnings); err != nil || len(ws) != 1 || !strings.Contains(ws[0], "draining") {
		t.Fatalf("ConfigStatus warnings = %v, %v", st.Warnings, err)
	}

	// Undrain: back to normal, warning cleared.
	_, rev, err = e.svc.SetNodeState(ctx, a.NodeID, model.NodeActive)
	if err != nil {
		t.Fatal(err)
	}
	cfg = e.waitPublished(t, rev)
	if got := edgeAddrIPs(cfg); !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::1"}) {
		t.Fatalf("after undrain: edge addrs = %v", got)
	}
	if st, _ := e.svc.ConfigStatus(ctx); len(withoutUnsigned(t, st.Warnings)) != 0 {
		t.Fatalf("warning not cleared: %v", st.Warnings)
	}
}

// ---- health feed ----------------------------------------------------------------

// feedEnv is a fleet env whose loop is driven by hand.
type feedEnv struct {
	*testEnv
	clk *fakeClock
}

// newFeedEnv returns a feed env whose loop has started and whose start
// grace period is over.
func newFeedEnv(t *testing.T) *feedEnv {
	t.Helper()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	e.svc.startFleet()
	clk.Advance(e.hub.LiveWindow())
	return &feedEnv{testEnv: e, clk: clk}
}

// putNodes stores nodes directly (no enrollment, so no enrollment grace).
func (e *feedEnv) putNodes(t *testing.T, nodes ...*model.Node) {
	t.Helper()
	if _, err := e.store.Update(context.Background(), func(tx store.Tx) error {
		for _, n := range nodes {
			if err := store.Create(tx, model.KindNode, n); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// applied reports that edge id runs the latest committed revision.
func (e *feedEnv) applied(t *testing.T, id string) {
	t.Helper()
	st := configsync.Status{EdgeID: id, Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: uint64(e.store.Rev())}}
	if err := e.hub.Report(context.Background(), st); err != nil {
		t.Fatal(err)
	}
}

// tick runs one fleet iteration and returns the current feed.
func (e *feedEnv) tick(t *testing.T) *configsync.Feed {
	t.Helper()
	e.svc.fleetTick(context.Background())
	f := e.hub.CurrentFeed()
	if f == nil {
		t.Fatal("no feed published")
	}
	return f
}

// report marks the given nodes' edges as seen now.
func (e *feedEnv) report(t *testing.T, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if err := e.hub.Report(context.Background(), configsync.Status{EdgeID: id}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestFeedDownAfterLiveWindow(t *testing.T) {
	e := newFeedEnv(t)
	a := e.enroll(t, "edge-a", "192.0.2.1")
	b := e.enroll(t, "edge-b", "192.0.2.2")
	noAddr := e.enroll(t, "edge-noaddr")
	e.report(t, a.NodeID, b.NodeID)

	f1 := e.tick(t)
	if f1.Epoch != e.store.Epoch() || len(f1.Down) != 0 || f1.MaxStale != edgeconfig.Duration(5*time.Minute) || !f1.Generated.Equal(e.clk.Now()) {
		t.Fatalf("first feed = %+v", f1)
	}

	// b stops polling; a keeps going. After LiveWindow b is down.
	for range 4 {
		e.clk.Advance(30 * time.Second)
		e.report(t, a.NodeID)
	}
	f2 := e.tick(t)
	if !reflect.DeepEqual(f2.Down, []string{b.NodeID}) || f2.Seq <= f1.Seq {
		t.Fatalf("feed = %+v, want only %s down with a higher seq than %d", f2, b.NodeID, f1.Seq)
	}
	_ = noAddr // never reported, but has no addresses: never down

	// Unchanged state: no new feed until the heartbeat is due.
	e.clk.Advance(30 * time.Second)
	e.report(t, a.NodeID)
	if f := e.tick(t); f.Seq != f2.Seq {
		t.Fatalf("feed republished without change or heartbeat: %d -> %d", f2.Seq, f.Seq)
	}
	e.clk.Advance(30 * time.Second)
	e.report(t, a.NodeID)
	f3 := e.tick(t)
	if f3.Seq != f2.Seq+1 || !reflect.DeepEqual(f3.Down, f2.Down) || !f3.Generated.After(f2.Generated) {
		t.Fatalf("heartbeat feed = %+v, want seq %d with the same down list", f3, f2.Seq+1)
	}

	// b polls again: removed at once.
	e.report(t, b.NodeID)
	f4 := e.tick(t)
	if len(f4.Down) != 0 || f4.Seq != f3.Seq+1 {
		t.Fatalf("after b recovered: %+v", f4)
	}
}

func TestFeedGracePeriods(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := &feedEnv{testEnv: newFleetEnv(t, clk), clk: clk}
	e.svc.startFleet()
	silent := e.enroll(t, "silent", "192.0.2.1") // never polls

	// Nothing at all is published during the start grace period.
	e.clk.Advance(89 * time.Second)
	e.svc.fleetTick(ctx)
	if f := e.hub.CurrentFeed(); f != nil {
		t.Fatalf("feed published during the start grace period: %+v", f)
	}
	e.clk.Advance(time.Second)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, []string{silent.NodeID}) {
		t.Fatalf("down = %v, want the silent node after the grace period", f.Down)
	}
	// Restarting the loop restarts the grace period.
	e.svc.startFleet()
	e.clk.Advance(80 * time.Second)
	before := e.hub.CurrentFeed()
	e.svc.fleetTick(ctx)
	if f := e.hub.CurrentFeed(); f.Seq != before.Seq {
		t.Fatalf("feed republished during the restart grace period: %+v", f)
	}
	e.clk.Advance(20 * time.Second)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, []string{silent.NodeID}) || f.Seq <= before.Seq {
		t.Fatalf("feed = %+v, want the silent node with a newer seq after the grace period", f)
	}

	// A node enrolled later gets its own grace period.
	late := e.enroll(t, "late", "192.0.2.2")
	e.clk.Advance(60 * time.Second)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, []string{silent.NodeID}) {
		t.Fatalf("down = %v, the late node is still in its grace period", f.Down)
	}
	e.clk.Advance(31 * time.Second)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, sortedIDs(silent.NodeID, late.NodeID)) {
		t.Fatalf("down = %v, want both", f.Down)
	}
}

func sortedIDs(ids ...string) []string {
	out := append([]string(nil), ids...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// A restarted control plane has not heard from the edges yet, so during
// its start grace period it publishes nothing: edges keep their last feed
// and its down list, instead of taking a newer one that forgot dead nodes.
func TestFeedRestartKeepsDownList(t *testing.T) {
	ctx := context.Background()
	e := newFeedEnv(t)
	live := e.enroll(t, "live", "192.0.2.1")
	dead1 := e.enroll(t, "dead-1", "192.0.2.2")
	dead2 := e.enroll(t, "dead-2", "192.0.2.3")
	e.clk.Advance(2 * time.Minute)
	e.report(t, live.NodeID)
	before := e.tick(t)
	wantDown := sortedIDs(dead1.NodeID, dead2.NodeID)
	if !reflect.DeepEqual(before.Down, wantDown) {
		t.Fatalf("down = %v, want %v", before.Down, wantDown)
	}

	// The loop restarts in-process: the Hub keeps serving the last feed.
	e.svc.startFleet()
	e.clk.Advance(30 * time.Second)
	e.report(t, live.NodeID)
	e.svc.fleetTick(ctx)
	if f := e.hub.CurrentFeed(); f.Seq != before.Seq || !reflect.DeepEqual(f.Down, wantDown) {
		t.Fatalf("feed during the restart grace period = %+v, want %+v unchanged", f, before)
	}

	// A new control plane (Hub and Service) on the same store.
	hub2 := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), Now: e.clk.Now})
	svc2, err := New(Options{Store: e.store, Hub: hub2, Platform: testPlatform(), Logger: quietLogger(), Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	svc2.startFleet()
	for range 3 {
		e.clk.Advance(29 * time.Second)
		if err := hub2.Report(ctx, configsync.Status{EdgeID: live.NodeID}); err != nil {
			t.Fatal(err)
		}
		svc2.fleetTick(ctx)
		if f := hub2.CurrentFeed(); f != nil {
			t.Fatalf("new control plane published %+v during its start grace period", f)
		}
	}
	e.clk.Advance(5 * time.Second)
	svc2.fleetTick(ctx)
	if f := hub2.CurrentFeed(); f == nil || f.Seq <= before.Seq || !reflect.DeepEqual(f.Down, wantDown) {
		t.Fatalf("first feed after the grace period = %+v, want %v with seq > %d", f, wantDown, before.Seq)
	}
}

// Down masks addresses, so it lists every node with addresses whose edge
// is not live, whatever its state. Otherwise an edge still on an older
// revision would hand out a dead node again as soon as it is drained,
// disabled or deleted, until the staged rollout of the config without it
// reaches that edge (or forever, if the rollout halts).
func TestFeedKeepsDeadNodesWhateverTheirState(t *testing.T) {
	ctx := context.Background()
	e := newFeedEnv(t)
	watcher := e.enroll(t, "watcher", "192.0.2.9")
	dead := e.enroll(t, "dead", "192.0.2.1")
	drained := e.enroll(t, "drained", "192.0.2.2")
	disabled := e.enroll(t, "disabled", "192.0.2.3")
	e.enroll(t, "noaddr")
	if _, _, err := e.svc.SetNodeState(ctx, drained.NodeID, model.NodeDraining); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.SetNodeState(ctx, disabled.NodeID, model.NodeDisabled); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(2 * time.Minute)
	e.applied(t, watcher.NodeID)
	all := sortedIDs(dead.NodeID, drained.NodeID, disabled.NodeID)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, all) {
		t.Fatalf("down = %v, want %v", f.Down, all)
	}

	// The operator drains, then disables the dead node: it stays masked.
	for _, st := range []model.NodeState{model.NodeDraining, model.NodeDisabled} {
		if _, _, err := e.svc.SetNodeState(ctx, dead.NodeID, st); err != nil {
			t.Fatal(err)
		}
		if f := e.tick(t); !reflect.DeepEqual(f.Down, all) {
			t.Fatalf("after setting it %s: down = %v, want %v", st, f.Down, all)
		}
	}

	// Deleted, or its addresses removed: masked until every live edge runs
	// a revision without it.
	if _, err := e.svc.DeleteNode(ctx, dead.NodeID, 0); err != nil {
		t.Fatal(err)
	}
	none := []string{}
	if _, _, err := e.svc.UpdateNode(ctx, drained.NodeID, NodePatch{Addrs: &none}, 0); err != nil {
		t.Fatal(err)
	}
	if f := e.tick(t); !reflect.DeepEqual(f.Down, all) {
		t.Fatalf("right after delete: down = %v, want %v", f.Down, all)
	}
	e.applied(t, watcher.NodeID)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, []string{disabled.NodeID}) {
		t.Fatalf("once the live edges applied the change: down = %v, want only %s", f.Down, disabled.NodeID)
	}
}

// The add budget is a share of the nodes whose addresses are in steering
// answers (active nodes, and draining ones kept by the floor). A big drain
// must not let one tick withdraw every active node.
func TestFeedAddBudgetCountsSteeredNodes(t *testing.T) {
	e := newFeedEnv(t)
	mk := func(id string, st model.NodeState, addr string) *model.Node {
		return &model.Node{Meta: model.Meta{ID: id}, Name: strings.ReplaceAll(id, "_", "-"), State: st, Weight: 1, Addrs: []string{addr}}
	}
	var nodes []*model.Node
	for i := range 10 {
		nodes = append(nodes, mk(fmt.Sprintf("nd_a%02d", i), model.NodeActive, fmt.Sprintf("198.51.100.%d", i+1)))
	}
	for i := range 20 {
		nodes = append(nodes, mk(fmt.Sprintf("nd_d%02d", i), model.NodeDraining, fmt.Sprintf("203.0.113.%d", i+1)))
	}
	// No active node or static address has IPv6: the floor keeps these.
	nodes = append(nodes, mk("nd_f0", model.NodeDraining, "2001:db8::1"), mk("nd_f1", model.NodeDraining, "2001:db8::2"))
	e.putNodes(t, nodes...)

	// 12 steered nodes: ceil(34% of 12) = 5 additions; the 20 draining
	// IPv4 nodes are not in answers, so masking them withdraws nothing.
	f := e.tick(t)
	var steered, drainingV4 int
	for _, id := range f.Down {
		if strings.HasPrefix(id, "nd_d") {
			drainingV4++
		} else {
			steered++
		}
	}
	if steered != 5 || drainingV4 != 20 {
		t.Fatalf("down = %v: %d steered nodes (want 5) and %d unsteered (want 20)", f.Down, steered, drainingV4)
	}
}

func TestFeedAddRateLimit(t *testing.T) {
	e := newFeedEnv(t)
	var ids []string
	for i := range 6 {
		ids = append(ids, e.enroll(t, fmt.Sprintf("edge-%d", i), fmt.Sprintf("192.0.2.%d", i+1)).NodeID)
	}
	ids = sortedIDs(ids...)
	e.clk.Advance(2 * time.Minute) // past every grace period; nobody ever polled

	// ceil(34% of 6) = 3 additions per minute.
	f1 := e.tick(t)
	if !reflect.DeepEqual(f1.Down, ids[:3]) {
		t.Fatalf("first minute: down = %v, want %v", f1.Down, ids[:3])
	}
	e.clk.Advance(30 * time.Second)
	if f := e.tick(t); !reflect.DeepEqual(f.Down, ids[:3]) {
		t.Fatalf("within the minute: down = %v", f.Down)
	}
	// One node comes back: removal is immediate and frees no add budget.
	e.report(t, ids[0])
	if f := e.tick(t); !reflect.DeepEqual(f.Down, ids[1:3]) {
		t.Fatalf("after recovery: down = %v", f.Down)
	}
	e.clk.Advance(31 * time.Second)
	e.report(t, ids[0])
	if f := e.tick(t); !reflect.DeepEqual(f.Down, ids[1:]) {
		t.Fatalf("next minute: down = %v, want %v", f.Down, ids[1:])
	}

	// A single node: at least one addition per minute is always allowed.
	fs, _ := newFleetState(Options{})
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	one := []*model.Node{{Meta: model.Meta{ID: "nd_1"}, State: model.NodeActive, Addrs: []string{"192.0.2.1"}}}
	in := feedInput{now: now, epoch: "e", nodes: one, steered: map[string]bool{"nd_1": true}, liveWindow: time.Minute}
	if f, _ := fs.nextFeed(in); !reflect.DeepEqual(f.Down, []string{"nd_1"}) {
		t.Fatalf("single node: %+v", f)
	}
}

// The down list never outgrows what a feed may carry: nodes kept only
// until edges catch up give way first, oldest first.
func TestFeedGoneNodesBounded(t *testing.T) {
	fs, _ := newFleetState(Options{})
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	live := []configsync.EdgeState{{Status: configsync.Status{EdgeID: "watcher"}, Live: true}} // never catches up
	for i := range configsync.MaxEdges {
		fs.down[fmt.Sprintf("nd_old%05d", i)] = true
	}
	var nodes []*model.Node
	for i := range 3 {
		nodes = append(nodes, &model.Node{Meta: model.Meta{ID: fmt.Sprintf("nd_new%d", i)}, State: model.NodeDraining, Addrs: []string{fmt.Sprintf("192.0.2.%d", i+1)}})
	}
	f, _ := fs.nextFeed(feedInput{now: now, epoch: "e", rev: 7, nodes: nodes, edges: live, liveWindow: time.Minute})
	if f == nil || len(f.Down) != configsync.MaxEdges || f.Down[0] != "nd_new0" || !slices.Contains(f.Down, "nd_new2") || slices.Contains(f.Down, "nd_old00000") {
		t.Fatalf("down list of %d entries starting %v", len(f.Down), f.Down[:3])
	}
}

func TestFeedSeqSurvivesRestart(t *testing.T) {
	e := newFeedEnv(t)
	f1 := e.tick(t)
	if f1.Seq < uint64(e.clk.Now().Add(-e.hub.LiveWindow()).UnixMilli()) {
		t.Fatalf("seq %d not seeded from the clock", f1.Seq)
	}
	// A restarted loop (or control plane with a slower clock) keeps
	// increasing the sequence.
	e.clk.Advance(-time.Hour)
	e.svc.startFleet()
	e.clk.Advance(e.hub.LiveWindow())
	if f2 := e.tick(t); f2.Seq <= f1.Seq {
		t.Fatalf("seq went from %d to %d across a restart", f1.Seq, f2.Seq)
	}
}

func TestRunPublishesFeed(t *testing.T) {
	// A short LiveWindow keeps the start grace period short.
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger(), LiveWindow: 50 * time.Millisecond})
	e := newEnv(t, func(o *Options) { o.FeedInterval = 10 * time.Millisecond; o.Hub = hub })
	e.hub = hub
	e.run(t)
	waitFor(t, 5*time.Second, "first feed", func() bool { return e.hub.CurrentFeed() != nil })
	if f := e.svc.FleetFeed(); f == nil || f.Epoch != e.store.Epoch() {
		t.Fatalf("FleetFeed = %+v", f)
	}
}

func TestNodeViews(t *testing.T) {
	ctx := context.Background()
	e := newFeedEnv(t)
	a := e.enroll(t, "edge-a", "192.0.2.1")
	b := e.enroll(t, "edge-b", "192.0.2.2")
	if err := e.hub.Report(ctx, configsync.Status{
		EdgeID: a.NodeID, Applied: configsync.Version{Epoch: "e", Rev: 7}, Cohort: "canary",
		Labels: map[string]string{"region": "eu"}, Alarms: []string{"stale"}, Unhealthy: []string{"p/o1", "p/o2"}, Tunnels: []string{"t1"},
	}); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(100 * time.Second)
	if err := e.hub.Report(ctx, configsync.Status{EdgeID: a.NodeID, Applied: configsync.Version{Epoch: "e", Rev: 7}, Alarms: []string{"stale"}, Unhealthy: []string{"p/o1", "p/o2"}}); err != nil {
		t.Fatal(err)
	}
	e.tick(t)

	views, err := e.svc.Nodes(ctx)
	if err != nil || len(views) != 2 {
		t.Fatalf("Nodes = %+v, %v", views, err)
	}
	byID := map[string]NodeView{views[0].ID: views[0], views[1].ID: views[1]}
	va, vb := byID[a.NodeID], byID[b.NodeID]
	if va.Observed == nil || !va.Observed.Live || va.Observed.Applied.Rev != 7 || va.Observed.Unhealthy != 2 ||
		!reflect.DeepEqual(va.Observed.Alarms, []string{"stale"}) || va.Down || va.TokenSHA256 != "" {
		t.Fatalf("view of a = %+v (observed %+v)", va, va.Observed)
	}
	if vb.Observed != nil || !vb.Down {
		t.Fatalf("view of b = %+v, want unobserved and down", vb)
	}
	v, err := e.svc.GetNodeView(ctx, b.NodeID)
	if err != nil || !v.Down || v.Name != "edge-b" {
		t.Fatalf("GetNodeView = %+v, %v", v, err)
	}
	b2, _ := json.Marshal(v)
	if !strings.Contains(string(b2), `"name":"edge-b"`) || !strings.Contains(string(b2), `"down":true`) || strings.Contains(string(b2), "token_sha256") {
		t.Fatalf("view JSON = %s", b2)
	}
	if _, err := e.svc.GetNodeView(ctx, "nd_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing node view = %v", err)
	}
}

// ---- scaling plan ------------------------------------------------------------------

type failingProvider struct{ fleet.StaticProvider }

func (p *failingProvider) List(context.Context) ([]fleet.Instance, error) {
	return nil, errors.New("api down")
}

func TestFleetPlan(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	if _, err := e.svc.FleetPlan(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("FleetPlan without planner = %v", err)
	}

	clk := newFakeClock()
	static := &fleet.StaticProvider{ProviderName: "manual", Instances: []fleet.Instance{
		{ID: "i1", Region: "eu", State: fleet.StateRunning, Addrs: mustAddrs("192.0.2.1"), Created: clk.Now()},
		{ID: "i2", Region: "eu", State: fleet.StateRunning, Addrs: mustAddrs("192.0.2.2"), Created: clk.Now().Add(time.Hour)},
	}}
	broken := &failingProvider{fleet.StaticProvider{ProviderName: "broken"}}
	e = newFleetEnv(t, clk, func(o *Options) {
		o.Planner = &fleet.PlannerConfig{
			Providers: []fleet.Provider{static, broken},
			Targets: []fleet.Target{
				{Provider: "manual", Region: "eu", Count: 1},
				{Provider: "manual", Region: "us", Size: "s", Count: 1},
				{Provider: "broken", Region: "eu", Count: 5},
				{Provider: "ghost", Region: "eu", Count: 5},
			},
			Guards: fleet.Guards{MaxDestroyPercent: 100},
		}
	})
	e.enroll(t, "on-i2", "192.0.2.2") // the newest instance runs an active node

	plan, err := e.svc.FleetPlan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Actions) != 2 || plan.Actions[0].Kind != fleet.ActionCreate || plan.Actions[0].Region != "us" ||
		plan.Actions[1].Kind != fleet.ActionDrain || plan.Actions[1].InstanceID != "i2" || plan.Actions[1].NodeID == "" {
		t.Fatalf("actions = %+v", plan.Actions)
	}
	held := strings.Join(plan.Held, "\n")
	for _, want := range []string{"provider broken: listing instances failed", "target broken/eu not planned", "target ghost/eu not planned"} {
		if !strings.Contains(held, want) {
			t.Errorf("held = %q, want it to mention %q", held, want)
		}
	}

	if _, err := New(Options{Store: e.store, Hub: e.hub, Planner: &fleet.PlannerConfig{Providers: []fleet.Provider{static, static}}}); err == nil {
		t.Fatal("New accepted duplicate provider names")
	}
}

func mustAddrs(ips ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, netip.MustParseAddr(ip))
	}
	return out
}

func TestNewFleetOptions(t *testing.T) {
	st := store.NewMemory()
	t.Cleanup(func() { st.Close() })
	hub := configsync.NewHub(configsync.HubOptions{Logger: quietLogger()})
	if _, err := New(Options{Store: st, Hub: hub, NodeTokenTTL: -1}); err == nil {
		t.Fatal("negative NodeTokenTTL accepted")
	}
	svc, err := New(Options{Store: st, Hub: hub, Platform: compile.Platform{}})
	if err != nil {
		t.Fatal(err)
	}
	if svc.fleet.tokenTTL != defaultNodeTokenTTL || svc.fleet.feedInterval != defaultFeedInterval {
		t.Fatalf("defaults: ttl=%v interval=%v", svc.fleet.tokenTTL, svc.fleet.feedInterval)
	}
}

func TestDrainUndrain(t *testing.T) {
	ctx := context.Background()
	e := newFleetEnv(t, newFakeClock())
	id := e.enroll(t, "edge-1", "192.0.2.1")

	n, _, err := e.svc.DrainNode(ctx, id.NodeID, 0)
	if err != nil || n.State != model.NodeDraining {
		t.Fatalf("DrainNode = %+v, %v", n, err)
	}
	if n, _, err = e.svc.DrainNode(ctx, id.NodeID, n.Version); err != nil || n.State != model.NodeDraining {
		t.Fatalf("draining twice = %+v, %v", n, err)
	}
	if _, _, err := e.svc.UndrainNode(ctx, id.NodeID, n.Version+5); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale If-Match = %v", err)
	}
	if n, _, err = e.svc.UndrainNode(ctx, id.NodeID, n.Version); err != nil || n.State != model.NodeActive {
		t.Fatalf("UndrainNode = %+v, %v", n, err)
	}
	if !e.svc.Authorize(id.Token, id.NodeID) {
		t.Fatal("drain and undrain must not touch the token")
	}

	// A disabled node is neither drained nor undrained: either would put
	// its addresses back into steering.
	if _, _, err := e.svc.SetNodeState(ctx, id.NodeID, model.NodeDisabled); err != nil {
		t.Fatal(err)
	}
	for name, op := range map[string]func(context.Context, string, uint64) (*model.Node, model.Rev, error){
		"drain": e.svc.DrainNode, "undrain": e.svc.UndrainNode,
	} {
		if _, _, err := op(ctx, id.NodeID, 0); !isValidation(err) {
			t.Errorf("%s of a disabled node = %v, want a validation error", name, err)
		}
	}
	if got, _ := e.svc.GetNode(ctx, id.NodeID); got.State != model.NodeDisabled {
		t.Fatalf("state = %s", got.State)
	}
	if _, _, err := e.svc.DrainNode(ctx, "nd_missing", 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("drain of a missing node = %v", err)
	}

	v := e.svc.NodeViewOf(n)
	if v.ID != id.NodeID || v.TokenSHA256 != "" {
		t.Fatalf("NodeViewOf = %+v", v)
	}
}

func TestDeleteJoinTokenIfMatch(t *testing.T) {
	ctx := context.Background()
	e := newFleetEnv(t, newFakeClock())
	_, jt := e.joinToken(t, 1, model.NodeDefaults{})
	if _, err := e.svc.DeleteJoinToken(ctx, jt.ID, jt.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale If-Match = %v", err)
	}
	if _, err := e.svc.DeleteJoinToken(ctx, jt.ID, jt.Version); err != nil {
		t.Fatal(err)
	}
}

func TestJoinTokenTableBounded(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	e := newFleetEnv(t, clk)
	e.svc.fleet.maxJoinTokens = 3

	used, _ := e.joinToken(t, 1, model.NodeDefaults{})
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: used, Name: "n1"}, "192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	e.joinToken(t, 1, model.NodeDefaults{})
	e.joinToken(t, 1, model.NodeDefaults{})
	// Full: the used-up token is pruned to make room.
	e.joinToken(t, 1, model.NodeDefaults{})
	list, _ := e.svc.ListJoinTokens(ctx)
	if len(list) != 3 {
		t.Fatalf("%d tokens stored, want 3", len(list))
	}
	for _, jt := range list {
		if jt.Uses != 0 {
			t.Fatalf("the used-up token was kept: %+v", jt)
		}
	}
	// Full of usable tokens: refused.
	if _, _, _, err := e.svc.CreateJoinToken(ctx, "", 0, 1, model.NodeDefaults{}); !isValidation(err) {
		t.Fatalf("creating past the limit = %v", err)
	}
	// Once they expire, room is made again.
	clk.Advance(2 * time.Hour)
	if _, _, _, err := e.svc.CreateJoinToken(ctx, "", 0, 1, model.NodeDefaults{}); err != nil {
		t.Fatalf("creating after expiry = %v", err)
	}
	if list, _ := e.svc.ListJoinTokens(ctx); len(list) != 1 {
		t.Fatalf("%d tokens stored after pruning, want 1", len(list))
	}
}

func TestEnrollMaxUses(t *testing.T) {
	ctx := context.Background()
	e := newFleetEnv(t, newFakeClock())
	plain, jt := e.joinToken(t, 3, model.NodeDefaults{Region: "eu"})
	for i := range 3 {
		id, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain, Name: fmt.Sprintf("edge-%d", i)}, fmt.Sprintf("192.0.2.%d", i+1))
		if err != nil {
			t.Fatalf("enrollment %d: %v", i, err)
		}
		if n, _ := e.svc.GetNode(ctx, id.NodeID); n.Region != "eu" {
			t.Fatalf("node %d region = %q, want the token default", i, n.Region)
		}
	}
	if _, err := e.svc.Enroll(ctx, configsync.EnrollRequest{JoinToken: plain, Name: "edge-x"}, "192.0.2.9"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("fourth enrollment = %v, want ErrUnauthorized", err)
	}
	if got, _ := e.svc.GetJoinToken(ctx, jt.ID); got.Uses != 3 {
		t.Fatalf("uses = %d, want 3", got.Uses)
	}
}

func TestRotateDoesNotWriteForBadTokens(t *testing.T) {
	ctx := context.Background()
	e := newFleetEnv(t, newFakeClock())
	id := e.enroll(t, "edge-1", "192.0.2.1")
	before := e.store.Rev()
	for range 3 {
		if _, err := e.svc.RotateNodeToken(ctx, id.NodeID, "wrong"); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("err = %v", err)
		}
	}
	if e.store.Rev() != before {
		t.Fatalf("refused rotations committed revisions: %d -> %d", before, e.store.Rev())
	}
}
