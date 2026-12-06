package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func TestPurgeSelectors(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	many := make([]string, model.MaxPurgeValues+1)
	for i := range many {
		many[i] = fmt.Sprintf("tag-%d", i)
	}
	tests := []struct {
		name string
		req  PurgeRequest
		want string // validation substring; "" = accepted
		kind string
		vals []string
	}{
		{"none", PurgeRequest{}, "exactly one of", "", nil},
		{"everything false", PurgeRequest{PurgeEverything: false}, "exactly one of", "", nil},
		{"two", PurgeRequest{PurgeEverything: true, Tags: []string{"a"}}, "not purge_everything and tags", "", nil},
		{"three", PurgeRequest{URLs: []string{"example.com/"}, Prefixes: []string{"example.com/"}, Hosts: []string{"example.com"}}, "urls and prefixes and hosts", "", nil},
		{"empty list", PurgeRequest{Tags: []string{}}, "tags: must hold between 1 and 100", "", nil},
		{"too many", PurgeRequest{Tags: many}, "tags: must hold between 1 and 100", "", nil},
		{"out of zone url", PurgeRequest{URLs: []string{"https://www.example.com/a", "https://www.example.org/a"}}, "urls[1]", "", nil},
		{"out of zone host", PurgeRequest{Hosts: []string{"example.net"}}, "not in zone example.com", "", nil},
		{"suffix trick", PurgeRequest{Hosts: []string{"badexample.com"}}, "hosts[0]", "", nil},
		{"bad scheme", PurgeRequest{URLs: []string{"ftp://www.example.com/a"}}, "scheme", "", nil},
		{"space", PurgeRequest{URLs: []string{"www.example.com/a b"}}, "spaces", "", nil},
		{"no host", PurgeRequest{Prefixes: []string{"/assets/"}}, "prefixes[0]", "", nil},
		{"tag comma", PurgeRequest{Tags: []string{"a,b"}}, "tags[0]", "", nil},
		{"empty tag", PurgeRequest{Tags: []string{" "}}, "tags[0]", "", nil},
		{"everything", PurgeRequest{PurgeEverything: true}, "", PurgeKindEverything, nil},
		{"urls", PurgeRequest{URLs: []string{"HTTPS://WWW.Example.com:8443/Path?q=1#frag", "www.example.com", "example.com?x"}}, "", model.PurgeURL,
			[]string{"example.com/?x", "www.example.com/", "www.example.com/Path?q=1"}},
		{"prefixes", PurgeRequest{Prefixes: []string{"http://img.example.com/assets/", "img.example.com/assets/"}}, "", model.PurgePrefix,
			[]string{"img.example.com/assets/"}},
		{"tags", PurgeRequest{Tags: []string{" Product-42 ", "product-42", "catalog"}}, "", model.PurgeTag, []string{"catalog", "product-42"}},
		{"hosts", PurgeRequest{Hosts: []string{"WWW.example.com.", "example.com"}}, "", model.PurgeHost, []string{"example.com", "www.example.com"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rev := e.store.Rev()
			res, got, err := e.svc.PurgeCache(ctx, z.ID, tc.req)
			if tc.want != "" {
				wantValidation(t, err, tc.want)
				if e.store.Rev() != rev {
					t.Error("a rejected purge changed the revision")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if res.Kind != tc.kind || !slices.Equal(res.Values, tc.vals) || res.ZoneID != z.ID {
				t.Errorf("result = %+v", res)
			}
			if e.zoneContentRev(t, z.ID) != got {
				t.Error("a purge must bump the zone's content revision")
			}
		})
	}
	if _, _, err := e.svc.PurgeCache(ctx, "zn_missing", PurgeRequest{PurgeEverything: true}); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown zone: %v", err)
	}
}

// TestPurgeURLNormalization: a prefix is a scheme only when "://" comes
// before the first '/' or '?' (as the edge's splitPurgeURL reads it), so
// URLs carrying another URL in their path or query are stored as given, and
// the path takes the escaped form the edge's cache keys use.
func TestPurgeURLNormalization(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	tests := []struct {
		kind, in, want string // want "" = rejected; errWant then
		errWant        string
	}{
		{model.PurgeURL, "https://www.example.com/redirect?to=https://other.test/x", "www.example.com/redirect?to=https://other.test/x", ""},
		{model.PurgeURL, "www.example.com/redirect?to=https://other.test/x", "www.example.com/redirect?to=https://other.test/x", ""},
		{model.PurgeURL, "example.com?u=http://other.test/", "example.com/?u=http://other.test/", ""},
		{model.PurgePrefix, "example.com/proxy/http://other.test/", "example.com/proxy/http://other.test/", ""},
		{model.PurgePrefix, "http://example.com/proxy/http://other.test/", "example.com/proxy/http://other.test/", ""},
		{model.PurgeURL, "www.example.com/caf\u00e9?q=\u00e9", "www.example.com/caf%C3%A9?q=\u00e9", ""},
		{model.PurgeURL, "www.example.com/a%41b", "www.example.com/a%41b", ""},
		{model.PurgeURL, "www.example.com/a?", "www.example.com/a?", ""},
		{model.PurgeURL, "other.test/x?to=https://www.example.com/", "", "not in zone"},
		{model.PurgeURL, "ftp://www.example.com/a", "", "scheme"},
		{model.PurgeURL, "www.example.com/%zz", "", "not a valid URL"},
		{model.PurgeURL, "www.example.com/" + strings.Repeat("\u00e9", model.MaxPurgeURLLen/4), "", "longer than"},
	}
	for _, tc := range tests {
		req := PurgeRequest{URLs: []string{tc.in}}
		if tc.kind == model.PurgePrefix {
			req = PurgeRequest{Prefixes: []string{tc.in}}
		}
		res, _, err := e.svc.PurgeCache(ctx, z.ID, req)
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), tc.errWant) {
				t.Errorf("%s %q: err = %v, want it to contain %q", tc.kind, tc.in, err, tc.errWant)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %q: %v", tc.kind, tc.in, err)
			continue
		}
		if len(res.Values) != 1 || res.Values[0] != tc.want {
			t.Errorf("%s %q: values %q, want %q", tc.kind, tc.in, res.Values, tc.want)
		}
	}
}

func TestPurgeRetention(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	z := e.zone(t, "example.com")
	state := func() *model.PurgeState {
		t.Helper()
		var ps *model.PurgeState
		err := e.store.View(ctx, func(tx store.Tx) error {
			var err error
			ps, err = store.Get[*model.PurgeState](tx, model.KindPurgeState, z.ID)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}

	first := clock.Now().Add(defaultMaxClockSkew) // purges are stamped MaxClockSkew ahead
	if _, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: []string{"old"}}); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	res, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{URLs: []string{"www.example.com/a"}})
	if err != nil || res.Retained != 2 || !res.PurgedBefore.IsZero() {
		t.Fatalf("second purge: %+v, %v", res, err)
	}
	// Eight days later the first two purges fold into the watermark.
	clock.Advance(8 * 24 * time.Hour)
	res, _, err = e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Hosts: []string{"img.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Retained != 1 || !res.PurgedBefore.Equal(first.Add(time.Hour)) {
		t.Errorf("after retention: %+v", res)
	}
	ps := state()
	if len(ps.Purges) != 1 || ps.Purges[0].Kind != model.PurgeHost || !ps.PurgedBefore.Equal(first.Add(time.Hour)) {
		t.Errorf("state = %+v", ps)
	}
	// Purge everything raises the watermark and drops covered purges.
	clock.Advance(time.Minute)
	res, _, err = e.svc.PurgeCache(ctx, z.ID, PurgeRequest{PurgeEverything: true})
	if err != nil || res.Retained != 0 || !res.PurgedBefore.Equal(clock.Now().Add(defaultMaxClockSkew)) {
		t.Fatalf("purge everything: %+v, %v", res, err)
	}
	// The record count is bounded.
	for i := range model.MaxPurgesPerZone + 3 {
		clock.Advance(time.Second)
		if _, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: []string{fmt.Sprint(i)}}); err != nil {
			t.Fatal(err)
		}
	}
	if ps := state(); len(ps.Purges) != model.MaxPurgesPerZone || ps.Purges[0].Values[0] != "3" {
		t.Errorf("kept %d purges, oldest %v", len(ps.Purges), ps.Purges[0].Values)
	}

	// The compiled zone carries the pruned state.
	in, err := e.svc.loadInput(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := compile.Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	ps = state()
	var cache *edgeconfig.Cache
	for _, cz := range cfg.Zones {
		if cz.ID == z.ID {
			cache = cz.Cache
		}
	}
	if cache == nil || !cache.PurgedBefore.Equal(ps.PurgedBefore) || len(cache.Purges) != len(ps.Purges) {
		t.Fatalf("compiled cache = %+v; stored watermark %v, %d purges", cache, ps.PurgedBefore, len(ps.Purges))
	}
	for i, p := range cache.Purges {
		if p.Kind != ps.Purges[i].Kind || !p.At.Equal(ps.Purges[i].At) || !slices.Equal(p.Values, ps.Purges[i].Values) {
			t.Fatalf("compiled purge %d = %+v, stored %+v", i, p, ps.Purges[i])
		}
	}
	// Deleting the zone deletes its purge state.
	if _, err := e.svc.DeleteZone(ctx, z.ID, 0); err != nil {
		t.Fatal(err)
	}
	err = e.store.View(ctx, func(tx store.Tx) error {
		_, err := tx.Get(model.KindPurgeState, z.ID)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("purge state survives its zone: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestPurgeClockSkew: purges are stamped MaxClockSkew (default 2s) after
// the request time, because each edge compares them with entry times from
// its own clock: an edge running up to MaxClockSkew ahead still
// invalidates every entry it stored before the purge.
func TestPurgeClockSkew(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		skew, want time.Duration
	}{{0, 2 * time.Second}, {10 * time.Second, 10 * time.Second}} {
		clock := newFakeClock()
		e := newEnv(t, func(o *Options) { o.Now = clock.Now; o.MaxClockSkew = tc.skew })
		z := e.zone(t, "example.com")
		res, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: []string{"a"}})
		if err != nil {
			t.Fatal(err)
		}
		if want := clock.Now().Add(tc.want); !res.At.Equal(want) {
			t.Errorf("skew %v: purge at %v, want %v", tc.skew, res.At, want)
		}
		res, _, err = e.svc.PurgeCache(ctx, z.ID, PurgeRequest{PurgeEverything: true})
		if err != nil {
			t.Fatal(err)
		}
		if want := clock.Now().Add(tc.want); !res.At.Equal(want) || !res.PurgedBefore.Equal(want) {
			t.Errorf("skew %v: purge everything at %v, watermark %v, want %v", tc.skew, res.At, res.PurgedBefore, want)
		}
	}
	st := store.NewMemory()
	defer st.Close()
	if _, err := New(Options{Store: st, Hub: configsync.NewHub(configsync.HubOptions{Logger: quietLogger()}), MaxClockSkew: -time.Second}); err == nil {
		t.Error("a negative MaxClockSkew must be rejected")
	}
}

// TestPurgeGlobalBudget: the purges of all zones together are bounded;
// when a purge exceeds the budget the oldest purges platform-wide fold
// into their zones' watermarks (and those zones' content revisions move).
func TestPurgeGlobalBudget(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	e.svc.limits.purgeBudget = model.PurgeBudget{MaxBytes: 1 << 30, MaxValues: 6}
	a := e.zone(t, "example.com")
	b := e.zone(t, "example.net")
	purge := func(z *model.Zone, tags ...string) *PurgeResult {
		t.Helper()
		clock.Advance(time.Second)
		res, _, err := e.svc.PurgeCache(ctx, z.ID, PurgeRequest{Tags: tags})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	first := purge(a, "a1", "a2")
	purge(b, "b1", "b2")
	purge(a, "a3")
	aRev := e.zoneContentRev(t, a.ID)
	// 5 values retained; 3 more exceed the budget of 6: zone a's oldest
	// purge (2 values) folds into its watermark.
	res := purge(b, "b3", "b4", "b5")
	if res.Retained != 2 || !res.PurgedBefore.IsZero() {
		t.Errorf("zone b: %+v", res)
	}
	got := e.purgeState(t, a.ID)
	if !got.PurgedBefore.Equal(first.At) || len(got.Purges) != 1 || got.Purges[0].Values[0] != "a3" {
		t.Errorf("zone a after the fold: %+v", got)
	}
	if e.zoneContentRev(t, a.ID) == aRev {
		t.Error("folding zone a's purges must bump its content revision")
	}
	// The stored states fit the budget.
	total := 0
	for _, z := range []*model.Zone{a, b} {
		for _, p := range e.purgeState(t, z.ID).Purges {
			total += len(p.Values)
		}
	}
	if total > 6 {
		t.Errorf("%d values retained; the budget is 6", total)
	}
}

// purgeState reads the stored purge state of zone zoneID.
func (e *testEnv) purgeState(t *testing.T, zoneID string) *model.PurgeState {
	t.Helper()
	var ps *model.PurgeState
	err := e.store.View(context.Background(), func(tx store.Tx) error {
		var err error
		ps, err = store.Get[*model.PurgeState](tx, model.KindPurgeState, zoneID)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ps
}
