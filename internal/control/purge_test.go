package control

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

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

	first := clock.Now()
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
	if err != nil || res.Retained != 0 || !res.PurgedBefore.Equal(clock.Now()) {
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
	if len(in.PurgeStates) != 1 {
		t.Fatalf("purge states = %d", len(in.PurgeStates))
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
