package control

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func TestCreateRouteRules(t *testing.T) {
	e := newEnv(t)
	z := e.zone(t, "example.com")
	p := e.pool(t, "web", "192.0.2.1")
	tests := []struct {
		name  string
		route model.Route
		want  string // "" = accepted
	}{
		{"exact host", model.Route{Host: "WWW.example.com.", Pools: []string{p.ID}}, ""},
		{"wildcard host", model.Route{Host: "*.example.com", PathPrefix: "/api/", Pools: []string{p.ID}}, ""},
		{"apex", model.Route{Host: "example.com", Pools: []string{p.ID}}, ""},
		{"outside zone", model.Route{Host: "www.example.net", Pools: []string{p.ID}}, "not inside zone"},
		{"unknown pool", model.Route{Host: "www.example.com", Pools: []string{p.ID, "pl_missing"}}, "pools[1]: unknown pool"},
		{"no pools", model.Route{Host: "www.example.com"}, "pools"},
		{"bad prefix", model.Route{Host: "www.example.com", PathPrefix: "api", Pools: []string{p.ID}}, "path_prefix"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.route
			got, rev, err := e.svc.CreateRoute(context.Background(), z.ID, &r)
			if tc.want != "" {
				wantValidation(t, err, tc.want)
				return
			}
			if err != nil {
				t.Fatalf("CreateRoute: %v", err)
			}
			if got.ZoneID != z.ID || got.PathPrefix == "" || got.Host != canonName(tc.route.Host) {
				t.Errorf("route = %+v", got)
			}
			if cr := e.zoneContentRev(t, z.ID); cr != rev {
				t.Errorf("content_rev = %d, want %d", cr, rev)
			}
		})
	}
}

func TestUpdateDeleteRoute(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")
	other := e.zone(t, "example.org")
	p1 := e.pool(t, "one", "192.0.2.1")
	p2 := e.pool(t, "two", "192.0.2.2")
	rt, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{p1.ID}})
	if err != nil {
		t.Fatal(err)
	}
	upd := *rt
	upd.Pools = []string{p2.ID, p1.ID}
	got, _, err := e.svc.UpdateRoute(ctx, z.ID, &upd)
	if err != nil {
		t.Fatalf("UpdateRoute: %v", err)
	}
	if !slices.Equal(got.Pools, []string{p2.ID, p1.ID}) || got.Version != 2 {
		t.Errorf("updated = %+v", got)
	}
	stale := *got
	stale.Version = 1
	if _, _, err := e.svc.UpdateRoute(ctx, z.ID, &stale); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale update: %v, want ErrConflict", err)
	}
	if _, _, err := e.svc.UpdateRoute(ctx, other.ID, got); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("wrong zone: %v, want ErrNotFound", err)
	}
	if _, err := e.svc.GetRoute(ctx, other.ID, rt.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetRoute wrong zone: %v, want ErrNotFound", err)
	}
	if list, err := e.svc.ListRoutes(ctx, z.ID); err != nil || len(list) != 1 {
		t.Errorf("ListRoutes = %d, %v", len(list), err)
	}
	if _, err := e.svc.DeleteRoute(ctx, z.ID, rt.ID, 1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v, want ErrConflict", err)
	}
	if _, err := e.svc.DeleteRoute(ctx, z.ID, rt.ID, 0); err != nil {
		t.Fatalf("DeleteRoute: %v", err)
	}
	if list, _ := e.svc.ListRoutes(ctx, z.ID); len(list) != 0 {
		t.Errorf("routes left: %d", len(list))
	}
}

func TestPools(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	z := e.zone(t, "example.com")

	if _, _, err := e.svc.CreatePool(ctx, &model.Pool{Name: "empty"}); err == nil {
		t.Fatal("pool without origins accepted")
	} else {
		wantValidation(t, err, "origins")
	}
	in := &model.Pool{Name: " web ", Origins: []model.Origin{{Name: "a", Address: "Origin.Example.NET."}},
		HealthCheck: &model.HealthCheck{Type: "http"}}
	p, _, err := e.svc.CreatePool(ctx, in)
	if err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	if p.Name != "web" || p.Strategy != model.LBRoundRobin || p.MinHealthy != 1 || p.Origins[0].Address != "origin.example.net" || p.HealthCheck.Path != "/" {
		t.Errorf("pool not normalised: %+v", p)
	}
	if in.Origins[0].Address != "Origin.Example.NET." || in.HealthCheck.Path != "" {
		t.Error("CreatePool modified its argument")
	}
	rt, _, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "www.example.com", Pools: []string{p.ID}})
	if err != nil {
		t.Fatal(err)
	}

	upd := *p
	upd.Origins = append(slices.Clone(p.Origins), model.Origin{Name: "b", Address: "192.0.2.2", Weight: 5})
	got, _, err := e.svc.UpdatePool(ctx, &upd)
	if err != nil {
		t.Fatalf("UpdatePool: %v", err)
	}
	if len(got.Origins) != 2 || got.Version != 2 {
		t.Errorf("updated = %+v", got)
	}
	stale := *got
	stale.Version = 1
	if _, _, err := e.svc.UpdatePool(ctx, &stale); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale update: %v, want ErrConflict", err)
	}
	bad := *got
	bad.Version = 0
	bad.MinHealthy = 5
	_, _, err = e.svc.UpdatePool(ctx, &bad)
	wantValidation(t, err, "min_healthy")

	if _, err := e.svc.DeletePool(ctx, p.ID, 0); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete used pool: %v, want ErrInUse", err)
	}
	if _, err := e.svc.DeleteRoute(ctx, z.ID, rt.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeletePool(ctx, p.ID, 1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v, want ErrConflict", err)
	}
	if _, err := e.svc.DeletePool(ctx, p.ID, 0); err != nil {
		t.Fatalf("DeletePool: %v", err)
	}
	if _, err := e.svc.GetPool(ctx, p.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("GetPool after delete: %v", err)
	}
	if list, err := e.svc.ListPools(ctx); err != nil || len(list) != 0 {
		t.Errorf("ListPools = %d, %v", len(list), err)
	}
}

func TestPoolHealth(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	p := e.pool(t, "web", "192.0.2.1", "192.0.2.2")
	report := func(edge string, unhealthy ...string) {
		if err := e.hub.Report(ctx, configsync.Status{EdgeID: edge, Unhealthy: unhealthy}); err != nil {
			t.Fatal(err)
		}
	}
	report("edge-b", p.ID+"/o1")
	report("edge-a", p.ID+"/o1", "pl_other/o2")
	report("edge-c")

	got, err := e.svc.PoolHealth(ctx, p.ID)
	if err != nil {
		t.Fatalf("PoolHealth: %v", err)
	}
	want := []OriginHealth{
		{Name: "o1", Key: p.ID + "/o1", Healthy: false, UnhealthyOn: []string{"edge-a", "edge-b"}},
		{Name: "o2", Key: p.ID + "/o2", Healthy: true, UnhealthyOn: []string{}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i].Name != want[i].Name || got[i].Key != want[i].Key || got[i].Healthy != want[i].Healthy || !slices.Equal(got[i].UnhealthyOn, want[i].UnhealthyOn) {
			t.Errorf("origin %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if _, err := e.svc.PoolHealth(ctx, "pl_missing"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing pool: %v", err)
	}
}
