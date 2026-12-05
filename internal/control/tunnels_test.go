package control

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func TestTunnels(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	tn, secret, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: " office ", Description: "office connector"})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(secret); err != nil || len(raw) != 32 {
		t.Fatalf("secret %q: %v", secret, err)
	}
	if tn.SecretSHA256 != "" || tn.Name != "office" || !strings.HasPrefix(tn.ID, model.PrefixTunnel+"_") {
		t.Fatalf("tunnel = %+v", tn)
	}
	var stored *model.Tunnel
	_ = e.store.View(ctx, func(tx store.Tx) error {
		stored, err = store.Get[*model.Tunnel](tx, model.KindTunnel, tn.ID)
		return err
	})
	if stored == nil || stored.SecretSHA256 != sha256Hex(secret) {
		t.Fatalf("stored = %+v", stored)
	}
	got, err := e.svc.GetTunnel(ctx, tn.ID)
	if err != nil || got.SecretSHA256 != "" {
		t.Fatalf("GetTunnel = %+v, %v", got, err)
	}
	all, err := e.svc.ListTunnels(ctx)
	if err != nil || len(all) != 1 || all[0].SecretSHA256 != "" {
		t.Fatalf("ListTunnels = %+v, %v", all, err)
	}
	if _, _, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: "office"}); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate name: %v", err)
	}
	_, _, _, err = e.svc.CreateTunnel(ctx, TunnelRequest{Name: "Office-"})
	wantValidation(t, err, "name")

	// Rotate.
	if _, _, _, err := e.svc.RotateTunnelSecret(ctx, tn.ID, tn.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale rotate: %v", err)
	}
	rot, secret2, _, err := e.svc.RotateTunnelSecret(ctx, tn.ID, tn.Version)
	if err != nil || secret2 == secret || rot.SecretSHA256 != "" {
		t.Fatalf("rotate = %+v, %v", rot, err)
	}
	_ = e.store.View(ctx, func(tx store.Tx) error {
		stored, err = store.Get[*model.Tunnel](tx, model.KindTunnel, tn.ID)
		return err
	})
	if stored.SecretSHA256 != sha256Hex(secret2) {
		t.Error("rotation did not store the new hash")
	}
	if _, _, _, err := e.svc.RotateTunnelSecret(ctx, "tn_missing", 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("rotate missing: %v", err)
	}

	// Pool origins must reference existing tunnels.
	_, _, err = e.svc.CreatePool(ctx, &model.Pool{Name: "p", Origins: []model.Origin{
		{Name: "ok", Address: "tunnel:" + tn.ID}, {Name: "bad", Address: "tunnel:tn_missing"},
	}})
	wantValidation(t, err, "origins[1].address")
	p, _, err := e.svc.CreatePool(ctx, &model.Pool{Name: "p", Origins: []model.Origin{{Name: "ok", Address: "tunnel:" + tn.ID, Port: 8080}}})
	if err != nil {
		t.Fatal(err)
	}
	p2 := clonePool(p)
	p2.Origins = append(p2.Origins, model.Origin{Name: "bad", Address: "tunnel:tn_gone"})
	_, _, err = e.svc.UpdatePool(ctx, p2)
	wantValidation(t, err, "unknown tunnel")

	// A referenced tunnel cannot be deleted.
	if _, err := e.svc.DeleteTunnel(ctx, tn.ID, 0); !errors.Is(err, ErrInUse) || !strings.Contains(err.Error(), p.ID) {
		t.Fatalf("delete referenced: %v", err)
	}
	// The tunnel is published with its hash only.
	in, err := e.svc.loadInput(ctx)
	if err != nil || len(in.Tunnels) != 1 {
		t.Fatalf("input tunnels: %v %v", in.Tunnels, err)
	}
	if _, err := e.svc.DeletePool(ctx, p.ID, 0); err != nil {
		t.Fatal(err)
	}
	cur, _ := e.svc.GetTunnel(ctx, tn.ID)
	if _, err := e.svc.DeleteTunnel(ctx, tn.ID, cur.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale delete: %v", err)
	}
	if _, err := e.svc.DeleteTunnel(ctx, tn.ID, cur.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.GetTunnel(ctx, tn.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted tunnel: %v", err)
	}
}

func TestTunnelPublished(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	z := e.zone(t, "example.com")
	e.record(t, z.ID, "app", model.TypeA, "192.0.2.1", true)
	tn, _, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: "dc"})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := e.svc.CreatePool(ctx, &model.Pool{Name: "tun", Origins: []model.Origin{{Name: "o", Address: "tunnel:" + tn.ID}}})
	if err != nil {
		t.Fatal(err)
	}
	_, rev, err := e.svc.CreateRoute(ctx, z.ID, &model.Route{Host: "app.example.com", Pools: []string{p.ID}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := e.waitPublished(t, rev)
	if len(cfg.Tunnels) != 1 || cfg.Tunnels[0].ID != tn.ID || len(cfg.Tunnels[0].SecretSHA256) != 64 {
		t.Errorf("published tunnels = %+v", cfg.Tunnels)
	}
}
