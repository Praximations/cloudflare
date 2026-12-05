package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

func base64Std(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

func TestPlatformSecret(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	a, err := e.svc.platformSecret(ctx)
	if err != nil || len(a) != platformSecretLen {
		t.Fatalf("secret %d bytes, %v", len(a), err)
	}
	b, err := e.svc.platformSecret(ctx)
	if err != nil || string(a) != string(b) {
		t.Fatal("the secret must be cached")
	}
	// A second service over the same store reads the stored secret.
	svc2, err := New(Options{Store: e.store, Hub: e.hub, Platform: testPlatform(), Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := svc2.platformSecret(ctx)
	if err != nil || string(c) != string(a) {
		t.Fatalf("second service secret differs (%v)", err)
	}
	// It is stored as a system item.
	err = e.store.View(ctx, func(tx store.Tx) error {
		doc, err := tx.Get(model.KindSystem, platformSecretItemID)
		if err == nil && len(doc.Data) == 0 {
			t.Error("empty secret document")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// Client secrets are 32 random bytes, base64url.
	s1, err := newClientSecret()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(s1)
	if err != nil || len(raw) != clientSecretLen {
		t.Errorf("client secret %q: %v", s1, err)
	}
	if s2, _ := newClientSecret(); s2 == s1 {
		t.Error("client secrets repeat")
	}
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestSecretsNotLogged(t *testing.T) {
	ctx := context.Background()
	var logs syncBuffer
	e := newEnv(t, func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	z := e.zone(t, "example.com")
	tok, s1, _, err := e.svc.CreateServiceToken(ctx, z.ID, ServiceTokenRequest{Name: "ci"})
	if err != nil {
		t.Fatal(err)
	}
	_, s2, _, err := e.svc.RotateServiceToken(ctx, z.ID, tok.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	tn, s3, _, err := e.svc.CreateTunnel(ctx, TunnelRequest{Name: "office"})
	if err != nil {
		t.Fatal(err)
	}
	_, s4, _, err := e.svc.RotateTunnelSecret(ctx, tn.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := e.svc.platformSecret(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if !strings.Contains(out, "service token created") || !strings.Contains(out, "tunnel secret rotated") {
		t.Fatalf("expected audit logs, got:\n%s", out)
	}
	for _, s := range []string{s1, s2, s3, s4, sha256Hex(s1), sha256Hex(s3), base64.StdEncoding.EncodeToString(platform)} {
		if strings.Contains(out, s) {
			t.Errorf("a secret or its hash was logged:\n%s", out)
		}
	}
}
