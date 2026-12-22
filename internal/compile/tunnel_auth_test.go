package compile

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
)

// tunnelKey is a registered key of alg, as the control plane stores it.
func tunnelKey(t testing.TB, alg string, seed byte) model.TunnelKey {
	t.Helper()
	b := slices.Repeat([]byte{seed}, 32)
	var pub crypto.PublicKey = ed25519.NewKeyFromSeed(b).Public()
	if alg == edgeconfig.AlgMLDSA65 {
		priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), b)
		if err != nil {
			t.Fatal(err)
		}
		pub = priv.PublicKey()
	}
	k := edgeconfig.TrustedKey{Alg: alg, Pub: pub}
	entry, err := edgeconfig.NewTunnelKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := edgeconfig.EncodeTunnelKeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	return model.TunnelKey{ID: entry.ID, Alg: alg, Fingerprint: "sha256:" + hash('0'), PublicKeyPEM: string(pem), CreatedAt: now}
}

func compileTunnels(t testing.TB, at time.Time, tunnels ...*model.Tunnel) []edgeconfig.Tunnel {
	t.Helper()
	in := newInput()
	in.Now = at
	for _, tn := range tunnels {
		tn.Normalize()
	}
	in.Tunnels = tunnels
	cfg, err := Compile(in)
	if err != nil {
		t.Fatal(err)
	}
	if err := edgeconfig.Encode(io.Discard, cfg); err != nil {
		t.Fatal(err)
	}
	return cfg.Tunnels
}

func namedTunnel(id string, mod func(*model.Tunnel)) *model.Tunnel {
	tn := &model.Tunnel{Meta: model.Meta{ID: id}, Name: "name-" + strings.TrimPrefix(id, "tn_"), SecretSHA256: hash('1')}
	mod(tn)
	return tn
}

func TestModelAndConfigAgree(t *testing.T) {
	if model.NoTunnelSecret != edgeconfig.NoTunnelSecret || !model.IsSHA256Hex(model.NoTunnelSecret) {
		t.Error("the placeholder digest of a tunnel without a secret differs, or an older control plane or edge refuses it")
	}
	if model.MaxTunnelKeys != edgeconfig.MaxTunnelKeys {
		t.Error("MaxTunnelKeys differs")
	}
	if model.TunnelAuthSecret != edgeconfig.TunnelAuthSecret || model.TunnelAuthSecretOrKey != edgeconfig.TunnelAuthSecretOrKey || model.TunnelAuthKey != edgeconfig.TunnelAuthKey {
		t.Error("mode names differ")
	}
}

func TestCompileTunnelAuth(t *testing.T) {
	ed, ml := tunnelKey(t, edgeconfig.AlgEd25519, 1), tunnelKey(t, edgeconfig.AlgMLDSA65, 2)
	keys := []model.TunnelKey{ed, ml}
	end := now.Add(24 * time.Hour)
	out := compileTunnels(t, now,
		namedTunnel("tn_a", func(tn *model.Tunnel) { tn.Auth = model.TunnelAuthSecret }),
		namedTunnel("tn_b", func(tn *model.Tunnel) { tn.PreviousSecretSHA256, tn.PreviousSecretExpiresAt = hash('2'), end }),
		namedTunnel("tn_c", func(tn *model.Tunnel) {
			tn.Auth, tn.Keys = model.TunnelAuthSecretOrKey, keys
			tn.PreviousSecretSHA256, tn.PreviousSecretExpiresAt = hash('2'), end
		}),
		namedTunnel("tn_d", func(tn *model.Tunnel) {
			tn.Auth, tn.SecretSHA256, tn.Keys = model.TunnelAuthKey, model.NoTunnelSecret, keys
		}),
		namedTunnel("tn_e", func(tn *model.Tunnel) { tn.Auth, tn.SecretSHA256 = model.TunnelAuthKey, model.NoTunnelSecret }),
		namedTunnel("tn_f", func(tn *model.Tunnel) { tn.Keys = keys }), // registered ahead of the switch
	)
	for i, want := range []struct {
		secret, mode string
		prev         bool
		keys         int
		plain        bool
	}{
		{hash('1'), "secret", false, 0, true},
		{hash('1'), "secret", true, 0, false},
		{hash('1'), "secret_or_key", true, 2, false},
		{edgeconfig.NoTunnelSecret, "key", false, 2, false},
		{edgeconfig.NoTunnelSecret, "key", false, 0, false},
		{hash('1'), "secret", false, 0, true},
	} {
		tn := out[i]
		a, err := tn.Auth()
		if err != nil {
			t.Fatalf("%s: %v", tn.ID, err)
		}
		if tn.SecretSHA256 != want.secret || a.Mode != want.mode || (a.PreviousSecretSHA256 == hash('2')) != want.prev || len(a.Keys) != want.keys {
			t.Errorf("%s: %+v, %+v", tn.ID, tn, a)
		}
		if want.prev && !a.PreviousSecretExpiresAt.Equal(end) {
			t.Errorf("%s: grace ends %s", tn.ID, a.PreviousSecretExpiresAt)
		}
		if plain := tn.Name == "name-"+strings.TrimPrefix(tn.ID, "tn_"); plain != want.plain {
			t.Errorf("%s: name %.60q", tn.ID, tn.Name)
		}
		for _, k := range a.Keys {
			if _, err := k.Parse(); err != nil {
				t.Errorf("%s: %v", tn.ID, err)
			}
		}
	}
}

// TestCompileDropsExpiredPreviousSecret: the control plane's clock decides
// what is published, so an edge whose clock is wrong stops accepting the
// previous secret with the first config after the end.
func TestCompileDropsExpiredPreviousSecret(t *testing.T) {
	end := now.Add(time.Hour)
	for at, published := range map[time.Duration]bool{-time.Second: true, 0: false, time.Hour: false} {
		tn := namedTunnel("tn_a", func(tn *model.Tunnel) { tn.PreviousSecretSHA256, tn.PreviousSecretExpiresAt = hash('2'), end })
		out := compileTunnels(t, end.Add(at), tn)[0]
		if got := strings.Contains(out.Name, hash('2')); got != published {
			t.Errorf("compiled %v from the end: published %v", at, got)
		}
		if !published && out.Name != "name-a" {
			t.Errorf("compiled %v from the end: name %q", at, out.Name)
		}
	}
}

// TestCompileLeavesOutBadStoredKey: a damaged key record neither ships nor
// stops the config: every other change, revocations included, still goes
// out.
func TestCompileLeavesOutBadStoredKey(t *testing.T) {
	good, mislabelled := tunnelKey(t, edgeconfig.AlgEd25519, 1), tunnelKey(t, edgeconfig.AlgEd25519, 2)
	garbage := tunnelKey(t, edgeconfig.AlgEd25519, 3)
	mislabelled.ID = "0000000000000000"
	garbage.PublicKeyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
	for _, bad := range []model.TunnelKey{mislabelled, garbage} {
		if _, err := TunnelKeyEntry(bad); err == nil {
			t.Errorf("key %s: no error", bad.ID)
		}
	}
	out := compileTunnels(t, now, namedTunnel("tn_a", func(tn *model.Tunnel) {
		tn.Auth, tn.SecretSHA256, tn.Keys = model.TunnelAuthKey, model.NoTunnelSecret, []model.TunnelKey{good, mislabelled, garbage}
	}))[0]
	a, err := out.Auth()
	if err != nil || len(a.Keys) != 1 || a.Keys[0].ID != good.ID {
		t.Fatalf("%+v, %v", a, err)
	}
	// All of them damaged: the tunnel stays in mode key, with none.
	out = compileTunnels(t, now, namedTunnel("tn_a", func(tn *model.Tunnel) {
		tn.Auth, tn.SecretSHA256, tn.Keys = model.TunnelAuthKey, model.NoTunnelSecret, []model.TunnelKey{garbage}
	}))[0]
	if a, err := out.Auth(); err != nil || a.Mode != "key" || len(a.Keys) != 0 || out.SecretSHA256 != edgeconfig.NoTunnelSecret {
		t.Fatalf("%+v, %+v, %v", out, a, err)
	}
}

// TestTunnelEntrySize pins what registered keys add to the config: the
// numbers behind the advice on batching a large migration (the rollout
// guard holds a revision whose tunnels section more than doubles above
// 1 MiB).
func TestTunnelEntrySize(t *testing.T) {
	size := func(mode string, keys ...model.TunnelKey) int {
		tn := namedTunnel("tn_a", func(tn *model.Tunnel) { tn.Auth, tn.Keys = mode, keys })
		b, err := json.Marshal(compileTunnels(t, now, tn)[0])
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	plain := size("")
	for _, tc := range []struct {
		alg      string
		min, max int
	}{{edgeconfig.AlgEd25519, 100, 250}, {edgeconfig.AlgMLDSA65, 2600, 2800}} {
		got := size(model.TunnelAuthSecretOrKey, tunnelKey(t, tc.alg, 1)) - plain
		t.Logf("%s: one key on a tunnel adds %d bytes to its %d", tc.alg, got, plain)
		if got < tc.min || got > tc.max {
			t.Errorf("%s: one key adds %d bytes, want %d to %d", tc.alg, got, tc.min, tc.max)
		}
	}
	var keys []model.TunnelKey
	for i := range model.MaxTunnelKeys {
		keys = append(keys, tunnelKey(t, edgeconfig.AlgMLDSA65, byte(i+1)))
	}
	if got := size(model.TunnelAuthSecretOrKey, keys...); got > 24<<10 {
		t.Errorf("a tunnel with %d ML-DSA-65 keys takes %d bytes", len(keys), got)
	} else {
		t.Logf("a tunnel with %d ML-DSA-65 keys takes %d bytes", len(keys), got)
	}
}

func BenchmarkCompileTunnels(b *testing.B) {
	var keys []model.TunnelKey
	for i := range model.MaxTunnelKeys {
		keys = append(keys, tunnelKey(b, edgeconfig.AlgMLDSA65, byte(i+1)))
	}
	slices.SortFunc(keys, func(x, y model.TunnelKey) int { return strings.Compare(x.ID, y.ID) })
	tunnels := make([]*model.Tunnel, model.MaxTunnels)
	for i := range tunnels {
		tunnels[i] = namedTunnel(fmt.Sprintf("tn_%04d", i), func(tn *model.Tunnel) { tn.Auth, tn.Keys = model.TunnelAuthSecretOrKey, keys })
	}
	for b.Loop() {
		for _, tn := range tunnels {
			compileTunnel(tn, now)
		}
	}
}
