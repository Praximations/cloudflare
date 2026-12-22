package control

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/store"
)

// connectorKey returns the PEM of a connector's public key.
func connectorKey(t testing.TB, alg string, seed byte) string {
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
	out, err := edgeconfig.EncodeTunnelKeyPEM(edgeconfig.TrustedKey{Alg: alg, Pub: pub})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func (e *testEnv) storedTunnel(t testing.TB, id string) *model.Tunnel {
	t.Helper()
	var out *model.Tunnel
	if err := e.store.View(context.Background(), func(tx store.Tx) (err error) {
		out, err = store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// tunnel creates a tunnel in mode auth.
func (e *testEnv) tunnel(t testing.TB, name, auth string) (string, string) {
	t.Helper()
	tn, secret, _, err := e.svc.CreateTunnel(context.Background(), TunnelRequest{Name: name, Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	return tn.ID, secret
}

func kinds(ws []TunnelWarning) []string {
	out := []string{}
	for _, w := range ws {
		out = append(out, w.Kind)
	}
	return out
}

func wantKinds(t testing.TB, what string, ws []TunnelWarning, want ...string) {
	t.Helper()
	if !slices.Equal(kinds(ws), want) {
		t.Errorf("%s: warnings %+v, want %v", what, ws, want)
	}
}

// TestTunnelSecretGrace walks the secret's states: at most two secrets are
// ever valid, and there is always a way to revoke both at once.
func TestTunnelSecretGrace(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	id, s1 := e.tunnel(t, "office", "")
	check := func(what, current, previous string, until time.Time) {
		t.Helper()
		st := e.storedTunnel(t, id)
		want := ""
		if previous != "" {
			want = sha256Hex(previous)
		}
		if st.SecretSHA256 != sha256Hex(current) || st.PreviousSecretSHA256 != want || !st.PreviousSecretExpiresAt.Equal(until) {
			t.Fatalf("%s: stored %+v", what, st)
		}
		if err := st.Validate(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	for _, g := range []time.Duration{-time.Hour, time.Millisecond, model.MaxTunnelSecretGrace + time.Second} {
		_, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, g)
		wantValidation(t, err, "grace")
	}
	check("after refused rotations", s1, "", time.Time{})

	c, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	end := clock.Now().Add(24 * time.Hour)
	s2 := c.Secret
	check("rotated", s2, s1, end)
	if !c.Tunnel.PreviousSecretExpiresAt.Equal(end) || c.Tunnel.PreviousSecretSHA256 != "" || c.Tunnel.SecretSHA256 != "" || c.Rev == 0 {
		t.Errorf("rotated: %+v", c.Tunnel)
	}
	wantKinds(t, "rotated", c.Warnings, WarnTunnelPreviousSecretValid, WarnTunnelGraceOldEdges)
	if m := c.Warnings[0].Message; !strings.Contains(m, end.Format(time.RFC3339)) || !strings.Contains(m, "/api/v1/tunnels/"+id+"/end_secret_grace") {
		t.Errorf("the warning names neither the end nor how to end it early: %s", m)
	}

	// A second grace would leave three secrets valid.
	clock.Advance(24*time.Hour - time.Second)
	_, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour)
	if !errors.Is(err, ErrTunnelGraceActive) || !strings.Contains(err.Error(), end.Format(time.RFC3339)) {
		t.Fatalf("second grace: %v", err)
	}
	check("after the refused second grace", s2, s1, end)

	// Revoking everything is always possible.
	c, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	s3 := c.Secret
	check("rotated with no grace", s3, "", time.Time{})
	wantKinds(t, "rotated with no grace", c.Warnings)

	// Once a grace is over, the next one can begin; reads no longer show it.
	if _, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Hour)
	st, err := e.svc.TunnelStatus(ctx, id)
	if err != nil || !st.PreviousSecretExpiresAt.IsZero() || len(st.Warnings) != 0 {
		t.Errorf("after the grace: %+v, %v", st, err)
	}
	if got, err := e.svc.GetTunnel(ctx, id); err != nil || !got.PreviousSecretExpiresAt.IsZero() {
		t.Errorf("after the grace: %+v, %v", got, err)
	}
	c, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour)
	if err != nil {
		t.Fatalf("a grace after an expired one: %v", err)
	}
	s5 := c.Secret

	// End it early; ending nothing changes nothing.
	c, err = e.svc.EndTunnelSecretGrace(ctx, id, c.Tunnel.Version)
	if err != nil || c.Rev == 0 || c.Secret != "" {
		t.Fatalf("end: %+v, %v", c, err)
	}
	check("ended", s5, "", time.Time{})
	version := c.Tunnel.Version
	if c, err = e.svc.EndTunnelSecretGrace(ctx, id, version); err != nil || c.Rev != 0 || c.Tunnel.Version != version {
		t.Errorf("ending no grace: %+v, %v", c, err)
	}
	if _, err = e.svc.EndTunnelSecretGrace(ctx, id, version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale version: %v", err)
	}
	if _, err = e.svc.EndTunnelSecretGrace(ctx, "tn_missing", 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing tunnel: %v", err)
	}
}

func TestTunnelAuthModes(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	id, s1 := e.tunnel(t, "office", model.TunnelAuthSecret)

	_, err := e.svc.SetTunnelAuth(ctx, id, 0, "none")
	wantValidation(t, err, "auth")
	_, err = e.svc.SetTunnelAuth(ctx, id, 0, "")
	wantValidation(t, err, "auth")
	_, _, _, err = e.svc.CreateTunnel(ctx, TunnelRequest{Name: "bad", Auth: "none"})
	wantValidation(t, err, "auth")
	if c, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecret); err != nil || c.Rev != 0 || c.Secret != "" {
		t.Errorf("no change: %+v, %v", c, err)
	}

	// Without a key, "key" would cut off every connector and erase the
	// secret they hold.
	_, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthKey)
	wantValidation(t, err, "no usable key")
	if st := e.storedTunnel(t, id); st.SecretSHA256 != sha256Hex(s1) || st.Auth != "" {
		t.Fatalf("stored %+v", st)
	}

	key, c, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1))
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "key in mode secret", c.Warnings, WarnTunnelKeysUnused)
	c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey)
	if err != nil || c.Secret != "" || c.Tunnel.Auth != model.TunnelAuthSecretOrKey {
		t.Fatalf("secret_or_key: %+v, %v", c, err)
	}
	wantKinds(t, "secret_or_key", c.Warnings, WarnTunnelKeyAuthOldEdges)
	if _, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}

	c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthKey)
	if err != nil || c.Secret != "" {
		t.Fatalf("key: %+v, %v", c, err)
	}
	wantKinds(t, "key", c.Warnings, WarnTunnelKeyAuthOldEdges)
	st := e.storedTunnel(t, id)
	if st.SecretSHA256 != model.NoTunnelSecret || st.PreviousSecretSHA256 != "" || !st.PreviousSecretExpiresAt.IsZero() {
		t.Fatalf("a key tunnel kept a secret: %+v", st)
	}
	_, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour)
	wantValidation(t, err, "has no secret")
	_, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0)
	wantValidation(t, err, "has no secret")
	if st := e.storedTunnel(t, id); st.SecretSHA256 != model.NoTunnelSecret {
		t.Fatal("a refused rotation stored a secret")
	}

	// Deleting the last key is a revocation: never refused.
	c, err = e.svc.DeleteTunnelKey(ctx, id, key.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "last key deleted", c.Warnings, WarnTunnelNoKeys, WarnTunnelKeyAuthOldEdges)

	// Leaving "key" issues a new secret: the former one stays dead.
	c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecret)
	if err != nil || c.Secret == "" || c.Secret == s1 {
		t.Fatalf("back to secret: %+v, %v", c, err)
	}
	if st := e.storedTunnel(t, id); st.SecretSHA256 != sha256Hex(c.Secret) || st.Auth != "" {
		t.Fatalf("stored %+v", st)
	}

	// A tunnel created on "key" never had a secret.
	id, secret := e.tunnel(t, "lab", model.TunnelAuthKey)
	if secret != "" || e.storedTunnel(t, id).SecretSHA256 != model.NoTunnelSecret {
		t.Error("a tunnel created on key has a secret")
	}
	if st, err := e.svc.TunnelStatus(ctx, id); err != nil {
		t.Error(err)
	} else {
		wantKinds(t, "created on key", st.Warnings, WarnTunnelNoKeys, WarnTunnelKeyAuthOldEdges)
	}
}

func TestTunnelKeys(t *testing.T) {
	ctx := context.Background()
	config := ed25519.NewKeyFromSeed(slices.Repeat([]byte{77}, 32))
	e := newEnv(t, func(o *Options) { o.SigningKeys = []ed25519.PrivateKey{config} })
	id, _ := e.tunnel(t, "office", "")
	other, _ := e.tunnel(t, "lab", "")

	ed := connectorKey(t, edgeconfig.AlgEd25519, 1)
	key, c, err := e.svc.AddTunnelKey(ctx, id, 0, "\n"+ed+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if key.Alg != edgeconfig.AlgEd25519 || key.PublicKeyPEM != ed || key.CreatedAt.IsZero() || c.Rev == 0 || c.Tunnel.Keys[0].PublicKeyPEM != "" {
		t.Errorf("key %+v, tunnel %+v", key, c.Tunnel)
	}
	if _, _, err = e.svc.AddTunnelKey(ctx, id, 0, ed); !errors.Is(err, store.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, _, err = e.svc.AddTunnelKey(ctx, id, c.Tunnel.Version+1, connectorKey(t, edgeconfig.AlgEd25519, 2)); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale version: %v", err)
	}
	if _, _, err = e.svc.AddTunnelKey(ctx, "tn_missing", 0, ed); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing tunnel: %v", err)
	}
	// The same host may serve two tunnels: a signature names its tunnel.
	if _, _, err = e.svc.AddTunnelKey(ctx, other, 0, ed); err != nil {
		t.Errorf("same key on another tunnel: %v", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(ed25519.NewKeyFromSeed(slices.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	zero, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
	signing, err := edgeconfig.EncodeTunnelKeyPEM(edgeconfig.TrustedKey{Alg: edgeconfig.AlgEd25519, Pub: config.Public()})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ pem, want string }{
		"empty":                {"", "public_key_pem"},
		"not PEM":              {"key", "public_key_pem"},
		"a private key":        {private, "public_key_pem"},
		"two keys":             {ed + connectorKey(t, edgeconfig.AlgEd25519, 2), "public_key_pem"},
		"a key anyone can use": {string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: zero})), "public_key_pem"},
		"a config signing key": {string(signing), "signs this control plane's configs"},
		"too long":             {strings.Repeat("\n", model.MaxTunnelKeyPEM) + ed, "at most"},
	} {
		if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, tc.pem); err == nil {
			t.Errorf("%s: registered", name)
		} else {
			wantValidation(t, err, tc.want)
			if strings.Contains(err.Error(), strings.Split(private, "\n")[1]) {
				t.Errorf("%s: the error quotes the key: %v", name, err)
			}
		}
	}

	ml, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgMLDSA65, 1))
	if err != nil || ml.Alg != edgeconfig.AlgMLDSA65 {
		t.Fatalf("%+v, %v", ml, err)
	}
	for i := 2; i < model.MaxTunnelKeys; i++ {
		if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err = e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 100))
	wantValidation(t, err, "the limit")
	keys, err := e.svc.ListTunnelKeys(ctx, id)
	if err != nil || len(keys) != model.MaxTunnelKeys || keys[0].PublicKeyPEM == "" {
		t.Fatalf("%d keys, %v", len(keys), err)
	}
	if k, err := e.svc.GetTunnelKey(ctx, id, ml.ID); err != nil || *k != *ml {
		t.Errorf("%+v, %v", k, err)
	}
	if _, err := e.svc.GetTunnelKey(ctx, id, "0000000000000000"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing key: %v", err)
	}

	if c, err = e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteTunnelKey(ctx, id, ml.ID, c.Tunnel.Version+1); !errors.Is(err, store.ErrConflict) {
		t.Errorf("stale version: %v", err)
	}
	c, err = e.svc.DeleteTunnelKey(ctx, id, ml.ID, c.Tunnel.Version)
	if err != nil || len(c.Tunnel.Keys) != model.MaxTunnelKeys-1 || e.storedTunnel(t, id).Key(ml.ID) != nil {
		t.Fatalf("delete: %+v, %v", c, err)
	}
	wantKinds(t, "deleted in secret_or_key", c.Warnings, WarnTunnelSecretStillValid, WarnTunnelKeyAuthOldEdges)
	if _, err := e.svc.DeleteTunnelKey(ctx, id, ml.ID, 0); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deleted twice: %v", err)
	}
}

// TestDamagedTunnelStillRevokes: a record that no longer validates keeps no
// credential alive.
func TestDamagedTunnelStillRevokes(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id, _ := e.tunnel(t, "office", "")
	key, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgEd25519, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthSecretOrKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Update(ctx, func(tx store.Tx) error {
		tn, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err != nil {
			return err
		}
		damaged := tn.Keys[0]
		damaged.ID, damaged.Fingerprint = "ffffffffffffffff", ""
		tn.Keys = append(tn.Keys, damaged)
		return store.Update(tx, model.KindTunnel, tn)
	}); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.EndTunnelSecretGrace(ctx, id, 0)
	if err != nil {
		t.Fatalf("end grace: %v", err)
	}
	wantKinds(t, "damaged key", c.Warnings, WarnTunnelKeyNotPublished, WarnTunnelKeyAuthOldEdges)
	if _, err := e.svc.DeleteTunnelKey(ctx, id, key.ID, 0); err != nil {
		t.Fatalf("delete key: %v", err)
	}
	if c, err = e.svc.DeleteTunnelKey(ctx, id, "ffffffffffffffff", 0); err != nil || len(c.Tunnel.Keys) != 0 {
		t.Fatalf("delete the damaged key: %v", err)
	}
	if err := e.storedTunnel(t, id).Validate(); err != nil {
		t.Error(err)
	}

	// The same leniency must not give a tunnel on keys only a secret.
	locked, _ := e.tunnel(t, "locked", model.TunnelAuthKey)
	if _, _, err := e.svc.AddTunnelKey(ctx, locked, 0, connectorKey(t, edgeconfig.AlgEd25519, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.Update(ctx, func(tx store.Tx) error {
		tn, err := store.Get[*model.Tunnel](tx, model.KindTunnel, locked)
		if err != nil {
			return err
		}
		tn.Keys[0].Fingerprint = "damaged"
		return store.Update(tx, model.KindTunnel, tn)
	}); err != nil {
		t.Fatal(err)
	}
	if e.storedTunnel(t, locked).Validate() == nil {
		t.Fatal("the record is not damaged")
	}
	for _, grace := range []time.Duration{0, time.Hour} {
		if _, err := e.svc.RotateTunnelSecretGrace(ctx, locked, 0, grace); err == nil {
			t.Errorf("grace %s: a tunnel on keys only got a secret", grace)
		}
	}
	if got := e.storedTunnel(t, locked).SecretSHA256; got != model.NoTunnelSecret {
		t.Errorf("stored secret digest %q", got)
	}
}

// TestTunnelConnections: GET says what a tunnel's connections use, but only
// as edges see it that run the tunnel's latest settings: right after a
// rotation an edge that has not applied it still counts "secret", which is
// the secret about to be the previous one.
func TestTunnelConnections(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	id, _ := e.tunnel(t, "office", "")
	report := func(edge string, rev uint64, c *configsync.TunnelAuthCount) {
		t.Helper()
		st := configsync.Status{EdgeID: edge, Applied: configsync.Version{Epoch: e.store.Epoch(), Rev: rev}, Tunnels: []string{id}}
		if c != nil {
			c.ID = id
			st.TunnelAuth = []configsync.TunnelAuthCount{*c}
		}
		if err := e.hub.Report(ctx, st); err != nil {
			t.Fatal(err)
		}
	}
	conns := func() TunnelConnections {
		t.Helper()
		st, err := e.svc.TunnelStatus(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if st.Connections == nil {
			return TunnelConnections{}
		}
		return *st.Connections
	}
	if got := conns(); got != (TunnelConnections{}) {
		t.Errorf("no edge: %+v", got)
	}
	report("e1", uint64(e.store.Rev()), &configsync.TunnelAuthCount{Secret: 2})
	report("e2", uint64(e.store.Rev()), &configsync.TunnelAuthCount{Secret: 1})
	if got := conns(); got != (TunnelConnections{Edges: 2, Secret: 3}) {
		t.Errorf("before: %+v", got)
	}
	c, err := e.svc.RotateTunnelSecretGrace(ctx, id, 0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := conns(); got != (TunnelConnections{Edges: 2, PendingEdges: 2}) {
		t.Errorf("before the edges applied the rotation: %+v", got)
	}
	report("e1", uint64(c.Rev), &configsync.TunnelAuthCount{Secret: 1, SecretPrevious: 1})
	if got := conns(); got != (TunnelConnections{Edges: 2, Secret: 1, SecretPrevious: 1, PendingEdges: 1}) {
		t.Errorf("one edge applied it: %+v", got)
	}
	report("e3", uint64(c.Rev), nil) // an edge of an older release
	st, err := e.svc.TunnelStatus(ctx, id)
	if err != nil || *st.Connections != (TunnelConnections{Edges: 3, Secret: 1, SecretPrevious: 1, PendingEdges: 1, UnreportedEdges: 1}) {
		t.Fatalf("with an older edge: %+v, %v", st, err)
	}
	if m := st.Warnings[0].Message; !strings.Contains(m, "1 live connection used it") {
		t.Errorf("warning: %s", m)
	}

	// The changes that revoke say what they cut off.
	report("e2", uint64(c.Rev), &configsync.TunnelAuthCount{SecretPrevious: 2})
	c, err = e.svc.EndTunnelSecretGrace(ctx, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "end", c.Warnings, WarnTunnelConnectionsCut, WarnTunnelEdgesPending)
	if m := c.Warnings[0].Message; !strings.Contains(m, "3 live connections authenticated with the previous secret; 1 edge has connections") {
		t.Errorf("end: %s", m)
	}
	report("e1", uint64(c.Rev), &configsync.TunnelAuthCount{Secret: 1, Key: 4})
	report("e2", uint64(c.Rev), &configsync.TunnelAuthCount{Secret: 1})
	report("e3", uint64(c.Rev), &configsync.TunnelAuthCount{Secret: 1})
	c, err = e.svc.RotateTunnelSecretGrace(ctx, id, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "rotate with no grace", c.Warnings, WarnTunnelConnectionsCut, WarnTunnelEdgesPending)
	if m := c.Warnings[0].Message; !strings.Contains(m, "3 live connections authenticated with the revoked secret:") {
		t.Errorf("rotate with no grace: %s", m)
	}
}

// TestTunnelAuthPublished: what the edges get, and that a revocation always
// goes out: a key record that cannot be read is left out of the config.
func TestTunnelAuthPublished(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.run(t)
	e.zone(t, "example.com")
	id, _ := e.tunnel(t, "office", "")
	key, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, edgeconfig.AlgMLDSA65, 1))
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.SetTunnelAuth(ctx, id, 0, model.TunnelAuthKey)
	if err != nil {
		t.Fatal(err)
	}
	auth := func(rev model.Rev) (edgeconfig.Tunnel, edgeconfig.TunnelAuth) {
		t.Helper()
		cfg := e.waitPublished(t, rev)
		if len(cfg.Tunnels) != 1 {
			t.Fatalf("published %+v", cfg.Tunnels)
		}
		a, err := cfg.Tunnels[0].Auth()
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Tunnels[0], a
	}
	if tn, a := auth(c.Rev); tn.SecretSHA256 != edgeconfig.NoTunnelSecret || a.Mode != "key" || len(a.Keys) != 1 || a.Keys[0].ID != key.ID || tn.DisplayName() != "office" {
		t.Errorf("published %+v, %+v", tn, a)
	}
	rev, err := e.store.Update(ctx, func(tx store.Tx) error {
		tn, err := store.Get[*model.Tunnel](tx, model.KindTunnel, id)
		if err != nil {
			return err
		}
		tn.Keys[0].PublicKeyPEM = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
		return store.Update(tx, model.KindTunnel, tn)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, a := auth(rev); a.Mode != "key" || len(a.Keys) != 0 {
		t.Errorf("published %+v", a)
	}
	st, err := e.svc.TunnelStatus(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	wantKinds(t, "unreadable key", st.Warnings, WarnTunnelKeyNotPublished, WarnTunnelNoKeys, WarnTunnelKeyAuthOldEdges, WarnTunnelConnsIncomplete) // it just started
}

// TestTunnelChangesLogged: every change of what a tunnel accepts is in the
// log with the request that made it (the audit log names the request and
// its caller), and no credential is.
func TestTunnelChangesLogged(t *testing.T) {
	var logs syncBuffer
	e := newEnv(t, func(o *Options) {
		o.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	at := func(id string) context.Context { return WithRequestID(context.Background(), id) }
	tn, s1, _, err := e.svc.CreateTunnel(at("r-create"), TunnelRequest{Name: "office"})
	if err != nil {
		t.Fatal(err)
	}
	pub := connectorKey(t, edgeconfig.AlgEd25519, 1)
	key, _, err := e.svc.AddTunnelKey(at("r-add"), tn.ID, 0, pub)
	if err != nil {
		t.Fatal(err)
	}
	rot, err := e.svc.RotateTunnelSecretGrace(at("r-rotate"), tn.ID, 0, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EndTunnelSecretGrace(at("r-end"), tn.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EndTunnelSecretGrace(at("r-nothing"), tn.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTunnelAuth(at("r-auth"), tn.ID, 0, model.TunnelAuthKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DeleteTunnelKey(at("r-delete"), tn.ID, key.ID, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetTunnelAuth(at(""), tn.ID, 0, model.TunnelAuthSecret); err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]any{}
	for line := range strings.Lines(logs.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatal(err)
		}
		if id, ok := m["request_id"].(string); ok {
			got[id] = m
		}
	}
	for id, want := range map[string]map[string]any{
		"r-create": {"msg": "tunnel created", "auth": "secret"},
		"r-add":    {"msg": "tunnel key added", "key_id": key.ID, "alg": "ed25519", "fingerprint": key.Fingerprint},
		"r-rotate": {"msg": "tunnel secret rotated", "grace": "1h0m0s", "previous_secret_expires_at": rot.Tunnel.PreviousSecretExpiresAt.Format(time.RFC3339)},
		"r-end":    {"msg": "tunnel secret grace ended"},
		"r-auth":   {"msg": "tunnel auth changed", "from": "secret", "to": "key"},
		"r-delete": {"msg": "tunnel key deleted", "key_id": key.ID},
	} {
		want["tunnel_id"] = tn.ID
		for k, v := range want {
			if got[id][k] != v {
				t.Errorf("%s: %s = %v, want %v", id, k, got[id][k], v)
			}
		}
	}
	if len(got) != 6 {
		t.Errorf("%d changes logged with a request ID, want 6: %v", len(got), got)
	}
	for _, s := range []string{s1, sha256Hex(s1), rot.Secret, sha256Hex(rot.Secret), strings.Split(pub, "\n")[1]} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("a credential was logged:\n%s", logs.String())
		}
	}
}

// TestCryptoReportTunnelAuth: the report shows how tunnels authenticate,
// what keys are registered and a running grace, and never a digest.
func TestCryptoReportTunnelAuth(t *testing.T) {
	ctx := context.Background()
	clock := newFakeClock()
	e := newEnv(t, func(o *Options) { o.Now = clock.Now })
	a, s1 := e.tunnel(t, "a", "")
	b, _ := e.tunnel(t, "b", model.TunnelAuthKey)
	add := func(id, alg string, seed byte) {
		t.Helper()
		if _, _, err := e.svc.AddTunnelKey(ctx, id, 0, connectorKey(t, alg, seed)); err != nil {
			t.Fatal(err)
		}
	}
	add(a, edgeconfig.AlgEd25519, 1)
	add(b, edgeconfig.AlgMLDSA65, 1)
	add(b, edgeconfig.AlgMLDSA65, 2)
	if _, err := e.svc.SetTunnelAuth(ctx, a, 0, model.TunnelAuthSecretOrKey); err != nil {
		t.Fatal(err)
	}
	c, err := e.svc.RotateTunnelSecretGrace(ctx, a, 0, 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rep := crReport(t, e.svc, CryptoLive{})
	it := crItem(t, rep, "tunnel_auth")
	if it.Count != 2 || it.Counts["secret_or_key"] != 1 || it.Counts["key"] != 1 || it.Counts["secret"] != 0 ||
		!strings.Contains(it.Algorithm, "SHA-256") || it.Quantum != QuantumSymmetric {
		t.Errorf("a tunnel still accepts a secret: %+v", it)
	}
	if it := crItem(t, rep, "tunnel_keys:ed25519"); it.Count != 1 || it.Quantum != QuantumClassical {
		t.Errorf("%+v", it)
	}
	if it := crItem(t, rep, "tunnel_keys:mldsa65"); it.Count != 2 || it.Quantum != QuantumPost {
		t.Errorf("%+v", it)
	}
	if it := crItem(t, rep, "tunnel_secret_grace"); it.Count != 1 || !it.NotAfter.Equal(c.Tunnel.PreviousSecretExpiresAt) {
		t.Errorf("%+v", it)
	}
	out, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{sha256Hex(s1), sha256Hex(c.Secret), model.NoTunnelSecret} {
		if strings.Contains(string(out), s) {
			t.Error("the report shows a digest")
		}
	}

	if _, err := e.svc.SetTunnelAuth(ctx, a, 0, model.TunnelAuthKey); err != nil {
		t.Fatal(err)
	}
	rep = crReport(t, e.svc, CryptoLive{})
	if it := crItem(t, rep, "tunnel_auth"); it.Algorithm != "public keys" || it.Counts["key"] != 2 {
		t.Errorf("no tunnel has a secret: %+v", it)
	}
	if slices.ContainsFunc(rep.Items, func(it CryptoItem) bool { return it.Name == "tunnel_secret_grace" }) {
		t.Error("a grace is reported for a tunnel without a secret")
	}
}
