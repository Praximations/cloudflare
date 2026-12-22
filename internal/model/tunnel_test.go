package model

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// testTunnelKey is a well-formed key record (its PEM is not a real key:
// this package checks the shape only).
func testTunnelKey(id string) TunnelKey {
	return TunnelKey{
		ID: id, Alg: "ed25519", Fingerprint: "sha256:" + strings.Repeat("0f", 32),
		PublicKeyPEM: "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
	}
}

func TestTunnelValidateAuth(t *testing.T) {
	hash, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	end := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	a, b := testTunnelKey("0123456789abcdef"), testTunnelKey("0123456789abcdf0")
	key := func(mod func(*TunnelKey)) []TunnelKey { k := a; mod(&k); return []TunnelKey{k} }
	many := make([]TunnelKey, MaxTunnelKeys+1)
	for _, tc := range []struct {
		name string
		t    Tunnel
		want []string
	}{
		{"secret", Tunnel{SecretSHA256: hash, Auth: TunnelAuthSecret}, nil},
		{"secret with keys registered", Tunnel{SecretSHA256: hash, Keys: []TunnelKey{a, b}}, nil},
		{"secret_or_key", Tunnel{SecretSHA256: hash, Auth: TunnelAuthSecretOrKey, Keys: []TunnelKey{a}}, nil},
		{"in grace", Tunnel{SecretSHA256: hash, PreviousSecretSHA256: other, PreviousSecretExpiresAt: end}, nil},
		{"key", Tunnel{SecretSHA256: NoTunnelSecret, Auth: TunnelAuthKey, Keys: []TunnelKey{a}}, nil},
		{"key without keys", Tunnel{SecretSHA256: NoTunnelSecret, Auth: TunnelAuthKey}, nil},
		{"key with a secret", Tunnel{SecretSHA256: hash, Auth: TunnelAuthKey}, []string{"auth"}},
		{"key without the placeholder", Tunnel{Auth: TunnelAuthKey}, []string{"secret_sha256", "auth"}},
		{"key with a previous secret", Tunnel{SecretSHA256: NoTunnelSecret, Auth: TunnelAuthKey, PreviousSecretSHA256: other, PreviousSecretExpiresAt: end}, []string{"auth"}},
		{"unknown mode", Tunnel{SecretSHA256: hash, Auth: "none"}, []string{"auth"}},
		{"bad previous", Tunnel{SecretSHA256: hash, PreviousSecretSHA256: "x", PreviousSecretExpiresAt: end}, []string{"previous_secret_sha256"}},
		{"previous without an end", Tunnel{SecretSHA256: hash, PreviousSecretSHA256: other}, []string{"previous_secret_expires_at"}},
		{"end without a previous", Tunnel{SecretSHA256: hash, PreviousSecretExpiresAt: end}, []string{"previous_secret_expires_at"}},
		{"too many keys", Tunnel{SecretSHA256: hash, Keys: many}, []string{"keys"}},
		{"unsorted keys", Tunnel{SecretSHA256: hash, Keys: []TunnelKey{b, a}}, []string{"keys"}},
		{"duplicate key", Tunnel{SecretSHA256: hash, Keys: []TunnelKey{a, a}}, []string{"keys"}},
		{"key id", Tunnel{SecretSHA256: hash, Keys: key(func(k *TunnelKey) { k.ID = "ABC" })}, []string{"keys"}},
		{"key algorithm", Tunnel{SecretSHA256: hash, Keys: key(func(k *TunnelKey) { k.Alg = "rsa" })}, []string{"keys[0123456789abcdef].alg"}},
		{"key fingerprint", Tunnel{SecretSHA256: hash, Keys: key(func(k *TunnelKey) { k.Fingerprint = "" })}, []string{"keys[0123456789abcdef].fingerprint"}},
		{"private key", Tunnel{SecretSHA256: hash, Keys: key(func(k *TunnelKey) { k.PublicKeyPEM = strings.ReplaceAll(k.PublicKeyPEM, "PUBLIC", "PRIVATE") })}, []string{"keys[0123456789abcdef].public_key_pem"}},
		{"huge key", Tunnel{SecretSHA256: hash, Keys: key(func(k *TunnelKey) { k.PublicKeyPEM += strings.Repeat("\n", MaxTunnelKeyPEM) })}, []string{"keys[0123456789abcdef].public_key_pem"}},
	} {
		tc.t.Name = "office"
		t.Run(tc.name, func(t *testing.T) { checkFields(t, tc.t.Validate(), tc.want...) })
	}
}

func TestTunnelView(t *testing.T) {
	end := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	tn := &Tunnel{
		Name: "office", SecretSHA256: strings.Repeat("ab", 32), PreviousSecretSHA256: strings.Repeat("cd", 32), PreviousSecretExpiresAt: end, PreviousSecretRev: 7,
		Auth: TunnelAuthSecretOrKey, Keys: []TunnelKey{testTunnelKey("0123456789abcdf0"), testTunnelKey("0123456789abcdef")},
	}
	tn.Normalize()
	if tn.Keys[0].ID != "0123456789abcdef" {
		t.Fatalf("keys not sorted: %+v", tn.Keys)
	}
	before, _ := json.Marshal(tn)
	for now, shown := range map[time.Time]bool{end.Add(-time.Second): true, end: false} {
		if tn.InGrace(now) != shown {
			t.Errorf("InGrace(%s) = %v", now, !shown)
		}
		v := tn.View(now)
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"abab", "cdcd", "sha256\"", "BEGIN", "_rev\":7"} {
			if strings.Contains(string(b), s) {
				t.Errorf("the view shows %q: %s", s, b)
			}
		}
		if got := strings.Contains(string(b), "previous_secret_expires_at"); got != shown || len(v.Keys) != 2 || v.Auth != TunnelAuthSecretOrKey {
			t.Errorf("view at %s: %s", now, b)
		}
	}
	if after, _ := json.Marshal(tn); !slices.Equal(before, after) {
		t.Error("View changed the tunnel")
	}
	if tn.Key("0123456789abcdf0") != &tn.Keys[1] || tn.Key("nope") != nil {
		t.Error("Key")
	}
	tn.DropPreviousSecret()
	if tn.InGrace(end.Add(-time.Hour)) || tn.PreviousSecretSHA256 != "" || !tn.PreviousSecretExpiresAt.IsZero() || tn.PreviousSecretRev != 0 {
		t.Errorf("DropPreviousSecret left %+v", tn)
	}
}

// TestTunnelStoredFormUnchanged: a tunnel that stays on its secret is
// stored as before tunnels had authentication modes, so a control plane
// from before them reads and rewrites the same record; and the former
// record reads as auth "secret".
func TestTunnelStoredFormUnchanged(t *testing.T) {
	const former = `{"id":"tn_a","version":3,"mod_rev":7,"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","name":"office","secret_sha256":"abababababababababababababababababababababababababababababababab"}`
	var tn Tunnel
	if err := json.Unmarshal([]byte(former), &tn); err != nil {
		t.Fatal(err)
	}
	if tn.AuthMode() != TunnelAuthSecret || tn.Validate() != nil {
		t.Fatalf("former record: %+v, %v", tn, tn.Validate())
	}
	tn.Auth = TunnelAuthSecret
	tn.Normalize()
	var got, want any
	b, err := json.Marshal(&tn)
	if err != nil || json.Unmarshal(b, &got) != nil || json.Unmarshal([]byte(former), &want) != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("stored as %s (%v), was %s", b, err, former)
	}
}

func TestTunnelValidate(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	tests := []struct {
		name   string
		mutate func(*Tunnel)
		want   []string
	}{
		{"valid", func(*Tunnel) {}, nil},
		{"single char", func(tn *Tunnel) { tn.Name = "a" }, nil},
		{"63 chars", func(tn *Tunnel) { tn.Name = strings.Repeat("a", 63) }, nil},
		{"64 chars", func(tn *Tunnel) { tn.Name = strings.Repeat("a", 64) }, []string{"name"}},
		{"leading dash", func(tn *Tunnel) { tn.Name = "-a" }, []string{"name"}},
		{"trailing dash", func(tn *Tunnel) { tn.Name = "a-" }, []string{"name"}},
		{"uppercase", func(tn *Tunnel) { tn.Name = "Office" }, []string{"name"}},
		{"dot", func(tn *Tunnel) { tn.Name = "a.b" }, []string{"name"}},
		{"long description", func(tn *Tunnel) { tn.Description = strings.Repeat("d", 1025) }, []string{"description"}},
		{"control in description", func(tn *Tunnel) { tn.Description = "a\x01" }, []string{"description"}},
		{"no hash", func(tn *Tunnel) { tn.SecretSHA256 = "" }, []string{"secret_sha256"}},
		{"short hash", func(tn *Tunnel) { tn.SecretSHA256 = "abcd" }, []string{"secret_sha256"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tn := Tunnel{Name: "office-1", Description: "office", SecretSHA256: hash}
			tc.mutate(&tn)
			checkFields(t, tn.Validate(), tc.want...)
		})
	}
	tn := Tunnel{Name: " x ", Description: " d ", SecretSHA256: hash}
	tn.Normalize()
	if tn.Name != "x" || tn.Description != "d" {
		t.Errorf("normalized = %+v", tn)
	}
	if r := tn.Redacted(); r.SecretSHA256 != "" || tn.SecretSHA256 != hash {
		t.Error("Redacted must drop the hash from a copy")
	}
	if tn.ScopeID() != "" {
		t.Error("tunnels are global")
	}
}

func TestTunnelRef(t *testing.T) {
	for addr, want := range map[string]string{"tunnel:tn_abc": "tn_abc", "tunnel:": ""} {
		if got, ok := TunnelRef(addr); !ok || got != want {
			t.Errorf("TunnelRef(%q) = %q, %v", addr, got, ok)
		}
	}
	for _, addr := range []string{"192.0.2.1:443", "origin.example.com", "Tunnel:tn_abc"} {
		if _, ok := TunnelRef(addr); ok {
			t.Errorf("TunnelRef(%q) reported a tunnel", addr)
		}
	}
}
