package model

import (
	"strings"
	"testing"
)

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
