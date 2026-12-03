package model

import (
	"fmt"
	"testing"
	"time"
)

func TestCertificateValidate(t *testing.T) {
	base := func() Certificate {
		return Certificate{
			ZoneID:    "zn_a",
			Hostnames: []string{"example.com", "*.example.com"},
			Source:    CertManaged,
			Issuer:    "devca",
			Status:    CertPending,
		}
	}
	hostnames := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("h%d.example.com", i)
		}
		return out
	}
	withPEM := func(c *Certificate) { c.ChainPEM, c.KeyPEM = "chain", "key" }
	tests := []struct {
		name   string
		mutate func(*Certificate)
		want   []string
	}{
		{"valid managed", func(*Certificate) {}, nil},
		{"acme issuer", func(c *Certificate) { c.Issuer = "acme" }, nil},
		{"missing zone", func(c *Certificate) { c.ZoneID = "" }, []string{"zone_id"}},
		{"no hostnames", func(c *Certificate) { c.Hostnames = nil }, []string{"hostnames"}},
		{"max hostnames", func(c *Certificate) { c.Hostnames = hostnames(MaxCertHostnames) }, nil},
		{"too many hostnames", func(c *Certificate) { c.Hostnames = hostnames(MaxCertHostnames + 1) }, []string{"hostnames"}},
		{"non-canonical hostname", func(c *Certificate) { c.Hostnames[0] = "Example.com" }, []string{"hostnames[0]"}},
		{"invalid hostname", func(c *Certificate) { c.Hostnames[1] = "a..b" }, []string{"hostnames[1]"}},
		{"inner wildcard", func(c *Certificate) { c.Hostnames[1] = "a.*.example.com" }, []string{"hostnames[1]"}},
		{"duplicate hostname", func(c *Certificate) { c.Hostnames[1] = "example.com" }, []string{"hostnames[1]"}},
		{"managed without issuer", func(c *Certificate) { c.Issuer = "" }, []string{"issuer"}},
		{"managed unknown issuer", func(c *Certificate) { c.Issuer = "vault" }, []string{"issuer"}},
		{"uploaded", func(c *Certificate) { c.Source, c.Issuer = CertUploaded, ""; withPEM(c) }, nil},
		{"uploaded without key", func(c *Certificate) { c.Source, c.ChainPEM = CertUploaded, "chain" }, []string{"chain_pem"}},
		{"unknown source", func(c *Certificate) { c.Source = "imported" }, []string{"source"}},
		{"active with material", func(c *Certificate) { c.Status = CertActive; withPEM(c) }, nil},
		{"active without material", func(c *Certificate) { c.Status = CertActive }, []string{"status"}},
		{"expired without material", func(c *Certificate) { c.Status = CertExpired }, []string{"status"}},
		{"failed", func(c *Certificate) { c.Status = CertFailed }, nil},
		{"unknown status", func(c *Certificate) { c.Status = "revoked" }, []string{"status"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			checkFields(t, c.Validate(), tc.want...)
		})
	}
}

func TestCertificateRedacted(t *testing.T) {
	c := &Certificate{ZoneID: "zn_a", Hostnames: []string{"example.com"}, ChainPEM: "chain", KeyPEM: "secret"}
	r := c.Redacted()
	if r.KeyPEM != "" || r.ChainPEM != "chain" || r.ZoneID != "zn_a" {
		t.Errorf("Redacted = %+v", r)
	}
	if c.KeyPEM != "secret" {
		t.Error("Redacted modified the original")
	}
	r.Hostnames[0] = "changed.example.com"
	if c.Hostnames[0] != "example.com" {
		t.Error("Redacted shares the Hostnames slice")
	}
	if c.ScopeID() != "zn_a" {
		t.Errorf("ScopeID = %q", c.ScopeID())
	}
}

func TestChallengeValidate(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	base := func() Challenge {
		return Challenge{ZoneID: "zn_a", Type: "http-01", Name: "www.example.com", Token: "tok", Value: "tok.key", ExpiresAt: exp}
	}
	tests := []struct {
		name   string
		mutate func(*Challenge)
		want   []string
	}{
		{"valid http-01", func(*Challenge) {}, nil},
		{"valid dns-01", func(c *Challenge) { c.Type, c.Name, c.Token = "dns-01", "_acme-challenge.example.com", "" }, nil},
		{"missing zone", func(c *Challenge) { c.ZoneID = "" }, []string{"zone_id"}},
		{"unknown type", func(c *Challenge) { c.Type = "tls-alpn-01" }, []string{"type"}},
		{"http-01 without token", func(c *Challenge) { c.Token = "" }, []string{"token"}},
		{"invalid name", func(c *Challenge) { c.Name = "bad name" }, []string{"name"}},
		{"wildcard name", func(c *Challenge) { c.Name = "*.example.com" }, []string{"name"}},
		{"non-canonical name", func(c *Challenge) { c.Name = "_acme-challenge.Example.com" }, []string{"name"}},
		{"missing value", func(c *Challenge) { c.Value = "" }, []string{"value"}},
		{"missing expiry", func(c *Challenge) { c.ExpiresAt = time.Time{} }, []string{"expires_at"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := base()
			tc.mutate(&c)
			checkFields(t, c.Validate(), tc.want...)
		})
	}
	if (&Challenge{ZoneID: "zn_a"}).ScopeID() != "zn_a" {
		t.Error("challenges are zone scoped")
	}
}
