package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func selfSigned(t *testing.T, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "origin.example.com"},
		DNSNames:     []string{"origin.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	if isCA {
		tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseOriginCAPEM(t *testing.T) {
	ca, leaf := selfSigned(t, true), selfSigned(t, false)
	for _, tc := range []struct {
		name   string
		bundle string
		certs  int
		err    string
	}{
		{"one CA", ca, 1, ""},
		{"a self-signed origin certificate pins itself", leaf, 1, ""},
		{"CRLF line endings", strings.ReplaceAll(ca, "\n", "\r\n"), 1, ""},
		{"whitespace around and between blocks", "\n\t " + ca + "\n\n" + leaf + "  \n", 2, ""},
		{"exactly 20", strings.Repeat(ca, MaxOriginCACerts), MaxOriginCACerts, ""},
		{"exactly 64 KiB", ca + strings.Repeat("\n", MaxOriginCABytes-len(ca)), 1, ""},
		{"empty", "", 0, "no certificate"},
		{"whitespace only", " \n ", 0, "no certificate"},
		{"21", strings.Repeat(ca, MaxOriginCACerts+1), 0, "more than 20 certificates"},
		{"one byte over 64 KiB", ca + strings.Repeat("\n", MaxOriginCABytes-len(ca)+1), 0, "more than the limit"},
		{"trailing text", ca + "trailer", 0, "block 2: not a PEM block"},
		{"an unprintable block type", "-----BEGIN \x01-----\nAAAA\n-----END \x01-----\n", 0, "(unprintable)"},
	} {
		certs, err := ParseOriginCAPEM(tc.bundle)
		switch {
		case tc.err == "" && (err != nil || len(certs) != tc.certs):
			t.Errorf("%s: %d certificates, error %v; want %d", tc.name, len(certs), err, tc.certs)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: error %v, want %q", tc.name, err, tc.err)
		}
	}
}

func TestPoolOriginCAValidateAndNormalize(t *testing.T) {
	ca := selfSigned(t, true)
	p := &Pool{Name: "p", Origins: []Origin{{Name: "a", Address: "192.0.2.1"}}, OriginCAPEM: "  " + ca + "\n\n"}
	p.Normalize()
	if p.OriginCAPEM != strings.TrimSpace(ca)+"\n" {
		t.Fatalf("normalised bundle %q", p.OriginCAPEM)
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.OriginCAPEM = " \n"
	p.Normalize()
	if p.OriginCAPEM != "" || p.Validate() != nil {
		t.Fatalf("a blank bundle is not \"no bundle\": %q", p.OriginCAPEM)
	}
	p.OriginCAPEM = "junk"
	err := p.Validate()
	if err == nil || !strings.Contains(err.Error(), "origin_ca_pem: "+InvalidOriginCA+": ") {
		t.Fatalf("Validate = %v", err)
	}
}
