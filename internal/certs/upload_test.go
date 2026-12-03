package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strings"
	"testing"
	"time"
)

// uploadFixture is a root -> intermediate -> leaf hierarchy.
type uploadFixture struct {
	root, inter, leaf *testCert
}

func newUploadFixture(t *testing.T, leafOpts certOpts) uploadFixture {
	t.Helper()
	root := makeCert(t, certOpts{cn: "Test Root", isCA: true}, nil)
	inter := makeCert(t, certOpts{cn: "Test Intermediate", isCA: true}, root)
	leafOpts.cn = "leaf"
	return uploadFixture{root: root, inter: inter, leaf: makeCert(t, leafOpts, inter)}
}

// padTo appends comment text to b until it is exactly n bytes long.
func padTo(b []byte, n int) []byte {
	out := append([]byte(nil), b...)
	for len(out) < n {
		out = append(out, '#')
		if len(out)%64 == 0 {
			out[len(out)-1] = '\n'
		}
	}
	return out
}

func TestParseUploadGood(t *testing.T) {
	f := newUploadFixture(t, certOpts{dnsNames: []string{"WWW.Example.com", "example.com", "www.example.com", "*.Example.com"}})
	sec1, err := x509.MarshalECPrivateKey(f.leaf.key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	sec1PEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})
	full := chainPEMOf(f.leaf, f.inter, f.root)
	withText := []byte("Bag Attributes\nsubject=CN=leaf\n" + string(chainPEMOf(f.leaf)) +
		"\nissuer=CN=Test Intermediate\n" + string(chainPEMOf(f.inter)))

	tests := []struct {
		name    string
		chain   []byte
		key     []byte
		wantLen int
	}{
		{"full chain", full, mustKeyPEM(t, f.leaf.key), 3},
		{"leaf only", chainPEMOf(f.leaf), mustKeyPEM(t, f.leaf.key), 1},
		{"leaf and intermediate", chainPEMOf(f.leaf, f.inter), mustKeyPEM(t, f.leaf.key), 2},
		{"sec1 key", full, sec1PEM, 3},
		{"text between blocks", withText, mustKeyPEM(t, f.leaf.key), 2},
		{"chain at size limit", padTo(full, maxUploadPEMBytes), padTo(sec1PEM, maxUploadPEMBytes), 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseUpload(tt.chain, tt.key, time.Now())
			if err != nil {
				t.Fatalf("ParseUpload: %v", err)
			}
			if !bytes.Equal(p.Leaf.Raw, f.leaf.cert.Raw) {
				t.Error("Leaf is not the uploaded leaf")
			}
			if len(p.Chain) != tt.wantLen || p.Chain[0] != p.Leaf {
				t.Errorf("Chain has %d certificates (leaf first: %v), want %d", len(p.Chain), p.Chain[0] == p.Leaf, tt.wantLen)
			}
			wantNames := []string{"*.example.com", "example.com", "www.example.com"}
			if !slices.Equal(p.Hostnames, wantNames) {
				t.Errorf("Hostnames = %v, want %v", p.Hostnames, wantNames)
			}
			if !p.NotBefore.Equal(f.leaf.cert.NotBefore) || !p.NotAfter.Equal(f.leaf.cert.NotAfter) {
				t.Errorf("validity %v..%v, want leaf's", p.NotBefore, p.NotAfter)
			}
			if p.SHA256 != Fingerprint(f.leaf.cert) {
				t.Errorf("SHA256 = %s, want leaf fingerprint", p.SHA256)
			}
			if want := string(EncodeChainPEM(rawChain(p.Chain))); p.ChainPEM != want {
				t.Errorf("ChainPEM is not the canonical encoding:\n%s", p.ChainPEM)
			}
			if !strings.HasPrefix(p.KeyPEM, "-----BEGIN PRIVATE KEY-----") || strings.Count(p.KeyPEM, "-----BEGIN") != 1 {
				t.Errorf("KeyPEM is not a single PKCS#8 block:\n%s", p.KeyPEM)
			}
			key, err := ParseKeyPEM([]byte(p.KeyPEM))
			if err != nil || !publicKeysEqual(key.Public(), f.leaf.key.Public()) {
				t.Errorf("KeyPEM does not round-trip to the leaf key: %v", err)
			}
		})
	}
}

func TestParseUploadErrors(t *testing.T) {
	f := newUploadFixture(t, certOpts{dnsNames: []string{"example.com"}})
	noSAN := makeCert(t, certOpts{cn: "nosan"}, f.inter)
	goodChain := chainPEMOf(f.leaf, f.inter, f.root)
	goodKey := mustKeyPEM(t, f.leaf.key)
	now := time.Now()

	elevenLeaves := make([]*testCert, maxUploadChainCert+1)
	for i := range elevenLeaves {
		elevenLeaves[i] = f.leaf
	}

	tests := []struct {
		name    string
		chain   []byte
		key     []byte
		now     time.Time
		wantErr string
	}{
		{"empty chain", nil, goodKey, now, "certificate chain is empty"},
		{"empty key", goodChain, nil, now, "private key is empty"},
		{"oversize chain", padTo(goodChain, maxUploadPEMBytes+1), goodKey, now, "certificate chain is 65537 bytes"},
		{"oversize key", goodChain, padTo(goodKey, maxUploadPEMBytes+1), now, "private key is 65537 bytes"},
		{"too many certificates", chainPEMOf(elevenLeaves...), goodKey, now, "chain has 11 certificates"},
		{"garbage chain", []byte("nope"), goodKey, now, "no PEM certificates"},
		{"key in chain", append(append([]byte(nil), goodChain...), goodKey...), goodKey, now, "unexpected PEM block"},
		{"garbage key", goodChain, []byte("nope"), now, "no PEM private key"},
		{"mismatched key", goodChain, mustKeyPEM(t, mustECKey(t)), now, "does not match the leaf"},
		{"key of intermediate", goodChain, mustKeyPEM(t, f.inter.key), now, "does not match the leaf"},
		{"expired", goodChain, goodKey, f.leaf.cert.NotAfter.Add(time.Second), "expired at"},
		{"not yet valid", goodChain, goodKey, f.leaf.cert.NotBefore.Add(-time.Second), "not valid until"},
		{"wrong order", chainPEMOf(f.leaf, f.root, f.inter), goodKey, now, "certificate 0 is not signed by certificate 1"},
		{"reversed", chainPEMOf(f.root, f.inter, f.leaf), mustKeyPEM(t, f.root.key), now, "certificate 0 is not signed by certificate 1"},
		{"missing intermediate", chainPEMOf(f.leaf, f.root), goodKey, now, "certificate 0 is not signed by certificate 1"},
		{"no SAN", chainPEMOf(noSAN, f.inter), mustKeyPEM(t, noSAN.key), now, "no DNS subject alternative names"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseUpload(tt.chain, tt.key, tt.now)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseUpload = %v, %v; want error containing %q", p, err, tt.wantErr)
			}
		})
	}
}

// TestParseUploadChainLengthLimit checks the boundary with otherwise valid
// chains: ten certificates are accepted, eleven are not.
func TestParseUploadChainLengthLimit(t *testing.T) {
	cas := []*testCert{makeCert(t, certOpts{cn: "root", isCA: true}, nil)}
	for len(cas) < maxUploadChainCert {
		cas = append(cas, makeCert(t, certOpts{cn: "ca", isCA: true}, cas[len(cas)-1]))
	}
	chainFor := func(n int) ([]byte, []byte) {
		// The leaf is signed by cas[n-2]; the chain lists that CA up to the root.
		issuers := slices.Clone(cas[:n-1])
		slices.Reverse(issuers)
		leaf := makeCert(t, certOpts{cn: "leaf", dnsNames: []string{"example.com"}}, issuers[0])
		return chainPEMOf(append([]*testCert{leaf}, issuers...)...), mustKeyPEM(t, leaf.key)
	}
	chain, key := chainFor(maxUploadChainCert)
	if _, err := ParseUpload(chain, key, time.Now()); err != nil {
		t.Fatalf("ParseUpload(%d certificates): %v", maxUploadChainCert, err)
	}
	chain, key = chainFor(maxUploadChainCert + 1)
	if _, err := ParseUpload(chain, key, time.Now()); err == nil || !strings.Contains(err.Error(), "limit is 10") {
		t.Fatalf("ParseUpload(%d certificates) error = %v, want limit error", maxUploadChainCert+1, err)
	}
}

// TestParseUploadDevCAChain accepts a chain issued by the dev CA, the shape
// the control plane stores for managed certificates.
func TestParseUploadDevCAChain(t *testing.T) {
	ca := newTestCA(t, 0)
	key := mustECKey(t)
	iss, err := ca.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com", "*.example.com"}, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseUpload(EncodeChainPEM(iss.ChainDER), mustKeyPEM(t, key), time.Now())
	if err != nil {
		t.Fatalf("ParseUpload: %v", err)
	}
	if want := []string{"*.example.com", "example.com"}; !slices.Equal(p.Hostnames, want) {
		t.Fatalf("Hostnames = %v, want %v", p.Hostnames, want)
	}
}
