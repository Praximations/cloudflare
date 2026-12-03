package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"strings"
	"testing"
)

func TestGenerateKeyIsP256(t *testing.T) {
	k := mustECKey(t)
	if k.Curve != elliptic.P256() {
		t.Fatalf("curve = %s, want P-256", k.Curve.Params().Name)
	}
}

func TestKeyPEMRoundTrip(t *testing.T) {
	ec := mustECKey(t)
	rsaKey := mustRSAKey(t)
	ed := mustEd25519Key(t)

	pemOf := func(typ string, der []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatalf("marshal %s: %v", typ, err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	}
	ecDER, ecErr := x509.MarshalECPrivateKey(ec)
	ecParams := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})

	tests := []struct {
		name string
		key  crypto.Signer
		in   []byte // nil: use EncodeKeyPEM(key)
	}{
		{name: "ecdsa pkcs8", key: ec},
		{name: "rsa pkcs8", key: rsaKey},
		{name: "ed25519 pkcs8", key: ed},
		{name: "ec private key (sec1)", key: ec, in: pemOf("EC PRIVATE KEY", ecDER, ecErr)},
		{name: "ec parameters then sec1", key: ec, in: append(ecParams, pemOf("EC PRIVATE KEY", ecDER, ecErr)...)},
		{name: "rsa private key (pkcs1)", key: rsaKey, in: pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), nil)},
		{name: "leading text", key: ec, in: append([]byte("comment line\n"), mustKeyPEM(t, ec)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := tt.in
			if in == nil {
				in = mustKeyPEM(t, tt.key)
				if !bytes.HasPrefix(in, []byte("-----BEGIN PRIVATE KEY-----")) {
					t.Fatalf("EncodeKeyPEM did not produce a PKCS#8 block:\n%s", in)
				}
			}
			got, err := ParseKeyPEM(in)
			if err != nil {
				t.Fatalf("ParseKeyPEM: %v", err)
			}
			if !publicKeysEqual(got.Public(), tt.key.Public()) {
				t.Fatal("parsed key does not match the original")
			}
			// Re-encoding is canonical PKCS#8 and stable.
			again, err := ParseKeyPEM(mustKeyPEM(t, got))
			if err != nil {
				t.Fatalf("ParseKeyPEM(re-encoded): %v", err)
			}
			if !publicKeysEqual(again.Public(), tt.key.Public()) {
				t.Fatal("re-encoded key does not match the original")
			}
		})
	}
}

func TestParseKeyPEMErrors(t *testing.T) {
	x25519, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x25519DER, err := x509.MarshalPKCS8PrivateKey(x25519)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := pem.EncodeToMemory(&pem.Block{
		Type:    "EC PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"},
		Bytes:   []byte{1, 2, 3},
	})
	ca := newTestCA(t, 0)

	tests := []struct {
		name    string
		in      []byte
		wantErr string
	}{
		{name: "nil", in: nil, wantErr: "no PEM private key"},
		{name: "garbage", in: []byte("not pem at all"), wantErr: "no PEM private key"},
		{name: "only ec parameters", in: pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{1}}), wantErr: "no PEM private key"},
		{name: "certificate block", in: ca.CertPEM(), wantErr: "unsupported PEM block type"},
		{name: "corrupt pkcs8", in: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), wantErr: "parse PRIVATE KEY"},
		{name: "corrupt sec1", in: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}}), wantErr: "parse EC PRIVATE KEY"},
		{name: "corrupt pkcs1", in: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3}}), wantErr: "parse RSA PRIVATE KEY"},
		{name: "encrypted", in: encrypted, wantErr: "encrypted"},
		{name: "x25519 cannot sign", in: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: x25519DER}), wantErr: "cannot sign"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := ParseKeyPEM(tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseKeyPEM = %T, %v; want error containing %q", k, err, tt.wantErr)
			}
		})
	}
}

func TestEncodeKeyPEMErrors(t *testing.T) {
	if _, err := EncodeKeyPEM(nil); err == nil {
		t.Fatal("EncodeKeyPEM(nil) succeeded")
	}
	if _, err := EncodeKeyPEM(unsupportedSigner{}); err == nil {
		t.Fatal("EncodeKeyPEM(unsupported) succeeded")
	}
}

// unsupportedSigner is a crypto.Signer that x509 cannot marshal.
type unsupportedSigner struct{}

func (unsupportedSigner) Public() crypto.PublicKey { return struct{}{} }
func (unsupportedSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, nil
}

func TestChainPEMRoundTrip(t *testing.T) {
	ca := newTestCA(t, 0)
	iss, err := ca.Issue(t.Context(), IssueRequest{Hostnames: []string{"example.com"}, Key: mustECKey(t)})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	encoded := EncodeChainPEM(iss.ChainDER)
	if n := bytes.Count(encoded, []byte("-----BEGIN CERTIFICATE-----")); n != 2 {
		t.Fatalf("encoded chain has %d blocks, want 2", n)
	}
	// Text around blocks (as written by openssl) is ignored.
	withText := append([]byte("subject=CN=example.com\n"), encoded...)
	for _, in := range [][]byte{encoded, withText} {
		chain, err := ParseChainPEM(in)
		if err != nil {
			t.Fatalf("ParseChainPEM: %v", err)
		}
		if len(chain) != len(iss.ChainDER) {
			t.Fatalf("parsed %d certificates, want %d", len(chain), len(iss.ChainDER))
		}
		for i, c := range chain {
			if !bytes.Equal(c.Raw, iss.ChainDER[i]) {
				t.Errorf("certificate %d differs after round trip", i)
			}
		}
	}
	if got := EncodeChainPEM(nil); len(got) != 0 {
		t.Errorf("EncodeChainPEM(nil) = %q, want empty", got)
	}
}

func TestParseChainPEMErrors(t *testing.T) {
	ca := newTestCA(t, 0)
	keyPEM := mustKeyPEM(t, mustECKey(t))
	tests := []struct {
		name    string
		in      []byte
		wantErr string
	}{
		{name: "empty", in: nil, wantErr: "no PEM certificates"},
		{name: "garbage", in: []byte("hello"), wantErr: "no PEM certificates"},
		{name: "key block", in: keyPEM, wantErr: "unexpected PEM block type"},
		{name: "cert then key", in: append(ca.CertPEM(), keyPEM...), wantErr: "unexpected PEM block type"},
		{name: "corrupt der", in: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}), wantErr: "parse certificate 0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseChainPEM(tt.in)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseChainPEM error = %v, want containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestFingerprint(t *testing.T) {
	ca := newTestCA(t, 0)
	chain, err := ParseChainPEM(ca.CertPEM())
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(chain[0].Raw)
	want := hex.EncodeToString(sum[:])
	got := Fingerprint(chain[0])
	if got != want {
		t.Fatalf("Fingerprint = %s, want %s", got, want)
	}
	if got != strings.ToLower(got) || len(got) != 64 {
		t.Fatalf("Fingerprint %q is not 64 lowercase hex characters", got)
	}
	if Fingerprint(nil) != "" {
		t.Fatal("Fingerprint(nil) is not empty")
	}
}

// publicKeysEqual must treat mismatched key types as unequal.
func TestPublicKeysEqual(t *testing.T) {
	a, b := mustECKey(t), mustECKey(t)
	tests := []struct {
		name string
		x, y crypto.PublicKey
		want bool
	}{
		{"same", a.Public(), a.Public(), true},
		{"different", a.Public(), b.Public(), false},
		{"different type", a.Public(), mustEd25519Key(t).Public(), false},
		{"no Equal method", struct{}{}, a.Public(), false},
		{"nil", nil, a.Public(), false},
	}
	for _, tt := range tests {
		if got := publicKeysEqual(tt.x, tt.y); got != tt.want {
			t.Errorf("%s: publicKeysEqual = %v, want %v", tt.name, got, tt.want)
		}
	}
}
