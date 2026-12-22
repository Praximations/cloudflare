package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// connectorKeygen runs platform keygen -purpose connector and returns the
// private key's path and what it printed.
func connectorKeygen(t *testing.T, dir, alg string) (string, string) {
	t.Helper()
	path := filepath.Join(dir, "connector-"+alg+".key")
	code, stdout, stderr := runCmd("keygen", "-purpose", "connector", "-alg", alg, "-out", path)
	if code != exitOK {
		t.Fatalf("keygen: exit %d: %s", code, stderr)
	}
	return path, stdout
}

// TestKeygenPurposes: a key's instructions name one use only, so that
// nobody gives a connector host the key that signs configs.
func TestKeygenPurposes(t *testing.T) {
	dir := t.TempDir()
	for _, alg := range signingAlgs {
		path, out := connectorKeygen(t, dir, alg)
		pub, err := os.ReadFile(path + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		k, err := edgeconfig.ParseTunnelKeyPEM(pub)
		if err != nil {
			t.Fatalf("%s: the API would refuse the key: %v", alg, err)
		}
		entry, err := edgeconfig.NewTunnelKey(k)
		if err != nil {
			t.Fatal(err)
		}
		fp, err := edgeconfig.PublicKeyFingerprint(k.Alg, k.Pub)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{entry.ID + " (" + alg + ")", fp, "-key-file " + path + "\n", path + ".pub", "/api/v1/tunnels/{tunnel_id}/keys"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in:\n%s", alg, want, out)
			}
		}
		if strings.Contains(out, "-signing-key-file") || strings.Contains(out, "-trusted-key-file") {
			t.Errorf("%s: a connector key is offered as a signing key:\n%s", alg, out)
		}
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", alg, fi.Mode(), err)
		}
	}
	signing := filepath.Join(dir, "signing.key")
	code, out, stderr := runCmd("keygen", "-out", signing)
	if code != exitOK || !strings.Contains(out, "control:    -signing-key-file "+signing+"\n") || strings.Contains(out, "connector") || strings.Contains(out, "tunnels") {
		t.Errorf("signing: exit %d: %s%s", code, out, stderr)
	}
	if code, _, stderr := runCmd("keygen", "-purpose", "both", "-out", filepath.Join(dir, "x")); code != exitUsage || !strings.Contains(stderr, "-purpose") {
		t.Errorf("unknown purpose: exit %d: %s", code, stderr)
	}
}

func TestConnectorKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	good, _ := connectorKeygen(t, dir, edgeconfig.AlgEd25519)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM, _, err := encodeKeyPair(ec, ec.Public())
	if err != nil {
		t.Fatal(err)
	}
	ml44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	ml44PEM, _, err := encodeKeyPair(ml44, ml44.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	file := func(name, content string) string { return writeFile(t, filepath.Join(dir, name), content, 0o600) }
	for name, tc := range map[string]struct{ path, want string }{
		"missing":        {filepath.Join(dir, "none"), "-key-file"},
		"a public key":   {good + ".pub", "holds a public key"},
		"not PEM":        {file("text", "secret-looking-text"), "holds no PEM"},
		"damaged":        {file("bad", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")}))), "malformed connector key"},
		"ECDSA":          {file("ec", string(ecPEM)), "cannot authenticate a connector"},
		"ML-DSA-44":      {file("ml44", string(ml44PEM)), "ML-DSA-65"},
		"no credentials": {"", "-secret-file is required"},
	} {
		args := []string{"connector", "-edge", "127.0.0.1:1", "-tunnel-id", "t", "-origin", "http://127.0.0.1:1"}
		if tc.path != "" {
			args = append(args, "-key-file", tc.path)
		}
		code, _, stderr := runCmd(args...)
		if code == exitOK || !strings.Contains(stderr, tc.want) || strings.Contains(stderr, "connector starting") {
			t.Errorf("%s: exit %d: %s", name, code, stderr)
		}
		if strings.Contains(stderr, "secret-looking-text") {
			t.Errorf("%s: the error shows the file: %s", name, stderr)
		}
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, alg := range signingAlgs {
		path, _ := connectorKeygen(t, t.TempDir(), alg)
		if k, err := loadConnectorKey(log, path); err != nil || k.Alg() != alg {
			t.Errorf("%s: %v", alg, err)
		}
	}
}

// TestConnectorKeyFile: platform connector -key-file sends an edge no
// secret, says at the start which key it uses, and needs no -secret-file;
// neither the output nor the hello shows key material.
func TestConnectorKeyFile(t *testing.T) {
	certPEM, keyPEM, _ := loopbackCert(t)
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ca := writeFile(t, filepath.Join(dir, "ca.pem"), certPEM, 0o644)
	key, out := connectorKeygen(t, dir, edgeconfig.AlgEd25519)
	id := regexp.MustCompile(`key id: +([0-9a-f]{16})`).FindStringSubmatch(out)[1]
	secret := writeFile(t, filepath.Join(dir, "secret"), "the-tunnel-secret\n", 0o600)

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{connector.ALPN2, connector.ALPN}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	hellos := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 16<<10)
			n, err := c.Read(buf)
			if err != nil && !errors.Is(err, io.EOF) {
				n = 0
			}
			select {
			case hellos <- string(buf[:n]):
			default:
			}
			_ = c.Close()
		}
	}()
	raw, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	seed := block.Bytes[len(block.Bytes)-32:]
	for name, args := range map[string][]string{"key": nil, "key+secret": {"-secret-file", secret}} {
		p := start(t, append([]string{"connector", "-edge", ln.Addr().String(), "-ca-file", ca, "-tunnel-id", "t", "-key-file", key, "-origin", "http://127.0.0.1:1"}, args...)...)
		p.waitFor(p.err, regexp.MustCompile(`msg="connector starting".* auth=`+regexp.QuoteMeta(name)+` key_id=`+id+` alg=ed25519`))
		hello := <-hellos
		if !strings.Contains(hello, id) || strings.Contains(hello, "the-tunnel-secret") {
			t.Errorf("%s: hello %q", name, hello)
		}
		p.stop()
		for _, s := range []string{base64.StdEncoding.EncodeToString(seed), strings.Split(string(raw), "\n")[1], "the-tunnel-secret"} {
			if strings.Contains(hello, s) || strings.Contains(p.err.String(), s) {
				t.Errorf("%s: a credential is shown", name)
			}
		}
	}
}
