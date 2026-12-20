package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Secrets (tokens, private keys) are only ever read from files: never from
// flags (visible in ps), the environment (inherited, dumped by crash
// reporters) or stdin. A secret file readable by group or others is used,
// with a warning. Secret values are never logged.

// maxSecretFile bounds a secret or key file.
const maxSecretFile = 64 << 10

// PEM block types of signing keys (PKCS#8 and PKIX, as openssl genpkey
// -algorithm ed25519 writes them).
const (
	pemPrivateKey = "PRIVATE KEY"
	pemPublicKey  = "PUBLIC KEY"
)

// readPrivateFile reads the private file path (named by flag name in
// messages), warning when group or others may read it.
func readPrivateFile(log *slog.Logger, name, path string) ([]byte, error) {
	b, err := readBoundedFile(path)
	if err != nil {
		return nil, fmt.Errorf("-%s: %w", name, err)
	}
	warnIfShared(log, name, path)
	return b, nil
}

// readSecretFile reads a token from path: surrounding white space is
// trimmed and an empty token is an error.
func readSecretFile(log *slog.Logger, name, path string) (string, error) {
	b, err := readPrivateFile(log, name, path)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("-%s: %s is empty", name, path)
	}
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("-%s: %s holds more than one line", name, path)
	}
	return s, nil
}

// warnIfShared logs a warning when path's mode lets group or others read
// it. It never fails: the check is advice, the file was readable to us.
func warnIfShared(log *slog.Logger, name, path string) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		log.Warn("secret file is accessible by group or others; chmod 600 it", "flag", "-"+name, "file", path, "mode", fmt.Sprintf("%04o", perm))
	}
}

// readBoundedFile reads a regular file of at most maxSecretFile bytes.
func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSecretFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSecretFile {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxSecretFile)
	}
	return b, nil
}

// writeNewFile creates path with mode perm and writes b; it refuses to
// overwrite an existing file. A partial file is removed on error.
func writeNewFile(path string, b []byte, perm os.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(path)
		}
	}()
	if err = f.Chmod(perm); err != nil { // umask may have narrowed it; never widened
		return err
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}

// writeFileAtomic replaces path with b (mode perm) through a temporary
// file and a rename.
func writeFileAtomic(path string, b []byte, perm os.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	if err = f.Chmod(perm); err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ---- signing keys ------------------------------------------------------------

// generateSigningKey returns a new ed25519 key pair encoded as PEM: the
// private key as PKCS#8, the public key as PKIX.
func generateSigningKey() (priv ed25519.PrivateKey, privPEM, pubPEM []byte, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, nil, err
	}
	return priv,
		pem.EncodeToMemory(&pem.Block{Type: pemPrivateKey, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: pubDER}),
		nil
}

// parseSigningKey parses a PKCS#8 PEM private key of a signing algorithm
// the control plane signs with (ed25519). A key of another algorithm is
// an error naming it; a key Go cannot parse, an error naming its algorithm
// OID. Errors never show key material.
func parseSigningKey(b []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != pemPrivateKey {
		return nil, errors.New("not a PEM \"PRIVATE KEY\" block (use platform keygen)")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, unparsedKeyError("signing", pkcs8AlgorithmOID(block.Bytes), err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported signing key algorithm %s (configs are signed with %s keys; use platform keygen)", keyTypeName(k), edgeconfig.AlgEd25519)
	}
	return priv, nil
}

// parsePublicKey parses a PKIX PEM public key of a registered signature
// algorithm (edgeconfig.AlgorithmOf: ed25519 today) into a trusted key. A
// key of another algorithm is an error naming it, and a key Go cannot
// parse an error naming its algorithm OID, so an edge with such a trust
// file fails at start, never at its first config. A private key is
// refused: edges must only ever hold public keys.
func parsePublicKey(b []byte) (edgeconfig.TrustedKey, error) {
	block, _ := pem.Decode(b)
	switch {
	case block == nil:
		return edgeconfig.TrustedKey{}, errors.New("no PEM block found")
	case strings.Contains(block.Type, "PRIVATE"):
		return edgeconfig.TrustedKey{}, errors.New("this is a private key; give edges the public key (the .pub file keygen wrote)")
	case block.Type != pemPublicKey:
		return edgeconfig.TrustedKey{}, fmt.Errorf("unexpected PEM block %q (want %q)", block.Type, pemPublicKey)
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return edgeconfig.TrustedKey{}, unparsedKeyError("trusted", spkiAlgorithmOID(block.Bytes), err)
	}
	alg, ok := edgeconfig.AlgorithmOf(k)
	if !ok {
		return edgeconfig.TrustedKey{}, fmt.Errorf("unsupported trusted key algorithm %s", keyTypeName(k))
	}
	return edgeconfig.TrustedKey{Alg: alg, Pub: k}, nil
}

// unparsedKeyError reports a key x509 could not parse, naming its
// algorithm OID when the outer structure gives one (an algorithm this Go
// release does not know, or a malformed key of one it knows).
func unparsedKeyError(kind string, oid asn1.ObjectIdentifier, err error) error {
	if len(oid) == 0 {
		return fmt.Errorf("malformed %s key: %v", kind, err)
	}
	return fmt.Errorf("unsupported or malformed %s key (algorithm OID %s): %v", kind, oid, err)
}

// spkiAlgorithmOID returns the algorithm OID of a DER SubjectPublicKeyInfo
// (RFC 5280), or nil.
func spkiAlgorithmOID(der []byte) asn1.ObjectIdentifier {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil
	}
	return spki.Algorithm.Algorithm
}

// pkcs8AlgorithmOID returns the algorithm OID of a DER PKCS#8
// PrivateKeyInfo (RFC 5208, 5958), or nil.
func pkcs8AlgorithmOID(der []byte) asn1.ObjectIdentifier {
	var info struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		// attributes and the public key (optional) are not needed
	}
	if _, err := asn1.Unmarshal(der, &info); err != nil {
		return nil
	}
	return info.Algorithm.Algorithm
}

// keyTypeName names the algorithm of a key x509 parsed, for errors.
func keyTypeName(k any) string {
	curve := func(c elliptic.Curve) string {
		if c == nil {
			return ""
		}
		return " " + c.Params().Name
	}
	switch k := k.(type) {
	case *rsa.PublicKey, *rsa.PrivateKey:
		return "RSA"
	case *ecdsa.PublicKey:
		return "ECDSA" + curve(k.Curve)
	case *ecdsa.PrivateKey:
		return "ECDSA" + curve(k.Curve)
	case *ecdh.PublicKey:
		return fmt.Sprintf("ECDH %v", k.Curve())
	case *ecdh.PrivateKey:
		return fmt.Sprintf("ECDH %v", k.Curve())
	case *mldsa.PublicKey:
		return k.Parameters().String()
	case *mldsa.PrivateKey:
		return k.PublicKey().Parameters().String()
	case ed25519.PublicKey, ed25519.PrivateKey:
		return "Ed25519"
	}
	return fmt.Sprintf("%T", k)
}

// loadSigningKeys reads the -signing-key-file files.
func loadSigningKeys(log *slog.Logger, paths []string) ([]ed25519.PrivateKey, error) {
	if len(paths) > edgeconfig.MaxSignatures {
		return nil, fmt.Errorf("-signing-key-file: at most %d keys", edgeconfig.MaxSignatures)
	}
	var keys []ed25519.PrivateKey
	for _, p := range paths {
		b, err := readPrivateFile(log, "signing-key-file", p)
		if err != nil {
			return nil, err
		}
		k, err := parseSigningKey(b)
		if err != nil {
			return nil, fmt.Errorf("-signing-key-file %s: %w", p, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// loadTrustedKeys reads the -trusted-key-file files (public keys) into a
// trust set: a key of an algorithm this build cannot verify is an error.
// Without files it returns nil (verification disabled).
func loadTrustedKeys(paths []string) (edgeconfig.Keys, error) {
	keys := edgeconfig.Keys{}
	for _, p := range paths {
		b, err := readBoundedFile(p)
		if err != nil {
			return nil, fmt.Errorf("-trusted-key-file: %w", err)
		}
		k, err := parsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("-trusted-key-file %s: %w", p, err)
		}
		if _, err := keys.Add(k.Alg, k.Pub); err != nil {
			return nil, fmt.Errorf("-trusted-key-file %s: %w", p, err)
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	return keys, nil
}

// requiredSigAlgs validates the -require-sig-alg algorithms against the
// trust set (edgeconfig.NewTrustPolicy) and returns them: each must be an
// algorithm this build verifies with a -trusted-key-file of it, so that
// `platform edge` fails at start, naming the flags, instead of rejecting
// every config. None means ed25519 (edgeconfig.DefaultRequired) when keys
// are trusted; named ones add to ed25519, which stays required while an
// ed25519 key is trusted (the result then includes it).
func requiredSigAlgs(keys edgeconfig.Keys, algs []string) ([]string, error) {
	p, err := edgeconfig.NewTrustPolicy(keys, algs)
	if err != nil {
		return nil, fmt.Errorf("-require-sig-alg: %w (every required algorithm needs a -trusted-key-file of it; without -require-sig-alg, %s is required when keys are trusted, and it stays required while a key of it is trusted)",
			err, strings.Join(edgeconfig.DefaultRequired(), ", "))
	}
	if len(algs) == 0 {
		return nil, nil
	}
	return p.Required, nil
}

// loadCertPool reads a PEM bundle of CA certificates.
func loadCertPool(name, path string) (*x509.CertPool, error) {
	b, err := readBoundedFile(path)
	if err != nil {
		return nil, fmt.Errorf("-%s: %w", name, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("-%s: no PEM certificate in %s", name, path)
	}
	return pool, nil
}
