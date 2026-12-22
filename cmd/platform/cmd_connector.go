package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"

	"github.com/Praximations/cloudflare/internal/connector"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

func setupConnector(fs *flag.FlagSet, e *env) func(context.Context) int {
	var edges stringList
	fs.Var(&edges, "edge", "edge tunnel endpoint `host:port` (repeatable; the connector attaches to every one, use at least two)")
	tunnelID := fs.String("tunnel-id", "", "tunnel `ID` (from POST /api/v1/tunnels)")
	secretFile := fs.String("secret-file", "", "`file` holding the tunnel secret (with -key-file: sent only to edges of releases without key authentication, which log a warning here)")
	keyFile := fs.String("key-file", "", "`file` holding the connector's private key (PEM, ed25519 or ML-DSA-65: platform keygen -purpose connector), whose public key is registered on the tunnel; no reusable credential is sent to the edges then")
	origin := fs.String("origin", "", "local service `URL` requests are forwarded to, e.g. http://127.0.0.1:3000")
	caFile := fs.String("ca-file", "", "PEM `file` of CAs that verify the edges' certificates (default: the system pool)")
	serverName := fs.String("server-name", "", "TLS server `name` to verify on the edges (default: the host of each -edge)")
	var kex kexMode
	fs.Var(&kex, "kex", "key exchange with the edges: `prefer` (a post-quantum hybrid when the edge offers one; a classical one is logged at warn) "+
		"or require (TLS 1.3 with a hybrid group only, else the handshake fails; the start-up self-test must pass)")
	return func(ctx context.Context) int {
		switch {
		case len(edges) == 0:
			return e.usageErr("connector", "at least one -edge is required")
		case *tunnelID == "":
			return e.usageErr("connector", "-tunnel-id is required")
		case *secretFile == "" && *keyFile == "":
			return e.usageErr("connector", "-key-file or -secret-file is required")
		case *origin == "":
			return e.usageErr("connector", "-origin is required")
		}
		var (
			secret string
			err    error
			roots  *x509.CertPool
		)
		if *secretFile != "" {
			if secret, err = readSecretFile(e.log, "secret-file", *secretFile); err != nil {
				return e.fail(fmt.Errorf("connector: %w", err))
			}
		}
		if *caFile != "" {
			if roots, err = loadCertPool("ca-file", *caFile); err != nil {
				return e.fail(fmt.Errorf("connector: %w", err))
			}
		}
		if err := checkKex(ctx, e.log, kex); err != nil {
			return e.fail(fmt.Errorf("connector: %w", err))
		}
		if connector.Version == "dev" {
			connector.Version = version
		}
		attrs := []any{"tunnel", *tunnelID, "edges", len(edges), "origin", *origin, "kex", kex.String()}
		o := connector.Options{
			Edges:       edges,
			ServerName:  *serverName,
			RootCAs:     roots,
			TunnelID:    *tunnelID,
			Secret:      secret,
			Service:     *origin,
			Logger:      e.log,
			OnHandshake: func(tc *tls.Conn) { logTunnelKex(e.log, tc) },
		}
		if kex.require() {
			o.ConfigureTLS = tlskex.Require
		}
		if *keyFile == "" {
			attrs = append(attrs, "auth", "secret")
		} else {
			key, err := loadConnectorKey(e.log, *keyFile)
			if err != nil {
				return e.fail(fmt.Errorf("connector: %w", err))
			}
			auth := "key"
			if secret != "" {
				auth = "key+secret"
			}
			o.Key = key
			attrs = append(attrs, "auth", auth, "key_id", key.KeyID(), "alg", key.Alg())
		}
		e.log.Info("connector starting", attrs...)
		if err := connector.Run(ctx, o); err != nil {
			return e.fail(fmt.Errorf("connector: %w", err))
		}
		return exitOK
	}
}

// loadConnectorKey reads the private key of -key-file. Errors name the
// key's algorithm and never show key material.
func loadConnectorKey(log *slog.Logger, path string) (*edgeconfig.TunnelAuthSigner, error) {
	b, err := readPrivateFile(log, "key-file", path)
	if err != nil {
		return nil, err
	}
	const newKey = "platform keygen -purpose connector"
	block, _ := pem.Decode(b)
	switch {
	case block != nil && block.Type == pemPublicKey:
		return nil, fmt.Errorf("-key-file: %s holds a public key: give the connector the private key, and register the public key on the tunnel", path)
	case block == nil || block.Type != pemPrivateKey:
		return nil, fmt.Errorf("-key-file: %s holds no PEM %q block (make a key with %s)", path, pemPrivateKey, newKey)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		err = unparsedKeyError("connector", pkcs8AlgorithmOID(block.Bytes), err)
		if mldsaKeyWithoutSeed(block.Bytes) {
			err = fmt.Errorf("%w; the key holds only the expanded form, without the seed: make a new key with %s", err, newKey)
		}
		return nil, fmt.Errorf("-key-file: %s: %w", path, err)
	}
	s, err := edgeconfig.NewTunnelAuthSigner(k)
	if err != nil {
		return nil, fmt.Errorf("-key-file: %s: %w", path, err)
	}
	return s, nil
}

// kexMode is the value of the -kex, -control-kex and -tunnel-kex flags:
// "prefer" (the default: measure, log and alarm; no handshake changes) or
// "require" (tlskex.Require: TLS 1.3 with a hybrid post-quantum group
// only).
type kexMode string

const (
	kexPrefer  = "prefer"
	kexRequire = "require"
)

func (m *kexMode) String() string {
	if m == nil || *m == "" {
		return kexPrefer
	}
	return string(*m)
}

func (m *kexMode) Set(s string) error {
	switch s {
	case kexPrefer, kexRequire:
		*m = kexMode(s)
		return nil
	}
	return errors.New(`must be "prefer" or "require"`)
}

func (m kexMode) require() bool { return m == kexRequire }

// kexSelfTest is the start-up post-quantum self-test of the commands
// (tlskex.SelfTest; tests replace it).
var kexSelfTest = tlskex.SelfTest

// checkKex runs the self-test of the connector: with -kex require a
// failure that leaves Require'd handshakes classical is an error (the
// connector does not start); otherwise a failure is a warning.
func checkKex(ctx context.Context, log *slog.Logger, m kexMode) error {
	err := kexSelfTest(ctx)
	switch {
	case err == nil:
		return nil
	case m.require() && !tlskex.RequireWorks(err):
		return fmt.Errorf("-kex require: this process cannot negotiate a post-quantum key exchange: %w", err)
	}
	log.Warn("post-quantum key exchange self-test failed: connections to the edges may use a classical key exchange", "err", err)
	return nil
}

// logTunnelKex logs the key exchange of a connection to an edge: at info
// when it is a post-quantum hybrid, at warn when it is classical.
func logTunnelKex(log *slog.Logger, tc *tls.Conn) {
	r, ok := tlskex.ConnGroup(tc)
	if !ok {
		return
	}
	level := slog.LevelInfo
	if !r.Hybrid() {
		level = slog.LevelWarn
	}
	log.Log(context.Background(), level, "tunnel key exchange", "edge", tc.RemoteAddr().String(), "group", r.Label, "hybrid", r.Hybrid())
}
