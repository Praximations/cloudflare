package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- keygen ---------------------------------------------------------------------

func setupKeygen(fs *flag.FlagSet, e *env) func(context.Context) int {
	out := fs.String("out", "", "`file` for the private key (mode 0600; the public key goes to FILE.pub); never overwritten")
	return func(context.Context) int {
		if *out == "" {
			return e.usageErr("keygen", "-out is required")
		}
		return keygen(e, *out)
	}
}

// keygen writes a new ed25519 signing key to path (PKCS#8 PEM, 0600) and
// its public key to path.pub (PKIX PEM, 0644), refusing to overwrite
// either, and prints the public key, its KeyID with its algorithm and the
// flags that use them.
func keygen(e *env, path string) int {
	pubPath := path + ".pub"
	for _, p := range []string{path, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return e.fail(fmt.Errorf("keygen: %s exists; refusing to overwrite a key", p))
		}
	}
	priv, privPEM, pubPEM, err := generateSigningKey()
	if err != nil {
		return e.fail(fmt.Errorf("keygen: %w", err))
	}
	if err := writeNewFile(path, privPEM, 0o600); err != nil {
		return e.fail(fmt.Errorf("keygen: %w", err))
	}
	if err := writeNewFile(pubPath, pubPEM, 0o644); err != nil {
		_ = os.Remove(path) // nothing uses the new key yet
		return e.fail(fmt.Errorf("keygen: %w", err))
	}
	pub := priv.Public().(ed25519.PublicKey)
	abs := func(p string) string {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
		return p
	}
	fmt.Fprintf(e.stdout, "public key: %s\n", base64.StdEncoding.EncodeToString(pub))
	fmt.Fprintf(e.stdout, "key id:     %s (%s)\n", edgeconfig.KeyID(pub), edgeconfig.AlgEd25519)
	fmt.Fprintf(e.stdout, "control:    -signing-key-file %s\n", abs(path))
	fmt.Fprintf(e.stdout, "edges:      -trusted-key-file %s\n", abs(pubPath))
	return exitOK
}

// ---- check-config -----------------------------------------------------------------

func setupCheckConfig(fs *flag.FlagSet, e *env) func(context.Context) int {
	file := fs.String("config-file", "", "config `file` to check (JSON, optionally gzip-compressed)")
	var keys stringList
	fs.Var(&keys, "trusted-key-file", "public key `file` to verify signatures with (repeatable; none: signatures are not checked)")
	return func(context.Context) int {
		if *file == "" {
			return e.usageErr("check-config", "-config-file is required")
		}
		return checkConfig(e, *file, keys)
	}
}

// checkResult is check-config's JSON report.
type checkResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	edge.Report
	// Signatures: per signature (at most edgeconfig.MaxSignatures), its key
	// id, alg, and whether its key is trusted and the signature valid.
	Signatures []edgeconfig.SignatureCheck `json:"signatures,omitempty"`
	// TrustedAlgorithms: the algorithms of the -trusted-key-file keys; a
	// config needs a valid signature for each (AND across algorithms, any
	// trusted key of one algorithm will do).
	TrustedAlgorithms []string `json:"trusted_algorithms,omitempty"`
	// SignaturePolicy: what an edge with these trusted keys decides about
	// the config's digest and signatures: "accepted", "rejected", or
	// "not_checked" without -trusted-key-file. Absent when the file could
	// not be read.
	SignaturePolicy string `json:"signature_policy,omitempty"`
	// MissingAlgorithms: the trusted algorithms without a valid signature.
	MissingAlgorithms []string `json:"missing_algorithms,omitempty"`
}

// Values of checkResult.SignaturePolicy.
const (
	policyAccepted   = "accepted"
	policyRejected   = "rejected"
	policyNotChecked = "not_checked"
)

// checkSignatures fills res's signature report for cfg under keys.
func (res *checkResult) checkSignatures(cfg *edgeconfig.Config, keys edgeconfig.Keys) {
	res.Signatures = edgeconfig.CheckSignatures(cfg, keys)
	res.TrustedAlgorithms = keys.Algorithms()
	switch {
	case len(keys) == 0:
		res.SignaturePolicy = policyNotChecked
	case edgeconfig.Verify(cfg, keys) == nil:
		res.SignaturePolicy = policyAccepted
	default:
		res.SignaturePolicy = policyRejected
	}
	for _, alg := range res.TrustedAlgorithms {
		if !slices.ContainsFunc(res.Signatures, func(s edgeconfig.SignatureCheck) bool { return s.Valid && s.Alg == alg }) {
			res.MissingAlgorithms = append(res.MissingAlgorithms, alg)
		}
	}
}

// checkConfig dry-loads the config file as an edge would and prints a JSON
// report; exit 1 when an edge would reject it (or it cannot be read).
func checkConfig(e *env, path string, keyFiles []string) int {
	keys, err := loadTrustedKeys(keyFiles)
	if err != nil {
		return e.fail(fmt.Errorf("check-config: %w", err))
	}
	var res checkResult
	cfg, err := configsync.ReadFile(path)
	if err == nil {
		res.checkSignatures(cfg, keys)
		res.Report, err = edge.CheckConfig(cfg, keys)
	}
	res.OK = err == nil
	if err != nil {
		res.Error = err.Error()
	}
	enc := json.NewEncoder(e.stdout)
	enc.SetIndent("", "  ")
	if werr := enc.Encode(res); werr != nil {
		return e.fail(fmt.Errorf("check-config: %w", werr))
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			e.log.Error("check-config: cannot read the config file", "file", path, "err", err)
		}
		return exitFail
	}
	return exitOK
}

// ---- version ------------------------------------------------------------------------

func setupVersion(_ *flag.FlagSet, e *env) func(context.Context) int {
	return func(context.Context) int {
		fmt.Fprintf(e.stdout, "platform %s\ncommit: %s\ngo: %s %s/%s\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK
	}
}
