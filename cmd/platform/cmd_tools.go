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
	"strings"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// ---- keygen ---------------------------------------------------------------------

func setupKeygen(fs *flag.FlagSet, e *env) func(context.Context) int {
	out := fs.String("out", "", "`file` for the private key (mode 0600; the public key goes to FILE.pub); never overwritten")
	purpose := fs.String("purpose", keyForSigning, "what the key is `for`: "+keyForSigning+" (the control plane signs configs with it) or "+keyForConnector+" (a tunnel connector authenticates with it); never use one key for both")
	alg := fs.String("alg", edgeconfig.AlgEd25519, "signature `algorithm`: "+strings.Join(signingAlgs, " or ")+" (ML-DSA-65, post-quantum; add it next to an ed25519 key: control dual-signs first, then edges trust it, then require it)")
	return func(context.Context) int {
		if *out == "" {
			return e.usageErr("keygen", "-out is required")
		}
		if !slices.Contains(signingAlgs, *alg) {
			return e.usageErr("keygen", "-alg %q: want one of %s", *alg, strings.Join(signingAlgs, ", "))
		}
		if *purpose != keyForSigning && *purpose != keyForConnector {
			return e.usageErr("keygen", "-purpose %q: want %s or %s", *purpose, keyForSigning, keyForConnector)
		}
		return keygen(e, *out, *alg, *purpose)
	}
}

// Values of keygen -purpose: which instructions it prints with the key.
const (
	keyForSigning   = "signing"
	keyForConnector = "connector"
)

// keygen writes a new key of algorithm alg to path (PKCS#8 PEM,
// 0600) and its public key to path.pub (PKIX PEM, 0644), refusing to
// overwrite either, and prints the public key (an ML-DSA-65 key's
// SHA-256 fingerprint: it is 1952 bytes), its key id with its algorithm
// and how to use them for purpose.
func keygen(e *env, path, alg, purpose string) int {
	pubPath := path + ".pub"
	for _, p := range []string{path, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return e.fail(fmt.Errorf("keygen: %s exists; refusing to overwrite a key", p))
		}
	}
	pub, privPEM, pubPEM, err := generateSigningKeyAlg(alg)
	if err != nil {
		return e.fail(fmt.Errorf("keygen: %w", err))
	}
	id, err := edgeconfig.KeyIDFor(alg, pub)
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
	abs := func(p string) string {
		if a, err := filepath.Abs(p); err == nil {
			return a
		}
		return p
	}
	if purpose == keyForConnector {
		fp, err := edgeconfig.PublicKeyFingerprint(alg, pub)
		if err != nil {
			return e.fail(fmt.Errorf("keygen: %w", err))
		}
		fmt.Fprintf(e.stdout, "key id:      %s (%s)\n", id, alg)
		fmt.Fprintf(e.stdout, "fingerprint: %s\n", fp)
		fmt.Fprintf(e.stdout, "register:    POST /api/v1/tunnels/{tunnel_id}/keys with {\"public_key_pem\": the content of %s}\n", abs(pubPath))
		fmt.Fprintf(e.stdout, "connector:   -key-file %s\n", abs(path))
		return exitOK
	}
	if ed, ok := pub.(ed25519.PublicKey); ok {
		fmt.Fprintf(e.stdout, "public key: %s\n", base64.StdEncoding.EncodeToString(ed))
	} else {
		fp, err := edgeconfig.PublicKeyFingerprint(alg, pub)
		if err != nil {
			return e.fail(fmt.Errorf("keygen: %w", err))
		}
		fmt.Fprintf(e.stdout, "public key: %s (ML-DSA-65; the key is in the .pub file)\n", fp)
	}
	fmt.Fprintf(e.stdout, "key id:     %s (%s)\n", id, alg)
	fmt.Fprintf(e.stdout, "control:    -signing-key-file %s\n", abs(path))
	fmt.Fprintf(e.stdout, "edges:      -trusted-key-file %s\n", abs(pubPath))
	if alg != edgeconfig.AlgEd25519 {
		fmt.Fprintf(e.stdout, "order:      1. control signs with it (keep the ed25519 key); 2. edges trust it; 3. edges -require-sig-alg %s once every edge reports %s%s\n",
			alg, edge.AlarmSigAlgRequirablePrefix, alg)
	}
	return exitOK
}

// ---- check-config -----------------------------------------------------------------

func setupCheckConfig(fs *flag.FlagSet, e *env) func(context.Context) int {
	file := fs.String("config-file", "", "config `file` to check (JSON, optionally gzip-compressed)")
	var keys, required stringList
	fs.Var(&keys, "trusted-key-file", "ed25519 or ML-DSA-65 public key `file` to verify signatures with (repeatable; none: signatures are not checked)")
	fs.Var(&required, "require-sig-alg", "signature `algorithm` (ed25519 or mldsa65) the edge requires, as `platform edge -require-sig-alg` (repeatable; default ed25519 when -trusted-key-file is set; ed25519 stays required while an ed25519 key is trusted)")
	return func(context.Context) int {
		if *file == "" {
			return e.usageErr("check-config", "-config-file is required")
		}
		return checkConfig(e, *file, keys, required)
	}
}

// checkResult is check-config's JSON report.
type checkResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	edge.Report
	// DroppedSettings are settings in the file that this build does not
	// know and no digest covers, so that they are read by nobody: typing
	// mistakes, or settings added to the file later.
	DroppedSettings []string `json:"dropped_settings,omitempty"`
	// Signatures: per signature (at most edgeconfig.MaxSignatures), its key
	// id, alg, and whether its key is trusted and the signature valid.
	Signatures []edgeconfig.SignatureCheck `json:"signatures,omitempty"`
	// TrustedAlgorithms: the algorithms of the -trusted-key-file keys.
	TrustedAlgorithms []string `json:"trusted_algorithms,omitempty"`
	// RequiredAlgorithms: the algorithms the edge requires (-require-sig-
	// alg, default ed25519): a config needs a valid signature for each
	// (AND across them, any trusted key of one will do). A trusted
	// algorithm that is not required is checked but never rejects.
	RequiredAlgorithms []string `json:"required_algorithms,omitempty"`
	// SignaturePolicy: what an edge with these trusted keys and required
	// algorithms decides about the config's digest and signatures:
	// "accepted", "rejected", or "not_checked" without -trusted-key-file.
	// Absent when the file could not be read.
	SignaturePolicy string `json:"signature_policy,omitempty"`
	// MissingAlgorithms: the trusted algorithms without a valid signature
	// (required or not: requiring one of them would reject the config).
	MissingAlgorithms []string `json:"missing_algorithms,omitempty"`
	// Algorithms: per trusted algorithm, whether it is required, whether
	// the config carries a signature by a trusted key of it (signed) and
	// a valid one (verified); for one that is not required, whether the
	// config would still be accepted if it were (accepted_if_required).
	Algorithms []sigAlgReport `json:"algorithms,omitempty"`
}

// sigAlgReport is check-config's verdict for one trusted algorithm.
type sigAlgReport struct {
	edgeconfig.AlgCheck
	// AcceptedIfRequired is set for a trusted algorithm that is not
	// required: whether an edge that also required it would accept the
	// config's digest and signatures (signature_policy is the answer
	// without it).
	AcceptedIfRequired *bool `json:"accepted_if_required,omitempty"`
}

// Values of checkResult.SignaturePolicy.
const (
	policyAccepted   = "accepted"
	policyRejected   = "rejected"
	policyNotChecked = "not_checked"
)

// checkSignatures fills res's signature report for cfg under the trust
// policy p and returns p's verdict (nil when accepted or not checked).
func (res *checkResult) checkSignatures(cfg *edgeconfig.Config, p edgeconfig.TrustPolicy) error {
	res.Signatures = edgeconfig.CheckSignatures(cfg, p.Keys)
	res.TrustedAlgorithms = p.Keys.Algorithms()
	res.RequiredAlgorithms = p.Required
	checks, verr := p.Verify(cfg)
	switch {
	case len(p.Keys) == 0:
		res.SignaturePolicy = policyNotChecked
	case verr == nil:
		res.SignaturePolicy = policyAccepted
	default:
		res.SignaturePolicy = policyRejected
	}
	for _, alg := range res.TrustedAlgorithms {
		if !slices.ContainsFunc(res.Signatures, func(s edgeconfig.SignatureCheck) bool { return s.Valid && s.Alg == alg }) {
			res.MissingAlgorithms = append(res.MissingAlgorithms, alg)
		}
	}
	for _, ch := range checks {
		r := sigAlgReport{AlgCheck: ch}
		if !ch.Required {
			with, err := edgeconfig.NewTrustPolicy(p.Keys, append(slices.Clone(p.Required), ch.Alg))
			if err == nil {
				_, err = with.Verify(cfg)
			}
			ok := err == nil
			r.AcceptedIfRequired = &ok
		}
		res.Algorithms = append(res.Algorithms, r)
	}
	return verr
}

// noteUnknown reports unknown, the settings in cfg's file that this build does
// not know: ignored ones if cfg keeps them, else dropped ones. Unlike the
// modules' warnings, those under "config" raise no alarm on an edge.
func (res *checkResult) noteUnknown(cfg *edgeconfig.Config, unknown []string) {
	if len(unknown) == 0 {
		return
	}
	format := "settings this edge does not know, which it ignores (a newer control plane wrote them): %s"
	if !cfg.NewerContent() {
		res.DroppedSettings = unknown
		format = "settings this edge does not know and no digest covers, which are dropped (a typing mistake, or added to the file later): %s"
	}
	if res.Warnings == nil {
		res.Warnings = map[string][]string{}
	}
	res.Warnings["config"] = []string{fmt.Sprintf(format, strings.Join(unknown, ", "))}
}

// checkConfig dry-loads the config file as an edge with the trusted keys
// keyFiles and the required algorithms required would, and prints a JSON
// report; exit 1 when such an edge would reject it (or it cannot be read).
func checkConfig(e *env, path string, keyFiles, required []string) int {
	keys, err := loadTrustedKeys(keyFiles)
	if err != nil {
		return e.fail(fmt.Errorf("check-config: %w", err))
	}
	if _, err := requiredSigAlgs(keys, required); err != nil { // secrets.go
		return e.fail(fmt.Errorf("check-config: %w", err))
	}
	p, err := edgeconfig.NewTrustPolicy(keys, required)
	if err != nil {
		return e.fail(fmt.Errorf("check-config: %w", err))
	}
	var res checkResult
	cfg, unknown, err := configsync.ReadFileUnknown(path)
	if err == nil {
		verr := res.checkSignatures(cfg, p)
		// The strict check with the required algorithms' keys decides as
		// the policy does (TrustPolicy.RequiredKeys); report the edge's
		// own wording of a signature failure.
		res.Report, err = edge.CheckConfig(cfg, p.RequiredKeys())
		if serr := edgeconfig.Verify(cfg, p.RequiredKeys()); verr != nil && err != nil && serr != nil && err.Error() == serr.Error() {
			err = verr // the signature step failed (not the schema before it)
		}
		res.noteUnknown(cfg, unknown)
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
