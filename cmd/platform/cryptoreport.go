package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/store"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// cryptoReportFlags are the -crypto-report flags of `platform control`.
type cryptoReportFlags struct {
	enabled bool
	format  string
}

func (r *cryptoReportFlags) define(fs *flag.FlagSet) {
	fs.BoolVar(&r.enabled, "crypto-report", false, "print the inventory of every key and algorithm in use (status ok, warn or bad, post-quantum or not) and exit without serving: "+
		"reads the flags, key files and store as a start does and writes nothing; exit 1 when an item is bad (GET /api/v1/crypto serves it from a running control plane)")
	fs.StringVar(&r.format, "crypto-report-format", "", "`format` of -crypto-report: json (the default; format 1) or text")
}

// check validates the flags (usage errors).
func (r *cryptoReportFlags) check() error {
	switch r.format {
	case "", "json", "text":
	default:
		return fmt.Errorf("-crypto-report-format %q: want json or text", r.format)
	}
	if r.format != "" && !r.enabled {
		return errors.New("-crypto-report-format needs -crypto-report")
	}
	return nil
}

// maxEdgeTokenLen mirrors assemble's bound on the shared edge token.
const maxEdgeTokenLen = 4096

// runCryptoReport is `platform control -crypto-report`: it reads what a
// start with the same flags reads (token files, edge token, signing keys,
// ACME CA file and account key, fleet config, TLS pair, store) and refuses
// what a start refuses, then prints the offline report
// (control.OfflineCryptoReport). It never creates anything: no store, dev
// CA, platform secret, ACME key, devca.pem or audit log, and it does no
// network I/O (the key-exchange self-test is an in-memory handshake).
// Exit 0: no bad item; 1: a bad item (the report is printed) or a failed
// read or check (nothing is printed); usage errors were handled before.
func runCryptoReport(ctx context.Context, e *env, f *controlFlags, opts control.Options) int {
	facts := control.CryptoFacts{Known: true, DevCA: f.devCA}
	for _, p := range f.adminTokenFiles {
		warnIfShared(e.log, "admin-token-file", p)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil)) // a start logs these at load already
	tokens, err := api.NewTokenStore(f.adminTokenFiles, api.DefaultTokenReload, nil, quiet)
	if err != nil {
		return e.fail(fmt.Errorf("assemble: %w", err))
	}
	if f.edgeTokenFile != "" {
		tok, err := readSecretFile(e.log, "edge-token-file", f.edgeTokenFile)
		if err != nil {
			return e.fail(err)
		}
		if len(tok) > maxEdgeTokenLen {
			return e.fail(fmt.Errorf("assemble: the edge token exceeds %d bytes", maxEdgeTokenLen))
		}
		facts.SharedEdgeToken = tok != ""
	}
	if opts.SigningKeys, opts.Signers, err = loadSigningKeySet(e.log, f.signingKeyFiles); err != nil {
		return e.fail(err)
	}
	if f.acmeDirectory != "" {
		if facts.ACME, err = reportACMEFacts(e, f); err != nil {
			return e.fail(err)
		}
	}
	if f.fleetConfigFile != "" {
		if opts.Planner, err = loadFleetConfig(e, f.fleetConfigFile); err != nil {
			return e.fail(err)
		}
	}
	var tlsConfig *tls.Config
	if f.tlsCert != "" {
		if tlsConfig, err = loadServerTLS(e, "tls-cert-file", f.tlsCert, "tls-key-file", f.tlsKey); err != nil {
			return e.fail(err)
		}
	}
	facts.Listener = cryptoListener(f, tlsConfig)
	facts.AuditLog = f.auditLog
	if facts.AuditLog == "" {
		facts.AuditLog = filepath.Join(filepath.Dir(f.storeFile), api.AuditFileName)
	}
	if fi, err := os.Stat(filepath.Dir(facts.AuditLog)); err != nil || !fi.IsDir() {
		return e.fail(fmt.Errorf("assemble: the directory of the audit log %s does not exist: a start fails", facts.AuditLog))
	}

	// The start-up key-exchange self-test (assemble's controlKexSetup).
	mon := tlskex.NewMonitor(nil)
	selfTest := kexSelfTest(ctx)
	mon.SetSelfTest(selfTest)
	if selfTest != nil && f.kex.require() && !tlskex.RequireWorks(selfTest) {
		return e.fail(fmt.Errorf("assemble: KexRequire (platform control -kex require): %w", selfTest))
	}

	st, missing, err := openReportStore(f.storeFile)
	if err != nil {
		return e.fail(err)
	}
	defer st.Close()
	if opts.RolloutStateFile == "" {
		opts.RolloutStateFile = f.storeFile + assemble.RolloutStateSuffix
	}
	opts.Crypto = facts
	inv := tokens.CryptoInventory(time.Now())
	rep, err := control.OfflineCryptoReport(ctx, st, opts, control.CryptoLive{
		Kex: api.CryptoKex(mon.Snapshot()), AdminTokens: &inv, Fleet: true,
	})
	if err != nil {
		return e.fail(err)
	}
	if missing {
		rep.Notes = append(rep.Notes, "the store file "+f.storeFile+" does not exist yet: a start creates it (and the dev CA and platform secret); this report shows an empty store")
	}
	if f.report.format == "text" {
		err = writeCryptoText(e.stdout, rep)
	} else {
		var b []byte
		if b, err = json.MarshalIndent(rep, "", "  "); err == nil {
			_, err = e.stdout.Write(append(b, '\n'))
		}
	}
	if err != nil {
		return e.fail(fmt.Errorf("crypto report: %w", err))
	}
	if rep.Summary.Bad > 0 {
		e.log.Error(fmt.Sprintf("crypto report: %d items are bad", rep.Summary.Bad))
		return exitFail
	}
	return exitOK
}

// openReportStore opens the store file for reading without creating it
// (store.OpenFile would create a missing file): a missing file reports on
// an empty in-memory store (missing true); a missing directory is the
// error a start would fail with.
func openReportStore(path string) (store.Store, bool, error) {
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || !fi.IsDir() {
		return nil, false, fmt.Errorf("assemble: open the store: the directory of %s does not exist", path)
	}
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return store.NewMemory(), true, nil
	case err != nil:
		return nil, false, fmt.Errorf("assemble: open the store: %w", err)
	case !fi.Mode().IsRegular():
		return nil, false, fmt.Errorf("assemble: open the store: %s is not a regular file", path)
	}
	st, err := store.OpenFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("assemble: open the store: %w", err)
	}
	return st, false, nil
}

// reportACMEFacts reads the ACME flags as a start does (CA file, account
// key) without creating the key, and checks them as the ACME issuer does.
func reportACMEFacts(e *env, f *controlFlags) (*control.CryptoACME, error) {
	if f.acmeCAFile != "" {
		if _, err := loadCertPool("acme-ca-file", f.acmeCAFile); err != nil {
			return nil, err
		}
	}
	a := &control.CryptoACME{Directory: redactURL(f.acmeDirectory), KeyFile: f.acmeKey}
	var key crypto.Signer
	b, err := readPrivateFile(e.log, "acme-account-key-file", f.acmeKey)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// A start creates an ECDSA P-256 key: check the rest with one
		// that is never written.
		a.KeyMissing = true
		if key, err = certs.GenerateKey(); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		if key, err = certs.ParseKeyPEM(b); err != nil {
			return nil, fmt.Errorf("-acme-account-key-file %s: %w", f.acmeKey, err)
		}
		a.Public = key.Public()
	}
	// The issuer's own checks (directory URL, key type, email); it does no
	// I/O when built.
	if _, err := certs.NewACMEIssuer(certs.ACMEOptions{
		DirectoryURL: f.acmeDirectory, Email: f.acmeEmail, AccountKey: key,
		Solvers: []certs.Solver{reportSolver{}}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}); err != nil {
		return nil, fmt.Errorf("assemble: ACME issuer: %w", err)
	}
	return a, nil
}

// reportSolver stands in for the control plane's http-01 solver when the
// report checks the ACME flags; it is never asked to solve anything.
type reportSolver struct{}

func (reportSolver) Type() string { return "http-01" }
func (reportSolver) Present(context.Context, certs.Challenge) error {
	return errors.New("crypto report: no challenge is solved")
}
func (reportSolver) CleanUp(context.Context, certs.Challenge) error { return nil }

// redactURL returns u without userinfo, query and fragment.
func redactURL(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "(unparsable URL)"
	}
	p.User, p.RawQuery, p.ForceQuery, p.Fragment, p.RawFragment = nil, "", false, "", ""
	return p.String()
}

// cryptoListener describes the API listener of the flags.
func cryptoListener(f *controlFlags, tlsConfig *tls.Config) *control.CryptoListener {
	return &control.CryptoListener{Addr: f.listen, Loopback: isLoopbackListen(f.listen), Chain: chainOf(tlsConfig), Kex: f.kex.String()}
}

// chainOf returns the certificate chain of tlsConfig's first certificate,
// leaf first (nil without TLS).
func chainOf(tlsConfig *tls.Config) []*x509.Certificate {
	if tlsConfig == nil || len(tlsConfig.Certificates) == 0 {
		return nil
	}
	var out []*x509.Certificate
	for _, der := range tlsConfig.Certificates[0].Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			break
		}
		out = append(out, c)
	}
	return out
}

// liveCryptoFacts are the crypto report facts of a starting control plane
// (control.Options.Crypto): public material and settings only.
func liveCryptoFacts(f *controlFlags, cfg *assemble.ControlConfig, tlsConfig *tls.Config) control.CryptoFacts {
	facts := control.CryptoFacts{
		Known: true, DevCA: f.devCA, SharedEdgeToken: cfg.EdgeToken != "", AuditLog: cfg.AuditLog,
		Listener: cryptoListener(f, tlsConfig),
	}
	if a := cfg.ACME; a != nil && a.AccountKey != nil {
		facts.ACME = &control.CryptoACME{Directory: redactURL(a.DirectoryURL), KeyFile: f.acmeKey, Public: a.AccountKey.Public()}
	}
	return facts
}

// logDevCAExpiry logs a warning at start when the dev CA ends within
// control.DevCAWarnBefore (control.DevCAExpiryWarning).
func logDevCAExpiry(log *slog.Logger, ca *certs.DevCA) {
	if ca == nil {
		return
	}
	now := time.Now()
	msg := control.DevCAExpiryWarning(ca.CertPEM(), now)
	if msg == "" {
		return
	}
	chain, err := certs.ParseChainPEM(ca.CertPEM())
	if err != nil {
		return
	}
	end := chain[0].NotAfter
	days := int(end.Sub(now) / (24 * time.Hour))
	if end.Before(now) && end.Sub(now)%(24*time.Hour) != 0 {
		days--
	}
	log.Warn(msg, "not_after", end.UTC().Format(time.RFC3339), "days_left", days)
}

// writeCryptoText writes rep as a table (not a contract: the JSON is).
func writeCryptoText(w io.Writer, rep *control.CryptoReport) error {
	s := rep.Summary
	if _, err := fmt.Fprintf(w, "crypto report (%s) %s: %d ok, %d warn, %d bad; %d post-quantum, %d hybrid, %d not post-quantum\n",
		rep.Source, rep.GeneratedAt.Format(time.RFC3339), s.OK, s.Warn, s.Bad, s.PostQuantum, s.Hybrid, s.NotPostQuantum); err != nil {
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tSECTION\tNAME\tALGORITHM\tPARAMS\tQUANTUM\tEXPIRES\tREASON")
	dash := func(s string) string {
		if s == "" {
			return "-"
		}
		return s
	}
	for _, it := range rep.Items {
		expires := "-"
		if !it.NotAfter.IsZero() && it.DaysLeft != nil {
			expires = fmt.Sprintf("%s (%dd)", it.NotAfter.Format(time.DateOnly), *it.DaysLeft)
		}
		name := it.Name
		if it.Group != "" {
			name = "  " + name
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", it.Status, it.Section, name, dash(it.Algorithm), dash(it.Params),
			dash(strings.ReplaceAll(it.Quantum, "_", "-")), expires, dash(it.Reason))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, n := range rep.Notes {
		if _, err := fmt.Fprintf(w, "note: %s\n", n); err != nil {
			return err
		}
	}
	return nil
}
