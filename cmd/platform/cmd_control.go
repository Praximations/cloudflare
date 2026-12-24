package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/fleet"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
)

// Bounds of `platform control` flag values. control.New enforces the same
// ones on its Options (TestControlFlagBoundsMatchControl keeps them in
// step); checking them on the flags first names the flag and makes a bad
// value a usage error (exit 2) before anything is opened or created.
const (
	maxRolloutSeedWait   = 10 * time.Minute
	maxClockSkew         = time.Hour
	maxAnalyticsInterval = 15 * time.Second
	maxAnalyticsWindow   = 3 * time.Hour
)

// controlFlags are the flags of `platform control`.
type controlFlags struct {
	listen, storeFile, rolloutStateFile string
	adminTokenFiles, signingKeyFiles    stringList
	edgeTokenFile                       string
	tlsCert, tlsKey                     string
	insecurePlaintext                   bool

	devCA, devMode                     bool
	acmeDirectory, acmeEmail, acmeKey  string
	acmeCAFile                         string
	defaultIssuer                      string
	rolloutLane                        string
	rolloutSeedWait, rolloutTick       time.Duration
	edgeAddrs, nameservers             stringList
	platformZone, hostmaster, cdnToken string
	proxiedTTL                         uint
	delegationResolver                 string
	nodeTokenTTL, feedInterval         time.Duration
	nodeTokenRotateGrace               time.Duration
	certLoopInterval, maxClockSkew     time.Duration
	maxConfigBytes                     int64
	analyticsInterval, analyticsWindow time.Duration
	liveWindow                         time.Duration
	fleetConfigFile                    string

	// The edges' origin dial policy, mirrored to judge pool origins at save time.
	originAllowPrivate, originAllowLoopback bool
	originAllow, originDeny                 prefixList

	// Admin authorization: token file reload and the audit log.
	adminTokenReload time.Duration
	auditLog         string
	auditLogMaxBytes int64

	// Post-quantum key exchange on the API listener (cmd_connector.go: kexMode).
	kex kexMode

	// zoneHSTS publishes the zones' hsts settings (control.ControlOptionZoneHSTS).
	zoneHSTS bool

	// report: -crypto-report prints the crypto inventory and exits (cryptoreport.go).
	report cryptoReportFlags
}

// minAuditLogMaxBytes is the smallest -audit-log-max-bytes.
const minAuditLogMaxBytes = 1 << 20

func (f *controlFlags) define(fs *flag.FlagSet) {
	fs.StringVar(&f.listen, "listen", "127.0.0.1:8000", "`address` of the API and edge endpoints (a non-loopback address needs -tls-cert-file or -insecure-plaintext)")
	fs.StringVar(&f.storeFile, "store-file", "", "JSON `file` holding the desired state (required; its directory must exist)")
	fs.StringVar(&f.rolloutStateFile, "rollout-state-file", "", "`file` of the saved stable rollout revision, mode 0600 (default: the store file + \""+assemble.RolloutStateSuffix+"\")")
	fs.Var(&f.adminTokenFiles, "admin-token-file", "`file` of API admin tokens: one legacy admin token, or v2 lines {name, sha256, role, zones, expires} (see platform token new) (required; repeatable; reloaded when it changes)")
	fs.DurationVar(&f.adminTokenReload, "admin-token-reload", api.DefaultTokenReload, "how often the -admin-token-file files are checked for changes (0: never; a bad file keeps the previous tokens, a deleted one revokes its tokens)")
	fs.StringVar(&f.auditLog, "audit-log", "", "hash-chained audit log `file` of every API change, authentication failure, enrollment and token reload, mode 0600 (default: "+api.AuditFileName+" next to -store-file; check it with platform audit verify)")
	fs.Int64Var(&f.auditLogMaxBytes, "audit-log-max-bytes", api.DefaultAuditMaxBytes, "size in `bytes` at which the audit log is renamed to <file>.1 and a new file continues the chain; an existing <file>.1 is never replaced: archive it, or changes are refused once the file is full again")
	fs.StringVar(&f.edgeTokenFile, "edge-token-file", "", "`file` holding a shared edge token (shared-token mode; optional when edges enroll with join tokens)")
	fs.Var(&f.signingKeyFiles, "signing-key-file", "ed25519 or ML-DSA-65 private key `file` signing every config (repeatable: every config carries one signature per key, for make-before-break rotation and for dual-signing with ed25519 and mldsa65; see platform keygen -alg)")
	fs.StringVar(&f.tlsCert, "tls-cert-file", "", "PEM certificate chain `file` for the API listener")
	fs.StringVar(&f.tlsKey, "tls-key-file", "", "PEM private key `file` for the API listener")
	fs.BoolVar(&f.insecurePlaintext, "insecure-plaintext", false, "allow plain HTTP on a non-loopback -listen (tokens and private keys then travel in clear text)")
	fs.Var(&f.kex, "kex", "key exchange of the API listener: `prefer` (measured, see GET /api/v1/tls) or require (TLS 1.3 with a post-quantum hybrid group only: edges and admin tools without one are refused at the handshake; needs -tls-cert-file; the start-up self-test must pass)")

	fs.BoolVar(&f.devCA, "dev-ca", false, "issue certificates from the dev CA kept in the store (development and private deployments; enables the devca issuer; its certificate is written to "+devCAFile+" next to -store-file and served at GET /api/v1/dev_ca)")
	fs.BoolVar(&f.devMode, "dev-mode", false, "development mode: immediate rollout lane unless -rollout-lane is set, and forced zone activation")
	fs.StringVar(&f.acmeDirectory, "acme-directory", "", "ACME directory `URL` (e.g. Let's Encrypt); enables the acme issuer")
	fs.StringVar(&f.acmeEmail, "acme-email", "", "ACME account contact `address`")
	fs.StringVar(&f.acmeKey, "acme-account-key-file", "", "ACME account key `file` (PEM, ECDSA or RSA; created on first start if missing)")
	fs.StringVar(&f.acmeCAFile, "acme-ca-file", "", "PEM `file` of the CAs that alone verify the ACME directory's TLS certificate, for a private ACME CA such as step-ca or Pebble (default: the system pool)")
	fs.StringVar(&f.defaultIssuer, "default-issuer", "", "certificate issuer of zones that name none: devca (needs -dev-ca) or acme (needs -acme-directory) (default: acme when only -acme-directory is set, else devca)")

	fs.StringVar(&f.rolloutLane, "rollout-lane", "", "rollout lane of new revisions: normal, emergency or immediate (default normal; immediate with -dev-mode)")
	fs.DurationVar(&f.rolloutSeedWait, "rollout-seed-wait", 0, "report round after a start before the stable revision is decided (default 30s, at most "+maxRolloutSeedWait.String()+")")
	fs.DurationVar(&f.rolloutTick, "rollout-tick", 0, "how often edge reports feed the rollout (default 2s)")

	fs.Var(&f.edgeAddrs, "edge-addr", "static edge `IP[@region]` proxied names resolve to (repeatable; enrolled nodes add theirs)")
	fs.Var(&f.nameservers, "nameserver", "platform nameserver `host[=ip,ip...]` (repeatable; addresses are published when the host lies in -platform-zone)")
	fs.StringVar(&f.platformZone, "platform-zone", "", "platform `zone` serving the nameserver host names")
	fs.StringVar(&f.hostmaster, "hostmaster", "", "SOA mailbox `name` (default hostmaster.<platform-zone>)")
	fs.UintVar(&f.proxiedTTL, "proxied-ttl", 0, "TTL in `seconds` of proxied answers (default 300)")
	fs.StringVar(&f.cdnToken, "cdn-loop-token", "", "CDN-Loop `token` (default \"platform\")")
	fs.StringVar(&f.delegationResolver, "delegation-resolver", "", "recursive resolver `host:port` used to check zone delegations (empty: no activation checks)")

	fs.DurationVar(&f.nodeTokenTTL, "node-token-ttl", 0, "lifetime of node tokens (default 720h)")
	fs.DurationVar(&f.nodeTokenRotateGrace, "node-token-rotate-grace", 0, "how long a node's previous token keeps working after it rotated, until the new one is first used, so a lost rotation answer can be retried (default 24h)")
	fs.DurationVar(&f.feedInterval, "feed-interval", 0, "health feed interval (default 5s)")
	fs.DurationVar(&f.certLoopInterval, "cert-loop-interval", 0, "certificate manager interval (default 30s)")
	fs.DurationVar(&f.maxClockSkew, "max-clock-skew", 0, "how far edge clocks may run ahead, for cache purges (default 2s, at most "+maxClockSkew.String()+")")
	fs.Int64Var(&f.maxConfigBytes, "max-config-bytes", 0, fmt.Sprintf("largest encoded config published, in `bytes` (default %d MiB, at most %d MiB); an edge with -trusted-key-file takes at most 256 MiB as sent, which is compressed", edgeconfig.MaxEncodedSize/2>>20, edgeconfig.MaxEncodedSize>>20))
	fs.DurationVar(&f.analyticsInterval, "analytics-interval", 0, "analytics collection interval (default 5s, at most "+maxAnalyticsInterval.String()+"; negative disables: nothing is collected and the analytics endpoints answer 404 not_configured)")
	fs.DurationVar(&f.analyticsWindow, "analytics-window", 0, "analytics window kept, whole minutes (default 60m, at most "+maxAnalyticsWindow.String()+")")
	fs.DurationVar(&f.liveWindow, "live-window", 0, "how long after its last poll or report an edge counts as live (default 90s)")
	fs.StringVar(&f.fleetConfigFile, "fleet-config-file", "", "JSON `file` of scaling providers, targets and guards (enables GET /api/v1/fleet/plan dry runs)")

	// Mirrors of the edge flags of the same names: pool origins are judged
	// at save time as edges run with these flags will judge them.
	fs.BoolVar(&f.originAllowPrivate, "origin-allow-private", false, "the edges run with -origin-allow-private: pool origins on private addresses are saved without a warning")
	fs.BoolVar(&f.originAllowLoopback, "origin-allow-loopback", false, "the edges run with -origin-allow-loopback: pool origins on loopback addresses are saved without a warning")
	fs.Var(&f.originAllow, "origin-allow-cidr", "`CIDR` the edges' -origin-allow-cidr allows: pool origins it covers are neither refused nor warned about (repeatable)")
	fs.Var(&f.originDeny, "origin-deny-cidr", "`CIDR` the edges' -origin-deny-cidr refuses: pool origins it covers are refused (repeatable)")

	fs.BoolVar(&f.zoneHSTS, strings.TrimPrefix(control.ControlOptionZoneHSTS, "-"), true,
		"send the zones' hsts settings to the edges; "+control.ControlOptionZoneHSTS+"=false stores them only (a change takes effect with "+
			"the next write; edges built before HSTS support refuse every config that carries one and keep their last good config)")
	f.report.define(fs) // cryptoreport.go
}

func setupControl(fs *flag.FlagSet, e *env) func(context.Context) int {
	f := &controlFlags{}
	f.define(fs)
	return func(ctx context.Context) int { return runControl(ctx, e, f) }
}

func runControl(ctx context.Context, e *env, f *controlFlags) int {
	const cmd = "control"
	switch {
	case f.storeFile == "":
		return e.usageErr(cmd, "-store-file is required")
	case len(f.adminTokenFiles) == 0:
		return e.usageErr(cmd, "-admin-token-file is required")
	case (f.tlsCert == "") != (f.tlsKey == ""):
		return e.usageErr(cmd, "-tls-cert-file and -tls-key-file go together")
	case f.tlsCert == "" && !isLoopbackListen(f.listen) && !f.insecurePlaintext:
		return e.usageErr(cmd, "refusing plain HTTP on non-loopback address %q: set -tls-cert-file and -tls-key-file, or -insecure-plaintext", f.listen)
	case f.acmeDirectory == "" && (f.acmeEmail != "" || f.acmeKey != ""):
		return e.usageErr(cmd, "-acme-email and -acme-account-key-file need -acme-directory")
	case f.acmeDirectory == "" && f.acmeCAFile != "":
		return e.usageErr(cmd, "-acme-ca-file needs -acme-directory")
	case f.acmeDirectory != "" && f.acmeKey == "":
		return e.usageErr(cmd, "-acme-directory needs -acme-account-key-file")
	case f.proxiedTTL > 1<<31-1:
		return e.usageErr(cmd, "-proxied-ttl is out of range")
	case f.adminTokenReload < 0:
		return e.usageErr(cmd, "-admin-token-reload %s: must not be negative (0 disables reloading)", f.adminTokenReload)
	case f.auditLogMaxBytes < minAuditLogMaxBytes:
		return e.usageErr(cmd, "-audit-log-max-bytes %d: at least %d", f.auditLogMaxBytes, minAuditLogMaxBytes)
	case f.kex.require() && f.tlsCert == "":
		return e.usageErr(cmd, "-kex require needs TLS on the API listener: set -tls-cert-file and -tls-key-file")
	}
	if f.acmeDirectory != "" {
		if err := checkProxyEnv(os.Getenv); err != nil {
			return e.usageErr(cmd, "%v", err)
		}
	}
	opts, err := f.options()
	if err != nil {
		return e.usageErr(cmd, "%v", err)
	}
	if f.report.enabled {
		return runCryptoReport(ctx, e, f, opts) // cryptoreport.go: reads, never serves or creates
	}
	cfg := assemble.ControlConfig{StoreFile: f.storeFile, Options: opts, DevCA: f.devCA, Logger: e.log}
	cfg.KexRequire, cfg.KexSelfTest = f.kex.require(), kexSelfTest // NewControl runs the self-test
	if f.liveWindow > 0 {
		cfg.Hub.LiveWindow = f.liveWindow
	}
	// The token files are read (and reloaded) by the API's token store:
	// legacy files hold one admin token, v2 files the digests of scoped
	// tokens (api.ParseTokenFile).
	for _, p := range f.adminTokenFiles {
		warnIfShared(e.log, "admin-token-file", p)
	}
	cfg.AdminTokenFiles, cfg.TokenReload = f.adminTokenFiles, f.adminTokenReload
	if f.adminTokenReload == 0 {
		cfg.TokenReload = -1 // never
	}
	cfg.AuditLog, cfg.AuditLogMaxBytes = f.auditLog, f.auditLogMaxBytes
	if cfg.AuditLog == "" {
		cfg.AuditLog = filepath.Join(filepath.Dir(f.storeFile), api.AuditFileName)
	}
	if f.edgeTokenFile != "" {
		if cfg.EdgeToken, err = readSecretFile(e.log, "edge-token-file", f.edgeTokenFile); err != nil {
			return e.fail(err)
		}
	}
	if cfg.Options.SigningKeys, cfg.Options.Signers, err = loadSigningKeySet(e.log, f.signingKeyFiles); err != nil {
		return e.fail(err)
	}
	if f.acmeDirectory != "" {
		if cfg.ACME, err = f.acmeConfig(e); err != nil {
			return e.fail(err)
		}
	}
	if f.fleetConfigFile != "" {
		if cfg.Options.Planner, err = loadFleetConfig(e, f.fleetConfigFile); err != nil {
			return e.fail(err)
		}
	}
	var tlsConfig *tls.Config
	if f.tlsCert != "" {
		if tlsConfig, err = loadServerTLS(e, "tls-cert-file", f.tlsCert, "tls-key-file", f.tlsKey); err != nil {
			return e.fail(err)
		}
	}
	cfg.Options.Crypto = liveCryptoFacts(f, &cfg, tlsConfig) // cryptoreport.go

	ln, err := net.Listen("tcp", f.listen)
	if err != nil {
		return e.fail(fmt.Errorf("control: listen: %w", err))
	}
	ctl, err := assemble.NewControl(ctx, cfg)
	if err != nil {
		_ = ln.Close()
		return e.fail(err) // already says where it comes from (assemble: or control:)
	}
	defer ctl.Close()
	caFile := ""
	if ctl.DevCA != nil {
		if caFile, err = writeDevCAFile(f.storeFile, ctl.DevCA.CertPEM()); err != nil {
			_ = ln.Close()
			return e.fail(err)
		}
	}
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	keyIDs := signingKeyIDs(cfg.Options.SigningKeys, cfg.Options.Signers) // secrets.go
	e.log.Info("control plane serving", "url", scheme+"://"+ln.Addr().String(), "store", f.storeFile,
		"signing_keys", strings.Join(keyIDs, ","), "shared_edge_token", cfg.EdgeToken != "", "dev_ca", f.devCA, "acme", f.acmeDirectory != "",
		"audit_log", cfg.AuditLog, "kex", f.kex.String())
	if len(keyIDs) == 0 {
		e.log.Warn("configs are published unsigned: give edges no trusted keys, or set -signing-key-file (platform keygen)")
	}
	if caFile != "" {
		e.log.Info("dev CA certificate written (also served at GET /api/v1/dev_ca)", "file", caFile)
	}
	logDevCAExpiry(e.log, ctl.DevCA) // cryptoreport.go
	if !f.devCA && f.acmeDirectory == "" {
		e.log.Warn("no certificate issuer: zones get no certificates, so HTTPS does not work; set -dev-ca or -acme-directory")
	}
	if err := ctl.Run(ctx, ln, tlsConfig); err != nil {
		return e.fail(fmt.Errorf("control: %w", err))
	}
	e.log.Info("control plane stopped")
	return exitOK
}

// writeDevCAFile writes the dev CA certificate (PEM, never its key) as
// devca.pem next to the store file, mode 0644, and returns its path, so
// that clients of a `platform control -dev-ca` running in its own process
// can trust the certificates it issues (curl --cacert). The dev CA lives in
// the store and changes only with it (a new store file), so writing it at
// every start keeps the file current; GET /api/v1/dev_ca serves the same.
func writeDevCAFile(storeFile string, certPEM []byte) (string, error) {
	path := filepath.Join(filepath.Dir(storeFile), devCAFile)
	if err := writeFileAtomic(path, certPEM, 0o644); err != nil {
		return "", fmt.Errorf("control: write the dev CA certificate: %w", err)
	}
	return path, nil
}

// check validates the flag values that control.New would refuse (and a
// few it would accept but that cannot work), naming the flag.
func (f *controlFlags) check() error {
	if err := f.report.check(); err != nil {
		return err
	}
	switch rollout.Lane(f.rolloutLane) {
	case "", rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate:
	default:
		return fmt.Errorf("-rollout-lane %q: want %s, %s or %s", f.rolloutLane, rollout.LaneNormal, rollout.LaneEmergency, rollout.LaneImmediate)
	}
	switch f.defaultIssuer {
	case "":
	case "devca":
		if !f.devCA {
			return errors.New("-default-issuer devca needs -dev-ca (the devca issuer exists only then)")
		}
	case "acme":
		if f.acmeDirectory == "" {
			return errors.New("-default-issuer acme needs -acme-directory (the acme issuer exists only then)")
		}
	default:
		return fmt.Errorf("-default-issuer %q: want devca or acme", f.defaultIssuer)
	}
	const unbounded = time.Duration(1<<63 - 1)
	for _, d := range []struct {
		name   string
		v, max time.Duration
	}{
		{"rollout-seed-wait", f.rolloutSeedWait, maxRolloutSeedWait},
		{"rollout-tick", f.rolloutTick, unbounded},
		{"node-token-ttl", f.nodeTokenTTL, unbounded},
		{"node-token-rotate-grace", f.nodeTokenRotateGrace, unbounded},
		{"feed-interval", f.feedInterval, unbounded},
		{"cert-loop-interval", f.certLoopInterval, unbounded},
		{"max-clock-skew", f.maxClockSkew, maxClockSkew},
		{"live-window", f.liveWindow, unbounded},
	} {
		switch {
		case d.v < 0:
			return fmt.Errorf("-%s %s: must not be negative", d.name, d.v)
		case d.v > d.max:
			return fmt.Errorf("-%s %s: at most %s", d.name, d.v, d.max)
		}
	}
	if f.analyticsInterval > maxAnalyticsInterval {
		return fmt.Errorf("-analytics-interval %s: at most %s (negative disables the collector)", f.analyticsInterval, maxAnalyticsInterval)
	}
	if w := f.analyticsWindow; w != 0 && (w < time.Minute || w > maxAnalyticsWindow || w%time.Minute != 0) {
		return fmt.Errorf("-analytics-window %s: want whole minutes from 1m to %s", w, maxAnalyticsWindow)
	}
	if b := f.maxConfigBytes; b < 0 || b > edgeconfig.MaxEncodedSize {
		return fmt.Errorf("-max-config-bytes %d: want 1 to %d (0: the default)", b, int64(edgeconfig.MaxEncodedSize))
	}
	return nil
}

// options builds control.Options from the flags (no secrets) after
// checking them.
func (f *controlFlags) options() (control.Options, error) {
	if err := f.check(); err != nil {
		return control.Options{}, err
	}
	return f.build()
}

// build builds control.Options from the flags without check.
func (f *controlFlags) build() (control.Options, error) {
	o := control.Options{
		DevMode:              f.devMode,
		DefaultIssuer:        f.defaultIssuer,
		RolloutLane:          rollout.Lane(f.rolloutLane),
		RolloutSeedWait:      f.rolloutSeedWait,
		RolloutTick:          f.rolloutTick,
		RolloutStateFile:     f.rolloutStateFile,
		NodeTokenTTL:         f.nodeTokenTTL,
		NodeTokenRotateGrace: f.nodeTokenRotateGrace,
		FeedInterval:         f.feedInterval,
		CertLoopInterval:     f.certLoopInterval,
		MaxClockSkew:         f.maxClockSkew,
		MaxConfigBytes:       f.maxConfigBytes,
		AnalyticsInterval:    f.analyticsInterval,
		AnalyticsWindow:      f.analyticsWindow,
		EdgeOrigins: control.EdgeOriginPolicy{
			AllowLoopback: f.originAllowLoopback,
			AllowPrivate:  f.originAllowPrivate,
			AllowCIDRs:    f.originAllow,
			DenyCIDRs:     f.originDeny,
		},
		Platform: compile.Platform{
			Zone:         f.platformZone,
			Hostmaster:   f.hostmaster,
			ProxiedTTL:   uint32(f.proxiedTTL),
			CDNLoopToken: f.cdnToken,
			ZoneHSTS:     f.zoneHSTS,
		},
	}
	if o.DefaultIssuer == "" && f.acmeDirectory != "" && !f.devCA {
		o.DefaultIssuer = "acme"
	}
	for _, v := range f.edgeAddrs {
		ip, region, _ := strings.Cut(v, "@")
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil {
			return o, fmt.Errorf("-edge-addr %q: %v", v, err)
		}
		o.Platform.EdgeAddrs = append(o.Platform.EdgeAddrs, edgeconfig.EdgeAddr{IP: a.Unmap().String(), Region: strings.TrimSpace(region)})
	}
	for _, v := range f.nameservers {
		host, list, _ := strings.Cut(v, "=")
		ns := compile.Nameserver{Host: strings.TrimSpace(host)}
		if ns.Host == "" {
			return o, fmt.Errorf("-nameserver %q: no host name", v)
		}
		if list != "" {
			for _, s := range strings.Split(list, ",") {
				a, err := netip.ParseAddr(strings.TrimSpace(s))
				if err != nil {
					return o, fmt.Errorf("-nameserver %q: %v", v, err)
				}
				ns.Addrs = append(ns.Addrs, a.Unmap())
			}
		}
		o.Platform.Nameservers = append(o.Platform.Nameservers, ns)
	}
	if f.delegationResolver != "" {
		if _, _, err := net.SplitHostPort(f.delegationResolver); err != nil {
			return o, fmt.Errorf("-delegation-resolver %q: %v", f.delegationResolver, err)
		}
		o.CheckDelegation = control.NewDNSDelegationChecker(f.delegationResolver, 5*time.Second)
	}
	return o, nil
}

// acmeConfig configures the ACME issuer from the flags. Its HTTP client is
// certs.NewACMEHTTPClient (bounded, TLS 1.2 or later): with -acme-ca-file it
// verifies the CA against the certificates of that file alone, else against
// the system pool. The CA file is read before the account key, so a bad one
// creates no key file.
func (f *controlFlags) acmeConfig(e *env) (*assemble.ACMEConfig, error) {
	var roots *x509.CertPool
	if f.acmeCAFile != "" {
		var err error
		if roots, err = loadCertPool("acme-ca-file", f.acmeCAFile); err != nil {
			return nil, err
		}
	}
	key, err := loadOrCreateACMEKey(e, f.acmeKey)
	if err != nil {
		return nil, err
	}
	return &assemble.ACMEConfig{
		DirectoryURL: f.acmeDirectory,
		Email:        f.acmeEmail,
		AccountKey:   key,
		HTTPClient:   certs.NewACMEHTTPClient(roots),
		// Account key rollover replaces the file (POST
		// /api/v1/acme_account/rollover).
		AccountKeyFile: f.acmeKey,
	}, nil
}

// checkNoPendingACMEKey refuses the missing ACME account key file path when
// the pending key of an interrupted account key rollover is next to it.
func checkNoPendingACMEKey(path string) error {
	if !pathExists(path + ".pending") {
		return nil
	}
	return fmt.Errorf("-acme-account-key-file %s does not exist but %s.pending does (an interrupted account key rollover): "+
		"restore the key file, or move the pending key to it if the CA holds that key for the account", path, path)
}

// pathExists reports whether something is at path, a dangling symbolic link
// included.
func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// loadOrCreateACMEKey reads the ACME account key, creating a new ECDSA
// P-256 key (mode 0600) when the file does not exist yet. It refuses to
// create one next to the pending key of an interrupted account key
// rollover: the CA may hold that key for the account, which a new key
// would lose.
func loadOrCreateACMEKey(e *env, path string) (crypto.Signer, error) {
	b, err := readPrivateFile(e.log, "acme-account-key-file", path)
	if errors.Is(err, fs.ErrNotExist) {
		if err := checkNoPendingACMEKey(path); err != nil {
			return nil, err
		}
		key, err := certs.GenerateKey()
		if err != nil {
			return nil, err
		}
		pemBytes, err := certs.EncodeKeyPEM(key)
		if err != nil {
			return nil, err
		}
		if err := writeNewFile(path, pemBytes, 0o600); err != nil {
			return nil, fmt.Errorf("-acme-account-key-file: %w", err)
		}
		e.log.Info("created a new ACME account key", "file", path)
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := certs.ParseKeyPEM(b)
	if err != nil {
		return nil, fmt.Errorf("-acme-account-key-file %s: %w", path, err)
	}
	return key, nil
}

// loadServerTLS reads a listener's certificate chain and key from the
// files of flags certFlag and keyFlag (named without the dash in messages
// and the key file's permission warning).
func loadServerTLS(e *env, certFlag, certFile, keyFlag, keyFile string) (*tls.Config, error) {
	chain, err := readBoundedFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("-%s: %w", certFlag, err)
	}
	key, err := readPrivateFile(e.log, keyFlag, keyFile)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return nil, fmt.Errorf("-%s/-%s: %w", certFlag, keyFlag, err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, nil
}

// fleetFile is the JSON of -fleet-config-file.
type fleetFile struct {
	Providers []struct {
		Name   string `json:"name"`
		Static *struct {
			Instances []fleet.Instance `json:"instances"`
		} `json:"static,omitempty"`
		Exec *struct {
			Command []string       `json:"command"`
			Env     []string       `json:"env,omitempty"`
			Timeout model.Duration `json:"timeout,omitempty"`
		} `json:"exec,omitempty"`
	} `json:"providers"`
	Targets []fleet.Target `json:"targets"`
	Guards  fleet.Guards   `json:"guards"`
}

// loadFleetConfig reads the scaling planner's providers, targets and
// guards. The file may hold credentials in exec provider environments, so
// it is read like a secret file.
func loadFleetConfig(e *env, path string) (*fleet.PlannerConfig, error) {
	b, err := readPrivateFile(e.log, "fleet-config-file", path)
	if err != nil {
		return nil, err
	}
	var ff fleetFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ff); err != nil {
		return nil, fmt.Errorf("-fleet-config-file %s: %w", path, err)
	}
	pc := &fleet.PlannerConfig{Targets: ff.Targets, Guards: ff.Guards}
	for i, p := range ff.Providers {
		switch {
		case (p.Static == nil) == (p.Exec == nil):
			return nil, fmt.Errorf("-fleet-config-file %s: provider %d needs exactly one of static and exec", path, i)
		case p.Static != nil:
			pc.Providers = append(pc.Providers, &fleet.StaticProvider{ProviderName: p.Name, Instances: p.Static.Instances})
		default:
			pc.Providers = append(pc.Providers, &fleet.ExecProvider{
				ProviderName: p.Name, Command: p.Exec.Command, Env: p.Exec.Env, Timeout: time.Duration(p.Exec.Timeout),
			})
		}
	}
	if err := pc.Validate(); err != nil {
		return nil, fmt.Errorf("-fleet-config-file %s: %w", path, err)
	}
	return pc, nil
}
