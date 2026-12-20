package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
)

// edgeFlags are the flags of `platform edge`.
type edgeFlags struct {
	controlURL, controlCA string
	insecurePlaintext     bool
	edgeID                string
	joinTokenFile         string
	tokenFile             string
	configFile            string
	stateDir              string
	trustedKeys           stringList
	requireSigAlgs        stringList

	http, https, dns, tunnel, admin string
	tunnelCert, tunnelKey           string
	adminTokenFile                  string
	cohort, region, provider        string
	labels                          labelFlag
	addrs                           stringList

	originAllowPrivate, originAllowLoopback bool
	originAllow, originDeny                 prefixList
	originCAFile                            string

	dnsRRLRate, dnsRRLSlip, dnsUDPInFlight int
	dnsRRLExempt                           prefixList
	dnsCookies                             bool

	maxConns, maxConnsPerIP           int
	connLimitExempt                   prefixList
	writeIdleTimeout                  time.Duration
	http2MaxStreams                   int
	tunnelPreAuthMax, tunnelPreAuthIP int
	adminCert, adminKey               string
	adminInsecurePlaintext            bool

	// Post-quantum key exchange (cmd_connector.go: kexMode).
	controlKex, tunnelKex kexMode
}

func (f *edgeFlags) define(fs *flag.FlagSet) {
	host, _ := os.Hostname()
	f.labels = labelFlag{}
	fs.StringVar(&f.controlURL, "control", "", "control plane `URL` to long-poll for configs, e.g. https://cp.example.net:8443")
	fs.StringVar(&f.controlCA, "control-ca-file", "", "PEM `file` of CAs that verify the control plane's certificate (default: the system pool)")
	fs.BoolVar(&f.insecurePlaintext, "insecure-plaintext", false, "allow a plain http:// -control on a non-loopback host (tokens and private keys then travel in clear text)")
	fs.StringVar(&f.edgeID, "edge-id", assemble.DefaultEdgeID(host), "edge `ID`; when enrolling, the node name (one lowercase DNS label)")
	fs.StringVar(&f.joinTokenFile, "join-token-file", "", "`file` holding a join token: enroll on first start (the identity is saved in -state-dir and reused; the file is not read once it is saved)")
	fs.StringVar(&f.tokenFile, "token-file", "", "`file` holding the shared edge token (shared-token mode instead of enrollment)")
	fs.StringVar(&f.configFile, "config-file", "", "serve this config `file` (standalone or air-gapped edge; excludes -control)")
	fs.StringVar(&f.stateDir, "state-dir", ".platform-edge", "`directory` of the last-known-good config and the node identity (mode 0700)")
	fs.Var(&f.trustedKeys, "trusted-key-file", "ed25519 or ML-DSA-65 public key `file` that verifies config signatures (the FILE.pub of platform keygen; repeatable; none: signatures are not checked)")
	fs.Var(&f.requireSigAlgs, "require-sig-alg", "signature `algorithm` (ed25519 or mldsa65) every config must be validly signed with, in addition to ed25519, which stays required while an ed25519 key is trusted (repeatable; default ed25519 when -trusted-key-file is set). "+
		"Trusting a key of another algorithm never rejects a config; require it only once the edge reports alarm sig_alg_requirable:<alg>")

	fs.StringVar(&f.http, "http", ":80", "HTTP listen `address` (empty: disabled)")
	fs.StringVar(&f.https, "https", ":443", "HTTPS listen `address` (empty: disabled)")
	fs.StringVar(&f.dns, "dns", ":53", "DNS listen `address`, UDP and TCP (empty: disabled)")
	fs.StringVar(&f.tunnel, "tunnel", ":7844", "tunnel listen `address` for connectors (needs -tunnel-cert-file and -tunnel-key-file; empty: disabled)")
	fs.StringVar(&f.admin, "admin", "127.0.0.1:9090", "admin listen `address`: /livez, /readyz, /metrics, /status (empty: disabled; a non-loopback address needs -admin-token-file)")
	fs.StringVar(&f.tunnelCert, "tunnel-cert-file", "", "PEM certificate chain `file` of the tunnel listener")
	fs.StringVar(&f.tunnelKey, "tunnel-key-file", "", "PEM private key `file` of the tunnel listener")
	fs.StringVar(&f.adminTokenFile, "admin-token-file", "", "`file` holding the token that protects /status and /debug/* on the admin listener")
	fs.StringVar(&f.cohort, "cohort", "", "rollout `cohort` reported by this edge (canary or empty; enrolled nodes get theirs from the registry)")
	fs.Var(f.labels, "label", "placement label `key=value` (repeatable)")
	fs.StringVar(&f.region, "region", "", "shortcut for -label region=`REGION`")
	fs.StringVar(&f.provider, "provider", "", "shortcut for -label provider=`PROVIDER`")
	fs.Var(&f.addrs, "addr", "public `IP` of this edge, sent at enrollment for DNS steering (repeatable)")

	fs.BoolVar(&f.originAllowPrivate, "origin-allow-private", false, "let tenant origins use private addresses (RFC 1918, fc00::/7, 100.64/10); never metadata addresses")
	fs.BoolVar(&f.originAllowLoopback, "origin-allow-loopback", false, "let tenant origins use loopback addresses (development only)")
	fs.Var(&f.originAllow, "origin-allow-cidr", "`CIDR` tenant origins may use even if otherwise refused (repeatable)")
	fs.Var(&f.originDeny, "origin-deny-cidr", "`CIDR` tenant origins may never use (repeatable; wins over everything)")
	fs.StringVar(&f.originCAFile, "origin-ca-file", "", "PEM `file` of CAs verifying origins in ssl_mode strict (default: the system pool)")

	fs.IntVar(&f.dnsRRLRate, "dns-rrl-rate", edge.DefaultDNSRRLRate, fmt.Sprintf("DNS response rate limit: UDP `responses` per second per client prefix (/24, /56) and response class, 10x that per prefix in all (0: off; at most %d; TCP is never limited)", edge.MaxDNSRRLRate))
	fs.IntVar(&f.dnsRRLSlip, "dns-rrl-slip", edge.DefaultDNSRRLSlip, "answer every `N`th rate-limited DNS response with a truncated reply (TC=1, the resolver retries over TCP) instead of dropping it (0: drop them all)")
	fs.Var(&f.dnsRRLExempt, "dns-rrl-exempt", fmt.Sprintf("client `CIDR` never DNS rate-limited, e.g. a known resolver (repeatable, at most %d; loopback is always exempt)", edge.MaxDNSRRLExempt))
	fs.BoolVar(&f.dnsCookies, "dns-cookies", true, "DNS cookies (RFC 7873): a client returning a valid server cookie is exempt from rate limiting")
	fs.IntVar(&f.dnsUDPInFlight, "dns-udp-inflight", edge.DefaultDNSUDPInFlight, "UDP DNS `queries` answered at once; more are dropped unanswered (0: unlimited)")

	fs.IntVar(&f.maxConns, "max-conns", edge.DefaultMaxConns, "open HTTP and HTTPS `connections` in all; at the cap new ones wait in the listen backlog, from 90% keep-alives are off (0: no cap)")
	fs.IntVar(&f.maxConnsPerIP, "max-conns-per-ip", edge.DefaultMaxConnsPerIP, "open HTTP and HTTPS `connections` per client IPv4 address or IPv6 /64 (an IPv6 /48 gets 4 times it); more are reset (0: no cap)")
	fs.Var(&f.connLimitExempt, "conn-limit-exempt", fmt.Sprintf("client `CIDR` exempt from -max-conns-per-ip (and its /48 cap) and from -tunnel-preauth-per-ip, e.g. a CGNAT range, a load balancer or connectors behind one NAT (repeatable, at most %d)", edge.MaxConnLimitExempt))
	fs.DurationVar(&f.writeIdleTimeout, "response-write-idle-timeout", edge.DefaultResponseWriteIdleTimeout, "fail a response whose write to the client stalls this `long` (slow read, HTTP/2 zero window); idle time between writes is not counted (0: off)")
	fs.IntVar(&f.http2MaxStreams, "http2-max-streams", edge.DefaultHTTP2MaxStreams, fmt.Sprintf("concurrent `streams` per HTTP/2 connection (1 to %d)", edge.MaxHTTP2MaxStreams))
	fs.IntVar(&f.tunnelPreAuthMax, "tunnel-preauth-max", edge.DefaultTunnelPreAuthMax, "tunnel `connections` in their TLS handshake or hello at once; one more takes the oldest slot of the client IPv4 address or IPv6 /48 holding the most (if it holds 2 more than the newcomer's), else it is reset")
	fs.IntVar(&f.tunnelPreAuthIP, "tunnel-preauth-per-ip", edge.DefaultTunnelPreAuthPerIP, "tunnel `connections` in their TLS handshake or hello per client IPv4 address or IPv6 /64 (an IPv6 /48 gets 4 times it); more are reset")
	fs.StringVar(&f.adminCert, "admin-cert-file", "", "PEM certificate chain `file`: serve the admin listener over TLS (with -admin-key-file)")
	fs.StringVar(&f.adminKey, "admin-key-file", "", "PEM private key `file` of the admin listener")
	fs.BoolVar(&f.adminInsecurePlaintext, "admin-insecure-plaintext", false, "acknowledge a plain-HTTP admin listener on a non-loopback address (a TLS proxy in front): no admin_plaintext alarm")
	fs.Var(&f.controlKex, "control-kex", "key exchange with the control plane: `prefer` (measured; a classical one raises control_link_classical) or require (TLS 1.3 with a post-quantum hybrid group only, needs an https:// -control: a refused handshake raises control_kex_refused and the edge keeps serving its last-known-good config)")
	fs.Var(&f.tunnelKex, "tunnel-kex", "key exchange of the tunnel listener: `prefer` (measured; a classical connector raises tunnel_kex_classical:<tunnel>) or require (TLS 1.3 with a post-quantum hybrid group only: classical connectors fail the handshake)")
}

func setupEdge(fs *flag.FlagSet, e *env) func(context.Context) int {
	f := &edgeFlags{}
	f.define(fs)
	return func(ctx context.Context) int { return runEdge(ctx, e, f) }
}

func runEdge(ctx context.Context, e *env, f *edgeFlags) int {
	const cmd = "edge"
	switch {
	case (f.controlURL == "") == (f.configFile == ""):
		return e.usageErr(cmd, "exactly one of -control and -config-file is required")
	case f.configFile != "" && (f.joinTokenFile != "" || f.tokenFile != ""):
		return e.usageErr(cmd, "-join-token-file and -token-file need -control")
	case f.joinTokenFile != "" && f.tokenFile != "":
		return e.usageErr(cmd, "-join-token-file (enrollment) and -token-file (shared token) exclude each other")
	case (f.tunnelCert == "") != (f.tunnelKey == ""):
		return e.usageErr(cmd, "-tunnel-cert-file and -tunnel-key-file go together")
	case f.edgeID == "":
		return e.usageErr(cmd, "-edge-id is required (the host name is not available)")
	case f.admin != "" && !isLoopbackListen(f.admin) && f.adminTokenFile == "":
		return e.usageErr(cmd, "refusing an unauthenticated admin listener on non-loopback address %q: set -admin-token-file (it protects /status and /debug/*), or bind -admin to 127.0.0.1", f.admin)
	}
	if f.controlKex.require() && !strings.HasPrefix(strings.ToLower(f.controlURL), "https://") {
		return e.usageErr(cmd, "-control-kex require needs an https:// -control")
	}
	dnsDefense, dnsErr := f.dnsDefense()
	if dnsErr != nil {
		return e.usageErr(cmd, "%v", dnsErr)
	}
	if err := f.checkConnLimits(); err != nil {
		return e.usageErr(cmd, "%v", err)
	}
	if f.controlURL != "" {
		if err := checkProxyEnv(os.Getenv); err != nil {
			return e.usageErr(cmd, "%v", err)
		}
	}
	labels := maps.Clone(map[string]string(f.labels))
	if f.region != "" {
		labels["region"] = f.region
	}
	if f.provider != "" {
		labels["provider"] = f.provider
	}
	cfg := assemble.EdgeConfig{
		EdgeID:        f.edgeID,
		Cohort:        f.cohort,
		Labels:        labels,
		StateDir:      f.stateDir,
		ControlURL:    f.controlURL,
		ConfigFile:    f.configFile,
		AllowInsecure: f.insecurePlaintext,
		Addrs:         f.addrs,
		Version:       version,
		Logger:        e.log,
		DNSDefense:    dnsDefense,
		Origins: egress.Policy{
			AllowPrivate:  f.originAllowPrivate,
			AllowLoopback: f.originAllowLoopback,
			AllowCIDRs:    f.originAllow,
			DenyCIDRs:     f.originDeny,
		},
	}
	if len(labels) == 0 {
		cfg.Labels = nil
	}
	f.applyConnLimits(&cfg)
	cfg.ControlKexRequire, cfg.TunnelKexRequire, cfg.KexSelfTest = f.controlKex.require(), f.tunnelKex.require(), kexSelfTest
	var err error
	if cfg.TrustedKeys, err = loadTrustedKeys(f.trustedKeys); err != nil {
		return e.fail(err)
	}
	if cfg.RequiredSigAlgs, err = requiredSigAlgs(cfg.TrustedKeys, f.requireSigAlgs); err != nil { // secrets.go
		return e.fail(err)
	}
	if len(cfg.TrustedKeys) == 0 {
		e.log.Warn("no -trusted-key-file: config signatures are not checked")
	}
	// Synced from a control plane without trusted keys: alarm unsigned_config.
	cfg.WarnUnsignedConfig = f.controlURL != ""
	if f.tokenFile != "" {
		if cfg.Token, err = readSecretFile(e.log, "token-file", f.tokenFile); err != nil {
			return e.fail(err)
		}
	}
	if f.joinTokenFile != "" {
		// The join token is used once: with a saved identity it is not
		// needed, and its file may be gone (deleting it after enrollment is
		// good hygiene).
		if id := cfg.IdentityPath(); id != "" && fileExists(id) {
			e.log.Info("a node identity is saved; -join-token-file is not read", "identity", id)
		} else if cfg.JoinToken, err = readSecretFile(e.log, "join-token-file", f.joinTokenFile); err != nil {
			return e.fail(err)
		}
	}
	if f.adminTokenFile != "" {
		if cfg.AdminToken, err = readSecretFile(e.log, "admin-token-file", f.adminTokenFile); err != nil {
			return e.fail(err)
		}
	}
	if f.controlCA != "" {
		pool, err := loadCertPool("control-ca-file", f.controlCA)
		if err != nil {
			return e.fail(err)
		}
		cfg.HTTPClient = &http.Client{Transport: controlTransport(pool)}
	}
	if f.originCAFile != "" {
		var pool *x509.CertPool
		if pool, err = loadCertPool("origin-ca-file", f.originCAFile); err != nil {
			return e.fail(err)
		}
		cfg.OriginRootCAs = pool
	}
	tunnelAddr := f.tunnel
	if f.tunnelCert != "" {
		if cfg.TunnelTLS, err = loadServerTLS(e, "tunnel-cert-file", f.tunnelCert, "tunnel-key-file", f.tunnelKey); err != nil {
			return e.fail(err)
		}
	} else if tunnelAddr != "" {
		e.log.Warn("tunnel listener disabled: it needs -tunnel-cert-file and -tunnel-key-file", "tunnel", tunnelAddr)
		tunnelAddr = ""
	}
	if f.adminCert != "" {
		if cfg.AdminTLS, err = loadServerTLS(e, "admin-cert-file", f.adminCert, "admin-key-file", f.adminKey); err != nil {
			return e.fail(err)
		}
	}
	if f.stateDir != "" {
		if err := os.MkdirAll(f.stateDir, 0o700); err != nil {
			return e.fail(fmt.Errorf("edge: state directory: %w", err))
		}
	}

	if cfg.Listeners, err = assemble.Listen(assemble.ListenAddrs{
		HTTP: f.http, HTTPS: f.https, DNS: f.dns, Tunnel: tunnelAddr, Admin: f.admin,
	}); err != nil {
		return e.fail(fmt.Errorf("edge: %w", err))
	}
	addrs := assemble.Addrs(cfg.Listeners)
	ed, err := assemble.NewEdge(ctx, cfg) // owns the listeners from here on
	if err != nil {
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			// Stopped (SIGINT/SIGTERM) while waiting to enroll: a requested
			// shutdown, not a failure.
			e.log.Info("edge stopped before it enrolled")
			return exitOK
		}
		return e.fail(fmt.Errorf("edge: %w", err))
	}
	e.log.Info("edge starting", "edge_id", ed.ID, "source", sourceName(f), "state_dir", absPath(f.stateDir),
		"http", addrs.HTTP, "https", addrs.HTTPS, "dns", addrs.DNS, "tunnel", addrs.Tunnel, "admin", addrs.Admin)
	if err := ed.Run(ctx); err != nil {
		return e.fail(fmt.Errorf("edge: %w", err))
	}
	return exitOK
}

// controlTransport returns the transport of an edge's requests to the
// control plane (polls, reports, feeds, enrollment, rotation) when
// -control-ca-file names the CAs that verify it: a clone of
// http.DefaultTransport, so it keeps the proxy from the environment, the
// dial and TLS-handshake timeouts, the idle-connection bounds and HTTP/2,
// with pool as its only root CAs.
func controlTransport(pool *x509.CertPool) *http.Transport {
	var t *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		t = dt.Clone()
	} else { // replaced by someone: rebuild its documented settings
		t = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: time.Second,
		}
	}
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return t
}

func sourceName(f *edgeFlags) string {
	if f.configFile != "" {
		return "file:" + f.configFile
	}
	return f.controlURL
}

// fileExists reports whether path exists (or cannot be checked: then the
// caller's attempt to use it reports why).
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

func absPath(p string) string {
	if p == "" {
		return ""
	}
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// dnsDefense validates the DNS defense flags and returns the edge's
// options. 0 turns RRL off (-dns-rrl-rate), never slips (-dns-rrl-slip)
// and lifts the bound (-dns-udp-inflight); negative values are usage
// errors.
func (f *edgeFlags) dnsDefense() (edge.DNSDefenseOptions, error) {
	switch {
	case f.dnsRRLRate < 0 || f.dnsRRLRate > edge.MaxDNSRRLRate:
		return edge.DNSDefenseOptions{}, fmt.Errorf("-dns-rrl-rate must be 0 (off) to %d, got %d", edge.MaxDNSRRLRate, f.dnsRRLRate)
	case f.dnsRRLSlip < 0:
		return edge.DNSDefenseOptions{}, fmt.Errorf("-dns-rrl-slip must be 0 (never) or more, got %d", f.dnsRRLSlip)
	case f.dnsUDPInFlight < 0:
		return edge.DNSDefenseOptions{}, fmt.Errorf("-dns-udp-inflight must be 0 (unlimited) or more, got %d", f.dnsUDPInFlight)
	case len(f.dnsRRLExempt) > edge.MaxDNSRRLExempt:
		return edge.DNSDefenseOptions{}, fmt.Errorf("at most %d -dns-rrl-exempt prefixes, got %d", edge.MaxDNSRRLExempt, len(f.dnsRRLExempt))
	}
	d := edge.DNSDefenseOptions{
		RRLRate:     f.dnsRRLRate,
		RRLSlip:     f.dnsRRLSlip,
		RRLExempt:   f.dnsRRLExempt,
		CookiesOff:  !f.dnsCookies,
		UDPInFlight: f.dnsUDPInFlight,
	}
	// The edge reads 0 as "default" and negative as "off".
	if d.RRLRate == 0 {
		d.RRLRate = -1
	}
	if d.RRLSlip == 0 {
		d.RRLSlip = -1
	}
	if d.UDPInFlight == 0 {
		d.UDPInFlight = -1
	}
	return d, nil
}

// checkConnLimits validates the connection limit and admin TLS flags.
// Negative values are usage errors.
func (f *edgeFlags) checkConnLimits() error {
	switch {
	case f.maxConns < 0:
		return fmt.Errorf("-max-conns must be 0 (no cap) or more, got %d", f.maxConns)
	case f.maxConnsPerIP < 0:
		return fmt.Errorf("-max-conns-per-ip must be 0 (no cap) or more, got %d", f.maxConnsPerIP)
	case len(f.connLimitExempt) > edge.MaxConnLimitExempt:
		return fmt.Errorf("at most %d -conn-limit-exempt prefixes, got %d", edge.MaxConnLimitExempt, len(f.connLimitExempt))
	case f.writeIdleTimeout < 0:
		return fmt.Errorf("-response-write-idle-timeout must be 0 (off) or more, got %s", f.writeIdleTimeout)
	case f.http2MaxStreams < 1 || f.http2MaxStreams > edge.MaxHTTP2MaxStreams:
		return fmt.Errorf("-http2-max-streams must be 1 to %d, got %d", edge.MaxHTTP2MaxStreams, f.http2MaxStreams)
	case f.tunnelPreAuthMax < 1:
		return fmt.Errorf("-tunnel-preauth-max must be 1 or more, got %d", f.tunnelPreAuthMax)
	case f.tunnelPreAuthIP < 1:
		return fmt.Errorf("-tunnel-preauth-per-ip must be 1 or more, got %d", f.tunnelPreAuthIP)
	case (f.adminCert == "") != (f.adminKey == ""):
		return errors.New("-admin-cert-file and -admin-key-file go together")
	case f.adminCert != "" && f.admin == "":
		return errors.New("-admin-cert-file needs -admin")
	case f.adminCert != "" && f.adminInsecurePlaintext:
		return errors.New("-admin-insecure-plaintext and -admin-cert-file exclude each other")
	}
	return nil
}

// applyConnLimits copies the connection limit flags (checked) into cfg.
// The edge reads 0 as "default" and negative as "off".
func (f *edgeFlags) applyConnLimits(cfg *assemble.EdgeConfig) {
	off := func(n int) int {
		if n == 0 {
			return -1
		}
		return n
	}
	cfg.MaxConns = off(f.maxConns)
	cfg.MaxConnsPerIP = off(f.maxConnsPerIP)
	cfg.ConnLimitExempt = f.connLimitExempt
	cfg.ResponseWriteIdleTimeout = f.writeIdleTimeout
	if f.writeIdleTimeout == 0 {
		cfg.ResponseWriteIdleTimeout = -1
	}
	cfg.HTTP2MaxStreams = f.http2MaxStreams
	cfg.TunnelPreAuthMax = f.tunnelPreAuthMax
	cfg.TunnelPreAuthPerIP = f.tunnelPreAuthIP
	cfg.AdminInsecurePlaintext = f.adminInsecurePlaintext
}
