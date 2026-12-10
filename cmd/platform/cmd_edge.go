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
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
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

	http, https, dns, tunnel, admin string
	tunnelCert, tunnelKey           string
	adminTokenFile                  string
	cohort, region, provider        string
	labels                          labelFlag
	addrs                           stringList

	originAllowPrivate, originAllowLoopback bool
	originAllow, originDeny                 prefixList
	originCAFile                            string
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
	fs.Var(&f.trustedKeys, "trusted-key-file", "public key `file` that verifies config signatures (repeatable; none: signatures are not checked)")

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
	var err error
	if cfg.TrustedKeys, err = loadTrustedKeys(f.trustedKeys); err != nil {
		return e.fail(err)
	}
	if len(cfg.TrustedKeys) == 0 {
		e.log.Warn("no -trusted-key-file: config signatures are not checked")
	}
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
