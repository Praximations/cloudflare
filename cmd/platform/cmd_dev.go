package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/assemble"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Files in the dev state directory.
const (
	devAdminTokenFile = "admin-token"
	devSigningKeyFile = "signing-key" // its public key: signing-key.pub
	devStoreFile      = "store.json"
	devCAFile         = "devca.pem"
	devEdgeDir        = "edge"
	devEdgeID         = "dev-1"
	devTunnelName     = "localhost" // the tunnel listener's certificate name
	devRolloutTick    = 200 * time.Millisecond
)

// devMLDSAKeyFile is the ML-DSA-65 signing key of -mldsa in the dev state
// directory; its public key: signing-key-mldsa65.pub.
const devMLDSAKeyFile = "signing-key-mldsa65"

// devFlags are the flags of `platform dev`.
type devFlags struct {
	stateDir                        string
	api                             string
	http, https, dns, tunnel, admin string
	insecurePlaintext               bool
	mldsa                           bool
}

func setupDev(fs *flag.FlagSet, e *env) func(context.Context) int {
	f := &devFlags{}
	fs.StringVar(&f.stateDir, "state-dir", ".platform-dev", "`directory` of the store, admin token, signing key, dev CA and the edge's last-known-good config")
	fs.StringVar(&f.api, "api", "127.0.0.1:8000", "API listen `address`")
	fs.StringVar(&f.http, "http", "127.0.0.1:8080", "edge HTTP listen `address` (empty: disabled)")
	fs.StringVar(&f.https, "https", "127.0.0.1:8443", "edge HTTPS listen `address` (empty: disabled)")
	fs.StringVar(&f.dns, "dns", "127.0.0.1:5353", "edge DNS listen `address`, UDP and TCP (empty: disabled)")
	fs.StringVar(&f.tunnel, "tunnel", "127.0.0.1:7844", "edge tunnel listen `address` (empty: disabled)")
	fs.StringVar(&f.admin, "admin", "127.0.0.1:9090", "edge admin listen `address` (empty: disabled)")
	fs.BoolVar(&f.insecurePlaintext, "insecure-plaintext", false, "allow a non-loopback -api (plain HTTP)")
	fs.BoolVar(&f.mldsa, "mldsa", false, "dual-sign: also sign every config with an ML-DSA-65 key (created in the state directory as "+devMLDSAKeyFile+"), which the dev edge trusts and requires next to the ed25519 key")
	return func(ctx context.Context) int { return runDev(ctx, e, f) }
}

// devPlatform are the platform parameters of dev mode: proxied names
// resolve to the loopback edge, and the platform nameservers live in
// platform.test.
func devPlatform() compile.Platform {
	lo := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	return compile.Platform{
		EdgeAddrs: []edgeconfig.EdgeAddr{{IP: lo.String()}},
		Nameservers: []compile.Nameserver{
			{Host: "ns1.platform.test", Addrs: []netip.Addr{lo}},
			{Host: "ns2.platform.test", Addrs: []netip.Addr{lo}},
		},
		Zone: "platform.test",
		// The control plane and the edge are one build here: zones' hsts
		// settings are always published (platform control -zone-hsts).
		ZoneHSTS: true,
	}
}

func runDev(ctx context.Context, e *env, f *devFlags) int {
	if f.api == "" {
		return e.usageErr("dev", "-api is required")
	}
	if !isLoopbackListen(f.api) && !f.insecurePlaintext {
		return e.usageErr("dev", "refusing plain HTTP on non-loopback -api %q without -insecure-plaintext", f.api)
	}
	dir := f.stateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return e.fail(fmt.Errorf("dev: state directory: %w", err))
	}
	tokenPath := filepath.Join(dir, devAdminTokenFile)
	token, err := devAdminToken(e, tokenPath)
	if err != nil {
		return e.fail(err)
	}
	key, err := devSigningKey(e, filepath.Join(dir, devSigningKeyFile))
	if err != nil {
		return e.fail(err)
	}
	var more []edgeconfig.Signer // -mldsa
	if f.mldsa {
		ml, err := devMLDSASigner(e, filepath.Join(dir, devMLDSAKeyFile))
		if err != nil {
			return e.fail(err)
		}
		more = append(more, ml)
	}

	apiLn, err := net.Listen("tcp", f.api)
	if err != nil {
		return e.fail(fmt.Errorf("dev: API listener: %w", err))
	}
	ctl, err := assemble.NewControl(ctx, assemble.ControlConfig{
		StoreFile:   filepath.Join(dir, devStoreFile),
		AdminTokens: []string{token},
		DevCA:       true,
		Logger:      e.log,
		Options: control.Options{
			DevMode:     true, // immediate rollout lane, forced activation
			Platform:    devPlatform(),
			SigningKeys: []ed25519.PrivateKey{key},
			Signers:     more,
			// One local edge: feed its reports to the rollout often, so a
			// change reaches it in a fraction of a second.
			RolloutTick: devRolloutTick,
			// The dev edge's origin policy (devEdgeConfig): pools on
			// loopback and private addresses are saved without a warning.
			EdgeOrigins: control.EdgeOriginPolicy{AllowLoopback: true, AllowPrivate: true},
		},
	})
	if err != nil {
		_ = apiLn.Close()
		return e.fail(fmt.Errorf("dev: %w", err))
	}
	defer ctl.Close()
	caPath := filepath.Join(dir, devCAFile)
	if err := writeFileAtomic(caPath, ctl.DevCA.CertPEM(), 0o644); err != nil {
		_ = apiLn.Close()
		return e.fail(fmt.Errorf("dev: write the dev CA certificate: %w", err))
	}

	listen := assemble.ListenAddrs{HTTP: f.http, HTTPS: f.https, DNS: f.dns, Tunnel: f.tunnel, Admin: f.admin}
	cfg := devEdgeConfig(dir, ctl.Hub, key, token, e.log)
	if len(more) > 0 { // -mldsa: the dev edge trusts and requires every signing algorithm
		for _, s := range more {
			if _, err := cfg.TrustedKeys.Add(s.Alg(), s.Public()); err != nil {
				_ = apiLn.Close()
				return e.fail(fmt.Errorf("dev: %w", err))
			}
		}
		cfg.RequiredSigAlgs = cfg.TrustedKeys.Algorithms()
	}
	if f.tunnel != "" {
		if cfg.TunnelTLS, err = assemble.DevTLSConfig(ctx, ctl.DevCA, devTunnelName); err != nil {
			_ = apiLn.Close()
			return e.fail(fmt.Errorf("dev: %w", err))
		}
	}
	if cfg.Listeners, err = assemble.Listen(listen); err != nil {
		_ = apiLn.Close()
		return e.fail(fmt.Errorf("dev: %w", err))
	}
	bound := assemble.Addrs(cfg.Listeners)
	ed, err := assemble.NewEdge(ctx, cfg)
	if err != nil {
		_ = apiLn.Close()
		return e.fail(fmt.Errorf("dev: %w", err))
	}

	printDevBanner(e.stdout, dir, tokenPath, caPath, apiLn.Addr().String(), bound)

	// Run both until ctx ends; if one fails, stop the other.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		errs[0] = ctl.Run(runCtx, apiLn, nil)
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		errs[1] = ed.Run(runCtx)
	}()
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return e.fail(fmt.Errorf("dev: %w", err))
	}
	e.log.Info("platform dev stopped")
	return exitOK
}

// devEdgeConfig is the configuration of the dev edge in state directory
// dir: it polls hub in process, verifies configs with the dev signing key
// (the control plane signs with it), protects its admin endpoints with the
// admin token and may dial local origins.
func devEdgeConfig(dir string, hub *configsync.Hub, key ed25519.PrivateKey, token string, log *slog.Logger) assemble.EdgeConfig {
	return assemble.EdgeConfig{
		EdgeID:      devEdgeID,
		Hub:         hub,
		StateDir:    filepath.Join(dir, devEdgeDir),
		TrustedKeys: edgeconfig.NewKeys(key.Public().(ed25519.PublicKey)),
		AdminToken:  token,
		Logger:      log,
		// Local origins: loopback and private addresses are fine here,
		// never in production.
		Origins: egress.Policy{AllowLoopback: true, AllowPrivate: true},
	}
}

// devAdminToken returns the admin token kept in path, creating it (mode
// 0600) on first start.
func devAdminToken(e *env, path string) (string, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		tok, err := assemble.RandomToken()
		if err != nil {
			return "", err
		}
		if err := writeNewFile(path, []byte(tok+"\n"), 0o600); err != nil {
			return "", fmt.Errorf("dev: create the admin token: %w", err)
		}
		e.log.Info("created the admin token", "file", path)
	}
	return readSecretFile(e.log, "state-dir", path)
}

// devSigningKey returns the signing key kept in path, creating it (and
// path.pub) on first start.
func devSigningKey(e *env, path string) (ed25519.PrivateKey, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		_, privPEM, pubPEM, err := generateSigningKey()
		if err != nil {
			return nil, err
		}
		if err := writeNewFile(path, privPEM, 0o600); err != nil {
			return nil, fmt.Errorf("dev: create the signing key: %w", err)
		}
		if err := writeFileAtomic(path+".pub", pubPEM, 0o644); err != nil {
			return nil, fmt.Errorf("dev: write the signing public key: %w", err)
		}
		e.log.Info("created the config signing key", "file", path)
	}
	keys, err := loadSigningKeys(e.log, []string{path})
	if err != nil {
		return nil, fmt.Errorf("dev: %w", err)
	}
	return keys[0], nil
}

// devMLDSASigner returns a signer of the ML-DSA-65 key kept in path
// (-mldsa), creating it (and path.pub) on first start.
func devMLDSASigner(e *env, path string) (edgeconfig.Signer, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		_, privPEM, pubPEM, err := generateSigningKeyAlg(edgeconfig.AlgMLDSA65)
		if err != nil {
			return nil, err
		}
		if err := writeNewFile(path, privPEM, 0o600); err != nil {
			return nil, fmt.Errorf("dev: create the ML-DSA-65 signing key: %w", err)
		}
		if err := writeFileAtomic(path+".pub", pubPEM, 0o644); err != nil {
			return nil, fmt.Errorf("dev: write the ML-DSA-65 signing public key: %w", err)
		}
		e.log.Info("created the ML-DSA-65 config signing key", "file", path)
	}
	_, more, err := loadSigningKeySet(e.log, []string{path}) // secrets.go
	if err != nil {
		return nil, fmt.Errorf("dev: %w", err)
	}
	if len(more) != 1 || more[0].Alg() != edgeconfig.AlgMLDSA65 {
		return nil, fmt.Errorf("dev: %s: not an ML-DSA-65 key", path)
	}
	return more[0], nil
}

// printDevBanner prints where everything listens and how to try it. It
// prints the admin token's file, never the token.
func printDevBanner(w io.Writer, dir, tokenPath, caPath, api string, a assemble.ListenAddrs) {
	line := func(name, value, note string) {
		if value == "" {
			value = "(disabled)"
		}
		if note != "" {
			fmt.Fprintf(w, "  %-12s %-24s %s\n", name, value, note)
		} else {
			fmt.Fprintf(w, "  %-12s %s\n", name, value)
		}
	}
	fmt.Fprintf(w, "platform dev is running (state in %s)\n\n", dir)
	line("API", "http://"+api, "admin token in "+tokenPath)
	line("edge HTTP", a.HTTP, "")
	line("edge HTTPS", a.HTTPS, "dev CA certificate in "+caPath)
	line("edge DNS", a.DNS, "UDP and TCP")
	line("edge tunnel", a.Tunnel, "server name "+devTunnelName)
	line("edge admin", a.Admin, "/readyz, /metrics; /status needs the admin token")

	httpsPort, dnsHost, dnsPort := "8443", "127.0.0.1", "5353"
	if _, p, err := net.SplitHostPort(a.HTTPS); err == nil {
		httpsPort = p
	}
	if h, p, err := net.SplitHostPort(a.DNS); err == nil {
		dnsHost, dnsPort = h, p
	}
	fmt.Fprintf(w, `
Try it (replace <zone_id> and <pool_id> with the "id" of the answers):
  TOKEN=$(cat %[1]s)
  API=http://%[2]s/api/v1
  curl -s -H "Authorization: Bearer $TOKEN" -d '{"name":"example.test","settings":{"ssl_mode":"flexible"}}' $API/zones
  curl -s -H "Authorization: Bearer $TOKEN" -d '{"name":"www","type":"A","content":"192.0.2.10","proxied":true}' $API/zones/<zone_id>/dns_records
  curl -s -H "Authorization: Bearer $TOKEN" -d '{"name":"local","origins":[{"name":"o1","address":"127.0.0.1","port":3000}]}' $API/pools
  curl -s -H "Authorization: Bearer $TOKEN" -d '{"host":"www.example.test","pools":["<pool_id>"]}' $API/zones/<zone_id>/routes
  dig @%[5]s -p %[6]s www.example.test A
  curl --resolve www.example.test:%[4]s:127.0.0.1 --cacert %[3]s https://www.example.test:%[4]s/

Press Ctrl-C to stop.
`, tokenPath, api, caPath, httpsPort, dnsHost, dnsPort)
}
