package assemble

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/netutil"

	"github.com/Praximations/cloudflare/internal/api"
	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/control"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Defaults of the control stack.
const (
	// DefaultShutdownTimeout bounds the API server's drain in Control.Run.
	DefaultShutdownTimeout = 5 * time.Second
	// DefaultReadTimeout bounds how long the API server waits for one
	// request, header and body (bodies are at most a few MiB; long-polls
	// send a small body and then wait unbounded by it).
	DefaultReadTimeout = 30 * time.Second
	// DefaultMaxConns caps the API server's open connections: room for
	// every edge the Hub tracks (configsync.MaxEdges) to hold its config
	// and feed long-polls and a report at once, plus API clients. Further
	// connections wait in the listen backlog.
	DefaultMaxConns = 3*configsync.MaxEdges + 1024
	// RolloutStateSuffix is appended to ControlConfig.StoreFile to name the
	// rollout state file when ControlConfig.Options.RolloutStateFile is
	// unset.
	RolloutStateSuffix = ".rollout"

	// shutdownGrace is how long in-flight API requests may finish before
	// the long-polls still open (edges wait up to a minute) are cut.
	shutdownGrace = time.Second
	// seedHoldCheck is how often Run's seed-hold watcher reads the rollout
	// state while the stable revision is being decided.
	seedHoldCheck = 2 * time.Second
	// maxTokenLen bounds admin and shared edge tokens.
	maxTokenLen = 4096
)

// ControlConfig configures NewControl.
type ControlConfig struct {
	// StoreFile is the JSON file holding the desired state (store.OpenFile;
	// its directory must exist). "" keeps the state in memory.
	StoreFile string
	// Options are passed to control.New. Store and Hub must be unset:
	// NewControl sets them. Logger defaults to ControlConfig.Logger.
	// RolloutStateFile defaults to StoreFile+RolloutStateSuffix when
	// StoreFile is set (it holds the stable config, private keys included:
	// it is written with mode 0600 next to the store).
	Options control.Options
	// Hub configures the config Hub (LiveWindow, MaxWait, Now, Logger).
	// Authorize, Cohort and Target must be unset and EdgeToken empty:
	// NewControl installs the hooks (see EdgeToken).
	Hub configsync.HubOptions
	// AdminTokens are the bearer tokens of the REST API. At least one
	// non-blank token is required, unless AdminTokenFiles is set.
	AdminTokens []string
	// AdminTokenFiles are admin token files, legacy (one admin token) or
	// v2 (scoped, expiring tokens; api.ParseTokenFile), read by NewControl
	// (an error is a start error) and polled by Run every TokenReload: a
	// changed file is read again, and a bad one keeps the previous tokens.
	AdminTokenFiles []string
	// TokenReload is how often Run polls AdminTokenFiles. Default
	// api.DefaultTokenReload (5s); negative disables reloading.
	TokenReload time.Duration
	// AuditLog, if set, is the audit log file (api.OpenAuditLog; created
	// with mode 0600), opened by NewControl (an error is a start error)
	// and closed by Close. Every API change, authentication failure,
	// enrollment, rotation and token reload is recorded; a change whose
	// record cannot be written is refused (503). Empty: no audit log.
	AuditLog string
	// AuditLogMaxBytes is the size at which the audit log is renamed to
	// AuditLog+".1" and a new file continues the chain. Default
	// api.DefaultAuditMaxBytes (256 MiB).
	AuditLogMaxBytes int64
	// EdgeToken, if set, enables shared-token mode next to per-node
	// authentication: an edge presenting it may poll under any edge ID
	// that is not an enrolled node's. Enrolled nodes always authenticate
	// with their own node token, so the shared token cannot impersonate
	// them. Without it only enrolled nodes may poll.
	EdgeToken string
	// DevCA creates (on first use, kept in the store) and registers the
	// dev CA issuer, the default issuer of zones ("devca").
	DevCA bool
	// ACME, if set, registers an ACME issuer ("acme") that answers
	// challenges through the service's own solvers (dns-01 from the edges'
	// authoritative DNS, http-01 from the edges' proxy).
	ACME *ACMEConfig
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// ShutdownTimeout bounds the API server's drain in Run. Default
	// DefaultShutdownTimeout.
	ShutdownTimeout time.Duration
	// ReadTimeout bounds how long the API server waits for one request,
	// header and body (http.Server.ReadTimeout), so that a client cannot
	// hold a handler (its goroutine and connection) by sending a body
	// slowly. It does not cut long-polls: net/http clears the deadline once
	// a request's body has been read to its end (at once for a request
	// without one). Default DefaultReadTimeout.
	ReadTimeout time.Duration
	// MaxConns caps the API server's open connections. Default
	// DefaultMaxConns.
	MaxConns int
	// Post-quantum key exchange (package tlskex; controlkex.go). TLSKex
	// records the key exchange of the API listener's completed handshakes
	// (path control_server: edges and admin clients) and of the ACME client
	// (path acme); GET /api/v1/tls serves it. nil creates one
	// (Control.TLSKex). NewControl runs the self-test (KexSelfTest, nil
	// means tlskex.SelfTest) and records it there: a failure is an error
	// log line, or with KexRequire a start error. KexRequire restricts
	// the API listener to TLS 1.3 and the hybrid groups (tlskex.Require):
	// edges and admin tools without a hybrid group are refused at the
	// handshake (platform control -kex require); Run then needs a TLS
	// config.
	TLSKex      *tlskex.Monitor
	KexRequire  bool
	KexSelfTest func(context.Context) error
}

// ACMEConfig configures the ACME issuer of a control stack.
type ACMEConfig struct {
	// DirectoryURL is the CA's ACME directory URL. Required.
	DirectoryURL string
	// Email is an optional contact address.
	Email string
	// AccountKey is the ACME account key (ECDSA or RSA). Required.
	AccountKey crypto.Signer
	// AccountKeyFile is the file AccountKey was read from; it enables
	// account key rollover (POST /api/v1/acme_account/rollover), which
	// replaces the file, and the resolution of a rollover a crash
	// interrupted (certs.ACMEOptions.AccountKeyFile). Empty disables both.
	AccountKeyFile string
	// HTTPClient talks to the CA; nil means certs.NewACMEHTTPClient(nil)
	// (bounded, verified against the system roots). To trust a private
	// ACME CA, pass certs.NewACMEHTTPClient with that CA's roots (as
	// `platform control -acme-ca-file` does).
	HTTPClient *http.Client
}

// Control is an assembled control plane: store, Hub, Service and the API
// handler. Run it with Run; release it with Close after Run returned.
type Control struct {
	// Store holds the desired state. Close closes it.
	Store store.Store
	// Hub distributes configs. It serves each edge its rollout target
	// (HubOptions.Target is wired to Service.RolloutTarget) and authorizes
	// remote edges per node (Service.Authorize).
	Hub *configsync.Hub
	// Service is the control service.
	Service *control.Service
	// Handler serves the REST API (/api/v1/, admin tokens), GET /healthz
	// and the edge endpoints under /edge/v1/ (poll, report, feed, enroll,
	// rotate).
	Handler http.Handler
	// DevCA is the dev CA issuer; nil unless ControlConfig.DevCA.
	DevCA *certs.DevCA
	// TLSKex is the key-exchange monitor (ControlConfig.TLSKex).
	TLSKex *tlskex.Monitor

	log        *slog.Logger
	stateFile  string
	limits     serverLimits
	ran        atomic.Bool
	tokens     *api.TokenStore // nil without AdminTokenFiles
	audit      *api.AuditLog   // nil without AuditLog
	kexRequire bool            // ControlConfig.KexRequire (controlkex.go)
}

// NewControl builds a control stack: it opens the store, builds the Hub
// with the Authorize, Cohort and Target hooks, then the Service (assigned
// before anything can call the hooks), registers the issuers and builds the
// API handler. Nothing runs or listens until Run. On error everything
// opened is closed again.
func NewControl(ctx context.Context, cfg ControlConfig) (*Control, error) {
	o := cfg.Options
	switch {
	case o.Store != nil || o.Hub != nil:
		return nil, errors.New("assemble: ControlConfig.Options.Store and Hub must be unset; NewControl sets them")
	case cfg.Hub.Authorize != nil || cfg.Hub.Cohort != nil || cfg.Hub.Target != nil || cfg.Hub.EdgeToken != "":
		return nil, errors.New("assemble: ControlConfig.Hub.Authorize, Cohort, Target and EdgeToken must be unset; NewControl installs them (use ControlConfig.EdgeToken)")
	}
	tokens, err := checkTokens(cfg.AdminTokens, len(cfg.AdminTokenFiles) > 0)
	if err != nil {
		return nil, err
	}
	if len(cfg.EdgeToken) > maxTokenLen {
		return nil, fmt.Errorf("assemble: the edge token exceeds %d bytes", maxTokenLen)
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	if o.Logger == nil {
		o.Logger = log
	}
	if cfg.Hub.Logger == nil {
		cfg.Hub.Logger = log
	}
	if o.RolloutStateFile == "" && cfg.StoreFile != "" {
		o.RolloutStateFile = cfg.StoreFile + RolloutStateSuffix
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = DefaultShutdownTimeout
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultReadTimeout
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	kexMon, err := controlKexSetup(ctx, &cfg, log) // controlkex.go: self-test
	if err != nil {
		return nil, err
	}

	var st *store.Memory
	if cfg.StoreFile != "" {
		st, err = store.OpenFile(cfg.StoreFile)
		if err != nil {
			return nil, fmt.Errorf("assemble: open the store: %w", err)
		}
	} else {
		st = store.NewMemory()
	}
	ok := false
	defer func() {
		if !ok {
			_ = st.Close()
		}
	}()

	// The Hub is built before the Service, so its hooks close over svc,
	// which is assigned below with "=" (control/fleet.go). Every hook is
	// nil-safe: a call before the assignment authorizes nothing and holds
	// the edge. Nothing serves before NewControl returns, so every call
	// happens after the assignment.
	var svc *control.Service
	var shared *[sha256.Size]byte
	if cfg.EdgeToken != "" {
		sum := sha256.Sum256([]byte(cfg.EdgeToken))
		shared = &sum
	}
	hubOpts := cfg.Hub
	hubOpts.Authorize = func(token, edgeID string) bool { return authorizeEdge(svc, shared, token, edgeID) }
	hubOpts.Cohort = func(edgeID string) (string, bool) { return svc.NodeCohort(edgeID) }
	hubOpts.Target = func(edgeID, cohort string) (uint64, bool) { return svc.RolloutTarget(edgeID, cohort) }
	hub := configsync.NewHub(hubOpts)
	o.Store, o.Hub = st, hub
	svc, err = control.New(o)
	if err != nil {
		return nil, err
	}

	c := &Control{
		Store:     st,
		Hub:       hub,
		Service:   svc,
		log:       log,
		stateFile: o.RolloutStateFile,
		limits:    serverLimits{shutdown: cfg.ShutdownTimeout, readTimeout: cfg.ReadTimeout, maxConns: cfg.MaxConns},
	}
	c.TLSKex, c.kexRequire = kexMon, cfg.KexRequire
	if cfg.DevCA {
		ca, err := svc.EnsureDevCA(ctx)
		if err != nil {
			return nil, fmt.Errorf("assemble: dev CA: %w", err)
		}
		c.DevCA = ca
	}
	if a := cfg.ACME; a != nil {
		a = observeACME(a, kexMon) // controlkex.go
		iss, err := certs.NewACMEIssuer(certs.ACMEOptions{
			DirectoryURL: a.DirectoryURL,
			Email:        a.Email,
			AccountKey:   a.AccountKey,
			HTTPClient:   a.HTTPClient,
			Solvers:      svc.Solvers(),
			Logger:       log,
			// Rollover replaces this file (secret_acme.go, acme_rollover.go).
			AccountKeyFile: a.AccountKeyFile,
		})
		if err != nil {
			return nil, fmt.Errorf("assemble: ACME issuer: %w", err)
		}
		svc.RegisterIssuer(iss)
	}
	if len(cfg.AdminTokenFiles) > 0 {
		reload := cfg.TokenReload
		if reload == 0 {
			reload = api.DefaultTokenReload
		}
		if c.tokens, err = api.NewTokenStore(cfg.AdminTokenFiles, reload, o.Now, log); err != nil {
			return nil, fmt.Errorf("assemble: %w", err)
		}
	}
	if cfg.AuditLog != "" {
		if c.audit, err = api.OpenAuditLog(cfg.AuditLog, api.AuditOptions{MaxBytes: cfg.AuditLogMaxBytes, Now: o.Now, Logger: log}); err != nil {
			return nil, fmt.Errorf("assemble: %w", err)
		}
		defer func() {
			if !ok {
				_ = c.audit.Close()
			}
		}()
	}
	c.Handler = api.New(api.Options{Service: svc, Hub: hub, Tokens: tokens, TokenStore: c.tokens, Audit: c.audit, Logger: log, TLSKex: kexMon})
	ok = true
	return c, nil
}

// checkTokens returns the non-blank admin tokens, or an error if there are
// none (and no token file: files) or one is oversized.
func checkTokens(in []string, files bool) ([]string, error) {
	var out []string
	for _, t := range in {
		if len(t) > maxTokenLen {
			return nil, fmt.Errorf("assemble: an admin token exceeds %d bytes", maxTokenLen)
		}
		if t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 && !files {
		return nil, errors.New("assemble: at least one admin token is required")
	}
	return out, nil
}

// authorizeEdge is the Hub's Authorize hook: the node's own token (always
// checked first), else the shared token for an edge ID that is not an
// enrolled node. NodeCohort reports ok for every edge while the node index
// is unavailable, so the fallback then refuses (fail closed). svc may be
// nil (before the assignment in NewControl): nothing is authorized.
func authorizeEdge(svc *control.Service, shared *[sha256.Size]byte, token, edgeID string) bool {
	if svc.Authorize(token, edgeID) {
		return true
	}
	if shared == nil || token == "" || len(token) > maxTokenLen {
		return false
	}
	sum := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(sum[:], shared[:]) != 1 {
		return false
	}
	_, isNode := svc.NodeCohort(edgeID)
	return !isNode
}

// Run runs the Service's background loops and, if ln is not nil, serves
// Handler on ln (over TLS when tlsConfig is set; it must hold the server
// certificate) until ctx ends. Then the server stops accepting, in-flight
// requests get a moment to finish before the edges' long-polls are cut,
// everything is closed within ShutdownTimeout and the loops are stopped.
// It returns nil after ctx ended, or the error that stopped the server.
// Run takes ownership of ln and may be called once; call Close after it
// returned.
//
// With a staged rollout lane Run also logs, at start, how a seed hold is
// released, and once more when the rollout enters one (see
// ApproveSeedHold).
func (c *Control) Run(ctx context.Context, ln net.Listener, tlsConfig *tls.Config) error {
	if !c.ran.CompareAndSwap(false, true) {
		if ln != nil {
			_ = ln.Close()
		}
		return errors.New("assemble: Control.Run called more than once")
	}
	if ln != nil && tlsConfig == nil && c.kexRequire {
		_ = ln.Close()
		return errors.New("assemble: ControlConfig.KexRequire needs a TLS listener")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	svcDone := make(chan struct{})
	go func() {
		defer close(svcDone)
		_ = c.Service.Run(runCtx) // returns nil once runCtx ends
	}()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		c.watchSeedHold(runCtx)
	}()
	tokensDone := make(chan struct{})
	go func() {
		defer close(tokensDone)
		if c.tokens != nil {
			c.tokens.Run(runCtx) // reloads the admin token files
		}
	}()

	var err error
	if ln != nil {
		tlsConfig = c.kexServerConfig(tlsConfig) // controlkex.go: KexRequire
		err = serveHTTP(runCtx, ln, c.Handler, tlsConfig, c.limits, c.log, c.observeKexServer)
	} else {
		<-runCtx.Done()
	}
	cancel()
	<-watchDone
	<-tokensDone
	<-svcDone
	return err
}

// Close closes the store and the audit log. Call it after Run returned (or
// instead of Run).
func (c *Control) Close() error {
	var aerr error
	if c.audit != nil {
		aerr = c.audit.Close()
	}
	return errors.Join(c.Store.Close(), aerr)
}

// ApproveSeedHold releases a rollout seed hold: when the stable revision
// cannot be decided from the edges' reports (a first deployment, or a
// restart without a usable rollout state file while no edge reports a
// revision of this store), every edge is held until the latest revision is
// approved, which then reaches every edge at once. It returns the approved
// revision, or 0 and no error when the rollout is not in a seed hold right
// now (not decided yet, decided, or an immediate lane): callers waiting for
// the hold poll until it returns a revision or the rollout stops seeding.
func (c *Control) ApproveSeedHold(ctx context.Context) (uint64, error) {
	st, err := c.Service.RolloutStatus(ctx)
	if err != nil {
		return 0, err
	}
	if st.SeedHold == "" || st.Latest == 0 {
		return 0, nil
	}
	if _, err := c.Service.ApproveRollout(ctx, st.Latest); err != nil {
		return 0, fmt.Errorf("assemble: approve the seed hold at revision %d: %w", st.Latest, err)
	}
	c.log.Warn("rollout: seed hold approved; every edge is sent the latest revision", "rev", st.Latest)
	return st.Latest, nil
}

// watchSeedHold explains the seed hold of staged lanes: at start, how it is
// released; then, once, when the rollout enters one. It returns once the
// stable revision is decided (or at once for the immediate lane).
func (c *Control) watchSeedHold(ctx context.Context) {
	st, err := c.Service.RolloutStatus(ctx)
	if err != nil || st.DefaultLane == rollout.LaneImmediate {
		return
	}
	if !c.stateFileExists() {
		c.log.Info("rollout: no saved rollout state; if no edge reports a revision of this store after the start-up report round, "+
			"every edge keeps what it runs (seed hold) until an operator approves the latest revision once: "+
			"GET /api/v1/config/rollout shows seed_hold and latest; POST /api/v1/config/rollout/approve {\"rev\": <latest>} sends it to every edge at once",
			"lane", st.DefaultLane, "state_file", c.stateFile)
	}
	t := time.NewTicker(seedHoldCheck)
	defer t.Stop()
	logged := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		st, err := c.Service.RolloutStatus(ctx)
		if err != nil {
			return
		}
		switch {
		case st.SeedHold != "" && !logged:
			logged = true
			c.log.Warn("rollout: SEED HOLD: no edge is sent a configuration until the latest revision is approved once: "+
				"POST /api/v1/config/rollout/approve {\"rev\": <latest>}",
				"latest", st.Latest, "why", st.SeedHold)
		case st.Latest != 0 && !st.Seeding:
			if logged {
				c.log.Info("rollout: the stable revision is decided; the seed hold is over", "stable", st.Stable, "restored", st.Restored)
			}
			return
		}
	}
}

func (c *Control) stateFileExists() bool {
	if c.stateFile == "" {
		return false
	}
	_, err := os.Stat(c.stateFile)
	return !errors.Is(err, fs.ErrNotExist)
}

// serverLimits bound the API server (see ControlConfig).
type serverLimits struct {
	shutdown    time.Duration // the drain at shutdown
	readTimeout time.Duration // reading one request, header and body; 0: unbounded
	maxConns    int           // open connections; 0: unbounded
}

// serveHTTP serves h on ln until ctx ends, then shuts the server down: new
// connections are refused at once, in-flight requests get shutdownGrace,
// then the request contexts are cancelled (ending long-polls) and whatever
// is left is closed after lim.shutdown. While it serves, at most
// lim.maxConns connections are open and a request (header and body) must
// arrive within lim.readTimeout. It returns nil after ctx ended, or the
// error that stopped the server. Each of configure is called on the
// server before it serves.
func serveHTTP(ctx context.Context, ln net.Listener, h http.Handler, tlsConfig *tls.Config, lim serverLimits, log *slog.Logger, configure ...func(*http.Server)) error {
	base, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	if lim.maxConns > 0 {
		ln = netutil.LimitListener(ln, lim.maxConns)
	}
	// ReadTimeout bounds a slow body too. It does not cut long-polls:
	// net/http clears the read deadline once the body is read to its end
	// (its background read that watches for the client going away starts
	// then), at once for a request without a body.
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       lim.readTimeout,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return base },
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	for _, f := range configure {
		f(srv)
	}
	errc := make(chan error, 1)
	go func() {
		var err error
		if tlsConfig != nil {
			srv.TLSConfig = tlsConfig.Clone()
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		errc <- err
	}()
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		_ = ln.Close()
		return serveErr
	}

	sctx, cancel := context.WithTimeout(context.Background(), lim.shutdown)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Shutdown(sctx) }()
	var err error
	select {
	case err = <-done:
	case <-time.After(shutdownGrace):
		cancelBase() // end the long-polls; their edges retry elsewhere or later
		err = <-done
	}
	if err != nil {
		log.Warn("API server did not drain in time; closing connections", "err", err)
		_ = srv.Close()
	}
	<-errc
	return nil
}
