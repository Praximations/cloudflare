package assemble

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Defaults of the edge stack.
const (
	// IdentityFileName is the node identity file inside EdgeConfig.StateDir
	// when EdgeConfig.IdentityFile is unset.
	IdentityFileName = "identity.json"
	// DefaultFilePoll is how often a file source checks its file.
	DefaultFilePoll = time.Second

	// Enrollment and rotation retries back off between these bounds.
	enrollBackoffMin = time.Second
	enrollBackoffMax = 30 * time.Second
	rotateBackoffMin = 30 * time.Second
	rotateBackoffMax = 30 * time.Minute
	// enrollAttemptTimeout bounds one enrollment or rotation request.
	enrollAttemptTimeout = 30 * time.Second
)

// EdgeConfig configures NewEdge. Exactly one source must be set: Hub,
// ControlURL or ConfigFile.
type EdgeConfig struct {
	// EdgeID identifies the edge. With a node identity (enrolled now or
	// loaded from IdentityFile) the edge runs under the node ID the
	// control plane assigned instead, and EdgeID is the node name sent at
	// enrollment (a single lowercase DNS label). Otherwise it is required.
	EdgeID string
	// Cohort and Labels describe the edge in its status reports. For an
	// enrolled node the control plane's registry decides the cohort.
	// Labels "region", "provider" and "cell" also fill the enrollment
	// request's placement fields.
	Cohort string
	Labels map[string]string
	// StateDir holds the last-known-good config (fail static) and, by
	// default, the node identity. "" disables both (tests).
	StateDir string
	// TrustedKeys verify config signatures; empty disables verification.
	TrustedKeys edgeconfig.Keys
	// RequiredSigAlgs are the signature algorithms a config must carry a
	// valid signature of (edge.Options.RequiredSigAlgs; empty: ed25519).
	RequiredSigAlgs []string
	// WarnUnsignedConfig raises the edge's unsigned_config alarm while
	// TrustedKeys is empty (edge.Options.WarnUnsignedConfig).
	WarnUnsignedConfig bool

	// Hub is an in-process control plane's Hub: the edge polls
	// configsync.RoundTrip(Hub.SourceFor(EdgeID)), which serves it its
	// rollout target through the wire format.
	Hub *configsync.Hub
	// ControlURL is a remote control plane: the edge long-polls it
	// (configsync.HTTPSource). Plain http:// is refused for non-loopback
	// hosts unless AllowInsecure.
	ControlURL string
	// ConfigFile is a static config file (standalone or air-gapped edge,
	// no control plane): configsync.FileSource.
	ConfigFile string

	// Token is a shared edge token (shared-token mode) for ControlURL.
	// It excludes JoinToken.
	Token string
	// JoinToken enrolls the edge when IdentityFile holds no identity yet;
	// the identity received is saved there (mode 0600) and reused, so the
	// single-use join token is needed only once (a caller that reads it
	// from a file may skip that when IdentityPath exists).
	JoinToken string
	// IdentityFile is where the node identity is kept. Default
	// StateDir/identity.json (see IdentityPath); it is required for
	// enrollment.
	IdentityFile string
	// Addrs are the edge's public addresses, sent at enrollment so that
	// proxied names steer to it.
	Addrs []string
	// Version is the software version sent at enrollment.
	Version string
	// HTTPClient talks to ControlURL (e.g. with the control plane's CA in
	// its TLS config). nil uses a default client.
	HTTPClient *http.Client
	// AllowInsecure permits plain http:// to a non-loopback ControlURL
	// (tokens and private keys then travel in clear text).
	AllowInsecure bool
	// PollWait is the long-poll wait asked of the control plane (default
	// 30s).
	PollWait time.Duration

	// Listeners are the edge's listeners, usually from Listen. NewEdge
	// takes ownership of them: they are closed on error, by Run or by
	// Close. A nil listener disables that server.
	Listeners edge.Listeners
	// TunnelTLS is the tunnel listener's server config (required with a
	// tunnel listener).
	TunnelTLS *tls.Config
	// AdminToken protects /status and /debug/* of the admin server.
	AdminToken string
	// Origins is the origin dial policy; the zero value is the secure
	// production default (no loopback, private or metadata addresses).
	Origins egress.Policy
	// OriginRootCAs verify origins in ssl_mode strict and https health
	// checks; nil means the system pool.
	OriginRootCAs *x509.CertPool
	// DNSDefense configures the DNS server's response rate limiting,
	// cookies and UDP in-flight bound; the zero value is the production
	// default (edge.DNSDefenseOptions).
	DNSDefense edge.DNSDefenseOptions
	// Connection limits of the edge (see the edge.Options fields of the
	// same names; zero values are the production defaults).
	MaxConns, MaxConnsPerIP              int
	ConnLimitExempt                      []netip.Prefix
	ResponseWriteIdleTimeout             time.Duration
	HTTP2MaxStreams                      int
	TunnelPreAuthMax, TunnelPreAuthPerIP int
	// AdminTLS serves the admin listener over TLS; AdminInsecurePlaintext
	// acknowledges plain HTTP on a non-loopback address (edge.Options).
	AdminTLS               *tls.Config
	AdminInsecurePlaintext bool
	// Post-quantum key exchange (package tlskex; controlkex.go). TLSKex
	// records the key exchange of every TLS handshake of the edge, its
	// requests to ControlURL included (path control_client); nil creates
	// one (edge.Edge.TLSKex returns it). ControlKexRequire restricts the
	// link to ControlURL to TLS 1.3 and the hybrid groups and sends
	// nothing while the self-test fails (it needs an https:// ControlURL
	// and an HTTPClient whose Transport is nil or an *http.Transport,
	// which is then modified: do not share it between edges);
	// TunnelKexRequire restricts the tunnel listener the same way.
	// KexSelfTest replaces tlskex.SelfTest (tests); it runs once per edge.
	TLSKex            *tlskex.Monitor
	ControlKexRequire bool
	TunnelKexRequire  bool
	KexSelfTest       func(context.Context) error
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Tune, if set, adjusts the edge.Options NewEdge built (report
	// interval, watchdog, clock) just before edge.New. Tests use it.
	Tune func(*edge.Options)
}

// Edge is an assembled edge. Run it with Run, or release it with Close if
// it is never run.
type Edge struct {
	// Edge is the data plane. Its Handler, AdminHandler, Load and Status
	// are usable directly.
	Edge *edge.Edge
	// ID is the edge ID in use: the node ID for an enrolled node.
	ID string
	// Source is the config source the edge polls.
	Source configsync.Source
	// HTTPSource is Source when it polls a remote control plane, else nil.
	HTTPSource *configsync.HTTPSource

	log       *slog.Logger
	listeners edge.Listeners

	// Node identity and its rotation (nil identity: no rotation).
	idFile  string
	baseURL string
	// client enrolls and rotates: the caller's HTTPClient, else a client
	// with a private transport (privateClient).
	client    *http.Client
	clientOpt []configsync.ClientOption
	// given is the caller's HTTPClient (EdgeConfig.HTTPClient), used only
	// by this edge's HTTP source, enrollment and rotation; closeSource
	// closes its idle connections.
	given    *http.Client
	idMu     sync.Mutex
	identity *configsync.Identity
	now      func() time.Time
	// jitter is the randomness of the retry backoffs and of the rotation
	// schedule (math/rand/v2.Int64N; tests inject a fixed one).
	jitter func(n int64) int64
	// Bounds of the rotation retry backoff (rotateBackoffMin and
	// rotateBackoffMax; replaceable in tests).
	rotateMin, rotateMax time.Duration
	// newRequestID draws rotation request IDs; nil means
	// configsync.NewRotateRequestID (tests inject their own).
	newRequestID func() (string, error)
	// gate holds the requests to the control plane back while the
	// self-test fails, with ControlKexRequire (controlkex.go); else nil.
	gate *kexGate
}

// IdentityPath returns the file the node identity is kept in:
// IdentityFile, else StateDir/IdentityFileName, else "" (none).
func (c *EdgeConfig) IdentityPath() string {
	if c.IdentityFile != "" || c.StateDir == "" {
		return c.IdentityFile
	}
	return filepath.Join(c.StateDir, IdentityFileName)
}

// NewEdge builds an edge from cfg: its config source (enrolling first when
// cfg.JoinToken is set and no identity is saved, retrying while the control
// plane cannot be reached until ctx ends), then edge.New with the
// listeners, origin policy and keys. It opens nothing (the listeners come
// from cfg) and starts no loop. On error cfg.Listeners are closed.
func NewEdge(ctx context.Context, cfg EdgeConfig) (_ *Edge, err error) {
	defer func() {
		if err != nil {
			CloseListeners(cfg.Listeners)
		}
	}()
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	n := 0
	for _, set := range []bool{cfg.Hub != nil, cfg.ControlURL != "", cfg.ConfigFile != ""} {
		if set {
			n++
		}
	}
	if n != 1 {
		return nil, errors.New("assemble: an edge needs exactly one source: Hub, ControlURL or ConfigFile")
	}
	if cfg.ControlURL == "" && (cfg.Token != "" || cfg.JoinToken != "") {
		return nil, errors.New("assemble: Token and JoinToken need ControlURL")
	}
	e := &Edge{log: log, listeners: cfg.Listeners, now: time.Now, jitter: rand.Int64N, rotateMin: rotateBackoffMin, rotateMax: rotateBackoffMax}
	kexMon, kexSelfTest, err := kexSetup(&cfg) // controlkex.go
	if err != nil {
		return nil, err
	}
	var controlKex edge.ControlKexOptions
	id := cfg.EdgeID
	clock := new(edgeClock) // the HTTP source's clock: edge.Options.Now, set after Tune
	var feed configsync.FeedSource
	switch {
	case cfg.Hub != nil:
		if id == "" {
			return nil, errors.New("assemble: EdgeID is required")
		}
		e.Source = configsync.RoundTrip(cfg.Hub.SourceFor(id))
	case cfg.ConfigFile != "":
		if id == "" {
			return nil, errors.New("assemble: EdgeID is required")
		}
		e.Source = configsync.NewFileSourceWith(configsync.FileSourceOptions{Path: cfg.ConfigFile, Poll: DefaultFilePoll, Logger: log})
	default:
		// Every request to ControlURL uses the observed client (controlkex.go).
		if controlKex, err = e.observeControl(&cfg, kexMon, kexSelfTest); err != nil {
			return nil, err
		}
		e.given = cfg.HTTPClient
		token, err := e.httpIdentity(ctx, &cfg, kexMon, log)
		if err != nil {
			return nil, err
		}
		if ident := e.Identity(); ident != nil {
			id = ident.NodeID
		}
		if id == "" {
			return nil, errors.New("assemble: EdgeID is required")
		}
		src, err := configsync.NewHTTPSource(configsync.HTTPSourceOptions{
			BaseURL:       cfg.ControlURL,
			EdgeID:        id,
			Token:         token,
			Client:        cfg.HTTPClient,
			Wait:          cfg.PollWait,
			AllowInsecure: cfg.AllowInsecure,
			Now:           clock.Now,
		})
		if err != nil {
			return nil, err
		}
		e.Source, e.HTTPSource = src, src
	}
	if f, ok := e.Source.(configsync.FeedSource); ok {
		feed = f
	}
	e.ID = id

	o := edge.Options{
		EdgeID:        id,
		Cohort:        cfg.Cohort,
		Labels:        maps.Clone(cfg.Labels),
		Logger:        log,
		Source:        e.Source,
		Feed:          feed,
		StateDir:      cfg.StateDir,
		TrustedKeys:   cfg.TrustedKeys,
		Listeners:     cfg.Listeners,
		TunnelTLS:     cfg.TunnelTLS,
		OriginRootCAs: cfg.OriginRootCAs,
		Origins:       cfg.Origins,
		AdminToken:    cfg.AdminToken,
		DNSDefense:    cfg.DNSDefense,

		MaxConns:                 cfg.MaxConns,
		MaxConnsPerIP:            cfg.MaxConnsPerIP,
		ConnLimitExempt:          cfg.ConnLimitExempt,
		ResponseWriteIdleTimeout: cfg.ResponseWriteIdleTimeout,
		HTTP2MaxStreams:          cfg.HTTP2MaxStreams,
		TunnelPreAuthMax:         cfg.TunnelPreAuthMax,
		TunnelPreAuthPerIP:       cfg.TunnelPreAuthPerIP,
		AdminTLS:                 cfg.AdminTLS,
		AdminInsecurePlaintext:   cfg.AdminInsecurePlaintext,
		WarnUnsignedConfig:       cfg.WarnUnsignedConfig,
		TLSKex:                   kexMon,
		KexSelfTest:              kexSelfTest,
		TunnelKexRequire:         cfg.TunnelKexRequire,
		ControlKex:               controlKex,
	}
	o.RequiredSigAlgs = slices.Clone(cfg.RequiredSigAlgs)
	if cfg.Tune != nil {
		cfg.Tune(&o)
		o.Listeners = cfg.Listeners // NewEdge owns them; Tune cannot swap them
	}
	clock.set(o.Now)
	ed, err := edge.New(o)
	if err != nil {
		return nil, err
	}
	e.Edge = ed
	return e, nil
}

// httpIdentity prepares the HTTP source's credentials: the shared token,
// or the node identity loaded from the identity file or obtained by
// enrolling (which may hand cfg.Listeners.Admin over: enroll). It returns
// the bearer token to poll with.
func (e *Edge) httpIdentity(ctx context.Context, cfg *EdgeConfig, mon *tlskex.Monitor, log *slog.Logger) (string, error) {
	if cfg.Token != "" && cfg.JoinToken != "" {
		return "", errors.New("assemble: Token (shared-token mode) and JoinToken (enrollment) exclude each other")
	}
	if cfg.Token != "" {
		return cfg.Token, nil
	}
	e.idFile = cfg.IdentityPath()
	e.baseURL, e.client = cfg.ControlURL, cfg.HTTPClient
	if e.client == nil {
		e.client = privateClient()
	}
	if cfg.AllowInsecure {
		e.clientOpt = append(e.clientOpt, configsync.AllowInsecureHTTP())
	}
	if e.idFile == "" {
		if cfg.JoinToken != "" {
			return "", errors.New("assemble: enrollment needs IdentityFile or StateDir to keep the identity")
		}
		return "", nil // no credentials: an unauthenticated control plane (tests)
	}
	ident, err := configsync.LoadIdentity(e.idFile)
	switch {
	case err == nil:
		log.Info("node identity loaded", "node_id", ident.NodeID, "expires", ident.ExpiresAt, "file", e.idFile)
		if cfg.JoinToken != "" {
			log.Info("a node identity is saved; the join token is not used", "file", e.idFile)
		}
	case errors.Is(err, fs.ErrNotExist) && cfg.JoinToken != "":
		ident, err = e.enroll(ctx, cfg, mon, log)
		if err != nil {
			return "", err
		}
	case errors.Is(err, fs.ErrNotExist):
		return "", fmt.Errorf("assemble: no node identity in %s: enroll with a join token or use a shared edge token", e.idFile)
	default:
		return "", err
	}
	e.identity = ident
	return ident.Token, nil
}

// enroll exchanges the join token for an identity and saves it. Transport
// failures, 429 and 5xx answers are retried with backoff until ctx ends
// (the error then wraps ctx.Err()); any other error is final: a refusal,
// but also a configuration error such as a bad ControlURL or an oversized
// join token, which no retry can fix; with ControlKexRequire, a failing
// self-test, checked before anything is served. Meanwhile the admin
// listener, if any, serves the enrollment status (controlkex_enroll.go: /readyz 503
// with the reason, alarms, metrics), and each failed attempt is logged
// with its class (rate-limited); cfg.Listeners.Admin is then the edge's
// view of the listener, handed over when enroll returns.
func (e *Edge) enroll(ctx context.Context, cfg *EdgeConfig, mon *tlskex.Monitor, log *slog.Logger) (_ *configsync.Identity, err error) {
	if err := os.MkdirAll(filepath.Dir(e.idFile), 0o700); err != nil {
		return nil, fmt.Errorf("assemble: identity directory: %w", err)
	}
	labels := maps.Clone(cfg.Labels)
	req := configsync.EnrollRequest{
		JoinToken: cfg.JoinToken,
		Name:      cfg.EdgeID,
		Region:    takeLabel(labels, "region"),
		Provider:  takeLabel(labels, "provider"),
		Cell:      takeLabel(labels, "cell"),
		Addrs:     cfg.Addrs,
		Version:   cfg.Version,
	}
	if len(labels) > 0 {
		req.Labels = labels
	}
	// ControlKexRequire: the self-test first, so that a failing one stays
	// final before anything is served (no status server, no attempt).
	if e.gate != nil {
		if err := e.gate.check(ctx); err != nil {
			return nil, fmt.Errorf("assemble: enrollment failed: %w", err)
		}
	}
	st := e.startEnrollStatus(cfg, mon, log) // controlkex_enroll.go
	defer func() { st.stop(err == nil) }()
	for attempt := 0; ; attempt++ {
		st.attempt()
		actx, cancel := context.WithTimeout(ctx, enrollAttemptTimeout)
		ident, err := configsync.Enroll(actx, e.client, e.baseURL, req, e.clientOpt...)
		cancel()
		if err == nil {
			if err := configsync.SaveIdentity(e.idFile, ident); err != nil {
				return nil, fmt.Errorf("assemble: enrolled as node %s but cannot save the identity (re-provision it with POST /api/v1/nodes/%s/rotate_token): %w",
					ident.NodeID, ident.NodeID, err)
			}
			log.Info("enrolled", "node_id", ident.NodeID, "name", req.Name, "expires", ident.ExpiresAt, "file", e.idFile)
			return ident, nil
		}
		if !retryable(err) {
			return nil, fmt.Errorf("assemble: enrollment failed: %w", err)
		}
		if ctx.Err() != nil { // stopped (SIGTERM) during the attempt
			return nil, fmt.Errorf("assemble: enrollment: %w", ctx.Err())
		}
		d := configsync.Backoff(attempt+1, enrollBackoffMin, enrollBackoffMax, e.jitter)
		class := enrollErrorClass(err, cfg.ControlKexRequire)
		if logIt, unlogged := st.failed(err, class, e.now().Add(d)); logIt {
			attrs := []any{"err", err, "class", class, "attempt", attempt + 1, "in", d}
			if unlogged > 0 {
				attrs = append(attrs, "unlogged_failures", unlogged)
			}
			if class == enrollKexRefused {
				attrs = append(attrs, "alarm", edge.AlarmControlKexRefused,
					"hint", "the control plane, or a TLS proxy in front of it, refused the post-quantum hybrid key exchange that -control-kex require insists on")
			}
			log.Warn("enrollment failed; retrying", attrs...)
		}
		if !sleepCtx(ctx, d) {
			return nil, fmt.Errorf("assemble: enrollment: %w", ctx.Err())
		}
	}
}

// takeLabel removes and returns labels[k].
func takeLabel(labels map[string]string, k string) string {
	v := labels[k]
	delete(labels, k)
	return v
}

// retryable reports whether an enrollment error may succeed later: a
// transport failure (no answer, or an answer cut off), 429 or a 5xx
// answer. Every other error is final: a refusal (any other status), or an
// error configsync reports before sending anything (a base URL without a
// host, an unsupported scheme, plain http to a non-loopback host without
// AllowInsecure, an oversized join token) or about the answer (not an
// identity).
func retryable(err error) bool {
	if errors.Is(err, errControlKexGated) { // controlkex.go: the self-test will not pass later
		return false
	}
	var se *configsync.StatusError
	if errors.As(err, &se) {
		return se.StatusCode == http.StatusTooManyRequests || se.StatusCode >= 500
	}
	var ue *url.Error
	var ne net.Error
	return errors.As(err, &ue) || errors.As(err, &ne) || errors.Is(err, io.ErrUnexpectedEOF)
}

// rotationRefused reports whether a rotation error means that the control
// plane refused the node token (401): no retry can help, the node must be
// re-provisioned. The control plane answers every refused rotation with
// 401, so any other failure (transport, 429, 5xx, another status from an
// intermediary or a version skew, a malformed answer) may pass and is
// retried.
func rotationRefused(err error) bool {
	var se *configsync.StatusError
	return errors.As(err, &se) && se.StatusCode == http.StatusUnauthorized
}

// Identity returns the current node identity (after rotations), or nil
// when the edge is not an enrolled node. A rotated identity is reported
// only once it is saved; while a rotation is pending, the identity carries
// its request ID (RotateRequestID). The result must not be modified.
func (e *Edge) Identity() *configsync.Identity {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	return e.identity
}

// Run serves until ctx ends (edge.Edge.Run: listeners, config sync,
// reports, watchdog; bounded graceful shutdown) and, for an enrolled node,
// rotates the node token at half-life (Identity.RotateAfter, spread by
// rotateSpread): the new identity is saved and handed to the HTTP source.
// Once the edge stopped, its idle connections to the control plane are
// closed (closeSource). It returns nil after ctx ended, or the error that
// stopped the edge. Run may be called once.
func (e *Edge) Run(ctx context.Context) error {
	rctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	if e.Identity() != nil && e.HTTPSource != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.rotateLoop(rctx)
		}()
	}
	err := e.Edge.Run(ctx)
	cancel()
	wg.Wait()
	e.closeSource()
	return err
}

// Close releases an edge that is not running: its runtimes, listeners and
// idle connections to the control plane (closeSource). Run releases them
// itself.
func (e *Edge) Close() error {
	CloseListeners(e.listeners)
	err := e.Edge.Close()
	e.closeSource()
	return err
}

// closeSource closes the edge's idle connections to the control plane:
// those of the HTTP source's own transport (configsync.HTTPSource.Close),
// of the client that enrolls and rotates, and of the caller's HTTPClient
// (with a private CA, cmd/platform builds one per edge), which the HTTP
// source uses instead of a transport of its own. A client with a nil
// Transport uses http.DefaultTransport, which the whole process shares:
// it is left alone.
func (e *Edge) closeSource() {
	if e.HTTPSource != nil {
		_ = e.HTTPSource.Close()
	}
	for _, c := range []*http.Client{e.given, e.client} {
		if c != nil && c.Transport != nil {
			c.CloseIdleConnections()
		}
	}
}

// privateClient returns a client with a transport of its own, with
// http.DefaultTransport's settings (proxy from the environment, dial and
// TLS-handshake timeouts, HTTP/2), for enrollment and rotation when the
// caller gave no HTTPClient: closeSource can then close its idle
// connections without touching anyone else's.
func privateClient() *http.Client {
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		return &http.Client{Transport: dt.Clone()}
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}}
}

// rotateLoop rotates the node token at each identity's RotateAfter, spread
// by up to rotateSpread of the time left after it, until ctx ends. A
// refused token (401) ends the loop: the node must be re-provisioned.
// Every other failure is retried with jittered backoff (configsync.Backoff,
// bounds 30s to 30m). The edge keeps serving either way (an expired
// identity blocks only config fetch and reporting).
//
// Before it sends a rotation the loop saves the identity with a fresh
// request ID (Identity.RotateRequestID, beginRotation), so that a retry,
// after a lost answer or a restart, presents the same ID: the control
// plane answers a retry with the previous token only with the rotation's
// request ID. Until the new identity is saved the edge keeps using the
// previous token, which works until the new one is first used (within the
// control plane's rotate grace): an identity that cannot be saved is
// retried with backoff, and the retry answers the same identity.
func (e *Edge) rotateLoop(ctx context.Context) {
	attempt := 0
	for {
		cur := e.Identity()
		wait := e.rotateWait(cur)
		if attempt > 0 {
			wait = configsync.Backoff(attempt, e.rotateMin, e.rotateMax, e.jitter)
		}
		if !sleepCtx(ctx, wait) {
			return
		}
		cur, err := e.beginRotation(cur)
		if err != nil {
			attempt++
			e.log.Error("node token rotation not sent: its request ID cannot be saved with the identity; retrying",
				"node_id", cur.NodeID, "expires", cur.ExpiresAt, "file", e.idFile, "err", err)
			continue
		}
		actx, cancel := context.WithTimeout(ctx, enrollAttemptTimeout)
		next, err := configsync.Rotate(actx, e.client, e.baseURL, *cur, e.clientOpt...)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if rotationRefused(err) {
				e.log.Error("node token rotation refused; the edge keeps serving but cannot fetch configs once the token expires: "+
					"re-provision with POST /api/v1/nodes/{id}/rotate_token and save the identity",
					"node_id", cur.NodeID, "expires", cur.ExpiresAt, "err", err)
				return
			}
			attempt++
			e.log.Warn("node token rotation failed; retrying", "node_id", cur.NodeID, "expires", cur.ExpiresAt, "err", err)
			continue
		}
		// Save first, so that Identity() only ever reports what a restart
		// would load. If saving fails, keep the previous token (it works
		// until the new one is used) and its request ID, and retry: the
		// retry answers this same identity.
		if err := configsync.SaveIdentity(e.idFile, next); err != nil {
			attempt++
			e.log.Error("node token rotated but the new identity cannot be saved; keeping the previous token and retrying "+
				"(it works until the control plane's rotate grace ends)", "node_id", next.NodeID, "file", e.idFile, "err", err)
			continue
		}
		attempt = 0
		e.HTTPSource.SetToken(next.Token)
		e.idMu.Lock()
		e.identity = next
		e.idMu.Unlock()
		e.log.Info("node token rotated", "node_id", next.NodeID, "expires", next.ExpiresAt)
	}
}

// beginRotation returns cur with a rotation request ID, saved: cur itself
// when it has one already (a rotation was sent, perhaps before a restart,
// and its answer not saved), else cur with a fresh one, saved to the
// identity file before anything is sent and then made current. On error
// it returns cur unchanged and nothing must be sent.
func (e *Edge) beginRotation(cur *configsync.Identity) (*configsync.Identity, error) {
	if cur.RotateRequestID != "" {
		return cur, nil
	}
	newID := e.newRequestID
	if newID == nil {
		newID = configsync.NewRotateRequestID
	}
	rid, err := newID()
	if err != nil {
		return cur, err
	}
	pending := *cur
	pending.RotateRequestID = rid
	if err := configsync.SaveIdentity(e.idFile, &pending); err != nil {
		return cur, err
	}
	e.idMu.Lock()
	e.identity = &pending
	e.idMu.Unlock()
	return &pending, nil
}

// rotateSpread is the share of an identity's time between RotateAfter
// and ExpiresAt over which its rotation is spread at random: nodes
// enrolled (or rotated) together would otherwise rotate together at every
// half-life, for good. A tenth leaves 90% of the second half of the
// lifetime for retries.
const rotateSpread = 10

// rotateWait returns how long to wait before rotating id: until its
// RotateAfter plus a random part of (ExpiresAt - RotateAfter)/rotateSpread,
// or at once if RotateAfter has passed (no spread: the token is due) or a
// rotation is pending (RotateRequestID: one was sent, perhaps before a
// restart, and its answer was not saved; the previous token works only
// for the control plane's rotate grace).
func (e *Edge) rotateWait(id *configsync.Identity) time.Duration {
	if id.RotateRequestID != "" {
		return 0
	}
	at := id.RotateAfter()
	wait := at.Sub(e.now())
	if wait <= 0 {
		return 0
	}
	if spread := int64(id.ExpiresAt.Sub(at) / rotateSpread); spread > 0 && e.jitter != nil {
		wait += time.Duration(min(max(e.jitter(spread), 0), spread-1))
	}
	return wait
}

// sleepCtx waits d (nothing for d <= 0) and reports whether ctx is still
// live.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// DefaultEdgeID returns the default edge ID (and node name, which must be
// a single lowercase DNS label) for host name h: its first label,
// lowercased.
func DefaultEdgeID(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

// edgeClock is the clock of an edge's HTTP source
// (configsync.HTTPSourceOptions.Now): edge.Options.Now as NewEdge passes it
// to edge.New, after Tune, so that the source stamps its requests with the
// clock the edge writes its telemetry summaries and contact checks on. The
// control plane then measures a skewed edge's offset from those stamps and
// files its traffic on its own clock. The source is built before Tune
// runs, so the clock is set afterwards, before the edge runs; until then,
// and when Options.Now is nil (edge.New's default), it reads time.Now.
type edgeClock struct {
	now atomic.Pointer[func() time.Time]
}

// set makes now the clock; nil keeps time.Now.
func (c *edgeClock) set(now func() time.Time) {
	if now != nil {
		c.now.Store(&now)
	}
}

// Now reads the clock.
func (c *edgeClock) Now() time.Time {
	if f := c.now.Load(); f != nil {
		return (*f)()
	}
	return time.Now()
}
