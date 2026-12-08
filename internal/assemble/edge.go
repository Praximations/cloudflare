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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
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
	idFile    string
	baseURL   string
	client    *http.Client
	clientOpt []configsync.ClientOption
	idMu      sync.Mutex
	identity  *configsync.Identity
	now       func() time.Time
	// Bounds of the rotation retry backoff (rotateBackoffMin and
	// rotateBackoffMax; replaceable in tests).
	rotateMin, rotateMax time.Duration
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
	e := &Edge{log: log, listeners: cfg.Listeners, now: time.Now, rotateMin: rotateBackoffMin, rotateMax: rotateBackoffMax}
	id := cfg.EdgeID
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
		e.Source = configsync.NewFileSource(cfg.ConfigFile, DefaultFilePoll)
	default:
		token, err := e.httpIdentity(ctx, cfg, log)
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
	}
	if cfg.Tune != nil {
		cfg.Tune(&o)
		o.Listeners = cfg.Listeners // NewEdge owns them; Tune cannot swap them
	}
	ed, err := edge.New(o)
	if err != nil {
		return nil, err
	}
	e.Edge = ed
	return e, nil
}

// httpIdentity prepares the HTTP source's credentials: the shared token,
// or the node identity loaded from the identity file or obtained by
// enrolling. It returns the bearer token to poll with.
func (e *Edge) httpIdentity(ctx context.Context, cfg EdgeConfig, log *slog.Logger) (string, error) {
	if cfg.Token != "" && cfg.JoinToken != "" {
		return "", errors.New("assemble: Token (shared-token mode) and JoinToken (enrollment) exclude each other")
	}
	if cfg.Token != "" {
		return cfg.Token, nil
	}
	e.idFile = cfg.IdentityPath()
	e.baseURL, e.client = cfg.ControlURL, cfg.HTTPClient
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
		ident, err = e.enroll(ctx, cfg, log)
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
// join token, which no retry can fix.
func (e *Edge) enroll(ctx context.Context, cfg EdgeConfig, log *slog.Logger) (*configsync.Identity, error) {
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
	for attempt := 0; ; attempt++ {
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
		d := backoff(attempt, enrollBackoffMin, enrollBackoffMax)
		log.Warn("enrollment failed; retrying", "err", err, "in", d)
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
// only after the attempt to save it. The result must not be modified.
func (e *Edge) Identity() *configsync.Identity {
	e.idMu.Lock()
	defer e.idMu.Unlock()
	return e.identity
}

// Run serves until ctx ends (edge.Edge.Run: listeners, config sync,
// reports, watchdog; bounded graceful shutdown) and, for an enrolled node,
// rotates the node token at half-life (Identity.RotateAfter): the new
// identity is saved and handed to the HTTP source. It returns nil after
// ctx ended, or the error that stopped the edge. Run may be called once.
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
	return err
}

// Close releases an edge that is not running: its runtimes and listeners.
// Run releases both itself.
func (e *Edge) Close() error {
	CloseListeners(e.listeners)
	return e.Edge.Close()
}

// rotateLoop rotates the node token at each identity's RotateAfter until
// ctx ends. A refused token (401) ends the loop: the node must be
// re-provisioned. Every other failure is retried with backoff (30s to
// 30m). The edge keeps serving either way (an expired identity blocks only
// config fetch and reporting).
func (e *Edge) rotateLoop(ctx context.Context) {
	attempt := 0
	for {
		cur := e.Identity()
		wait := cur.RotateAfter().Sub(e.now())
		if attempt > 0 {
			wait = backoff(attempt-1, e.rotateMin, e.rotateMax)
		}
		if !sleepCtx(ctx, wait) {
			return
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
		attempt = 0
		// Save first, so that Identity() only ever reports what a restart
		// would load. The old token is invalid now: use the new one in
		// memory even if saving it fails, and say loudly what a restart
		// would lose.
		saveErr := configsync.SaveIdentity(e.idFile, next)
		e.HTTPSource.SetToken(next.Token)
		e.idMu.Lock()
		e.identity = next
		e.idMu.Unlock()
		if saveErr != nil {
			e.log.Error("node token rotated but the identity cannot be saved; after a restart this edge cannot authenticate "+
				"(re-provision with POST /api/v1/nodes/{id}/rotate_token)", "node_id", next.NodeID, "file", e.idFile, "err", saveErr)
		} else {
			e.log.Info("node token rotated", "node_id", next.NodeID, "expires", next.ExpiresAt)
		}
	}
}

// backoff returns the jittered delay before retry attempt (0-based):
// exponential from lo, capped at hi, jittered within [d/2, d).
func backoff(attempt int, lo, hi time.Duration) time.Duration {
	d := lo
	for i := 0; i < attempt && d < hi; i++ {
		d *= 2
	}
	d = min(d, hi)
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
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
