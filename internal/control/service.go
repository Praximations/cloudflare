// Package control implements the control plane's application services: the
// zone, record, route, pool and certificate operations behind the REST API,
// and the background loops that publish compiled configs, check zone
// delegation and issue certificates.
//
// Every write runs inside one serializable store transaction that checks
// per-object validity, cross-object rules and a dry-run compile before it
// commits, so every committed revision is known to compile (ARCHITECTURE.md
// §1, "Validate in depth").
package control

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/compile"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/fleet"
	"github.com/Praximations/cloudflare/internal/model"
	"github.com/Praximations/cloudflare/internal/rollout"
	"github.com/Praximations/cloudflare/internal/store"
)

// Errors returned by Service besides store.ErrNotFound, store.ErrExists,
// store.ErrConflict and *model.ValidationError. They may be wrapped; test
// with errors.Is.
var (
	// ErrInUse means the object is still referenced (HTTP 409).
	ErrInUse = errors.New("in use")
	// ErrForbidden means the operation is not allowed in this deployment
	// (HTTP 403).
	ErrForbidden = errors.New("forbidden")
)

// DelegationChecker returns the nameservers the parent zone delegates zone
// to (lowercase, without trailing dots). zone is canonical.
type DelegationChecker func(ctx context.Context, zone string) (nameservers []string, err error)

// Options configures a Service.
type Options struct {
	// Store holds desired state. Required.
	Store store.Store
	// Hub receives every compiled config. Required.
	Hub *configsync.Hub
	// Platform holds platform-wide parameters copied into every config.
	Platform compile.Platform
	// DefaultIssuer is the certificate issuer of zones whose settings name
	// none: "devca" (the default) or "acme".
	DefaultIssuer string
	// DevMode enables ForceActivate.
	DevMode bool
	// CheckDelegation looks up a zone's delegation. nil disables the
	// activation checker.
	CheckDelegation DelegationChecker
	// CertLoopInterval is how often the certificate manager looks for work
	// when not nudged. Default 30s.
	CertLoopInterval time.Duration
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Now is the clock. Default time.Now.
	Now func() time.Time

	// NodeTokenTTL is the lifetime of node tokens issued at enrollment and
	// rotation. Default 30 days.
	NodeTokenTTL time.Duration
	// NodeTokenRotateGrace is how long the token a node rotated away from
	// keeps working, unless the new token is used first (which ends it at
	// once), so that an edge that lost the rotation's answer can retry and
	// get the same new token (fleet_rotation.go). Never past the previous
	// token's own expiry. Default 24h.
	NodeTokenRotateGrace time.Duration
	// FeedInterval is how often the fleet loop recomputes the health feed.
	// Default 5s.
	FeedInterval time.Duration
	// Planner enables scaling plan dry runs (FleetPlan). nil disables them.
	Planner *fleet.PlannerConfig

	// MaxClockSkew bounds how far an edge's clock may run ahead of the
	// control plane's: cache purges are stamped this far in the future
	// (purge.go). Default 2s.
	MaxClockSkew time.Duration
	// MaxConfigBytes is the largest encoded config the publisher hands to
	// the Hub; a larger one is not published (ConfigStatus.LastError) and
	// edges keep their config. Default half of edgeconfig.MaxEncodedSize
	// (the most an edge decodes), which it may not exceed.
	MaxConfigBytes int64

	// ---- staged rollout and signing (rollout.go, signing.go) ----

	// RolloutLane is the lane revisions roll out in: rollout.LaneNormal
	// (the default: canary, 10%, 50%, 100%, baking at each stage),
	// LaneEmergency or LaneImmediate (the default in DevMode: every edge at
	// once). A change of cache purges only takes the emergency lane unless
	// the lane is immediate. Staging is enforced only when the Hub's
	// HubOptions.Target calls RolloutTarget (fleet.go).
	RolloutLane rollout.Lane
	// RolloutLimits are the diff-magnitude guard's thresholds; zero fields
	// take rollout.DefaultLimits.
	RolloutLimits rollout.Limits
	// RolloutPlans overrides the stages of a lane (e.g. short bakes in tests
	// and the incident-replay harness); RolloutGate overrides the health
	// gate. Zero values take internal/rollout's defaults.
	RolloutPlans map[rollout.Lane][]rollout.Stage
	RolloutGate  rollout.GateOptions
	// RolloutTick is how often the rollout loop feeds the live edges'
	// statuses to the controller. Default 2s.
	RolloutTick time.Duration
	// RolloutStateFile, if set, is where the stable revision, its config
	// and a sticky halt are saved (mode 0600; keep it next to the store
	// file), so that a restarted control plane resumes from the stable
	// revision instead of sending its next revision to every edge at once.
	// Its directory must exist. A file is used only if its config verifies
	// with SigningKeys (an unsigned file is refused once keys are set) and
	// is of the store's epoch. Edges keep their config while the restarted
	// control plane waits one report round (RolloutSeedWait): the file is
	// then trusted unless most reporting edges run a newer revision (a
	// stale file, e.g. restored from a backup or left behind by a failed
	// write; a write that fails removes the file and is retried). Without a
	// usable file the stable revision is decided from the edges' reports:
	// a revision every reporting edge runs is stable; with mixed revisions
	// the newest is not trusted (it may be a canary) and the stable one is
	// the one most of the others run, while the stable content is unknown,
	// so the next change is held for approval. When the reports cannot
	// tell (some edges run nothing and the others another store's
	// revision, e.g. a first deployment) the latest revision is held as a
	// seed hold until an operator approves it (RolloutState.SeedHold,
	// ApproveRollout with the latest revision); it then completes at once.
	// After a store reset (every reporting edge runs another epoch) the
	// first revision completes at once. If the file or an edge names a
	// revision beyond the store's latest (the store was restored from a
	// backup), it skips those numbers, and what it holds rolls out as a
	// change (rollout_renumber.go).
	RolloutStateFile string
	// RolloutSeedWait is the length of that report round after a start.
	// If no edge has reported by its end, the rollout waits for the first
	// report and then one more RolloutSeedWait, so that the first edges to
	// reconnect alone do not decide. Default 30s, at most 10m. Not used
	// with LaneImmediate. No stage starts before the round is over, and
	// every stage starts from the edges live at that moment, whichever
	// reconnected first: the canary stage targets the live edges of the
	// canary cohort or, if none of them has reported yet, the first live
	// edge by rollout order until one does. Set it to at least the edges'
	// report interval plus their reconnect backoff, so that the canary is
	// back before the first stage starts.
	RolloutSeedWait time.Duration

	// SigningKeys sign every published config (edgeconfig.Sign over the
	// epoch, revision and final digest), each key adding one signature; nil
	// or empty publishes unsigned configs (dev). At most
	// edgeconfig.MaxSignatures keys. Keys never appear in logs, errors or
	// API output; only their KeyID does (RolloutState.SigningKeys).
	//
	// Key rotation is make-before-break, because edges accept a config
	// signed by any key they trust and ignore signatures by keys they do
	// not know:
	//  1. Restart the control plane with SigningKeys [old, new]. Every
	//     config published from then on carries both signatures, and the
	//     saved stable config (RolloutStateFile) is re-signed with both and
	//     rewritten at the restart. Edges that already run the stable
	//     revision keep their copy, signed by the old key only.
	//  2. Add the new public key to every edge's trusted keys.
	//  3. Wait until RolloutState.KeysSince (the first revision compiled
	//     with both keys) is not 0, the stable revision is at least
	//     KeysSince and every edge has applied a revision of at least
	//     KeysSince (GET /config/rollout); make a change to the
	//     configuration if no new revision was published since step 1.
	//     Only then remove the old public key from the edges: an edge's
	//     config or on-disk last-known-good config signed only by the old
	//     key would be refused.
	//  4. Restart the control plane with SigningKeys [new]. Do not skip
	//     step 1: a state file signed only by a key the control plane no
	//     longer has is refused at the start (the restart then decides the
	//     stable revision from the edges' reports).
	SigningKeys []ed25519.PrivateKey
	// Signers are more signing keys, of any registered algorithm: an
	// ML-DSA-65 key (edgeconfig.NewMLDSA65Signer) makes every config
	// dual-signed, ed25519 and ML-DSA-65 (signing.go). They sign after
	// SigningKeys; the limit of edgeconfig.MaxSignatures counts both, and
	// no key may repeat. Adding an algorithm is dual-sign (here), then
	// trust (edges' -trusted-key-file), then require (-require-sig-alg)
	// once every edge reports sig_alg_requirable:<alg>. A saved state file
	// (RolloutStateFile) without a valid signature of every signing
	// algorithm is not used at a restart, so the restart that adds an
	// algorithm decides the stable revision from the edges' reports: make
	// it while the rollout is complete.
	Signers []edgeconfig.Signer

	// ---- network analytics (analytics.go) ----

	// AnalyticsInterval is how often the analytics collector folds the
	// edges' telemetry summaries into the rolling window. Default 5s, at
	// most 15s; negative disables the collector: analytics queries then
	// fail with ErrNotConfigured (the API answers 404 not_configured), so
	// no figures read as zero traffic. The Hub keeps the summaries a pass has not read, at most
	// four per edge besides its newest and 32 MiB over all edges
	// (configsync.Hub.SummariesSince), so keep it below four of the edges'
	// report intervals (edge Options.ReportInterval, default 15s): a
	// summary the Hub dropped before a pass read it is lost (counted in
	// the ingestion's hub_evicted and gaps; its minutes are partial).
	AnalyticsInterval time.Duration
	// AnalyticsWindow is how much of it is kept, in 1-minute buckets: whole
	// minutes, default 60m, at most 3h.
	AnalyticsWindow time.Duration

	// EdgeOrigins mirrors the edges' origin dial policy, so that pool
	// origins are judged at save time as the edges will judge them
	// (origins.go): an IP literal no edge will ever dial is refused, one
	// they refuse by default is saved with a warning (PoolWarnings). The
	// zero value is the edges' production default.
	EdgeOrigins EdgeOriginPolicy

	// Crypto holds facts about the control plane's keys that only the
	// composition root knows (API listener certificate, ACME account key,
	// shared edge token, audit log), for the crypto report
	// (cryptoreport.go). It holds public material only and never changes
	// a published config. The zero value omits the items that need it.
	Crypto CryptoFacts

	// ---- platform secret rotation (secret_rotation.go) ----

	// SecretRotationTick is how often the rotation loop checks whether a
	// rotation's phase can advance. Default 5s.
	SecretRotationTick time.Duration
	// SecretRotationStallAfter is how long a phase may wait before the
	// alarm platform_secret_rotation_stalled is raised (ConfigStatus
	// warning, one WARN log line, stalled in the status). Default 1h.
	SecretRotationStallAfter time.Duration
	// SecretRotationRetireGrace is how long the previous secret's keys stay
	// accepted after phase sign settled. Default 37m: the clearance TTL
	// (30m) plus the challenge TTL (5m) plus 2m of clock allowance; less
	// re-challenges visitors whose clearance is still valid. For tests.
	SecretRotationRetireGrace time.Duration
	// SecretRotationSettleHold is how long the revision of a phase must
	// have run on every live edge before the phase counts as settled. An
	// edge that falls back to an older config starts it over. Default 90s:
	// the edges' watchdog window (60s), in which they can still revert the
	// revision, and time to report that; negative: none. For tests.
	SecretRotationSettleHold time.Duration
}

// Defaults and limits.
const (
	defaultIssuer           = "devca"
	defaultCertLoopInterval = 30 * time.Second
	defaultActivationTick   = 30 * time.Second
	// maxLastErrorLen bounds error texts stored on objects.
	maxLastErrorLen = 1024
)

// Service implements the control-plane operations. It is safe for
// concurrent use. Background work runs only while Run is running.
type Service struct {
	store           store.Store
	hub             *configsync.Hub
	platform        compile.Platform // defaults applied
	defaultIssuer   string
	devMode         bool
	checkDelegation DelegationChecker
	certInterval    time.Duration
	activationTick  time.Duration // replaceable in tests
	log             *slog.Logger
	now             func() time.Time

	running   atomic.Bool
	certNudge chan struct{} // capacity 1: wakes the certificate manager

	mu         sync.Mutex
	issuers    map[string]certs.Issuer
	publishErr string // last publisher error, "" after a successful publish
	// platformPending: the published config waits for a write to take this
	// process's flags (platform_pending.go).
	platformPending platformPending
	inFlight        map[string]bool      // certificate IDs being issued
	lastChecked     map[string]time.Time // zone ID -> time of the last delegation check

	fleet *fleetState // node registry, auth index and health feed (fleet.go)

	secret platformSecret // challenge-key derivation secret (secret.go)

	limits featureLimits // purge clock skew and budget, publish size limit (purge.go)

	rollout *rolloutManager // staged rollout controller and its state (rollout.go)
	signer  signer          // config signing keys (signing.go)

	analytics *analytics // rolling network analytics window (analytics.go)

	origins originPolicy // the edges' origin dial policy, for pool saves (origins.go)

	crypto *cryptoState // Options.Crypto and the crypto report's cache (cryptoreport.go)

	secrets *secretState // platform secret rotation loop state (secret_rotation.go)
}

// New validates o and returns a Service.
func New(o Options) (*Service, error) {
	if o.Store == nil {
		return nil, errors.New("control: Options.Store is required")
	}
	if o.Hub == nil {
		return nil, errors.New("control: Options.Hub is required")
	}
	p := o.Platform.WithDefaults()
	if err := checkPlatform(p); err != nil {
		return nil, err
	}
	switch o.DefaultIssuer {
	case "":
		o.DefaultIssuer = defaultIssuer
	case "devca", "acme":
	default:
		return nil, fmt.Errorf("control: DefaultIssuer must be \"devca\" or \"acme\", not %q", o.DefaultIssuer)
	}
	if o.CertLoopInterval <= 0 {
		o.CertLoopInterval = defaultCertLoopInterval
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	clock := o.Now
	if clock == nil {
		clock = time.Now
	}
	fl, err := newFleetState(o)
	if err != nil {
		return nil, err
	}
	limits, err := newFeatureLimits(o)
	if err != nil {
		return nil, err
	}
	ro, err := newRolloutManager(o, clock)
	if err != nil {
		return nil, err
	}
	if o.RolloutStateFile != "" {
		if fi, err := os.Stat(filepath.Dir(o.RolloutStateFile)); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("control: the directory of RolloutStateFile %q does not exist", o.RolloutStateFile)
		}
	}
	sign, err := newSigner(o.SigningKeys, o.Signers...)
	if err != nil {
		return nil, err
	}
	an, err := newAnalytics(o)
	if err != nil {
		return nil, err
	}
	origins, err := newOriginPolicy(o.EdgeOrigins)
	if err != nil {
		return nil, err
	}
	svc := &Service{
		store:           o.Store,
		hub:             o.Hub,
		platform:        p,
		defaultIssuer:   o.DefaultIssuer,
		devMode:         o.DevMode,
		checkDelegation: o.CheckDelegation,
		certInterval:    o.CertLoopInterval,
		activationTick:  defaultActivationTick,
		log:             o.Logger.With("component", "control"),
		now:             func() time.Time { return clock().UTC() },
		certNudge:       make(chan struct{}, 1),
		issuers:         make(map[string]certs.Issuer),
		inFlight:        make(map[string]bool),
		lastChecked:     make(map[string]time.Time),
		fleet:           fl,
		limits:          limits,
		rollout:         ro,
		signer:          sign,
		analytics:       an,
		origins:         origins,
		crypto:          newCryptoState(o.Crypto),
		secrets:         newSecretState(o),
	}
	ro.startRev = uint64(o.Store.Rev()) // before anything here writes
	o.Hub.PublishedBefore(o.Store.Epoch(), ro.startRev)
	// Share the lists and pools an earlier version stored with the zones
	// that use them, before anything is served (sharing.go).
	if err := svc.shareStoredObjects(context.Background()); err != nil {
		return nil, err
	}
	return svc, nil
}

// checkPlatform rejects platform parameters that could never compile.
func checkPlatform(p compile.Platform) error {
	if p.Zone != "" {
		if _, err := model.NormalizeName(p.Zone, model.NameOptions{}); err != nil {
			return fmt.Errorf("control: platform zone %q: %w", p.Zone, err)
		}
	}
	for _, ns := range p.Nameservers {
		if _, err := model.NormalizeName(ns.Host, model.NameOptions{MinLabels: 2}); err != nil {
			return fmt.Errorf("control: platform nameserver %q: %w", ns.Host, err)
		}
	}
	if _, err := compile.Compile(&compile.Input{Platform: p}); err != nil {
		return fmt.Errorf("control: invalid platform parameters: %w", err)
	}
	return nil
}

// RegisterIssuer makes i available under i.Name(), replacing any issuer of
// the same name. A nil issuer is ignored.
func (s *Service) RegisterIssuer(i certs.Issuer) {
	if i == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.issuers[i.Name()] = i
}

// issuer returns the registered issuer called name, or nil.
func (s *Service) issuer(name string) certs.Issuer {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.issuers[name]
}

// Run runs the background loops: the publisher (which restores the stable
// rollout revision and publishes once at start), the rollout loop
// (rollout.go), the certificate manager, the fleet loop (health feed), the
// analytics collector (analytics.go) and, if a DelegationChecker is
// configured, the activation checker. It blocks until
// ctx is done, waits for the loops to stop and returns nil. Run may not be
// called concurrently.
func (s *Service) Run(ctx context.Context) error {
	if !s.running.CompareAndSwap(false, true) {
		return errors.New("control: Run is already running")
	}
	defer s.running.Store(false)

	var wg sync.WaitGroup
	start := func(loop func(context.Context)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loop(ctx)
		}()
	}
	// Create the platform secret before the first publish (secret.go);
	// on failure the publisher retries and reports the error.
	if _, err := s.platformSecret(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("platform secret unavailable", "err", err)
	}
	start(s.runPublisher)
	start(s.runRollout)
	start(s.runCertManager)
	start(s.runFleet)
	start(s.runAnalytics)
	if s.checkDelegation != nil {
		start(s.runActivation)
	}
	s.markSecretsStarted()
	start(s.runSecrets)     // secret_rotation.go
	start(s.runACMEAccount) // secret_acme.go
	<-ctx.Done()
	wg.Wait()
	return nil
}

// ---- shared transaction helpers ---------------------------------------------

// getZone loads zone id.
func getZone(tx store.Tx, id string) (*model.Zone, error) {
	return store.Get[*model.Zone](tx, model.KindZone, id)
}

// touchZone records that content compiled into z changed in tx: it sets
// ContentRev (the SOA serial) to the transaction's revision and writes z.
// Call it once per zone per transaction, after the zone's other writes.
func touchZone(tx store.Tx, z *model.Zone) error {
	z.ContentRev = tx.Rev()
	return store.Update(tx, model.KindZone, z)
}

// checkVersion implements If-Match semantics: want 0 matches anything.
func checkVersion(want, have uint64) error {
	if want != 0 && want != have {
		return store.ErrConflict
	}
	return nil
}

// truncate shortens s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// canonName lowercases s and strips surrounding space and one trailing dot.
func canonName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
