package edge

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/edge/cache"
	"github.com/Praximations/cloudflare/internal/edge/dnsserver"
	"github.com/Praximations/cloudflare/internal/edge/egress"
	"github.com/Praximations/cloudflare/internal/edge/health"
	"github.com/Praximations/cloudflare/internal/edge/proxy"
	"github.com/Praximations/cloudflare/internal/edge/reqctx"
	"github.com/Praximations/cloudflare/internal/edge/security"
	"github.com/Praximations/cloudflare/internal/edge/telemetry"
	"github.com/Praximations/cloudflare/internal/edge/tunnel"
	"github.com/Praximations/cloudflare/internal/edgeconfig"
	"github.com/Praximations/cloudflare/internal/tlskex"
)

// Options configures an Edge.
type Options struct {
	// EdgeID, Cohort and Labels identify the edge in Status. EdgeID is
	// required (see configsync.CheckEdgeID); Cohort is at most 64 bytes;
	// Labels at most 64 entries of keys up to 64 bytes and values up to 256
	// bytes (they travel in every status report).
	EdgeID string
	Cohort string
	Labels map[string]string

	Logger *slog.Logger // default slog.Default()

	// Source delivers configs and receives status reports. Required.
	Source configsync.Source
	// Feed, if set, delivers the observed-state feed (contract C4) that
	// steers the DNS answers of proxied names.
	Feed configsync.FeedSource

	// StateDir holds the last-known-good config (lkg.json) and the
	// revisions the watchdog reverted (reverted.json, so a restart does not
	// re-apply them while there is a last-known-good config), both mode 0600
	// and written atomically. "" disables persistence.
	StateDir string
	// TrustedKeys verify config signatures. Empty disables signature checks
	// (development); otherwise unsigned or wrongly signed configs are
	// rejected, from the source and from StateDir alike.
	TrustedKeys edgeconfig.Keys
	// RequiredSigAlgs are the signature algorithms a config must carry a
	// valid signature of (edgeconfig.TrustPolicy); nil or empty means
	// edgeconfig.DefaultRequired (ed25519) when TrustedKeys is set, and
	// named ones add to ed25519 while TrustedKeys holds an ed25519 key.
	// Trusting a key of an algorithm that is not required never rejects a
	// config: its signatures are checked and reported (the sig_alg_*
	// alarms) only. Each required algorithm needs a key in TrustedKeys,
	// or New fails. Require an algorithm only once every config is signed
	// with it (alarm sig_alg_requirable:<alg>); from then on a config
	// without its valid signature is rejected.
	RequiredSigAlgs []string
	// WarnUnsignedConfig raises the unsigned_config alarm while
	// TrustedKeys is empty. Set it when the edge syncs from a remote
	// control plane (platform edge -control without -trusted-key-file):
	// it then accepts any config whoever controls that link serves.
	// Development setups (platform dev, testenv) leave it false.
	WarnUnsignedConfig bool

	// Listen addresses; "" disables a listener. DNSAddr serves UDP and TCP
	// on the same port (with port 0, TCP binds the port UDP was given).
	HTTPAddr, HTTPSAddr, DNSAddr, TunnelAddr, AdminAddr string
	// Listeners are pre-opened listeners (tests, socket activation); each
	// one set overrides the matching *Addr. Run takes ownership of them.
	Listeners Listeners

	// TunnelTLS is the server config of the tunnel listener; required when
	// a tunnel listener is configured.
	TunnelTLS *tls.Config
	// OriginRootCAs verify origins in ssl_mode strict and https health
	// checks; nil = the system pool.
	OriginRootCAs *x509.CertPool
	// Origins is the origin dial policy (operator configuration, never
	// tenant configuration): which addresses the proxy and the active
	// health checks may connect to for tenants, judged at connect time
	// after DNS resolution (see package egress). The zero value is the
	// secure production default: loopback, link-local (169.254.169.254),
	// the other cloud metadata and host-agent addresses egress lists
	// (168.63.129.16, 100.100.100.200, fd00:ec2::254, ...), unspecified,
	// multicast and broadcast addresses and the addresses of the edge
	// itself (its listeners' and, for a wildcard bind, the host's, with
	// whole prefixes of loopback interfaces) are refused, and so are
	// private ranges (RFC 1918, fc00::/7, 100.64/10) and other non-global
	// ones, which are reached through tunnels. A refused request is
	// answered 502 origin_forbidden; it is not an edge fault for the
	// watchdog. Tunnel origins are not affected.
	Origins egress.Policy

	// AdminToken, if set, protects /status and /debug/* on the admin
	// server (Authorization: Bearer). Surrounding white space is ignored
	// (a token read from a file); only its SHA-256 is kept, and it is
	// compared in constant time. Pass it from a file, never a flag. The
	// admin server refuses every request forwarded by an edge proxy (a
	// tenant origin pointing at the admin address), token or not.
	AdminToken string

	// Watchdog configures the local auto-revert (defaults: Window 60s,
	// MaxPanics 1, MinRequests 50, MaxEdgeErrorRatio 0.05).
	Watchdog WatchdogOptions
	// ReportInterval is how often status is reported. Default 15s.
	ReportInterval time.Duration
	// MaxStale raises the "stale" alarm when the source has not confirmed
	// the config for longer (sources implementing
	// configsync.ContactReporter only). A config's own MaxStale, when set,
	// takes precedence. Default 15m.
	MaxStale time.Duration
	// CertExpiryWarning raises "cert_expiring:<id>" for a served
	// certificate expiring within it. Default 7 days. The lead actually
	// used for a certificate is the larger of this and
	// CertExpiryWarningFraction of its validity period (at most
	// CertExpiryWarningFractionMax).
	CertExpiryWarning time.Duration
	// CertExpiryWarningFraction raises "cert_expiring:<id>" once the
	// certificate whose expiry ends a name's coverage has less than this
	// share of its validity period (NotAfter - NotBefore) left, when that
	// is longer than CertExpiryWarning: the effective lead is
	// max(CertExpiryWarning, fraction*validity). A fixed lead alone is
	// 7.8% of a 90-day certificate and more than the whole life of a
	// 6-day one; a share scales with the lifetime.
	//
	// Default 0.25 (DefaultCertExpiryWarningFraction): the platform renews
	// managed certificates when a third of their lifetime is left
	// (model.Certificate.RenewAfter), as ACME clients usually do (30 of 90
	// days), so a quarter alarms only once a renewal has been failing for
	// a twelfth of the lifetime (7.5 days of a 90-day certificate), and
	// never on a healthy managed certificate; 0.5 would fire on every
	// healthy certificate for weeks. Negative disables it
	// (CertExpiryWarning alone); at most 1.
	CertExpiryWarningFraction float64
	// CertExpiryWarningFractionMax caps the lead CertExpiryWarningFraction
	// gives: the effective lead is max(CertExpiryWarning,
	// min(fraction*validity, CertExpiryWarningFractionMax)). The edge
	// cannot tell a managed certificate from one the platform never renews
	// (uploaded by the user: a 398-day public one, a multi-year private-CA
	// one), and a quarter of those is months to years: every edge serving
	// a healthy one would raise cert_expiring for a quarter of its life.
	//
	// Default 30 days (DefaultCertExpiryWarningFractionMax): managed
	// certificates live at most 90 days (ACME; the development CA issues
	// 30), so their quarter, at most 22.5 days, is never capped, while a
	// long-lived uploaded certificate is warned 30 days ahead, as CAs'
	// own expiry notices do. Negative removes the cap.
	CertExpiryWarningFractionMax time.Duration

	// RequestBodyIdleTimeout bounds how long the edge's HTTP servers
	// wait for the next bytes of a request body (an idle timeout between
	// reads, not a deadline for the whole body): a client that stops
	// sending mid-body has its request failed and its connection closed
	// instead of holding them, and a goroutine, indefinitely. A large
	// upload that keeps sending is never cut, however long it takes.
	// Default 60s (DefaultRequestBodyIdleTimeout), the default of the
	// common proxies for the time between two reads of a client body
	// (nginx client_body_timeout), long enough for a client on a stalled
	// mobile link to resume. The time to read the request headers is
	// bounded separately (10s). Negative disables it.
	RequestBodyIdleTimeout time.Duration

	// DNSDefense configures the DNS server's response rate limiting,
	// cookies and UDP in-flight bound (see DNSDefenseOptions). The zero
	// value is the production default.
	DNSDefense DNSDefenseOptions

	// MaxConns caps the open connections of the HTTP and HTTPS listeners
	// together: at the cap they stop accepting (new connections wait in
	// the kernel's listen backlog) until one closes, and from 90% of it
	// until below 80% the visitor servers turn keep-alives off. Default
	// DefaultMaxConns (32768); negative means no cap. A fixed number, not
	// derived from RLIMIT_NOFILE (see package connguard).
	MaxConns int
	// MaxConnsPerIP caps the open connections of one client (an IPv4
	// address, an IPv6 /64) on those listeners; one more is reset at once.
	// The clients of one IPv6 /48 share 4 times it (one subscriber's
	// prefix). Default DefaultMaxConnsPerIP (512); negative means no cap
	// (and no /48 cap).
	MaxConnsPerIP int
	// ConnLimitExempt lists client prefixes exempt from MaxConnsPerIP and
	// the /48 cap (CGNAT, a load balancer in front of the edge), and from
	// the tunnel listener's per-address pre-auth bounds (connectors behind
	// one NAT); at most MaxConnLimitExempt (1000). MaxConns and
	// TunnelPreAuthMax still apply, and so does the tunnel's fair
	// eviction: an exempt IPv4 address or IPv6 /48 holding the most
	// pre-auth slots loses its oldest when every slot is taken.
	ConnLimitExempt []netip.Prefix
	// ResponseWriteIdleTimeout bounds how long one write of a response to
	// a visitor may stall (slow read, HTTP/2 zero window): the request then
	// fails, releasing its handler, origin request and buffers. A response
	// idle between writes (SSE, long poll) is never cut. Default
	// DefaultResponseWriteIdleTimeout (60s); negative disables it. Not the
	// admin server.
	ResponseWriteIdleTimeout time.Duration
	// HTTP2MaxStreams caps the concurrent streams of a visitor HTTP/2
	// connection. Default DefaultHTTP2MaxStreams (100); 1..1000.
	HTTP2MaxStreams int
	// TunnelPreAuthMax and TunnelPreAuthPerIP bound the tunnel connections
	// not yet authenticated, overall (default DefaultTunnelPreAuthMax,
	// 1024) and per client address (default DefaultTunnelPreAuthPerIP, 4;
	// 4 times that per IPv6 /48); a connection beyond them is reset at
	// once, except that with every TunnelPreAuthMax slot taken it evicts
	// the oldest pre-auth connection of the client group holding the most
	// (package tunnel, fair eviction). Negative is an error. A pre-auth
	// connection costs the edge at most about 570 KiB of memory (a client
	// stalling a 256 KiB handshake message; see package tunnel), so about
	// 570 MiB at 1024.
	TunnelPreAuthMax, TunnelPreAuthPerIP int
	// AdminTLS, if set, serves the admin listener over TLS (1.2 at least).
	// Without it, an admin listener on a non-loopback address raises
	// AlarmAdminPlaintext unless AdminInsecurePlaintext.
	AdminTLS *tls.Config
	// AdminInsecurePlaintext acknowledges a plain-HTTP admin listener on a
	// non-loopback address (a TLS proxy in front, a private management
	// network): no alarm, one log line. Not with AdminTLS.
	AdminInsecurePlaintext bool

	// TLSKex records the key exchange of the edge's TLS handshakes per
	// path (package tlskex; tlskex_wiring.go): visitor, origin, probe and
	// tunnel here, control_client by the composition root's control-plane
	// transport. It feeds edge_tls_handshakes_total and the key-exchange
	// alarms. nil: the edge creates one.
	TLSKex *tlskex.Monitor
	// KexSelfTest runs once when Run starts; nil means tlskex.SelfTest. A
	// failure raises AlarmPQUnavailable (never fatal here).
	KexSelfTest func(context.Context) error
	// TunnelKexRequire restricts the tunnel listener to TLS 1.3 and the
	// hybrid post-quantum groups (tlskex.Require): classical connectors
	// fail the TLS handshake (`platform edge -tunnel-kex require`).
	TunnelKexRequire bool
	// ControlKex describes the link to the control plane for the
	// key-exchange alarms (set by the composition root).
	ControlKex ControlKexOptions
	// AccessLog writes one log line per visitor request (the proxy's
	// access log, with the tls_kex field). Default off.
	AccessLog bool

	// Country is an optional geo signal (ip.src.country) for security.
	Country func(netip.Addr) string
	// Now is the clock. Default time.Now.
	Now func() time.Time

	// Chaos, if set, wraps each generation's handler just inside
	// proxy.Ingress, so recovered panics and edge errors it injects are
	// counted (and acted on by the watchdog) exactly like real faults. It
	// is the fault-injection hook of the incident-replay harness (O0) and
	// is nil in production. It is called once per generation, at load.
	Chaos func(cfg *edgeconfig.Config, next http.Handler) http.Handler
}

// Listeners are optional pre-opened listeners that override Options' *Addr
// fields. Run takes ownership of them and closes them when it returns,
// whatever it returns (an error included); until Run is called they remain
// the caller's.
type Listeners struct {
	HTTP   net.Listener
	HTTPS  net.Listener
	DNSUDP net.PacketConn
	DNSTCP net.Listener
	Tunnel net.Listener
	Admin  net.Listener
}

// Defaults.
const (
	DefaultReportInterval    = 15 * time.Second
	DefaultMaxStale          = 15 * time.Minute
	DefaultCertExpiryWarning = 7 * 24 * time.Hour
	// DefaultCertExpiryWarningFraction: see Options.CertExpiryWarningFraction.
	DefaultCertExpiryWarningFraction = 0.25
	// DefaultCertExpiryWarningFractionMax: see
	// Options.CertExpiryWarningFractionMax.
	DefaultCertExpiryWarningFractionMax = 30 * 24 * time.Hour
	// DefaultRequestBodyIdleTimeout: see Options.RequestBodyIdleTimeout.
	DefaultRequestBodyIdleTimeout = 60 * time.Second

	// lkgFile is the last-known-good file inside StateDir.
	lkgFile = "lkg.json"
	// maxSummaryBytes bounds the telemetry summary in a status report.
	maxSummaryBytes = telemetry.MaxSummaryBytes
	// maxUnhealthy bounds Status.Unhealthy (the hub truncates there too).
	maxUnhealthy = configsync.MaxUnhealthy
	// maxStatusError bounds Status.Error.
	maxStatusError = configsync.MaxStatusError
	// maxEpochLen bounds the epoch of a config the edge accepts. Epochs
	// come from unverified input (any mirror may serve configs) and travel
	// back in every poll (have, Status.Rejected): an unbounded one could
	// push the poll past the hub's request limit for good. It is the
	// bound edgeconfig.Decode and the hub enforce too.
	maxEpochLen = edgeconfig.MaxEpochLen
	// Bounds of the identity reported in every status: the hub's limits,
	// so a status the edge builds is never refused by the hub.
	maxCohortLen     = configsync.MaxCohortLen
	maxLabels        = configsync.MaxLabels
	maxLabelKeyLen   = configsync.MaxLabelKeyLen
	maxLabelValueLen = configsync.MaxLabelValueLen
)

// install is one installation of a generation as the live one: a swap, a
// revert or a load from LKG. Gate counters are taken relative to the
// counters of the generation's own views at that moment (views are
// reinstalled by reverts, with counts from their earlier life).
type install struct {
	gen       *generation
	at        time.Time
	proxyBase proxy.Stats         // the view's own counters
	secBase   security.ViewStats  // the view's own fault counters
	cacheBase cache.ViewStats     // the view's own fault counters
	dnsBase   dnsserver.ViewStats // the view's own counters
}

// Edge is one edge process: module runtimes, the live generation, and the
// loops that sync, supervise and report. Create it with New, then Run it.
type Edge struct {
	o   Options
	log *slog.Logger
	now func() time.Time

	rts       runtimes
	checker   *health.Checker
	outliers  *health.Outliers
	tunnels   *tunnel.Registry
	collector *telemetry.Collector
	reg       *telemetry.Registry
	dns       *dnsserver.Server
	contact   configsync.ContactReporter // nil: always in contact
	// feedContact tells when the feed endpoint last answered (nil: only a
	// delivered feed restarts the feed loop's failure count).
	feedContact configsync.ContactReporter
	tokenSum    *[sha256.Size]byte // nil: admin endpoints open
	guard       *egress.Guard      // origin dial policy (never nil)
	cg          *connGuard         // connection limits (connguard_wiring.go)
	kex         *kexState          // key-exchange monitoring (tlskex_wiring.go)
	trust       trustState         // config trust alarms (trust_alarms.go)

	live atomic.Pointer[generation] // nil until the first successful load

	loadMu        sync.Mutex // serialises loads, reverts and LKG writes
	loggedIgnored string     // digest of the config whose ignored settings were logged last (loadMu)

	mu           sync.Mutex // guards the fields below
	cur          *install
	good         *generation // preferred revert target: passed a clean window, or came from LKG
	prev         *generation // the generation live before the current one: revert target without a good one
	wd           *Watchdog
	noFallback   bool // the live generation failed its window with nothing to revert to
	inconclusive bool // the live generation's window ended without a verdict (too few requests)
	fetched      configsync.Version
	rejected     *configsync.Version
	claimed      bool // rejected is what a config that its source refused claimed to be
	errMsg       string
	reverted     *configsync.Revert
	lkgFailed    bool
	revertFailed bool      // persisting the reverted revisions failed
	started      time.Time // when Run started (stale-alarm base before any contact)

	// The sync loop's poll in flight, or its pause between two, cut short when
	// a status change must reach a source that piggybacks reports on polls
	// (see kickPoll).
	pollMu     sync.Mutex
	pollCancel context.CancelFunc // nil outside of both
	pollKicked bool               // report before the next poll

	reportMu    sync.Mutex      // serialises reports: the source gets them in snapshot order
	lastSummary json.RawMessage // summary of the last ended interval (re-sent by state reports)

	ran      atomic.Bool // Run was called
	serving  atomic.Bool // listeners open and serving
	closing  atomic.Bool
	release  sync.Once
	reportCh chan struct{} // poke: report now (cap 1)
	wdCh     chan struct{} // poke: run the watchdog now (cap 1)

	// Counters and test knobs.
	rejects, reverts, summaryDrops, reportErrors *telemetry.Counter
	statusTruncations                            *telemetry.Counter
	maxSummary                                   int           // summary bound (tests lower it)
	wdInterval                                   time.Duration // watchdog check period
	backoffMin, backoffMax                       time.Duration
	jitter                                       func(n int64) int64
	shutdownTimeout                              time.Duration
	finalReportTimeout                           time.Duration
	hostAddrs                                    func() ([]hostAddr, error) // host addresses (wildcard binds)
}

// New validates o, applies defaults and creates the module runtimes. It
// opens no listener and starts no loop (see Run); the telemetry collector's
// sink goroutine starts here and health probes start with the first Load,
// so an Edge that is never Run must be released with Close.
func New(o Options) (*Edge, error) {
	if o.Source == nil {
		return nil, errors.New("edge: Options.Source is required")
	}
	if o.EdgeID == "" {
		return nil, errors.New("edge: Options.EdgeID is required")
	}
	if err := configsync.CheckEdgeID(o.EdgeID); err != nil {
		return nil, fmt.Errorf("edge: Options.EdgeID: %w", err)
	}
	if err := checkIdentity(o); err != nil {
		return nil, err
	}
	if o.AdminToken != "" && strings.TrimSpace(o.AdminToken) == "" {
		return nil, errors.New("edge: Options.AdminToken is blank")
	}
	if (o.TunnelAddr != "" || o.Listeners.Tunnel != nil) && o.TunnelTLS == nil {
		return nil, errors.New("edge: Options.TunnelTLS is required to serve tunnels")
	}
	guard, err := egress.NewGuard(o.Origins)
	if err != nil {
		return nil, fmt.Errorf("edge: Options.Origins: %w", err)
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.ReportInterval <= 0 {
		o.ReportInterval = DefaultReportInterval
	}
	if o.MaxStale <= 0 {
		o.MaxStale = DefaultMaxStale
	}
	if o.CertExpiryWarning <= 0 {
		o.CertExpiryWarning = DefaultCertExpiryWarning
	}
	switch {
	case o.RequestBodyIdleTimeout == 0:
		o.RequestBodyIdleTimeout = DefaultRequestBodyIdleTimeout
	case o.RequestBodyIdleTimeout < 0:
		o.RequestBodyIdleTimeout = 0
	}
	switch f := o.CertExpiryWarningFraction; {
	case f != f || f > 1: // NaN or above 1
		return nil, errors.New("edge: CertExpiryWarningFraction must be at most 1 (negative disables it)")
	case f == 0:
		o.CertExpiryWarningFraction = DefaultCertExpiryWarningFraction
	case f < 0:
		o.CertExpiryWarningFraction = 0
	}
	switch {
	case o.CertExpiryWarningFractionMax == 0:
		o.CertExpiryWarningFractionMax = DefaultCertExpiryWarningFractionMax
	case o.CertExpiryWarningFractionMax < 0:
		o.CertExpiryWarningFractionMax = 0 // no cap
	}
	if err := o.DNSDefense.check(); err != nil {
		return nil, err
	}
	if err := checkConnGuard(o); err != nil {
		return nil, err
	}
	trustPolicy, err := edgeconfig.NewTrustPolicy(o.TrustedKeys, o.RequiredSigAlgs) // trust_alarms.go
	if err != nil {
		return nil, fmt.Errorf("edge: %w", err)
	}
	o.Watchdog = o.Watchdog.withDefaults()
	o.Labels = maps.Clone(o.Labels)
	o.TrustedKeys = maps.Clone(o.TrustedKeys)

	log := o.Logger.With("component", "edge", "edge_id", o.EdgeID)
	e := &Edge{
		o:               o,
		log:             log,
		now:             o.Now,
		reportCh:        make(chan struct{}, 1),
		wdCh:            make(chan struct{}, 1),
		maxSummary:      maxSummaryBytes,
		wdInterval:      time.Second,
		backoffMin:      time.Second,
		backoffMax:      30 * time.Second,
		jitter:          rand.Int64N,
		shutdownTimeout: 10 * time.Second,
		guard:           guard,
		hostAddrs:       interfaceAddrs,

		finalReportTimeout: finalReportTimeout,
	}
	e.wd = NewWatchdog(o.Watchdog, o.Now)
	if o.AdminToken != "" {
		sum := sha256.Sum256([]byte(strings.TrimSpace(o.AdminToken)))
		e.tokenSum = &sum
		e.o.AdminToken = "" // keep only the digest
	}
	if cr, ok := o.Source.(configsync.ContactReporter); ok {
		e.contact = cr
	}
	if fr, ok := o.Feed.(configsync.FeedContactReporter); ok {
		e.feedContact = feedContact{fr}
	}

	e.reg = telemetry.NewRegistry()
	e.kex = newKex(e)
	e.collector = telemetry.NewCollector(telemetry.Options{Registry: e.reg, Logger: o.Logger, Now: o.Now})
	e.checker = health.NewChecker(health.Options{Logger: o.Logger, RootCAs: o.OriginRootCAs, OriginGuard: guard, DialTimeout: 5 * time.Second, Jitter: true, TLSKex: e.kex.mon})
	e.outliers = health.NewOutliers(o.Now)
	e.cg = newConnGuard(e)
	e.tunnels = tunnel.NewRegistry(e.tunnelAuthOptions(e.kex.tunnelOptions(e.cg.tunnelOptions(tunnel.Options{Logger: o.Logger, TLSConfig: o.TunnelTLS, Now: o.Now}))))
	e.rts = runtimes{
		proxy: proxy.NewRuntime(proxy.Options{
			Logger:        o.Logger,
			Health:        e.checker,
			Passive:       e.outliers,
			OriginRootCAs: o.OriginRootCAs,
			OriginGuard:   guard,
			Tunnels:       e.tunnels.RoundTripper,
			Now:           o.Now,
			OnComplete:    e.onComplete,
			TLSKex:        e.kex.mon,
			AccessLog:     o.AccessLog,
		}),
		sec:   security.NewRuntime(security.Options{Logger: o.Logger, Now: o.Now, Country: o.Country}),
		cache: cache.NewRuntime(cache.Options{Logger: o.Logger, Now: o.Now}),
	}
	dnsDef := e.dnsDefense(o.DNSDefense, o.Now)
	e.dns = dnsserver.NewServer(e.dnsView, dnsserver.Options{
		Logger:   o.Logger,
		Steering: dnsserver.SteeringOptions{Now: o.Now},
		OnQuery: func(zone string, _ uint16, rcode int, dur time.Duration) {
			if rcode == dnsserver.RcodeDropped {
				return // no response was sent: counted by edge_dns_rrl_dropped_total
			}
			e.collector.ObserveDNS(zone, rcode, dur)
		},
		RRL:         dnsDef.rrl,
		Cookies:     dnsDef.cookies,
		UDPInFlight: dnsDef.udpInFlight,
	})
	e.registerMetrics()
	e.initTrust(trustPolicy) // trust_alarms.go
	if ts, ok := o.Source.(configsync.TrustSetter); ok {
		ts.SetTrust(trustPolicy) // it checks configs before it decodes them
	}
	return e, nil
}

// checkIdentity bounds the identity every status report carries. The
// strings must be valid UTF-8: the hub measures them as JSON decodes them,
// where each invalid byte has become a 3-byte U+FFFD, so an invalid string
// within the bound here could exceed it there and get every poll refused.
func checkIdentity(o Options) error {
	if len(o.Cohort) > maxCohortLen {
		return fmt.Errorf("edge: Cohort longer than %d bytes", maxCohortLen)
	}
	if !utf8.ValidString(o.Cohort) {
		return errors.New("edge: Cohort is not valid UTF-8")
	}
	if len(o.Labels) > maxLabels {
		return fmt.Errorf("edge: more than %d Labels", maxLabels)
	}
	for k, v := range o.Labels {
		if k == "" || len(k) > maxLabelKeyLen || len(v) > maxLabelValueLen {
			return fmt.Errorf("edge: label %q: keys must be 1 to %d bytes, values at most %d", clip(k, maxLabelKeyLen), maxLabelKeyLen, maxLabelValueLen)
		}
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return fmt.Errorf("edge: label %q: keys and values must be valid UTF-8", clip(k, maxLabelKeyLen))
		}
	}
	return nil
}

// dnsView returns the live generation's DNS view (nil before the first
// load: every query is REFUSED).
func (e *Edge) dnsView() *dnsserver.View {
	if g := e.live.Load(); g != nil {
		return g.dns
	}
	return nil
}

// onComplete is the proxy's per-request hook: telemetry, and an immediate
// watchdog check after an edge-internal failure.
func (e *Edge) onComplete(info *reqctx.Info, status int, bytes int64, dur time.Duration) {
	if info == nil {
		return
	}
	e.collector.Observe(info, status, bytes, dur)
	if info.EdgeError == reqctx.ErrInternal || info.EdgeError == reqctx.ErrPolicyUnavailable {
		poke(e.wdCh)
	}
}

// poke wakes a loop without blocking.
func poke(ch chan struct{}) {
	select {
	case ch <- struct{}{}:
	default:
	}
}

// Handler returns the edge's HTTP handler: every request is served by the
// generation live when it arrives (503 before the first load). It is what
// the HTTP and HTTPS servers serve, exposed for tests and testenv.
func (e *Edge) Handler() http.Handler { return http.HandlerFunc(e.serveHTTP) }

func (e *Edge) serveHTTP(w http.ResponseWriter, r *http.Request) {
	g := e.live.Load()
	if g == nil {
		body := "503 Service Unavailable\nno configuration loaded yet\n"
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("Retry-After", "5")
		h.Set("X-Edge-Error", "not_ready")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body))
		}
		return
	}
	g.handler.ServeHTTP(w, r)
}

// getConfigForClient selects the TLS config of the live generation.
func (e *Edge) getConfigForClient(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	g := e.live.Load()
	if g == nil {
		return nil, errors.New("edge: no configuration loaded yet")
	}
	return g.proxy.GetConfigForClient(hello)
}

// ---- loading ----------------------------------------------------------------------

// Load verifies cfg (schema, then signatures with Options.TrustedKeys),
// builds every module view and atomically makes it the live generation,
// then reconciles the health checker and the tunnel registry. If any module
// rejects cfg, the current generation keeps serving, Status.Rejected and
// Status.Error are set and the error is returned. A config with the live
// (Epoch, Rev) is a no-op. Any other revision is applied, an older one of
// the same epoch included (aborted rollout, D3), except one the watchdog
// reverted, which is refused while the edge runs anything. A config whose
// epoch exceeds 128 bytes is rejected (and recorded under a bounded
// stand-in version). The new generation is then watched by the watchdog
// (unless it is the last good generation coming back, which is reinstated
// without a rebuild).
func (e *Edge) Load(cfg *edgeconfig.Config) error {
	return e.load(cfg, false)
}

// errReverted is returned for a revision the watchdog reverted.
var errReverted = errors.New("edge: revision was reverted by the watchdog; not re-applied automatically")

// load is Load; fromLKG marks a config read from StateDir, which was good
// in an earlier run: it is not watched again and becomes the revert target.
func (e *Edge) load(cfg *edgeconfig.Config, fromLKG bool) error {
	if cfg == nil {
		return errors.New("edge: nil config")
	}
	if err := checkEpoch(cfg); err != nil {
		if !fromLKG {
			e.reject(boundVersion(configsync.Of(cfg)), err)
		}
		return err
	}
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	ver := configsync.Of(cfg)
	if known, err := e.loadKnown(ver, cfg.Digest); known {
		return err
	}

	g, err := e.verifyAndBuild(cfg)
	if err != nil {
		if !fromLKG { // an LKG that does not load is ignored, not reported
			e.reject(ver, err)
		} else {
			e.noteLKGLoadFailed(err) // trust_alarms.go: lkg_untrusted if it failed verification
		}
		return err
	}

	e.mu.Lock()
	retaken := e.wd.Reverted(ver) // only while the edge runs nothing (loadKnown)
	if e.cur != nil {
		e.prev = e.cur.gen
	}
	e.installLocked(g, !fromLKG)
	e.takenLocked(ver)
	if fromLKG {
		e.good = g
	}
	if retaken {
		// The edge ran nothing, and a config with a fault is better. It is
		// no longer reverted: it can be reverted to, and an aborted rollout
		// can bring it back.
		e.wd.Forget(ver)
		if e.reverted != nil && e.reverted.From == ver {
			e.reverted = nil
		}
	}
	e.mu.Unlock()
	if retaken {
		e.log.Warn("running a revision the watchdog reverted earlier: the edge ran no config", "epoch", ver.Epoch, "rev", ver.Rev)
		e.writeRevertedState()
	}
	e.noteVerifiedInstall() // trust_alarms.go: clears lkg_untrusted
	msg := "config applied"
	if fromLKG {
		msg = "last-known-good config loaded"
	}
	e.afterSwap(g, msg)
	if ignored := cfg.IgnoredSettings(); len(ignored) > 0 && e.loggedIgnored != cfg.Digest {
		e.loggedIgnored = cfg.Digest
		e.log.Info("the config holds settings this edge does not know and ignores: a newer control plane wrote it",
			"epoch", ver.Epoch, "rev", ver.Rev, "digest", cfg.Digest, "ignored_settings", ignored)
	}
	return nil
}

// loadKnown handles a version that the edge needs no config for: the live
// one, one the watchdog reverted (the error is errReverted) and the last
// good one, which it reinstates. known is false for every other version.
// digest is that of the config offered under this version, whose signatures
// do not matter: nothing of it is used. e.loadMu is held.
func (e *Edge) loadKnown(ver configsync.Version, digest string) (known bool, err error) {
	e.mu.Lock()
	if e.cur != nil && e.cur.gen.ver == ver {
		e.mu.Unlock()
		return true, nil
	}
	if e.cur != nil && e.wd.Reverted(ver) {
		e.mu.Unlock()
		e.log.Warn("not applying a revision the watchdog reverted", "epoch", ver.Epoch, "rev", ver.Rev)
		return true, errReverted
	}
	// The last good generation coming back (e.g. an aborted rollout): a
	// pointer swap, no rebuild and no new window.
	if g := e.good; g != nil && g.ver == ver && digest != "" && digest == g.cfg.Digest {
		if e.cur != nil {
			e.prev = e.cur.gen
		}
		e.installLocked(g, false)
		e.takenLocked(ver)
		e.mu.Unlock()
		e.afterSwap(g, "reinstated the last good config")
		return true, nil
	}
	e.mu.Unlock()
	return false, nil
}

// refuse handles a config that its source refused, which claims to be ver:
// it is rejected, unless the edge needs nothing from it (known, see
// loadKnown). The control plane would read the rejection of a version that
// runs as a refusal of its own config, and halt its rollout.
func (e *Edge) refuse(ver configsync.Version, rej *configsync.RejectError) (known bool) {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	if known, _ := e.loadKnown(ver, rej.Digest); known {
		e.log.Warn("config refused; the edge needs none for this revision", "epoch", ver.Epoch, "rev", ver.Rev, "err", rej)
		return true
	}
	e.reject(ver, rej)
	return false
}

// verifyAndBuild runs the load pipeline up to (not including) the swap.
func (e *Edge) verifyAndBuild(cfg *edgeconfig.Config) (*generation, error) {
	if err := checkSchema(cfg); err != nil {
		return nil, err
	}
	if err := e.verifyTrust(cfg); err != nil { // trust_alarms.go: an *untrustedError
		return nil, err
	}
	return buildGeneration(e.rts, cfg, e.o.Chaos)
}

// installLocked makes g the live generation; watch starts a watchdog window
// for it. e.mu is held.
func (e *Edge) installLocked(g *generation, watch bool) {
	e.cur = &install{
		gen:       g,
		at:        e.now(),
		proxyBase: g.proxy.Stats(),
		secBase:   g.sec.Stats(),
		cacheBase: g.cache.Stats(),
		dnsBase:   g.dns.Stats(),
	}
	e.live.Store(g)
	e.noFallback, e.inconclusive = false, false
	if watch {
		e.wd.Watch(g.ver)
	} else {
		e.wd.Stop()
	}
}

// takenLocked is called when the edge has taken ver from its source. The
// refusal of a config that claimed to be ver, or a later revision, is no
// longer reported: the control plane would read it as a refusal of its own
// config of that number, and halt its rollout. One of an earlier build does so
// also for a number that it publishes later. e.mu is held.
func (e *Edge) takenLocked(ver configsync.Version) {
	if r := e.rejected; r != nil && (*r == ver || e.claimed && r.Epoch == ver.Epoch && r.Rev > ver.Rev) {
		e.rejected, e.errMsg = nil, ""
	}
}

// afterSwap reconciles the long-lived runtimes with the live generation and
// triggers a report. e.loadMu is held, so reconciles follow swap order.
func (e *Edge) afterSwap(g *generation, msg string) {
	e.checker.Reconcile(g.cfg.Pools)
	e.tunnels.Update(g.cfg.Tunnels)
	e.log.Info(msg, "epoch", g.ver.Epoch, "rev", g.ver.Rev, "digest", g.cfg.Digest, "warnings", g.nWarnings)
	if g.nWarnings > 0 {
		e.log.Warn("config loaded with warnings (degraded modules keep serving)", "rev", g.ver.Rev, "warnings", g.nWarnings, "first", g.warnings[0])
	}
	poke(e.reportCh)
}

// reject records a config that failed to load.
func (e *Edge) reject(ver configsync.Version, err error) {
	e.mu.Lock()
	v := ver
	e.rejected, e.errMsg = &v, clip(err.Error(), maxStatusError)
	_, e.claimed = errors.AsType[*configsync.RejectError](err)
	e.mu.Unlock()
	e.rejects.Inc()
	e.log.Error("config rejected; keeping the current config", "epoch", ver.Epoch, "rev", ver.Rev, "err", err)
	poke(e.reportCh)
}

// ---- watchdog ---------------------------------------------------------------------

// checkWatchdog runs one watchdog check of the live generation and acts on
// the verdict: mark the generation good and persist it as LKG; revert to
// the last good (or previous) generation, remember the reverted revision
// (persisted in StateDir) and report at once; without a revert target keep
// the generation, raise watchdog_no_fallback and report the verdict as
// Status.Rejected/Error; or, inconclusive, leave the generation unproven.
func (e *Edge) checkWatchdog() {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	e.mu.Lock()
	if e.cur == nil {
		e.mu.Unlock()
		return
	}
	cur := e.cur
	verdict, reason := e.wd.Check(e.gateLocked())
	switch verdict {
	case VerdictGood:
		e.good = cur.gen
		e.mu.Unlock()
		e.log.Info("config passed the watchdog window; now last-known-good", "epoch", cur.gen.ver.Epoch, "rev", cur.gen.ver.Rev)
		e.writeLKG(cur.gen)
		return
	case VerdictInconclusive:
		e.inconclusive = true
		e.mu.Unlock()
		e.log.Warn("watchdog window ended without a verdict; the config keeps serving but is not last-known-good",
			"epoch", cur.gen.ver.Epoch, "rev", cur.gen.ver.Rev, "reason", reason)
		return
	case VerdictRevert:
		from := cur.gen.ver
		f := from
		e.rejected, e.errMsg, e.claimed = &f, clip(reason, maxStatusError), false
		to, proven := e.revertTargetLocked(cur.gen)
		if to == nil {
			// Nothing to revert to: the revision keeps serving and is not
			// remembered as reverted (it was not), so the control plane can
			// still send it back, e.g. as an aborted rollout's target.
			e.noFallback = true
			e.mu.Unlock()
			e.log.Error("watchdog: config is faulty but there is no config to revert to; keeping it",
				"epoch", from.Epoch, "rev", from.Rev, "reason", reason)
			poke(e.reportCh)
			e.kickPoll()
			return
		}
		// An unproven previous generation gets a window of its own; with
		// nothing behind it, a fault there raises watchdog_no_fallback.
		e.installLocked(to, !proven)
		e.prev = nil
		e.wd.MarkReverted(from)
		e.reverted = &configsync.Revert{From: from, To: to.ver, Reason: reason, At: e.now()}
		e.mu.Unlock()
		e.reverts.Inc()
		e.log.Error("watchdog reverted the config",
			"from_epoch", from.Epoch, "from_rev", from.Rev, "to_epoch", to.ver.Epoch, "to_rev", to.ver.Rev,
			"last_known_good", proven, "reason", reason)
		e.writeRevertedState()
		e.afterSwap(to, "reverted config reinstated")
		e.kickPoll()
		return
	}
	e.mu.Unlock()
}

// kickPoll makes the status reach the source without waiting for the poll
// in flight, or the pause before the next one, to end: the sync loop cuts it
// short, reports, and polls again at once. A source that piggybacks reports
// on polls (HTTPSource) would otherwise send a revert only when the long poll
// in flight ends (up to its wait, 30s by default), while rollout gates wait
// for it.
func (e *Edge) kickPoll() {
	e.pollMu.Lock()
	e.pollKicked = true
	if e.pollCancel != nil {
		e.pollCancel()
	}
	e.pollMu.Unlock()
}

// revertTargetLocked returns the generation to revert faulty to: the last
// good one (proven: it passed a clean window or came from LKG) or, without
// one, the generation that was live before faulty, unless the watchdog
// reverted it. nil means there is nothing to revert to. e.mu held.
func (e *Edge) revertTargetLocked(faulty *generation) (to *generation, proven bool) {
	if g := e.good; g != nil && g != faulty {
		return g, true
	}
	if g := e.prev; g != nil && g != faulty && !e.wd.Reverted(g.ver) {
		return g, false
	}
	return nil, false
}

// gateLocked returns the gate counters of the live installation. e.mu held.
func (e *Edge) gateLocked() configsync.GateMetrics {
	in := e.cur
	if in == nil {
		return configsync.GateMetrics{}
	}
	p := in.gen.proxy.Stats()
	s := in.gen.sec.Stats()
	c := in.gen.cache.Stats()
	d := in.gen.dns.Stats()
	pb, sb, cb, db := in.proxyBase, in.secBase, in.cacheBase, in.dnsBase
	// Module faults that did not already produce an edge-error response:
	// fail-open (and cache-bypass) phase failures and cache internal
	// errors. Fail-closed failures are answered 503 policy_unavailable and
	// already counted by the proxy. Every counter is the generation's own:
	// its views count the requests and queries they served, so a request
	// or query still in flight on a replaced generation is not charged to
	// this one. Requests refused by the origin dial policy
	// (origin_forbidden) are tenant misconfiguration, not edge faults, and
	// are not counted. Answers 503 edge_too_old are no errors either: the
	// config asks for them, and one zone must not halt a rollout for all.
	// They stay in Requests: without them the errors of the other zones
	// would weigh more here than on an edge that serves the zone.
	secFaults := sub(s.PhaseFailures, sb.PhaseFailures) - min(sub(s.FailClosed, sb.FailClosed), sub(s.PhaseFailures, sb.PhaseFailures))
	return configsync.GateMetrics{
		Since:      in.at,
		Requests:   sub(p.Requests, pb.Requests),
		Errors5xx:  sub(sub(p.Errors5xx, pb.Errors5xx), sub(p.EdgeTooOld, pb.EdgeTooOld)),
		EdgeErrors: sub(p.EdgeErrors, pb.EdgeErrors) + secFaults + sub(c.Errors, cb.Errors),
		Panics:     sub(p.Panics, pb.Panics) + sub(s.Panics, sb.Panics) + sub(d.Panics, db.Panics),
	}
}

// sub returns a-b, or 0 if b > a.
func sub(a, b uint64) uint64 {
	if b > a {
		return 0
	}
	return a - b
}

// ---- state ------------------------------------------------------------------------

// Ready reports whether the edge serves: a generation is live and the
// configured listeners are open.
func (e *Edge) Ready() bool {
	ok, _ := e.readiness()
	return ok
}

func (e *Edge) readiness() (bool, string) {
	switch {
	case e.closing.Load():
		return false, "shutting down"
	case e.live.Load() == nil:
		return false, "no configuration loaded"
	case !e.serving.Load():
		return false, "listeners not open"
	}
	return true, ""
}

// Close releases the runtimes of an Edge whose Run is not running (never
// started, or returned): health probes, tunnel connections, the telemetry
// sink and idle origin connections. Run releases them itself when it
// returns. Close is idempotent; the Edge cannot serve afterwards.
func (e *Edge) Close() error {
	e.releaseRuntimes(context.Background())
	return nil
}

// releaseRuntimes stops the long-lived runtimes once.
func (e *Edge) releaseRuntimes(ctx context.Context) {
	e.release.Do(func() {
		e.closing.Store(true)
		_ = e.tunnels.Close()
		e.checker.Close()
		if err := e.rts.cache.Wait(ctx); err != nil {
			e.log.Warn("cache revalidations still running at shutdown", "err", err)
		}
		e.collector.Close()
		e.rts.proxy.CloseIdleConnections()
	})
}

// checkEpoch rejects a config whose epoch exceeds maxEpochLen.
func checkEpoch(cfg *edgeconfig.Config) error {
	if len(cfg.Epoch) > maxEpochLen {
		return fmt.Errorf("edge: config epoch of %d bytes exceeds the limit of %d", len(cfg.Epoch), maxEpochLen)
	}
	return nil
}

// boundVersion returns v, or for an epoch longer than maxEpochLen a bounded
// stand-in ("oversized:" and a SHA-256 prefix of the epoch) that is stable
// for the same epoch, so such a config is recorded, reported and compared
// without carrying its epoch around.
func boundVersion(v configsync.Version) configsync.Version {
	if len(v.Epoch) <= maxEpochLen {
		return v
	}
	sum := sha256.Sum256([]byte(v.Epoch))
	return configsync.Version{Epoch: "oversized:" + hex.EncodeToString(sum[:16]), Rev: v.Rev}
}
