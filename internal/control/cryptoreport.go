package control

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Praximations/cloudflare/internal/certs"
	"github.com/Praximations/cloudflare/internal/configsync"
	"github.com/Praximations/cloudflare/internal/store"
)

// The crypto report is an inventory of every key and algorithm the
// platform uses (signing keys, certificates, tokens and secrets, key
// exchange, toolchain), each with its algorithm, parameters, key id or
// fingerprint, use, expiry, quantum class and status. It holds no secret:
// private material is never decoded (the documents that hold it are read
// with structs that have no field for it), and tokens and secrets appear
// only as counts. `platform control -crypto-report` builds it offline
// (OfflineCryptoReport) and GET /api/v1/crypto from a running control
// plane (Service.CryptoReport); both use buildCryptoReport.

// CryptoReportFormat is the version of the CryptoReport JSON.
const CryptoReportFormat = 1

// Item statuses (CryptoItem.Status).
const (
	CryptoOK   = "ok"
	CryptoWarn = "warn"
	CryptoBad  = "bad"
)

// Quantum classes (CryptoItem.Quantum). Empty: not a key or algorithm, or
// not known. The class never changes an item's status: a classical
// algorithm is "not post-quantum", never a problem by itself.
const (
	QuantumPost      = "post_quantum"     // ML-DSA, ML-KEM alone
	QuantumHybrid    = "hybrid"           // classical and post-quantum together
	QuantumClassical = "not_post_quantum" // Ed25519, ECDSA, RSA, classical groups
	QuantumSymmetric = "symmetric"        // SHA-256 digests, HMAC keys, 256-bit secrets
)

// What a fingerprint is the SHA-256 of (CryptoItem.FingerprintOf).
const (
	FingerprintOfPublicKey   = "public_key"  // the raw public key (edgeconfig.PublicKeyFingerprint, as platform keygen prints it)
	FingerprintOfCertificate = "certificate" // the certificate's DER (openssl x509 -fingerprint -sha256, lowercase, no colons)
	FingerprintOfSPKI        = "spki"        // the DER SubjectPublicKeyInfo
)

// Report sources (CryptoReport.Source).
const (
	CryptoSourceLive    = "live"
	CryptoSourceOffline = "offline"
)

// Thresholds of the report.
const (
	// DevCAWarnBefore: the dev CA item is warn from this long before the
	// CA certificate ends (and DevCAExpiryWarning logs at start). The CA
	// lives 10 years and has no rotation: a year leaves time to plan a
	// make-before-break replacement.
	DevCAWarnBefore = 365 * 24 * time.Hour
	// DevCABadBefore: bad from this long before the end, when leaves it
	// issues (certs.DefaultLeafValidity) would outlive it.
	DevCABadBefore = certs.DefaultLeafValidity
	// ListenerCertWarnBefore: the API listener certificate is warn from
	// this long before its leaf ends (the listener reads it at start only).
	ListenerCertWarnBefore = 30 * 24 * time.Hour
	// The edges' cert_expiring lead, mirrored from internal/edge's
	// defaults (TestCryptoMirrorsEdgeConstants, cryptoreport_edge_test.go, keeps them
	// equal): max(CertExpiryWarning, min(CertExpiryWarningFraction of the
	// certificate's validity, CertExpiryWarningFractionMax)).
	CertExpiryWarning            = 7 * 24 * time.Hour
	CertExpiryWarningFraction    = 0.25
	CertExpiryWarningFractionMax = 30 * 24 * time.Hour
	// AdminTokenExpiryWarning: admin tokens ending within this are counted
	// as expiring soon (the token store's own warning window).
	AdminTokenExpiryWarning = 7 * 24 * time.Hour
)

// Bounds of the report's content.
const (
	maxCryptoReason      = 512
	maxCryptoField       = 256
	maxCryptoCertGroups  = 32
	maxCryptoSoonest     = 5
	maxCryptoGodebug     = 32
	maxCryptoEdgeIDs     = 5
	maxCryptoCountsKeys  = 32
	maxCryptoNotes       = 16
	maxCryptoParseCached = 1 << 16
)

// notPostQuantum is in the reason of every not_post_quantum item; finish
// appends notPostQuantumSuffix where a builder's reason lacks it.
const (
	notPostQuantum       = "not post-quantum"
	notPostQuantumSuffix = "; " + notPostQuantum
)

// CryptoReport is the inventory (format CryptoReportFormat). The CLI's
// JSON and GET /api/v1/crypto's body are this object.
type CryptoReport struct {
	Format      int           `json:"format"`
	Source      string        `json:"source"`       // CryptoSourceLive or CryptoSourceOffline
	GeneratedAt time.Time     `json:"generated_at"` // UTC
	Summary     CryptoSummary `json:"summary"`
	// Items are in section order (cryptoSections); within a section the
	// section's summary row comes first, then the rows in the order each
	// row type defines (signing keys: configuration order; soonest zone
	// certificates: not_after, then name; edge alarms: alarm table order;
	// every other row type: name).
	Items []CryptoItem `json:"items"`
	Notes []string     `json:"notes,omitempty"`
}

// CryptoSummary counts the items.
//
// OK, Warn and Bad count the rows without a Group (detail rows are folded
// into their group's row, whose status is the worst of its own and its
// rows'), and Status is the worst of them ("ok" with no item): one problem
// counts once. PostQuantum, Hybrid and NotPostQuantum count keys and key
// exchange paths, not rows: signing keys (signing_key:*), the API listener
// certificate, the dev CA, the ACME account key, zone certificates (each
// zone_certificates:<key>:<issuer> group by its count), access keys
// (access_jwt_keys and access_client_cas by their counts), tunnel keys
// (tunnel_keys:*, by count) and the key exchange paths (kex:*).
type CryptoSummary struct {
	Status         string `json:"status"`
	OK             int    `json:"ok"`
	Warn           int    `json:"warn"`
	Bad            int    `json:"bad"`
	PostQuantum    int    `json:"post_quantum"`
	Hybrid         int    `json:"hybrid"`
	NotPostQuantum int    `json:"not_post_quantum"`
}

// CryptoItem is one key, certificate group, credential class, key
// exchange path, edge alarm or crypto setting.
type CryptoItem struct {
	Section string `json:"section"`
	// Name is unique in the report and stable across reports.
	Name string `json:"name"`
	// Group names the row this one details (zone_certificate:<id> ->
	// zone_certificates, signing_key:<id> -> config_signing, edge_alarm:*
	// -> edges); "" for a summary or standalone row.
	Group     string `json:"group,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	Params    string `json:"params,omitempty"` // size or parameter set
	KeyID     string `json:"key_id,omitempty"`
	// Fingerprint is "sha256:" and 64 lowercase hex digits, of what
	// FingerprintOf names.
	Fingerprint   string            `json:"fingerprint,omitempty"`
	FingerprintOf string            `json:"fingerprint_of,omitempty"`
	UsedFor       string            `json:"used_for"`
	Count         int               `json:"count,omitempty"`
	Counts        map[string]uint64 `json:"counts,omitempty"`
	CreatedAt     time.Time         `json:"created_at,omitzero"`
	NotAfter      time.Time         `json:"not_after,omitzero"`
	// DaysLeft is floor((not_after - generated_at) / 24h): negative once
	// past. Set with NotAfter.
	DaysLeft *int   `json:"days_left,omitempty"`
	Quantum  string `json:"quantum,omitempty"`
	Status   string `json:"status"`
	Reason   string `json:"reason"`

	// keys is the item's weight in the summary's quantum counts (0: not
	// counted). Not serialized.
	keys int
}

// CryptoFacts are facts about the control plane's keys that only the
// composition root knows (public material and settings, never a secret),
// for the crypto report (Options.Crypto). The zero value omits the items
// that need them and says so in the report's notes.
type CryptoFacts struct {
	// Known: set by `platform control`; false for embedded control planes
	// and tests (listener, ACME, shared edge token and audit log items are
	// omitted).
	Known bool
	// Listener describes the API listener; nil omits its items.
	Listener *CryptoListener
	// ACME describes the ACME account; nil: no ACME issuer.
	ACME *CryptoACME
	// SharedEdgeToken: -edge-token-file is set.
	SharedEdgeToken bool
	// DevCA: -dev-ca is set (the offline report; the live one asks the
	// registered issuers).
	DevCA bool
	// AuditLog is the audit log's path ("" omits the item).
	AuditLog string
}

// CryptoListener describes the API listener.
type CryptoListener struct {
	Addr     string              // -listen
	Loopback bool                // the address is a loopback one
	Chain    []*x509.Certificate // -tls-cert-file, leaf first; nil: plain HTTP
	Kex      string              // -kex: "prefer" or "require"
}

// CryptoACME describes the ACME account.
type CryptoACME struct {
	Directory string // -acme-directory, without userinfo, query and fragment
	KeyFile   string // -acme-account-key-file
	// Public is the account key's public half as loaded at start (live)
	// or read from KeyFile (offline); nil with KeyMissing. The live report
	// prefers the issuer's current key when the issuer exposes one
	// (acmeCurrentKey).
	Public crypto.PublicKey
	// KeyMissing: KeyFile does not exist (offline; a start creates an
	// ECDSA P-256 key there).
	KeyMissing bool
	// Pending is the path of a pending key rollover file next to KeyFile
	// ("" when there is none). The live report asks the issuer
	// (certs.AccountStatus) instead.
	Pending string
}

// acmeCurrentKey is the ACME issuer's account key in use: not the one
// loaded at start any more after a rollover.
type acmeCurrentKey interface{ AccountPublicKey() crypto.PublicKey }

var _ acmeCurrentKey = (*certs.ACMEIssuer)(nil)

// clone returns a copy of f whose slices are its own.
func (f CryptoFacts) clone() CryptoFacts {
	if f.Listener != nil {
		l := *f.Listener
		l.Chain = slices.Clone(l.Chain)
		f.Listener = &l
	}
	if f.ACME != nil {
		a := *f.ACME
		f.ACME = &a
	}
	return f
}

// CryptoLive is what only the caller knows at report time.
type CryptoLive struct {
	// Kex is the key-exchange monitor's state; nil omits the self-test and
	// handshake items (a note says so).
	Kex *CryptoKex
	// AdminTokens is the admin token inventory; nil omits admin_tokens.
	AdminTokens *CryptoAdminTokens
	// Fleet: the caller may see fleet and admin-token items (node_tokens,
	// join_tokens, shared_edge_token, admin_tokens) and file paths. The
	// API sets it for the roles that hold the fleet permission (admin);
	// the CLI always. False omits them (a note says so).
	Fleet bool
}

// CryptoKex is a key-exchange monitor's state (api.CryptoKex converts a
// tlskex report: control cannot import tlskex).
type CryptoKex struct {
	SelfTest CryptoSelfTest
	// Paths are the paths with at least one recorded connection, in
	// tlskex.Paths() order.
	Paths []CryptoKexPath
}

// CryptoSelfTest is the start-up key-exchange self-test's result.
type CryptoSelfTest struct {
	Ran bool
	OK  bool
	// DefaultsClassical: the self-test failed only because the default
	// settings negotiate a classical group (tlskex.ErrDefaultClassical):
	// links Require'd keep the hybrid.
	DefaultsClassical bool
	Error             string
}

// CryptoKexPath is one path's handshake counts.
type CryptoKexPath struct {
	Path string // tlskex path: "control_server", "acme", ...
	// Total counts every connection; Hybrid those with a hybrid group,
	// Classical those with a classical group (X25519, P-256, P-384, P-521,
	// TLS 1.2), Plaintext those without TLS, Other those with a group
	// outside tlskex's list (MLKEM1024, a future one) or an unknown one.
	Total, Hybrid, Classical, Plaintext, Other uint64
	Counts                                     map[string]uint64 // by tlskex label
	Last                                       string            // label of the last connection
	LastAt                                     time.Time
}

// CryptoAdminTokens is the admin token inventory (never a digest).
type CryptoAdminTokens struct {
	ByRole       map[string]int // tokens in use per role
	Legacy       int            // tokens whose file (or Options.Tokens) holds the token itself
	Expired      int            // past their expiry (refused with 401 token_expired)
	ExpiringSoon int            // ending within AdminTokenExpiryWarning
}

// cryptoState is the Service's crypto report state: the facts of
// Options.Crypto and the cache of what the report read from the store.
type cryptoState struct {
	facts CryptoFacts

	// mu serializes the store reads of concurrent reports: one read per
	// store revision, shared by every report of that revision.
	mu     sync.Mutex
	cached *cryptoStoreFacts
	parsed map[[32]byte]*cryptoChain // certificate chains parsed, by SHA-256 of their PEM
}

func newCryptoState(f CryptoFacts) *cryptoState { return &cryptoState{facts: f.clone()} }

// storeFacts returns what the report needs from st at its current
// revision, reading it at most once per revision.
func (c *cryptoState) storeFacts(ctx context.Context, st store.Store) (*cryptoStoreFacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if f := c.cached; f != nil && f.epoch == st.Epoch() && f.rev == st.Rev() {
		return f, nil
	}
	f, parsed, err := readCryptoStoreFacts(ctx, st, c.parsed)
	if err != nil {
		return nil, err
	}
	c.cached, c.parsed = f, parsed
	return f, nil
}

// CryptoReport returns the inventory of the running control plane
// (source "live"): the store as of now, the signing keys, the registered
// issuers, the live edges' alarms (Hub), the rollout's KeysSince,
// Options.Crypto and live. It only reads (store.View); it never creates
// the dev CA or the platform secret. Concurrent calls share one store
// read per store revision.
func (s *Service) CryptoReport(ctx context.Context, live CryptoLive) (*CryptoReport, error) {
	cs := s.crypto
	if cs == nil {
		cs = newCryptoState(CryptoFacts{})
	}
	facts, err := cs.storeFacts(ctx, s.store)
	if err != nil {
		return nil, err
	}
	src := cryptoSources{
		source:       CryptoSourceLive,
		now:          s.now(),
		store:        facts,
		signer:       s.signer,
		devCAEnabled: s.issuer(devCAIssuerName) != nil,
		crypto:       cs.facts,
		nodeTokenTTL: s.fleet.tokenTTL,
		rotateGrace:  s.fleet.rotateGrace,
		live:         live,
		haveEdges:    true,
		edges:        s.hub.EdgesWithoutSummary(),
		process:      currentCryptoProcess(),
	}
	if started, by := s.reportWindow(); !started.IsZero() { // tunnel_edges.go
		src.started, src.reportWindow = started, by.Sub(started)
	}
	s.rollout.mu.Lock()
	src.keysSince = s.rollout.keysSince
	s.rollout.mu.Unlock()
	if k, ok := s.issuer("acme").(acmeCurrentKey); ok {
		if pub := k.AccountPublicKey(); pub != nil {
			src.acmeCurrent = pub
		}
	}
	if k := s.acmeKeys(); k != nil && src.crypto.ACME != nil {
		src.crypto = src.crypto.clone()
		src.crypto.ACME.Pending = k.AccountStatus().PendingFile
	}
	if st, err := s.PlatformSecretStatus(ctx); err == nil {
		src.secretStatus = &st
	}
	return buildCryptoReport(src), nil
}

// OfflineCryptoReport returns the inventory (source "offline") of the
// control plane that o and st describe, without building a Service: it
// refuses o exactly as New would (the same validators and errors, the
// signing keys' included), reads st through View only and uses o.Now
// (default time.Now). It writes nothing: no store, dev CA or platform
// secret is created. o.Store and o.Hub are ignored; there are no edges,
// rollout state or observed handshakes offline.
func OfflineCryptoReport(ctx context.Context, st store.Store, o Options, live CryptoLive) (*CryptoReport, error) {
	if st == nil {
		return nil, errors.New("control: OfflineCryptoReport needs a store")
	}
	if err := checkOptionsOffline(o); err != nil {
		return nil, err
	}
	sign, err := newSigner(o.SigningKeys, o.Signers...)
	if err != nil {
		return nil, err
	}
	fl, err := newFleetState(o)
	if err != nil {
		return nil, err
	}
	facts, _, err := readCryptoStoreFacts(ctx, st, nil)
	if err != nil {
		return nil, err
	}
	clock := o.Now
	if clock == nil {
		clock = time.Now
	}
	return buildCryptoReport(cryptoSources{
		source:       CryptoSourceOffline,
		now:          clock().UTC(),
		store:        facts,
		signer:       sign,
		devCAEnabled: o.Crypto.DevCA,
		crypto:       o.Crypto.clone(),
		nodeTokenTTL: fl.tokenTTL,
		rotateGrace:  fl.rotateGrace,
		live:         live,
		process:      currentCryptoProcess(),
	}), nil
}

// checkOptionsOffline runs the validators of New that have no side
// effect, in New's order and with its errors, without a store or Hub.
func checkOptionsOffline(o Options) error {
	o.Store, o.Hub = nil, nil
	o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil)) // newAnalytics logs a disabled collector
	if err := checkPlatform(o.Platform.WithDefaults()); err != nil {
		return err
	}
	switch o.DefaultIssuer {
	case "", "devca", "acme":
	default:
		return fmt.Errorf("control: DefaultIssuer must be \"devca\" or \"acme\", not %q", o.DefaultIssuer)
	}
	if _, err := newFleetState(o); err != nil {
		return err
	}
	if _, err := newFeatureLimits(o); err != nil {
		return err
	}
	clock := o.Now
	if clock == nil {
		clock = time.Now
	}
	if _, err := newRolloutManager(o, clock); err != nil {
		return err
	}
	if o.RolloutStateFile != "" {
		if fi, err := os.Stat(filepath.Dir(o.RolloutStateFile)); err != nil || !fi.IsDir() {
			return fmt.Errorf("control: the directory of RolloutStateFile %q does not exist", o.RolloutStateFile)
		}
	}
	if _, err := newSigner(o.SigningKeys, o.Signers...); err != nil {
		return err
	}
	if _, err := newAnalytics(o); err != nil {
		return err
	}
	_, err := newOriginPolicy(o.EdgeOrigins)
	return err
}

// DevCAExpiryWarning returns a warning line when the dev CA certificate
// certPEM ends within DevCAWarnBefore of now (or has ended), else "" (also
// for a certificate that does not parse). It starts the dev_ca item's
// reason when that item is warn or bad, and `platform control` logs it at
// start.
func DevCAExpiryWarning(certPEM []byte, now time.Time) string {
	chain, err := certs.ParseChainPEM(certPEM)
	if err != nil {
		return ""
	}
	st, reason := devCAExpiry(chain[0].NotAfter, now)
	if st == CryptoOK {
		return ""
	}
	return reason
}

// devCAExpiry rates the dev CA's end.
func devCAExpiry(notAfter, now time.Time) (status, reason string) {
	left := notAfter.Sub(now)
	date := notAfter.UTC().Format(time.DateOnly)
	const rotate = "there is no make-before-break rotation: plan a replacement CA that every client trusting devca.pem trusts before this one ends"
	switch {
	case left < 0:
		return CryptoBad, fmt.Sprintf("the dev CA certificate expired on %s: certificates it issued no longer verify; %s", date, rotate)
	case left <= DevCABadBefore:
		return CryptoBad, fmt.Sprintf("the dev CA certificate expires in %d days (on %s): leaves it issues now (valid %d days) outlive it; %s",
			daysLeft(notAfter, now), date, int(certs.DefaultLeafValidity/(24*time.Hour)), rotate)
	case left <= DevCAWarnBefore:
		return CryptoWarn, fmt.Sprintf("the dev CA certificate expires in %d days (on %s); %s", daysLeft(notAfter, now), date, rotate)
	}
	return CryptoOK, fmt.Sprintf("expires in %d days (warned from %d days before; no make-before-break rotation exists)",
		daysLeft(notAfter, now), int(DevCAWarnBefore/(24*time.Hour)))
}

// daysLeft is floor((t - now) / 24h).
func daysLeft(t, now time.Time) int {
	d := t.Sub(now)
	n := int(d / (24 * time.Hour))
	if d < 0 && d%(24*time.Hour) != 0 {
		n--
	}
	return n
}

// ---- the builder ------------------------------------------------------------------

// cryptoProcess is what the report says about the process that builds it.
type cryptoProcess struct {
	goVersion, goos, goarch string
	godebugEnv              string // GODEBUG of the environment
	godebugDefault          string // the binary's DefaultGODEBUG build setting
	fipsEnabled             bool
	fipsEnforced            bool
	fipsVersion             string
	gofips140               string // the GOFIPS140 build setting
}

// currentCryptoProcess describes this process.
func currentCryptoProcess() cryptoProcess {
	p := cryptoProcess{goVersion: runtime.Version(), goos: runtime.GOOS, goarch: runtime.GOARCH, godebugEnv: os.Getenv("GODEBUG")}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "DefaultGODEBUG":
				p.godebugDefault = s.Value
			case "GOFIPS140":
				p.gofips140 = s.Value
			}
		}
	}
	p.fipsEnabled, p.fipsEnforced, p.fipsVersion = fipsState()
	return p
}

// cryptoSources is everything buildCryptoReport reads.
type cryptoSources struct {
	source       string
	now          time.Time
	store        *cryptoStoreFacts
	signer       signer
	devCAEnabled bool
	crypto       CryptoFacts
	nodeTokenTTL time.Duration
	rotateGrace  time.Duration
	live         CryptoLive
	// Live only.
	haveEdges bool
	edges     []configsync.EdgeState
	// started is when the control plane's loops started (zero: they do not
	// run). An edge has reportWindow from then, or from its enrollment, to
	// report: the Hub does not know one that has not.
	started      time.Time
	reportWindow time.Duration
	keysSince    configsync.Version
	acmeCurrent  crypto.PublicKey // the ACME issuer's current account key, if it exposes it
	// secretStatus is the platform secret rotation's state; nil offline or
	// when the stored secret is unusable.
	secretStatus *PlatformSecretStatus
	process      cryptoProcess
}

// cryptoSections is the order of the report's sections.
var cryptoSections = []string{
	"signing", "api_listener", "dev_ca", "acme", "zone_certificates", "edge_identity", "admin_tokens", "audit_log",
	"tunnels", "access", "platform_secret", "key_exchange", "edges", "toolchain", "report_process",
}

// cryptoBuilder collects items and notes.
type cryptoBuilder struct {
	src   cryptoSources
	items []CryptoItem
	notes []string
}

func (b *cryptoBuilder) add(it CryptoItem) { b.items = append(b.items, it) }

func (b *cryptoBuilder) note(format string, args ...any) {
	b.notes = append(b.notes, fmt.Sprintf(format, args...))
}

// path returns p when the caller may see file paths (CryptoLive.Fleet),
// else "".
func (b *cryptoBuilder) path(p string) string {
	if !b.src.live.Fleet {
		return ""
	}
	return p
}

// buildCryptoReport builds the report from src. It never fails: what it
// cannot read becomes a bad or warn item.
func buildCryptoReport(src cryptoSources) *CryptoReport {
	src.now = src.now.UTC()
	b := &cryptoBuilder{src: src}
	if src.source == CryptoSourceOffline {
		b.note("offline report: no edge reports and no observed handshakes; GET /api/v1/crypto on a running control plane shows them")
		b.note("go_toolchain, fips140, godebug:* and kex_self_test (section report_process) describe the process that ran this report, " +
			"not the running control plane: run the report with the service's binary and environment (for example " +
			"systemd-run --property=EnvironmentFile=<the unit's file> platform control ... -crypto-report), or read GET /api/v1/crypto")
	}
	if !src.crypto.Known {
		b.note("the API listener, ACME, shared edge token and audit log items need the facts `platform control` passes (Options.Crypto): omitted")
	}
	if !src.live.Fleet {
		b.note("fleet and admin-token items (node_tokens, join_tokens, shared_edge_token, admin_tokens) and file paths need the admin role: omitted")
	}
	b.signing()
	b.apiListener()
	b.devCA()
	b.acme()
	b.zoneCertificates()
	b.edgeIdentity()
	b.adminTokens()
	b.auditLog()
	b.tunnels()
	b.access()
	b.platformSecret()
	b.keyExchange()
	b.edges()
	b.toolchain()
	return b.finish()
}

// finish folds detail rows into their groups, sanitizes every field,
// orders sections and computes the summary.
func (b *cryptoBuilder) finish() *CryptoReport {
	items := b.items
	// A group row's status is the worst of its own and its rows'.
	index := make(map[string]int, len(items))
	for i, it := range items {
		index[it.Name] = i
	}
	worse := map[string]map[string]int{}
	for _, it := range items {
		if it.Group == "" {
			continue
		}
		p, ok := index[it.Group]
		if !ok || rank(it.Status) <= rank(CryptoOK) {
			continue
		}
		if worse[it.Group] == nil {
			worse[it.Group] = map[string]int{}
		}
		worse[it.Group][it.Status]++
		if rank(it.Status) > rank(items[p].Status) {
			items[p].Status = it.Status
		}
	}
	for g, byStatus := range worse {
		p := index[g]
		var parts []string
		for _, st := range []string{CryptoBad, CryptoWarn} {
			if n := byStatus[st]; n > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", n, st))
			}
		}
		items[p].Reason += "; rows of this group: " + strings.Join(parts, ", ")
	}
	// Stable order of sections; within a section the builders' order.
	order := make(map[string]int, len(cryptoSections))
	for i, s := range cryptoSections {
		order[s] = i
	}
	slices.SortStableFunc(items, func(a, b CryptoItem) int { return order[a.Section] - order[b.Section] })

	rep := &CryptoReport{
		Format:      CryptoReportFormat,
		Source:      b.src.source,
		GeneratedAt: b.src.now,
		Items:       make([]CryptoItem, 0, len(items)),
	}
	sum := CryptoSummary{Status: CryptoOK}
	for _, it := range items {
		it = sanitizeCryptoItem(it)
		// After clipping, so a long reason (certificate names are operator
		// input) keeps the marker.
		if it.Quantum == QuantumClassical && !strings.Contains(it.Reason, notPostQuantum) {
			it.Reason = truncate(it.Reason, maxCryptoReason-len(notPostQuantumSuffix)) + notPostQuantumSuffix
		}
		if it.Group == "" {
			switch it.Status {
			case CryptoOK:
				sum.OK++
			case CryptoWarn:
				sum.Warn++
			case CryptoBad:
				sum.Bad++
			}
			if rank(it.Status) > rank(sum.Status) {
				sum.Status = it.Status
			}
		}
		if it.keys > 0 {
			switch it.Quantum {
			case QuantumPost:
				sum.PostQuantum += it.keys
			case QuantumHybrid:
				sum.Hybrid += it.keys
			case QuantumClassical:
				sum.NotPostQuantum += it.keys
			}
		}
		rep.Items = append(rep.Items, it)
	}
	rep.Summary = sum
	for i, n := range b.notes {
		if i == maxCryptoNotes {
			break
		}
		rep.Notes = append(rep.Notes, cryptoText(n, maxCryptoReason))
	}
	return rep
}

// rank orders statuses: ok < warn < bad.
func rank(status string) int {
	switch status {
	case CryptoBad:
		return 2
	case CryptoWarn:
		return 1
	}
	return 0
}

// worst returns the worse of two statuses.
func worst(a, b string) string {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// sanitizeCryptoItem clips every string of it and removes control
// characters: certificate names and GODEBUG values are operator input,
// and the text format goes to terminals.
func sanitizeCryptoItem(it CryptoItem) CryptoItem {
	for _, f := range []*string{&it.Section, &it.Name, &it.Group, &it.Algorithm, &it.Params, &it.KeyID,
		&it.Fingerprint, &it.FingerprintOf, &it.UsedFor, &it.Quantum, &it.Status} {
		*f = cryptoText(*f, maxCryptoField)
	}
	it.Reason = cryptoText(it.Reason, maxCryptoReason)
	if len(it.Counts) > 0 {
		counts := make(map[string]uint64, len(it.Counts))
		keys := slices.Sorted(maps.Keys(it.Counts))
		for i, k := range keys {
			if i == maxCryptoCountsKeys {
				break
			}
			counts[cryptoText(k, maxCryptoField)] += it.Counts[k]
		}
		it.Counts = counts
	}
	return it
}

// cryptoText returns s as valid UTF-8 without C0 and C1 control
// characters (DEL included), clipped to at most n bytes.
func cryptoText(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		s = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, s)
	}
	return truncate(s, n)
}
