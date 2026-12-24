// Package edgeconfig is THE contract between the control plane and the data
// plane: a plain-data, versioned wire schema for a compiled, immutable edge
// configuration.
//
// Rules:
//   - stdlib only, no internal imports. Both planes import this package; the
//     data plane imports nothing else from the control plane.
//   - An edge ignores settings it does not know (kept.go), so an optional
//     field that is safe to ignore can be added at any time. It must be
//     absent when empty and, in Config, stand between Generated and
//     Signatures. Edges of builds without kept.go refuse every config in which
//     such a field has a value.
//   - A setting an older edge must NOT ignore, a new value of an old field
//     (a rule action, an ssl_mode) included, needs a name in Zone.Requires of
//     each zone that uses it, or, if it belongs to no zone, a new schema
//     (RequiredSchema). Never change what a field or value means.
//   - TestContract fails until a new field has such a decision.
//   - The form of the encoding is part of the contract, not only its members:
//     see Encode.
//   - Everything is already resolved: names are canonical, defaults are
//     applied, lists are sorted deterministically. The edge does no lookups
//     against desired state.
package edgeconfig

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// SchemaVersion is the newest schema this build understands. A config is
	// written with the lowest one it needs (RequiredSchema).
	SchemaVersion = 1
	// MinSchema is the oldest schema this build still accepts.
	MinSchema = 1
)

// Config is one complete, immutable edge configuration. Its members before
// Platform and its last one never change, nor does their order (Encode).
type Config struct {
	Schema    int       `json:"schema"`
	Epoch     string    `json:"epoch"`     // store identity; changes if the store is reset
	Rev       uint64    `json:"rev"`       // store revision this config was compiled from
	Digest    string    `json:"digest"`    // sha256 of content, excluding Rev/Digest/Generated
	Generated time.Time `json:"generated"` // informational

	Platform       Platform        `json:"platform"`
	Zones          []Zone          `json:"zones"`                     // sorted by Name
	Pools          []Pool          `json:"pools"`                     // sorted by ID
	Certs          []Cert          `json:"certs"`                     // sorted by ID
	HTTPChallenges []HTTPChallenge `json:"http_challenges,omitempty"` // sorted by Host, Token

	// Lists are named IP / string sets referenced by policy expressions ($name).
	Lists []List `json:"lists,omitempty"` // sorted by Name
	// ManagedRulesets are platform-maintained rule sets (e.g. the managed WAF)
	// executed by zones through an "execute" rule. Shipped once, not per zone.
	ManagedRulesets []ManagedRuleset `json:"managed_rulesets,omitempty"` // sorted by ID
	// Tunnels are the secure tunnels connectors may attach to this edge.
	Tunnels []Tunnel `json:"tunnels,omitempty"` // sorted by ID

	// MaxStale: the edge raises a "stale" alarm when it has not confirmed with
	// its source that it runs the current config for longer than this.
	// 0 means the edge default (24h). It never stops serving because of it.
	MaxStale Duration `json:"max_stale,omitempty"`
	// Signatures over Digest. Edges configured with trusted keys reject
	// unsigned or wrongly signed configs, so a mirror cannot alter one. They
	// check what a control URL answers before they decode it
	// (TrustPolicy.VerifyReceived), so a hostile mirror cannot make them use
	// much memory either. Excluded from the digest. Always the last member,
	// absent when empty.
	Signatures []Signature `json:"signatures,omitempty"`

	// kept is set by Decode when the received config holds settings this
	// build does not know (kept.go).
	kept *keptContent
}

// Signature is a detached signature over SigningMessage(c): the epoch,
// revision and content digest, so a mirror can neither alter content nor
// relabel an old config as a newer revision. See Sign and Verify. A later
// build may add members, but none named "signatures" at any depth (Encode).
type Signature struct {
	KeyID string `json:"key_id"`
	Alg   string `json:"alg"` // "ed25519"
	Sig   string `json:"sig"` // base64 (std encoding)
}

// Platform holds platform-wide parameters every edge must agree on.
type Platform struct {
	// EdgeAddrs are the addresses proxied names resolve to.
	EdgeAddrs []EdgeAddr `json:"edge_addrs"`
	// ProxiedTTL is the TTL of synthesised answers for proxied names.
	ProxiedTTL uint32 `json:"proxied_ttl"`
	// CDNLoopToken identifies this platform in the CDN-Loop header (RFC 8586).
	CDNLoopToken string `json:"cdn_loop_token"`
}

// EdgeAddr is one address that proxied names may resolve to. NodeID is a
// steering input: the edge's DNS withholds the address while a fresh
// health feed lists that node as down (within the answer floors of
// dnsserver.SteeringOptions); an address without a NodeID is never
// withheld. Region and Weight are informational: the edge does not use
// them yet.
type EdgeAddr struct {
	IP     string `json:"ip"`
	NodeID string `json:"node_id,omitempty"`
	Region string `json:"region,omitempty"`
	Weight int    `json:"weight,omitempty"`
}

// Zone is a compiled zone.
type Zone struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"` // canonical, no trailing dot
	Settings ZoneSettings `json:"settings"`
	// Records are FINAL zone-file lines with absolute, dot-terminated owner
	// names ("www.example.com. 300 IN A 192.0.2.1"), including the
	// synthesised apex SOA and NS and merged ACME dns-01 TXT records. Records
	// of proxied names with type A/AAAA/CNAME are NOT included; see Proxied.
	Records []string `json:"records"`
	// Proxied lists names that are answered with Platform.EdgeAddrs (A and
	// AAAA) instead of origin data. Other types at those names stay in Records.
	Proxied []ProxiedName `json:"proxied,omitempty"` // sorted by Name
	// Hosts are hostnames the edge serves over HTTP(S) for this zone.
	Hosts []Host `json:"hosts,omitempty"` // sorted by Name

	// Policy holds the zone's rule phases (security, rate limiting, cache
	// rules). nil means no rules.
	Policy *Policy `json:"policy,omitempty"`
	// Cache configures edge caching. nil means caching is off for the zone.
	Cache *Cache `json:"cache,omitempty"`
	// Access holds credential verifiers that produce the auth.* and
	// tls.client.* policy signals. nil means none.
	Access *Access `json:"access,omitempty"`

	// Requires names what an edge has to implement to serve this zone. A name
	// that starts with RequiresDNS concerns the zone's DNS answers, every
	// other name its HTTP(S) service. An edge that lacks one (Unmet) refuses
	// that service for the whole zone: REFUSED for its DNS queries, 503 for
	// its hosts. The other service and the rest of the config go on: refusing
	// the config would leave the previous one running, without the setting,
	// and stop every other zone's changes. nil means nothing beyond the
	// schema.
	Requires []string `json:"requires,omitempty"`
}

// ---- policy ----------------------------------------------------------------

// Policy is a zone's compiled rule pipeline. Phases appear in pipeline order
// (see internal/policy for phase and action semantics); empty phases are
// omitted.
type Policy struct {
	Phases []Phase `json:"phases"`
	// FailMode applies when a phase cannot be evaluated (rule failed to
	// compile at the edge, runtime budget exhausted, internal error):
	// "open" (default: skip the phase, alert) or "closed" (block with 503).
	FailMode string `json:"fail_mode,omitempty"`
	// ChallengeKey is the base64 HMAC key that signs challenge clearance
	// cookies for this zone. Shared by all edges so clearance is portable.
	ChallengeKey string `json:"challenge_key,omitempty"`
	// Bot configures the bot-score signal. nil = scoring off (bot.score is unknown).
	Bot *BotConfig `json:"bot,omitempty"`
}

// Phase is an ordered list of rules.
type Phase struct {
	Name  string `json:"name"`
	Rules []Rule `json:"rules"`
}

// Rule is one compiled rule. The expression is re-compiled by the edge with
// the same internal/policy compiler the control plane validated it with.
type Rule struct {
	ID         string        `json:"id"`
	Expression string        `json:"expression"`
	Action     string        `json:"action"`
	Params     *ActionParams `json:"params,omitempty"`
	// Simulate records what the rule would have done (trace, metrics) without acting.
	Simulate bool `json:"simulate,omitempty"`
}

// ActionParams carries action-specific parameters; only the field matching
// Action is set.
type ActionParams struct {
	Status    int          `json:"status,omitempty"`     // block: 4xx status (default 403)
	Phases    []string     `json:"phases,omitempty"`     // skip: later phases to skip
	RateLimit *RateLimit   `json:"rate_limit,omitempty"` // rate_limit
	Cache     *CacheAction `json:"cache,omitempty"`      // cache
	Execute   *Execute     `json:"execute,omitempty"`    // execute (managed rulesets)
}

// RateLimit counts requests matching the rule per key and mitigates keys
// over the limit. Counters are local to each edge.
type RateLimit struct {
	// Characteristics are field references forming the counter key,
	// e.g. ["ip.src"] or ["ip.src", "http.request.headers[\"x-api-key\"]"].
	Characteristics []string `json:"characteristics"`
	Period          Duration `json:"period"`            // counting window
	Requests        int      `json:"requests"`          // allowed per Period per key
	Mitigation      string   `json:"mitigation"`        // "block" | "challenge"
	Timeout         Duration `json:"timeout,omitempty"` // mitigation duration; 0 = until the window allows again
}

// CacheAction is the outcome of a cache-phase rule.
type CacheAction struct {
	Bypass      bool     `json:"bypass,omitempty"`       // never serve from or store in cache
	EdgeTTL     Duration `json:"edge_ttl,omitempty"`     // overrides origin freshness at the edge
	BrowserTTL  Duration `json:"browser_ttl,omitempty"`  // overrides max-age sent to visitors
	IgnoreQuery bool     `json:"ignore_query,omitempty"` // cache key ignores the query string
}

// Execute runs a managed ruleset with zone-specific overrides.
type Execute struct {
	Ruleset  string   `json:"ruleset"`            // ManagedRuleset.ID
	Mode     string   `json:"mode"`               // "block" (use each rule's action) | "log" (log only)
	Paranoia int      `json:"paranoia,omitempty"` // run rules with Paranoia <= this (default 1)
	Disabled []string `json:"disabled,omitempty"` // managed rule IDs to skip
}

// ManagedRuleset is a versioned, platform-maintained rule set.
type ManagedRuleset struct {
	ID      string        `json:"id"`
	Version string        `json:"version"`
	Rules   []ManagedRule `json:"rules"`
}

// ManagedRule is one rule of a managed ruleset.
type ManagedRule struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Expression  string   `json:"expression"`
	Action      string   `json:"action"` // "block" | "log"
	Paranoia    int      `json:"paranoia"`
	Tags        []string `json:"tags,omitempty"`
}

// BotConfig parameterises the heuristic bot scorer. It is a generated
// artifact like any other and goes through the same rollout gates.
type BotConfig struct {
	// Version names the scorer version. It may carry extension lines after
	// a '\n' (ext.go), such as the accept-only challenge keys of a platform
	// secret rotation (challengekeys.go): read the name with VersionName,
	// never print the raw value. Those keys reach edges only through this
	// field, so a zone whose Policy has a ChallengeKey must also have a Bot
	// (the compiler refuses otherwise).
	Version       string   `json:"version"`
	BadUserAgents []string `json:"bad_user_agents,omitempty"` // lowercase substrings indicating automation
}

// List is a named set referenced from expressions as $name.
type List struct {
	Name  string   `json:"name"`
	Kind  string   `json:"kind"`  // "ip" (addresses / CIDR prefixes) | "string"
	Items []string `json:"items"` // sorted, deduplicated
}

// ---- cache -----------------------------------------------------------------

// Cache configures edge caching for a zone. Freshness follows the origin's
// Cache-Control / Expires headers unless a cache-phase rule overrides it.
type Cache struct {
	MaxObjectSize        int64    `json:"max_object_size"` // bytes; larger responses are streamed, not stored
	QueryString          string   `json:"query_string"`    // "include" | "sort" | "ignore"
	StaleWhileRevalidate Duration `json:"stale_while_revalidate,omitempty"`
	StaleIfError         Duration `json:"stale_if_error,omitempty"` // serve stale when the origin fails
	// PurgedBefore invalidates every entry stored before it ("purge everything").
	PurgedBefore time.Time `json:"purged_before,omitempty"`
	// Purges are recent targeted purges; entries stored before At that match are invalid.
	Purges []Purge `json:"purges,omitempty"`
}

// Purge invalidates cached entries by URL, prefix, cache tag or host.
type Purge struct {
	Kind   string    `json:"kind"`   // "url" | "prefix" | "tag" | "host"
	Values []string  `json:"values"` // url/prefix: "host/path[?query]" without scheme
	At     time.Time `json:"at"`
}

// ---- access ----------------------------------------------------------------

// Access configures credential verification for a zone. Verification is
// local to the edge (no per-request calls to identity providers); rules in
// the access phase decide what to do with the resulting signals.
type Access struct {
	JWT           []JWTValidator `json:"jwt,omitempty"`
	ServiceTokens []ServiceToken `json:"service_tokens,omitempty"`
	// ClientCAs (PEM) enables requesting client certificates for this zone's
	// hosts; verified certificates set tls.client.verified.
	ClientCAs string `json:"client_cas,omitempty"`
}

// JWTValidator verifies JSON Web Tokens against a static key set.
type JWTValidator struct {
	Name      string   `json:"name"`
	Issuer    string   `json:"issuer"`
	Audiences []string `json:"audiences,omitempty"`
	JWKS      string   `json:"jwks"`             // JSON Web Key Set document
	Header    string   `json:"header,omitempty"` // default "Authorization" (Bearer scheme)
	Cookie    string   `json:"cookie,omitempty"` // optional cookie carrying the token
}

// ServiceToken authenticates machines with a client ID and secret.
type ServiceToken struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	SecretSHA256 string    `json:"secret_sha256"` // hex
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// ---- tunnels ---------------------------------------------------------------

// Tunnel is a secure tunnel that outbound-only connectors attach to.
// Origins address it as "tunnel:<ID>".
//
// The authentication mode, the previous secret and the public keys travel as
// an extension line in Name (tunnelauth.go: Auth, SetAuth); show
// DisplayName, never Name.
type Tunnel struct {
	ID   string `json:"id"`
	Name string `json:"name"` // plus extension lines
	// SecretSHA256 (hex) is the digest of the secret connectors present;
	// NoTunnelSecret for a tunnel that accepts only keys.
	SecretSHA256 string `json:"secret_sha256"`
}

// ZoneSettings is the edge-relevant subset of zone settings.
type ZoneSettings struct {
	SSLMode        string `json:"ssl_mode"` // off | flexible | full | strict
	AlwaysUseHTTPS bool   `json:"always_use_https"`
	MinTLSVersion  string `json:"min_tls_version"` // "1.2" | "1.3"
	WebSockets     bool   `json:"websockets"`
	// HSTS, when set, is the zone's Strict-Transport-Security policy: the
	// edge sends it on every response to an HTTPS request for the zone's
	// hosts (proxied, cached and edge-generated, replacing an origin's)
	// and removes the header from responses to plain HTTP. nil: the edge
	// leaves the header alone (an origin's passes through). Omitted when
	// nil, so a config without one is byte-identical to one from a control
	// plane that predates the field. An edge that predates it is older than
	// kept.go: it refuses every config that carries one (digest mismatch).
	// platform control -zone-hsts=false publishes none.
	HSTS *HSTS `json:"hsts,omitempty"`
}

// HSTS is a zone's Strict-Transport-Security policy (RFC 6797).
type HSTS struct {
	MaxAge            int64 `json:"max_age"`                      // seconds, 0..MaxHSTSMaxAge; 0 tells browsers to forget the policy
	IncludeSubdomains bool  `json:"include_subdomains,omitempty"` // includeSubDomains directive
	Preload           bool  `json:"preload,omitempty"`            // preload directive
}

// MaxHSTSMaxAge bounds HSTS.MaxAge: two years, in seconds. An edge clamps
// a larger value to it.
const MaxHSTSMaxAge = 63072000

// ProxiedName is a DNS name answered with edge addresses.
type ProxiedName struct {
	Name string `json:"name"` // canonical; may be a wildcard ("*.example.com")
}

// Host is an HTTP-served hostname with routes in final match order.
type Host struct {
	Name   string  `json:"name"` // exact or "*.parent"
	Routes []Route `json:"routes"`
}

// Route is one compiled routing rule.
type Route struct {
	ID         string   `json:"id"`          // route ID, or "dns:<record name>" for implicit routes
	PathPrefix string   `json:"path_prefix"` // "/" matches everything; segment-aware
	Pools      []string `json:"pools"`       // pool IDs in failover order
	HostHeader string   `json:"host_header,omitempty"`
}

// Pool is a compiled origin pool.
type Pool struct {
	ID          string       `json:"id"` // pool ID, or "dns:<record name>" for implicit pools
	Name        string       `json:"name"`
	Strategy    string       `json:"strategy"` // round_robin | random | ip_hash | least_requests
	MinHealthy  int          `json:"min_healthy"`
	Origins     []Origin     `json:"origins"` // enabled origins only
	HealthCheck *HealthCheck `json:"health_check,omitempty"`
	Outlier     Outlier      `json:"outlier"`

	// OriginCAPEM, if set, is the pool's private origin CA bundle (PEM
	// CERTIFICATE blocks only): in ssl_mode strict the edge verifies the
	// pool's origins against it instead of its process-wide roots, and the
	// pool's verifying https health checks use it in every ssl_mode.
	// OriginCAID is the hex of the first 8 bytes of SHA-256(OriginCAPEM),
	// a consistency check (edges key the bundle on its full digest). Both
	// are empty, and absent from the JSON, without a bundle. An edge that
	// predates these fields is older than kept.go: it refuses every config
	// that carries a bundle (digest mismatch).
	OriginCAPEM string `json:"origin_ca_pem,omitempty"`
	OriginCAID  string `json:"origin_ca_id,omitempty"`
}

// Origin is one upstream. Key ("<pool id>/<origin name>") is stable across
// configs and keys runtime state (health, ejection, counters).
type Origin struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Address string `json:"address"` // IP literal, hostname, or "tunnel:<id>"
	Port    uint16 `json:"port,omitempty"`
	Weight  int    `json:"weight"` // >= 1
}

// HealthCheck is a compiled active health check (defaults applied).
type HealthCheck struct {
	Type       string   `json:"type"` // http | https | tcp
	Path       string   `json:"path,omitempty"`
	Host       string   `json:"host,omitempty"`
	ExpectLo   int      `json:"expect_lo,omitempty"`
	ExpectHi   int      `json:"expect_hi,omitempty"`
	Interval   Duration `json:"interval"`
	Timeout    Duration `json:"timeout"`
	Rise       int      `json:"rise"`
	Fall       int      `json:"fall"`
	SkipVerify bool     `json:"skip_verify,omitempty"`
}

// Outlier is compiled passive health configuration (defaults applied).
type Outlier struct {
	ConsecutiveFailures int      `json:"consecutive_failures"`
	BaseEjection        Duration `json:"base_ejection"`
	MaxEjectedPercent   int      `json:"max_ejected_percent"`
}

// Cert is a certificate the edge may serve.
type Cert struct {
	ID        string    `json:"id"`
	ZoneID    string    `json:"zone_id"`
	Hostnames []string  `json:"hostnames"`
	ChainPEM  string    `json:"chain_pem"` // leaf first
	KeyPEM    string    `json:"key_pem"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Priority  int       `json:"priority"` // uploaded 2 > managed 1
}

// HTTPChallenge is an ACME http-01 response served at
// http://<Host>/.well-known/acme-challenge/<Token>.
type HTTPChallenge struct {
	Host    string `json:"host"`
	Token   string `json:"token"`
	KeyAuth string `json:"key_auth"`
}

// Duration marshals as a Go duration string.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("edgeconfig: invalid duration %q", string(b))
	}
	*d = Duration(v)
	return nil
}

// Enumerated string values used in Cache, Purge and List.
const (
	QueryStringInclude = "include"
	QueryStringSort    = "sort"
	QueryStringIgnore  = "ignore"

	PurgeURL    = "url"
	PurgePrefix = "prefix"
	PurgeTag    = "tag"
	PurgeHost   = "host"

	ListKindIP     = "ip"
	ListKindString = "string"
)

// ---- encoding -------------------------------------------------------------

// ContentType is the media type of the encoded form.
const ContentType = "application/vnd.platform.edgeconfig+json"

// Encode writes c as JSON, with the settings this build does not know. It
// fails with ErrEditedConfig if such a config was changed after Decode.
//
// The form of what it writes is part of the contract. An edge with trusted
// keys checks the digest and the signatures of what a control URL answers on
// the received bytes, before it decodes them (TrustPolicy.VerifyReceived). It
// refuses every config of another form:
//
//   - As encoding/json writes it: no white space, HTML characters escaped.
//     At most one newline follows the object, and nothing else.
//   - First schema, epoch, rev, digest and generated, in this order, in less
//     than 4 KiB. The digest is 64 lowercase hex digits.
//   - Last signatures, absent when there are none: at most MaxSignatures, in
//     less than 1 MiB. No signature has a member named "signatures", at any
//     depth.
//   - The digest is the SHA-256 of these same bytes, without the newline, with
//     rev 0, digest "", generated the zero time and signatures absent.
//
// TestEncodingForm pins it. If the form must change, raise the schema: an
// edge then says that it does not support the config, but still reads its
// epoch and rev, which must stay where they are.
func Encode(w io.Writer, c *Config) error {
	if c.kept != nil {
		b, err := c.kept.encode(c)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	enc := json.NewEncoder(w)
	return enc.Encode(c)
}

// EncodeGzip returns the gzip-compressed JSON encoding of c.
func EncodeGzip(c *Config) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := Encode(zw, c); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// MaxEncodedSize bounds a decoded config (defence against unbounded input).
const MaxEncodedSize = 512 << 20

// MaxEpochLen bounds Config.Epoch, in bytes. Epochs arrive from unverified
// input (any mirror may serve configs) and travel back to the control plane
// in every poll and status report, so they must stay small. Decode rejects
// a longer one; it is the limit both planes use for every epoch they
// exchange (configsync bounds reported versions with it).
const MaxEpochLen = 128

// Decode reads a JSON config and checks its schema version, the length of
// its epoch (MaxEpochLen) and its digest. The digest must cover the fields
// this build knows, or exactly what was received; in the second case the
// config keeps the settings this build does not know (NewerContent,
// IgnoredSettings). Unknown members that no digest covers are dropped. A
// Config returned by Decode must not be changed.
func Decode(r io.Reader) (*Config, error) {
	var raw json.RawMessage // one JSON value: what follows it is not read
	if err := json.NewDecoder(io.LimitReader(r, MaxEncodedSize)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("edgeconfig: decode: %w", err)
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		if c.Schema > SchemaVersion { // the first member, so c has it
			return nil, &SchemaError{Got: c.Schema}
		}
		return nil, fmt.Errorf("edgeconfig: decode: %w", err)
	}
	if c.Schema < MinSchema || c.Schema > SchemaVersion {
		return nil, &SchemaError{Got: c.Schema}
	}
	if err := CheckEpoch(c.Epoch); err != nil {
		return nil, err
	}
	if c.Digest != "" {
		if d := knownDigest(&c); d != c.Digest && !c.keep(raw, d) {
			return nil, fmt.Errorf("%w (have %s, computed %s)", ErrDigestMismatch, c.Digest, d)
		}
	}
	return &c, nil
}

// CheckEpoch reports an error for an epoch longer than MaxEpochLen or that
// is not valid UTF-8. An epoch travels as a JSON string, which decodes
// each invalid byte as a 3-byte U+FFFD: an invalid epoch would arrive
// changed, and possibly over the limit. (An epoch Decode returns is always
// valid UTF-8.) The error does not quote the epoch.
func CheckEpoch(epoch string) error {
	if len(epoch) > MaxEpochLen {
		return fmt.Errorf("edgeconfig: epoch of %d bytes exceeds the limit of %d", len(epoch), MaxEpochLen)
	}
	if !utf8.ValidString(epoch) {
		return errors.New("edgeconfig: epoch is not valid UTF-8")
	}
	return nil
}

// SchemaError reports an unsupported schema version (CP/edge version skew).
type SchemaError struct{ Got int }

func (e *SchemaError) Error() string {
	return fmt.Sprintf("edgeconfig: unsupported schema %d (this build supports %d..%d)", e.Got, MinSchema, SchemaVersion)
}

// ComputeDigest returns the hex sha256 of c's content, ignoring Rev, Digest,
// Generated and Signatures, so two compilations of identical content share a digest.
// It returns "" if c cannot be marshalled (for example a time outside year
// 0-9999); such a config also fails Encode, and "" never matches a digest.
//
// The digest of a decoded config covers the settings this build does not
// know too. If its other settings were changed since, it is the digest of
// the known ones alone, which c.Digest no longer matches.
func ComputeDigest(c *Config) string {
	d := knownDigest(c)
	if c.kept != nil && d == c.kept.known {
		return c.kept.digest
	}
	return d
}

// knownDigest is the digest of the fields this build knows. Never leave
// another member out: no signature would cover it, and edges in use refuse a
// config that has it and a setting they do not know (digest mismatch).
func knownDigest(c *Config) string {
	cp := *c
	cp.Rev = 0
	cp.Digest = ""
	cp.Generated = time.Time{}
	cp.Signatures = nil
	b, err := json.Marshal(&cp)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// RequiredSchema returns the lowest schema an edge must understand to run c.
// It is 1 for every config so far. A setting that is not safe to ignore and
// belongs to no zone raises SchemaVersion and makes this return the new
// schema for the configs that use it, and only those. An edge refuses a
// whole config whose schema it does not understand. While one connected edge
// does, the rollout halts and the other edges go back to the config before
// it: the setting is in force nowhere, and no tenant's change goes out. If
// older edges must not serve without the setting, name it in Zone.Requires
// of every zone instead.
func RequiredSchema(_ *Config) int { return 1 }

// RequiresDNS starts the names in Zone.Requires that concern DNS.
const RequiresDNS = "dns:"

// implements names what this build can be required to implement
// (Zone.Requires). Nothing yet.
var implements []string

// Unmet returns what z requires and this build does not implement: what its
// HTTP(S) service needs and what its DNS answers need (names that start with
// RequiresDNS). Each name is whole, there once, and in the order of
// z.Requires.
func Unmet(z *Zone) (http, dns []string) {
	seen := map[string]bool{}
	for _, r := range z.Requires {
		switch {
		case seen[r] || slices.Contains(implements, r):
		case strings.HasPrefix(r, RequiresDNS):
			dns = append(dns, r)
		default:
			http = append(http, r)
		}
		seen[r] = true
	}
	return http, dns
}

// Empty returns a valid config with no content (used before the first sync).
func Empty() *Config {
	c := &Config{Platform: Platform{ProxiedTTL: 300, CDNLoopToken: "platform"}}
	c.Schema = RequiredSchema(c)
	c.Digest = ComputeDigest(c)
	return c
}
