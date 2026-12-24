package model

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ZoneStatus is the delegation state of a zone.
type ZoneStatus string

const (
	// ZonePending: created, delegation not (yet) verified. The zone is already
	// served by edge DNS and HTTP so there is no gap when the registrar flips NS.
	ZonePending ZoneStatus = "pending"
	// ZoneActive: the parent zone delegates to exactly the assigned nameservers.
	ZoneActive ZoneStatus = "active"
	// ZoneMoved: was active, delegation went away. Still served; automatic
	// certificate renewal stops.
	ZoneMoved ZoneStatus = "moved"
)

// Zone is a customer domain managed by the platform.
type Zone struct {
	Meta
	Name        string       `json:"name"`        // canonical (lowercase, no trailing dot), >= 2 labels
	Status      ZoneStatus   `json:"status"`      // system-managed
	Nameservers []string     `json:"nameservers"` // assigned at creation; system-managed
	Settings    ZoneSettings `json:"settings"`
	ActivatedAt *time.Time   `json:"activated_at,omitempty"`
	LastCheck   string       `json:"last_check,omitempty"` // human-readable result of the last delegation check
	LastCheckAt *time.Time   `json:"last_check_at,omitempty"`
	// ContentRev is bumped by the control plane whenever anything that is
	// compiled into the zone changes. It is used as the SOA serial.
	ContentRev Rev `json:"content_rev"`
}

func (z *Zone) ScopeID() string { return "" }

func (z *Zone) Validate() error {
	ve := &ValidationError{}
	if n, err := NormalizeName(z.Name, NameOptions{MinLabels: 2}); err != nil {
		ve.Add("name", "%s", err.Error())
	} else if n != z.Name {
		ve.Add("name", "must be canonical (%q)", n)
	}
	switch z.Status {
	case ZonePending, ZoneActive, ZoneMoved:
	default:
		ve.Add("status", "unknown status %q", z.Status)
	}
	ve.Merge("settings", z.Settings.Validate())
	return ve.Err()
}

// SSLMode controls how the edge connects to origins.
type SSLMode string

const (
	SSLOff      SSLMode = "off"      // no HTTPS at the edge for this zone; HTTP to origin
	SSLFlexible SSLMode = "flexible" // HTTPS to the visitor, HTTP to the origin
	SSLFull     SSLMode = "full"     // HTTPS to the origin, certificate not verified
	SSLStrict   SSLMode = "strict"   // HTTPS to the origin, certificate verified
)

// ZoneSettings are typed, per-zone knobs. A new setting is a new field with a
// backward-compatible zero value or a default applied in DefaultZoneSettings.
// PATCH decodes onto a copy of the current settings and re-validates.
type ZoneSettings struct {
	SSLMode          SSLMode `json:"ssl_mode"`
	AlwaysUseHTTPS   bool    `json:"always_use_https"`
	MinTLSVersion    string  `json:"min_tls_version"`   // "1.2" | "1.3"
	AutoCertificates bool    `json:"auto_certificates"` // ensure a managed [apex, *.apex] certificate
	CertIssuer       string  `json:"cert_issuer"`       // "" = platform default | "devca" | "acme"
	WebSockets       bool    `json:"websockets"`
	// HSTS configures the Strict-Transport-Security header the edge sends
	// on the zone's HTTPS responses. The zero value (a zone stored before
	// the setting existed) normalises to disabled with DefaultHSTSMaxAge.
	HSTS HSTSSettings `json:"hsts"`

	// Security configures the zone's security phases (fail mode, bot
	// scoring, managed WAF). Rules themselves are Rulesets.
	Security SecuritySettings `json:"security"`
	// Cache configures edge caching.
	Cache CacheSettings `json:"cache"`
}

// DefaultZoneSettings returns the settings applied to new zones. They are
// normalised (Normalize is a no-op on them).
func DefaultZoneSettings() ZoneSettings {
	return ZoneSettings{
		SSLMode:          SSLFull,
		AlwaysUseHTTPS:   false,
		MinTLSVersion:    "1.2",
		AutoCertificates: true,
		WebSockets:       true,
		HSTS:             HSTSSettings{MaxAge: DefaultHSTSMaxAge},
		Security: SecuritySettings{
			FailMode: FailOpen,
			Bot:      BotSettings{Mode: BotOff, Threshold: DefaultBotThreshold},
			WAF:      WAFSettings{Mode: WAFOff, Paranoia: 1},
		},
		Cache: CacheSettings{
			Enabled:       true,
			MaxObjectSize: DefaultCacheMaxObjectSize,
			QueryString:   CacheQueryInclude,
		},
	}
}

// Normalize fills defaults for unset (zero) values and canonicalises the
// disabled WAF rule IDs (trimmed, sorted, de-duplicated). Zones stored
// before a setting existed decode with its zero value, so every write path
// (and the compiler) normalises first.
//
// Cache.Enabled is the exception: a bool cannot distinguish "absent" from
// "false", so zones created before caching existed keep caching off until
// it is enabled explicitly. New zones get it on from DefaultZoneSettings.
func (s *ZoneSettings) Normalize() {
	sec := &s.Security
	if sec.FailMode == "" {
		sec.FailMode = FailOpen
	}
	if sec.Bot.Mode == "" {
		sec.Bot.Mode = BotOff
	}
	if sec.Bot.Threshold == 0 {
		sec.Bot.Threshold = DefaultBotThreshold
	}
	if sec.WAF.Mode == "" {
		sec.WAF.Mode = WAFOff
	}
	if sec.WAF.Paranoia == 0 {
		sec.WAF.Paranoia = 1
	}
	ids := sec.WAF.Disabled.IDs()
	for i := range ids {
		ids[i] = strings.TrimSpace(ids[i])
	}
	sec.WAF.Disabled = NewRuleIDs(ids...)
	if s.Cache.MaxObjectSize == 0 {
		s.Cache.MaxObjectSize = DefaultCacheMaxObjectSize
	}
	if s.Cache.QueryString == "" {
		s.Cache.QueryString = CacheQueryInclude
	}
	s.HSTS.normalize()
}

// Validate checks normalised settings: zero values of the security and
// cache settings are invalid here, so callers Normalize first.
func (s ZoneSettings) Validate() error {
	ve := &ValidationError{}
	switch s.SSLMode {
	case SSLOff, SSLFlexible, SSLFull, SSLStrict:
	default:
		ve.Add("ssl_mode", "must be one of off, flexible, full, strict")
	}
	switch s.MinTLSVersion {
	case "1.2", "1.3":
	default:
		ve.Add("min_tls_version", "must be \"1.2\" or \"1.3\"")
	}
	switch s.CertIssuer {
	case "", "devca", "acme":
	default:
		ve.Add("cert_issuer", "must be empty, \"devca\" or \"acme\"")
	}
	if s.AlwaysUseHTTPS && s.SSLMode == SSLOff {
		ve.Add("always_use_https", "cannot be enabled when ssl_mode is off")
	}
	if s.HSTS.Enabled && s.SSLMode == SSLOff {
		ve.Add("hsts.enabled", "cannot be enabled when ssl_mode is off")
	}
	ve.Merge("hsts", s.HSTS.Validate())
	ve.Merge("security", s.Security.Validate())
	ve.Merge("cache", s.Cache.Validate())
	return ve.Err()
}

// ---- security settings -------------------------------------------------------

// Security fail modes: what the edge does when a security phase cannot be
// evaluated (DECISIONS.md D6).
const (
	FailOpen   = "open"   // skip the phase and alert (default)
	FailClosed = "closed" // answer 503
)

// Bot modes: the action of the implicit "platform-bot" rule.
const (
	BotOff       = "off"
	BotLog       = "log"
	BotChallenge = "challenge"
	BotBlock     = "block"
)

// WAF modes: how the managed WAF ruleset runs.
const (
	WAFOff   = "off"
	WAFLog   = "log"   // matches are only logged
	WAFBlock = "block" // each managed rule's own action applies
)

// Security limits and defaults.
const (
	DefaultBotThreshold = 30
	MaxWAFParanoia      = 4
	MaxWAFDisabled      = 100
)

// SecuritySettings configures the zone's security pipeline.
type SecuritySettings struct {
	// FailMode applies when a security phase cannot be evaluated: "open"
	// (default) or "closed".
	FailMode string      `json:"fail_mode"`
	Bot      BotSettings `json:"bot"`
	WAF      WAFSettings `json:"waf"`
}

// BotSettings configures the implicit bot rule: requests with
// bot.score < Threshold that are neither verified bots nor cleared visitors
// get Mode's action.
type BotSettings struct {
	Mode      string `json:"mode"`      // off (default) | log | challenge | block
	Threshold int    `json:"threshold"` // 1..99, default 30
}

// WAFSettings configures the platform's managed WAF ruleset.
type WAFSettings struct {
	Mode     string `json:"mode"`     // off (default) | log | block
	Paranoia int    `json:"paranoia"` // 1..4, default 1: run managed rules with paranoia <= this
	// Disabled lists managed rule IDs to skip. The control plane checks
	// that each exists (GET /api/v1/managed_rulesets lists them).
	Disabled RuleIDs `json:"disabled"`
}

// Validate checks normalised security settings.
func (s SecuritySettings) Validate() error {
	ve := &ValidationError{}
	switch s.FailMode {
	case FailOpen, FailClosed:
	default:
		ve.Add("fail_mode", "must be \"open\" or \"closed\"")
	}
	switch s.Bot.Mode {
	case BotOff, BotLog, BotChallenge, BotBlock:
	default:
		ve.Add("bot.mode", "must be one of off, log, challenge, block")
	}
	if s.Bot.Threshold < 1 || s.Bot.Threshold > 99 {
		ve.Add("bot.threshold", "must be between 1 and 99")
	}
	switch s.WAF.Mode {
	case WAFOff, WAFLog, WAFBlock:
	default:
		ve.Add("waf.mode", "must be one of off, log, block")
	}
	if s.WAF.Paranoia < 1 || s.WAF.Paranoia > MaxWAFParanoia {
		ve.Add("waf.paranoia", "must be between 1 and %d", MaxWAFParanoia)
	}
	ids := s.WAF.Disabled.IDs()
	if len(ids) > MaxWAFDisabled {
		ve.Add("waf.disabled", "lists %d rule IDs; the limit is %d", len(ids), MaxWAFDisabled)
	}
	for i, id := range ids {
		if !managedRuleIDRe.MatchString(id) {
			ve.Add(fmt.Sprintf("waf.disabled[%d]", i), "%q is not a managed rule ID", clip(id, 80))
		}
	}
	return ve.Err()
}

// managedRuleIDRe matches managed rule IDs.
var managedRuleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// RuleIDs is an ordered list of rule IDs that marshals as a JSON array of
// strings. Unlike a slice it is comparable, so ZoneSettings stays usable
// with ==. The zero value is the empty list.
type RuleIDs struct {
	enc string // canonical JSON array encoding; "" when empty
}

// NewRuleIDs returns the IDs sorted and de-duplicated (empty strings kept,
// so that validation can report them).
func NewRuleIDs(ids ...string) RuleIDs {
	if len(ids) == 0 {
		return RuleIDs{}
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	b, err := json.Marshal(ids)
	if err != nil {
		return RuleIDs{}
	}
	return RuleIDs{enc: string(b)}
}

// IDs returns a copy of the IDs.
func (r RuleIDs) IDs() []string {
	if r.enc == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(r.enc), &out); err != nil {
		return nil
	}
	return out
}

// Len returns the number of IDs.
func (r RuleIDs) Len() int { return len(r.IDs()) }

// MarshalJSON encodes the IDs as an array ([] when empty).
func (r RuleIDs) MarshalJSON() ([]byte, error) {
	if r.enc == "" {
		return []byte("[]"), nil
	}
	return []byte(r.enc), nil
}

// UnmarshalJSON decodes an array of strings (null is the empty list). The
// IDs keep their order until Normalize canonicalises them.
func (r *RuleIDs) UnmarshalJSON(b []byte) error {
	var ids []string
	if err := json.Unmarshal(b, &ids); err != nil {
		return err
	}
	if len(ids) == 0 {
		*r = RuleIDs{}
		return nil
	}
	enc, err := json.Marshal(ids)
	if err != nil {
		return err
	}
	*r = RuleIDs{enc: string(enc)}
	return nil
}

// ---- cache settings ----------------------------------------------------------

// Cache query-string modes (edgeconfig.QueryString*).
const (
	CacheQueryInclude = "include" // the full query string is part of the cache key
	CacheQuerySort    = "sort"    // query parameters are sorted first
	CacheQueryIgnore  = "ignore"  // the query string is not part of the key
)

// Cache limits and defaults.
const (
	DefaultCacheMaxObjectSize = 32 << 20
	MaxCacheObjectSize        = 1 << 30
	MaxStaleWhileRevalidate   = Duration(24 * time.Hour)
	MaxStaleIfError           = Duration(7 * 24 * time.Hour)
)

// CacheSettings configures edge caching for the zone. Freshness follows
// origin headers unless a cache-phase rule overrides it.
type CacheSettings struct {
	// Enabled turns caching on. New zones default to true; zones stored
	// before caching existed decode as false (see Normalize).
	Enabled              bool     `json:"enabled"`
	MaxObjectSize        int64    `json:"max_object_size"`        // bytes, 1..1 GiB, default 32 MiB
	QueryString          string   `json:"query_string"`           // include (default) | sort | ignore
	StaleWhileRevalidate Duration `json:"stale_while_revalidate"` // 0..24h, default 0
	StaleIfError         Duration `json:"stale_if_error"`         // 0..7d, default 0
}

// Validate checks normalised cache settings.
func (c CacheSettings) Validate() error {
	ve := &ValidationError{}
	if c.MaxObjectSize < 1 || c.MaxObjectSize > MaxCacheObjectSize {
		ve.Add("max_object_size", "must be between 1 and %d bytes", MaxCacheObjectSize)
	}
	switch c.QueryString {
	case CacheQueryInclude, CacheQuerySort, CacheQueryIgnore:
	default:
		ve.Add("query_string", "must be one of include, sort, ignore")
	}
	if c.StaleWhileRevalidate < 0 || c.StaleWhileRevalidate > MaxStaleWhileRevalidate {
		ve.Add("stale_while_revalidate", "must be between 0s and %s", MaxStaleWhileRevalidate.D())
	}
	if c.StaleIfError < 0 || c.StaleIfError > MaxStaleIfError {
		ve.Add("stale_if_error", "must be between 0s and %s", MaxStaleIfError.D())
	}
	return ve.Err()
}

// ---- HSTS settings -----------------------------------------------------------

// HSTS limits and defaults (RFC 6797; the browser preload list's rules).
const (
	// MaxHSTSMaxAge bounds hsts.max_age: two years, in seconds, the value
	// the preload list recommends. A longer policy only lengthens the
	// lock-in of a mistake: browsers keep it that long after the last
	// response that carried it. edgeconfig.MaxHSTSMaxAge is the same bound.
	MaxHSTSMaxAge = 63072000
	// MinHSTSPreloadMaxAge is the smallest max_age the preload list
	// accepts: one year.
	MinHSTSPreloadMaxAge = 31536000
	// DefaultHSTSMaxAge is the max_age of a zone that never set one: one
	// year.
	DefaultHSTSMaxAge = 31536000
)

// HSTSSettings configures the Strict-Transport-Security header the edge
// sends on HTTPS responses for the zone's hosts (RFC 6797). A control plane
// started with -zone-hsts=false stores it without sending it to the edges.
type HSTSSettings struct {
	Enabled bool `json:"enabled"` // default false
	// MaxAge is the policy's lifetime in seconds, 0..MaxHSTSMaxAge
	// (default DefaultHSTSMaxAge). 0 tells browsers to forget the policy.
	MaxAge int64 `json:"max_age"`
	// IncludeSubdomains adds includeSubDomains: the policy also covers
	// every name below each host that sends it.
	IncludeSubdomains bool `json:"include_subdomains"`
	// Preload adds preload: consent to the browsers' preload list. It
	// needs include_subdomains and a max_age of at least one year.
	Preload bool `json:"preload"`
}

// normalize gives the zero value (never set, or set to all zero values,
// which is the same disabled policy) the default max_age, so that enabling
// it later without a max_age does not publish max-age=0, which tells
// browsers to forget the policy. An explicit {"enabled":true,"max_age":0}
// is not the zero value and is kept: that is how a policy is withdrawn. A
// disabled policy with max_age 0 cannot be stored: it reads as never set.
func (h *HSTSSettings) normalize() {
	if *h == (HSTSSettings{}) {
		h.MaxAge = DefaultHSTSMaxAge
	}
}

// Validate checks the HSTS settings on their own, whether or not they are
// enabled, so stored settings stay consistent. The ssl_mode rule is
// ZoneSettings.Validate's.
func (h HSTSSettings) Validate() error {
	ve := &ValidationError{}
	if h.MaxAge < 0 || h.MaxAge > MaxHSTSMaxAge {
		ve.Add("max_age", "must be between 0 and %d seconds (two years)", MaxHSTSMaxAge)
	}
	if h.Preload && !h.IncludeSubdomains {
		ve.Add("preload", "needs include_subdomains: the browser preload list covers every subdomain")
	}
	if h.Preload && h.MaxAge < MinHSTSPreloadMaxAge {
		ve.Add("preload", "needs max_age of at least %d seconds (one year)", MinHSTSPreloadMaxAge)
	}
	return ve.Err()
}
