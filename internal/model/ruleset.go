package model

import (
	"crypto/rand"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Rulesets: a zone's rules, one Ruleset per (zone, phase). Expressions are
// written in the policy language (internal/policy). This package checks
// only what needs no policy compiler (IDs, lengths, counts); the control
// plane compiles every expression and checks actions and parameters
// against the phase before a ruleset is stored.

const (
	KindRuleset   = "rulesets"
	PrefixRuleset = "rs"
)

// Ruleset limits.
const (
	MaxRulesPerPhase   = 200
	MaxRuleDescription = 500
	MaxRuleExpression  = 4096 // policy.MaxExprLen
	// ReservedRulePrefix starts the IDs of rules the platform adds itself
	// ("platform-waf", "platform-bot"); user rule IDs may not use it.
	ReservedRulePrefix = "platform-"
)

// ruleIDRe is the rule ID syntax.
var ruleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Ruleset is the ordered rule list of one phase of a zone.
type Ruleset struct {
	Meta
	ZoneID string `json:"zone_id"`
	Phase  string `json:"phase"` // access | firewall | firewall_managed | ratelimit | cache
	Rules  []Rule `json:"rules"`
}

func (r *Ruleset) ScopeID() string { return r.ZoneID }

// Rule is one rule. Rules run in list order.
type Rule struct {
	// ID is unique within the zone across phases; generated ("r" + random)
	// when empty on write.
	ID          string      `json:"id"`
	Description string      `json:"description,omitempty"`
	Expression  string      `json:"expression"`
	Action      string      `json:"action"`
	Params      *RuleParams `json:"params,omitempty"`
	// Enabled defaults to true when omitted.
	Enabled *bool `json:"enabled"`
	// Simulate records what the rule would do without acting.
	Simulate bool `json:"simulate,omitempty"`
}

// IsEnabled reports whether the rule is enabled (nil means enabled).
func (r Rule) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// RuleParams are action parameters; only the member matching the action
// may be set. They mirror edgeconfig.ActionParams except Execute, which is
// reserved for the platform's managed WAF (configured through zone
// settings).
type RuleParams struct {
	Status    int              `json:"status,omitempty"`     // block: 400..499 (default 403)
	Phases    []string         `json:"phases,omitempty"`     // skip: later phases to skip
	RateLimit *RateLimitParams `json:"rate_limit,omitempty"` // rate_limit
	Cache     *CacheParams     `json:"cache,omitempty"`      // cache
}

// IsZero reports whether no parameter is set.
func (p *RuleParams) IsZero() bool {
	return p == nil || (p.Status == 0 && len(p.Phases) == 0 && p.RateLimit == nil && p.Cache == nil)
}

// RateLimitParams count matching requests per key on each edge.
type RateLimitParams struct {
	// Characteristics are field references forming the counter key, e.g.
	// ["ip.src"] or ["ip.src", "http.request.headers[\"x-api-key\"]"].
	Characteristics []string `json:"characteristics"`
	Period          Duration `json:"period"`            // 1s..1h
	Requests        int      `json:"requests"`          // 1..1,000,000 per period per key
	Mitigation      string   `json:"mitigation"`        // block | challenge
	Timeout         Duration `json:"timeout,omitempty"` // 0..24h; 0 = until the window allows again
}

// CacheParams set the cache behaviour of matching requests.
type CacheParams struct {
	Bypass      bool     `json:"bypass,omitempty"`       // never serve from or store in cache
	EdgeTTL     Duration `json:"edge_ttl,omitempty"`     // 0..1y; overrides origin freshness
	BrowserTTL  Duration `json:"browser_ttl,omitempty"`  // 0..1y; overrides max-age sent to visitors
	IgnoreQuery bool     `json:"ignore_query,omitempty"` // the cache key ignores the query string
}

// Normalize trims IDs, generates missing rule IDs and makes Enabled
// explicit. It never fails.
func (r *Ruleset) Normalize() {
	r.Phase = strings.TrimSpace(r.Phase)
	for i := range r.Rules {
		rule := &r.Rules[i]
		rule.ID = strings.TrimSpace(rule.ID)
		if rule.ID == "" {
			rule.ID = NewRuleID()
		}
		rule.Action = strings.TrimSpace(rule.Action)
		if rule.Enabled == nil {
			t := true
			rule.Enabled = &t
		}
		if rule.Params != nil && rule.Params.IsZero() {
			rule.Params = nil
		}
	}
}

// NewRuleID returns "r" followed by 16 random lowercase base32 characters.
func NewRuleID() string {
	var b [10]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("model: crypto/rand failed: " + err.Error())
	}
	return "r" + idEncoding.EncodeToString(b[:])
}

// Validate checks the per-object invariants: zone, rule count, rule ID
// syntax and uniqueness within the ruleset, reserved prefixes, lengths.
// Phase names, expressions, actions and parameters are checked by the
// control plane with the policy compiler.
func (r *Ruleset) Validate() error {
	ve := &ValidationError{}
	if r.ZoneID == "" {
		ve.Add("zone_id", "required")
	}
	if r.Phase == "" {
		ve.Add("phase", "required")
	}
	if len(r.Rules) > MaxRulesPerPhase {
		ve.Add("rules", "has %d rules; the limit is %d per phase", len(r.Rules), MaxRulesPerPhase)
		return ve.Err()
	}
	seen := make(map[string]int, len(r.Rules))
	for i, rule := range r.Rules {
		f := fmt.Sprintf("rules[%d]", i)
		ve.Merge(f, rule.validate())
		if j, dup := seen[rule.ID]; dup && rule.ID != "" {
			ve.Add(f+".id", "duplicate rule ID %q (also rules[%d])", rule.ID, j)
		} else {
			seen[rule.ID] = i
		}
	}
	return ve.Err()
}

// validate checks one rule's structure.
func (r Rule) validate() error {
	ve := &ValidationError{}
	if err := ValidateRuleID(r.ID); err != nil {
		ve.Add("id", "%s", err.Error())
	}
	if len(r.Description) > MaxRuleDescription {
		ve.Add("description", "longer than %d bytes", MaxRuleDescription)
	} else if !printableText(r.Description) {
		ve.Add("description", "must be valid UTF-8 without control characters")
	}
	switch {
	case strings.TrimSpace(r.Expression) == "":
		ve.Add("expression", "required")
	case len(r.Expression) > MaxRuleExpression:
		ve.Add("expression", "longer than %d bytes", MaxRuleExpression)
	}
	if r.Action == "" {
		ve.Add("action", "required")
	}
	if p := r.Params; p != nil {
		if p.RateLimit != nil && len(p.RateLimit.Characteristics) > 64 {
			ve.Add("params.rate_limit.characteristics", "too many characteristics")
		}
		if len(p.Phases) > 16 {
			ve.Add("params.phases", "too many phases")
		}
	}
	return ve.Err()
}

// ValidateRuleID checks the syntax of a user rule ID.
func ValidateRuleID(id string) error {
	switch {
	case id == "":
		return fmt.Errorf("required")
	case strings.HasPrefix(id, ReservedRulePrefix):
		return fmt.Errorf("IDs starting with %q are reserved for platform rules", ReservedRulePrefix)
	case !ruleIDRe.MatchString(id):
		return fmt.Errorf("%q must be 1-64 characters of a-z, 0-9, '_' and '-', starting with a letter or digit", clip(id, 80))
	}
	return nil
}

// printableText reports whether s is valid UTF-8 without control
// characters other than tab and newline.
func printableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\t' && r != '\n' {
			return false
		}
	}
	return true
}

// printableLine reports whether s is valid UTF-8 without any control
// characters.
func printableLine(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// clip shortens s for inclusion in an error message.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
