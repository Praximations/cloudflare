package policy

import (
	"fmt"
	"slices"
)

// ---- phases ----------------------------------------------------------------

// Phase names, in pipeline order.
const (
	PhaseAccess          = "access"
	PhaseFirewall        = "firewall"
	PhaseFirewallManaged = "firewall_managed"
	PhaseRateLimit       = "ratelimit"
	PhaseCache           = "cache"
)

// Actions.
//
//   - allow: stop evaluating the current phase AND skip every remaining
//     security phase (access..ratelimit). Never skips the cache phase.
//   - block: terminating; the request is answered with a 4xx.
//   - challenge: terminating unless the visitor has cleared a challenge
//     (bot.cleared), in which case evaluation continues.
//   - log: record the match and continue.
//   - skip: skip the later phases listed in the rule's parameters.
//   - rate_limit: count the request; terminating only when the counter key
//     is over its limit.
//   - execute: run a managed ruleset (firewall_managed phase).
//   - cache: set the cache directive for the request (cache phase).
const (
	ActionAllow     = "allow"
	ActionBlock     = "block"
	ActionChallenge = "challenge"
	ActionLog       = "log"
	ActionSkip      = "skip"
	ActionRateLimit = "rate_limit"
	ActionExecute   = "execute"
	ActionCache     = "cache"
)

var phaseOrder = []string{PhaseAccess, PhaseFirewall, PhaseFirewallManaged, PhaseRateLimit, PhaseCache}

var phaseActions = map[string][]string{
	PhaseAccess:          {ActionAllow, ActionBlock, ActionChallenge, ActionLog, ActionSkip},
	PhaseFirewall:        {ActionAllow, ActionBlock, ActionChallenge, ActionLog, ActionSkip},
	PhaseFirewallManaged: {ActionExecute, ActionLog, ActionSkip},
	PhaseRateLimit:       {ActionRateLimit, ActionLog},
	PhaseCache:           {ActionCache, ActionLog},
}

var actionOrder = []string{
	ActionAllow, ActionBlock, ActionChallenge, ActionLog, ActionSkip,
	ActionRateLimit, ActionExecute, ActionCache,
}

// Phases returns the phase names in pipeline order.
func Phases() []string { return slices.Clone(phaseOrder) }

// PhaseIndex returns the position of phase p in the pipeline, or -1 if p is
// not a phase.
func PhaseIndex(p string) int { return slices.Index(phaseOrder, p) }

// Actions returns every action name.
func Actions() []string { return slices.Clone(actionOrder) }

// AllowedActions returns the actions rules of phase may use, or nil if phase
// is unknown.
func AllowedActions(phase string) []string { return slices.Clone(phaseActions[phase]) }

// IsSecurityPhase reports whether p is one of the security phases
// (access, firewall, firewall_managed, ratelimit), which an allow action skips.
func IsSecurityPhase(p string) bool {
	switch p {
	case PhaseAccess, PhaseFirewall, PhaseFirewallManaged, PhaseRateLimit:
		return true
	}
	return false
}

// IsTerminating reports whether action can end request processing with an
// edge-generated response: block always, challenge unless cleared,
// rate_limit when over the limit. Such actions must be attributable (rule ID
// plus config revision).
func IsTerminating(action string) bool {
	switch action {
	case ActionBlock, ActionChallenge, ActionRateLimit:
		return true
	}
	return false
}

// ValidateAction checks that action may be used in phase.
func ValidateAction(phase, action string) error {
	allowed, ok := phaseActions[phase]
	if !ok {
		return fmt.Errorf("policy: unknown phase %q", phase)
	}
	if !slices.Contains(allowed, action) {
		if !slices.Contains(actionOrder, action) {
			return fmt.Errorf("policy: unknown action %q", action)
		}
		return fmt.Errorf("policy: action %q is not allowed in phase %q (allowed: %v)", action, phase, allowed)
	}
	return nil
}

// ValidateSkip checks the targets of a skip action in phase: at least one,
// each a phase strictly later than phase, no duplicates.
func ValidateSkip(phase string, targets []string) error {
	from := PhaseIndex(phase)
	if from < 0 {
		return fmt.Errorf("policy: unknown phase %q", phase)
	}
	if len(targets) == 0 {
		return fmt.Errorf("policy: skip needs at least one phase")
	}
	seen := make(map[string]bool, len(targets))
	for _, t := range targets {
		i := PhaseIndex(t)
		switch {
		case i < 0:
			return fmt.Errorf("policy: skip: unknown phase %q", t)
		case i <= from:
			return fmt.Errorf("policy: skip: phase %q does not come after %q", t, phase)
		case seen[t]:
			return fmt.Errorf("policy: skip: duplicate phase %q", t)
		}
		seen[t] = true
	}
	return nil
}

// ---- types -----------------------------------------------------------------

// Type is the static type of a field or expression.
type Type uint8

// Types. The zero Type is invalid so that an uninitialised Value is never
// mistaken for a typed one.
const (
	TInvalid Type = iota
	TString
	TInt
	TBool
	TIP
)

func (t Type) String() string {
	switch t {
	case TString:
		return "String"
	case TInt:
		return "Int"
	case TBool:
		return "Bool"
	case TIP:
		return "IP"
	}
	return "Invalid"
}

// ---- fields ----------------------------------------------------------------

// Field describes one field of the schema.
type Field struct {
	Name string
	Type Type
	// Map fields must be indexed with a string literal key: name["key"].
	// For a map field Type is the type of each value.
	Map bool
	// Signal fields are contributed by modules (bot scoring, access,
	// client certificates, geo, body buffering) and may be unknown. Other
	// fields are always known to a correct Env.
	Signal bool
	// Cost is the static cost of one reference (retrieval and computation).
	Cost int
	// MaxLen bounds the length in bytes of String values. The evaluator
	// truncates longer values to MaxLen, so the runtime cost never exceeds
	// the static bound; the edge should reject requests whose values exceed
	// it (414/431) rather than rely on truncation. 0 for non-String fields.
	MaxLen int
}

// String-length bounds used by the field schema.
const (
	maxHostLen   = 255
	maxURILen    = 8192
	maxHeaderLen = 8192
	maxBodyLen   = 16384
)

// fieldTable is the schema, sorted by name (a test checks the order).
//
// Values the edge must provide:
//
//	http.host                  normalised Host (lowercase, no port, no trailing dot)
//	http.method                request method as sent ("GET")
//	http.scheme                "http" | "https"
//	http.version               "HTTP/1.0" | "HTTP/1.1" | "HTTP/2.0" | "HTTP/3.0"
//	http.path                  normalised path: percent-decoded, dot-segments
//	                           resolved, duplicate slashes kept
//	http.path.raw              path exactly as received
//	http.query                 raw query string without '?'
//	http.uri                   raw path + "?" + query (no '?' when the query is empty)
//	http.user_agent, http.referer, http.cookie
//	                           raw header values ("" when absent)
//	http.request.headers[k]    lowercase header name; multiple values joined
//	                           with ", "; "" when absent
//	http.request.cookies[k]    cookie value by name; "" when absent
//	http.request.args[k]       decoded query argument; multiple values joined
//	                           with ", "; "" when absent
//	http.request.content_type  Content-Type header value
//	http.request.content_length declared Content-Length; -1 when not declared
//	http.request.body          bounded body prefix; unknown when not buffered
//	ip.src                     visitor address (from the connection)
//	ip.src.country             ISO 3166-1 alpha-2; unknown without geo data
//	ssl                        request arrived over TLS
//	tls.version                "TLSv1.2" | "TLSv1.3" | "" (plain HTTP)
//	tls.client.*               client certificate; when the zone requests no
//	                           client certificate: verified=false, subject and
//	                           fingerprint "" (known, so deny rules fail closed);
//	                           unknown only when the zone's client CAs are unusable
//	zone.name                  zone serving the request
//	bot.score                  1 (automated) .. 99 (human); unknown when scoring is off
//	bot.verified               known good bot
//	bot.cleared                visitor holds a valid challenge clearance
//	auth.*                     access verification signals; auth.method is
//	                           "jwt" | "service_token" | "mtls" | "". Without an
//	                           access configuration: valid=false, method, subject
//	                           and claims[k] "" (known). claims[k] is "" whenever
//	                           no JWT verified. Unknown only when the zone's access
//	                           configuration is unusable at the edge; phases that
//	                           read auth.* then fail closed (D6).
var fieldTable = []Field{
	{Name: "auth.claims", Type: TString, Map: true, Signal: true, Cost: 10, MaxLen: 1024},
	{Name: "auth.method", Type: TString, Signal: true, Cost: 10, MaxLen: 16},
	{Name: "auth.subject", Type: TString, Signal: true, Cost: 10, MaxLen: 1024},
	{Name: "auth.valid", Type: TBool, Signal: true, Cost: 10},
	{Name: "bot.cleared", Type: TBool, Signal: true, Cost: 3},
	{Name: "bot.score", Type: TInt, Signal: true, Cost: 5},
	{Name: "bot.verified", Type: TBool, Signal: true, Cost: 5},
	{Name: "http.cookie", Type: TString, Cost: 1, MaxLen: maxHeaderLen},
	{Name: "http.host", Type: TString, Cost: 1, MaxLen: maxHostLen},
	{Name: "http.method", Type: TString, Cost: 1, MaxLen: 32},
	{Name: "http.path", Type: TString, Cost: 2, MaxLen: maxURILen},
	{Name: "http.path.raw", Type: TString, Cost: 1, MaxLen: maxURILen},
	{Name: "http.query", Type: TString, Cost: 1, MaxLen: maxURILen},
	{Name: "http.referer", Type: TString, Cost: 1, MaxLen: 4096},
	{Name: "http.request.args", Type: TString, Map: true, Cost: 4, MaxLen: 4096},
	{Name: "http.request.body", Type: TString, Signal: true, Cost: 100, MaxLen: maxBodyLen},
	{Name: "http.request.content_length", Type: TInt, Cost: 1},
	{Name: "http.request.content_type", Type: TString, Cost: 1, MaxLen: 1024},
	{Name: "http.request.cookies", Type: TString, Map: true, Cost: 4, MaxLen: 4096},
	{Name: "http.request.headers", Type: TString, Map: true, Cost: 2, MaxLen: maxHeaderLen},
	{Name: "http.scheme", Type: TString, Cost: 1, MaxLen: 5},
	{Name: "http.uri", Type: TString, Cost: 1, MaxLen: maxURILen},
	{Name: "http.user_agent", Type: TString, Cost: 1, MaxLen: 2048},
	{Name: "http.version", Type: TString, Cost: 1, MaxLen: 16},
	{Name: "ip.src", Type: TIP, Cost: 1},
	{Name: "ip.src.country", Type: TString, Signal: true, Cost: 2, MaxLen: 2},
	{Name: "ssl", Type: TBool, Cost: 1},
	{Name: "tls.client.fingerprint", Type: TString, Signal: true, Cost: 2, MaxLen: 64},
	{Name: "tls.client.subject", Type: TString, Signal: true, Cost: 2, MaxLen: 1024},
	{Name: "tls.client.verified", Type: TBool, Signal: true, Cost: 2},
	{Name: "tls.version", Type: TString, Cost: 1, MaxLen: 16},
	{Name: "zone.name", Type: TString, Cost: 1, MaxLen: maxHostLen},
}

var fieldIndex = func() map[string]int {
	m := make(map[string]int, len(fieldTable))
	for i, f := range fieldTable {
		m[f.Name] = i
	}
	return m
}()

// LookupField returns the schema entry for name.
func LookupField(name string) (Field, bool) {
	i, ok := fieldIndex[name]
	if !ok {
		return Field{}, false
	}
	return fieldTable[i], true
}

// Fields returns the whole schema, sorted by name.
func Fields() []Field { return slices.Clone(fieldTable) }

// ---- limits ----------------------------------------------------------------

// Limits. Compile rejects expressions exceeding any of them.
const (
	MaxExprLen    = 4096      // bytes of source
	MaxNodes      = 256       // AST nodes (set items are bounded separately)
	MaxDepth      = 32        // nesting depth
	MaxRegexes    = 16        // matches operators per expression
	MaxRegexLen   = 1024      // bytes per regex pattern
	MaxSetItems   = 1024      // items per set literal
	MaxRuleCost   = 10000     // static cost per rule
	MaxPhaseCost  = 1_000_000 // summed static cost per phase
	MaxListItems  = 100_000   // items per named list (NewIPSet, NewStringSet)
	maxMapKeyLen  = 256       // bytes of a map index key
	maxListName   = 128       // bytes of a $list name
	listIPCost    = 18        // static lookup cost in an IP list (log2 of MaxListItems, +1)
	regexBaseCost = 20
)

// List kinds (Options.Lists values).
const (
	ListIP     = "ip"
	ListString = "string"
)
