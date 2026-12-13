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

// String-length bounds used by the field schema. They match the edge's
// request limits (internal/edge/proxy: 414 above 8 KiB of path and query,
// 431 above 8 KiB for one header with its values joined; internal/edge/
// security inspects at most 16 KiB of body), so no value the edge accepts
// is truncated: a payload past MaxLen would be invisible to rules.
// Header-derived fields (user agent, referer, cookies, content type) use the
// header bound and query arguments the URI bound.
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
	{Name: "http.referer", Type: TString, Cost: 1, MaxLen: maxHeaderLen},
	{Name: "http.request.args", Type: TString, Map: true, Cost: 4, MaxLen: maxURILen},
	{Name: "http.request.body", Type: TString, Signal: true, Cost: 100, MaxLen: maxBodyLen},
	{Name: "http.request.content_length", Type: TInt, Cost: 1},
	{Name: "http.request.content_type", Type: TString, Cost: 1, MaxLen: maxHeaderLen},
	{Name: "http.request.cookies", Type: TString, Map: true, Cost: 4, MaxLen: maxHeaderLen},
	{Name: "http.request.headers", Type: TString, Map: true, Cost: 2, MaxLen: maxHeaderLen},
	{Name: "http.scheme", Type: TString, Cost: 1, MaxLen: 5},
	{Name: "http.uri", Type: TString, Cost: 1, MaxLen: maxURILen},
	{Name: "http.user_agent", Type: TString, Cost: 1, MaxLen: maxHeaderLen},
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
	MaxExprLen   = 4096    // bytes of source
	MaxNodes     = 256     // AST nodes (set items are bounded separately)
	MaxDepth     = 32      // nesting depth
	MaxRegexes   = 16      // matches operators per expression
	MaxRegexLen  = 1024    // bytes per regex pattern
	MaxSetItems  = 1024    // items per set literal
	MaxListItems = 100_000 // items per named list (NewIPSet, NewStringSet)
	maxMapKeyLen = 256     // bytes of a map index key
	maxListName  = 128     // bytes of a $list name
	listIPCost   = 18      // static lookup cost in an IP list (log2 of MaxListItems, +1)
)

// MaxRegexInsts bounds the compiled program of one regex. The cost model
// prices a match by program size times input length, so without this bound
// a huge program over a short field ((abcdefghij){1000} on ip.src.country)
// would be cheap to run but expensive to hold: about 40 bytes per
// instruction at the edge, per rule, per zone. The largest managed WAF
// program has 651 instructions; 2048 leaves 3x headroom and holds a rule's
// 16 regexes in about 1.3 MiB.
const MaxRegexInsts = 2048

// MaxStoredRegexInsts bounds the compiled program of one regex in a stored
// rule (Options.Stored): one the control plane accepted before
// MaxRegexInsts existed, when a regex was priced per 256 bytes of input
// (20 + insts/4 units) within a per-rule limit of 10,000 units, which
// admitted programs of up to about 39,900 instructions over fields of at
// most 256 bytes such as http.host. Such rules keep compiling and
// publishing (the edge's evaluation budget bounds their CPU, as for any
// rule over the cost limits), and a write of their ruleset may keep them
// unchanged; a write that adds or changes a regex must fit MaxRegexInsts. The old per-rule limit also bounded the instructions of
// all of a stored rule's regexes together to about 40,000 (about 1.6 MiB).
const MaxStoredRegexInsts = 40_000

// Cost limits.
//
// One cost unit is about one step of Go's regex NFA: one program
// instruction against one input byte, a few nanoseconds of CPU. A
// character class of two to four ranges counts as two instructions and a
// larger one (\pL, [\pL\pN], (?i)\pL) as three, for the lookup a match
// does in it (regexWeight). The other operators are priced to take at
// most about the same CPU per unit (BenchmarkCostModel in
// cost_bench_test.go measures every class at its length bounds). Measured
// on 2026-12-10 on the reference machine (Intel Xeon 2.3 GHz, 4 shared
// vCPUs, Go 1.24.7, no race detector), in ns per charged unit, with the
// range of earlier runs (2026-12-08 to 2026-12-10, quiet and busy hosts)
// in brackets; before classes were weighed, a Unicode class cost 15-17 ns
// per unit:
//
//	regex, every NFA thread live ((.*a){k}x on "aaa..."): 3.2-4.8 (3.1-9.0)
//	regex, every thread live, literals, ., ranges, classes
//	  and Unicode classes ({k}x on "aaa..."):             4.0-8.4
//	  of which case-folded literals ((?i)a{88}x):          7.1-8.4 (7.3-9.8)
//	regex, backtracker (short inputs):                    3.0-4.2 (2.9-7.0)
//	regex, one-pass, literal prefix or few live threads:  0.01-3.6 (0.02-2.7)
//	contains, lower, upper, url_decode at 8 KiB:          0.2-2.6 (0.2-4.2)
//	==, starts_with, ends_with, string sets and lists:    0.4-1.8 (0.2-2.8)
//	field references, logic, int and IP sets:             2.4-16 (2.2-17)
//	regex prefilter scans at their worst case, a unit
//	  being 6 bytes per pass (prefilter.go):              5.4-6.6 (5.2-6.8)
//
// The last class costs tens of nanoseconds per expression node and stays
// small in absolute terms (a 256-node rule is a few microseconds). The
// priciest class is case-folded literals with every thread live, about
// 1.7 times the (.*a){k}x family (Go tests a folded rune outside the
// inlined fast path); weighing it more would not lower the CPU a phase at
// the limit can take (the usability rules below are case-insensitive, so
// the limit would grow by as much). The machine is shared, so each figure
// varies by up to 2x between runs. The race detector makes regex matching
// 15-30x slower per unit.
//
// Two classes of rules are limited separately.
//
// Tenant rules (a zone's own rules, with the implicit rules its settings
// add; internal/compile) are limited to what the edge evaluates for one
// phase of one request: MaxPhaseCost is the edge's default evaluation
// budget (internal/edge/security DefaultPhaseBudget is defined as
// MaxPhaseCost), and the API admits a phase only if its enabled rules fit
// it, MaxRuleCost each. Since the static cost prices every string at its
// field's MaxLen and every regex at its worst case, whatever the API
// admits evaluates within the default budget for any input (evaluation
// truncates every string to its field's MaxLen; internal/conformance
// TestAdmittedRulesFitTheEdgeBudget checks it through the edge). The limit
// is sized from measurements, in this order:
//
//   - usability: one firewall phase must admit together three
//     case-insensitive regexes over the body ((?i)union\s+select 264,994
//     units, (?i)<script 150,299, (?i)\.\./ 84,759, each with the 2,731
//     units of its prefilter scan), a path regex (^/wp-(admin|login)
//     166,597, two scan passes of 1,366), twenty contains rules over 8 KiB
//     fields (about 4,100 each) and an IP $list lookup (22): 748,716
//     units, and the 21 units reserved for the bot rule the zone settings
//     may add. 750,000 is the smallest round number above that (737,791
//     before the prefilter scans were priced);
//   - CPU: through the edge (internal/edge/security BenchmarkPolicyCPU,
//     which charges the request's other policy work too), a rule that
//     fills the budget over an 8 KiB URI took, on 2026-12-10 on a quiet
//     host, 3.3-3.4 ms for (.*a){16}x (680,023 units, 4.8-5.0 ns per
//     unit), 3.6 ms for \pL{29}x (737,374 units; weighed as one
//     instruction per class, \pL{88}x cost 11-12.5 ms at 745,567 units)
//     and 6.6-7.2 ms for (?i)a{88}x (745,567 units then, 746,933 with its
//     prefilter scan, which finds the literal in "aaa..." and so runs the
//     regex; 8.9-9.6 ns per unit);
//     the R9 replay's probes measured 10.1 ns per unit for the latter,
//     7.6 ms at the limit. So the 5 ms target holds for most classes and
//     not for case-folded literals, and not on a busy host (an earlier
//     run on 2026-12-09 measured the (.*a){k}x family 1.4 times slower
//     than on a quiet one). Usability comes first and no smaller round
//     limit admits its rule set, so the limit stays: the worst case
//     measured is about 7.6 ms of CPU per phase on a quiet host (about
//     10.6 ms scaled by 1.4 to a busy one), and a zone's aggregate is
//     bounded by its policy CPU share (internal/edge/security
//     Options.ZoneCPUShare). The figures are relative to this shared
//     machine and need re-measuring on production hardware.
//
// Tenant rules stored before these limits (under higher ceilings, or
// priced by the earlier model) are not refused when a configuration is
// compiled; the API reports them (internal/compile FindingOverBudget,
// which states the share of the input lengths the budget pays for) and
// lets writes keep them unchanged, while rules a write adds, changes or
// enables must fit the limits; the edge's budget stops them on inputs
// longer than the budget over their cost times each field's length bound:
// for a phase stored at many times the limit, inputs of ordinary length
// (the edge reports such phases when it builds a configuration).
// Pricing the regex prefilters' scans (2026-12) raised the static cost of
// each regex with a prefilter by its scan (1,366 units a pass over an
// 8 KiB field, 2,731 over a 16 KiB body), so a phase stored within the
// sum of its scans of MaxPhaseCost is over it since: the usability set
// above with 22 contains rules instead of 20 cost 745,997 units before
// and costs 756,922. Such a phase is reported and kept, and a write that
// raises its cost is refused. At the edge, a request can run it out of
// its budget only if it comes near its fields' length bounds and holds
// literals of its regexes without being blocked by them (a regex that
// runs is charged whether or not it matches); in that set, (?i)<script
// and (?i)\.\./ run only when they match.
//
// Managed rules (internal/compile/managed: platform-reviewed, generated
// artifacts) have their own ceilings, checked by the managed package's
// validation, and are evaluated at the edge within their own budget
// (Options.ManagedBudget, the static cost of the rules a phase executes by
// default); they never count against a zone's limits. The managed WAF
// costs 56.5M units at paranoia 1 and 74.9M at paranoia 4, its heaviest
// rule 10.6M (a 447-instruction regex of weight 646 over 16 KiB of body,
// and its prefilter scan); the ceilings leave 34% (phase) and 13% (rule)
// headroom over that. What the managed rules actually take is far less
// than their static cost: the regex prefilters (prefilter.go) skip a regex
// when the input holds none of the literals every match of it contains.
// How much that saves depends on the text. Through the edge
// (internal/edge/security BenchmarkPolicyCPU, the zone CPU charged per
// request, median of five runs of 40 requests, with the prefilters
// disabled (before, an -overlay of compile.go) and enabled (after),
// interleaved, on 2026-12-13 on the reference machine):
//
//	request                           paranoia 1           paranoia 4
//	                               before    after      before    after
//	GET, short                      18 us      8 us      19 us     11 us
//	POST, 2 KiB JSON, literal-free 364 us     20 us     486 us     29 us
//	GET, 8 KiB query, literal-free 5.19 ms   0.37 ms   9.71 ms   1.00 ms
//	POST, 2 KiB JSON, reviews      331 us     87 us     471 us    101 us
//	POST, 2 KiB JSON, notes        339 us    265 us     429 us    265 us
//	GET, 8 KiB query, words        4.17 ms   1.13 ms   7.42 ms   2.23 ms
//	GET, 8 KiB query, comments     4.16 ms   1.41 ms   7.56 ms   2.34 ms
//	POST 16 KiB "' or "            6.05 ms   3.47 ms   6.97 ms   3.64 ms
//	POST 16 KiB "union/*"          3.00 ms   74 us     3.89 ms   130 us
//	POST 16 KiB ";/usr/"           2.60 ms   72 us     4.17 ms   1.65 ms
//	POST 16 KiB "<a b "            3.36 ms   1.26 ms   4.13 ms   1.32 ms
//
// The literal-free requests hold none of the managed regexes' literals
// (nor anything for url_decode to decode): the prefilters' best case,
// about 10 to 18 times. Ordinary English text holds some of them (an
// apostrophe, "and", "or", "on", the "select" of "selection"), and the
// regexes they guard then run: on product reviews and meeting notes in a
// JSON body and on search terms and form-encoded comments in a query,
// which are closer to real traffic, the prefilters save 1.3 to 4.6
// times. At paranoia 4 the 8 KiB queries of text take 2.2-2.3 ms; by rule,
// each measured alone: sqli-meta-chars (p4, no selective literal; it
// stops at the first quote) 0.33 ms on the search terms, sqli-tautology
// (p1: "and", "or") 0.29-0.30 ms, sqli-tautology-loose (p2: "and", "or")
// 0.27 ms, xss-javascript-uri (p1, no selective literal) 0.22-0.26 ms,
// xss-attribute-injection (p1: "on") 0.16-0.25 ms, on the comments
// sqli-comment-termination (p1: the apostrophe) 0.17 ms, and up to 45 us
// for each other query or URI rule, mostly to lower and url_decode the
// query for it (url_decode takes 23% of the CPU profile). The
// 16 KiB bodies are adversarial: each holds the literals of the regexes
// it keeps busy, which then run. (A run before the prefilters measured
// 23 ms for the literal-free 8 KiB query at paranoia 4; these measured
// 9.7 ms.) The edge bounds a zone's aggregate by its policy CPU share.
//
// Compile itself does not refuse an expression for its cost: the limit
// depends on the class of the rule, which only the caller knows. The
// other limits bound any program's cost anyway: at most MaxRegexes
// regexes of MaxRegexInsts instructions, each weighing at most three
// units, over the longest field (16 KiB), plus at most MaxNodes nodes of a
// few thousand units each, about 1.6 billion units (more for a stored
// rule's larger regexes, Options.Stored; costs saturate rather than
// overflow).
const (
	MaxRuleCost  = 750_000 // static cost per tenant rule
	MaxPhaseCost = 750_000 // summed static cost per tenant phase (the edge's default evaluation budget)

	MaxManagedRuleCost  = 12_000_000  // static cost per managed rule
	MaxManagedPhaseCost = 100_000_000 // summed static cost of the managed rules one phase executes
)

// List kinds (Options.Lists values).
const (
	ListIP     = "ip"
	ListString = "string"
)
