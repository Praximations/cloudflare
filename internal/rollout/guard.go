// Package rollout implements config rollout safety on the control plane
// (docs/DECISIONS.md D3 and D4; opportunities O1, O2 and O9):
//
//   - a diff-magnitude guard (Stats, Check) that holds a compiled config for
//     approval when a section empties, shrinks or grows too much, or when
//     one generated artifact does (each list and each managed ruleset is
//     also measured on its own, so one that doubles next to larger ones is
//     not lost in its section's total),
//   - a change budget over time (Budget, CheckWithBudget) that holds a
//     candidate when the stable revisions of the last Limits.BudgetWindow
//     together shrank a section too much, however small each step was, and
//   - a cohort-staged rollout controller (Controller) that moves a candidate
//     revision through canary, 10%, 50% and 100% of the edges, gates every
//     stage on edge status reports (contract C2), and sends every edge back
//     to the stable revision as soon as a gate fails.
//
// All are pure logic: no I/O, no goroutines, an injected clock. The caller
// (the control plane's publisher and config hub) feeds them configs and edge
// statuses and serves each edge Controller.Target.
package rollout

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Violation rules.
const (
	// RuleEmptied: a section (or an artifact) went from non-empty to empty.
	// An empty selector never means "all", so this always holds, whatever
	// its size.
	RuleEmptied = "emptied"
	// RuleShrink: a section (or an artifact) lost more than
	// Limits.MaxShrinkPercent of its items (synthesised ones aside: see
	// SectionStats.Synthesized).
	RuleShrink = "shrink"
	// RuleGrow: a section's encoded size (an artifact's, or its item count)
	// became at least Limits.MaxGrowFactor times what it was, or a section
	// that was empty received at least Limits.MinGrowBytes.
	RuleGrow = "grow"
	// RuleBudgetShrink: within the change budget's window
	// (Limits.BudgetWindow), a section lost more than MaxShrinkPercent of
	// the most items it had in the stable revisions of that window, or, in
	// a keyed section (zones, lists, tunnels, edge_addrs), more members than
	// that were removed, whatever was added (see Budget).
	RuleBudgetShrink = "budget_shrink"
	// RuleBudgetEmptied: a section that had items in a stable revision of
	// the change budget's window is empty.
	RuleBudgetEmptied = "budget_emptied"
	// RuleInternal: the guard itself failed, or the control plane cannot
	// compare the change. The change is held (fail closed).
	RuleInternal = "internal"
)

// sectionNames lists the sections Stats reports, in report order.
var sectionNames = []string{
	"zones", "records", "proxied", "hosts", "routes", "pools", "origins", "certs",
	"http_challenges", "rules", "lists", "list_items", "managed_rules", "tunnels",
	"edge_addrs", "total",
}

// Sections returns the names of the sections Stats reports, in the order
// Check reports violations.
func Sections() []string { return slices.Clone(sectionNames) }

// sectionIndex returns the report order of section s (unknown ones last).
func sectionIndex(s string) int {
	if i := slices.Index(sectionNames, s); i >= 0 {
		return i
	}
	return len(sectionNames)
}

// SectionStats measures one section of a config.
//
// Items counts the section's objects. Bytes is the size of their JSON
// encoding; for sections of plain strings (records, proxied, list_items) it
// is the total string length. Bytes is -1 when it is unknown because an item
// cannot be encoded (such a config also fails edgeconfig.Encode).
//
// The "total" section carries only Bytes: the size of the whole config's
// JSON encoding.
type SectionStats struct {
	Items int   `json:"items"`
	Bytes int64 `json:"bytes"`
	// Synthesized counts the items among Items that no operator wrote and
	// whose number follows another section: in records, each zone's apex
	// SOA and NS lines, which the compiler synthesises for every zone (a
	// zone's removal is judged in the zones section), and the ACME dns-01
	// challenge TXT lines the certificate manager adds and removes for each
	// issuance (as http_challenges, which are exempt). The shrink rule and
	// the change budget count Items minus Synthesized, so deleting three
	// empty zones, or finishing a few issuances, is not a records shrink
	// (review finding guard-budget-churn-synth-records); the emptied rule
	// and the grow rule still see every item and byte.
	Synthesized int `json:"synthesized,omitempty"`
}

// counted is what the shrink rule and the change budget count: Items
// without Synthesized.
func (s SectionStats) counted() int { return s.Items - s.Synthesized }

func (s *SectionStats) add(bytes int64) {
	s.Items++
	if s.Bytes < 0 || bytes < 0 {
		s.Bytes = -1
		return
	}
	s.Bytes += bytes
}

// Stats measures every section of c. The map holds every name Sections
// returns; a nil config measures as empty.
func Stats(c *edgeconfig.Config) map[string]SectionStats { return measure(c, true) }

// itemCounts returns the counted items (Items without Synthesized) of every
// section of c, without the cost of encoding anything.
func itemCounts(c *edgeconfig.Config) map[string]int {
	out := make(map[string]int, len(sectionNames))
	for s, st := range measure(c, false) {
		out[s] = st.counted()
	}
	return out
}

// synthesizedRecord reports whether line, a record line of zone (a
// "<owner> <ttl> <class> <type> <rdata>" zone-file line), is one no operator
// wrote: the zone's apex SOA or NS (the compiler synthesises them for every
// zone and ignores user-supplied apex NS), or an ACME dns-01 challenge.
func synthesizedRecord(zone, line string) bool {
	owner, rest, ok := strings.Cut(line, " ")
	if !ok {
		return false
	}
	_, rest, _ = strings.Cut(rest, " ") // TTL
	_, rest, _ = strings.Cut(rest, " ") // class
	rtype, _, _ := strings.Cut(rest, " ")
	switch {
	case strings.EqualFold(rtype, "SOA"), strings.EqualFold(rtype, "NS"):
		return strings.EqualFold(strings.TrimSuffix(owner, "."), strings.TrimSuffix(zone, "."))
	case strings.EqualFold(rtype, "TXT"):
		return len(owner) > len(acmeLabel) && strings.EqualFold(owner[:len(acmeLabel)], acmeLabel)
	}
	return false
}

// acmeLabel starts the owner name of an ACME dns-01 challenge (RFC 8555
// section 8.4).
const acmeLabel = "_acme-challenge."

// measure is Stats; without encode every size is 0 (counts only).
func measure(c *edgeconfig.Config, encode bool) map[string]SectionStats {
	size := encodedSize
	if !encode {
		size = func(any) int64 { return 0 }
	}
	var zones, records, proxied, hosts, routes, pools, origins, certs, challenges,
		rules, lists, listItems, managedRules, tunnels, edgeAddrs, total SectionStats
	if c != nil {
		for i := range c.Zones {
			z := &c.Zones[i]
			zones.add(size(z))
			for _, r := range z.Records {
				records.add(int64(len(r)))
				if synthesizedRecord(z.Name, r) {
					records.Synthesized++
				}
			}
			for _, p := range z.Proxied {
				proxied.add(int64(len(p.Name)))
			}
			for j := range z.Hosts {
				h := &z.Hosts[j]
				hosts.add(size(h))
				for k := range h.Routes {
					routes.add(size(&h.Routes[k]))
				}
			}
			if z.Policy != nil {
				for _, ph := range z.Policy.Phases {
					for k := range ph.Rules {
						rules.add(size(&ph.Rules[k]))
					}
				}
			}
		}
		for i := range c.Pools {
			p := &c.Pools[i]
			pools.add(size(p))
			for j := range p.Origins {
				origins.add(size(&p.Origins[j]))
			}
		}
		for i := range c.Certs {
			certs.add(size(&c.Certs[i]))
		}
		for i := range c.HTTPChallenges {
			challenges.add(size(&c.HTTPChallenges[i]))
		}
		for i := range c.Lists {
			l := &c.Lists[i]
			lists.add(size(l))
			for _, it := range l.Items {
				listItems.add(int64(len(it)))
			}
		}
		for i := range c.ManagedRulesets {
			rs := &c.ManagedRulesets[i]
			for j := range rs.Rules {
				managedRules.add(size(&rs.Rules[j]))
			}
		}
		for i := range c.Tunnels {
			tunnels.add(size(&c.Tunnels[i]))
		}
		for i := range c.Platform.EdgeAddrs {
			edgeAddrs.add(size(&c.Platform.EdgeAddrs[i]))
		}
		total.Bytes = size(c)
	}
	return map[string]SectionStats{
		"zones":           zones,
		"records":         records,
		"proxied":         proxied,
		"hosts":           hosts,
		"routes":          routes,
		"pools":           pools,
		"origins":         origins,
		"certs":           certs,
		"http_challenges": challenges,
		"rules":           rules,
		"lists":           lists,
		"list_items":      listItems,
		"managed_rules":   managedRules,
		"tunnels":         tunnels,
		"edge_addrs":      edgeAddrs,
		"total":           total,
	}
}

// ---- generated artifacts ------------------------------------------------------

// Generated artifacts. A section sums every object of its kind, so one
// artifact that doubles (or is truncated) next to larger ones changes its
// section by a few percent and passes any section limit (replay R2c: a
// 60-row list doubling next to a 1,000-row list is +0.6% of list_items).
// Check therefore also measures, one by one, the collections whose members
// are generated independently of each other, with the same rules (emptied,
// shrink, grow; growth with floors of their own, see Limits):
//
//   - each list (Config.Lists, by name): its entries, under the list_items
//     section. Lists are data files: IP feeds, bot features, user agents;
//   - each managed ruleset (Config.ManagedRulesets, by ID): its rules, under
//     the managed_rules section. They are generated by the vendor and ship
//     with the binary.
//
// Per-zone collections (a zone's records, hosts or rules) are not measured
// one by one: they are written by tenants through bounded API requests, not
// generated, and one zone's change is already one tenant's explicit request;
// holding a tenant's doubling of 30 rules for an operator would make
// routine self-service need approval. Their sums are still guarded.
//
// Only artifacts present before and after are compared. A list that
// disappears entirely shrinks (or empties) its section and is judged there;
// a new list is not a doubling of anything (its section's size is judged).
//
// Cost: one pass over the lists' entries (string lengths) and the managed
// rules (their JSON encoding, which Stats computes too), O(config size). The
// number of artifacts is bounded by the store (model.MaxLists, 1,000 lists;
// the managed rulesets the binary ships), so Check judges at most a few
// thousand artifacts per publish, and formats at most
// maxArtifactViolations messages.

// artifactKey names one generated artifact.
type artifactKey struct {
	section string // the section that sums its items: list_items or managed_rules
	name    string // the list's name or the managed ruleset's ID
}

// label is how violation messages name the artifact.
func (k artifactKey) label() string {
	if k.section == "managed_rules" {
		return "managed ruleset " + k.name
	}
	return "list " + k.name
}

// maxArtifactViolations bounds the per-artifact violations Check lists; the
// rest are counted in one more violation. With it, Check and the change
// budget together return at most two violations per section (a shrink,
// emptied or budget one, and a grow) plus 21: 53 with the 16 sections, and
// with a control-plane notice still under the 64 the controller keeps
// (maxHeld).
const maxArtifactViolations = 20

// artifactStats measures each generated artifact of c (see above). Items
// and Bytes are as in the artifact's section. Duplicate names (which the
// compiler never produces) add up.
func artifactStats(c *edgeconfig.Config) map[artifactKey]SectionStats {
	out := make(map[artifactKey]SectionStats)
	if c == nil {
		return out
	}
	for i := range c.Lists {
		l := &c.Lists[i]
		k := artifactKey{"list_items", l.Name}
		s := out[k]
		for _, it := range l.Items {
			s.add(int64(len(it)))
		}
		out[k] = s
	}
	for i := range c.ManagedRulesets {
		rs := &c.ManagedRulesets[i]
		k := artifactKey{"managed_rules", rs.ID}
		s := out[k]
		for j := range rs.Rules {
			s.add(encodedSize(&rs.Rules[j]))
		}
		out[k] = s
	}
	return out
}

// checkArtifacts judges every generated artifact present in prev and next
// (see above), in section order and then by name, listing at most
// maxArtifactViolations violations.
func checkArtifacts(prev, next *edgeconfig.Config, l Limits) []Violation {
	pa, na := artifactStats(prev), artifactStats(next)
	keys := make([]artifactKey, 0, len(pa))
	for k := range pa {
		if _, ok := na[k]; ok && !slices.Contains(l.Exempt, k.section) {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b artifactKey) int {
		return cmp.Or(cmp.Compare(sectionIndex(a.section), sectionIndex(b.section)), cmp.Compare(a.name, b.name))
	})
	var (
		vs      []Violation
		more    int          // violations not listed
		omitted *artifactKey // the first artifact not listed
		rule    string       // its first rule
	)
	for _, k := range keys {
		v := judge(pa[k], na[k], l, unitArtifact)
		n := v.count()
		if n == 0 {
			continue
		}
		if omitted != nil || len(vs)+n > maxArtifactViolations {
			if omitted == nil {
				omitted, rule = &k, v.findings(k.label(), pa[k], na[k])[0].rule
			}
			more += n
			continue
		}
		for _, f := range v.findings(k.label(), pa[k], na[k]) {
			vs = append(vs, Violation{Section: k.section, Artifact: k.name, Rule: f.rule, Message: f.message})
		}
	}
	if omitted != nil {
		vs = append(vs, Violation{Section: omitted.section, Rule: rule,
			Message: fmt.Sprintf("and %d more artifact violation(s) not listed, from %s on", more, omitted.label())})
	}
	return vs
}

type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

// encodedSize returns the length of v's JSON encoding as edgeconfig.Encode
// writes it (without the trailing newline), or -1 if v cannot be encoded.
func encodedSize(v any) int64 {
	var w countingWriter
	if err := json.NewEncoder(&w).Encode(v); err != nil {
		return -1
	}
	return w.n - 1
}

// ---- limits ---------------------------------------------------------------------

// Limits are the diff-magnitude thresholds and the change budget's window.
// In Check, zero fields take the DefaultLimits value, so Limits{} means the
// defaults. Fields added later (MinArtifactItems, MinArtifactBytes,
// BudgetWindow) keep that rule, so a Limits written before them gets their
// defaults.
type Limits struct {
	// MaxShrinkPercent is the largest share of a section's (or a generated
	// artifact's) items one change may remove, and of a section's items the
	// change budget lets go within its window. Default 20. Negative
	// disables the shrink rule (the "emptied" rule still applies).
	MaxShrinkPercent int `json:"max_shrink_percent"`
	// MinItems exempts sections and artifacts that had fewer items from the
	// shrink rule (not from the "emptied" rule). Default 10; negative means 0.
	MinItems int `json:"min_items"`
	// MaxGrowFactor: a section whose encoded size, or a generated artifact
	// whose encoded size or item count, becomes at least MaxGrowFactor
	// times what it was (">=": an exact doubling is held), above the floors
	// below, is held.
	//
	// Default 2.0: the Nov 18 2025 incident was a generated feature file
	// that doubled (about 60 to 200+ rows) and crashed the proxies that
	// loaded it; the former 3.0 with a strict ">" let every doubling through
	// (replay R2b). Rows are measured too because an exact doubling of rows
	// can measure x1.99 in bytes (the list's own framing does not double).
	// Negative disables the grow rule; values between 0 and 1 count as 1
	// (any growth above the floors).
	MaxGrowFactor float64 `json:"max_grow_factor"`
	// MinGrowBytes is the byte floor of the grow rule for a section (and the
	// "total" section): it applies when the section's new size is at least
	// this, and a section that was empty is held when it receives at least
	// this much ("new"). Default 1 MiB. A section sums independent objects
	// written by many tenants, and the release train batches every write
	// made during a rollout into one revision, so a young platform's
	// sections double in routine revisions (replay R3c's setup: 20 zones
	// created during one rollout); what a section's growth can break at the
	// edge is its size, and generated artifacts, where the doubling bug
	// lives, have their own floors. Negative means 0.
	MinGrowBytes int64 `json:"min_grow_bytes"`
	// MinArtifactItems: the grow rule's row measure of a generated artifact
	// (each list's entries, each managed ruleset's rules) applies when its
	// new count is at least this. Default 50: below the incident's ~60
	// rows, so a doubling of a feature file that size is held (60 -> 120),
	// while an artifact of a few dozen rows grows freely (1 -> 2, 20 -> 40).
	// A consumer that preallocates a row limit (the Nov 18 module's 200
	// features) breaks on the count, not the bytes. Negative disables the
	// row measure.
	MinArtifactItems int `json:"min_artifact_items"`
	// MinArtifactBytes: the grow rule's byte measure of a generated artifact
	// applies when its new size is at least this. Default 64 KiB: an
	// artifact that doubles to less is too small to strain an edge, and
	// artifacts with many short rows are covered by MinArtifactItems; the
	// section floor of 1 MiB would let a 0.6 -> 1.2 MB list through once it
	// shares its section. Negative means 0.
	MinArtifactBytes int64 `json:"min_artifact_bytes"`
	// BudgetWindow is the change budget's window (Budget): a candidate is
	// also held when it would leave a section with more than
	// MaxShrinkPercent fewer items than the most that section had in the
	// stable revisions of the last BudgetWindow, or empty one that had
	// items in it, or when more than MaxShrinkPercent of that most of a
	// keyed section's members (zones, lists, tunnels, edge addresses) were
	// removed within it, whatever was added. A hold by the budget stops the
	// window from sliding until a revision is stable. Default 1h: the Feb 20 2026 cleanup task withdrew its
	// prefixes over 50 minutes (17:56-18:46), and a normal-lane rollout
	// takes at least three 2-minute bakes, so one hour spans the incident
	// and many paced steps. Negative disables the budget.
	BudgetWindow time.Duration `json:"budget_window"`
	// Exempt lists sections that are never guarded (nor their artifacts,
	// nor their change budget). nil means the default ["http_challenges"];
	// a non-nil empty slice exempts nothing.
	Exempt []string `json:"exempt,omitempty"`
}

// DefaultLimits returns the default thresholds.
func DefaultLimits() Limits {
	return Limits{
		MaxShrinkPercent: 20,
		MinItems:         10,
		MaxGrowFactor:    2.0,
		MinGrowBytes:     1 << 20,
		MinArtifactItems: 50,
		MinArtifactBytes: 64 << 10,
		BudgetWindow:     time.Hour,
		Exempt:           []string{"http_challenges"},
	}
}

// Effective returns l with the defaults applied as Check applies them.
func (l Limits) Effective() Limits { return l.withDefaults() }

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxShrinkPercent == 0 {
		l.MaxShrinkPercent = d.MaxShrinkPercent
	}
	switch {
	case l.MinItems == 0:
		l.MinItems = d.MinItems
	case l.MinItems < 0:
		l.MinItems = 0
	}
	switch {
	case l.MaxGrowFactor == 0 || math.IsNaN(l.MaxGrowFactor):
		l.MaxGrowFactor = d.MaxGrowFactor
	case l.MaxGrowFactor > 0 && l.MaxGrowFactor < 1:
		l.MaxGrowFactor = 1
	}
	switch {
	case l.MinGrowBytes == 0:
		l.MinGrowBytes = d.MinGrowBytes
	case l.MinGrowBytes < 0:
		l.MinGrowBytes = 0
	}
	if l.MinArtifactItems == 0 {
		l.MinArtifactItems = d.MinArtifactItems
	}
	switch {
	case l.MinArtifactBytes == 0:
		l.MinArtifactBytes = d.MinArtifactBytes
	case l.MinArtifactBytes < 0:
		l.MinArtifactBytes = 0
	}
	if l.BudgetWindow == 0 {
		l.BudgetWindow = d.BudgetWindow
	}
	if l.Exempt == nil {
		l.Exempt = d.Exempt
	}
	return l
}

// ---- check ----------------------------------------------------------------------

// Violation is one reason to hold a change for approval.
type Violation struct {
	Section string `json:"section"`
	// Artifact names the generated artifact (a list's name, a managed
	// ruleset's ID) whose own measure tripped the rule; "" for the section
	// as a whole.
	Artifact string `json:"artifact,omitempty"`
	Rule     string `json:"rule"`    // one of the Rule* constants
	Message  string `json:"message"` // e.g. "zones: 120 -> 3 (-97%)"
}

// Check compares next with prev and returns the reasons to hold next for
// approval: the sections' violations ordered by section (see Sections),
// then the generated artifacts'. A nil prev (nothing to compare with) yields
// none; a nil next measures as empty.
//
// prev must be the config of the last APPROVED revision (the controller's
// Stable), not the previous proposal: otherwise a held change could be
// carried in by any follow-up revision, since configs are full-state.
func Check(prev, next *edgeconfig.Config, l Limits) []Violation {
	return CheckWithBudget(prev, next, nil, time.Time{}, l)
}

// CheckWithBudget is Check followed by the change budget's violations at
// now (see Budget): sections whose items fell, over the stable revisions of
// the last l.BudgetWindow, by more than the shrink rule allows, and keyed
// sections that lost more members than that, additions aside. b nil (or a
// negative BudgetWindow) checks without a budget. Sections Check already
// holds for shrinking or emptying are not reported again. It does not
// change b: the caller records a hold with Budget.Hold.
func CheckWithBudget(prev, next *edgeconfig.Config, b *Budget, now time.Time, l Limits) (vs []Violation) {
	if prev == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			vs = []Violation{{Section: "total", Rule: RuleInternal, Message: truncate(fmt.Sprintf("guard failed: %v", r), maxReason)}}
		}
	}()
	l = l.withDefaults()
	ps, ns := Stats(prev), Stats(next)
	for _, s := range sectionNames {
		if slices.Contains(l.Exempt, s) {
			continue
		}
		unit := unitSection
		if s == "total" {
			unit = unitTotal
		}
		v := judge(ps[s], ns[s], l, unit)
		for _, f := range v.findings(s, ps[s], ns[s]) {
			vs = append(vs, Violation{Section: s, Rule: f.rule, Message: f.message})
		}
	}
	vs = append(vs, checkArtifacts(prev, next, l)...)
	if b != nil && l.BudgetWindow > 0 {
		vs = append(vs, b.check(prev, next, ps, ns, vs, now, l)...)
	}
	return vs
}

// verdict is what the rules say about one section or artifact.
type verdict struct {
	emptied   bool
	shrink    bool
	grewItems bool
	grewBytes bool
	isNew     bool // a section that was empty received at least MinGrowBytes
}

// What judge measures (see Limits): a section its bytes, above
// MinGrowBytes, and a section that was empty its new size; the "total"
// section its bytes; a generated artifact its rows above MinArtifactItems
// and its bytes above MinArtifactBytes (an artifact that had no rows is new
// content: its section judges it).
const (
	unitSection = iota
	unitTotal
	unitArtifact
)

// judge applies the rules to one section or artifact (unit) measured p
// before and n after.
func judge(p, n SectionStats, l Limits, unit int) verdict {
	var v verdict
	if p.Items > 0 && n.Items == 0 {
		v.emptied = true
		return v
	}
	if pc, nc := p.counted(), n.counted(); l.MaxShrinkPercent > 0 && pc >= l.MinItems && nc < pc {
		drop := int64(pc - nc)
		v.shrink = drop*100 > int64(l.MaxShrinkPercent)*int64(pc)
	}
	if l.MaxGrowFactor <= 0 {
		return v
	}
	switch {
	case unit == unitArtifact:
		if p.Items == 0 {
			return v
		}
		if l.MinArtifactItems >= 0 {
			v.grewItems = grows(int64(p.Items), int64(n.Items), l.MaxGrowFactor, int64(l.MinArtifactItems))
		}
		v.grewBytes = p.Bytes >= 0 && n.Bytes >= 0 && grows(p.Bytes, n.Bytes, l.MaxGrowFactor, l.MinArtifactBytes)
	case unit == unitSection && p.Items == 0:
		v.isNew = n.Bytes > 0 && n.Bytes >= l.MinGrowBytes
	default:
		v.grewBytes = p.Bytes >= 0 && n.Bytes >= 0 && grows(p.Bytes, n.Bytes, l.MaxGrowFactor, l.MinGrowBytes)
	}
	return v
}

// grows reports whether n is a growth of p by at least factor, to at least
// floor.
func grows(p, n int64, factor float64, floor int64) bool {
	return n > p && n >= floor && float64(n) >= factor*float64(p)
}

// count returns how many violations findings reports.
func (v verdict) count() int {
	n := 0
	if v.emptied || v.shrink {
		n++
	}
	if v.isNew || v.grewItems || v.grewBytes {
		n++
	}
	return n
}

type finding struct{ rule, message string }

// findings formats the violations of v for the section or artifact label.
func (v verdict) findings(label string, p, n SectionStats) []finding {
	var out []finding
	switch {
	case v.emptied:
		return []finding{{RuleEmptied, fmt.Sprintf("%s: %d -> 0 (emptied)", label, p.Items)}}
	case v.shrink:
		pc, nc := p.counted(), n.counted()
		out = append(out, finding{RuleShrink, fmt.Sprintf("%s: %d -> %d (-%d%%)", label, pc, nc, int64(pc-nc)*100/int64(pc))})
	}
	switch {
	case v.isNew:
		out = append(out, finding{RuleGrow, fmt.Sprintf("%s: 0 B -> %s (new)", label, formatBytes(n.Bytes))})
	case v.grewItems || v.grewBytes:
		var parts []string
		if v.grewBytes {
			parts = append(parts, fmt.Sprintf("%s -> %s%s", formatBytes(p.Bytes), formatBytes(n.Bytes), factor(p.Bytes, n.Bytes)))
		}
		if v.grewItems {
			parts = append(parts, fmt.Sprintf("%d -> %d items%s", p.Items, n.Items, factor(int64(p.Items), int64(n.Items))))
		}
		out = append(out, finding{RuleGrow, label + ": " + strings.Join(parts, ", ")})
	}
	return out
}

// factor formats n/p as " (x2.00)", or "" when p is 0.
func factor(p, n int64) string {
	if p <= 0 {
		return ""
	}
	return fmt.Sprintf(" (x%.2f)", float64(n)/float64(p))
}

// formatBytes renders n in binary units with one decimal ("1.5 MiB").
func formatBytes(n int64) string {
	const (
		kib = 1 << 10
		mib = 1 << 20
		gib = 1 << 30
	)
	switch {
	case n < kib:
		return fmt.Sprintf("%d B", n)
	case n < mib:
		return fmt.Sprintf("%.1f KiB", float64(n)/kib)
	case n < gib:
		return fmt.Sprintf("%.1f MiB", float64(n)/mib)
	default:
		return fmt.Sprintf("%.1f GiB", float64(n)/gib)
	}
}
