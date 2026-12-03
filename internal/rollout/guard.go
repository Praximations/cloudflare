// Package rollout implements config rollout safety on the control plane
// (docs/DECISIONS.md D3 and D4; opportunities O1 and O2):
//
//   - a diff-magnitude guard (Stats, Check) that holds a compiled config for
//     approval when a section empties, shrinks or grows too much, and
//   - a cohort-staged rollout controller (Controller) that moves a candidate
//     revision through canary, 10%, 50% and 100% of the edges, gates every
//     stage on edge status reports (contract C2), and sends every edge back
//     to the stable revision as soon as a gate fails.
//
// Both are pure logic: no I/O, no goroutines, an injected clock. The caller
// (the control plane's publisher and config hub) feeds them configs and edge
// statuses and serves each edge Controller.Target.
package rollout

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"

	"github.com/Praximations/cloudflare/internal/edgeconfig"
)

// Violation rules.
const (
	// RuleEmptied: a section went from non-empty to empty. An empty selector
	// never means "all", so this always holds, whatever the section's size.
	RuleEmptied = "emptied"
	// RuleShrink: a section lost more than Limits.MaxShrinkPercent of its items.
	RuleShrink = "shrink"
	// RuleGrow: a section's encoded size grew by more than Limits.MaxGrowFactor.
	RuleGrow = "grow"
	// RuleInternal: the guard itself failed. The change is held (fail closed).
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
}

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
func Stats(c *edgeconfig.Config) map[string]SectionStats {
	var zones, records, proxied, hosts, routes, pools, origins, certs, challenges,
		rules, lists, listItems, managedRules, tunnels, edgeAddrs, total SectionStats
	if c != nil {
		for i := range c.Zones {
			z := &c.Zones[i]
			zones.add(encodedSize(z))
			for _, r := range z.Records {
				records.add(int64(len(r)))
			}
			for _, p := range z.Proxied {
				proxied.add(int64(len(p.Name)))
			}
			for j := range z.Hosts {
				h := &z.Hosts[j]
				hosts.add(encodedSize(h))
				for k := range h.Routes {
					routes.add(encodedSize(&h.Routes[k]))
				}
			}
			if z.Policy != nil {
				for _, ph := range z.Policy.Phases {
					for k := range ph.Rules {
						rules.add(encodedSize(&ph.Rules[k]))
					}
				}
			}
		}
		for i := range c.Pools {
			p := &c.Pools[i]
			pools.add(encodedSize(p))
			for j := range p.Origins {
				origins.add(encodedSize(&p.Origins[j]))
			}
		}
		for i := range c.Certs {
			certs.add(encodedSize(&c.Certs[i]))
		}
		for i := range c.HTTPChallenges {
			challenges.add(encodedSize(&c.HTTPChallenges[i]))
		}
		for i := range c.Lists {
			l := &c.Lists[i]
			lists.add(encodedSize(l))
			for _, it := range l.Items {
				listItems.add(int64(len(it)))
			}
		}
		for i := range c.ManagedRulesets {
			rs := &c.ManagedRulesets[i]
			for j := range rs.Rules {
				managedRules.add(encodedSize(&rs.Rules[j]))
			}
		}
		for i := range c.Tunnels {
			tunnels.add(encodedSize(&c.Tunnels[i]))
		}
		for i := range c.Platform.EdgeAddrs {
			edgeAddrs.add(encodedSize(&c.Platform.EdgeAddrs[i]))
		}
		total.Bytes = encodedSize(c)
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

// Limits are the diff-magnitude thresholds. In Check, zero fields take the
// DefaultLimits value, so Limits{} means the defaults.
type Limits struct {
	// MaxShrinkPercent is the largest share of a section's items one change
	// may remove. Default 20. Negative disables the shrink rule (the
	// "emptied" rule still applies).
	MaxShrinkPercent int `json:"max_shrink_percent"`
	// MinItems exempts sections that had fewer items from the shrink rule
	// (not from the "emptied" rule). Default 10; negative means 0.
	MinItems int `json:"min_items"`
	// MaxGrowFactor bounds how much a section's encoded size may grow in one
	// change. Default 3.0. Negative disables the grow rule; values between 0
	// and 1 count as 1 (any growth above MinGrowBytes).
	MaxGrowFactor float64 `json:"max_grow_factor"`
	// MinGrowBytes: the grow rule applies only to sections whose new size
	// exceeds it. Default 1 MiB; negative means 0.
	MinGrowBytes int64 `json:"min_grow_bytes"`
	// Exempt lists sections that are never guarded. nil means the default
	// ["http_challenges"]; a non-nil empty slice exempts nothing.
	Exempt []string `json:"exempt,omitempty"`
}

// DefaultLimits returns the default thresholds.
func DefaultLimits() Limits {
	return Limits{
		MaxShrinkPercent: 20,
		MinItems:         10,
		MaxGrowFactor:    3.0,
		MinGrowBytes:     1 << 20,
		Exempt:           []string{"http_challenges"},
	}
}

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
	if l.Exempt == nil {
		l.Exempt = d.Exempt
	}
	return l
}

// Violation is one reason to hold a change for approval.
type Violation struct {
	Section string `json:"section"`
	Rule    string `json:"rule"`    // RuleEmptied | RuleShrink | RuleGrow | RuleInternal
	Message string `json:"message"` // e.g. "zones: 120 -> 3 (-97%)"
}

// Check compares next with prev and returns the reasons to hold next for
// approval, ordered by section (see Sections). A nil prev (nothing to compare
// with) yields none; a nil next measures as empty.
//
// prev must be the config of the last APPROVED revision (the controller's
// Stable), not the previous proposal: otherwise a held change could be
// carried in by any follow-up revision, since configs are full-state.
func Check(prev, next *edgeconfig.Config, l Limits) (vs []Violation) {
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
		vs = append(vs, checkSection(s, ps[s], ns[s], l)...)
	}
	return vs
}

func checkSection(name string, p, n SectionStats, l Limits) []Violation {
	if p.Items > 0 && n.Items == 0 {
		return []Violation{{Section: name, Rule: RuleEmptied,
			Message: fmt.Sprintf("%s: %d -> 0 (emptied)", name, p.Items)}}
	}
	var vs []Violation
	if l.MaxShrinkPercent > 0 && p.Items >= l.MinItems && n.Items < p.Items {
		drop := int64(p.Items - n.Items)
		if drop*100 > int64(l.MaxShrinkPercent)*int64(p.Items) {
			vs = append(vs, Violation{Section: name, Rule: RuleShrink,
				Message: fmt.Sprintf("%s: %d -> %d (-%d%%)", name, p.Items, n.Items, drop*100/int64(p.Items))})
		}
	}
	if l.MaxGrowFactor > 0 && p.Bytes >= 0 && n.Bytes > l.MinGrowBytes &&
		float64(n.Bytes) > l.MaxGrowFactor*float64(p.Bytes) {
		msg := fmt.Sprintf("%s: 0 B -> %s (new)", name, formatBytes(n.Bytes))
		if p.Bytes > 0 {
			msg = fmt.Sprintf("%s: %s -> %s (x%.2f)", name, formatBytes(p.Bytes), formatBytes(n.Bytes),
				float64(n.Bytes)/float64(p.Bytes))
		}
		vs = append(vs, Violation{Section: name, Rule: RuleGrow, Message: msg})
	}
	return vs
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
